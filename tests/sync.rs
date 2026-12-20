//! Integration tests for #50 (data-only fast-path diff gate), #51 (offline burst,
//! duplicate draining, remote race reconciliation, conflict fail-closed), and
//! #52 (5-level config precedence, verified private-remote push, public Memoria refusal).
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_env(
    path: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
    extra_env: &[(&str, &str)],
    ok: bool,
) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}

fn git(p: &Path, args: &[&str]) -> String {
    String::from_utf8(run_env(p, "git", args, &[], &[], true))
        .unwrap()
        .trim()
        .into()
}

fn cli_env(p: &Path, args: &[&str], input: &Value, extra_env: &[(&str, &str)], ok: bool) -> Value {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(input).unwrap()
    };
    serde_json::from_slice(&run_env(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        args,
        &bytes,
        extra_env,
        ok,
    ))
    .unwrap()
}

fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    cli_env(p, args, input, &[], ok)
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-sync-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    Fixture(p)
}

fn init_private_repo(p: &Path) {
    git(p, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(p.join(".decapod/managed/specs")).unwrap();
    fs::write(p.join(".decapod/managed/specs/INTENT.md"), "private-spec").unwrap();
    fs::write(p.join("README.md"), "private-instance").unwrap();
    git(p, &["add", "."]);
    git(p, &["commit", "-qm", "initial"]);
}

#[test]
fn config_precedence_and_public_remote_refusal() {
    let fix = temp_dir("cfg");
    let p = &fix.0;
    init_private_repo(p);

    // 1. Built-in defaults.
    let d = cli(p, &["config"], &Value::Null, true);
    assert_eq!(d["auto_fetch"], true);
    assert_eq!(d["auto_merge"], true);
    assert_eq!(d["auto_push"], true);
    assert_eq!(d["remote"], "origin");
    assert_eq!(d["sources"]["auto_push"], "default");

    // 2. memoria.json overrides defaults.
    fs::write(
        p.join("memoria.json"),
        r#"{"auto_fetch": false, "auto_push": false, "remote": "private"}"#,
    )
    .unwrap();
    let f = cli(p, &["config"], &Value::Null, true);
    assert_eq!(f["auto_fetch"], false);
    assert_eq!(f["auto_merge"], true);
    assert_eq!(f["auto_push"], false);
    assert_eq!(f["remote"], "private");
    assert_eq!(f["sources"]["auto_fetch"], "memoria.json");
    assert_eq!(f["sources"]["remote"], "memoria.json");

    // 3. git config memoria.* overrides memoria.json.
    git(p, &["config", "memoria.autoPush", "true"]);
    git(p, &["config", "memoria.remote", "origin"]);
    let g = cli(p, &["config"], &Value::Null, true);
    assert_eq!(g["auto_push"], true);
    assert_eq!(g["remote"], "origin");
    assert_eq!(g["sources"]["auto_push"], "git_config");
    assert_eq!(g["sources"]["remote"], "git_config");

    // 4. MEMORIA_* env overrides git config.
    let e = cli_env(
        p,
        &["config"],
        &Value::Null,
        &[
            ("MEMORIA_AUTO_PUSH", "false"),
            ("MEMORIA_AUTO_FETCH", "true"),
        ],
        true,
    );
    assert_eq!(e["auto_push"], false);
    assert_eq!(e["auto_fetch"], true);
    assert_eq!(e["sources"]["auto_push"], "env");
    assert_eq!(e["sources"]["auto_fetch"], "env");

    // 5. Reject option-injection remote names.
    let bad = cli_env(
        p,
        &["config"],
        &Value::Null,
        &[("MEMORIA_REMOTE", "--upload-pack=evil")],
        false,
    );
    assert_eq!(bad["error"], "invalid remote name");

    // 6. Hard refusal to push to public DecapodLabs/memoria.
    git(
        p,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );
    let pub_cfg = cli(p, &["config"], &Value::Null, true);
    assert_eq!(pub_cfg["public_push_blocked"], true);
    let refused = cli(
        p,
        &["sync"],
        &json!({"auto_fetch": false, "auto_merge": true, "auto_push": true}),
        false,
    );
    assert!(refused["error"]
        .as_str()
        .unwrap()
        .contains("DecapodLabs/memoria"));
}

#[test]
fn data_only_fast_path_gate_rejects_mixed_and_unsafe_changes() {
    let fix = temp_dir("gate");
    let p = &fix.0;
    init_private_repo(p);
    let base = git(p, &["rev-parse", "HEAD"]);

    // Valid note-data/-only capture passes verify-data.
    let cap = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "valid-data",
            "sources": {"1": "s"},
            "times": {"1": "2026-12-19"},
            "labels": {"1": "Atlas"},
            "nodes": [{
                "id": 1,
                "payload": "Valid private note.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "test", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    let ok = cli(
        p,
        &["verify-data", &base, cap["commit"].as_str().unwrap()],
        &Value::Null,
        true,
    );
    assert_eq!(ok["fast_path_eligible"], true);

    // Mixed edit touching README.md is rejected.
    git(
        p,
        &["checkout", "-qb", "mixed", cap["branch"].as_str().unwrap()],
    );
    fs::write(p.join("README.md"), "tampered").unwrap();
    git(p, &["add", "README.md"]);
    git(p, &["commit", "--amend", "-qm", "mixed"]);
    let mixed_sha = git(p, &["rev-parse", "HEAD"]);
    git(p, &["checkout", "-q", "main"]);
    let err = cli(p, &["verify-data", &base, &mixed_sha], &Value::Null, false);
    assert!(err["error"].as_str().unwrap().contains("non-data"));

    // Unrecognized file under note-data/ is rejected.
    git(
        p,
        &[
            "checkout",
            "-qb",
            "badfile",
            cap["branch"].as_str().unwrap(),
        ],
    );
    fs::write(p.join("note-data/extra.txt"), "not a datagram").unwrap();
    git(p, &["add", "note-data/extra.txt"]);
    git(p, &["commit", "--amend", "-qm", "badfile"]);
    let bad_sha = git(p, &["rev-parse", "HEAD"]);
    git(p, &["checkout", "-q", "main"]);
    let err2 = cli(p, &["verify-data", &base, &bad_sha], &Value::Null, false);
    assert!(err2["error"].as_str().unwrap().contains("unrecognized"));
}

#[test]
fn offline_200_burst_duplicates_remote_race_conflict_and_single_shot_sync() {
    let root = temp_dir("burst");
    let bare = root.0.join("private-origin.git");
    let dev_a = root.0.join("device-a");
    let dev_b = root.0.join("device-b");
    let dev_c = root.0.join("device-c");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&dev_a).unwrap();
    init_private_repo(&dev_a);
    git(&dev_a, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&dev_a, &["push", "-q", "-u", "origin", "main"]);

    // Clone device B from private bare remote.
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dev_b.to_str().unwrap(),
        ],
    );

    let spec_before = fs::read(dev_a.join(".decapod/managed/specs/INTENT.md")).unwrap();

    // Simulate device A going offline (unreachable remote path).
    let dead_remote = root.0.join("offline-unreachable.git");
    git(
        &dev_a,
        &["remote", "set-url", "origin", dead_remote.to_str().unwrap()],
    );

    // Capture a burst of 200 datagrams across 4 batches (50 each) + 1 exact duplicate branch!
    let t_burst = Instant::now();
    let base_a = git(&dev_a, &["rev-parse", "HEAD"]);
    for batch in 0..4u32 {
        let mut nodes = Vec::new();
        for i in 0..50u32 {
            let id = batch * 50 + i + 1;
            nodes.push(json!({
                "id": id,
                "payload": format!("Offline burst note {id} from device A batch {batch}."),
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2, "node_kind": 0},
                "context": {"provenance": format!("dev-a-b{batch}"), "labels": [1], "edges": []}
            }));
        }
        let req = json!({
            "version": 2,
            "base": base_a,
            "branch": format!("offline-b{batch}"),
            "sources": {"1": "device-a"},
            "times": {"1": "2026-12-19"},
            "labels": {"1": "Journal"},
            "nodes": nodes
        });
        let r = cli(&dev_a, &["capture"], &req, true);
        assert_eq!(r["status"], "pending");
        if batch == 0 {
            // Exact duplicate capture on a second pending branch.
            let mut dup = req.clone();
            dup["branch"] = json!("offline-b0-dup");
            cli(&dev_a, &["capture"], &dup, true);
        }
    }
    let burst_ms = t_burst.elapsed().as_millis();

    // Sync while offline: drains all 5 pending branches locally (200 unique nodes), reports awaiting_push.
    let off_sync = cli(&dev_a, &["sync"], &Value::Null, true);
    assert_eq!(off_sync["nodes"], 200);
    assert_eq!(off_sync["sync_state"], "awaiting_push");
    assert_eq!(off_sync["fetch_status"], "offline");
    assert_eq!(off_sync["remote_verified"], false);
    assert_eq!(off_sync["drained"].as_array().unwrap().len(), 5);
    assert_eq!(off_sync["conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(git(&dev_a, &["for-each-ref", "refs/heads/memoria/"]), "");

    // Meanwhile, device B captures & pushes 5 independent notes (IDs 5001..=5005) directly to origin/main!
    let base_b = git(&dev_b, &["rev-parse", "HEAD"]);
    let mut b_nodes = Vec::new();
    for id in 5001..=5005u32 {
        b_nodes.push(json!({
            "id": id,
            "payload": format!("Concurrent device B note {id} pushed while A was offline."),
            "source": 2,
            "time": 2,
            "metadata": {"importance": 3, "node_kind": 1},
            "context": {"provenance": "dev-b", "labels": [2], "edges": []}
        }));
    }
    let single_shot = cli(
        &dev_b,
        &["capture"],
        &json!({
            "version": 2,
            "base": base_b,
            "branch": "dev-b-push",
            "auto_merge": true,
            "auto_push": true,
            "sources": {"2": "device-b"},
            "times": {"2": "2026-12-20"},
            "labels": {"2": "Remote"},
            "nodes": b_nodes
        }),
        true,
    );
    assert_eq!(single_shot["sync"]["sync_state"], "remotely_integrated");
    assert_eq!(single_shot["sync"]["remote_verified"], true);
    assert_eq!(single_shot["sync"]["nodes"], 5);
    assert_eq!(git(&dev_b, &["for-each-ref", "refs/heads/memoria/"]), "");

    // Reconnect device A and sync: automatically reconciles remote advance + pushes verified main!
    git(
        &dev_a,
        &["remote", "set-url", "origin", bare.to_str().unwrap()],
    );
    let recon = cli(&dev_a, &["sync"], &Value::Null, true);
    assert_eq!(recon["sync_state"], "remotely_integrated");
    assert_eq!(recon["remote_verified"], true);
    assert_eq!(recon["nodes"], 205);
    assert_eq!(recon["labels"], 2);
    assert_eq!(
        fs::read(dev_a.join(".decapod/managed/specs/INTENT.md")).unwrap(),
        spec_before
    );

    // Verify git ls-remote matches device A HEAD.
    let remote_head = git(&dev_a, &["ls-remote", "origin", "refs/heads/main"]);
    assert!(remote_head.starts_with(recon["commit"].as_str().unwrap()));

    // Fresh clone (device C) recalls both device A and device B notes immediately.
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dev_c.to_str().unwrap(),
        ],
    );
    let st_c = cli(&dev_c, &["status", "HEAD"], &Value::Null, true);
    assert_eq!(st_c["nodes"], 205);
    let hit_b = cli(
        &dev_c,
        &["lookup", "HEAD", "Remote", "0"],
        &Value::Null,
        true,
    );
    assert_eq!(hit_b["nodes"].as_array().unwrap().len(), 5);

    // Genuine conflicting edits to the same node fail closed without losing pending branch.
    let head_now = git(&dev_a, &["rev-parse", "HEAD"]);
    cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": head_now,
            "branch": "conflict-1",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Version Alpha of node 1.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "alpha", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": head_now,
            "branch": "conflict-2",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Version Beta of node 1 (contradictory).",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "beta", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    let conf = cli(&dev_a, &["sync"], &Value::Null, true);
    assert_eq!(conf["drained"].as_array().unwrap().len(), 1);
    assert_eq!(conf["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(conf["sync_state"], "awaiting_push");
    // Conflicting branch is retained for human/agent resolution (zero data loss).
    assert!(!git(&dev_a, &["for-each-ref", "refs/heads/memoria/"]).is_empty());

    eprintln!("SYNC_BURST 200_datagrams_ms={burst_ms} reconciled_nodes=205");
}
