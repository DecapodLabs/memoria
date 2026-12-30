//! Integration tests for #50 (data-only fast-path diff gate), #51 (offline burst,
//! duplicate draining, remote race reconciliation, conflict fail-closed), and
//! #52 (5-level config precedence, verified private-remote push, public Memoria refusal).
mod common;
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

fn fixture_command(path: &Path, program: &str, args: &[&str]) -> Command {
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
    cmd
}

fn run_env(
    path: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
    extra_env: &[(&str, &str)],
    ok: bool,
) -> Vec<u8> {
    let mut cmd = fixture_command(path, program, args);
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
        serde_json::to_vec(&common::upgrade_write_fixture(args, input)).unwrap()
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

#[test]
fn issue_90_note_data_ci_integrity_routing_and_boundaries() {
    let fix = temp_dir("ci-90");
    let p = &fix.0;
    init_private_repo(p);
    let base0 = git(p, &["rev-parse", "HEAD"]);

    // 1. Single capture -> classified as note_data_only, integrity OK, zero private payload in output.
    let single = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "single-note",
            "sources": {"1": "PRIVATE_SOURCE_90"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "PrivateTag90"},
            "nodes": [{
                "id": 1,
                "payload": "PRIVATE_PAYLOAD_CANARY_90 never print in CI logs.",
                "source": 1, "time": 1,
                "metadata": {"sensitivity": 2, "durability": 3, "maintenance_state": 0},
                "context": {"provenance": "private-90", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    let rev1 = single["commit"].as_str().unwrap().to_string();
    git(
        p,
        &["merge", "--ff-only", single["branch"].as_str().unwrap()],
    );
    let chk1 = cli(p, &["check-ci-diff", &base0, &rev1], &Value::Null, true);
    let chk1_str = serde_json::to_string(&chk1).unwrap();
    assert_eq!(chk1["classification"], "note_data_only");
    assert_eq!(chk1["data_only"], true);
    assert_eq!(chk1["integrity"], "ok");
    assert_eq!(chk1["nodes"], 1);
    assert_eq!(chk1["changed_paths"], 2);
    assert!(!chk1_str.contains("PRIVATE_PAYLOAD_CANARY_90"));
    assert!(!chk1_str.contains("PRIVATE_SOURCE_90"));
    assert!(!chk1_str.contains("PrivateTag90"));

    // 2. Batch capture + graph/edge update -> note_data_only, integrity OK.
    let batch = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": rev1,
            "branch": "batch-notes",
            "labels": {"2": "LinkedTag"},
            "nodes": [
                {
                    "id": 2,
                    "payload": "Batch note two.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {"provenance": "p2", "labels": [2], "edges": [{"kind": "supports", "target": 1}]}
                },
                {
                    "id": 3,
                    "payload": "Batch note three.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {"provenance": "p3", "labels": [1, 2], "edges": []}
                }
            ]
        }),
        true,
    );
    let rev2 = batch["commit"].as_str().unwrap().to_string();
    git(
        p,
        &["merge", "--ff-only", batch["branch"].as_str().unwrap()],
    );
    let chk2 = cli(p, &["check-ci-diff", &rev1, &rev2], &Value::Null, true);
    assert_eq!(chk2["classification"], "note_data_only");
    assert_eq!(chk2["integrity"], "ok");
    assert_eq!(chk2["nodes"], 3);

    // 3. Invalid / corrupt record under note-data/3 -> blocks with exit 1, reports record ID and recovery, zero PII!
    git(p, &["checkout", "-q", "-b", "corrupt-note"]);
    fs::write(p.join("note-data/3"), b"corrupt-short-datagram").unwrap();
    git(p, &["add", "note-data/3"]);
    git(p, &["commit", "-qm", "corrupt record 3"]);
    let rev_corrupt = git(p, &["rev-parse", "HEAD"]);
    let corrupt_err = cli(
        p,
        &["check-ci-diff", &rev2, &rev_corrupt],
        &Value::Null,
        false,
    );
    let err_msg = corrupt_err["error"].as_str().unwrap();
    assert!(err_msg.contains("note_integrity_failed"), "{err_msg}");
    assert!(
        err_msg.contains("3"),
        "must identify failing record ID 3: {err_msg}"
    );
    assert!(
        err_msg.contains("Recovery:"),
        "must provide actionable recovery step: {err_msg}"
    );
    assert!(!err_msg.contains("PRIVATE_PAYLOAD_CANARY_90"));

    // 4. Cross-boundary rename (note-data/3 -> leaked.txt) -> MUST route to full_ci_required!
    git(p, &["checkout", "-q", "main"]);
    git(p, &["checkout", "-q", "-b", "cross-rename"]);
    git(p, &["mv", "note-data/3", "leaked.txt"]);
    git(p, &["commit", "-qm", "cross-boundary rename"]);
    let rev_rename = git(p, &["rev-parse", "HEAD"]);
    let chk_rename = cli(
        p,
        &["check-ci-diff", &rev2, &rev_rename],
        &Value::Null,
        true,
    );
    assert_eq!(chk_rename["classification"], "full_ci_required");
    assert_eq!(chk_rename["data_only"], false);

    // 5. Mixed change (note-data/ + README.md) -> MUST route to full_ci_required!
    git(p, &["checkout", "-q", "main"]);
    git(p, &["checkout", "-q", "-b", "mixed-change"]);
    fs::write(p.join("README.md"), "app edit mixed with data").unwrap();
    git(p, &["add", "README.md"]);
    git(p, &["commit", "-qm", "mixed app change"]);
    let rev_mixed = git(p, &["rev-parse", "HEAD"]);
    let chk_mixed = cli(p, &["check-ci-diff", &rev1, &rev_mixed], &Value::Null, true);
    assert_eq!(chk_mixed["classification"], "full_ci_required");
    assert_eq!(chk_mixed["data_only"], false);

    // 6. Missing / initial all-zeros base history -> fails closed to full_ci_required!
    let chk_zero = cli(
        p,
        &[
            "check-ci-diff",
            "0000000000000000000000000000000000000000",
            &rev2,
        ],
        &Value::Null,
        true,
    );
    assert_eq!(chk_zero["classification"], "full_ci_required");
    assert_eq!(chk_zero["reason"], "missing_or_initial_history");

    // 7. Glacier-native note-data-only commit -> lightweight zero-PII verification, and corrupt archive blocks!
    git(p, &["checkout", "-q", "main"]);
    git(p, &["checkout", "-q", "-b", "glacier-ci"]);
    let g_base = git(p, &["rev-parse", "HEAD"]);
    let g_store = memoria::scale_store::ScaleStore::open(p.join("note-data")).unwrap();
    g_store
        .capture_one(memoria::scale_store::ScaleRecord {
            id: 500,
            time_unix: 1_797_800_000,
            source_id: 1,
            labels: vec![1],
            payload: "GLACIER_PRIVATE_CANARY_90 never print in CI output.".into(),
            metadata_bits: 0,
            metadata_present: 0,
        })
        .unwrap();
    git(p, &["add", "note-data/active/segment.bin"]);
    git(p, &["commit", "-qm", "glacier active capture"]);
    let g_rev1 = git(p, &["rev-parse", "HEAD"]);
    let g_chk = cli(p, &["check-ci-diff", &g_base, &g_rev1], &Value::Null, true);
    let g_chk_str = serde_json::to_string(&g_chk).unwrap();
    assert_eq!(g_chk["classification"], "note_data_only");
    assert_eq!(g_chk["storage_format"], "memoria.scale.v1");
    assert_eq!(g_chk["integrity"], "ok");
    assert_eq!(g_chk["glacier"]["verified_records"], 1);
    assert!(!g_chk_str.contains("GLACIER_PRIVATE_CANARY_90"));

    // Corrupt Glacier archive blob -> blocks with exit 1 and zero PII!
    fs::create_dir_all(p.join("note-data/archives/00")).unwrap();
    fs::write(p.join("note-data/archives/00/00000000.mba"), b"corrupt-mba").unwrap();
    git(p, &["add", "note-data/archives/00/00000000.mba"]);
    git(p, &["commit", "-qm", "corrupt glacier mba"]);
    let g_corrupt = git(p, &["rev-parse", "HEAD"]);
    let g_err = cli(
        p,
        &["check-ci-diff", &g_rev1, &g_corrupt],
        &Value::Null,
        false,
    );
    assert!(g_err["error"]
        .as_str()
        .unwrap()
        .contains("note_integrity_failed"));
    assert!(!g_err["error"]
        .as_str()
        .unwrap()
        .contains("GLACIER_PRIVATE_CANARY_90"));

    // 8. Verify both GitHub workflows enforce --no-renames, bounded fetch (no unconditional fetch-depth: 0),
    //    Glacier-native paths, PR & push triggers, and call check-ci-diff!
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let memoria_yml = fs::read_to_string(repo_root.join(".github/workflows/memoria.yml")).unwrap();
    let validate_yml =
        fs::read_to_string(repo_root.join(".github/workflows/decapod-validate.yml")).unwrap();
    for (name, yml) in [
        ("memoria.yml", memoria_yml),
        ("decapod-validate.yml", validate_yml),
    ] {
        assert!(
            yml.contains("--no-renames"),
            "{name} must inspect both sides of renames"
        );
        assert!(
            yml.contains("check-ci-diff"),
            "{name} must invoke check-ci-diff"
        );
        assert!(
            yml.contains("pull_request:") && yml.contains("push:"),
            "{name} must cover PRs and pushes"
        );
        assert!(
            yml.contains("fetch-depth: 2"),
            "{name} must use bounded shallow checkout"
        );
        assert!(
            yml.contains("git fetch --no-tags --depth=1"),
            "{name} must fetch only exact base commit"
        );
        assert!(
            yml.contains("note-data/active/segment.bin"),
            "{name} must support Glacier-native paths"
        );
    }
}

#[test]
fn connected_recall_pins_main_without_following_the_checkout() {
    let root = temp_dir("accepted-read");
    let writer = root.0.join("writer");
    fs::create_dir(&writer).unwrap();
    init_private_repo(&writer);
    git(&root.0, &["clone", "--bare", "writer", "private.git"]);
    let remote = root.0.join("private.git");
    git(
        &writer,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(
        &root.0,
        &["clone", "--single-branch", "private.git", "reader"],
    );
    let reader = root.0.join("reader");
    let before = git(&reader, &["show-ref"]);
    let base = git(&writer, &["rev-parse", "HEAD"]);
    let phrase = "cinnabarsundial";
    let saved = cli(
        &writer,
        &["remember"],
        &json!({
            "text":phrase,"source":"invented-source","sync":false
        }),
        true,
    );
    let proposal = saved["capture"]["commit"].as_str().unwrap();
    git(&writer, &["checkout", "--detach", proposal]);
    git(&writer, &["push", "origin", "HEAD:refs/heads/proposal"]);

    for store in [&writer, &reader] {
        let miss = cli(store, &["recall", phrase], &Value::Null, true);
        assert_eq!(miss["status"], "abstained", "{miss}");
        assert_eq!(miss["revision"], base);
        assert_eq!(miss["next_action"], "not found on main");
    }
    let explicit = cli(
        &writer,
        &["recall"],
        &json!({"query":phrase,"revision":proposal}),
        true,
    );
    assert_eq!(explicit["matches"][0]["snapshot"], "explicit_unverified");
    git(&writer, &["push", "origin", "HEAD:refs/heads/main"]);
    let accepted = cli(&reader, &["recall", phrase], &Value::Null, true);
    assert_eq!(accepted["revision"], proposal);
    assert_eq!(accepted["matches"][0]["snapshot"], "remote_main");
    assert_eq!(accepted["matches"][0]["writer_verified"], false);
    let source = cli(&reader, &["provenance", phrase], &Value::Null, true);
    assert_eq!(source["revision"], proposal);
    assert_eq!(source["recorded_source"], "invented-source");
    let evidence = &source["evidence"];
    let receipt = &saved["capture"]["admission_receipt"];
    assert!(receipt["records"].is_array(), "{saved}");
    let check = json!({"evidence":evidence,"receipt":receipt});
    let proof = cli(&reader, &["verify-provenance"], &check, true);
    assert_eq!(proof["membership"], "remote_main");
    assert_eq!(proof["admission"], "receipt_matches");
    assert_eq!(proof["introduction"], proposal);
    assert_eq!(proof["writer_verified"], false);
    assert!(proof["verified_signing_principal"].is_null());
    for field in [
        "store",
        "graph",
        "blob",
        "record_sha256",
        "revision",
        "presence",
        "classification",
    ] {
        let mut forged = check.clone();
        forged["evidence"][field] = json!("foreign");
        cli(&reader, &["verify-provenance"], &forged, false);
    }
    let mut forged = check.clone();
    forged["receipt"]["records"][0]["form_sha256"] = json!("0".repeat(64));
    cli(&reader, &["verify-provenance"], &forged, false);
    assert_eq!(git(&reader, &["show-ref"]), before);

    fs::rename(remote, root.0.join("disconnected.git")).unwrap();
    let mut replay = check;
    replay["trusted_revision"] = json!(proposal);
    let verified = cli(&reader, &["verify-provenance"], &replay, true);
    assert_eq!(verified["currency"], "unknown");
    git(&reader, &["config", "memoria.storeId", "wrong-store"]);
    cli(&reader, &["verify-provenance"], &replay, false);
    replay["trusted_revision"] = json!(base);
    cli(&reader, &["verify-provenance"], &replay, false);
    let unavailable = cli(&reader, &["recall", phrase], &Value::Null, false);
    assert!(unavailable["error"]
        .as_str()
        .unwrap()
        .contains("remote main unavailable"));
    let offline = cli_env(
        &reader,
        &["recall", phrase],
        &Value::Null,
        &[("MEMORIA_AUTO_FETCH", "false")],
        true,
    );
    assert_eq!(offline["revision"], base);
    assert_eq!(offline["snapshot"], "cached_unverified");
}

#[test]
fn logical_retry_and_staged_admission_are_bound_to_the_complete_note() {
    let root = temp_dir("logical-retry");
    let p = &root.0;
    init_private_repo(p);
    let prefix = "x".repeat(232);
    let save = |text: &str, source: &str, sync: bool| {
        cli(
            p,
            &["remember"],
            &json!({"text":text,"source":source,"sync":sync}),
            true,
        )
    };
    let east = format!("{prefix}East");
    let pending = save(&east, "test", false);
    git(
        p,
        &["read-tree", pending["pending_commit"].as_str().unwrap()],
    );
    // Without the exact-candidate classification admission receipt, verify-staged MUST reject.
    let missing_rcpt = cli(p, &["verify-staged"], &Value::Null, false);
    assert!(
        missing_rcpt["error"]
            .as_str()
            .unwrap()
            .contains("CLASSIFICATION_ADMISSION_MISSING"),
        "expected CLASSIFICATION_ADMISSION_MISSING, got: {missing_rcpt}"
    );
    // With the exact-candidate receipt bound to the staged tree, verify-staged passes.
    fs::write(
        p.join(".git/memoria-admission.json"),
        serde_json::to_vec(&pending["capture"]["admission_receipt"]).unwrap(),
    )
    .unwrap();
    let staged = cli(p, &["verify-staged"], &Value::Null, true);
    assert_eq!(staged["tree"], git(p, &["write-tree"]));
    git(p, &["update-index", "--chmod=+x", "README.md"]);
    cli(p, &["verify-staged"], &Value::Null, false);
    let _ = fs::remove_file(p.join(".git/memoria-admission.json"));
    git(p, &["read-tree", "HEAD"]);
    let first = save(&east, "test", true);
    assert_eq!(first["node_ids"], json!([1, 2]));
    assert_eq!(first["deduplicated"], true);
    let west = save(&format!("{prefix}West"), "test", true);
    assert_eq!(west["node_ids"], json!([3, 4]));
    assert_eq!(save(&prefix, "test", true)["node_ids"], json!([5]));
    assert_eq!(save(&east, "other", true)["node_ids"], json!([6, 7]));
    assert_eq!(save(&east, "test", true)["node_ids"], json!([1, 2]));
    let unicode = format!("{}🚀West", "x".repeat(231));
    let multi = save(&unicode, "test", true);
    assert_eq!(multi["chunks"], 2);
    assert_eq!(save(&unicode, "test", true)["node_ids"], multi["node_ids"]);
}

#[test]
fn private_note_events_are_filtered_before_job_dispatch() {
    for workflow in ["memoria", "decapod-validate"] {
        let yaml = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(".github/workflows/{workflow}.yml")),
        )
        .unwrap();
        for event in ["push", "pull_request"] {
            let block = yaml.split_once(&format!("  {event}:\n")).unwrap().1;
            assert!(block
                .lines()
                .take_while(|line| line.starts_with("    "))
                .any(|line| line.trim() == "paths-ignore: ['note-data/**']"));
        }
    }
}

#[test]
fn simultaneous_writers_and_lost_response_retry_reach_fresh_main() {
    let root = temp_dir("writer-race");
    let a = root.0.join("a");
    fs::create_dir(&a).unwrap();
    init_private_repo(&a);
    git(&root.0, &["clone", "--bare", "a", "private.git"]);
    let remote = root.0.join("private.git");
    git(&a, &["remote", "add", "origin", remote.to_str().unwrap()]);
    git(&root.0, &["clone", "private.git", "b"]);
    let b = root.0.join("b");
    let barrier = std::sync::Barrier::new(2);
    let save = |path: &Path, text: &str| {
        cli(
            path,
            &["remember"],
            &json!({"text":text,"source":text,"sync":true}),
            true,
        )
    };
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            barrier.wait();
            save(&a, "east-lab")
        });
        barrier.wait();
        let west = save(&b, "west-lab");
        let east = writer.join().unwrap();
        for result in [east, west] {
            assert_eq!(result["durability_state"], "durable", "{result}");
            assert!(result["accepted_revision"].is_string());
        }
    });
    let retry = save(&a, "east-lab");
    assert_eq!(retry["remote_verified"], true);
    assert_eq!(retry["deduplicated"], true);
    git(
        &root.0,
        &[
            "clone",
            "--single-branch",
            "-b",
            "main",
            "private.git",
            "reader",
        ],
    );
    let reader = root.0.join("reader");
    let graph: Value =
        serde_json::from_str(&git(&reader, &["show", "HEAD:note-data/graph"])).unwrap();
    assert_eq!(graph["nodes"].as_object().unwrap().len(), 2);
    for phrase in ["east-lab", "west-lab"] {
        let read = cli(
            &reader,
            &["recall"],
            &json!({"query":phrase,"revision":retry["accepted_revision"]}),
            true,
        );
        assert_eq!(read["status"], "ok");
    }
}

#[test]
fn direct_push_rejects_reverted_corruption_without_a_tracking_ref() {
    let root = temp_dir("untrusted-history");
    let work = root.0.join("work");
    fs::create_dir(&work).unwrap();
    init_private_repo(&work);
    git(&root.0, &["clone", "--bare", "work", "private.git"]);
    let remote = root.0.join("private.git");
    git(
        &work,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    let accepted = git(&remote, &["rev-parse", "main"]);
    fs::create_dir(work.join("note-data")).unwrap();
    fs::write(work.join("note-data/1"), b"truncated").unwrap();
    git(&work, &["add", "note-data/1"]);
    git(&work, &["commit", "-qm", "invalid record"]);
    git(&work, &["revert", "--no-edit", "HEAD"]);
    cli(&work, &["sync"], &Value::Null, false);
    assert_eq!(git(&remote, &["rev-parse", "main"]), accepted);
}

#[test]
fn signer_is_rechecked_after_squash_and_never_authenticates_a_display_name() {
    let root = temp_dir("signed-evidence");
    let p = root.0.join("writer");
    fs::create_dir(&p).unwrap();
    init_private_repo(&p);
    let base = git(&p, &["rev-parse", "HEAD"]);
    let saved = cli(
        &p,
        &["remember"],
        &json!({
            "text":"ambersextant", "source":"forged-bot", "sync":false
        }),
        true,
    );
    let proposal = saved["capture"]["commit"].as_str().unwrap();
    let tree = git(&p, &["rev-parse", &format!("{proposal}^{{tree}}")]);
    let key = root.0.join("test_key");
    run_env(
        &p,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()],
        &[],
        &[],
        true,
    );
    let allowed = root.0.join("allowed");
    fs::write(
        &allowed,
        format!(
            "shared-account {}",
            fs::read_to_string(key.with_extension("pub")).unwrap()
        ),
    )
    .unwrap();
    let squash = git(
        &p,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", key.display()),
            "commit-tree",
            "-S",
            &tree,
            "-p",
            &base,
            "-m",
            "squash",
        ],
    );
    git(&p, &["update-ref", "refs/heads/main", &squash, &base]);
    let later = git(&p, &["commit-tree", &tree, "-p", &squash, "-m", "later"]);
    git(&p, &["update-ref", "refs/heads/main", &later, &squash]);
    git(&root.0, &["clone", "--single-branch", "writer", "reader"]);
    let reader = root.0.join("reader");
    git(
        &reader,
        &[
            "config",
            "memoria.writerAllowedSigners",
            allowed.to_str().unwrap(),
        ],
    );
    let source = cli(&reader, &["provenance", "ambersextant"], &Value::Null, true);
    let check = json!({"evidence":source["evidence"]});
    let verified = cli(&reader, &["verify-provenance"], &check, true);
    assert_eq!(
        verified["verified_signing_principal"], "shared-account",
        "{verified}"
    );
    assert_eq!(verified["asserted_source"], "forged-bot");
    assert_eq!(verified["introduction"], squash);
    assert_ne!(verified["revision"], squash);
    assert_eq!(verified["writer_verified"], false);
    fs::write(&allowed, "").unwrap();
    let revoked = cli(&reader, &["verify-provenance"], &check, true);
    assert!(revoked["verified_signing_principal"].is_null());
    assert_eq!(revoked["membership"], "remote_main");
}

#[test]
fn offline_handoff_tracks_exact_responses_without_turning_reads_into_acknowledgements() {
    let root = temp_dir("handoff");
    let p = &root.0;
    init_private_repo(p);
    git(p, &["config", "memoria.storeId", "orchard"]);
    let before = git(p, &["show-ref"]);
    let mut write = json!({"text":"送付します","labels":["project:orchard","to:sam","commitment","owner:lee","due:20"],"time":10,"preview":true});
    let preview = cli(p, &["remember"], &write, true);
    assert_eq!(preview["status"], "preview");
    assert_eq!(git(p, &["show-ref"]), before);
    write["preview"] = false.into();
    write["approval"] = preview["approval"].clone();
    let mut changed = write.clone();
    changed["text"] = "rejected draft".into();
    cli(p, &["remember"], &changed, false);
    assert_eq!(git(p, &["show-ref"]), before);
    cli(p, &["remember"], &write, true);
    let pin = git(p, &["rev-parse", "main"]);
    let read = |q: &Value| cli(p, &["continuity"], q, true);
    let mut q = json!({"project":"orchard","recipient":"sam","as_of":25});
    let old = read(&q);
    assert_eq!(old["outstanding"], json!([1]));
    assert_eq!(old["items"][0]["obligation"]["state"], "overdue");
    assert!(old["items"][0].get("text").is_none());
    assert_eq!(read(&q), old);
    assert_eq!(
        read(&json!({"project":"orchard","as_of":25}))["items"],
        json!([])
    );
    let mut event = json!({"text":"Delivered","labels":["project:orchard","to:sam"],"time":30,
        "links":[{"kind":"fulfills","source_revision":pin,"target":1}]});
    event["labels"][1] = "to:other".into();
    cli(p, &["remember"], &event, false);
    event["labels"][1] = "to:sam".into();
    cli(p, &["remember"], &event, true);
    assert_eq!(read(&q)["outstanding"], json!([1]));
    q["as_of"] = 31.into();
    q["since"] = json!(pin);
    let now = read(&q);
    assert_eq!(now["outstanding"], json!([]));
    assert_eq!(now["items"][0]["change"], "updated");
    assert_eq!(now["items"][0]["obligation"]["evidence"], json!([2]));
    q["revision"] = json!(pin);
    assert_eq!(read(&q)["outstanding"], json!([1]));
}

#[test]
fn scoped_associations_disputes_and_edits_are_replayable() {
    let root = temp_dir("disagreement");
    let p = &root.0;
    init_private_repo(p);
    git(p, &["config", "memoria.storeId", "river"]);
    cli(
        p,
        &["remember"],
        &json!({"text":"Blue","time":1,"labels":["project:river","decision"]}),
        true,
    );
    let q = json!({"project":"river","as_of":100,"alias":"sam"});
    let first = cli(p, &["continuity"], &q, true);
    let pin = &first["revision"];
    let save = |text: &str, time: u64, kind: &str, labels: Value| {
        cli(
            p,
            &["remember"],
            &json!({"text":text,"time":time,"labels":labels,
        "links":[{"kind":kind,"target":1,"source_revision":pin}]}),
            true,
        )
    };
    save(
        "Directory entry",
        2,
        "supported_by",
        json!([
            "project:river",
            "alias:sam",
            "entity:person-1",
            "confirmed",
            "until:101"
        ]),
    );
    save("Green", 3, "contradicts", json!(["project:river"]));
    let view = cli(p, &["continuity"], &q, true);
    assert_eq!(view["identity"]["status"], "abstain");
    assert_eq!(view["items"][0]["dispute"]["state"], "open");
    save("Keep both sources", 4, "resolves", json!(["project:river"]));
    assert_eq!(
        cli(p, &["continuity"], &q, true)["identity"]["entity"],
        "person-1"
    );
    let view = cli(
        p,
        &["continuity"],
        &json!({"project":"river","alias":"sam","as_of":101,"dispute":"dispute:1"}),
        true,
    );
    assert_eq!(view["identity"]["status"], "abstain");
    assert_eq!(view["items"][0]["dispute"]["state"], "resolved");
    let edit = json!({"target_id":1,"new_text":"Navy","labels":["project:river","decision"],
        "expected":{"node_id":1,"store":first["store"],"revision":pin,"record_sha256":first["items"][0]["record_sha256"]}});
    assert_eq!(cli(p, &["revise"], &edit, true)["status"], "ok");
    assert_eq!(cli(p, &["revise"], &edit, true)["status"], "conflict");
}

#[test]
fn hidden_aliases_pending_acks_and_damaged_snapshots_never_settle_a_question() {
    let root = temp_dir("uncertain");
    let p = &root.0;
    init_private_repo(p);
    let save = |body: Value| cli(p, &["remember"], &body, true);
    save(
        json!({"text":"Check the dock","labels":["project:dock","to:lee","ack-requested"],"time":1}),
    );
    let pin = git(p, &["rev-parse", "main"]);
    let link = |kind: &str| json!([{"kind":kind,"target":1,"source_revision":pin}]);
    let read = || {
        cli(
            p,
            &["continuity"],
            &json!({"project":"dock","recipient":"lee","alias":"maría","as_of":8}),
            true,
        )
    };
    let pending = save(
        json!({"text":"ack","labels":["project:dock","to:lee"],"time":2,"sync":false,"links":link("acknowledges")}),
    );
    assert_eq!(read()["outstanding"], json!([1]));
    cli(
        p,
        &["continuity"],
        &json!({"project":"dock","revision":pending["pending_commit"],"as_of":3}),
        false,
    );
    git(
        p,
        &[
            "branch",
            "-m",
            &format!("memoria/{}", pending["branch"].as_str().unwrap()),
            "unaccepted",
        ],
    );
    for entity in ["a", "b"] {
        save(
            json!({"text":entity,"time":4,"labels":["project:dock","to:lee","alias:maría",format!("entity:{entity}"),"confirmed"],"links":link("supported_by")}),
        );
    }
    assert_eq!(read()["identity"]["status"], "ambiguous");
    let before = read();
    save(
        json!({"text":"foreign","time":5,"labels":["project:foreign","alias:maría","entity:secret"]}),
    );
    assert_eq!(read()["identity"], before["identity"]);
    let tip = git(p, &["rev-parse", "main"]);
    save(
        json!({"text":"misattributed","time":6,"labels":["project:dock","to:lee"],"links":[{"kind":"withdraws","target":3,"source_revision":tip}]}),
    );
    assert_eq!(read()["identity"]["status"], "confirmed");
    git(p, &["rm", "-q", "note-data/1"]);
    git(p, &["commit", "-qm", "simulate missing record"]);
    let refs = git(p, &["show-ref"]);
    let result = read();
    assert_eq!(result["status"], "incomplete");
    assert_eq!(result["items"], json!([]));
    assert_eq!(read(), result);
    assert_eq!(git(p, &["show-ref"]), refs);
}

#[test]
fn dock_walkthrough() {
    let root = temp_dir("dock");
    let writer = root.0.join("ana");
    fs::create_dir(&writer).unwrap();
    init_private_repo(&writer);
    git(&root.0, &["clone", "--bare", "ana", "private.git"]);
    git(
        &writer,
        &[
            "remote",
            "add",
            "origin",
            root.0.join("private.git").to_str().unwrap(),
        ],
    );
    let schema = cli(&writer, &["schema"], &Value::Null, true);
    assert_eq!(schema["dimensions"].as_array().unwrap().len(), 14);
    let example = include_str!("../docs/examples.md")
        .split("## Inter-Bot Communications walkthrough")
        .nth(1)
        .unwrap();
    let form: Value = serde_json::from_str(
        example
            .split("```json")
            .nth(1)
            .unwrap()
            .split("```")
            .next()
            .unwrap(),
    )
    .unwrap();
    let initial = git(&writer, &["show-ref"]);
    let mut request = json!({"text":"Meet at Amber","classification":form,"source":"Ana","time":10,"labels":["project:dock","to:lee"],"preview":true});
    request["classification"]["fields"]["priority"] = 255.into();
    cli(&writer, &["remember"], &request, false);
    assert_eq!(git(&writer, &["show-ref"]), initial);
    request["classification"] = form;
    let publish = |mut body: Value| {
        let preview = cli(&writer, &["remember"], &body, true);
        body["preview"] = false.into();
        body["approval"] = preview["approval"].clone();
        let result = cli(&writer, &["remember"], &body, true);
        assert_eq!(result["remote_verified"], true);
        git(&writer, &["rev-parse", "main"])
    };
    let message = publish(request.clone());
    let mut decoy = request.clone();
    decoy["classification"]["fields"]["priority"] = "unknown".into();
    decoy["labels"][1] = "to:other".into();
    publish(decoy);
    let reply = json!({"kind":"replies","target":1,"source_revision":message});
    request["text"] = "Amber means Gate 3".into();
    request["time"] = 11.into();
    request["links"] = json!([reply]);
    let old = publish(request.clone());
    git(&root.0, &["clone", "--no-local", "private.git", "lee"]);
    let read = |name: &str, revision: Option<&str>| {
        cli(
            &root.0.join(name),
            &["continuity"],
            &json!({"project":"dock","recipient":"lee","include_text":true,"as_of":15,"revision":revision}),
            true,
        )
    };
    let prior = read("lee", None);
    assert_eq!(prior["items"][1]["text"], "Amber means Gate 3");
    let ranked = cli(
        &root.0.join("lee"),
        &["rank"],
        &json!({"revision":old,"query":"Meet","limit":8,"filter":{"all":[{"equal":["priority",0]},{"equal":["node_kind",8]}]}}),
        true,
    );
    assert_eq!(ranked["hits"][0]["id"], 1);
    assert!(ranked["hits"]
        .as_array()
        .unwrap()
        .iter()
        .all(|hit| hit["id"] != 2));
    request["text"] = "Amber means Gate 7".into();
    request["time"] = 12.into();
    request["links"] = json!([reply,{"kind":"corrects","target":3,"source_revision":old}]);
    let latest = publish(request);
    git(&root.0, &["clone", "--no-local", "private.git", "third"]);
    let now = read("third", None);
    assert_eq!(now["revision"], latest);
    assert_eq!(now["items"][0]["message"]["responses"][0]["node_id"], 4);
    assert_eq!(now["items"][1]["text"], "Amber means Gate 7");
    assert_eq!(read("third", Some(&old))["items"], prior["items"]);
    for id in [1, 3] {
        let oid = |pin: &str| git(&writer, &["rev-parse", &format!("{pin}:note-data/{id}")]);
        assert_eq!(oid(&old), oid(&latest));
    }
}

#[test]
fn frozen_omission_ledger_matches_open_requests_and_citations() {
    let root = temp_dir("omissions");
    let p = &root.0;
    init_private_repo(p);
    let write = |text: &str, time: u64, tags: &[&str], link: Option<(&str, u32)>| {
        let mut labels = vec!["project:harbor", "to:sam"];
        labels.extend_from_slice(tags);
        let links = link
            .map(|(kind, target)| {
                vec![json!({"kind":kind,"target":target,
            "source_revision":git(p,&["rev-parse","main"])})]
            })
            .unwrap_or_default();
        let saved = cli(
            p,
            &["remember"],
            &json!({"text":text,"labels":labels,"time":time,"links":links}),
            true,
        );
        saved["node_ids"][0].as_u64().unwrap() as u32
    };
    let old = write("Check gate", 1, &["ack-requested", "owner:alex"], None);
    let reply = write(
        "Which boat?",
        2,
        &["reply-requested", "owner:alex", "due:8"],
        None,
    );
    let promise = write(
        "I will send the log",
        3,
        &["commitment", "owner:alex", "due:7"],
        None,
    );
    let cancelled = write("Reserve a berth", 4, &["commitment"], None);
    let original = git(p, &["rev-parse", "main"]);
    write("Received", 5, &[], Some(("acknowledges", old)));
    let correct = write(
        "Check gate 2",
        6,
        &["ack-requested", "owner:alex"],
        Some(("corrects", old)),
    );
    write("Berth unnecessary", 7, &[], Some(("cancels", cancelled)));
    let moved = write(
        "Move to tomorrow",
        8,
        &["due:15"],
        Some(("reschedules", promise)),
    );
    write("Read the question", 9, &[], Some(("replies", reply)));
    write("Ferry", 11, &[], Some(("answers", reply)));
    write("Sent", 16, &[], Some(("fulfills", promise)));
    let review = |time: u64, revision: Option<&str>| {
        cli(
            p,
            &["continuity"],
            &json!({"project":"harbor",
        "recipient":"sam","as_of":time,"revision":revision,"outstanding_only":true}),
            true,
        )
    };
    let before = review(10, Some(&original));
    assert_eq!(
        before["outstanding"],
        json!([old, reply, promise, cancelled])
    );
    let mid = review(10, None);
    assert_eq!(mid["outstanding"], json!([reply, promise, correct]));
    assert_eq!(mid["items"][0]["obligation"]["state"], "overdue");
    assert_eq!(mid["items"][1]["obligation"]["state"], "waiting");
    assert_eq!(
        mid["items"][1]["obligation"]["searched"][0]["node_id"],
        moved
    );
    assert_eq!(mid["items"][1]["obligation"]["due"], 15);
    assert_eq!(mid["items"][2]["obligation"]["state"], "waiting");
    assert_eq!(review(15, None)["outstanding"], json!([promise, correct]));
    assert_eq!(review(16, None)["outstanding"], json!([correct]));
    assert_eq!(review(10, Some(&original)), before);
    for row in mid["items"].as_array().unwrap() {
        assert_eq!(row["record_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(
            row["obligation"]["finding"],
            "no completion found in this scope"
        );
    }
}

#[test]
fn reused_handle_and_renamed_project_survive_a_fresh_clone() {
    let root = temp_dir("aliases");
    let p = &root.0;
    init_private_repo(p);
    cli(
        p,
        &["remember"],
        &json!({"text":"Roster","time":1,"source":"registry","labels":["project:team"]}),
        true,
    );
    let pin = git(p, &["rev-parse", "main"]);
    for (name, entity, from, until) in [
        ("sam", "person-1", 2, 10),
        ("sam", "person-2", 10, 20),
        ("harbor", "project-7", 2, 10),
        ("port", "project-7", 10, 20),
    ] {
        cli(
            p,
            &["remember"],
            &json!({"text":format!("{name} {entity}"),"time":from,
            "labels":["project:team","confirmed",format!("alias:{name}"),format!("entity:{entity}"),format!("from:{from}"),format!("until:{until}")],
            "links":[{"kind":"supported_by","target":1,"source_revision":pin}]}),
            true,
        );
    }
    let copy = temp_dir("fresh-alias-reader");
    git(p, &["clone", "--no-local", ".", copy.0.to_str().unwrap()]);
    let resolve = |p: &Path, name: &str, time: u64| {
        cli(
            p,
            &["continuity"],
            &json!({"project":"team","alias":name,"as_of":time}),
            true,
        )["identity"]
            .clone()
    };
    for (alias, time, expected) in [
        ("sam", 9, "person-1"),
        ("sam", 10, "person-2"),
        ("harbor", 9, "project-7"),
        ("port", 10, "project-7"),
    ] {
        let answer = resolve(&copy.0, alias, time);
        assert_eq!(answer, resolve(p, alias, time));
        assert_eq!(answer["entity"], expected);
        assert_eq!(answer["candidates"][0]["evidence"][0]["source"], "registry");
    }
    assert_eq!(resolve(p, "harbor", 10)["status"], "abstain");
    assert_eq!(resolve(p, "sam", 20)["status"], "abstain");
}

#[test]
fn bounded_index_review_is_read_only_and_rebuild_preserves_disagreements() {
    let root = temp_dir("index-review");
    let p = &root.0;
    init_private_repo(p);
    cli(
        p,
        &["remember"],
        &json!({"text":"Gate two","labels":["project:harbor","decision"],"time":1}),
        true,
    );
    let first = git(p, &["rev-parse", "main"]);
    cli(
        p,
        &["remember"],
        &json!({"text":"Gate three","labels":["project:harbor","decision"],"time":2,
        "links":[{"kind":"contradicts","target":1,"source_revision":first}]}),
        true,
    );
    let pin = git(p, &["rev-parse", "main"]);
    let tree = git(p, &["rev-parse", "main:note-data"]);
    let dir = p.join(".git/memoria/index").join(tree);
    let read = || {
        cli(
            p,
            &["continuity"],
            &json!({"project":"harbor","as_of":5,"check_index":true,"revision":pin}),
            true,
        )
    };
    let absent = read();
    assert_eq!(absent["index"]["status"], "absent");
    assert!(!dir.exists());
    let refs = git(p, &["show-ref"]);
    let rebuild = || cli(p, &["index", &pin], &Value::Null, true);
    rebuild();
    assert_eq!(read()["index"]["status"], "verified");
    let rank = dir.join("rank.bin");
    fs::write(&rank, b"broken").unwrap();
    let broken = read();
    assert_eq!(broken["integrity_errors"], json!(["index_inconsistent"]));
    assert_eq!(broken["review_suggestions"], json!([1]));
    assert_eq!(read(), broken);
    assert_eq!(fs::read(&rank).unwrap(), b"broken");
    rebuild();
    let clean = read();
    assert_eq!(clean["integrity_errors"], json!([]));
    assert_eq!(clean["review_suggestions"], broken["review_suggestions"]);
    let manifest = dir.join("manifest.json");
    fs::remove_file(&manifest).unwrap();
    assert_eq!(read()["index"]["status"], "inconsistent");
    assert!(!manifest.exists());
    rebuild();
    fs::File::create(&rank).unwrap().set_len(16777217).unwrap();
    assert_eq!(read()["index"]["status"], "limit");
    rebuild();
    assert_eq!(git(p, &["show-ref"]), refs);
    let archived = cli(p, &["archive", &pin, "4102444800", "1"], &Value::Null, true);
    assert_eq!(archived["status"], "archived");
    assert_eq!(read(), clean);
}

#[test]
fn withdrawn_guidance_never_reappears_as_a_current_obligation() {
    let root = temp_dir("withdrawal");
    let p = &root.0;
    init_private_repo(p);
    cli(
        p,
        &["remember"],
        &json!({"text":"private canary","time":1,"labels":["project:dock","commitment"]}),
        true,
    );
    let pin = git(p, &["rev-parse", "main"]);
    let change = cli(
        p,
        &["capture"],
        &json!({"version":2,"base":pin,"branch":"withdraw",
        "auto_fetch":false,"auto_merge":false,"auto_push":false,
        "bitemporal":{"1":{"status":{"state":"withdrawn","withdrawn_at":2}}}}),
        true,
    );
    git(
        p,
        &["merge", "--ff-only", change["commit"].as_str().unwrap()],
    );
    let view = cli(
        p,
        &["continuity"],
        &json!({"project":"dock","as_of":3,"include_text":true}),
        true,
    );
    assert_eq!(view["items"], json!([]));
    assert!(!view.to_string().contains("canary"));
}

#[cfg(unix)]
#[test]
fn streaming_capture_acknowledges_local_git_before_private_receive() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("stream-capture");
    let repo = root.0.join("writer");
    fs::create_dir(&repo).unwrap();
    init_private_repo(&repo);
    let bare = root.0.join("private.git");
    git(&root.0, &["clone", "--bare", "writer", "private.git"]);
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let hook = bare.join("hooks/pre-receive");
    // A real receive cannot finish until this test has read the local receipt.
    // Bound the wait so a buffering regression fails instead of hanging.
    fs::write(
        &hook,
        "#!/bin/sh\nset -eu\ni=0\nwhile [ ! -f permit ]; do\n  i=$((i+1))\n  [ $i -lt 300 ] || exit 1\n  sleep 0.1\ndone\n",
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
    let args = ["capture", "--stream"];
    let request = common::upgrade_write_fixture(
        &args,
        &json!({
            "version":2, "base":base, "branch":"stream", "auto_merge":true,
            "auto_push":true, "auto_fetch":true, "sources":{"1":"source"},
            "times":{"1":"2026-12-20"}, "labels":{"1":"fixture"},
            "nodes":[{"id":1,"payload":"Durable before receive.","source":1,"time":1,
                "metadata":{"importance":2},
                "context":{"provenance":"test","labels":[1],"edges":[]}}]
        }),
    );
    // With sync disabled there is one event and a durable pending ref. Reuse
    // the same request below to check retry after the first process exits.
    let mut local_only = request.clone();
    local_only["auto_merge"] = json!(false);
    let saved = cli(&repo, &args, &local_only, true);
    assert_eq!(saved["event"], "local");
    assert_eq!(
        git(&repo, &["rev-parse", "refs/heads/memoria/stream"]),
        saved["capture"]["commit"]
    );
    let mut child = fixture_command(&repo, env!("CARGO_BIN_EXE_memoria"), &args)
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &request).unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let local: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(local["event"], "local");
    let receipt = &local["capture"];
    assert_eq!(receipt["status"], "pending");
    assert_eq!(receipt["commit"], saved["capture"]["commit"]);
    assert!(receipt.get("sync").is_none());
    assert_eq!(git(&bare, &["rev-parse", "main"]), base);
    let oid = receipt["commit"].as_str().unwrap();
    assert_eq!(git(&repo, &["rev-parse", &format!("{oid}^")]), base);
    let blob = git(&repo, &["rev-parse", &format!("{oid}:note-data/1")]);
    fs::write(bare.join("permit"), "").unwrap();
    let synced: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    assert_eq!(synced["event"], "sync");
    assert_eq!(synced["sync"]["remote_verified"], true);
    assert_eq!(git(&bare, &["rev-parse", "main:note-data/1"]), blob);
    assert!(lines.next().is_none());
    assert!(child.wait().unwrap().success());

    // Stale requests must never emit a local receipt.
    let failed = fixture_command(&repo, env!("CARGO_BIN_EXE_memoria"), &args)
        .args(["--input", &request.to_string()])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
}
