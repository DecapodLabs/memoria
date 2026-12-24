//! Deterministic regression tests for #219 (`memoria get REV ID` format-aware
//! lookup across `v2_flat`, Glacier `memoria.scale.v1`, redacted, absent, and
//! corrupt/unsupported formats) and #220 (non-blocking `--input`/`--file`,
//! `<subcommand> --help`, and backward-compatible piped stdin).

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "memoria-219-220-{prefix}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.name", "Test219"]);
    git(dir, &["config", "user.email", "test219@example.invalid"]);
    std::fs::write(dir.join("README.md"), "# test\n").unwrap();
    git(dir, &["add", "README.md"]);
    git(dir, &["commit", "-qm", "init"]);
}

fn run_cli(dir: &Path, args: &[&str], stdin_json: Option<&str>) -> (bool, String, String) {
    let mut cmd = Command::new(bin());
    cmd.current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn memoria");
    if let Some(body) = stdin_json {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn cls_internal() -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": "unknown",
            "priority": "unknown",
            "relation_weight": "unknown",
            "relation_depth": "unknown",
            "source_value": "unknown",
            "confidence": "unknown",
            "durability": "unknown",
            "sensitivity": "internal",
            "node_kind": "unknown",
            "source_kind": "unknown",
            "knowledge_kind": "unknown",
            "temporal_kind": "unknown",
            "derivation_kind": "unknown",
            "maintenance_state": "unknown"
        }
    })
}

#[test]
fn issue_219_get_supports_v2_flat_glacier_redacted_absent_and_corrupt_fail_closed() {
    let tmp = TempDir::new("get-formats");
    let repo = &tmp.0;
    init_repo(repo);

    // 1. Empty initial commit (no note-data tree yet) returns v2_flat found=false cleanly.
    let (ok_empty, out_empty, err_empty) = run_cli(repo, &["get", "main", "1"], None);
    assert!(ok_empty, "empty repo get failed: {err_empty}");
    let v_empty: Value = serde_json::from_str(&out_empty).unwrap();
    assert_eq!(v_empty["storage_format"], "v2_flat");
    assert_eq!(v_empty["found"], false);
    assert_eq!(v_empty["id"], 1);

    // 2. Capture 2 notes in ordinary v2_flat format via `memoria remember`.
    let req1 = json!({
        "text": "Project Quartz production fallback port is 48312.",
        "source": "omnigent:codex-writer",
        "time": 100,
        "labels": ["project:quartz", "env:prod"],
        "classification": cls_internal()
    })
    .to_string();
    let (ok_r1, out_r1, err_r1) = run_cli(repo, &["remember"], Some(&req1));
    assert!(ok_r1, "remember 1 failed: {err_r1}");
    let r1: Value = serde_json::from_str(&out_r1).unwrap();
    let id1 = r1["node_ids"][0].as_u64().unwrap();
    assert_eq!(id1, 1);

    let req2 = json!({
        "text": "Sensitive secret canary REDACT_ME_219.",
        "source": "alice",
        "time": 101,
        "labels": ["project:quartz"],
        "classification": cls_internal()
    })
    .to_string();
    let (ok_r2, _, err_r2) = run_cli(repo, &["remember"], Some(&req2));
    assert!(ok_r2, "remember 2 failed: {err_r2}");

    // 3. `memoria get main 1` MUST succeed on v2_flat with full node payload & metadata!
    let (ok_g1, out_g1, err_g1) = run_cli(repo, &["get", "main", "1"], None);
    assert!(ok_g1, "v2_flat get 1 failed: {err_g1}");
    let g1: Value = serde_json::from_str(&out_g1).unwrap();
    assert_eq!(g1["storage_format"], "v2_flat");
    assert_eq!(g1["storage_tier"], "v2_flat");
    assert_eq!(g1["found"], true);
    assert_eq!(g1["redacted"], false);
    assert_eq!(g1["node"]["id"], 1);
    assert_eq!(
        g1["node"]["payload"],
        "Project Quartz production fallback port is 48312."
    );
    assert_eq!(g1["node"]["source"], "omnigent:codex-writer");
    assert_eq!(g1["node"]["metadata"]["sensitivity"], 1);
    assert_eq!(g1["node"]["metadata"]["importance"], "unknown");
    let labels = g1["node"]["labels"].as_array().unwrap();
    assert!(labels.iter().any(|l| l == "project:quartz"));
    assert!(labels.iter().any(|l| l == "env:prod"));

    // Absent ID on v2_flat returns found=false with storage_format=v2_flat.
    let (ok_miss, out_miss, _) = run_cli(repo, &["get", "main", "999"], None);
    assert!(ok_miss);
    let g_miss: Value = serde_json::from_str(&out_miss).unwrap();
    assert_eq!(g_miss["storage_format"], "v2_flat");
    assert_eq!(g_miss["found"], false);
    assert_eq!(g_miss["id"], 999);

    // 4. Redact node 2 on v2_flat and verify `get` reports redacted tombstone without leaking canary!
    let (ok_red, out_red, err_red) = run_cli(repo, &["redact", "main", "2", "red-2"], None);
    assert!(ok_red, "redact failed: {err_red}");
    let red_commit = serde_json::from_str::<Value>(&out_red).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    git(repo, &["update-ref", "refs/heads/main", &red_commit]);

    let (ok_g2, out_g2, err_g2) = run_cli(repo, &["get", "main", "2"], None);
    assert!(ok_g2, "get redacted failed: {err_g2}");
    assert!(!out_g2.contains("REDACT_ME_219"));
    let g2: Value = serde_json::from_str(&out_g2).unwrap();
    assert_eq!(g2["storage_format"], "v2_flat");
    assert_eq!(g2["found"], true);
    assert_eq!(g2["redacted"], true);
    assert_eq!(g2["node"]["payload"], "[REDACTED]");

    // 5. Migrate to Glacier (`memoria.scale.v1`) and verify `get` transparently dispatches to Glacier!
    let (ok_mig, out_mig, err_mig) = run_cli(repo, &["migrate-glacier", "main", "ice-219"], None);
    assert!(ok_mig, "migrate-glacier failed: {err_mig}");
    let glacier_commit = serde_json::from_str::<Value>(&out_mig).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let (ok_gg1, out_gg1, err_gg1) = run_cli(repo, &["get", &glacier_commit, "1"], None);
    assert!(ok_gg1, "glacier get 1 failed: {err_gg1}");
    let gg1: Value = serde_json::from_str(&out_gg1).unwrap();
    assert_eq!(gg1["storage_format"], "memoria.scale.v1");
    assert_eq!(gg1["found"], true);
    assert_eq!(
        gg1["node"]["payload"],
        "Project Quartz production fallback port is 48312."
    );
    assert!(gg1["io_stats"].is_object());

    let (ok_gg2, out_gg2, _) = run_cli(repo, &["get", &glacier_commit, "2"], None);
    assert!(ok_gg2);
    assert!(!out_gg2.contains("REDACT_ME_219"));
    let gg2: Value = serde_json::from_str(&out_gg2).unwrap();
    assert_eq!(gg2["storage_format"], "memoria.scale.v1");
    assert_eq!(gg2["redacted"], true);

    // 6. Corrupt v2_flat datagram MUST fail closed (never silently return found=false).
    let corrupt_dir = TempDir::new("corrupt-219");
    init_repo(&corrupt_dir.0);
    std::fs::create_dir_all(corrupt_dir.0.join("note-data")).unwrap();
    std::fs::write(
        corrupt_dir.0.join("note-data/graph"),
        r#"{"sources":{},"times":{},"labels":{},"postings":{},"nodes":{},"attention":{},"aliases":{},"attachments":{},"bitemporal":{}}"#,
    )
    .unwrap();
    std::fs::write(corrupt_dir.0.join("note-data/7"), b"not-a-valid-datagram").unwrap();
    git(&corrupt_dir.0, &["add", "note-data"]);
    git(&corrupt_dir.0, &["commit", "-qm", "corrupt datagram"]);
    let (ok_corrupt, _, err_corrupt) = run_cli(&corrupt_dir.0, &["get", "main", "7"], None);
    assert!(!ok_corrupt, "corrupt datagram must fail closed");
    assert!(
        err_corrupt.contains("CORRUPT_DATAGRAM"),
        "expected CORRUPT_DATAGRAM error, got: {err_corrupt}"
    );
}

#[test]
fn issue_220_subcommand_help_and_inline_or_file_input_sources() {
    let tmp = TempDir::new("cli-220");
    let repo = &tmp.0;
    init_repo(repo);

    // 1. `<subcommand> --help`, `<subcommand> -h`, and `help <subcommand>` return structured JSON
    //    without mutating Git state (even outside a Memoria repo!).
    let before_head = git(repo, &["rev-parse", "HEAD"]);
    for args in [
        vec!["remember", "--help"],
        vec!["remember", "-h"],
        vec!["help", "remember"],
        vec!["revise", "--help"],
        vec!["get", "--help"],
        vec!["rank", "--help"],
    ] {
        let (ok, out, err) = run_cli(repo, &args, None);
        assert!(ok, "{args:?} failed: {err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["command"].as_str().is_some());
        assert!(v["usage"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(v["minimal_example"].is_object());
    }
    assert_eq!(
        git(repo, &["rev-parse", "HEAD"]),
        before_head,
        "help commands must never mutate Git state"
    );

    // 2. `--input '<JSON>'` works for `remember` and `revise` without reading stdin!
    let inline_rem = json!({
        "text": "Inline input note: berth 7 code 4419.",
        "source": "agent-inline",
        "time": 10,
        "labels": ["project:harbor"],
        "classification": cls_internal()
    })
    .to_string();
    let (ok_in, out_in, err_in) = run_cli(repo, &["remember", "--input", &inline_rem], None);
    assert!(ok_in, "remember --input failed: {err_in}");
    let rem_v: Value = serde_json::from_str(&out_in).unwrap();
    assert_eq!(rem_v["node_ids"][0], 1);

    // 3. `--file <PATH>` works for `revise` without reading stdin!
    let req_file = repo.join(".revise-req.json");
    let file_rev = json!({
        "target_id": 1,
        "new_text": "File input revision: berth 7 code 9305.",
        "reason": "audit update",
        "classification": cls_internal()
    })
    .to_string();
    std::fs::write(&req_file, &file_rev).unwrap();
    let req_file_s = req_file.to_string_lossy().to_string();
    let (ok_fl, out_fl, err_fl) = run_cli(repo, &["revise", "--file", &req_file_s], None);
    assert!(ok_fl, "revise --file failed: {err_fl}");
    let rev_v: Value = serde_json::from_str(&out_fl).unwrap();
    assert_eq!(rev_v["status"], "ok");
    let _ = std::fs::remove_file(&req_file);

    // 4. `get main 2` confirms the revised note via format-aware v2_flat `get`.
    let (ok_g, out_g, err_g) = run_cli(repo, &["get", "main", "2"], None);
    assert!(ok_g, "get revised note failed: {err_g}");
    let gv: Value = serde_json::from_str(&out_g).unwrap();
    assert_eq!(gv["storage_format"], "v2_flat");
    assert_eq!(gv["found"], true);
    assert_eq!(
        gv["node"]["payload"],
        "File input revision: berth 7 code 9305. (revised: audit update)"
    );

    // 5. `verify-classification --file <PATH>` preserves its existing contract.
    let cls_file = repo.join(".cls.json");
    std::fs::write(&cls_file, cls_internal().to_string()).unwrap();
    let cls_file_s = cls_file.to_string_lossy().to_string();
    let (ok_vc, out_vc, err_vc) =
        run_cli(repo, &["verify-classification", "--file", &cls_file_s], None);
    assert!(ok_vc, "verify-classification --file failed: {err_vc}");
    let vc: Value = serde_json::from_str(&out_vc).unwrap();
    assert_eq!(vc["contract"], "memoria.classification.v2");
    let _ = std::fs::remove_file(&cls_file);
}
