//! Black-box integration tests covering:
//! - Standalone CLI contract (`--version`, `--help`, `--store`, `MEMORIA_STORE`, `init`)
//! - Agent-run setup, remember (with auto-chunking + idempotent retry), offline recall,
//!   revise (supersession lineage), provenance (recorded vs inferred), recover-store
//! - Single-note append verifier (`verify-append`) positive and negative controls
//! - Automated documentation integrity gate (`docs/docs.json` + `docs/*.md`)

use super::common;

use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "memoria-blackbox-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn memoria_bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn run_memoria(args: &[&str], stdin_json: Option<&str>, env_extra: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = Command::new(memoria_bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_extra {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn memoria");
    if let Some(body) = stdin_json {
        let upgraded = common::upgrade_write_fixture_str(args, body);
        child.stdin.as_mut().unwrap().write_all(upgraded.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn standalone_cli_version_help_init_and_store_selection() {
    let (ok, stdout, stderr) = run_memoria(&["--version"], None, &[]);
    assert!(ok, "version failed: {stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["name"], "memoria");
    assert_eq!(v["crate_name"], "memoria-ai");
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["decapod_required_for_core"], false);

    let (ok, stdout, _) = run_memoria(&["--help"], None, &[]);
    assert!(ok);
    let h: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(h["name"], "memoria");
    assert_eq!(h["crate_name"], "memoria-ai");
    assert!(h["quickstart_commands"].as_array().unwrap().len() >= 8);

    // init preserves preexisting files in target directory
    let dir = temp_dir("init-preserve");
    fs::write(dir.join("keep.txt"), "existing user file").unwrap();
    let (ok, stdout, stderr) = run_memoria(&["init", dir.to_str().unwrap()], None, &[]);
    assert!(ok, "init failed: {stderr}");
    let init_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(init_v["status"], "ok");
    assert_eq!(init_v["preserved_existing_files"], true);
    assert_eq!(init_v["privacy"], "local_only");
    assert_eq!(fs::read_to_string(dir.join("keep.txt")).unwrap(), "existing user file");

    // --store flag and MEMORIA_STORE env both work from outside the store directory
    let (ok, stdout, stderr) = run_memoria(&["--store", dir.to_str().unwrap(), "setup"], None, &[]);
    assert!(ok, "setup via --store failed: {stderr}");
    let setup_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(setup_v["status"], "ok");
    assert_eq!(setup_v["privacy"], "local_only");

    let (ok, stdout, stderr) = run_memoria(&["setup"], None, &[("MEMORIA_STORE", dir.to_str().unwrap())]);
    assert!(ok, "setup via MEMORIA_STORE failed: {stderr}");
    let env_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(env_v["status"], "ok");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn end_to_end_remember_idempotent_retry_cross_clone_recall_revise_provenance_and_recover() {
    let store = temp_dir("e2e-store");
    let (ok, _, stderr) = run_memoria(&["init", store.to_str().unwrap()], None, &[]);
    assert!(ok, "init failed: {stderr}");

    // 1. Remember a comic with long text (>240 bytes) to exercise automatic chunking.
    let long_body = "A classic joke about SQL injection where a parent names their child Robert'); DROP TABLE Students;-- so that unsanitized school database queries wipe out the entire student table, reminding engineers everywhere to always sanitize and parameterize database inputs cleanly.";
    assert!(long_body.len() > 240);
    let payload = serde_json::json!({
        "title": "xkcd #327: Exploits of a Mom",
        "text": long_body,
        "source": "xkcd #327",
        "url": "https://xkcd.com/327/",
        "labels": ["xkcd", "comic", "security"],
        "time": 1766000000u64,
        "sync": true
    })
    .to_string();

    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(&payload),
        &[],
    );
    assert!(ok, "remember failed: {stderr}");
    let saved: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(saved["status"], "ok");
    assert_eq!(saved["durability_state"], "local");
    assert!(saved["chunks"].as_u64().unwrap() >= 2, "expected automatic multi-chunk split");
    let first_node_id = saved["node_ids"][0].as_u64().unwrap();

    // 2. Idempotent retry with identical payload must not duplicate notes.
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(&payload),
        &[],
    );
    assert!(ok, "idempotent retry failed: {stderr}");
    let retry_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(retry_v["deduplicated"], true);
    assert_eq!(retry_v["node_ids"][0].as_u64().unwrap(), first_node_id);

    // 3. Independent recall from a brand-new clone (no shared cache, chat, or network).
    let fresh_clone = temp_dir("e2e-fresh-clone");
    let _ = fs::remove_dir_all(&fresh_clone);
    run_git(
        store.parent().unwrap(),
        &["clone", store.to_str().unwrap(), fresh_clone.to_str().unwrap()],
    );
    let (ok, stdout, stderr) = run_memoria(
        &["--store", fresh_clone.to_str().unwrap(), "recall", "comic", "students", "database"],
        None,
        &[("MEMORIA_AUTO_FETCH", "false")],
    );
    assert!(ok, "fresh recall failed: {stderr}");
    let recalled: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(recalled["status"], "ok");
    assert_eq!(recalled["snapshot"], "cached_unverified");
    assert_eq!(recalled["offline"], true);
    let matches = recalled["matches"].as_array().unwrap();
    assert!(!matches.is_empty());
    assert!(matches[0]["provenance"].as_str().unwrap().contains("xkcd.com/327"));

    // 4. Abstain honestly on unrelated query.
    let (ok, stdout, _) = run_memoria(
        &["--store", fresh_clone.to_str().unwrap(), "recall", "quantum", "espresso", "submarine"],
        None,
        &[],
    );
    assert!(ok);
    let abs: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(abs["status"], "abstained");

    // 5. Provenance ("Where did I see that?" / "Why did I save it?"): inferred must be false.
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "provenance", &first_node_id.to_string()],
        None,
        &[],
    );
    assert!(ok, "provenance failed: {stderr}");
    let prov: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(prov["status"], "ok");
    assert_eq!(prov["inferred"], false);
    assert_eq!(prov["recorded_reason_present"], true);
    assert_eq!(prov["recorded_provenance"], "https://xkcd.com/327/");

    // 6. Revise ("Actually that changed"): supersedes original note while preserving lineage.
    let rev_req = serde_json::json!({
        "target_id": first_node_id,
        "new_text": "Use prepared statements and query builders across all SQL endpoints.",
        "reason": "updated team policy",
        "labels": ["security", "policy"],
        "sync": true
    })
    .to_string();
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "revise"],
        Some(&rev_req),
        &[],
    );
    assert!(ok, "revise failed: {stderr}");
    let rev_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rev_v["status"], "ok");
    assert_eq!(rev_v["superseded_node_id"].as_u64().unwrap(), first_node_id);
    assert_eq!(rev_v["lineage_preserved"], true);

    // 7. Recover-store after deleting disposable caches.
    let _ = fs::remove_dir_all(store.join(".git/memoria"));
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "recover-store"],
        None,
        &[],
    );
    assert!(ok, "recover-store failed: {stderr}");
    let rec_v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rec_v["status"], "ok");
    assert_eq!(rec_v["verified_in_isolation"], true);
    assert_eq!(rec_v["history_preserved"], true);
    assert!(rec_v["recoverable_nodes"].as_u64().unwrap() >= 3);

    // 8. Refuse writing to a clone pointing at public DecapodLabs/memoria.
    run_git(&store, &["remote", "add", "origin", "https://github.com/DecapodLabs/memoria.git"]);
    let (ok, _, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"text":"private secret note","sync":false}"#),
        &[],
    );
    assert!(!ok, "must refuse writing when origin is public DecapodLabs/memoria");
    assert!(stderr.contains("DecapodLabs/memoria"));

    let _ = fs::remove_dir_all(&store);
    let _ = fs::remove_dir_all(&fresh_clone);
}

#[test]
fn verify_single_append_positive_and_negative_controls() {
    let store = temp_dir("verify-append");
    let (ok, _, stderr) = run_memoria(&["init", store.to_str().unwrap()], None, &[]);
    assert!(ok, "init failed: {stderr}");

    // Seed note 1 so base already has note-data/graph + note-data/1
    let (ok, _, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"text":"Seed note one","labels":["seed"],"sync":true}"#),
        &[],
    );
    assert!(ok, "seed remember failed: {stderr}");
    let base_sha = run_git(&store, &["rev-parse", "HEAD"]);

    // Append exactly one new note (short <= 240 bytes -> 1 datagram)
    let (ok, _, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"text":"Single routine note append for fast verification","labels":["daily"],"sync":true}"#),
        &[],
    );
    assert!(ok, "single append remember failed: {stderr}");
    let cand_sha = run_git(&store, &["rev-parse", "HEAD"]);

    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "verify-append", &base_sha, &cand_sha],
        None,
        &[],
    );
    assert!(ok, "verify-append failed: {stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["classification"], "single_note_append");
    assert_eq!(v["auto_merge_eligible"], true);
    assert_eq!(v["preexisting_unchanged"], true);
    assert_eq!(v["records_decoded"], 1);
    assert_eq!(v["pii_free"], true);
    assert!(!stdout.contains("Single routine note append"), "diagnostics must never leak note text");

    // Negative control: mixed non-data file change must route to full_ci_required
    fs::write(store.join("README.md"), "mixed code edit").unwrap();
    run_git(&store, &["add", "README.md"]);
    run_git(&store, &["commit", "-m", "mixed non-data edit"]);
    let mixed_sha = run_git(&store, &["rev-parse", "HEAD"]);

    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "verify-append", &cand_sha, &mixed_sha],
        None,
        &[],
    );
    assert!(ok, "verify-append mixed check failed: {stderr}");
    let mv: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(mv["classification"], "full_ci_required");
    assert_eq!(mv["auto_merge_eligible"], false);

    let _ = fs::remove_dir_all(&store);
}

#[test]
fn docs_manifest_and_claims_gate() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let docs_dir = repo_root.join("docs");
    let manifest_raw = fs::read_to_string(docs_dir.join("docs.json")).expect("read docs/docs.json");
    let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse docs/docs.json");

    let sections = manifest["sections"].as_array().expect("sections array");
    let mut page_count = 0usize;
    for section in sections {
        for page in section["pages"].as_array().expect("pages array") {
            let file = page["file"].as_str().expect("page file");
            let full = docs_dir.join(file);
            assert!(full.is_file(), "missing doc file declared in docs/docs.json: {file}");
            let body = fs::read_to_string(&full).unwrap();
            assert!(
                !body.contains(".decapod/managed/specs"),
                "user-facing doc {file} must never link to .decapod/managed/specs"
            );
            assert!(
                !body.contains("DecapodLabs/memoria/issues/"),
                "user-facing doc {file} must not contain internal GitHub issue narration"
            );
            page_count += 1;
        }
    }
    assert!(page_count >= 10, "expected full product doc set, found {page_count}");

    // Regression guard: README.md must preserve both Install Memoria and the verified Support Memoria donation link.
    let readme = fs::read_to_string(repo_root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains("https://github.com/new?template_owner=DecapodLabs&amp;template_name=memoria&amp;visibility=private"),
        "README.md must preserve the private Install Memoria template link"
    );
    assert!(
        readme.contains("https://buy.stripe.com/9B65kD9ws16ogDxb7483C00"),
        "README.md must preserve the verified Support Memoria donation link"
    );
    assert!(
        readme.contains("Support Memoria"),
        "README.md must preserve visible Support Memoria call to action"
    );

    // Regression guard: Cargo package name is memoria-ai while preserving memoria binary and library names.
    let cargo_toml = fs::read_to_string(repo_root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        cargo_toml.contains("name = \"memoria-ai\""),
        "Cargo.toml must use memoria-ai as the package name"
    );
    assert!(
        !cargo_toml.contains("decapod-memoria"),
        "Cargo.toml must not retain superseded decapod-memoria package name"
    );
}

#[test]
fn issue_163_explicit_sync_setting_authoritative_in_remember_and_revise_with_bare_remote() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let work = temp_dir("issue-163-sync-false");
    let bare = work.join("origin.git");
    let store = work.join("store");
    let git_log = work.join("git-invocations.log");
    let git_shim = work.join("git-shim.sh");

    // 1. Create a disposable filesystem-only bare remote and a local store pointing at it.
    run_git(&work, &["init", "--bare", "--initial-branch=main", bare.to_str().unwrap()]);
    let (ok, _, stderr) = run_memoria(&["init", store.to_str().unwrap()], None, &[]);
    assert!(ok, "init failed: {stderr}");
    run_git(&store, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&store, &["push", "-u", "origin", "main"]);

    // Seed note 1 on both local HEAD and bare origin so `revise` has an existing target.
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"text":"Original baseline note for issue 163","labels":["issue163"],"sync":true}"#),
        &[],
    );
    assert!(ok, "seed remember failed: {stderr}");
    let seed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(seed["durability_state"], "durable");
    assert_eq!(seed["remote_verified"], true);
    let target_id = seed["node_ids"][0].as_u64().unwrap();
    let baseline_head = run_git(&store, &["rev-parse", "HEAD"]);
    assert_eq!(
        run_git(&bare, &["rev-parse", "refs/heads/main"]),
        baseline_head
    );

    // 2. Enable automatic fetch, merge, and push across git config, memoria.json, AND env vars.
    run_git(&store, &["config", "memoria.autoFetch", "true"]);
    run_git(&store, &["config", "memoria.autoMerge", "true"]);
    run_git(&store, &["config", "memoria.autoPush", "true"]);
    fs::write(
        store.join("memoria.json"),
        r#"{"auto_fetch":true,"auto_merge":true,"auto_push":true,"remote":"origin"}"#,
    )
    .unwrap();

    // Create a git wrapper to count exact `fetch` and `push` calls under MEMORIA_GIT_BIN.
    let real_git = Command::new("which")
        .arg("git")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/bin/git".to_string());
    fs::write(
        &git_shim,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexec \"{}\" \"$@\"\n",
            git_log.display(),
            real_git
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&git_shim).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&git_shim, perms).unwrap();
    }

    let auto_env = [
        ("MEMORIA_AUTO_FETCH", "true"),
        ("MEMORIA_AUTO_MERGE", "true"),
        ("MEMORIA_AUTO_PUSH", "true"),
        ("MEMORIA_GIT_BIN", git_shim.to_str().unwrap()),
    ];

    let count_git_ops = |op: &str| -> usize {
        fs::read_to_string(&git_log)
            .unwrap_or_default()
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .find(|tok| !tok.starts_with('-'))
                    == Some(op)
            })
            .count()
    };

    // 3. `remember` with explicit `sync: false` MUST NOT fetch, integrate, or push.
    let _ = fs::remove_file(&git_log);
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"title":"Pending remember","text":"Must stay pending when sync is false","labels":["pending163"],"sync":false}"#),
        &auto_env,
    );
    assert!(ok, "remember sync=false failed: {stderr}");
    let rem_off: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rem_off["status"], "ok");
    assert_eq!(rem_off["durability_state"], "pending");
    assert_eq!(rem_off["remote_verified"], false);
    assert!(rem_off["sync"].is_null(), "outer sync must be null: {rem_off}");
    assert!(
        rem_off["capture"].get("sync").is_none(),
        "capture must not include a nested sync result when sync=false: {rem_off}"
    );
    assert_eq!(rem_off["capture"]["status"], "pending");
    assert_eq!(rem_off["head"], baseline_head, "HEAD must not advance");
    assert_eq!(run_git(&store, &["rev-parse", "HEAD"]), baseline_head);
    assert_eq!(
        run_git(&bare, &["rev-parse", "refs/heads/main"]),
        baseline_head,
        "bare origin must not advance when sync=false"
    );
    assert_eq!(count_git_ops("fetch"), 0, "zero git fetch when sync=false");
    assert_eq!(count_git_ops("push"), 0, "zero git push when sync=false");

    // Verify pending capture is readable on its pending branch/commit.
    let rem_pending_ref = rem_off["capture"]["branch"].as_str().unwrap();
    let rem_pending_sha = rem_off["capture"]["commit"].as_str().unwrap();
    assert_eq!(rem_off["pending_commit"], rem_pending_sha);
    assert_eq!(run_git(&store, &["rev-parse", rem_pending_ref]), rem_pending_sha);
    let (ok, recall_out, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "recall"],
        Some(&serde_json::json!({"query": "Must stay pending", "revision": rem_pending_sha}).to_string()),
        &[],
    );
    assert!(ok, "reading pending remember commit failed: {stderr}");
    let recalled_pending: Value = serde_json::from_str(&recall_out).unwrap();
    assert_eq!(recalled_pending["status"], "ok");
    assert!(
        recalled_pending["matches"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Must stay pending")
    );

    // Explicitly sync the pending remember branch so subsequent steps start from a clean HEAD.
    let (ok, sync_out, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "sync"],
        Some("{}"),
        &auto_env,
    );
    assert!(ok, "explicit sync after remember sync=false failed: {stderr}");
    let sync_v: Value = serde_json::from_str(&sync_out).unwrap();
    assert_eq!(sync_v["remote_verified"], true);
    let after_rem_head = run_git(&store, &["rev-parse", "HEAD"]);
    assert_ne!(after_rem_head, baseline_head);
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), after_rem_head);

    // 4. `revise` with explicit `sync: false` MUST ALSO honor opt-out (zero fetch/merge/push).
    let _ = fs::remove_file(&git_log);
    let rev_off_req = serde_json::json!({
        "target_id": target_id,
        "new_text": "Pending revision text under sync false",
        "reason": "testing explicit sync=false on revise",
        "labels": ["pending-rev163"],
        "sync": false
    })
    .to_string();
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "revise"],
        Some(&rev_off_req),
        &auto_env,
    );
    assert!(ok, "revise sync=false failed: {stderr}");
    let rev_off: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rev_off["status"], "ok");
    assert_eq!(rev_off["durability_state"], "pending");
    assert_eq!(rev_off["remote_verified"], false);
    assert!(rev_off["sync"].is_null());
    assert_eq!(rev_off["head"], after_rem_head);
    assert_eq!(rev_off["result"]["durability_state"], "pending");
    assert_eq!(rev_off["result"]["remote_verified"], false);
    assert!(rev_off["result"]["sync"].is_null());
    assert!(
        rev_off["result"]["capture"].get("sync").is_none(),
        "revise capture must not run nested sync when sync=false: {rev_off}"
    );
    assert_eq!(run_git(&store, &["rev-parse", "HEAD"]), after_rem_head);
    assert_eq!(
        run_git(&bare, &["rev-parse", "refs/heads/main"]),
        after_rem_head,
        "bare origin must not advance on revise sync=false"
    );
    assert_eq!(count_git_ops("fetch"), 0, "zero git fetch on revise sync=false");
    assert_eq!(count_git_ops("push"), 0, "zero git push on revise sync=false");

    let rev_pending_ref = rev_off["result"]["capture"]["branch"].as_str().unwrap();
    let rev_pending_sha = rev_off["result"]["capture"]["commit"].as_str().unwrap();
    assert_eq!(run_git(&store, &["rev-parse", rev_pending_ref]), rev_pending_sha);
    let (ok, recall_rev_out, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "recall"],
        Some(&serde_json::json!({"query": "Pending revision text", "revision": rev_pending_sha}).to_string()),
        &[],
    );
    assert!(ok, "reading pending revise commit failed: {stderr}");
    let recalled_rev_pending: Value = serde_json::from_str(&recall_rev_out).unwrap();
    assert_eq!(recalled_rev_pending["status"], "ok");

    // Explicitly sync the pending revise branch so Step 5 tests a clean single-pass `sync: true`.
    let (ok, sync_out2, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "sync"],
        Some("{}"),
        &auto_env,
    );
    assert!(ok, "explicit sync after revise sync=false failed: {stderr}");
    let sync_v2: Value = serde_json::from_str(&sync_out2).unwrap();
    assert_eq!(sync_v2["remote_verified"], true);
    let after_rev_head = run_git(&store, &["rev-parse", "HEAD"]);
    assert_ne!(after_rev_head, after_rem_head);
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), after_rev_head);

    // 5. `remember` with explicit `sync: true` MUST run ONLY ONE sync pass (no nested capture.sync).
    let _ = fs::remove_file(&git_log);
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "remember"],
        Some(r#"{"title":"Single sync remember","text":"Exactly one sync pass when sync is true","labels":["sync163"],"sync":true}"#),
        &auto_env,
    );
    assert!(ok, "remember sync=true failed: {stderr}");
    let rem_on: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rem_on["status"], "ok");
    assert_eq!(rem_on["durability_state"], "durable");
    assert_eq!(rem_on["remote_verified"], true);
    assert!(
        rem_on["capture"].get("sync").is_none(),
        "capture must not execute a duplicate nested sync when sync=true: {rem_on}"
    );
    assert_eq!(rem_on["sync"]["sync_state"], "remotely_integrated");
    assert_eq!(rem_on["sync"]["remote_verified"], true);
    let drained = rem_on["sync"]["drained"].as_array().unwrap();
    assert!(
        drained.iter().any(|v| v.as_str() == Some(rem_on["capture"]["branch"].as_str().unwrap())),
        "single outer sync pass must drain the newly captured branch: {rem_on}"
    );
    let synced_head = run_git(&store, &["rev-parse", "HEAD"]);
    assert_ne!(synced_head, after_rev_head);
    assert_eq!(rem_on["head"], synced_head);
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), synced_head);
    assert_eq!(count_git_ops("fetch"), 1, "exactly one git fetch on remember sync=true");
    assert_eq!(count_git_ops("push"), 1, "exactly one git push on remember sync=true");

    // 6. `revise` with explicit `sync: true` MUST ALSO run ONLY ONE sync pass.
    let _ = fs::remove_file(&git_log);
    let rev_on_req = serde_json::json!({
        "target_id": target_id,
        "new_text": "Durable revision with single sync pass",
        "reason": "testing single sync pass on revise",
        "labels": ["sync-rev163"],
        "sync": true
    })
    .to_string();
    let (ok, stdout, stderr) = run_memoria(
        &["--store", store.to_str().unwrap(), "revise"],
        Some(&rev_on_req),
        &auto_env,
    );
    assert!(ok, "revise sync=true failed: {stderr}");
    let rev_on: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rev_on["status"], "ok");
    assert_eq!(rev_on["durability_state"], "durable");
    assert_eq!(rev_on["remote_verified"], true);
    assert_eq!(rev_on["result"]["durability_state"], "durable");
    assert!(
        rev_on["result"]["capture"].get("sync").is_none(),
        "revise capture must not execute a duplicate nested sync when sync=true: {rev_on}"
    );
    let final_head = run_git(&store, &["rev-parse", "HEAD"]);
    assert_ne!(final_head, synced_head);
    assert_eq!(rev_on["head"], final_head);
    assert_eq!(run_git(&bare, &["rev-parse", "refs/heads/main"]), final_head);
    assert_eq!(count_git_ops("fetch"), 1, "exactly one git fetch on revise sync=true");
    assert_eq!(count_git_ops("push"), 1, "exactly one git push on revise sync=true");

    let _ = fs::remove_dir_all(&work);
}
