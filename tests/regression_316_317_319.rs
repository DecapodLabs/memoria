//! Regression tests for:
//! - #316: Glacier v1 recall & rank must suppress withdrawn notes consistently with evidence
//! - #317: Ordinary `remember` must populate `known_at` and `bitemporal_recall` must never
//!         infer prior knowledge from missing `known_at`
//! - #319: Ordinary Git sync must preflight checkout, report incomplete checkouts and pending-ref
//!         cleanup failures, repair safe incomplete checkouts on equal-tip retry, preserve
//!         unrelated local edits/locks, and support bare/detached/two-writer stores.

mod common;

use memoria_core::{
    bitemporal::{
        BitemporalRecallRequest, BitemporalRecord, TemporalEnvelope, TemporalPoint,
    },
    engine::MemoriaEngine,
    store::{Capture, Context, Input},
    VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-reg-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git_cmd(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output()
        .unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, args);
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn cli_raw(store: &Path, args: &[&str], stdin_json: Option<&Value>) -> (bool, Value) {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut cmd = Command::new(bin);
    cmd.arg("--store")
        .arg(store)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(body) = stdin_json {
        let mut stdin = child.stdin.take().unwrap();
        let payload = common::upgrade_write_fixture(args, body);
        stdin
            .write_all(serde_json::to_string(&payload).unwrap().as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed = serde_json::from_str(&stdout)
        .or_else(|_| serde_json::from_str(&stderr))
        .unwrap_or_else(|_| json!({"raw_stdout": stdout, "raw_stderr": stderr}));
    (out.status.success(), parsed)
}

fn cli(store: &Path, args: &[&str], stdin_json: Option<&Value>) -> Value {
    let (ok, val) = cli_raw(store, args, stdin_json);
    assert!(ok, "memoria {:?} failed: {}", args, val);
    val
}

fn init_local_store(dir: &Path) {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let out = Command::new(bin)
        .args(["init", dir.to_str().unwrap(), "--local-only"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "memoria init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    git(dir, &["config", "user.name", "Fixture"]);
    git(dir, &["config", "user.email", "fixture@example.invalid"]);
}

fn fact_classification() -> Value {
    common::explicit_classification_from_obj(None)
}

fn remember_note(store: &Path, text: &str, source: &str, time: Option<u64>, sync: bool) -> Value {
    let mut body = json!({
        "text": text,
        "source": source,
        "classification": fact_classification(),
        "sync": sync
    });
    if let Some(t) = time {
        body["time"] = json!(t);
    }
    cli(store, &["remember"], Some(&body))
}

fn mcp_call(store: &Path, tool: &str, arguments: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut child = Command::new(bin)
        .args(["--store", store.to_str().unwrap(), "mcp", "serve"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let reqs = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":arguments}})
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(reqs.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains("\"id\":2"))
        .unwrap_or_else(|| panic!("missing tool response in mcp output: {stdout}"));
    let env: Value = serde_json::from_str(line).unwrap();
    let text = env["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing text content: {env}"));
    serde_json::from_str(text).unwrap()
}

#[test]
fn issue_316_glacier_v1_withdrawn_note_suppressed_in_rank_recall_and_mcp() {
    let root = temp_dir("316");
    let store = root.join("notes");
    init_local_store(&store);

    // 1. Capture Hall A + an unaffected neighbor (control against blanket empty results).
    let a = remember_note(
        &store,
        "Print workshop zqworkshopx is in Hall A",
        "schedule-a",
        Some(100),
        true,
    );
    let id_a = a["node_ids"][0].as_u64().unwrap() as u32;
    let rev_before = a["head"].as_str().unwrap().to_owned();

    let nbr = remember_note(
        &store,
        "Keynote reception zqneighborx is in Atrium West",
        "schedule-nbr",
        Some(110),
        true,
    );
    let id_nbr = nbr["node_ids"][0].as_u64().unwrap() as u32;

    // Positive control before withdrawal.
    let rec_before = cli(
        &store,
        &["recall"],
        Some(&json!({"revision": rev_before, "query": "zqworkshopx"})),
    );
    assert_eq!(rec_before["status"], "ok");
    assert_eq!(rec_before["matches"][0]["node_id"], id_a);
    assert_eq!(rec_before["matches"][0]["applicability"], "current");

    // 2. Withdraw Hall A.
    let w = cli(
        &store,
        &["withdraw"],
        Some(&json!({"target_id": id_a, "reason": "schedule revoked", "time": 200, "sync": true})),
    );
    let rev_withdrawn = w["head"].as_str().unwrap().to_owned();

    let flat_rank = cli(
        &store,
        &["rank"],
        Some(&json!({"revision": rev_withdrawn, "query": "zqworkshopx"})),
    );
    assert!(flat_rank["hits"].as_array().unwrap().is_empty());
    let flat_recall = cli(
        &store,
        &["recall"],
        Some(&json!({"revision": rev_withdrawn, "query": "zqworkshopx"})),
    );
    assert_eq!(flat_recall["status"], "abstained");

    // 3. Migrate to Glacier v1 and fast-forward HEAD to the migrated commit.
    let mig = cli(&store, &["migrate-glacier", &rev_withdrawn, "hall-pilot"], None);
    let rev_glacier = mig["commit"].as_str().unwrap().to_owned();
    git(&store, &["merge", "--ff-only", "--quiet", &rev_glacier]);
    assert_eq!(git(&store, &["rev-parse", "HEAD"]), rev_glacier);

    // 4. Verify pinned, unpinned, and MCP reads all suppress withdrawn Hall A in Glacier v1.
    for (label, req) in [
        ("pinned", json!({"revision": rev_glacier, "query": "zqworkshopx"})),
        ("default", json!({"query": "zqworkshopx"})),
    ] {
        let rank_req = if label == "pinned" {
            req.clone()
        } else {
            json!({"revision": "HEAD", "query": "zqworkshopx"})
        };
        let ranked = cli(&store, &["rank"], Some(&rank_req));
        let hit_ids: Vec<u64> = ranked["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["id"].as_u64())
            .collect();
        assert!(
            !hit_ids.contains(&(id_a as u64)),
            "{label} Glacier rank leaked withdrawn node {id_a}: {ranked}"
        );

        let rec = cli(&store, &["recall"], Some(&req));
        assert_eq!(rec["status"], "abstained", "{label} Glacier recall: {rec}");
        assert!(rec["matches"].as_array().unwrap().is_empty());
    }

    let mcp_rec = mcp_call(&store, "memoria_recall", json!({"query": "zqworkshopx"}));
    assert_eq!(mcp_rec["status"], "abstained", "MCP Glacier recall: {mcp_rec}");

    // Unaffected neighbor MUST remain current in Glacier v1 (prevents blanket empty pass).
    let nbr_rec = cli(&store, &["recall"], Some(&json!({"query": "zqneighborx"})));
    assert_eq!(nbr_rec["status"], "ok", "neighbor lost in Glacier: {nbr_rec}");
    assert_eq!(nbr_rec["matches"][0]["node_id"], id_nbr);
    assert_eq!(nbr_rec["matches"][0]["applicability"], "current");

    // Authorized historical lookup at pre-withdrawal revision still returns Hall A.
    let hist = cli(
        &store,
        &["recall"],
        Some(&json!({"revision": rev_before, "query": "zqworkshopx"})),
    );
    assert_eq!(hist["status"], "ok");
    assert_eq!(hist["matches"][0]["node_id"], id_a);

    // 5. Add a confirmed replacement Hall B in Glacier v1: only Hall B may be current (even at limit 1).
    let b = remember_note(
        &store,
        "Print workshop zqworkshopx is in Hall B",
        "schedule-b",
        Some(300),
        true,
    );
    let id_b = b["node_ids"][0].as_u64().unwrap() as u32;
    let rec_b = cli(
        &store,
        &["recall"],
        Some(&json!({"query": "zqworkshopx", "limit": 1})),
    );
    assert_eq!(rec_b["status"], "ok", "replacement recall: {rec_b}");
    let current_ids: Vec<u64> = rec_b["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["applicability"] == "current")
        .filter_map(|m| m["node_id"].as_u64())
        .collect();
    assert_eq!(current_ids, vec![id_b as u64]);
    assert_eq!(rec_b["matches"][0]["source"], "schedule-b");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn issue_317_bitemporal_known_at_populated_and_missing_known_at_excluded() {
    let root = temp_dir("317");
    let store = root.join("notes");
    init_local_store(&store);

    // Observed t=100: Schedule A accepted.
    let a = remember_note(
        &store,
        "Print workshop zqworkshopx is in Hall A",
        "schedule-a",
        Some(100),
        true,
    );
    let id_a = a["node_ids"][0].as_u64().unwrap() as u32;

    // Observed t=200: Schedule A withdrawn.
    let w = cli(
        &store,
        &["withdraw"],
        Some(&json!({"target_id": id_a, "reason": "program withdrawn", "time": 200, "sync": true})),
    );
    let rev_withdrawn = w["head"].as_str().unwrap().to_owned();

    // Observed t=300: Schedule B accepted via ordinary `remember`.
    let b = remember_note(
        &store,
        "Print workshop zqworkshopx is in Hall B",
        "schedule-b",
        Some(300),
        true,
    );
    let id_b = b["node_ids"][0].as_u64().unwrap() as u32;
    let rev_later = b["head"].as_str().unwrap().to_owned();

    // Also add a backdated-source note (valid_from=50, known_at=300) and a legacy note with NO known_at.
    let engine = MemoriaEngine::open(&store).unwrap();
    let mut bt_map = BTreeMap::new();
    bt_map.insert(
        9001,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(50)),
                known_at: Some(TemporalPoint::exact(300)),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let mut cap_sources = BTreeMap::new();
    cap_sources.insert(901, "backdated-src".to_owned());
    let mut cap_times = BTreeMap::new();
    cap_times.insert(901, "50".to_owned());
    let cap_out = engine
        .capture(Capture {
            version: VERSION,
            base: rev_later.clone(),
            branch: "backdated-and-legacy".into(),
            sources: cap_sources,
            times: cap_times,
            labels: BTreeMap::new(),
            rename_labels: BTreeMap::new(),
            attention: BTreeMap::new(),
            attachments: BTreeMap::new(),
            bitemporal: bt_map,
            auxiliary: BTreeMap::new(),
            nodes: vec![
                Input {
                    id: 9001,
                    payload: "Backdated workshop zqworkshopx notice Hall C".into(),
                    source: 901,
                    time: 901,
                    metadata: BTreeMap::new(),
                    classification: Some(fact_classification()),
                    context: Context {
                        provenance: "import".into(),
                        labels: BTreeSet::new(),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 9002,
                    payload: "Legacy undated workshop zqworkshopx notice Hall Z".into(),
                    source: 901,
                    time: 901,
                    metadata: BTreeMap::new(),
                    classification: Some(fact_classification()),
                    context: Context {
                        provenance: "legacy".into(),
                        labels: BTreeSet::new(),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev_all = cap_out["commit"].as_str().unwrap().to_owned();

    // 1. At cutoff=150 (before withdrawal): Hall A is returned; Hall B, backdated 9001, legacy 9002 excluded.
    let at_150 = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: rev_all.clone(),
            query: Some("zqworkshopx".into()),
            historical_authorized: true,
            as_of_known: Some(150),
            ..Default::default()
        })
        .unwrap();
    let ids_150: Vec<u64> = at_150["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["node_id"].as_u64())
        .collect();
    assert_eq!(ids_150, vec![id_a as u64], "at_150: {at_150}");
    assert!(at_150["exclusions"]["excluded_late_evidence"]
        .as_array()
        .unwrap()
        .contains(&json!(id_b)));
    assert!(at_150["exclusions"]["excluded_late_evidence"]
        .as_array()
        .unwrap()
        .contains(&json!(9001)));
    assert!(at_150["exclusions"]["excluded_unknown_known_time"]
        .as_array()
        .unwrap()
        .contains(&json!(9002)));

    // 2. At cutoff=250 (between withdrawal and replacement): BOTH withdrawn & later revisions return empty!
    for rev in [&rev_withdrawn, &rev_later, &rev_all] {
        let at_250 = engine
            .bitemporal_recall(&BitemporalRecallRequest {
                revision: rev.clone(),
                query: Some("zqworkshopx".into()),
                historical_authorized: true,
                as_of_known: Some(250),
                ..Default::default()
            })
            .unwrap();
        assert!(
            at_250["items"].as_array().unwrap().is_empty(),
            "cutoff 250 leaked at rev {rev}: {at_250}"
        );
    }

    // 3. At cutoff=350: Hall B and backdated 9001 are known; legacy 9002 remains conservatively excluded.
    let at_350 = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: rev_all.clone(),
            query: Some("zqworkshopx".into()),
            historical_authorized: true,
            as_of_known: Some(350),
            ..Default::default()
        })
        .unwrap();
    let ids_350: BTreeSet<u64> = at_350["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["node_id"].as_u64())
        .collect();
    assert!(ids_350.contains(&(id_b as u64)), "at_350 missing B: {at_350}");
    assert!(ids_350.contains(&9001), "at_350 missing 9001: {at_350}");
    assert!(!ids_350.contains(&9002), "at_350 leaked legacy 9002: {at_350}");

    // 4. Ordinary `remember` without explicit `time` still populates `known_at`.
    let untimed = remember_note(
        &store,
        "Untimed workshop zquntimedx is in Hall D",
        "schedule-d",
        None,
        true,
    );
    let untimed_id = untimed["node_ids"][0].as_u64().unwrap() as u32;
    let untimed_rev = untimed["head"].as_str().unwrap().to_owned();
    let past_cutoff = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: untimed_rev,
            query: Some("zquntimedx".into()),
            historical_authorized: true,
            as_of_known: Some(1_000_000),
            ..Default::default()
        })
        .unwrap();
    assert!(
        past_cutoff["items"].as_array().unwrap().is_empty(),
        "untimed remember leaked into past cutoff: {past_cutoff}"
    );
    assert!(past_cutoff["exclusions"]["excluded_late_evidence"]
        .as_array()
        .unwrap()
        .contains(&json!(untimed_id)));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn issue_319_ordinary_git_sync_preflight_repair_local_edits_bare_detached_and_cleanup() {
    let root = temp_dir("319");
    let remote = root.join("remote.git");
    let store_a = root.join("store-a");
    let store_b = root.join("store-b");
    let bare_c = root.join("store-c-bare.git");

    fs::create_dir_all(&remote).unwrap();
    git(&remote, &["init", "-q", "--bare", "-b", "main"]);
    init_local_store(&store_a);
    git(&store_a, &["remote", "add", "origin", remote.to_str().unwrap()]);
    git(&store_a, &["push", "-q", "-u", "origin", "main"]);
    git(&root, &["clone", "-q", remote.to_str().unwrap(), store_b.to_str().unwrap()]);
    git(&store_b, &["config", "user.name", "Fixture"]);
    git(&store_b, &["config", "user.email", "fixture@example.invalid"]);
    git(&root, &["clone", "-q", "--bare", remote.to_str().unwrap(), bare_c.to_str().unwrap()]);
    git(&bare_c, &["config", "user.name", "Fixture"]);
    git(&bare_c, &["config", "user.email", "fixture@example.invalid"]);

    // 1. Writer A publishes note 1 -> B syncs cleanly.
    remember_note(&store_a, "Sync note alpha-319", "writer-a", Some(100), true);
    let sync_b1 = cli(&store_b, &["sync"], None);
    assert_eq!(sync_b1["sync_state"], "remotely_integrated");
    assert_eq!(sync_b1["accepted_locally"], true);
    assert_eq!(sync_b1["materialized_locally"], true);
    assert_eq!(sync_b1["published_remotely"], true);
    assert_eq!(sync_b1["cleanup_complete"], true);
    let rev1 = git(&store_b, &["rev-parse", "HEAD"]);
    let tree1 = git(&store_b, &["write-tree"]);

    // Place unrelated staged, unstaged, and untracked edits in store B: MUST be preserved!
    fs::write(store_b.join("README.md"), "staged-user-edit\n").unwrap();
    git(&store_b, &["add", "README.md"]);
    fs::write(store_b.join("local-notes.txt"), "unstaged-user-edit\n").unwrap();
    git(&store_b, &["add", "local-notes.txt"]);
    fs::write(store_b.join("local-notes.txt"), "unstaged-user-edit-v2\n").unwrap();
    fs::write(store_b.join("scratch.untracked"), "keep-me\n").unwrap();

    // 2. Writer A publishes note 2 -> hold `.git/index.lock` on B before sync.
    remember_note(&store_a, "Sync note beta-319", "writer-a", Some(200), true);
    let rev2 = git(&store_a, &["rev-parse", "HEAD"]);
    let lock_path = store_b.join(".git/index.lock");
    fs::write(&lock_path, "").unwrap();

    let (ok_locked, err_locked) = cli_raw(&store_b, &["sync"], None);
    assert!(!ok_locked, "sync must not pretend success while index.lock is held: {err_locked}");
    assert!(lock_path.exists(), "sync must NEVER delete .git/index.lock");
    assert_eq!(
        git(&store_b, &["rev-parse", "HEAD"]),
        rev1,
        "preflight must refuse before advancing HEAD"
    );

    // 3. Simulate post-advance incomplete checkout (HEAD=rev2, index=rev1, worktree=rev1).
    let txn = format!("update refs/heads/main {rev2} {rev1}\n");
    let mut upd = Command::new("git")
        .current_dir(&store_b)
        .args(["update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    upd.stdin.take().unwrap().write_all(txn.as_bytes()).unwrap();
    assert!(upd.wait().unwrap().success());
    assert_eq!(git(&store_b, &["rev-parse", "HEAD"]), rev2);

    // While lock is still held, equal-tip retry reports recoverable partial status and preserves lock.
    let partial = cli(&store_b, &["sync"], None);
    assert_eq!(partial["sync_state"], "partial_checkout_pending");
    assert_eq!(partial["accepted_locally"], true);
    assert_eq!(partial["materialized_locally"], false);
    assert_eq!(partial["checkout_status"], "locked");
    assert!(partial["remaining_action"].as_str().is_some());
    assert!(lock_path.exists(), "equal-tip retry must NEVER delete .git/index.lock");

    // 4. Release lock and retry sync: repairs incomplete checkout AND preserves unrelated edits!
    fs::remove_file(&lock_path).unwrap();
    let repaired = cli(&store_b, &["sync"], None);
    assert_eq!(repaired["sync_state"], "remotely_integrated", "repaired: {repaired}");
    assert_eq!(repaired["materialized_locally"], true);
    assert_eq!(repaired["checkout_repaired"], true);
    assert_eq!(repaired["checkout_status"], "repaired");
    assert_eq!(
        git(&store_b, &["write-tree", "--prefix=note-data/"]),
        git(&store_b, &["rev-parse", "HEAD:note-data"])
    );
    assert_ne!(git(&store_b, &["write-tree"]), tree1);
    assert_eq!(fs::read_to_string(store_b.join("README.md")).unwrap(), "staged-user-edit\n");
    assert_eq!(
        fs::read_to_string(store_b.join("local-notes.txt")).unwrap(),
        "unstaged-user-edit-v2\n"
    );
    assert_eq!(fs::read_to_string(store_b.join("scratch.untracked")).unwrap(), "keep-me\n");

    // Second retry is a clean no-op with unchanged history.
    let retry2 = cli(&store_b, &["sync"], None);
    assert_eq!(retry2["sync_state"], "remotely_integrated");
    assert_eq!(retry2["checkout_repaired"], false);
    assert_eq!(retry2["checkout_status"], "materialized");
    assert_eq!(git(&store_b, &["rev-parse", "HEAD"]), rev2);

    // Current and pinned recall on B both see note 2.
    let rec_b = cli(&store_b, &["recall"], Some(&json!({"query": "beta-319"})));
    assert_eq!(rec_b["status"], "ok");

    // 5. Conflicting unstaged edit inside `note-data/` is preserved (never overwritten).
    let graph_path = store_b.join("note-data/graph");
    let orig_graph = fs::read(&graph_path).unwrap();
    fs::write(&graph_path, b"user-corrupted-draft").unwrap();
    let dirty_sync = cli(&store_b, &["sync"], None);
    assert_eq!(dirty_sync["sync_state"], "partial_checkout_pending");
    assert_eq!(dirty_sync["materialized_locally"], false);
    assert_eq!(dirty_sync["checkout_status"], "dirty_worktree_preserved");
    assert_eq!(fs::read(&graph_path).unwrap(), b"user-corrupted-draft");
    fs::write(&graph_path, &orig_graph).unwrap();

    // 6. Bare store sync has no checkout obligation.
    let bare_sync = cli(&bare_c, &["sync"], None);
    assert_eq!(bare_sync["sync_state"], "remotely_integrated");
    assert_eq!(bare_sync["accepted_locally"], true);
    assert_eq!(bare_sync["materialized_locally"], false);
    assert_eq!(bare_sync["checkout_status"], "bare_repository");
    assert_eq!(git(&bare_c, &["rev-parse", "HEAD"]), rev2);

    // 7. Detached HEAD fails closed.
    let detached = root.join("store-detached");
    git(&root, &["clone", "-q", remote.to_str().unwrap(), detached.to_str().unwrap()]);
    git(&detached, &["checkout", "--quiet", "--detach", "HEAD"]);
    let (ok_det, err_det) = cli_raw(&detached, &["sync"], None);
    assert!(!ok_det, "detached HEAD must fail closed: {err_det}");

    // 8. Pending-ref cleanup failure remains visible and retryable.
    let _pend = remember_note(&store_a, "Pending cleanup note gamma-319", "writer-a", Some(300), false);
    let pend_ref_rel = git(&store_a, &["for-each-ref", "--format=%(refname)", "refs/heads/memoria/"]);
    assert!(!pend_ref_rel.is_empty(), "expected pending ref under refs/heads/memoria/");
    let pend_lock = store_a.join(".git").join(format!("{pend_ref_rel}.lock"));
    fs::create_dir_all(pend_lock.parent().unwrap()).unwrap();
    fs::write(&pend_lock, "").unwrap();

    let sync_fail_clean = cli(&store_a, &["sync"], None);
    assert_eq!(sync_fail_clean["accepted_locally"], true);
    assert_eq!(sync_fail_clean["cleanup_complete"], false);
    assert!(
        !sync_fail_clean["cleanup_failures"].as_array().unwrap().is_empty(),
        "expected visible cleanup failure: {sync_fail_clean}"
    );
    assert!(sync_fail_clean["remaining_action"].as_str().is_some());

    fs::remove_file(&pend_lock).unwrap();
    let sync_retry_clean = cli(&store_a, &["sync"], None);
    assert_eq!(sync_retry_clean["cleanup_complete"], true);
    assert!(sync_retry_clean["cleanup_failures"].as_array().unwrap().is_empty());

    // 9. Divergent two-writer reconciliation (concurrent disjoint commits on A and B).
    let _ = cli(&store_b, &["sync"], None);
    let common_base = git(&store_a, &["rev-parse", "HEAD"]);
    assert_eq!(common_base, git(&store_b, &["rev-parse", "HEAD"]));
    let cap_disjoint = |store: &Path, id: u32, payload: &str, src: &str, ts: &str| {
        let eng = MemoriaEngine::open(store).unwrap();
        let mut sources = BTreeMap::new();
        sources.insert(id, src.to_owned());
        let mut times = BTreeMap::new();
        times.insert(id, ts.to_owned());
        let out = eng
            .capture(Capture {
                version: VERSION,
                base: common_base.clone(),
                branch: format!("divergent-{id}"),
                sources,
                times,
                labels: BTreeMap::new(),
                rename_labels: BTreeMap::new(),
                attention: BTreeMap::new(),
                attachments: BTreeMap::new(),
                bitemporal: BTreeMap::new(),
                auxiliary: BTreeMap::new(),
                nodes: vec![Input {
                    id,
                    payload: payload.to_owned(),
                    source: id,
                    time: id,
                    metadata: BTreeMap::new(),
                    classification: Some(fact_classification()),
                    context: Context {
                        provenance: src.to_owned(),
                        labels: BTreeSet::new(),
                        edges: Vec::new(),
                    },
                    replaces: false,
                }],
                archive_now: None,
                archive_age_secs: None,
                auto_fetch: Some(false),
                auto_merge: Some(false),
                auto_push: Some(false),
                remote: None,
            })
            .unwrap();
        let c = out["commit"].as_str().unwrap().to_owned();
        git(store, &["merge", "--ff-only", "--quiet", &c]);
        git(store, &["update-ref", "-d", &format!("refs/heads/memoria/divergent-{id}")]);
    };
    cap_disjoint(&store_a, 101, "Concurrent writer A delta-319", "writer-a-div", "400");
    cap_disjoint(&store_b, 201, "Concurrent writer B epsilon-319", "writer-b-div", "410");
    let sa = cli(&store_a, &["sync"], None);
    let sb = cli(&store_b, &["sync"], None);
    let sa2 = cli(&store_a, &["sync"], None);
    assert_eq!(sa["sync_state"], "remotely_integrated", "sa: {sa}");
    assert_eq!(sb["sync_state"], "remotely_integrated", "sb: {sb}");
    assert_eq!(sa2["sync_state"], "remotely_integrated", "sa2: {sa2}");
    assert_eq!(
        git(&store_a, &["rev-parse", "HEAD"]),
        git(&store_b, &["rev-parse", "HEAD"])
    );
    assert_eq!(
        cli(&store_a, &["recall"], Some(&json!({"query": "epsilon-319"})))["status"],
        "ok"
    );
    assert_eq!(
        cli(&store_b, &["recall"], Some(&json!({"query": "delta-319"})))["status"],
        "ok"
    );

    let _ = fs::remove_dir_all(&root);
}
