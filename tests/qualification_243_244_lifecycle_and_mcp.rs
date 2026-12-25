//! Independent end-to-end qualification suite for lifecycle delivery, anti-contamination
//! lineage, derived index compatibility identity, granular non-leaking retrieval completeness,
//! content-keyed per-record intake receipts, and CLI/embedded/MCP parity (#99, #122, #182,
//! #212, #243, #244).

use memoria::{
    archive::{
        build_index, inspect_index, try_indexed_rank, IndexManifest, DEFAULT_PARTITION_WINDOW_SECS,
        INDEX_PREPROCESSING_VERSION, RANK_BIN_MAGIC,
    },
    cited_retrieval::{
        load_all_cited_passages, retain_cited_content_with_retries, CitedTransport,
        ExtractionStatus, FetchStatus, IntakeReceiptStatus, IntakeRecordReceipt,
        RetainCitedRequest, RetrievalPolicy, TransportError, TransportRequest, TransportResponse,
    },
    codec::sha256_hex,
    derived_views::{
        evaluate_independent_support_lineage, SupportEvidenceNode, SupportLineageStatus,
    },
    epistemic::evaluate_node_support_lineage,
    lifecycle_delivery::{
        BoundedPrefetchCache, CaptureDenialReason, CaptureExclusionManifest,
        CaptureExclusionPolicy, DeliveryCandidate, HostIntegrationPatch, HostIntegrationSpec,
        PrefetchError, PrefetchPin, PrefetchPolicy, SessionDeliveryLedger,
    },
    reading_list::{save_reading_item, ReadingSaveRequest},
    retrieval::{
        evidence_query_v2, rank_search, EvidenceV2Request, RankRequest,
        RetrievalCompletenessStatus, SemanticMode, DEFAULT_STALE_AFTER_SECS,
    },
    store::{with_repo_root, Snapshot},
    VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "memoria-qual-243-244-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn classification_with_sensitivity(sensitivity: u8) -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "confidence": 2,
            "derivation_kind": 0,
            "durability": 3,
            "importance": 2,
            "knowledge_kind": 0,
            "maintenance_state": 0,
            "node_kind": 1,
            "priority": 1,
            "relation_depth": "unknown",
            "relation_weight": "unknown",
            "sensitivity": sensitivity,
            "source_kind": 2,
            "source_value": 2,
            "temporal_kind": 2
        }
    })
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Qual 243")
        .env("GIT_AUTHOR_EMAIL", "qual243@example.invalid")
        .env("GIT_COMMITTER_NAME", "Qual 243")
        .env("GIT_COMMITTER_EMAIL", "qual243@example.invalid")
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_cli_json(store: &Path, args: &[&str], stdin_json: Option<&Value>, expect_ok: bool) -> Value {
    let mut cmd = Command::new(bin());
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd.args(["--store", store.to_str().unwrap()])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_json.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn memoria cli");
    if let Some(payload) = stdin_json {
        if let Err(err) = write!(child.stdin.as_mut().unwrap(), "{payload}") {
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        }
    }
    let out = child.wait_with_output().expect("wait memoria cli");
    assert_eq!(
        out.status.success(),
        expect_ok,
        "memoria {:?}\nstdout={}\nstderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).to_string()
    } else {
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    serde_json::from_str(raw.trim()).unwrap_or_else(|_| json!({ "raw": raw }))
}

fn run_mcp_jsonl(store: &Path, msgs: &[String], allow_writes: bool) -> Vec<Value> {
    let mut cmd = Command::new(bin());
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd.args([
        "--store",
        store.to_str().unwrap(),
        "mcp",
        "serve",
        "--framing",
        "jsonl",
    ])
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if allow_writes {
        cmd.arg("--allow-writes");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp serve");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in msgs {
            if let Err(err) = writeln!(stdin, "{m}") {
                assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
                break;
            }
        }
    }
    let out = child.wait_with_output().expect("wait memoria mcp serve");
    assert!(
        out.status.success(),
        "mcp serve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect()
}

fn init_local_repo(dir: &Path) -> String {
    run_cli_json(dir, &["init", dir.to_str().unwrap()], None, true);
    git_ok(dir, &["config", "user.name", "Qual 243"]);
    git_ok(dir, &["config", "user.email", "qual243@example.invalid"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

// ===========================================================================
// Scenario 1 & 2: Recursive Anti-Contamination Lineage & Single-Origin Withdrawal
// ===========================================================================

#[test]
fn scenario_1_and_2_anti_contamination_echo_suppression_and_single_origin_withdrawal() {
    // Scenario 1: Primary observation + exact copy + shared origin + explicit recalled_from +
    // unlinked paraphrase + recalled-transcript re-capture by a second agent MUST collapse to 1!
    let primary_a = SupportEvidenceNode::primary(
        "rec-primary-a",
        "origin-primary-a",
        "ops-runbook:primary",
        "Amber quay fallback port is 48192 with dual signature verification.",
        1000,
    );
    let mut exact_copy = SupportEvidenceNode::secondary(
        "rec-exact-copy",
        "origin-mirror-copy",
        "mirror-feed:copy",
        "Amber quay fallback port is 48192 with dual signature verification.",
        1010,
    );
    exact_copy.is_secondary_source = false; // even without secondary flag, exact copy lacks independent primary attestation
    let mut shared_origin = SupportEvidenceNode::primary(
        "rec-shared-origin",
        "origin-primary-a",
        "ops-runbook:primary",
        "Repeated reading of amber quay fallback port 48192.",
        1020,
    );
    shared_origin.origin_lineage.push("origin-primary-a".into());
    let mut explicit_recalled = SupportEvidenceNode::secondary(
        "rec-explicit-recalled",
        "origin-agent-recall",
        "agent:session-1",
        "Noted port 48192 for amber quay.",
        1030,
    );
    explicit_recalled
        .recalled_from
        .push("origin-primary-a".into());
    let unlinked_paraphrase = SupportEvidenceNode::secondary(
        "rec-paraphrase",
        "origin-agent-paraphrase",
        "agent:beta-session",
        "Recalled from earlier chat: amber quay fallback port 48192 requires dual signatures.",
        1040,
    );
    let transcript_recapture = SupportEvidenceNode::secondary(
        "rec-transcript-recapture",
        "origin-transcript-gamma",
        "transcript:agent-gamma",
        "Port 48192 at amber quay demands dual signature verification from session replay.",
        1050,
    );

    let all_echo_records = vec![
        primary_a.clone(),
        exact_copy.clone(),
        shared_origin.clone(),
        explicit_recalled.clone(),
        unlinked_paraphrase.clone(),
        transcript_recapture.clone(),
    ];
    let report = evaluate_independent_support_lineage(&all_echo_records, &BTreeSet::new());
    assert_eq!(report.status, SupportLineageStatus::IndependentlySupported);
    assert_eq!(
        report.independent_support_count, 1,
        "copies, shared origins, paraphrases, and recalled-transcript echoes must NEVER inflate independent_support_count: {report:#?}"
    );
    assert_eq!(
        report.independent_origins,
        BTreeSet::from(["origin-primary-a".to_owned()])
    );
    assert!(
        report.collapsed_echo_count >= 2,
        "both unlinked paraphrase and transcript recapture must be flagged as echo_suspected"
    );
    for echo_id in ["rec-paraphrase", "rec-transcript-recapture"] {
        let dec = report
            .records
            .iter()
            .find(|r| r.record_id == echo_id)
            .unwrap();
        assert!(dec.echo_suspected, "expected echo_suspected for {echo_id}");
        assert!(!dec.counted_as_independent);
        assert_eq!(
            dec.echo_matched_origin.as_deref(),
            Some("origin-primary-a")
        );
    }

    // Scenario 2a: Single-provenance-path withdrawal with TWO independent origins (A & B):
    // Withdrawing origin_A drops A + all echoes of A while preserving independent origin_B (2 -> 1)!
    let primary_b = SupportEvidenceNode::primary(
        "rec-primary-b",
        "origin-primary-b",
        "field-audit:north-harbor",
        "Hardware telemetry audit measured berth 19 failover socket listening on 48192.",
        1060,
    );
    let mut dual_records = all_echo_records.clone();
    dual_records.push(primary_b);

    let before_withdraw = evaluate_independent_support_lineage(&dual_records, &BTreeSet::new());
    assert_eq!(before_withdraw.independent_support_count, 2);
    assert_eq!(
        before_withdraw.independent_origins,
        BTreeSet::from([
            "origin-primary-a".to_owned(),
            "origin-primary-b".to_owned()
        ])
    );

    let withdrawn_a = BTreeSet::from(["origin-primary-a".to_owned()]);
    let after_withdraw_a = evaluate_independent_support_lineage(&dual_records, &withdrawn_a);
    assert_eq!(
        after_withdraw_a.status,
        SupportLineageStatus::IndependentlySupported
    );
    assert_eq!(
        after_withdraw_a.independent_support_count, 1,
        "withdrawing origin_A must reduce 2 -> 1 while preserving independent origin_B"
    );
    assert_eq!(
        after_withdraw_a.independent_origins,
        BTreeSet::from(["origin-primary-b".to_owned()])
    );
    assert!(after_withdraw_a.withdrawn_record_count >= 5);

    // Scenario 2b: Withdrawing origin_A when the ONLY other supports are copies/paraphrases/echoes of A
    // MUST drop independent_support_count to 0 (`withdrawn_all_origins`)!
    let after_withdraw_only_a =
        evaluate_independent_support_lineage(&all_echo_records, &withdrawn_a);
    assert_eq!(
        after_withdraw_only_a.status,
        SupportLineageStatus::WithdrawnAllOrigins
    );
    assert_eq!(after_withdraw_only_a.independent_support_count, 0);
    assert!(after_withdraw_only_a.independent_origins.is_empty());

    // Also verify end-to-end on a real Git Snapshot via `epistemic::evaluate_node_support_lineage`!
    let tmp = TempDir::new("lineage-git");
    let base = init_local_repo(tmp.path());
    let cap = run_cli_json(
        tmp.path(),
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": base,
            "branch": "lineage-243",
            "sources": {
                "1": "ops-runbook:alpha",
                "2": "audit-sensor:beta",
                "3": "transcript:agent-two"
            },
            "times": { "1": "1766100100", "2": "1766100200", "3": "1766100300" },
            "labels": { "1": "qual243" },
            "nodes": [
                {
                    "id": 1,
                    "payload": "Amber quay fallback port is 48192 with dual signature verification.",
                    "source": 1, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "primary-alpha", "labels": [1], "edges": [] }
                },
                {
                    "id": 2,
                    "payload": "Hardware audit verified north berth failover socket on 48192.",
                    "source": 2, "time": 2,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "primary-beta", "labels": [1], "edges": [] }
                },
                {
                    "id": 3,
                    "payload": "Recalled from chat: amber quay fallback port 48192 requires dual signature verification.",
                    "source": 3, "time": 3,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "agent-replay", "labels": [1], "edges": [] }
                },
                {
                    "id": 10,
                    "payload": "Amber quay failover uses port 48192.",
                    "source": 1, "time": 3,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": {
                        "provenance": "assertion",
                        "labels": [1],
                        "edges": [
                            { "kind": "supported_by", "target": 1 },
                            { "kind": "supported_by", "target": 2 },
                            { "kind": "supported_by", "target": 3 }
                        ]
                    }
                }
            ]
        })),
        true,
    );
    let rev = cap["commit"].as_str().unwrap();
    with_repo_root(tmp.path(), || {
        let snap = Snapshot::load(rev).unwrap();
        let before = evaluate_node_support_lineage(&snap, 10, &BTreeSet::new());
        assert_eq!(before.independent_support_count, 2);
        let after = evaluate_node_support_lineage(
            &snap,
            10,
            &BTreeSet::from(["node:1".to_owned()]),
        );
        assert_eq!(after.independent_support_count, 1);
        assert_eq!(after.independent_origins, BTreeSet::from(["node:2".to_owned()]));
        assert_eq!(after.status, SupportLineageStatus::IndependentlySupported);
    });
}

// ===========================================================================
// Scenario 3: Session-Local Delivery Deduplication
// ===========================================================================

#[test]
fn scenario_3_session_local_delivery_deduplication_and_correction_resurfacing() {
    let mut ledger = SessionDeliveryLedger::new();
    let rec1_v1 = DeliveryCandidate::new(
        "note:101",
        "Primary failover timeout is configured to 30 seconds across all amber quay gateways.",
        "status:current:v1",
    );
    let rec2_v1 = DeliveryCandidate::new(
        "note:102",
        "Backup archive verification runs every Sunday at 02:00 UTC with SHA-256 digests.",
        "status:current:v1",
    );

    // 1. Initial delivery in (scope_A, epoch=1): delivers both, saves 0.
    let pass1 = ledger.filter_delivery("scope:alpha", 1, &[rec1_v1.clone(), rec2_v1.clone()]);
    assert_eq!(pass1.delivered.len(), 2);
    assert_eq!(pass1.metrics.suppressed_duplicate_count, 0);
    assert_eq!(pass1.metrics.saved_tokens, 0);
    assert!(pass1.metrics.delivered_tokens > 0);
    let initial_tokens = pass1.metrics.delivered_tokens;

    // 2. Unchanged re-query in same (scope_A, epoch=1): suppresses both and saves exact tokens!
    let pass2 = ledger.filter_delivery("scope:alpha", 1, &[rec1_v1.clone(), rec2_v1.clone()]);
    assert!(pass2.delivered.is_empty());
    assert_eq!(pass2.metrics.suppressed_duplicate_count, 2);
    assert_eq!(pass2.metrics.saved_tokens, initial_tokens);
    assert_eq!(pass2.metrics.delivered_tokens, 0);

    // 3. Material correction on rec1 (new content + corrected status) while rec2 is unchanged:
    //    rec1 MUST resurface immediately; rec2 remains suppressed!
    let rec1_corrected = DeliveryCandidate::new(
        "note:101",
        "CORRECTED: Primary failover timeout increased to 45 seconds after storm audit.",
        "status:corrected:v2",
    );
    let pass3 =
        ledger.filter_delivery("scope:alpha", 1, &[rec1_corrected.clone(), rec2_v1.clone()]);
    assert_eq!(pass3.delivered.len(), 1);
    assert_eq!(pass3.delivered[0].record_id, "note:101");
    assert_eq!(pass3.metrics.resurfaced_correction_count, 1);
    assert_eq!(pass3.resurfaced_record_ids, vec!["note:101"]);
    assert_eq!(pass3.metrics.suppressed_duplicate_count, 1);
    assert_eq!(pass3.suppressed_record_ids, vec!["note:102"]);

    // 4. Status-only transition (withdrawal/dispute) on rec2 with identical content: MUST resurface!
    let mut rec2_withdrawn = rec2_v1.clone();
    rec2_withdrawn.status_digest = "status:withdrawn".to_owned();
    let pass4 = ledger.filter_delivery("scope:alpha", 1, &[rec2_withdrawn.clone()]);
    assert_eq!(pass4.delivered.len(), 1);
    assert_eq!(pass4.metrics.resurfaced_correction_count, 1);

    // 5. Scope change (`scope:beta`, same epoch=1): NEVER suppresses across scopes!
    let pass5 =
        ledger.filter_delivery("scope:beta", 1, &[rec1_corrected.clone(), rec2_withdrawn.clone()]);
    assert_eq!(pass5.delivered.len(), 2);
    assert_eq!(pass5.metrics.suppressed_duplicate_count, 0);

    // 6. Context epoch reset (`scope:alpha`, epoch=2): NEVER suppresses after context reset!
    let pass6 =
        ledger.filter_delivery("scope:alpha", 2, &[rec1_corrected.clone(), rec2_withdrawn.clone()]);
    assert_eq!(pass6.delivered.len(), 2);
    assert_eq!(pass6.metrics.suppressed_duplicate_count, 0);

    assert!(ledger.total_metrics().saved_tokens > initial_tokens);
    assert_eq!(ledger.total_metrics().resurfaced_correction_count, 2);
}

// ===========================================================================
// Scenario 4: Optional Bounded Prefetch Cache
// ===========================================================================

#[test]
fn scenario_4_bounded_prefetch_pinning_invalidation_and_no_remote_transfer() {
    // Speculative remote transfer is rejected fail-closed at construction!
    let bad_policy = PrefetchPolicy {
        max_items: 4,
        max_bytes: 1024,
        allow_remote_transfer: true,
    };
    assert_eq!(
        BoundedPrefetchCache::new(bad_policy).unwrap_err(),
        PrefetchError::RemoteTransferForbidden
    );

    let mut cache = BoundedPrefetchCache::new(PrefetchPolicy {
        max_items: 2,
        max_bytes: 128,
        allow_remote_transfer: false,
    })
    .unwrap();

    let pin1 = PrefetchPin::new("rev-aaa", "scope-1", "query-q1", 1);
    let pin2 = PrefetchPin::new("rev-aaa", "scope-1", "query-q2", 1);
    let pin3 = PrefetchPin::new("rev-aaa", "scope-1", "query-q3", 1);

    // Speculative remote transfer flag on put is also refused fail-closed!
    assert_eq!(
        cache.put(pin1.clone(), b"local".to_vec(), true),
        Err(PrefetchError::RemoteTransferForbidden)
    );
    assert_eq!(cache.stats().remote_transfer_refusals, 1);

    // Oversized payload exceeding max_bytes is refused!
    assert!(matches!(
        cache.put(pin1.clone(), vec![b'x'; 129], false),
        Err(PrefetchError::BudgetExceeded { .. })
    ));

    // Exact pin hits!
    cache.put(pin1.clone(), b"payload-1".to_vec(), false).unwrap();
    assert_eq!(cache.get(&pin1, 1, "rev-aaa"), Some(b"payload-1".as_slice()));

    // Scope or query mismatch misses!
    let wrong_scope = PrefetchPin::new("rev-aaa", "scope-other", "query-q1", 1);
    let wrong_query = PrefetchPin::new("rev-aaa", "scope-1", "query-other", 1);
    assert_eq!(cache.get(&wrong_scope, 1, "rev-aaa"), None);
    assert_eq!(cache.get(&wrong_query, 1, "rev-aaa"), None);

    // Hard item ceiling evicts oldest cleanly!
    cache.put(pin2.clone(), b"payload-2".to_vec(), false).unwrap();
    cache.put(pin3.clone(), b"payload-3".to_vec(), false).unwrap();
    assert_eq!(cache.stats().item_count, 2);
    assert_eq!(cache.stats().evictions, 1);
    assert_eq!(cache.get(&pin1, 1, "rev-aaa"), None);
    assert_eq!(cache.get(&pin3, 1, "rev-aaa"), Some(b"payload-3".as_slice()));

    // Revision change invalidates all entries!
    assert_eq!(cache.get(&pin3, 1, "rev-bbb"), None);
    assert_eq!(cache.stats().item_count, 0);

    // Auth generation change invalidates all entries and rejects stale-generation puts!
    let pin_rev_b = PrefetchPin::new("rev-bbb", "scope-1", "query-q3", 1);
    cache
        .put(pin_rev_b.clone(), b"payload-b".to_vec(), false)
        .unwrap();
    assert_eq!(cache.get(&pin_rev_b, 2, "rev-bbb"), None);
    assert_eq!(cache.stats().item_count, 0);
    assert!(matches!(
        cache.put(pin_rev_b, b"stale".to_vec(), false),
        Err(PrefetchError::StaleAuthGeneration { .. })
    ));
}

// ===========================================================================
// Scenario 5: Fail-Closed Capture Exclusions
// ===========================================================================

#[test]
fn scenario_5_fail_closed_capture_exclusions_symlinks_worktrees_and_historical_gate() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("capture-exclusions");
    let root = tmp.path().join("workspace");
    let external_common_git = tmp.path().join("common_git_dir");
    let worktree_gitdir = external_common_git.join("worktrees").join("wt1");

    fs::create_dir_all(root.join("notes")).unwrap();
    fs::create_dir_all(root.join("secrets/nested/deep")).unwrap();
    fs::create_dir_all(root.join("private")).unwrap();
    fs::create_dir_all(root.join("public")).unwrap();
    fs::create_dir_all(root.join(".decapod/data")).unwrap();
    fs::create_dir_all(worktree_gitdir.join("memoria")).unwrap();
    fs::create_dir_all(external_common_git.join("memoria")).unwrap();

    // Simulate a real Git worktree `.git` pointer + `commondir`!
    fs::write(
        root.join(".git"),
        format!("gitdir: {}\n", worktree_gitdir.display()),
    )
    .unwrap();
    fs::write(worktree_gitdir.join("commondir"), "../..\n").unwrap();

    let allowed_file = root.join("notes/allowed.md");
    let secret_file = root.join("secrets/keys.txt");
    let nested_secret = root.join("secrets/nested/deep/token.txt");
    let env_file = root.join("notes/prod.env");
    let derived_file = root.join(".decapod/data/state.json");
    let common_memoria_file = external_common_git.join("memoria/state.json");
    fs::write(&allowed_file, "safe engineering note").unwrap();
    fs::write(&secret_file, "secret material").unwrap();
    fs::write(&nested_secret, "deep secret").unwrap();
    fs::write(&env_file, "API_KEY=redacted").unwrap();
    fs::write(&derived_file, "{}").unwrap();
    fs::write(&common_memoria_file, "{}").unwrap();

    // Symlink escape from public/ into excluded secrets/ and into worktree common git memoria/!
    let escape_link = root.join("public/benign_link.txt");
    symlink(&secret_file, &escape_link).unwrap();
    let git_escape_link = root.join("public/git_meta_link.json");
    symlink(&common_memoria_file, &git_escape_link).unwrap();
    // Broken dangling symlink!
    let broken_link = root.join("public/dangling_link.txt");
    symlink(root.join("notes/missing_target.txt"), &broken_link).unwrap();

    let policy_file = tmp.path().join("policy.json");
    fs::write(
        &policy_file,
        serde_json::to_vec_pretty(&CaptureExclusionManifest {
            deny_paths: vec!["secrets".into(), "secrets/keys.txt".into()],
            deny_globs: vec!["**/*.env".into(), "private/*.pem".into()],
            allow_historical_import: false,
        })
        .unwrap(),
    )
    .unwrap();

    let policy = CaptureExclusionPolicy::load_fail_closed(&policy_file, &root);
    assert!(policy.is_valid());

    // 1. Clean permitted file allowed for live capture, denied for unauthorized historical import.
    assert!(policy.evaluate(&allowed_file, false).is_allowed());
    assert_eq!(
        policy.evaluate(&allowed_file, true).denial_reason(),
        Some(CaptureDenialReason::HistoricalImportRequiresExplicitAuthorization)
    );

    // 2. Logical path, descendant, and glob denied.
    assert_eq!(
        policy.evaluate(&secret_file, false).denial_reason(),
        Some(CaptureDenialReason::ExcludedDescendant)
    );
    assert_eq!(
        policy.evaluate(&nested_secret, false).denial_reason(),
        Some(CaptureDenialReason::ExcludedDescendant)
    );
    assert_eq!(
        policy.evaluate(&env_file, false).denial_reason(),
        Some(CaptureDenialReason::ExcludedGlob)
    );

    // 3. Symlink escapes & broken symlinks denied fail-closed.
    assert_eq!(
        policy.evaluate(&escape_link, false).denial_reason(),
        Some(CaptureDenialReason::SymlinkEscape)
    );
    assert_eq!(
        policy.evaluate(&git_escape_link, false).denial_reason(),
        Some(CaptureDenialReason::SymlinkEscape)
    );
    assert_eq!(
        policy.evaluate(&broken_link, false).denial_reason(),
        Some(CaptureDenialReason::BrokenOrAmbiguousSymlink)
    );

    // 4. Vanished/unresolvable target denied fail-closed.
    assert_eq!(
        policy
            .evaluate(&root.join("notes/does_not_exist.md"), false)
            .denial_reason(),
        Some(CaptureDenialReason::UnresolvableOrRaceTarget)
    );

    // 5. Git worktree pointer / common-dir & derived metadata dirs denied.
    assert_eq!(
        policy.evaluate(&derived_file, false).denial_reason(),
        Some(CaptureDenialReason::GitOrDerivedMetadataPath)
    );
    assert_eq!(
        policy.evaluate(&common_memoria_file, false).denial_reason(),
        Some(CaptureDenialReason::GitOrDerivedMetadataPath)
    );

    // 6. Malformed & unreadable policy files fail closed even on clean permitted files!
    let malformed_policy_path = tmp.path().join("malformed_policy.json");
    fs::write(&malformed_policy_path, "{ not valid json").unwrap();
    let bad_policy = CaptureExclusionPolicy::load_fail_closed(&malformed_policy_path, &root);
    assert!(!bad_policy.is_valid());
    assert_eq!(
        bad_policy.evaluate(&allowed_file, false).denial_reason(),
        Some(CaptureDenialReason::MalformedOrUnreadablePolicy)
    );
    let missing_policy =
        CaptureExclusionPolicy::load_fail_closed(&tmp.path().join("nonexistent.json"), &root);
    assert_eq!(
        missing_policy.evaluate(&allowed_file, false).denial_reason(),
        Some(CaptureDenialReason::MalformedOrUnreadablePolicy)
    );

    // 7. Explicitly authorized historical import succeeds on permitted path.
    let hist_policy = CaptureExclusionPolicy::from_manifest(
        CaptureExclusionManifest {
            deny_paths: vec!["secrets".into()],
            deny_globs: vec![],
            allow_historical_import: true,
        },
        &root,
    );
    assert!(hist_policy.evaluate(&allowed_file, true).is_allowed());
}

// ===========================================================================
// Scenario 6: Atomic, Idempotent, Reversible Host Integration Patch
// ===========================================================================

#[test]
fn scenario_6_atomic_idempotent_reversible_host_config_patch_restricted_path() {
    let tmp = TempDir::new("host-patch");
    let config_path = tmp.path().join("host_settings.json");

    // Pre-existing config with unrelated settings, credentials, trust state, and sibling server!
    let initial_cfg = json!({
        "theme": "dark-high-contrast",
        "credentials": { "api_token": "tok_preserve_exact_9981" },
        "trustState": { "trustedFolders": ["/Users/example/work"] },
        "mcpServers": {
            "otherServer": {
                "command": "/usr/local/bin/other",
                "args": ["--mode", "readonly"]
            }
        }
    });
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&initial_cfg).unwrap(),
    )
    .unwrap();

    let exe_path = PathBuf::from(bin());
    assert!(exe_path.is_absolute());

    // 1. Opt-in gate enforced (opt_in = false refuses).
    let spec_no_opt_in = HostIntegrationSpec {
        opt_in: false,
        config_path: config_path.clone(),
        servers_key: "mcpServers".into(),
        entry_name: "memoria".into(),
        executable: exe_path.clone(),
        args: vec!["--store".into(), "/tmp/s".into(), "mcp".into(), "serve".into()],
        env: BTreeMap::new(),
    };
    assert!(HostIntegrationPatch::apply(&spec_no_opt_in)
        .unwrap_err()
        .contains("opt_in_required"));

    // 2. Apply under completely empty/restricted GUI PATH ("") succeeds via explicit absolute executable!
    let mut spec = spec_no_opt_in;
    spec.opt_in = true;
    let applied = HostIntegrationPatch::apply_with_path_env(&spec, Some("")).unwrap();
    assert_eq!(applied.status, "applied");
    assert!(applied.changed);
    let resolved_exe = applied.resolved_executable.as_deref().unwrap();
    assert!(
        Path::new(resolved_exe).is_absolute(),
        "registered command must be an explicit absolute path for restricted GUI PATH"
    );

    let after_apply: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(after_apply["theme"], "dark-high-contrast");
    assert_eq!(
        after_apply["credentials"]["api_token"],
        "tok_preserve_exact_9981"
    );
    assert_eq!(
        after_apply["trustState"]["trustedFolders"][0],
        "/Users/example/work"
    );
    assert_eq!(
        after_apply["mcpServers"]["otherServer"]["command"],
        "/usr/local/bin/other"
    );
    assert_eq!(after_apply["mcpServers"]["memoria"]["command"], resolved_exe);

    // 3. Re-applying identical spec is idempotent (no-op).
    let second = HostIntegrationPatch::apply_with_path_env(&spec, Some("")).unwrap();
    assert_eq!(second.status, "already_registered");
    assert!(!second.changed);

    // 4. Attempting to register identical (command, args) under a second name is refused!
    let mut dup_spec = spec.clone();
    dup_spec.entry_name = "memoria-duplicate".into();
    assert!(
        HostIntegrationPatch::apply_with_path_env(&dup_spec, Some(""))
            .unwrap_err()
            .contains("duplicate_registration")
    );

    // 5. Reverting removes ONLY "memoria" and restores exact unrelated keys/credentials/trust state!
    let reverted = HostIntegrationPatch::revert(&config_path, "mcpServers", "memoria").unwrap();
    assert_eq!(reverted.status, "reverted");
    assert!(reverted.changed);
    let after_revert: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    assert_eq!(after_revert, initial_cfg);

    // 6. Malformed existing host config fails closed without clobbering bytes!
    let bad_cfg_path = tmp.path().join("corrupt.json");
    fs::write(&bad_cfg_path, "{ invalid json").unwrap();
    let mut bad_spec = spec;
    bad_spec.config_path = bad_cfg_path.clone();
    assert!(HostIntegrationPatch::apply_with_path_env(&bad_spec, Some(""))
        .unwrap_err()
        .contains("malformed_host_config"));
    assert_eq!(fs::read_to_string(&bad_cfg_path).unwrap(), "{ invalid json");
}

// ===========================================================================
// Scenario 7 & 8: Granular Non-Leaking Retrieval Completeness + Index Identity
// ===========================================================================

#[test]
fn scenario_7_and_8_non_leaking_completeness_and_derived_index_compatibility_identity() {
    let tmp = TempDir::new("completeness-index");
    let base = init_local_repo(tmp.path());

    // Capture:
    // - Nodes 1, 2, 3: authorized public/internal notes (`sensitivity: 1`, `source: team-ops`)
    // - Node 4: restricted/denied-source canary (`sensitivity: 3`, `source: secret-vault`)
    // - Node 5: redacted authorized note (`sensitivity: 1`, payload `[REDACTED]`)
    let cap = run_cli_json(
        tmp.path(),
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": base,
            "branch": "qual-comp",
            "sources": { "1": "team-ops", "2": "secret-vault" },
            "times": { "1": "1766200100" },
            "labels": { "1": "ops", "2": "restricted" },
            "nodes": [
                {
                    "id": 1,
                    "payload": "Harbor beacon primary relay port 7101 active.",
                    "source": 1, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "ops-1", "labels": [1], "edges": [] }
                },
                {
                    "id": 2,
                    "payload": "Harbor beacon backup relay port 7102 standby.",
                    "source": 1, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "ops-2", "labels": [1], "edges": [] }
                },
                {
                    "id": 3,
                    "payload": "Harbor beacon diagnostics endpoint port 7103 healthy.",
                    "source": 1, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "ops-3", "labels": [1], "edges": [] }
                },
                {
                    "id": 4,
                    "payload": "Classified secret-vault canary_secret_9944 harbor override key.",
                    "source": 2, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(3),
                    "context": { "provenance": "vault", "labels": [2], "edges": [] }
                },
                {
                    "id": 5,
                    "payload": "[REDACTED]",
                    "source": 1, "time": 1,
                    "metadata": {}, "classification": classification_with_sensitivity(1),
                    "context": { "provenance": "ops-redacted", "labels": [1], "edges": [] }
                }
            ]
        })),
        true,
    );
    let rev = cap["commit"].as_str().unwrap().to_owned();
    git_ok(tmp.path(), &["checkout", "-B", "main", &rev]);

    with_repo_root(tmp.path(), || {
        // 7a. Exhaustive authorized absence on a clean non-withdrawn query + candidate ceiling when limit=1.
        let absent_res = rank_search(&RankRequest {
            revision: rev.clone(),
            query: "completely_unmatched_term_xyz999".into(),
            limit: 10,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec![],
            filter: None,
        })
        .unwrap();
        assert!(absent_res["hits"].as_array().unwrap().is_empty());
        assert_eq!(absent_res["completeness"]["corpus_total"], 5);
        assert_eq!(
            absent_res["completeness"]["status"],
            serde_json::to_value(RetrievalCompletenessStatus::InvalidatedEvidenceFiltered).unwrap()
        );

        let ceil_res = rank_search(&RankRequest {
            revision: rev.clone(),
            query: "harbor beacon".into(),
            limit: 1,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec![],
            filter: None,
        })
        .unwrap();
        assert_eq!(
            ceil_res["completeness"]["status"],
            serde_json::to_value(RetrievalCompletenessStatus::CandidateCeilingReached).unwrap()
        );
        assert_eq!(ceil_res["completeness"]["scope_constrained"], false);
        assert_eq!(ceil_res["completeness"]["corpus_total"], 5);

        // 7b. Scoped query with denied_sources MUST omit `corpus_total` (NEVER leak unauthorized totals!)
        //     and MUST exclude the canary completely!
        let scoped_res = rank_search(&RankRequest {
            revision: rev.clone(),
            query: "canary_secret_9944".into(),
            limit: 10,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec!["secret-vault".into()],
            filter: None,
        })
        .unwrap();
        assert_eq!(scoped_res["completeness"]["scope_constrained"], true);
        assert!(
            scoped_res["completeness"].get("corpus_total").is_none(),
            "corpus_total MUST be omitted whenever scope_constrained=true: {}",
            scoped_res["completeness"]
        );
        assert!(scoped_res["hits"].as_array().unwrap().is_empty());
        assert!(!scoped_res.to_string().contains("override key"));
        assert_eq!(
            scoped_res["completeness"]["invalidated_or_withdrawn_excluded"],
            true
        );
        assert_eq!(
            scoped_res["completeness"]["status"],
            serde_json::to_value(RetrievalCompletenessStatus::InvalidatedEvidenceFiltered).unwrap()
        );

        // 7c. evidence_query_v2 with max_sensitivity=1 omits corpus_total & detects budget truncation!
        let ev_scoped = evidence_query_v2(&EvidenceV2Request {
            revision: rev.clone(),
            query: "harbor beacon".into(),
            now: 1766200500,
            limit: 5,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            max_sensitivity: Some(1),
            max_tokens: None,
            max_bytes: Some(700), // force tight budget truncation
        })
        .unwrap();
        assert_eq!(ev_scoped["completeness"]["scope_constrained"], true);
        assert!(ev_scoped["completeness"].get("corpus_total").is_none());
        assert_eq!(
            ev_scoped["completeness"]["status"],
            serde_json::to_value(RetrievalCompletenessStatus::BudgetTruncated).unwrap()
        );

        // 8. Derived Index Compatibility Identity (#99, #182, #244):
        let idx_out = build_index(&rev, DEFAULT_PARTITION_WINDOW_SECS).unwrap();
        assert_eq!(idx_out["preprocessing_version"], INDEX_PREPROCESSING_VERSION);
        assert_eq!(idx_out["schema_version"], VERSION);
        let tree_oid = idx_out["note_data_tree"].as_str().unwrap().to_owned();
        let visible: BTreeSet<u32> = [1, 2, 3, 4, 5].into_iter().collect();
        assert_eq!(inspect_index(&rev, &visible).unwrap(), "verified");

        let idx_dir = memoria::archive::memoria_derived_dir()
            .unwrap()
            .join("index")
            .join(&tree_oid);
        let rank_bytes = fs::read(idx_dir.join("rank.bin")).unwrap();
        assert_eq!(&rank_bytes[..8], RANK_BIN_MAGIC);

        // Tamper 1: preprocessing_version mismatch in manifest.json!
        let manifest_path = idx_dir.join("manifest.json");
        let mut manifest: IndexManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest.preprocessing_version = "memoria.preprocess.v0.stale".into();
        fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();

        assert_eq!(
            inspect_index(&rev, &visible).unwrap(),
            "incompatible_index_identity"
        );
        assert!(
            try_indexed_rank(&rev, "harbor beacon", true, None, None, &[], 0, 5, 0.0, 50_000, 256, &[])
                .unwrap()
                .is_none(),
            "try_indexed_rank MUST fail closed on incompatible preprocessing_version"
        );

        // rank_search triggers deterministic reconstruction from canonical Git!
        let rebuilt_res = rank_search(&RankRequest {
            revision: rev.clone(),
            query: "harbor beacon".into(),
            limit: 5,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec![],
            filter: None,
        })
        .unwrap();
        assert_eq!(
            rebuilt_res["completeness"]["index_status"],
            "index_incompatible_rebuilt"
        );
        assert_eq!(rebuilt_res["hits"].as_array().unwrap().len(), 4);
        assert_eq!(inspect_index(&rev, &visible).unwrap(), "verified");

        // Tamper 2: model_revision / embedding_dims mismatch!
        let mut manifest2: IndexManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest2.model_revision = Some("embed-model-v9".into());
        manifest2.embedding_dims = Some(768);
        fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest2).unwrap()).unwrap();
        assert_eq!(
            inspect_index(&rev, &visible).unwrap(),
            "incompatible_index_identity"
        );
        assert!(
            try_indexed_rank(&rev, "harbor beacon", true, None, None, &[], 0, 5, 0.0, 50_000, 256, &[])
                .unwrap()
                .is_none()
        );

        // Re-verify reconstruction + Tamper 2b: legacy MEMR0001 magic in rank.bin (with valid sha256!)
        build_index(&rev, DEFAULT_PARTITION_WINDOW_SECS).unwrap();
        let mut legacy_rank = fs::read(idx_dir.join("rank.bin")).unwrap();
        legacy_rank[..8].copy_from_slice(b"MEMR0001");
        let legacy_sha = sha256_hex(&legacy_rank);
        fs::write(idx_dir.join("rank.bin"), &legacy_rank).unwrap();
        fs::write(idx_dir.join("rank.sha256"), legacy_sha.as_bytes()).unwrap();
        assert_eq!(
            inspect_index(&rev, &visible).unwrap(),
            "incompatible_index_identity"
        );
        assert!(
            try_indexed_rank(&rev, "harbor beacon", true, None, None, &[], 0, 5, 0.0, 50_000, 256, &[])
                .unwrap()
                .is_none()
        );

        // Re-verify reconstruction + Tamper 3: corrupt rank.bin sha256 triggers IndexUnavailableFallback!
        build_index(&rev, DEFAULT_PARTITION_WINDOW_SECS).unwrap();
        fs::write(idx_dir.join("rank.sha256"), "deadbeef".repeat(8)).unwrap();
        let fallback_res = rank_search(&RankRequest {
            revision: rev.clone(),
            query: "harbor beacon".into(),
            limit: 5,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec![],
            filter: None,
        })
        .unwrap();
        assert_eq!(
            fallback_res["completeness"]["status"],
            serde_json::to_value(RetrievalCompletenessStatus::IndexUnavailableFallback).unwrap()
        );
        assert_eq!(
            fallback_res["completeness"]["index_status"],
            "index_unavailable_fallback"
        );
        assert_eq!(fallback_res["hits"].as_array().unwrap().len(), 4);
    });
}

// ===========================================================================
// Scenario 9: Content-Keyed Per-Record Intake Receipts & Bounded Transient Retry
// ===========================================================================

struct ScriptedTransport {
    calls: AtomicUsize,
    responses: Mutex<Vec<Result<TransportResponse, TransportError>>>,
}

impl ScriptedTransport {
    fn new(responses: Vec<Result<TransportResponse, TransportError>>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responses: Mutex::new(responses),
        }
    }
    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CitedTransport for ScriptedTransport {
    fn fetch(&self, req: &TransportRequest) -> Result<TransportResponse, TransportError> {
        assert!(
            !req.forward_ambient_credentials,
            "ambient credentials must NEVER be forwarded"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.responses.lock().unwrap();
        if guard.is_empty() {
            Err(TransportError::Offline("script exhausted".into()))
        } else {
            guard.remove(0)
        }
    }
}

#[test]
fn scenario_9_content_keyed_intake_receipts_bounded_retry_partial_resume_and_missing_links() {
    let tmp = TempDir::new("intake-receipts");
    let base = init_local_repo(tmp.path());

    with_repo_root(tmp.path(), || {
        // Save a reading-list bookmark for a safe public URL.
        let saved = save_reading_item(&ReadingSaveRequest {
            base: base.clone(),
            branch: "reading-122".into(),
            url: "https://docs.example.org/handbook/protocol".into(),
            title: Some("Protocol Handbook".into()),
            reason: Some("Primary protocol handbook".into()),
            captured_at: "2026-12-25T10:00:00Z".into(),
            captured_at_unix: 1766656800,
            client_id: "qual-client".into(),
            entry_point: "cli".into(),
            scope: Some("engineering".into()),
            private_source: false,
            pinned_revision: Some("rev-2026-01".into()),
            sensitivity: Some(1),
        })
        .unwrap();
        let bm_id = saved["node_id"].as_u64().unwrap() as u32;
        let bm_rev = saved["commit"].as_str().unwrap().to_owned();
        git_ok(tmp.path(), &["update-ref", "refs/heads/main", &bm_rev]);

        let policy = RetrievalPolicy {
            explicit_retention_requested: true,
            ..Default::default()
        };

        // 9a. Transient failure (Offline on attempt 1) -> succeeds on attempt 2!
        let transient_transport = ScriptedTransport::new(vec![
            Err(TransportError::Offline("temporary disconnect".into())),
            Ok(TransportResponse {
                status_code: 200,
                redirect_location: None,
                content_type: "text/html".into(),
                body: b"<html><body><h1>Overview</h1><p>Segment Alpha describes quorum rules clearly.</p><p>Segment Beta defines deterministic failover recovery steps.</body>".to_vec(),
                truncated: true, // partial batch on pass 1!
                resolved_revision: Some("rev-2026-01".into()),
                elapsed_ms: 12,
            }),
        ]);
        let req1 = RetainCitedRequest {
            base: bm_rev.clone(),
            branch: "reading-122-pass1".into(),
            bookmark_node_id: bm_id,
            policy: policy.clone(),
            retrieved_at: "2026-12-25T10:01:00Z".into(),
            retrieved_at_unix: 1766656860,
            requested_revision: Some("rev-2026-01".into()),
            include_derived_summary: false,
        };
        let res1 = retain_cited_content_with_retries(&req1, &transient_transport, 2, &[]).unwrap();
        assert_eq!(transient_transport.call_count(), 2);
        assert_eq!(res1["attempts"], 2);
        assert_eq!(res1["fetch_status"], serde_json::to_value(FetchStatus::Succeeded).unwrap());
        assert_eq!(
            res1["extraction_status"],
            serde_json::to_value(ExtractionStatus::Partial).unwrap()
        );
        assert_eq!(res1["admitted_count"], 2);
        assert_eq!(res1["semantic_capture_complete"], false);
        let receipts1: Vec<IntakeRecordReceipt> =
            serde_json::from_value(res1["receipts"].clone()).unwrap();
        assert_eq!(receipts1.len(), 2);
        assert!(receipts1
            .iter()
            .all(|r| r.status == IntakeReceiptStatus::RetriedTransient && r.attempts == 2 && r.record_id.is_some()));

        let partial_commit = res1["commit"].as_str().unwrap().to_owned();
        git_ok(tmp.path(), &["update-ref", "refs/heads/main", &partial_commit]);

        // 9b. Interrupted partial batch resumes on `partial_commit` with full HTML containing
        //     already-admitted Alpha & Beta PLUS new Gamma & Delta + missing expected link!
        let resume_transport = ScriptedTransport::new(vec![Ok(TransportResponse {
            status_code: 200,
            redirect_location: None,
            content_type: "text/html".into(),
            body: b"<html><body><h1>Overview</h1><p>Segment Alpha describes quorum rules clearly.</p><p>Segment Beta defines deterministic failover recovery steps.</p><p>Segment Gamma links to <a href=\"https://docs.example.org/spec-v2\">Spec V2</a>.</p><p>Segment Delta records checksum verification obligations.</p></body></html>".to_vec(),
            truncated: false,
            resolved_revision: Some("rev-2026-01".into()),
            elapsed_ms: 15,
        })]);
        let req2 = RetainCitedRequest {
            base: partial_commit,
            branch: "reading-122-pass2".into(),
            bookmark_node_id: bm_id,
            policy: policy.clone(),
            retrieved_at: "2026-12-25T10:02:00Z".into(),
            retrieved_at_unix: 1766656920,
            requested_revision: Some("rev-2026-01".into()),
            include_derived_summary: false,
        };
        let expected_links = vec![
            "https://docs.example.org/spec-v2".to_owned(),
            "https://docs.example.org/missing-appendix".to_owned(),
        ];
        let res2 =
            retain_cited_content_with_retries(&req2, &resume_transport, 2, &expected_links).unwrap();
        assert_eq!(res2["attempts"], 1);
        assert_eq!(
            res2["extraction_status"],
            serde_json::to_value(ExtractionStatus::Complete).unwrap()
        );
        assert_eq!(
            res2["deduplicated_count"], 2,
            "already-admitted Alpha & Beta must be deduplicated cleanly"
        );
        assert_eq!(
            res2["admitted_count"], 2,
            "only new Gamma & Delta should be admitted"
        );
        assert_eq!(
            res2["missing_relationships"],
            json!(["https://docs.example.org/missing-appendix"])
        );
        assert_eq!(
            res2["semantic_capture_complete"], false,
            "must NOT claim complete semantic capture when expected relationships are missing"
        );

        let receipts2: Vec<IntakeRecordReceipt> =
            serde_json::from_value(res2["receipts"].clone()).unwrap();
        assert_eq!(
            receipts2
                .iter()
                .filter(|r| r.status == IntakeReceiptStatus::Deduplicated)
                .count(),
            2
        );
        assert_eq!(
            receipts2
                .iter()
                .filter(|r| r.status == IntakeReceiptStatus::Admitted)
                .count(),
            2
        );
        assert_eq!(
            receipts2
                .iter()
                .filter(|r| r.status == IntakeReceiptStatus::MissingExpectedLink)
                .count(),
            1
        );

        // Verify total stored passages in the final commit == 4 (zero duplicates!).
        let final_commit = res2["commit"].as_str().unwrap().to_owned();
        git_ok(tmp.path(), &["update-ref", "refs/heads/main", &final_commit]);
        let stored = load_all_cited_passages(&final_commit).unwrap();
        assert_eq!(stored.len(), 4);

        // 9c. Permanent error (Denied) MUST stop on attempt 1 — NEVER retried!
        let denied_transport = ScriptedTransport::new(vec![
            Err(TransportError::Denied("403 forbidden".into())),
            Ok(TransportResponse {
                status_code: 200,
                redirect_location: None,
                content_type: "text/plain".into(),
                body: b"should never be reached".to_vec(),
                truncated: false,
                resolved_revision: None,
                elapsed_ms: 1,
            }),
        ]);
        let mut req_denied = req1.clone();
        req_denied.base = final_commit.clone();
        req_denied.branch = "reading-perm-denied".into();
        let perm_res =
            retain_cited_content_with_retries(&req_denied, &denied_transport, 3, &[]).unwrap();
        assert_eq!(denied_transport.call_count(), 1, "permanent error must NEVER be retried");
        assert_eq!(perm_res["attempts"], 1);
        assert_eq!(perm_res["retryable"], false);
        let perm_receipts: Vec<IntakeRecordReceipt> =
            serde_json::from_value(perm_res["receipts"].clone()).unwrap();
        assert_eq!(perm_receipts[0].status, IntakeReceiptStatus::PermanentFailure);
        assert_eq!(perm_receipts[0].error_code.as_deref(), Some("denied"));
        assert_eq!(perm_receipts[0].attempts, 1);

        // 9d. Permanent errors TooLarge & Malformed stop on attempt 1 (zero retries).
        let toolarge_transport = ScriptedTransport::new(vec![Err(TransportError::TooLarge {
            observed_bytes: 2_000_000,
            limit_bytes: 512_000,
        })]);
        let mut req_toolarge = req1.clone();
        req_toolarge.base = final_commit.clone();
        req_toolarge.branch = "reading-perm-toolarge".into();
        let tl_res =
            retain_cited_content_with_retries(&req_toolarge, &toolarge_transport, 3, &[]).unwrap();
        assert_eq!(toolarge_transport.call_count(), 1);
        assert_eq!(tl_res["attempts"], 1);
        assert_eq!(tl_res["receipts"][0]["error_code"], "too_large");

        let malformed_transport = ScriptedTransport::new(vec![Ok(TransportResponse {
            status_code: 200,
            redirect_location: None,
            content_type: "application/pdf".into(),
            body: b"not-a-pdf-header".to_vec(),
            truncated: false,
            resolved_revision: None,
            elapsed_ms: 2,
        })]);
        let mut req_malformed = req1.clone();
        req_malformed.base = final_commit.clone();
        req_malformed.branch = "reading-perm-malformed".into();
        let mal_res =
            retain_cited_content_with_retries(&req_malformed, &malformed_transport, 3, &[])
                .unwrap();
        assert_eq!(malformed_transport.call_count(), 1);
        assert_eq!(mal_res["attempts"], 1);
        assert_eq!(mal_res["receipts"][0]["error_code"], "malformed");

        // 9e. Unsafe URL (localhost) blocked before transport with error_code="unsafe_url"!
        let saved_unsafe = save_reading_item(&ReadingSaveRequest {
            base: final_commit,
            branch: "reading-unsafe-save".into(),
            url: "http://127.0.0.1/internal-secret".into(),
            title: Some("Localhost".into()),
            reason: Some("Unsafe test".into()),
            captured_at: "2026-12-25T10:05:00Z".into(),
            captured_at_unix: 1766657100,
            client_id: "qual-client".into(),
            entry_point: "cli".into(),
            scope: Some("engineering".into()),
            private_source: false,
            pinned_revision: None,
            sensitivity: Some(1),
        })
        .unwrap();
        let unsafe_rev = saved_unsafe["commit"].as_str().unwrap().to_owned();
        git_ok(tmp.path(), &["update-ref", "refs/heads/main", &unsafe_rev]);
        let unsafe_req = RetainCitedRequest {
            base: unsafe_rev,
            branch: "reading-unsafe-retain".into(),
            bookmark_node_id: saved_unsafe["node_id"].as_u64().unwrap() as u32,
            policy,
            retrieved_at: "2026-12-25T10:05:01Z".into(),
            retrieved_at_unix: 1766657101,
            requested_revision: None,
            include_derived_summary: false,
        };
        let never_called_transport = ScriptedTransport::new(vec![]);
        let unsafe_res =
            retain_cited_content_with_retries(&unsafe_req, &never_called_transport, 3, &[]).unwrap();
        assert_eq!(never_called_transport.call_count(), 0);
        assert_eq!(unsafe_res["attempts"], 1);
        assert_eq!(unsafe_res["receipts"][0]["status"], "permanent_failure");
        assert_eq!(unsafe_res["receipts"][0]["error_code"], "unsafe_url");
    });
}

// ===========================================================================
// Scenario 10: CLI vs Embedded Rust vs Native MCP Parity + Strict Arg Refusal
// ===========================================================================

#[test]
fn scenario_10_cli_embedded_mcp_parity_strict_arg_refusal_timeout_and_verify_provenance() {
    let tmp = TempDir::new("parity-mcp-243");
    let origin = tmp.path().join("origin.git");
    let writer = tmp.path().join("writer");
    let cli_client = tmp.path().join("cli_client");
    let embedded_client = tmp.path().join("embedded_client");
    let mcp_client = tmp.path().join("mcp_client");

    git_ok(tmp.path(), &["init", "--bare", "-b", "main", origin.to_str().unwrap()]);
    init_local_repo(&writer);
    git_ok(&writer, &["remote", "add", "origin", origin.to_str().unwrap()]);
    git_ok(&writer, &["config", "memoria.autoMerge", "true"]);
    git_ok(&writer, &["config", "memoria.autoPush", "true"]);
    git_ok(&writer, &["push", "-u", "origin", "main"]);

    // 1. >240B overflow note with exact quote near tail!
    let long_overflow = format!(
        "North vault operational architecture preamble covering routine audits. {} Exact audit quote: canary_overflow_9821 requires quorum 3-of-5 at north vault.",
        "Telemetry verification block confirming lossless multi-chunk overflow custody. ".repeat(8)
    );
    assert!(long_overflow.len() > 650);
    let r_long = run_cli_json(
        &writer,
        &["remember"],
        Some(&json!({
            "text": long_overflow,
            "source": "arch-audit:primary",
            "labels": ["north-vault", "quorum"],
            "classification": classification_with_sensitivity(1),
            "sync": true
        })),
        true,
    );
    let long_root_id = r_long["node_ids"][0].as_u64().unwrap() as u32;

    // 2. Original timeout note + linked correction (revise)!
    let r_orig = run_cli_json(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "North vault failover heartbeat window is 30 seconds.",
            "source": "ops-runbook:v1",
            "labels": ["north-vault", "failover"],
            "classification": classification_with_sensitivity(1),
            "sync": true
        })),
        true,
    );
    let orig_id = r_orig["node_ids"][0].as_u64().unwrap() as u32;
    let rev_before_correction = git_ok(&writer, &["rev-parse", "HEAD"]);

    let r_corr = run_cli_json(
        &writer,
        &["revise"],
        Some(&json!({
            "target_id": orig_id,
            "new_text": "North vault failover heartbeat window updated to 45 seconds after storm drill.",
            "reason": "storm drill correction",
            "classification": classification_with_sensitivity(1),
            "sync": true
        })),
        true,
    );
    let corr_id = r_corr["result"]["node_ids"][0].as_u64().unwrap() as u32;

    // 3. Decoy note (similar wording, different vault + sensitivity=2 for filter test)!
    run_cli_json(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "South vault decoy facility uses 90 second heartbeat window.",
            "source": "south-decoy",
            "labels": ["south-vault"],
            "classification": classification_with_sensitivity(2),
            "sync": true
        })),
        true,
    );
    let latest_rev = git_ok(&writer, &["rev-parse", "HEAD"]);

    // Three completely independent clones (zero shared transcript!).
    git_ok(tmp.path(), &["clone", origin.to_str().unwrap(), cli_client.to_str().unwrap()]);
    git_ok(tmp.path(), &["clone", origin.to_str().unwrap(), embedded_client.to_str().unwrap()]);
    git_ok(tmp.path(), &["clone", origin.to_str().unwrap(), mcp_client.to_str().unwrap()]);

    // A. Strict runtime unknown-argument refusal (-32602 + code: "unknown_argument") on EVERY MCP tool!
    let unknown_arg_msgs = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "north vault", "bogus_opt": 1}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_provenance", "arguments": {"target": "1", "extra_field": true}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "memoria_evidence_v2", "arguments": {"query": "failover", "unexpected": "x"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "memoria_verify_provenance", "arguments": {"evidence": {}, "rogue": 2}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "memoria_status", "arguments": {"revision": "HEAD", "injected": "bad"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "memoria_scan_injection", "arguments": {"revision": "HEAD", "unknown_k": 9}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "memoria_remember", "arguments": {"text": "hi", "classification": classification_with_sensitivity(1), "sneaky": true}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "memoria_revise", "arguments": {"new_text": "hi", "sneaky_rev": 1}}}).to_string(),
        // Bounded timeout=0 structured partial-failure check!
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "canary_overflow_9821", "timeout_ms": 0}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 11, "method": "shutdown"}).to_string(),
    ];
    let guard_resps = run_mcp_jsonl(&mcp_client, &unknown_arg_msgs, false);
    for (idx, expected_key) in [
        (1usize, "bogus_opt"),
        (2, "extra_field"),
        (3, "unexpected"),
        (4, "rogue"),
        (5, "injected"),
        (6, "unknown_k"),
        (7, "sneaky"),
        (8, "sneaky_rev"),
    ] {
        assert_eq!(
            guard_resps[idx]["error"]["code"], -32602,
            "tool call #{idx} must fail with JSON-RPC -32602: {}",
            guard_resps[idx]
        );
        assert_eq!(guard_resps[idx]["error"]["data"]["code"], "unknown_argument");
        assert!(
            guard_resps[idx]["error"]["data"]["unknown_keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == expected_key),
            "missing offending key '{expected_key}' in {}",
            guard_resps[idx]
        );
    }
    let timeout_sc = &guard_resps[9]["result"]["structuredContent"];
    assert_eq!(timeout_sc["timed_out"], true);
    assert_eq!(timeout_sc["partial_failure"], true);
    assert_eq!(timeout_sc["completeness"]["status"], "partial_execution");

    // B. Same-corpus parity across Embedded Rust, CLI, and MCP:
    //    1. Exact quote in >240B overflow tail
    //    2. Paraphrase query ("heartbeat window storm drill")
    //    3. Pinned historical revision (`rev_before_correction`) vs latest revision + classification filter
    //    4. Unanswered abstention ("quantum penguin submarine")
    //    5. `memoria_evidence_v2` + `memoria_verify_provenance` roundtrip
    let t_cli = Instant::now();
    let cli_overflow = run_cli_json(&cli_client, &["recall", "canary_overflow_9821 quorum 3-of-5"], None, true);
    let cli_paraphrase = run_cli_json(&cli_client, &["recall", "heartbeat storm drill 45"], None, true);
    let cli_abstain = run_cli_json(&cli_client, &["recall", "quantum_penguin_submarine_absent"], None, true);
    let cli_ev2 = run_cli_json(
        &cli_client,
        &["evidence-v2"],
        Some(&json!({
            "revision": latest_rev,
            "query": "north vault failover heartbeat window",
            "now": 1766659000,
            "max_sensitivity": 1
        })),
        true,
    );
    let cli_elapsed_ms = t_cli.elapsed().as_millis();

    let t_emb = Instant::now();
    let (emb_overflow, emb_paraphrase, emb_abstain, emb_ev2) = with_repo_root(&embedded_client, || {
        let ov = memoria::ops::recall(memoria::ops::RecallRequest {
            query: "canary_overflow_9821 quorum 3-of-5".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        })
        .unwrap();
        let para = memoria::ops::recall(memoria::ops::RecallRequest {
            query: "heartbeat storm drill 45".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        })
        .unwrap();
        let ab = memoria::ops::recall(memoria::ops::RecallRequest {
            query: "quantum_penguin_submarine_absent".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        })
        .unwrap();
        let ev = evidence_query_v2(&EvidenceV2Request {
            revision: latest_rev.clone(),
            query: "north vault failover heartbeat window".into(),
            now: 1766659000,
            limit: 5,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            max_sensitivity: Some(1),
            max_tokens: None,
            max_bytes: None,
        })
        .unwrap();
        (ov, para, ab, ev)
    });
    let emb_elapsed_ms = t_emb.elapsed().as_millis();

    let t_mcp = Instant::now();
    let sens1_filter = json!({ "equal": { "field": "sensitivity", "value": 1 } });
    let mcp_parity_msgs = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "canary_overflow_9821 quorum 3-of-5", "timeout_ms": 10000}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "heartbeat storm drill 45"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "north vault failover heartbeat", "revision": rev_before_correction}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "vault heartbeat window", "filter": sens1_filter}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "quantum_penguin_submarine_absent"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "memoria_evidence_v2", "arguments": {"query": "north vault failover heartbeat window", "revision": latest_rev, "now": 1766659000, "max_sensitivity": 1}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 8, "method": "shutdown"}).to_string(),
    ];
    let mcp_resps = run_mcp_jsonl(&mcp_client, &mcp_parity_msgs, false);
    let mcp_elapsed_ms = t_mcp.elapsed().as_millis();

    let mcp_overflow = &mcp_resps[1]["result"]["structuredContent"];
    let mcp_paraphrase = &mcp_resps[2]["result"]["structuredContent"];
    let mcp_old_rev = &mcp_resps[3]["result"]["structuredContent"];
    let mcp_filtered = &mcp_resps[4]["result"]["structuredContent"];
    let mcp_abstain = &mcp_resps[5]["result"]["structuredContent"];
    let mcp_ev2 = &mcp_resps[6]["result"]["structuredContent"];

    // Paraphrase & correction recall parity across Embedded, CLI, and MCP!
    for (label, resp) in [
        ("cli", &cli_paraphrase),
        ("embedded", &emb_paraphrase),
        ("mcp", mcp_paraphrase),
    ] {
        assert_eq!(resp["status"], "ok", "{label} paraphrase failed: {resp}");
        assert_eq!(resp["matches"][0]["node_id"], corr_id, "{label} paraphrase node_id");
        assert!(resp["matches"][0]["text"].as_str().unwrap().contains("45 seconds"));
    }

    // Exact overflow parity across Embedded, CLI, and MCP!
    for (label, resp) in [
        ("cli", &cli_overflow),
        ("embedded", &emb_overflow),
        ("mcp", mcp_overflow),
    ] {
        assert_eq!(resp["status"], "ok", "{label} overflow failed: {resp}");
        assert_eq!(resp["matches"][0]["node_id"], long_root_id, "{label} root_id mismatch");
        assert_eq!(resp["matches"][0]["text"], long_overflow, "{label} overflow text mismatch");
        assert_eq!(resp["matches"][0]["overflow_verified"], true, "{label} overflow_verified");
        assert_eq!(resp["matches"][0]["source"], "arch-audit:primary", "{label} attribution");
        let serialized_bytes = serde_json::to_string(resp).unwrap().len();
        assert!(serialized_bytes > 650 && serialized_bytes < 16_384);
    }

    // Pinned historical revision on MCP returns pre-correction 30s note!
    assert!(mcp_old_rev["matches"][0]["text"]
        .as_str()
        .unwrap()
        .contains("30 seconds"));

    // Classification filter (sensitivity == 1) excludes sensitivity=2 decoy!
    assert!(!mcp_filtered.to_string().contains("South vault decoy"));
    assert_eq!(mcp_filtered["completeness"]["scope_constrained"], true);
    assert!(mcp_filtered["completeness"].get("corpus_total").is_none());

    // Exact abstention parity across Embedded, CLI, and MCP!
    for (label, resp) in [
        ("cli", &cli_abstain),
        ("embedded", &emb_abstain),
        ("mcp", mcp_abstain),
    ] {
        assert_eq!(resp["status"], "abstained", "{label} must abstain on absent query");
        assert!(resp["matches"].as_array().unwrap().is_empty());
    }

    // Exact evidence_v2 parity across Embedded, CLI, and MCP (superseded -> 45s correction,
    // non-leaking completeness with corpus_total omitted)!
    for (label, ev) in [("cli", &cli_ev2), ("embedded", &emb_ev2), ("mcp", mcp_ev2)] {
        assert_eq!(ev["current_disposition"], "superseded", "{label} disposition");
        let corr_fact = ev["remembered_facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["node_id"] == corr_id)
            .unwrap_or_else(|| panic!("{label} missing corrected node {corr_id}: {ev}"));
        assert!(corr_fact["payload"]
            .as_str()
            .unwrap()
            .contains("45 seconds"));
        assert!(
            ev["revision_paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["matched_obsolete_id"] == orig_id && p["current_terminal_id"] == corr_id),
            "{label} missing supersession revision path {orig_id} -> {corr_id}: {ev}"
        );
        assert_eq!(ev["completeness"]["scope_constrained"], true);
        assert!(ev["completeness"].get("corpus_total").is_none());
    }

    // Independently verify inclusion provenance via `memoria_verify_provenance` over MCP AND CLI!
    let evidence_obj = mcp_ev2["remembered_facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["node_id"] == corr_id)
        .unwrap()["evidence"]
        .clone();
    let cli_vp = run_cli_json(
        &cli_client,
        &["verify-provenance"],
        Some(&json!({
            "evidence": evidence_obj,
            "trusted_revision": latest_rev
        })),
        true,
    );
    let mcp_vp_resps = run_mcp_jsonl(
        &mcp_client,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_verify_provenance", "arguments": {
                "evidence": evidence_obj,
                "trusted_revision": latest_rev,
                "timeout_ms": 10000
            }}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 3, "method": "shutdown"}).to_string(),
        ],
        false,
    );
    let mcp_vp = &mcp_vp_resps[1]["result"]["structuredContent"];
    assert_eq!(cli_vp["status"], "verified_inclusion");
    assert_eq!(mcp_vp["status"], "verified_inclusion");
    assert_eq!(mcp_vp["node_id"], corr_id);
    assert_eq!(mcp_vp["revision"], cli_vp["revision"]);
    assert_eq!(mcp_vp["current_applicability"], "current");
    assert_eq!(mcp_vp["encoded_shape_valid"], true);
    assert_eq!(mcp_vp["timed_out"], false);
    assert_eq!(mcp_vp["partial_failure"], false);

    // Bounded latency sanity across all 3 surfaces.
    assert!(
        cli_elapsed_ms < 30_000 && emb_elapsed_ms < 30_000 && mcp_elapsed_ms < 30_000,
        "unexpectedly slow parity benchmark: cli={cli_elapsed_ms}ms emb={emb_elapsed_ms}ms mcp={mcp_elapsed_ms}ms"
    );
}
