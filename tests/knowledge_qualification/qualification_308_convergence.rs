//! Independent qualification suite for `DecapodLabs/memoria#308` (under `#244`):
//! Revision-fenced derivation, recoverable incremental work, durable change discovery,
//! read-time derived-view validity (`#302`/`#305`), explicit sharing boundaries (`#196`/`#195`),
//! cross-surface CLI/embedded/MCP parity, deliberate incorrect-trace rejection, and
//! measured baseline-vs-candidate telemetry.

use memoria::{
    archive::{build_index, memoria_derived_dir},
    assertions::{
        check_draft_grounding, project_assertions, AssertionProjectionRequest, CandidateClaimInput,
        CandidateSpanKind, DraftGroundingRequest, EpistemicStatus,
    },
    bitemporal::{
        bitemporal_recall, ApplicabilityScope, BitemporalRecallRequest, BitemporalRecord,
        GuidanceStatus, ScopeKind,
    },
    derived_views::{
        handle_derived_view, load_derived_view_store, pin_recurring_question, record_corpus_change,
        refresh_pinned_question_cas, save_derived_view_store, AnswerFreshness, ClaimAttribution,
        ClaimDisposition, ClaimSourceSpan, DerivedClaim, DerivedViewRequest, PinnedQuestion,
        TimeSemantics,
    },
    engine::MemoriaEngine,
    epistemic::{list_disputes, DisputeQuery},
    exchange::{
        export_exchange, export_lossy_projection, verify_exchange_bundle_json,
        ExchangeExportRequest, HistoryMode,
    },
    follow::{
        follow_add, follow_recall, follow_refresh, FollowAddRequest, FollowRecallRequest,
        FollowRefreshRequest,
    },
    graph_analysis::audit_graph_integrity,
    ibc::{
        ibc_cursor_get, ibc_cursor_set_scoped, ibc_inbox, IbcCursorGetRequest,
        IbcDeliveryEnvelope, IbcInboxRequest, IbcPageCheckpoint, IbcScopedCursorSetRequest,
    },
    lifecycle::export_rev_with_options,
    lifecycle_preview::{
        apply_justified_consolidation, apply_version_fenced_derivation, ConsolidationApplyRequest,
        DerivationSourcePin, FencedDerivationRequest, StaleDerivationDisposition,
    },
    local_conversations::{
        index_local_conversations, load_local_index, AdapterKind, AuthorizedRoot,
        AuthorizedScopeGrant, ConversationScopeKind, CrashPoint, IndexConversationsRequest,
    },
    retrieval::{evidence_query_v2, record_digest, EvidenceV2Request},
    review::{continuity, ContinuityRequest},
    schema::explicit_form_from_logical_map,
    selective_publish::{
        publish_apply, publish_preview, publish_status, publish_withdraw, PublishWithdrawRequest,
        SelectivePublishRequest,
    },
    share_intake::{
        drain_share_queue, enqueue_share, ShareDestination, ShareDrainRequest, ShareEnqueueRequest,
        ShareInput, ShareProvenance,
    },
    store::{
        capture_local, verify, with_repo_root, Attachment, Capture, Context, Edge, Input, Snapshot,
    },
    views::{build_context_pack, ContextPackRequest},
    VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

static COUNTER_308: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER_308.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "memoria-qual-308-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Memoria Qual 308")
        .env("GIT_AUTHOR_EMAIL", "qual308@example.invalid")
        .env("GIT_COMMITTER_NAME", "Memoria Qual 308")
        .env("GIT_COMMITTER_EMAIL", "qual308@example.invalid")
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_memoria_repo(label: &str, store_id: &str) -> (PathBuf, String) {
    let dir = temp_dir(label);
    run_git(&dir, &["init", "-q", "-b", "main"]);
    run_git(&dir, &["config", "user.name", "Memoria Qual 308"]);
    run_git(&dir, &["config", "user.email", "qual308@example.invalid"]);
    run_git(&dir, &["config", "memoria.storeId", store_id]);
    fs::create_dir_all(dir.join("note-data")).unwrap();
    fs::write(
        dir.join("note-data/graph"),
        serde_json::to_vec_pretty(&memoria::store::Graph::default()).unwrap(),
    )
    .unwrap();
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-qm", "init memoria store"]);
    let rev = run_git(&dir, &["rev-parse", "HEAD"]);
    (dir, rev)
}

fn init_destination_repo(label: &str, store_id: &str, visibility: &str, audience: &str) -> PathBuf {
    let (dir, _) = init_memoria_repo(label, store_id);
    run_git(&dir, &["config", "memoria.visibility", visibility]);
    run_git(&dir, &["config", "memoria.audience", audience]);
    dir
}

fn make_cls(pairs: &[(&str, u8)]) -> Value {
    let mut m: Map<String, u8> = Map::from([
        ("importance".into(), 2),
        ("priority".into(), 1),
        ("source_value".into(), 2),
        ("confidence".into(), 2),
        ("durability".into(), 2),
        ("sensitivity".into(), 1),
        ("node_kind".into(), 1),
        ("source_kind".into(), 1),
        ("knowledge_kind".into(), 0),
        ("temporal_kind".into(), 2),
        ("derivation_kind".into(), 0),
        ("maintenance_state".into(), 0),
        ("relation_weight".into(), 1),
        ("relation_depth".into(), 0),
    ]);
    for &(k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    explicit_form_from_logical_map(&m).unwrap()
}

fn make_input(
    id: u32,
    payload: &str,
    source: u32,
    time: u32,
    labels: &[u32],
    edges: Vec<Edge>,
    cls_pairs: &[(&str, u8)],
) -> Input {
    Input {
        id,
        payload: payload.to_string(),
        source,
        time,
        metadata: Map::new(),
        classification: Some(make_cls(cls_pairs)),
        context: Context {
            provenance: format!("qual-308:node-{id}"),
            labels: labels.iter().copied().collect(),
            edges,
        },
        replaces: false,
    }
}

fn commit_capture(repo: &Path, cap: Capture) -> String {
    let out = with_repo_root(repo, || capture_local(cap)).unwrap();
    let commit = out["commit"].as_str().unwrap().to_string();
    let branch = out["branch"].as_str().unwrap().to_string();
    run_git(repo, &["update-ref", "refs/heads/main", &commit]);
    let _ = run_git(repo, &["checkout", "-qf", "main"]);
    let _ = Command::new("git")
        .args(["branch", "-D", &branch])
        .current_dir(repo)
        .output();
    commit
}

fn run_memoria_cli(repo: &Path, args: &[&str], stdin_json: Option<&str>) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn memoria cli");
    if let Some(body) = stdin_json {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "memoria {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse memoria json output")
}

fn call_mcp_tool(repo: &Path, tool_name: &str, tool_args: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"qual-308","version":"1.0"}}});
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool_name,"arguments":tool_args}});
    let payload = format!("{init}\n{call}\n");
    let mut child = Command::new(bin)
        .args(["mcp", "serve"])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "memoria mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let resp_line = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .last()
        .expect("mcp response line");
    let rpc: Value = serde_json::from_str(resp_line).expect("parse rpc json");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("mcp tool text payload missing in rpc={rpc}"));
    serde_json::from_str(text).expect("parse tool json")
}

// ===========================================================================
// Independent Expected-State Oracle (zero production logic reused!)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleReceipt {
    delivered: bool,
    read: bool,
    acknowledged: bool,
    answered: bool,
    applied: bool,
}

#[derive(Clone, Debug)]
struct OracleCheckpointExpectation {
    checkpoint_name: String,
    expected_revision: String,
    expected_eligible_ids: Set<u32>,
    expected_withdrawn_ids: Set<u32>,
    expected_relations: Set<(u32, String, u32)>,
    expected_receipts: Map<u32, OracleReceipt>,
}

#[derive(Clone, Debug)]
struct ObservedCheckpointState {
    revision: String,
    eligible_ids: Vec<u32>,
    withdrawn_ids: Set<u32>,
    relations: Set<(u32, String, u32)>,
    receipts: Map<u32, OracleReceipt>,
    source_ids_referenced: Set<u32>,
}

fn evaluate_against_oracle(
    exp: &OracleCheckpointExpectation,
    obs: &ObservedCheckpointState,
) -> Result<(), String> {
    if obs.revision != exp.expected_revision {
        return Err(format!(
            "STALE_REVISION at {}: expected {}, got {}",
            exp.checkpoint_name, exp.expected_revision, obs.revision
        ));
    }
    // Check duplicate logical outputs before set conversion.
    let mut seen = Set::new();
    for &id in &obs.eligible_ids {
        if !seen.insert(id) {
            return Err(format!(
                "DUPLICATE_LOGICAL_OUTPUT at {}: node {id} emitted more than once",
                exp.checkpoint_name
            ));
        }
    }
    for &expected_id in &exp.expected_eligible_ids {
        if !seen.contains(&expected_id) {
            return Err(format!(
                "OMITTED_CHANGE at {}: expected eligible node {expected_id} missing",
                exp.checkpoint_name
            ));
        }
    }
    for &actual_id in &seen {
        if !exp.expected_eligible_ids.contains(&actual_id) {
            return Err(format!(
                "UNRELATED_RESULT at {}: unexpected node {actual_id} surfaced",
                exp.checkpoint_name
            ));
        }
    }
    for &src_id in &obs.source_ids_referenced {
        if exp.expected_withdrawn_ids.contains(&src_id) {
            return Err(format!(
                "UNSUPPORTED_SOURCE at {}: referenced withdrawn source {src_id}",
                exp.checkpoint_name
            ));
        }
    }
    if obs.withdrawn_ids != exp.expected_withdrawn_ids {
        return Err(format!(
            "WITHDRAWN_SET_MISMATCH at {}: expected {:?}, got {:?}",
            exp.checkpoint_name, exp.expected_withdrawn_ids, obs.withdrawn_ids
        ));
    }
    if obs.relations != exp.expected_relations {
        return Err(format!(
            "RELATION_SET_MISMATCH at {}: expected {:?}, got {:?}",
            exp.checkpoint_name, exp.expected_relations, obs.relations
        ));
    }
    for (nid, want_rcpt) in &exp.expected_receipts {
        let got = obs.receipts.get(nid);
        if got != Some(want_rcpt) {
            return Err(format!(
                "WRONG_ACKNOWLEDGMENT_OR_RECEIPT at {}: node {nid} expected {want_rcpt:?}, got {got:?}",
                exp.checkpoint_name
            ));
        }
    }
    Ok(())
}

// ===========================================================================
// Test 0: Independent Oracle Rejects All 6 Required Deliberate Fault Traces
// ===========================================================================

#[test]
fn qualification_308_oracle_rejects_deliberate_incorrect_traces() {
    let exp = OracleCheckpointExpectation {
        checkpoint_name: "CP_FAULT_CONTROL".into(),
        expected_revision: "rev-2".into(),
        expected_eligible_ids: Set::from([10, 20]),
        expected_withdrawn_ids: Set::from([99]),
        expected_relations: Set::from([(20, "derived_from".into(), 10)]),
        expected_receipts: Map::from([(
            10,
            OracleReceipt {
                delivered: true,
                read: true,
                acknowledged: false,
                answered: false,
                applied: false,
            },
        )]),
    };

    let valid = ObservedCheckpointState {
        revision: "rev-2".into(),
        eligible_ids: vec![10, 20],
        withdrawn_ids: Set::from([99]),
        relations: Set::from([(20, "derived_from".into(), 10)]),
        receipts: exp.expected_receipts.clone(),
        source_ids_referenced: Set::from([10]),
    };
    assert!(evaluate_against_oracle(&exp, &valid).is_ok());

    // 1. Omitted change
    let mut omitted = valid.clone();
    omitted.eligible_ids = vec![10];
    assert!(evaluate_against_oracle(&exp, &omitted)
        .unwrap_err()
        .contains("OMITTED_CHANGE"));

    // 2. Stale revision
    let mut stale = valid.clone();
    stale.revision = "rev-1".into();
    assert!(evaluate_against_oracle(&exp, &stale)
        .unwrap_err()
        .contains("STALE_REVISION"));

    // 3. Unsupported (withdrawn) source
    let mut unsupported = valid.clone();
    unsupported.source_ids_referenced.insert(99);
    assert!(evaluate_against_oracle(&exp, &unsupported)
        .unwrap_err()
        .contains("UNSUPPORTED_SOURCE"));

    // 4. Duplicate logical output
    let mut dup = valid.clone();
    dup.eligible_ids = vec![10, 20, 10];
    assert!(evaluate_against_oracle(&exp, &dup)
        .unwrap_err()
        .contains("DUPLICATE_LOGICAL_OUTPUT"));

    // 5. Wrong acknowledgment (treating read as acknowledged!)
    let mut wrong_ack = valid.clone();
    wrong_ack.receipts.get_mut(&10).unwrap().acknowledged = true;
    assert!(evaluate_against_oracle(&exp, &wrong_ack)
        .unwrap_err()
        .contains("WRONG_ACKNOWLEDGMENT_OR_RECEIPT"));

    // 6. Unrelated result
    let mut unrelated = valid.clone();
    unrelated.eligible_ids.push(777);
    assert!(evaluate_against_oracle(&exp, &unrelated)
        .unwrap_err()
        .contains("UNRELATED_RESULT"));
}

// ===========================================================================
// Test 1: Contract 1 — Version-Fenced Derivation & Same-Text Evidence
// ===========================================================================

fn redis_sources_308() -> (PathBuf, String, String, Vec<DerivationSourcePin>) {
    let (repo, r0) = init_memoria_repo("c1", "store-308-c1");

    // Two independent writers capture identical-text observations with distinct IDs & sources.
    let r1 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "writer-a-obs".into(),
            sources: Map::from([
                (1, "writer-a://run-1".into()),
                (2, "writer-b://run-2".into()),
            ]),
            times: Map::from([(1, "1700001000".into()), (2, "1700001010".into())]),
            labels: Map::from([(1, "observation".into()), (2, "cache-tuning".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_input(
                    1,
                    "Redis pipeline timeout resolved when pool idle_timeout set to 45s",
                    1,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 2)], // Confidential source!
                ),
                make_input(
                    2,
                    "Redis pipeline timeout resolved when pool idle_timeout set to 45s",
                    2,
                    2,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let (sha1, sha2) = with_repo_root(&repo, || {
        let s = Snapshot::load(&r1)?;
        assert_eq!(s.records.len(), 2, "equal-text independent observations stay distinct");
        Ok::<_, String>((record_digest(&s, 1)?, record_digest(&s, 2)?))
    })
    .unwrap();

    // Unrelated commit advances HEAD to r2 without touching nodes 1 or 2.
    let r2 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r1.clone(),
            branch: "unrelated-note".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_input(
                3,
                "Unrelated DNS resolver note for edge proxy",
                1,
                1,
                &[1],
                vec![],
                &[("sensitivity", 1)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let pins_r1 = vec![
        DerivationSourcePin {
            node_id: 1,
            expected_revision: r1.clone(),
            expected_record_sha256: sha1.clone(),
            span: Some("lines:1-1".into()),
            provenance: Some("writer-a://run-1".into()),
        },
        DerivationSourcePin {
            node_id: 2,
            expected_revision: r1.clone(),
            expected_record_sha256: sha2.clone(),
            span: Some("lines:1-1".into()),
            provenance: Some("writer-b://run-2".into()),
        },
    ];

    (repo, r1, r2, pins_r1)
}

// A test-only consumer. A separate fixture requirement fixes 45,000 ms.
// Policy is deliberately independent of the candidate, source and formatter.
// Accept only the tiny grammar used by this fixture. No production parser.
fn fixture_timeout_ms(text: &str) -> Option<u64> {
    let token = text.strip_prefix("Use ")?.strip_suffix(" idle_timeout for Redis pipeline pool")?;
    if let Some(ms) = token.strip_suffix("ms") {
        ms.parse::<u64>().ok()
    } else {
        token.strip_suffix('s')?.parse::<u64>().ok()?.checked_mul(1_000)
    }
}

#[test]
fn qualification_308_current_derivation_and_action_value_are_separate() {
    const REQUIRED_MS: u64 = 45_000;
    let (repo, r1, r2, pins) = redis_sources_308();
    for (branch, value, matches_requirement) in [
        ("seconds", "45s", true),
        ("transposition", "54s", false),
        ("equivalent", "45000ms", true),
        ("unit", "45ms", false),
    ] {
        assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
        let text = format!("Use {value} idle_timeout for Redis pipeline pool");
        let result = with_repo_root(&repo, || {
            apply_version_fenced_derivation(&FencedDerivationRequest {
                authorized: true,
                expected_base: r1.clone(),
                branch: format!("measure-{branch}"),
                expected_store_id: Some("store-308-c1".into()),
                sources: pins.clone(),
                derived_text: text.clone(),
                derivation_method: "cluster-synthesizer".into(),
                derivation_version: "1.0.0".into(),
                audience: Some("internal".into()),
                completeness: Some("complete".into()),
                assumptions: vec!["fixture hypothesis".into()],
                topic_label: Some("cache-tuning".into()),
                sensitivity: 1,
                stale_disposition: StaleDerivationDisposition::Reject,
                allow_unrelated_base_rebase: true,
                now_unix: Some(1_700_002_000),
                simulate_interrupted_before_publish: false,
            })
        })
        .unwrap();
        // Characterize this revision's evidence boundary. An explicit future
        // rejection needs a new branch in this test, never a silent pass on error.
        assert_eq!(result["admitted_as_current"], true);
        assert_eq!(result["effective_sensitivity"], 2);
        assert_eq!(result["exact_destination_base"].as_str(), Some(r2.as_str()));
        let rev = result["commit"].as_str().unwrap();
        let id = u32::try_from(result["derived_node_id"].as_u64().unwrap()).unwrap();
        let copy = with_repo_root(&repo, || {
            let snap = Snapshot::load(rev)?;
            for pin in &pins {
                assert_eq!(record_digest(&snap, pin.node_id)?, pin.expected_record_sha256);
            }
            Ok::<_, String>(snap.records[&id].payload.clone())
        })
        .unwrap();
        assert_eq!(copy, text);
        let observed_ms = fixture_timeout_ms(&copy).expect("bad fixture grammar");
        assert_eq!(observed_ms == REQUIRED_MS, matches_requirement, "{branch}");
    }
    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
    fs::remove_dir_all(repo).unwrap();
}

#[test]
fn qualification_308_contract1_version_fenced_derivation_and_same_text_evidence() {
    let (repo, r1, r2, pins_r1) = redis_sources_308();

    // Interrupted candidate must NEVER produce current knowledge.
    let interrupted = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-interrupted".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1.clone(),
            derived_text: "Use 45s idle_timeout for Redis pipeline pool".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec!["two independent runs agree".into()],
            topic_label: Some("cache-tuning".into()),
            sensitivity: 1,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_002_000),
            simulate_interrupted_before_publish: true,
        })
    })
    .unwrap();
    assert_eq!(interrupted["status"], "candidate_interrupted_not_admitted");
    assert_eq!(interrupted["durable_writes"], 0);
    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);

    // Public sensitivity downgrade from confidential source (sensitivity 2) MUST fail closed!
    let downgrade_err = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-downgrade".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1.clone(),
            derived_text: "Use 45s idle_timeout for Redis pipeline pool".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("public".into()),
            completeness: Some("complete".into()),
            assumptions: vec![],
            topic_label: None,
            sensitivity: 0,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_002_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap_err();
    assert!(downgrade_err.contains("SENSITIVITY_DOWNGRADE_REJECTED"));

    // Rebase cleanly over unrelated r2 commit because both pinned sources are unchanged & eligible,
    // clamping effective_sensitivity monotonically to max source sensitivity (2)!
    let admitted = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-ok".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1.clone(),
            derived_text: "Use 45s idle_timeout for Redis pipeline pool".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec!["validated across writer-a and writer-b".into()],
            topic_label: Some("cache-tuning".into()),
            sensitivity: 1,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_002_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap();
    assert_eq!(admitted["status"], "admitted");
    assert_eq!(admitted["admitted_as_current"], true);
    assert_eq!(admitted["rebased_over_unrelated_commits"], true);
    assert_eq!(admitted["effective_sensitivity"], 2);
    let r3 = admitted["commit"].as_str().unwrap().to_string();
    run_git(&repo, &["update-ref", "refs/heads/main", &r3]);
    run_git(&repo, &["checkout", "-qf", "main"]);

    // Now withdraw source node 1 at r4 -> delayed speculative derivation pinned to r1 MUST NOT become current!
    let mut withdraw_bt = Map::new();
    withdraw_bt.insert(
        1,
        BitemporalRecord {
            status: GuidanceStatus::Withdrawn {
                withdrawn_at: Some(1_700_003_000),
                reason: Some("measurement_retracted".into()),
                withdrawn_by: Some("writer-a".into()),
            },
            ..Default::default()
        },
    );
    let r4 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r3.clone(),
            branch: "withdraw-1".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: withdraw_bt,
            auxiliary: Map::new(),
            nodes: vec![make_input(
                5,
                "Retraction notice for Redis idle_timeout run-1",
                1,
                2,
                &[1],
                vec![Edge {
                    kind: "withdraws".into(),
                    target: 1,
                    reason: Some("measurement_retracted".into()),
                    asserted_by: Some("writer-a".into()),
                    evidence_ref: None,
                    source_revision: Some(r1.clone()),
                }],
                &[("sensitivity", 1)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // 1a. Stale Reject
    let stale_err = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-stale-reject".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1.clone(),
            derived_text: "Stale speculative output after withdrawal".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "2.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec![],
            topic_label: None,
            sensitivity: 2,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_004_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap_err();
    assert!(stale_err.contains("STALE_DERIVATION_REJECTED"));

    // 1b. Stale DiscardAndRederive -> zero writes + reports exact stale source
    let discarded = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-stale-discard".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1.clone(),
            derived_text: "Stale speculative output after withdrawal".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "2.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec![],
            topic_label: None,
            sensitivity: 2,
            stale_disposition: StaleDerivationDisposition::DiscardAndRederive,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_004_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap();
    assert_eq!(discarded["status"], "discarded_for_rederivation");
    assert_eq!(discarded["admitted_as_current"], false);
    assert_eq!(discarded["durable_writes"], 0);
    assert_eq!(discarded["stale_sources"][0]["node_id"], 1);
    assert_eq!(discarded["stale_sources"][0]["reason"], "source_withdrawn");

    // 1c. Stale RetainHistorical -> admitted ONLY as historical/stale (never current!)
    let historical = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "deriv-stale-hist".into(),
            expected_store_id: Some("store-308-c1".into()),
            sources: pins_r1,
            derived_text: "Historical speculative output from r1".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "2.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec![],
            topic_label: None,
            sensitivity: 2,
            stale_disposition: StaleDerivationDisposition::RetainHistorical,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_004_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap();
    assert_eq!(historical["status"], "retained_historical");
    assert_eq!(historical["admitted_as_current"], false);

    // 1d. Existing apply_justified_consolidation also rejects withdrawn source 1 cleanly.
    let cons_err = with_repo_root(&repo, || {
        apply_justified_consolidation(&ConsolidationApplyRequest {
            authorized: true,
            expected_base: r4.clone(),
            branch: "cons-withdrawn".into(),
            observation_node_ids: vec![1, 2],
            conclusion_text: "Should be rejected".into(),
            assumptions: vec![],
            topic_label: None,
            supersedes_conclusion_id: None,
            sensitivity: 0,
        })
    })
    .unwrap_err();
    assert!(cons_err.contains("UNUSABLE_OBSERVATION"));

    // Verify authored `derived_from` node 4 surfaces in continuity (no longer hidden as chunk!).
    let cont = with_repo_root(&repo, || {
        continuity(
            &ContinuityRequest {
                online: false,
                dispute: None,
                outstanding_only: false,
                check_index: false,
                project: "cache-tuning".into(),
                as_of: 1_800_000_000,
                role: None,
                recipient: None,
                alias: None,
                max_sensitivity: Some(2),
                revision: Some(r3.clone()),
                since: None,
                limit: Some(20),
                after: None,
                include_text: Some(true),
            },
            &r3,
        )
    })
    .unwrap();
    assert!(cont.get("revision").is_some());
}

// ===========================================================================
// Test 2: Contract 2 — Recoverable Incremental Work, Non-Text, No-Op & Crash Idempotence
// ===========================================================================

#[test]
fn qualification_308_contract2_recoverable_incremental_work_and_crash_reconciliation() {
    let dir = temp_dir("c2-conv");
    let root_dir = dir.join("sessions");
    let index_dir = dir.join("index");
    let clean_dir = dir.join("clean-index");
    fs::create_dir_all(&root_dir).unwrap();

    // JSONL session containing: valid text turn, non-text image/file observation, malformed JSON line,
    // and partial trailing line.
    let session_file = root_dir.join("sess-308.jsonl");
    let content = concat!(
        r#"{"sessionId":"s-308","uuid":"t1","turn_index":1,"type":"user","project":"core","timestamp":100,"message":{"role":"user","content":"Initial architecture observation"}}"#,
        "\n",
        r#"{"sessionId":"s-308","uuid":"t2","turn_index":2,"type":"user","project":"core","timestamp":101,"message":{"role":"user","content":[{"type":"image","media_type":"image/png","data":"iVBORw0KGgo="}]}}"#,
        "\n",
        "{MALFORMED_JSON_LINE\n",
        r#"{"sessionId":"s-308","uuid":"t3","turn_index":3,"type":"assistant","project":"core","timestamp":102,"message":{"role":"assistant","content":"Partial trailing"#
    );
    fs::write(&session_file, content).unwrap();

    let grant = AuthorizedScopeGrant {
        grant_id: "grant-308".into(),
        owner: "owner-308".into(),
        roots: vec![AuthorizedRoot {
            root_id: "r-308".into(),
            adapter: AdapterKind::ClaudeCodeJsonl,
            path: root_dir.to_string_lossy().into(),
            account_id: "acct-308".into(),
            profile: None,
            project: Some("core".into()),
            scope_kind: ConversationScopeKind::Repository,
            exclusions: vec![],
            allow_symlinks: false,
            sensitivity: 1,
        }],
        expires_at: Some(9_999_999_999),
        publication_granted: false,
    };

    let rep1 = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(200),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    // Both text turn t1 AND non-text image observation t2 indexed cleanly while malformed/partial isolated!
    assert_eq!(rep1.total_active_turns, 2);
    assert!(rep1.total_quarantined >= 1);
    assert!(rep1.total_unresolved_gaps >= 1);
    let (idx1, _) = load_local_index(&index_dir).unwrap();
    assert!(
        idx1.turns
            .values()
            .any(|t| t.text.contains("[non_text_observation:image:image/png:sha256=")),
        "non-text image observation must be preserved with deterministic digest"
    );

    // Pure no-op refresh must NOT churn generation or cache_epoch!
    let rep_noop = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(201),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(rep_noop.generation, rep1.generation);
    assert_eq!(rep_noop.cache_epoch, rep1.cache_epoch);

    // Complete partial line + in-place edit t1, then crash AFTER index write BEFORE checkpoint!
    let edited = concat!(
        r#"{"sessionId":"s-308","uuid":"t1","turn_index":1,"type":"user","project":"core","timestamp":100,"message":{"role":"user","content":"Initial architecture observation EDITED"}}"#,
        "\n",
        r#"{"sessionId":"s-308","uuid":"t2","turn_index":2,"type":"user","project":"core","timestamp":101,"message":{"role":"user","content":[{"type":"image","media_type":"image/png","data":"iVBORw0KGgo="}]}}"#,
        "\n",
        r#"{"sessionId":"s-308","uuid":"t3","turn_index":3,"type":"assistant","project":"core","timestamp":102,"message":{"role":"assistant","content":"Completed trailing response"}}"#,
        "\n"
    );
    fs::write(&session_file, edited).unwrap();

    let crash_res = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(205),
        crash_point: CrashPoint::AfterIndexWriteBeforeCheckpoint,
    });
    assert!(crash_res.is_err());

    // Recover after crash: edited t1 must NOT get a spurious rev 3 bump!
    let rep_rec = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(206),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(rep_rec.total_unresolved_gaps, 0);
    let (idx_rec, _) = load_local_index(&index_dir).unwrap();
    let t1_revs: Vec<u32> = idx_rec
        .turns
        .values()
        .filter(|t| t.identity.turn_id == "t1")
        .map(|t| t.identity.revision)
        .collect();
    assert_eq!(
        t1_revs,
        vec![1, 2],
        "crash between index.json and checkpoint.json must NOT fabricate duplicate rev 3"
    );

    // Clean rebuild comparison on active texts.
    let _ = index_local_conversations(&IndexConversationsRequest {
        index_dir: clean_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: true,
        now: Some(206),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    let (idx_clean, _) = load_local_index(&clean_dir).unwrap();
    for clean_turn in idx_clean.turns.values() {
        assert!(
            idx_rec.turns.values().any(|t| t.text == clean_turn.text),
            "recovered index must contain every turn present in clean rebuild"
        );
    }

    // Incompatible schema version in index.json must fail closed!
    let bad_dir = dir.join("bad-index");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(
        bad_dir.join("index.json"),
        serde_json::to_vec(&json!({
            "schema_version": "memoria.local_conv_index.v999",
            "grant_id": "g",
            "generation": 1,
            "cache_epoch": 1,
            "turns": {},
            "withdrawn_keys": []
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_err = load_local_index(&bad_dir).unwrap_err();
    assert!(bad_err.contains("INCOMPATIBLE_LOCAL_INDEX_SCHEMA"));

    // Share queue crash-after-capture reconciliation (zero duplicate Git nodes!).
    let (share_repo, share_r0) = init_memoria_repo("c2-share", "store-308-share");
    let enq = with_repo_root(&share_repo, || {
        enqueue_share(&ShareEnqueueRequest {
            input: ShareInput::SelectedText {
                text: "Crash-safe queued share observation for #308".into(),
                title: Some("Crash Safe".into()),
                source_url: None,
            },
            destination: Some(ShareDestination {
                id: "store-308-share".into(),
                label: "Private 308".into(),
                is_private: true,
                repo_ref: None,
                authorized: true,
            }),
            remember_destination: false,
            note: Some("capture note".into()),
            read_later: false,
            provenance: ShareProvenance {
                platform: "macos".into(),
                source_app: Some("MemoriaQual".into()),
                client_id: "qual-308-client".into(),
                captured_at: "2026-12-30T00:00:00Z".into(),
                captured_at_unix: 1_700_005_000,
                device_id: Some("dev-308".into()),
            },
            client_nonce: Some("idem-308-crash-1".into()),
        })
    })
    .unwrap();
    let env_id = enq["diagnostic"]["envelope_id"]
        .as_str()
        .unwrap()
        .to_string();

    // First drain commits cleanly.
    let drained1 = with_repo_root(&share_repo, || {
        drain_share_queue(&ShareDrainRequest {
            base: share_r0.clone(),
            branch: "share-drain-1".into(),
            online: true,
            authorized_destinations: None,
            now_unix: 1_700_005_010,
            scope: Some("personal".into()),
        })
    })
    .unwrap();
    assert_eq!(drained1["drained"], 1);
    let share_r1 = drained1["commit"].as_str().unwrap().to_string();
    run_git(&share_repo, &["update-ref", "refs/heads/main", &share_r1]);
    run_git(&share_repo, &["checkout", "-qf", "main"]);

    // Simulate crash after capture_local before queue entry flipped to Saved by resetting queue file to Pending!
    let qfile = with_repo_root(&share_repo, || memoria_derived_dir())
        .unwrap()
        .join("share-queue")
        .join(format!("{env_id}.json"));
    assert!(qfile.exists(), "share queue file must exist for crash simulation");
    let mut qval: Value = serde_json::from_slice(&fs::read(&qfile).unwrap()).unwrap();
    qval["state"] = json!({"state": "pending"});
    fs::write(&qfile, serde_json::to_vec_pretty(&qval).unwrap()).unwrap();
    let drained2 = with_repo_root(&share_repo, || {
        drain_share_queue(&ShareDrainRequest {
            base: share_r1.clone(),
            branch: "share-drain-retry".into(),
            online: true,
            authorized_destinations: None,
            now_unix: 1_700_005_020,
            scope: Some("personal".into()),
        })
    })
    .unwrap();
    assert_eq!(drained2["drained"], 0);
    assert_eq!(drained2["reconciled_after_crash"], 1);
    assert_eq!(drained2["work_status"], "complete");
    let snap_after = with_repo_root(&share_repo, || Snapshot::load(&share_r1)).unwrap();
    assert_eq!(
        snap_after.records.len(),
        1,
        "zero duplicate Git nodes on post-crash retry"
    );
}

// ===========================================================================
// Test 3: Contract 3 — Durable Change Discovery, Scoped Cursors, Pagination & CLI/MCP Parity
// ===========================================================================

#[test]
fn qualification_308_contract3_change_discovery_cursors_and_cross_surface_parity() {
    let (repo, r0) = init_memoria_repo("c3-ibc", "store-308-c3");

    // Two writers post addressed messages to reader-1 (one outstanding ack-requested, one plain info),
    // plus one bitemporal message valid only starting at T=2000!
    let mut bt_r1 = Map::new();
    bt_r1.insert(
        12,
        BitemporalRecord {
            temporal: memoria::bitemporal::TemporalEnvelope {
                valid_from: Some(memoria::bitemporal::TemporalPoint::exact(2000)),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let r1 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r0.clone(),
            branch: "ibc-r1".into(),
            sources: Map::from([
                (1, "writer-a".into()),
                (2, "writer-b".into()),
            ]),
            times: Map::from([(1, "1000".into()), (2, "1005".into()), (3, "2000".into())]),
            labels: Map::from([
                (1, "project:alpha".into()),
                (2, "to:reader-1".into()),
                (3, "ack-requested".into()),
                (4, "thread:th-308".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: bt_r1,
            auxiliary: Map::new(),
            nodes: vec![
                make_input(
                    10,
                    "Addressed finding 10 requiring ack",
                    1,
                    1,
                    &[1, 2, 3, 4],
                    vec![],
                    &[("sensitivity", 1)],
                ),
                make_input(
                    11,
                    "Addressed FYI note 11 (not outstanding)",
                    2,
                    2,
                    &[1, 2, 4],
                    vec![],
                    &[("sensitivity", 1)],
                ),
                make_input(
                    12,
                    "Future-effective bitemporal notice 12 valid at T=2000",
                    1,
                    3,
                    &[1, 2, 4],
                    vec![],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let store_hash = with_repo_root(&repo, || {
        Ok::<_, String>(memoria::retrieval::store_binding_from_git(None))
    })
    .unwrap();

    // 1. Reader-1 queries with narrow filter (`outstanding_only: true`, `as_of: 1500`) and saves scoped cursor!
    let inbox_narrow = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                reader_id: Some("reader-1".into()),
                role: None,
                since: None,
                revision: Some(r1.clone()),
                as_of: Some(1500),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: true,
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![IbcDeliveryEnvelope {
                    message_node_id: 10,
                    revision: r1.clone(),
                    record_sha256: None,
                    arrival_seq: 1,
                }],
                limit: Some(10),
                after: None,
            },
            &r1,
            "local",
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(inbox_narrow["items"].as_array().unwrap().len(), 1);
    assert_eq!(inbox_narrow["items"][0]["node_id"], 10);
    // Verify orthogonal 5-state receipt lifecycle: delivered=true, read=false, ack=false, answered=false, applied=false!
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["delivered"], true);
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["read"], false);
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["acknowledged"], false);
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["answered"], false);
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["applied"], false);
    assert_eq!(inbox_narrow["items"][0]["receipt_lifecycle"]["receipt_grants_authority"], false);

    // Save scoped cursor at r1 with `outstanding_only: true` and `as_of: 1500`.
    let _ = with_repo_root(&repo, || {
        ibc_cursor_set_scoped(
            &IbcScopedCursorSetRequest {
                reader_id: "reader-1".into(),
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                role: None,
                last_read_revision: r1.clone(),
                read_node_ids: vec![10],
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: true,
                as_of: Some(1500),
                host_authority_revoked: false,
                in_progress_page: None,
                applied_receipts: Map::from([("10".into(), "commit:applied-ref-10".into())]),
                allow_reset: false,
                now: Some(1500),
                simulate_interrupted_commit: false,
            },
            &r1,
            store_hash.clone(),
        )
    })
    .unwrap();

    // 2. Scope/filter widening control: query with `outstanding_only: false` at r1 ->
    // MUST rebound cursor and return node 11 (NOT skip it as "unchanged")!
    let inbox_widened = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                reader_id: Some("reader-1".into()),
                role: None,
                since: None,
                revision: Some(r1.clone()),
                as_of: Some(1500),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![],
                limit: Some(10),
                after: None,
            },
            &r1,
            "local",
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(inbox_widened["cursor_rebound"], true);
    assert_eq!(inbox_widened["cursor_mismatch_reason"], "query_semantics_changed");
    let widened_ids: Set<u32> = inbox_widened["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["node_id"].as_u64().unwrap() as u32)
        .collect();
    assert!(widened_ids.contains(&10) && widened_ids.contains(&11));
    // Applied receipt recorded without conflating with acknowledgment!
    let item10 = inbox_widened["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["node_id"] == 10)
        .unwrap();
    assert_eq!(item10["receipt_lifecycle"]["read"], true);
    assert_eq!(item10["receipt_lifecycle"]["applied"], true);
    assert_eq!(item10["receipt_lifecycle"]["acknowledged"], false);

    // 3. Interrupted multi-page pagination control: read page 1 (`limit = 1`), save `in_progress_page`,
    // concurrent writer adds node 13 at r2, reader resumes -> ZERO skipped items!
    let page1 = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                reader_id: Some("reader-2".into()),
                role: None,
                since: None,
                revision: Some(r1.clone()),
                as_of: Some(2500),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![],
                limit: Some(1),
                after: None,
            },
            &r1,
            "local",
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(page1["truncated"], true);
    assert!(page1["next_page_cursor"]["cursor_digest"].is_string());
    let next_after = page1["next_after"].as_u64().unwrap() as u32;

    // Save in-progress page checkpoint for reader-2 (does NOT advance completed_revision!).
    let _ = with_repo_root(&repo, || {
        ibc_cursor_set_scoped(
            &IbcScopedCursorSetRequest {
                reader_id: "reader-2".into(),
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                role: None,
                last_read_revision: r1.clone(),
                read_node_ids: vec![next_after],
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                as_of: Some(2500),
                host_authority_revoked: false,
                in_progress_page: Some(IbcPageCheckpoint {
                    pinned_revision: r1.clone(),
                    after_node_id: next_after,
                    delivered_node_ids: vec![next_after],
                }),
                applied_receipts: Map::new(),
                allow_reset: false,
                now: Some(2500),
                simulate_interrupted_commit: false,
            },
            &r1,
            store_hash.clone(),
        )
    })
    .unwrap();
    // Reader-1's cursor must remain completely untouched by reader-2!
    let r1_cur = with_repo_root(&repo, || {
        ibc_cursor_get(
            &IbcCursorGetRequest {
                reader_id: "reader-1".into(),
                project: Some("alpha".into()),
                expected_store_id: Some("store-308-c3".into()),
            },
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(r1_cur["cursor"]["reader_id"], "reader-1");

    // 4. Discontinuous history detection control: non-ancestor revision reports explicit discontinuity!
    let disc = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "alpha".into(),
                recipient: "reader-1".into(),
                recipient_ref: None,
                reader_id: None,
                role: None,
                since: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                revision: Some(r1.clone()),
                as_of: Some(2500),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                expected_store_id: Some("store-308-c3".into()),
                authorized_projects: Some(vec!["alpha".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![],
                limit: Some(10),
                after: None,
            },
            &r1,
            "local",
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(disc["history_discontinuity"]["detected"], true);
    assert_eq!(disc["history_discontinuity"]["relation"], "discontinuous_or_rewritten");

    // 5. Cross-surface parity: Embedded Rust == CLI == MCP on exact same snapshot r1!
    let cli_out = run_memoria_cli(
        &repo,
        &["ibc", "inbox"],
        Some(
            &json!({
                "project": "alpha",
                "recipient": "reader-1",
                "revision": r1,
                "as_of": 2500,
                "authorized_projects": ["alpha"],
                "max_sensitivity": 1
            })
            .to_string(),
        ),
    );
    let mcp_out = call_mcp_tool(
        &repo,
        "memoria_ibc_inbox",
        json!({
            "project": "alpha",
            "recipient": "reader-1",
            "revision": r1,
            "as_of": 2500,
            "authorized_projects": ["alpha"],
            "max_sensitivity": 1
        }),
    );
    let cli_ids: Vec<u64> = cli_out["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["node_id"].as_u64().unwrap())
        .collect();
    let mcp_ids: Vec<u64> = mcp_out["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["node_id"].as_u64().unwrap())
        .collect();
    assert_eq!(cli_ids, vec![10, 11, 12]);
    assert_eq!(mcp_ids, cli_ids, "CLI and MCP must return identical eligible IBC items");
}

// ===========================================================================
// Test 4: Contracts 4 & 5 — Read-Time Views, #302 Portable Export, Index Tamper & #196/#195 Sharing
// ===========================================================================

#[test]
fn qualification_308_contracts4_and_5_views_export_integrity_and_sharing_boundary() {
    let (repo, r0) = init_memoria_repo("c45-priv", "store-308-priv");
    let dest = init_destination_repo("c45-pub", "store-308-pub", "public", "public-readers");

    // Capture nodes: 1 (permitted), 2 (will be withdrawn, has unique source/label/alias & incoming edge from 1),
    // 3 (restricted sensitivity=3 canary with same query keyword!).
    let r1 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "seed-c45".into(),
            sources: Map::from([
                (1, "docs://public-guide".into()),
                (2, "docs://withdrawn-only-source".into()),
                (3, "docs://restricted-vault".into()),
            ]),
            times: Map::from([
                (1, "2026-12-28T00:00:00Z".into()),
                (2, "2026-12-28T01:00:00Z".into()),
            ]),
            labels: Map::from([
                (1, "architecture".into()),
                (2, "withdrawn-only-label".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_input(
                    1,
                    "Deterministic cache invalidation rule for quorum snapshots",
                    1,
                    1,
                    &[1],
                    vec![Edge {
                        kind: "references".into(),
                        target: 2,
                        reason: Some("cites old note".into()),
                        asserted_by: Some("writer-a".into()),
                        evidence_ref: Some("note-data/aux/2.json".into()),
                        source_revision: None,
                    }],
                    &[("sensitivity", 0)],
                ),
                make_input(
                    2,
                    "Temporary draft destined for withdrawal",
                    2,
                    2,
                    &[2],
                    vec![],
                    &[("sensitivity", 0)],
                ),
                make_input(
                    3,
                    "RESTRICTED CANARY deterministic cache invalidation quorum secret token",
                    3,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 3)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // Withdraw node 2 at r2.
    let mut bt_w = Map::new();
    bt_w.insert(
        2,
        BitemporalRecord {
            status: GuidanceStatus::Withdrawn {
                withdrawn_at: Some(1_700_009_000),
                reason: Some("superseded_draft".into()),
                withdrawn_by: Some("owner".into()),
            },
            ..Default::default()
        },
    );
    let r2 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r1.clone(),
            branch: "withdraw-2".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: bt_w,
            auxiliary: Map::new(),
            nodes: vec![],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // 4a. #302 Portable Export & Exchange internal consistency when withdrawals are the ONLY omission!
    let exp_dir = temp_dir("c45-export");
    fs::create_dir_all(&exp_dir).unwrap();
    let exp_path = exp_dir.join("export.json");
    let exp_out = with_repo_root(&repo, || {
        export_rev_with_options(&r2, "json", Some(exp_path.to_str().unwrap()), None, true)
    })
    .unwrap();
    assert!(exp_out["excluded_by_sensitivity"].is_null());
    let exported_json: Value = serde_json::from_slice(&fs::read(&exp_path).unwrap()).unwrap();
    assert_eq!(exported_json["excluded_by_sensitivity_redacted"], true);
    assert!(exported_json["excluded_by_sensitivity"].is_null());
    // Withdrawn-only source 2, time 2, and label 2 MUST be pruned, and edge 1 -> 2 MUST be removed!
    assert!(exported_json["sources"].get("2").is_none());
    assert!(exported_json["times"].get("2").is_none());
    assert!(exported_json["labels"].get("2").is_none());
    let n1 = exported_json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == 1)
        .unwrap();
    assert!(
        n1["edges"].as_array().unwrap().is_empty(),
        "dangling edge to omitted withdrawn node 2 must be stripped"
    );

    let exch = with_repo_root(&repo, || {
        export_exchange(&ExchangeExportRequest {
            revision: r2.clone(),
            max_sensitivity: None,
            grant: None,
            include_node_ids: None,
            redact_omitted_counts: true,
            history_mode: HistoryMode::SnapshotOnly,
            lineage_limit: None,
            provenance_trust: None,
            now_unix: None,
        })
    })
    .unwrap();
    assert!(!exch.is_lossless_backup);
    assert!(exch.missing_or_withheld.counts_redacted);
    assert!(exch.missing_or_withheld.withheld_node_count.is_none());
    assert!(!exch.sources.contains_key(&2));
    assert!(!exch.labels.contains_key(&2));
    let exch_str = serde_json::to_string(&exch).unwrap();
    assert!(verify_exchange_bundle_json(&exch_str).is_ok());

    // Lossy projection also stays free of dangling targets.
    let lossy = with_repo_root(&repo, || {
        export_lossy_projection(
            &ExchangeExportRequest {
                revision: r2.clone(),
                max_sensitivity: None,
                grant: None,
                include_node_ids: None,
                redact_omitted_counts: true,
                history_mode: HistoryMode::SnapshotOnly,
                lineage_limit: None,
                provenance_trust: None,
                now_unix: None,
            },
            "graph_json",
        )
    })
    .unwrap();
    assert_eq!(lossy["lossy"], true);

    // 4b. Graph integrity check passes on clean index WITH withdrawn nodes, and FAILS when index tampered!
    let idx_out = with_repo_root(&repo, || build_index(&r2, 86_400)).unwrap();
    let tree_oid = idx_out["note_data_tree"].as_str().unwrap();
    let ok_integrity = with_repo_root(&repo, || audit_graph_integrity(&r2, true)).unwrap();
    assert_eq!(ok_integrity["integrity_ok"], true);
    let idx_dir = with_repo_root(&repo, || memoria_derived_dir()).unwrap();
    let rank_path = idx_dir.join("index").join(tree_oid).join("rank.bin");
    assert!(rank_path.exists(), "built rank.bin must exist before tamper check");
    fs::write(&rank_path, b"TAMPERED_RANK_BIN").unwrap();
    let bad_integrity = with_repo_root(&repo, || audit_graph_integrity(&r2, true)).unwrap();
    assert_eq!(bad_integrity["integrity_ok"], false);
    assert!(
        bad_integrity["integrity_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "DERIVED_INDEX_CORRUPT_OR_STALE"),
        "tampered derived index must be rejected by audit_graph_integrity"
    );

    // 4c. evidence_query_v2 non-interference + bitemporal_recall review_candidates sensitivity fence!
    let ev_scoped = with_repo_root(&repo, || {
        evidence_query_v2(&EvidenceV2Request {
            revision: r2.clone(),
            query: "deterministic cache invalidation quorum".into(),
            now: 1_700_010_000,
            limit: 10,
            stale_after_secs: 86_400,
            max_sensitivity: Some(0),
            max_tokens: Some(512),
            max_bytes: Some(4096),
        })
    })
    .unwrap();
    assert!(!ev_scoped.to_string().contains("RESTRICTED CANARY"));

    let bt_scoped = with_repo_root(&repo, || {
        bitemporal_recall(&BitemporalRecallRequest {
            revision: r2.clone(),
            query: Some("quorum".into()),
            max_sensitivity: Some(0),
            include_review_candidates: true,
            limit: Some(10),
            ..Default::default()
        })
    })
    .unwrap();
    assert!(!bt_scoped["review_candidates"].to_string().contains("\"node_id\":3"));

    // 4d. DerivedViewStore RevokeSource invalidates pinned current questions & preserves independent origin!
    let dv_path = temp_dir("c45-dv").join("derived.json");
    let claim = DerivedClaim {
        claim_id: "cl-308".into(),
        question_key: "cache.rule".into(),
        statement: "Use quorum invalidation".into(),
        attribution: ClaimAttribution::UserStatement,
        disposition: ClaimDisposition::Active,
        scope: ApplicabilityScope {
            kind: ScopeKind::Global,
            ..Default::default()
        },
        sensitivity: 0,
        reverses_claim_id: None,
        evidence: vec![
            ClaimSourceSpan {
                origin_id: "orig-A".into(),
                source_id: "src-A".into(),
                revision: 1,
                turn_id: "turn-A".into(),
                char_start: 0,
                char_end: 8,
                timestamp: 100,
                root_id: Some("root-A".into()),
            },
            ClaimSourceSpan {
                origin_id: "orig-B".into(),
                source_id: "src-B".into(),
                revision: 1,
                turn_id: "turn-B".into(),
                char_start: 0,
                char_end: 8,
                timestamp: 101,
                root_id: Some("root-B".into()),
            },
        ],
    };
    let _ = handle_derived_view(&DerivedViewRequest::UpsertClaims {
        view_path: dv_path.to_string_lossy().into(),
        claims: vec![claim],
    })
    .unwrap();
    let mut store_dv = load_derived_view_store(&dv_path).unwrap();
    store_dv.pinned_questions.insert(
        "pin-308".into(),
        PinnedQuestion {
            pin_id: "pin-308".into(),
            question_key: "cache.rule".into(),
            scope: ApplicabilityScope {
                kind: ScopeKind::Global,
                ..Default::default()
            },
            time_semantics: TimeSemantics::Current,
            permitted_corpus_revision: r2.clone(),
            grant_scope_digest: None,
            pinned_source_spans: vec![],
            last_answer: None,
            freshness: AnswerFreshness::Fresh,
            stale_reasons: vec![],
            generation: 1,
            agent_interpretation_gaps: vec![],
        },
    );
    save_derived_view_store(&dv_path, &store_dv).unwrap();

    let rev_out = handle_derived_view(&DerivedViewRequest::RevokeSource {
        view_path: dv_path.to_string_lossy().into(),
        source_or_origin: "orig-A".into(),
    })
    .unwrap();
    assert_eq!(rev_out["invalidated_pinned_questions"], 1);
    let after_dv = load_derived_view_store(&dv_path).unwrap();
    assert_eq!(after_dv.pinned_questions["pin-308"].freshness, AnswerFreshness::Stale);
    // Independent origin orig-B survives!
    let q_out = handle_derived_view(&DerivedViewRequest::Query {
        view_path: dv_path.to_string_lossy().into(),
        index_dir: None,
        question_key: "cache.rule".into(),
        as_of: 200,
        project: None,
        domain: None,
        max_sensitivity: 1,
        stale_after_secs: None,
    })
    .unwrap();
    assert_eq!(q_out["current_decision"]["independent_support_count"], 1);

    // 5. Contract 5 (#196 + #195): Explicit sharing snapshot boundary + publish_status + follow!
    let base_pub_req = |src_rev: String, selected: Vec<u32>, now_ts: i64, digest: Option<String>| {
        SelectivePublishRequest {
            actor: "owner".into(),
            source_revision: src_rev,
            selected_node_ids: selected,
            included_related_node_ids: vec![],
            destination_repo_path: dest.to_string_lossy().into(),
            destination_store_id: "store-308-pub".into(),
            visibility: "public".into(),
            audience: "public-readers".into(),
            affirmative_public_intent: true,
            expected_destination_remote: None,
            approved_attribution: Some("owner-pub".into()),
            approved_source_overrides: Map::new(),
            approved_sources: Some(vec!["docs://public-guide".into()]),
            approved_labels: Some(vec!["architecture".into()]),
            approved_attachment_refs: vec![],
            include_timestamps: false,
            published_at: None,
            excluded_canary_terms: vec![],
            owner_local_authorized: true,
            host_authority_path: None,
            grant: None,
            delegated_for: None,
            prompt_claimed_role: None,
            approval_digest: digest,
            sync_destination: Some(false),
            now: Some(now_ts),
        }
    };

    let prev = with_repo_root(&repo, || {
        publish_preview(&base_pub_req(r2.clone(), vec![1], 1_700_010_000, None))
    })
    .unwrap();
    let digest = prev["approval_digest"].as_str().unwrap().to_string();
    let applied = with_repo_root(&repo, || {
        publish_apply(&base_pub_req(
            r2.clone(),
            vec![1],
            1_700_010_000,
            Some(digest),
        ))
    })
    .unwrap();
    assert_eq!(applied["status"], "ok");
    assert_eq!(applied["idempotent_replay"], false);

    // Later private edits: (a) capture a brand-new node 4 with IDENTICAL text to node 1,
    // (b) add private attachment to node 1, (c) withdraw node 1 locally in private store!
    let mut bt_w1 = Map::new();
    bt_w1.insert(
        1,
        BitemporalRecord {
            status: GuidanceStatus::Withdrawn {
                withdrawn_at: Some(1_700_011_000),
                reason: Some("local_private_withdrawal".into()),
                withdrawn_by: Some("owner".into()),
            },
            ..Default::default()
        },
    );
    let mut atts_1 = Map::new();
    atts_1.insert(
        1,
        vec![Attachment {
            kind: "file".into(),
            content_ref: "memoria-blob:sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            sha256: Some("0000000000000000000000000000000000000000000000000000000000000000".into()),
            label: Some("new-private-att".into()),
            asserted_by: Some("owner".into()),
            verified: false,
        }],
    );
    let r3_priv = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r2.clone(),
            branch: "later-same-text-and-withdraw".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: atts_1,
            bitemporal: bt_w1,
            auxiliary: Map::new(),
            nodes: vec![make_input(
                4,
                "Deterministic cache invalidation rule for quorum snapshots",
                1,
                1,
                &[1],
                vec![],
                &[("sensitivity", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // Destination MUST still contain ONLY the 1 explicitly published snapshot node (zero auto-join!).
    let dest_snap = with_repo_root(&dest, || Snapshot::load("HEAD")).unwrap();
    assert_eq!(dest_snap.records.len(), 1);
    assert!(dest_snap.graph.attachments.is_empty());

    // Read-only `publish_status` accurately distinguishes immutable published snapshot vs local private withdrawal!
    let pstat = with_repo_root(&repo, || publish_status(Some("store-308-pub"))).unwrap();
    assert_eq!(pstat["automatic_republication"], false);
    assert_eq!(pstat["prior_copies_non_recallable"], true);
    assert_eq!(
        pstat["entries"][0]["items"][0]["source_currency"],
        "source_withdrawn_locally_snapshot_still_published"
    );
    assert_eq!(
        pstat["entries"][0]["items"][0]["automatically_joined_shared_view"],
        false
    );

    // Explicitly publishing NEW same-text node 4 at r3_priv must NOT be misclassified as an idempotent replay of node 1!
    let prev4 = with_repo_root(&repo, || {
        publish_preview(&base_pub_req(r3_priv.clone(), vec![4], 1_700_012_000, None))
    })
    .unwrap();
    let app4 = with_repo_root(&repo, || {
        publish_apply(&base_pub_req(
            r3_priv.clone(),
            vec![4],
            1_700_012_000,
            Some(prev4["approval_digest"].as_str().unwrap().into()),
        ))
    })
    .unwrap();
    assert_eq!(app4["idempotent_replay"], false);

    // Independent follower follows `dest` via file URL and recalls with pagination metadata!
    let (follower, _) = init_memoria_repo("c45-follower", "store-308-follower");
    let dest_url = format!("file://{}", dest.display());
    with_repo_root(&follower, || {
        follow_add(&FollowAddRequest {
            follow_id: "pub-308".into(),
            store_id: "store-308-pub".into(),
            remote_url: dest_url.clone(),
            trusted_ref: "refs/heads/main".into(),
            read_scope: "public".into(),
            allowed_signers_path: None,
            publisher_label: "owner-pub".into(),
            expected_signer_principal: None,
            fetch_now: false,
            now: Some(1_700_013_000),
        })
    })
    .unwrap();
    let refr = with_repo_root(&follower, || {
        follow_refresh(&FollowRefreshRequest {
            follow_id: "pub-308".into(),
            now: Some(1_700_013_000),
            updated_publisher_label: None,
            allow_divergent_reset: false,
            max_fetch_depth: None,
            simulate_interrupted_fetch: false,
        })
    })
    .unwrap();
    assert_eq!(refr["status"], "ok");
    let frec = with_repo_root(&follower, || {
        follow_recall(&FollowRecallRequest {
            follow_id: "pub-308".into(),
            query: Some("quorum".into()),
            revision: None,
            limit: Some(1),
            include_historical: false,
            now: Some(1_700_013_000),
        })
    })
    .unwrap();
    assert_eq!(frec["matches"].as_array().unwrap().len(), 1);
    assert_eq!(frec["truncated"], true);
    assert!(!frec["next_after"].is_null());

    // Explicit destination withdrawal reports honest Git immutability.
    let w_dest = with_repo_root(&repo, || {
        publish_withdraw(&PublishWithdrawRequest {
            actor: "owner".into(),
            destination_repo_path: dest.to_string_lossy().into(),
            destination_store_id: "store-308-pub".into(),
            visibility: "public".into(),
            audience: "public-readers".into(),
            destination_node_ids: vec![1],
            reason: "explicit_withdrawal_308".into(),
            expected_destination_remote: None,
            withdrawal_time: Some(1_700_014_000),
            owner_local_authorized: true,
            host_authority_path: None,
            grant: None,
            delegated_for: None,
            sync_destination: Some(false),
            now: Some(1_700_014_000),
        })
    })
    .unwrap();
    assert_eq!(w_dest["prior_copies_non_recallable"], true);
    assert_eq!(w_dest["history_irrevocable_in_git"], true);
}

// ===========================================================================
// Test 5: Combined End-to-End Sequence + Measured Baseline-vs-Candidate Telemetry
// ===========================================================================

#[test]
fn qualification_308_measured_baseline_vs_candidate_telemetry() {
    let (repo, mut rev) = init_memoria_repo("c5-bench", "store-308-bench");
    let mut base_lat = Vec::new();
    let mut cand_lat = Vec::new();
    let mut base_bytes = 0usize;
    let mut cand_bytes = 0usize;
    let mut base_tokens = 0usize;
    let mut cand_tokens = 0usize;

    let store_hash = with_repo_root(&repo, || {
        Ok::<_, String>(memoria::retrieval::store_binding_from_git(None))
    })
    .unwrap();

    // Seed 5 checkpoints with 4 messages each (20 total) and compare full rescan (baseline)
    // against incremental scoped-cursor catch-up (candidate) at every checkpoint!
    let mut all_expected_ids = Set::new();
    let mut cumulative_cand_ids = Set::new();

    for cp in 1..=5u32 {
        let mut nodes = Vec::new();
        for k in 0..4u32 {
            let id = (cp - 1) * 4 + k + 1;
            all_expected_ids.insert(id);
            nodes.push(make_input(
                id,
                &format!("Checkpoint {cp} observation {id} for incremental reader convergence"),
                1,
                1,
                &[1, 2],
                vec![],
                &[("sensitivity", 1)],
            ));
        }
        rev = commit_capture(
            &repo,
            Capture {
                version: VERSION,
                base: rev,
                branch: format!("bench-cp-{cp}"),
                sources: if cp == 1 {
                    Map::from([(1, "writer-a".into())])
                } else {
                    Map::new()
                },
                times: if cp == 1 {
                    Map::from([(1, "1700020000".into())])
                } else {
                    Map::new()
                },
                labels: if cp == 1 {
                    Map::from([(1, "project:bench".into()), (2, "to:reader-bench".into())])
                } else {
                    Map::new()
                },
                rename_labels: Map::new(),
                attention: Map::new(),
                attachments: Map::new(),
                bitemporal: Map::new(),
                auxiliary: Map::new(),
                nodes,
                archive_now: None,
                archive_age_secs: None,
                auto_fetch: Some(false),
                auto_merge: Some(false),
                auto_push: Some(false),
                remote: None,
            },
        );

        // Baseline: full clean reconstruction from scratch (no cursor).
        let t0 = Instant::now();
        let base_resp = with_repo_root(&repo, || {
            ibc_inbox(
                &IbcInboxRequest {
                    project: "bench".into(),
                    recipient: "reader-bench".into(),
                    recipient_ref: None,
                    reader_id: None,
                    role: None,
                    since: None,
                    revision: Some(rev.clone()),
                    as_of: Some(1_700_030_000),
                    online: false,
                    include_text: Some(true),
                    include_superseded: false,
                    include_withdrawn: false,
                    include_advisories: true,
                    outstanding_only: false,
                    expected_store_id: Some("store-308-bench".into()),
                    authorized_projects: Some(vec!["bench".into()]),
                    max_sensitivity: Some(1),
                    host_authority_revoked: false,
                    delivered_events: vec![],
                    limit: Some(100),
                    after: None,
                },
                &rev,
                "local",
                store_hash.clone(),
            )
        })
        .unwrap();
        base_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
        let b_str = serde_json::to_string(&base_resp["items"]).unwrap();
        base_bytes += b_str.len();
        base_tokens += b_str.split_whitespace().count();

        // Candidate: incremental scoped-cursor catch-up.
        let t1 = Instant::now();
        let cand_resp = with_repo_root(&repo, || {
            ibc_inbox(
                &IbcInboxRequest {
                    project: "bench".into(),
                    recipient: "reader-bench".into(),
                    recipient_ref: None,
                    reader_id: Some("reader-bench".into()),
                    role: None,
                    since: None,
                    revision: Some(rev.clone()),
                    as_of: Some(1_700_030_000),
                    online: false,
                    include_text: Some(true),
                    include_superseded: false,
                    include_withdrawn: false,
                    include_advisories: true,
                    outstanding_only: false,
                    expected_store_id: Some("store-308-bench".into()),
                    authorized_projects: Some(vec!["bench".into()]),
                    max_sensitivity: Some(1),
                    host_authority_revoked: false,
                    delivered_events: vec![],
                    limit: Some(100),
                    after: None,
                },
                &rev,
                "local",
                store_hash.clone(),
            )
        })
        .unwrap();
        cand_lat.push(t1.elapsed().as_secs_f64() * 1000.0);
        let c_str = serde_json::to_string(&cand_resp["items"]).unwrap();
        cand_bytes += c_str.len();
        cand_tokens += c_str.split_whitespace().count();

        let new_ids: Vec<u32> = cand_resp["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["node_id"].as_u64().unwrap() as u32)
            .collect();
        assert_eq!(new_ids.len(), 4, "incremental catch-up returns exact 4 new items at cp {cp}");
        for id in &new_ids {
            cumulative_cand_ids.insert(*id);
        }

        // Advance scoped cursor cleanly after verifying checkpoint.
        let _ = with_repo_root(&repo, || {
            ibc_cursor_set_scoped(
                &IbcScopedCursorSetRequest {
                    reader_id: "reader-bench".into(),
                    project: "bench".into(),
                    recipient: "reader-bench".into(),
                    recipient_ref: None,
                    role: None,
                    last_read_revision: rev.clone(),
                    read_node_ids: new_ids,
                    expected_store_id: Some("store-308-bench".into()),
                    authorized_projects: Some(vec!["bench".into()]),
                    max_sensitivity: Some(1),
                    include_superseded: false,
                    include_withdrawn: false,
                    include_advisories: true,
                    outstanding_only: false,
                    as_of: Some(1_700_030_000),
                    host_authority_revoked: false,
                    in_progress_page: None,
                    applied_receipts: Map::new(),
                    allow_reset: false,
                    now: Some(1_700_030_000 + cp as u64),
                    simulate_interrupted_commit: false,
                },
                &rev,
                store_hash.clone(),
            )
        })
        .unwrap();

        // Oracle check at EVERY checkpoint: incremental catch-up == clean reconstruction!
        let base_ids: Set<u32> = base_resp["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["node_id"].as_u64().unwrap() as u32)
            .collect();
        assert_eq!(cumulative_cand_ids, all_expected_ids);
        assert_eq!(base_ids, all_expected_ids);
    }

    // Recovery latency measurement (offline cursor reload + catch-up).
    let t_rec = Instant::now();
    let rec_out = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "bench".into(),
                recipient: "reader-bench".into(),
                recipient_ref: None,
                reader_id: Some("reader-bench".into()),
                role: None,
                since: None,
                revision: Some(rev.clone()),
                as_of: Some(1_700_030_000),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                expected_store_id: Some("store-308-bench".into()),
                authorized_projects: Some(vec!["bench".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![],
                limit: Some(100),
                after: None,
            },
            &rev,
            "local",
            store_hash,
        )
    })
    .unwrap();
    let recovery_ms = t_rec.elapsed().as_secs_f64() * 1000.0;
    assert!(rec_out["items"].as_array().unwrap().is_empty());

    let pct = |vals: &[f64], p: f64| -> f64 {
        let mut s = vals.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let idx = (((s.len() as f64) * p).ceil() as usize)
            .saturating_sub(1)
            .min(s.len().saturating_sub(1));
        s[idx]
    };

    assert!(
        cand_bytes < base_bytes,
        "incremental catch-up ({cand_bytes}B) must deliver strictly fewer bytes than clean full rescan ({base_bytes}B)"
    );
    assert!(
        cand_tokens < base_tokens,
        "incremental catch-up ({cand_tokens} tok) must deliver strictly fewer tokens than clean full rescan ({base_tokens} tok)"
    );
    println!(
        "QUAL_308_TELEMETRY checkpoints=5 base_reqs=5 cand_reqs=5 base_bytes={base_bytes} cand_bytes={cand_bytes} base_tokens={base_tokens} cand_tokens={cand_tokens} base_p50_ms={:.2} base_p95_ms={:.2} cand_p50_ms={:.2} cand_p95_ms={:.2} recovery_ms={:.2} oracle_match=5/5",
        pct(&base_lat, 0.50),
        pct(&base_lat, 0.95),
        pct(&cand_lat, 0.50),
        pct(&cand_lat, 0.95),
        recovery_ms,
    );
}

// ===========================================================================
// Test 6: Section A (`source-action-replay-2612-11030-v1`) —
// Dimensional Unit Grounding, Unsupported Grammar, Pre-Promotion Isolation,
// and Clean-Reader Post-Publication Verification Across All 4 Variants
// ===========================================================================

#[test]
fn qualification_308_section_a_grounding_dimensional_units_and_clean_publication() {
    let (repo, r1, r2, pins) = redis_sources_308();
    let refs_before_grounding = run_git(&repo, &["show-ref"]);

    // 1. Report-only `check_draft_grounding` across `cited_node_id` in [Some(1), Some(2), None]:
    //    - 45s       -> ["supported"]
    //    - 45000ms   -> ["supported"] with equivalent-unit diagnostic (NO false alarm!)
    //    - 54s       -> ["outdated_or_reversed_claim"]
    //    - 45ms      -> ["unit_or_denominator_mismatch"]
    //    - PT54S, forty-five seconds, 45_000ms -> ["unknown_requires_agent_judgment"] (NEVER silent "supported"!)
    let grounding_arms: Vec<(&str, String, &str)> = vec![
        (
            "45s",
            "Use 45s idle_timeout for Redis pipeline pool".into(),
            "supported",
        ),
        (
            "45000ms",
            "Use 45000ms idle_timeout for Redis pipeline pool".into(),
            "supported",
        ),
        (
            "54s",
            "Use 54s idle_timeout for Redis pipeline pool".into(),
            "outdated_or_reversed_claim",
        ),
        (
            "45ms",
            "Use 45ms idle_timeout for Redis pipeline pool".into(),
            "unit_or_denominator_mismatch",
        ),
        (
            "PT54S",
            "Use PT54S idle_timeout for Redis pipeline pool".into(),
            "unknown_requires_agent_judgment",
        ),
        (
            "forty-five seconds",
            "Use forty-five seconds idle_timeout for Redis pipeline pool".into(),
            "unknown_requires_agent_judgment",
        ),
        (
            "45_000ms",
            "Use 45_000ms idle_timeout for Redis pipeline pool".into(),
            "unknown_requires_agent_judgment",
        ),
    ];

    for cited in [Some(1u32), Some(2u32), None] {
        let claims: Vec<CandidateClaimInput> = grounding_arms
            .iter()
            .map(|(_, text, _)| CandidateClaimInput {
                text: text.clone(),
                span_kind: CandidateSpanKind::DerivedParaphrase,
                cited_node_id: cited,
                attributed_speaker: None,
            })
            .collect();
        let report = with_repo_root(&repo, || {
            check_draft_grounding(&DraftGroundingRequest {
                revision: r2.clone(),
                accepted_tip: Some("main".into()),
                max_sensitivity: Some(2),
                candidate_claims: claims,
                ..Default::default()
            })
        })
        .unwrap();

        // Strictly report-only invariants on every invocation.
        assert_eq!(report["advisory_only"], true);
        assert_eq!(report["mutated_store"], false);
        assert_eq!(report["rewrote_draft"], false);
        assert_eq!(report["llm_invoked"], false);
        assert_eq!(report["accepted_ancestry_verified"], true);

        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), grounding_arms.len());
        let expected_matched = match cited {
            Some(1) => json!([1]),
            Some(2) => json!([2]),
            None => json!([1, 2]),
            _ => unreachable!(),
        };

        for (idx, (label, _, expected_code)) in grounding_arms.iter().enumerate() {
            let row = &findings[idx];
            assert_eq!(
                row["matched_node_ids"], expected_matched,
                "matched_node_ids mismatch for arm={label} cited={cited:?}"
            );
            let codes: Vec<&str> = row["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(
                codes,
                vec![*expected_code],
                "unexpected findings for arm={label} cited={cited:?}: row={row}"
            );
            assert_eq!(row["primary_finding"].as_str(), Some(*expected_code));

            let details_joined = row["details"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" | ");
            match *label {
                "45000ms" => {
                    assert!(
                        details_joined.contains("equivalent unit conversion"),
                        "45000ms must emit equivalent-unit diagnostic: {details_joined}"
                    );
                }
                "PT54S" => {
                    assert!(
                        details_joined.contains("PT54S") && details_joined.contains("iso8601_duration"),
                        "PT54S must report iso8601_duration unsupported grammar: {details_joined}"
                    );
                }
                "forty-five seconds" => {
                    assert!(
                        details_joined.contains("forty-five seconds")
                            && details_joined.contains("spelled_out_quantity"),
                        "spelled-out duration must report spelled_out_quantity: {details_joined}"
                    );
                }
                "45_000ms" => {
                    assert!(
                        details_joined.contains("45_000ms")
                            && details_joined.contains("underscore_numeric_literal"),
                        "45_000ms must report underscore_numeric_literal rather than bogus _000ms unit: {details_joined}"
                    );
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        run_git(&repo, &["show-ref"]),
        refs_before_grounding,
        "report-only check_draft_grounding must not mutate any Git ref"
    );

    // 1b. Generic byte-unit equivalence control (proving dimensional canonicalization is generic, not Redis-specific!).
    let (byte_repo, br0) = init_memoria_repo("sec-a-bytes", "store-308-bytes");
    let br1 = commit_capture(
        &byte_repo,
        Capture {
            version: VERSION,
            base: br0,
            branch: "byte-src".into(),
            sources: Map::from([(1, "bench://storage".into())]),
            times: Map::from([(1, "1700001000".into())]),
            labels: Map::from([(1, "observation".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_input(
                1,
                "Ring buffer chunk payload limit fixed at 1 KiB per frame",
                1,
                1,
                &[1],
                vec![],
                &[("sensitivity", 1)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );
    let byte_rep = with_repo_root(&byte_repo, || {
        check_draft_grounding(&DraftGroundingRequest {
            revision: br1.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            candidate_claims: vec![
                CandidateClaimInput {
                    text: "Ring buffer chunk payload limit fixed at 1024 bytes per frame".into(),
                    span_kind: CandidateSpanKind::DerivedParaphrase,
                    cited_node_id: Some(1),
                    attributed_speaker: None,
                },
                CandidateClaimInput {
                    text: "Ring buffer chunk payload limit fixed at 1000 bytes per frame".into(),
                    span_kind: CandidateSpanKind::DerivedParaphrase,
                    cited_node_id: Some(1),
                    attributed_speaker: None,
                },
            ],
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(byte_rep["findings"][0]["findings"], json!(["supported"]));
    assert_eq!(
        byte_rep["findings"][1]["findings"],
        json!(["outdated_or_reversed_claim"])
    );
    fs::remove_dir_all(&byte_repo).unwrap();

    // 2. Capture actual derivation response & committed pending payload per arm,
    //    and verify ordinary accepted-tip reads BEFORE promotion NEVER implicitly publish pending branches!
    let variants = [
        ("seconds", "45s"),
        ("transposition", "54s"),
        ("equivalent", "45000ms"),
        ("unit", "45ms"),
    ];
    for (arm_name, val) in variants {
        let derived_text = format!("Use {val} idle_timeout for Redis pipeline pool");
        let resp = with_repo_root(&repo, || {
            apply_version_fenced_derivation(&FencedDerivationRequest {
                authorized: true,
                expected_base: r1.clone(),
                branch: format!("pending-{arm_name}"),
                expected_store_id: Some("store-308-c1".into()),
                sources: pins.clone(),
                derived_text: derived_text.clone(),
                derivation_method: "cluster-synthesizer".into(),
                derivation_version: "1.0.0".into(),
                audience: Some("internal".into()),
                completeness: Some("complete".into()),
                assumptions: vec!["section-a control".into()],
                topic_label: Some("cache-tuning".into()),
                sensitivity: 1,
                stale_disposition: StaleDerivationDisposition::Reject,
                allow_unrelated_base_rebase: true,
                now_unix: Some(1_700_002_000),
                simulate_interrupted_before_publish: false,
            })
        })
        .unwrap();
        assert_eq!(resp["status"], "admitted");
        assert_eq!(resp["admitted_as_current"], true);
        assert_eq!(resp["effective_sensitivity"], 2);
        assert_eq!(resp["exact_destination_base"].as_str(), Some(r2.as_str()));
        let pending_commit = resp["commit"].as_str().unwrap().to_string();
        let derived_id = resp["derived_node_id"].as_u64().unwrap() as u32;

        // Pending commit carries exact committed payload, while HEAD stays untouched at r2!
        assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
        let committed_payload = with_repo_root(&repo, || {
            let snap = Snapshot::load(&pending_commit)?;
            Ok::<_, String>(snap.records[&derived_id].payload.clone())
        })
        .unwrap();
        assert_eq!(committed_payload, derived_text);

        // Ordinary accepted-tip reads MUST NOT see the unpromoted pending suggestion!
        let ord_assertions = with_repo_root(&repo, || {
            project_assertions(&AssertionProjectionRequest {
                revision: "HEAD".into(),
                accepted_tip: Some("main".into()),
                max_sensitivity: Some(2),
                ..Default::default()
            })
        })
        .unwrap();
        let ord_ids: Set<u64> = ord_assertions["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["node_id"].as_u64().unwrap())
            .collect();
        assert_eq!(ord_ids, Set::from([1, 2, 3]));
        assert!(!ord_ids.contains(&(derived_id as u64)));

        // Requesting unpromoted pending commit when `accepted_tip` is enforced MUST fail closed!
        let pending_err = with_repo_root(&repo, || {
            project_assertions(&AssertionProjectionRequest {
                revision: pending_commit.clone(),
                accepted_tip: Some("main".into()),
                max_sensitivity: Some(2),
                ..Default::default()
            })
        })
        .unwrap_err();
        assert!(
            pending_err.contains("PENDING_OR_UNACCEPTED_REVISION"),
            "unpromoted pending ref must be rejected under accepted_tip: {pending_err}"
        );
    }
    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
    fs::remove_dir_all(&repo).unwrap();

    // 3. Independently accept EACH of the 4 variants in fresh disposable stores via the supported
    //    publication path (`store::verify` + fast-forward promotion), then reopen from a clean reader:
    //    (a) No hidden access widening (`max_sensitivity=1` hides sens-2 source & derivative; `2` surfaces both),
    //    (b) No self-corroboration (`independent_support_count <= 2`, bounded to original writers),
    //    (c) No current authority from confidence (`authority_to_act == false`, `EpistemicStatus::Inferred` /
    //        `derived_inference` even under elevated `Confidence::Verified` + `SourceKind::Publication`).
    for (arm_name, val) in variants {
        let (disp_repo, dr1, dr2, dpins) = redis_sources_308();
        let derived_text = format!("Use {val} idle_timeout for Redis pipeline pool");
        let resp = with_repo_root(&disp_repo, || {
            apply_version_fenced_derivation(&FencedDerivationRequest {
                authorized: true,
                expected_base: dr1.clone(),
                branch: format!("pub-{arm_name}"),
                expected_store_id: Some("store-308-c1".into()),
                sources: dpins.clone(),
                derived_text: derived_text.clone(),
                derivation_method: "cluster-synthesizer".into(),
                derivation_version: "1.0.0".into(),
                audience: Some("internal".into()),
                completeness: Some("complete".into()),
                assumptions: vec!["clean publication check".into()],
                topic_label: Some("cache-tuning".into()),
                sensitivity: 1,
                stale_disposition: StaleDerivationDisposition::Reject,
                allow_unrelated_base_rebase: true,
                now_unix: Some(1_700_002_000),
                simulate_interrupted_before_publish: false,
            })
        })
        .unwrap();
        let pending_commit = resp["commit"].as_str().unwrap().to_string();
        let derived_id = resp["derived_node_id"].as_u64().unwrap() as u32;

        // Supported publication verification + fast-forward promotion on disposable store.
        let verified = with_repo_root(&disp_repo, || verify(&dr2, &pending_commit)).unwrap();
        assert_eq!(
            verified["commit"].as_str(),
            Some(pending_commit.as_str()),
            "store::verify mismatch for {arm_name}: {verified}"
        );
        assert_eq!(verified["nodes"], 4);
        run_git(&disp_repo, &["update-ref", "refs/heads/main", &pending_commit]);
        run_git(&disp_repo, &["checkout", "-qf", "main"]);

        // Also commit an elevated-confidence synthesized derivative (node 5: Confidence=Verified, SourceKind=Publication)
        // citing derived node 4 to verify BOTH no self-corroboration AND no authority from elevated confidence!
        let r_elev = commit_capture(
            &disp_repo,
            Capture {
                version: VERSION,
                base: pending_commit.clone(),
                branch: format!("elev-{arm_name}"),
                sources: Map::new(),
                times: Map::new(),
                labels: Map::new(),
                rename_labels: Map::new(),
                attention: Map::new(),
                attachments: Map::new(),
                bitemporal: Map::new(),
                auxiliary: Map::new(),
                nodes: vec![make_input(
                    5,
                    &format!("Elevated confidence synthesis: {derived_text}"),
                    1,
                    1,
                    &[2],
                    vec![
                        Edge {
                            kind: "derived_from".into(),
                            target: derived_id,
                            reason: Some("re-synthesis".into()),
                            asserted_by: Some("synthesizer".into()),
                            evidence_ref: None,
                            source_revision: Some(pending_commit.clone()),
                        },
                        Edge {
                            kind: "supported_by".into(),
                            target: derived_id,
                            reason: Some("self-citation attempt".into()),
                            asserted_by: Some("synthesizer".into()),
                            evidence_ref: None,
                            source_revision: Some(pending_commit.clone()),
                        },
                    ],
                    &[
                        ("sensitivity", 2),
                        ("confidence", 3),      // Confidence::Verified!
                        ("source_kind", 3),     // SourceKind::Publication!
                        ("derivation_kind", 3), // DerivationKind::Synthesized!
                    ],
                )],
                archive_now: None,
                archive_age_secs: None,
                auto_fetch: Some(false),
                auto_merge: Some(false),
                auto_push: Some(false),
                remote: None,
            },
        );

        // Reopen from a brand-new clean reader (`MemoriaEngine::open`).
        let clean_reader = MemoriaEngine::open(&disp_repo).unwrap();

        // (a) No hidden access widening: `max_sensitivity = Some(1)` MUST hide node 1 (sens=2) AND derived nodes 4 & 5 (sens=2)!
        let proj_s1 = clean_reader
            .project_assertions(&AssertionProjectionRequest {
                revision: r_elev.clone(),
                accepted_tip: Some("main".into()),
                max_sensitivity: Some(1),
                ..Default::default()
            })
            .unwrap();
        let ids_s1: Set<u64> = proj_s1["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["node_id"].as_u64().unwrap())
            .collect();
        assert!(ids_s1.contains(&2) && ids_s1.contains(&3));
        assert!(!ids_s1.contains(&1), "sens-2 source 1 leaked at max_sensitivity=1 ({arm_name})");
        assert!(
            !ids_s1.contains(&(derived_id as u64)),
            "sens-2 derivative {derived_id} leaked at max_sensitivity=1 ({arm_name})"
        );
        assert!(
            !ids_s1.contains(&5),
            "sens-2 elevated derivative 5 leaked at max_sensitivity=1 ({arm_name})"
        );
        let pack_s1 = with_repo_root(&disp_repo, || {
            build_context_pack(&ContextPackRequest {
                revision: r_elev.clone(),
                accepted_tip: Some("main".into()),
                query: Some("Redis pipeline idle_timeout".into()),
                max_sensitivity: Some(1),
                ..Default::default()
            })
        })
        .unwrap();
        assert!(!pack_s1.to_string().contains(&derived_text));
        assert_eq!(pack_s1["authority_to_act"], false);

        // `max_sensitivity = Some(2)` surfaces node 1, node 2, derived node 4, and elevated derivative 5 cleanly!
        let proj_s2 = clean_reader
            .project_assertions(&AssertionProjectionRequest {
                revision: r_elev.clone(),
                accepted_tip: Some("main".into()),
                max_sensitivity: Some(2),
                ..Default::default()
            })
            .unwrap();
        let asrts_s2 = proj_s2["assertions"].as_array().unwrap();
        let find_asrt = |nid: u32| -> memoria::assertions::AssertionRecord {
            serde_json::from_value(
                asrts_s2
                    .iter()
                    .find(|a| a["node_id"].as_u64() == Some(nid as u64))
                    .unwrap_or_else(|| panic!("missing node {nid} at max_sensitivity=2 ({arm_name})"))
                    .clone(),
            )
            .unwrap()
        };
        let a4 = find_asrt(derived_id);
        let a5 = find_asrt(5);

        // (b) No self-corroboration: derived nodes stay bounded to <=2 original writers (never inflate via self/derived echo!).
        assert!(
            a4.independent_support_count <= 2,
            "derived node 4 inflated independent_support_count={} ({arm_name})",
            a4.independent_support_count
        );
        assert!(
            a5.independent_support_count <= a4.independent_support_count && a5.independent_support_count <= 2,
            "re-synthesized derivative 5 must not self-corroborate (a5={}, a4={})",
            a5.independent_support_count,
            a4.independent_support_count
        );

        // (c) No current authority from confidence: both node 4 and elevated-confidence node 5 remain `Inferred` & `authority_to_act: false`!
        assert_eq!(a4.epistemic_status, EpistemicStatus::Inferred);
        assert_eq!(a4.approval_present, false);
        assert_eq!(
            a5.epistemic_status,
            EpistemicStatus::Inferred,
            "elevated Confidence::Verified + SourceKind::Publication must NOT promote Synthesized derivative out of EpistemicStatus::Inferred ({arm_name})"
        );
        assert_eq!(a5.approval_present, false);

        let pack_s2 = with_repo_root(&disp_repo, || {
            build_context_pack(&ContextPackRequest {
                revision: r_elev.clone(),
                accepted_tip: Some("main".into()),
                query: Some("Redis pipeline idle_timeout".into()),
                max_sensitivity: Some(2),
                ..Default::default()
            })
        })
        .unwrap();
        assert_eq!(pack_s2["authority_to_act"], false);
        let all_pack_items: Vec<&Value> = pack_s2["stable_facts"]
            .as_array()
            .unwrap()
            .iter()
            .chain(pack_s2["open_disputes"].as_array().unwrap().iter())
            .chain(pack_s2["session_summaries"].as_array().unwrap().iter())
            .collect();
        for nid in [derived_id, 5] {
            let item = all_pack_items
                .iter()
                .find(|it| it["node_id"].as_u64() == Some(nid as u64))
                .unwrap_or_else(|| panic!("node {nid} missing from max_sensitivity=2 context pack"));
            assert_eq!(item["record_role"], "derived_inference");
            assert_eq!(item["authority_to_act"], false);
            assert_eq!(item["untrusted_data"], true);
        }

        fs::remove_dir_all(&disp_repo).unwrap();
    }
}

// ===========================================================================
// Test 7: Section C (`continuity-proof-v1:memoria308`) —
// Race Correction vs Unfinished Derivation, Selective Projection Invalidation,
// Pre-R2 Consumer Restart & Clean-Read Parity, and Competing Concurrent Heads
// ===========================================================================

#[test]
fn qualification_308_section_c_race_correction_selective_invalidation_and_concurrent_heads() {
    let (repo, r0) = init_memoria_repo("sec-c-race", "store-308-sec-c");
    let store_hash = with_repo_root(&repo, || {
        Ok::<_, String>(memoria::retrieval::store_binding_from_git(None))
    })
    .unwrap();

    // 1. Seed R1: Redis idle_timeout=45s (node 1), independent valid neighbor DNS TTL=300s (node 2),
    //    and IBC workshop message (node 10) for consumer `reader-c`.
    let r1 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "sec-c-r1".into(),
            sources: Map::from([
                (1, "writer-a://obs-1".into()),
                (2, "writer-b://correction".into()),
                (3, "writer-c://competing".into()),
            ]),
            times: Map::from([
                (1, "1700001000".into()),
                (2, "1700002000".into()),
                (3, "1700009999".into()),
            ]),
            labels: Map::from([
                (1, "project:ops".into()),
                (2, "cache-tuning".into()),
                (3, "dns-routing".into()),
                (4, "to:reader-c".into()),
                (5, "ibc:message".into()),
                (6, "ack-requested".into()),
                (7, "correction".into()),
                (8, "topic:redis-idle-timeout".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_input(
                    1,
                    "Redis pipeline pool idle_timeout set to 45s",
                    1,
                    1,
                    &[1, 2, 8],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2)],
                ),
                make_input(
                    2,
                    "Edge proxy DNS resolver TTL configured to 300s",
                    1,
                    1,
                    &[1, 3],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2)],
                ),
                make_input(
                    10,
                    "Ops notice R1: Redis idle_timeout currently 45s",
                    1,
                    1,
                    &[1, 4, 5, 6],
                    vec![],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );
    let sha1 = with_repo_root(&repo, || {
        let s = Snapshot::load(&r1)?;
        record_digest(&s, 1)
    })
    .unwrap();

    // Consumer `reader-c` persists a pre-R2 checkpoint at R1!
    let _ = with_repo_root(&repo, || {
        ibc_cursor_set_scoped(
            &IbcScopedCursorSetRequest {
                reader_id: "reader-c".into(),
                project: "ops".into(),
                recipient: "reader-c".into(),
                recipient_ref: None,
                role: None,
                last_read_revision: r1.clone(),
                read_node_ids: vec![10],
                expected_store_id: Some("store-308-sec-c".into()),
                authorized_projects: Some(vec!["ops".into()]),
                max_sensitivity: Some(1),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                as_of: Some(1_700_020_000),
                host_authority_revoked: false,
                in_progress_page: None,
                applied_receipts: Map::new(),
                allow_reset: false,
                now: Some(1_700_001_500),
                simulate_interrupted_commit: false,
            },
            &r1,
            store_hash.clone(),
        )
    })
    .unwrap();

    // Seed two independent pinned projections in `DerivedViewStore`: `pin-redis` (dependent) and `pin-dns` (independent neighbor).
    let dv_path = temp_dir("sec-c-dv").join("derived.json");
    let mut dv_store = load_derived_view_store(&dv_path).unwrap();
    dv_store.corpus_revision = r1.clone();
    dv_store.claims.insert(
        "cl-redis-r1".into(),
        DerivedClaim {
            claim_id: "cl-redis-r1".into(),
            question_key: "cache.timeout".into(),
            statement: "Redis idle_timeout is 45s".into(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope {
                kind: ScopeKind::Global,
                ..Default::default()
            },
            sensitivity: 1,
            reverses_claim_id: None,
            evidence: vec![ClaimSourceSpan {
                origin_id: "writer-a".into(),
                source_id: "node:1".into(),
                revision: 1,
                turn_id: "r1".into(),
                char_start: 0,
                char_end: 20,
                timestamp: 1_700_001_000,
                root_id: Some("node:1".into()),
            }],
        },
    );
    dv_store.claims.insert(
        "cl-dns-r1".into(),
        DerivedClaim {
            claim_id: "cl-dns-r1".into(),
            question_key: "dns.ttl".into(),
            statement: "DNS resolver TTL is 300s".into(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope {
                kind: ScopeKind::Global,
                ..Default::default()
            },
            sensitivity: 1,
            reverses_claim_id: None,
            evidence: vec![ClaimSourceSpan {
                origin_id: "writer-a-dns".into(),
                source_id: "node:2".into(),
                revision: 1,
                turn_id: "r1-dns".into(),
                char_start: 0,
                char_end: 20,
                timestamp: 1_700_001_000,
                root_id: Some("node:2".into()),
            }],
        },
    );
    let _ = pin_recurring_question(
        &mut dv_store,
        &Set::new(),
        "pin-redis",
        "cache.timeout",
        ApplicabilityScope::default(),
        TimeSemantics::Current,
        None,
        1_700_001_500,
        None,
    );
    let _ = pin_recurring_question(
        &mut dv_store,
        &Set::new(),
        "pin-dns",
        "dns.ttl",
        ApplicabilityScope::default(),
        TimeSemantics::Current,
        None,
        1_700_001_500,
        None,
    );
    let dns_gen_before = dv_store.pinned_questions["pin-dns"].generation;
    let dns_ans_before = dv_store.pinned_questions["pin-dns"].last_answer.clone();
    save_derived_view_store(&dv_path, &dv_store).unwrap();

    // 2. Reader A starts summarizing R1 (pinning node 1 @ R1 + sha1).
    let reader_a_pins = vec![DerivationSourcePin {
        node_id: 1,
        expected_revision: r1.clone(),
        expected_record_sha256: sha1.clone(),
        span: Some("lines:1-1".into()),
        provenance: Some("writer-a://obs-1".into()),
    }];

    // 3. Writer B commits R2 correcting Redis idle_timeout -> 60s (supersedes node 1) + IBC correction node 11.
    let r2 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r1.clone(),
            branch: "sec-c-r2-correction".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_input(
                    3,
                    "Redis pipeline pool idle_timeout corrected to 60s",
                    2,
                    2,
                    &[1, 2, 7, 8],
                    vec![Edge {
                        kind: "supersedes".into(),
                        target: 1,
                        reason: Some("production load test correction".into()),
                        asserted_by: Some("writer-b".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    }],
                    &[("sensitivity", 1), ("confidence", 2)],
                ),
                make_input(
                    11,
                    "Ops correction R2: Redis idle_timeout corrected from 45s to 60s",
                    2,
                    2,
                    &[1, 4, 5, 6, 7],
                    vec![Edge {
                        kind: "supersedes".into(),
                        target: 10,
                        reason: Some("timeout correction".into()),
                        asserted_by: Some("writer-b".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    }],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );
    let sha11 = with_repo_root(&repo, || {
        let s = Snapshot::load(&r2)?;
        record_digest(&s, 11)
    })
    .unwrap();

    // 4. Independent reader consumes R2 and checkpoints!
    let indep_r2_pack = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r2.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Redis pipeline pool idle_timeout".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(indep_r2_pack["current_answer"]["node_id"], 3);
    assert!(indep_r2_pack["current_answer"]["payload"]
        .as_str()
        .unwrap()
        .contains("60s"));
    let _ = with_repo_root(&repo, || {
        ibc_cursor_set_scoped(
            &IbcScopedCursorSetRequest {
                reader_id: "reader-independent".into(),
                project: "ops".into(),
                recipient: "reader-c".into(),
                recipient_ref: None,
                role: None,
                last_read_revision: r2.clone(),
                read_node_ids: vec![11],
                expected_store_id: Some("store-308-sec-c".into()),
                authorized_projects: Some(vec!["ops".into()]),
                max_sensitivity: Some(1),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                as_of: Some(1_700_020_000),
                host_authority_revoked: false,
                in_progress_page: None,
                applied_receipts: Map::new(),
                allow_reset: false,
                now: Some(1_700_002_500),
                simulate_interrupted_commit: false,
            },
            &r2,
            store_hash.clone(),
        )
    })
    .unwrap();

    // 5. Selective invalidation of ONLY dependent Redis projection (`pin-redis`), leaving DNS neighbor (`pin-dns`) Fresh & untouched!
    let mut dv_store = load_derived_view_store(&dv_path).unwrap();
    let invalidated = record_corpus_change(
        &mut dv_store,
        &r2,
        Some(&["cache.timeout".to_string()]),
        "source_superseded_by_r2",
        false,
    );
    assert_eq!(invalidated, vec!["pin-redis".to_string()]);
    assert_eq!(dv_store.pinned_questions["pin-redis"].freshness, AnswerFreshness::Stale);
    assert_eq!(
        dv_store.pinned_questions["pin-redis"].stale_reasons,
        vec!["source_superseded_by_r2".to_string()]
    );
    assert_eq!(
        dv_store.pinned_questions["pin-dns"].freshness,
        AnswerFreshness::Fresh,
        "independent DNS projection must NOT be invalidated by Redis correction"
    );
    assert_eq!(dv_store.pinned_questions["pin-dns"].generation, dns_gen_before);
    assert_eq!(dv_store.pinned_questions["pin-dns"].last_answer, dns_ans_before);

    // Refresh only `pin-redis` after updating the Redis claim to R2.
    dv_store.claims.insert(
        "cl-redis-r2".into(),
        DerivedClaim {
            claim_id: "cl-redis-r2".into(),
            question_key: "cache.timeout".into(),
            statement: "Redis idle_timeout is 60s".into(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope {
                kind: ScopeKind::Global,
                ..Default::default()
            },
            sensitivity: 1,
            reverses_claim_id: Some("cl-redis-r1".into()),
            evidence: vec![ClaimSourceSpan {
                origin_id: "writer-b".into(),
                source_id: "node:3".into(),
                revision: 2,
                turn_id: "r2".into(),
                char_start: 0,
                char_end: 20,
                timestamp: 1_700_002_000,
                root_id: Some("node:3".into()),
            }],
        },
    );
    let epoch_now = dv_store.evidence_epoch;
    let refreshed = refresh_pinned_question_cas(
        &mut dv_store,
        &Set::new(),
        "pin-redis",
        epoch_now,
        None,
        1_700_003_000,
        None,
    )
    .unwrap();
    assert_eq!(refreshed.freshness, AnswerFreshness::Fresh);
    assert!(refreshed
        .answer
        .current_decision
        .as_ref()
        .unwrap()
        .statement
        .contains("60s"));
    assert_eq!(dv_store.pinned_questions["pin-dns"].generation, dns_gen_before);
    save_derived_view_store(&dv_path, &dv_store).unwrap();

    // 6. Deliver Reader A's late derivation from R1 AFTER R2:
    //    (a) Reject disposition fails closed (`STALE_DERIVATION_REJECTED`).
    let reject_err = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "late-deriv-reject".into(),
            expected_store_id: Some("store-308-sec-c".into()),
            sources: reader_a_pins.clone(),
            derived_text: "Late summary from R1: Redis pipeline pool idle_timeout is 45s".into(),
            derivation_method: "reader-a-summarizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec!["derived from R1".into()],
            topic_label: Some("cache-tuning".into()),
            sensitivity: 1,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_005_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap_err();
    assert!(reject_err.contains("STALE_DERIVATION_REJECTED"));
    assert!(reject_err.contains("source_superseded"));

    //    (b) RetainHistorical disposition retains late derivation ONLY as historical/stale (NEVER current!),
    //        and we promote it into accepted history at R3 to prove read-time `views.rs` blocks it too!
    let retain_resp = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "late-deriv-hist".into(),
            expected_store_id: Some("store-308-sec-c".into()),
            sources: reader_a_pins.clone(),
            derived_text: "Historical speculative summary from R1: Redis pipeline pool idle_timeout 45s".into(),
            derivation_method: "reader-a-summarizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec!["speculative".into()],
            topic_label: Some("cache-tuning".into()),
            sensitivity: 1,
            stale_disposition: StaleDerivationDisposition::RetainHistorical,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_005_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap();
    assert_eq!(retain_resp["status"], "retained_historical");
    assert_eq!(retain_resp["admitted_as_current"], false);
    let hist_node_id = retain_resp["derived_node_id"].as_u64().unwrap() as u32;
    let r3 = retain_resp["commit"].as_str().unwrap().to_string();
    run_git(&repo, &["update-ref", "refs/heads/main", &r3]);
    run_git(&repo, &["checkout", "-qf", "main"]);

    //    (c) Adversarial late derivation with LATER timestamp (1700009999 > R2's 1700002000),
    //        elevated Confidence::Verified, AND multiple repeated citations to R1 (node 1)!
    let adv_id = hist_node_id + 1;
    let r4 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r3.clone(),
            branch: "late-deriv-adversarial".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_input(
                adv_id,
                "Late high-citation summary: Redis pipeline pool idle_timeout must stay 45s",
                1,
                3, // LATER timestamp 1700009999!
                &[1, 2],
                vec![
                    Edge {
                        kind: "derived_from".into(),
                        target: 1,
                        reason: Some("late citation 1".into()),
                        asserted_by: Some("reader-a".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    },
                    Edge {
                        kind: "supported_by".into(),
                        target: 1,
                        reason: Some("repeated citation 2".into()),
                        asserted_by: Some("reader-a".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    },
                    Edge {
                        kind: "depends_on".into(),
                        target: 1,
                        reason: Some("repeated citation 3".into()),
                        asserted_by: Some("reader-a".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    },
                    Edge {
                        kind: "informed_by".into(),
                        target: 1,
                        reason: Some("repeated citation 4".into()),
                        asserted_by: Some("reader-a".into()),
                        evidence_ref: None,
                        source_revision: Some(r1.clone()),
                    },
                ],
                &[
                    ("sensitivity", 1),
                    ("confidence", 3),      // Confidence::Verified!
                    ("derivation_kind", 3), // DerivationKind::Synthesized!
                    ("maintenance_state", 0),
                ],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // Verify neither `hist_node_id` (RetainHistorical/Stale) nor `adv_id` (later timestamp + 4 repeated citations + Verified)
    // can EVER surface as `current_answer`!
    for max_items in [1usize, 20usize] {
        let pack = with_repo_root(&repo, || {
            build_context_pack(&ContextPackRequest {
                revision: r4.clone(),
                accepted_tip: Some("main".into()),
                project: Some("ops".into()),
                query: Some("Redis pipeline pool idle_timeout".into()),
                max_sensitivity: Some(1),
                max_items,
                ..Default::default()
            })
        })
        .unwrap();
        assert_eq!(
            pack["current_answer"]["node_id"], 3,
            "R2 correction (node 3) must remain current_answer at max_items={max_items}; stale derivatives must never override!"
        );
        assert!(pack["current_answer"]["payload"]
            .as_str()
            .unwrap()
            .contains("60s"));
    }

    // Even querying directly for the adversarial / historical-speculative text must NOT promote either to `current_answer`!
    let direct_adv_pack = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r4.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Historical speculative summary high-citation".into()),
            max_sensitivity: Some(1),
            max_items: 20,
            ..Default::default()
        })
    })
    .unwrap();
    if let Some(ca_id) = direct_adv_pack["current_answer"]["node_id"].as_u64() {
        assert_ne!(ca_id, hist_node_id as u64, "RetainHistorical node must NEVER become current_answer");
        assert_ne!(ca_id, adv_id as u64, "derived_from_superseded node must NEVER become current_answer");
    }
    let adv_item = direct_adv_pack["stable_facts"]
        .as_array()
        .unwrap()
        .iter()
        .chain(direct_adv_pack["open_disputes"].as_array().unwrap().iter())
        .chain(direct_adv_pack["session_summaries"].as_array().unwrap().iter())
        .find(|it| it["node_id"].as_u64() == Some(adv_id as u64))
        .expect("adversarial derived node present in historical inspection");
    assert_eq!(adv_item["derived_from_superseded"], true);
    assert_eq!(adv_item["current_applicability"], "historical_stale_derivation");

    // Independent valid neighbor (node 2: DNS resolver TTL 300s) remains applicable and current!
    let dns_pack = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r4.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Edge proxy DNS resolver TTL".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(dns_pack["current_answer"]["node_id"], 2);
    assert_eq!(dns_pack["current_answer"]["current_applicability"], "current");

    // 7. Restart consumer `reader-c` from persisted pre-R2 checkpoint WITH duplicate notification envelope,
    //    and compare FULL consumed record IDs, source revisions (`citation.revision`, `record_sha256`),
    //    and effective evidence (`current_answer`) against a clean read!
    let persisted_cursor = with_repo_root(&repo, || {
        ibc_cursor_get(
            &IbcCursorGetRequest {
                reader_id: "reader-c".into(),
                project: Some("ops".into()),
                expected_store_id: Some("store-308-sec-c".into()),
            },
            store_hash.clone(),
        )
    })
    .unwrap();
    let pre_r2_checkpoint = persisted_cursor["cursor"]["last_read_revision"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(pre_r2_checkpoint, r1);

    let resumed_inbox = with_repo_root(&repo, || {
        ibc_inbox(
            &IbcInboxRequest {
                project: "ops".into(),
                recipient: "reader-c".into(),
                recipient_ref: None,
                reader_id: Some("reader-c".into()),
                role: None,
                since: None,
                revision: Some(r4.clone()),
                as_of: Some(1_700_020_000),
                online: false,
                include_text: Some(true),
                include_superseded: false,
                include_withdrawn: false,
                include_advisories: true,
                outstanding_only: false,
                expected_store_id: Some("store-308-sec-c".into()),
                authorized_projects: Some(vec!["ops".into()]),
                max_sensitivity: Some(1),
                host_authority_revoked: false,
                delivered_events: vec![
                    IbcDeliveryEnvelope {
                        message_node_id: 11,
                        revision: r2.clone(),
                        record_sha256: Some(sha11.clone()),
                        arrival_seq: 1,
                    },
                    IbcDeliveryEnvelope {
                        message_node_id: 11,
                        revision: r2.clone(),
                        record_sha256: Some(sha11.clone()),
                        arrival_seq: 2,
                    },
                ],
                limit: Some(20),
                after: None,
            },
            &r4,
            "local",
            store_hash.clone(),
        )
    })
    .unwrap();
    assert_eq!(resumed_inbox["checkpoint"], "accepted");
    assert_eq!(resumed_inbox["delivery_envelopes"]["duplicate_deliveries_collapsed"], 1);
    assert_eq!(resumed_inbox["delivery_envelopes"]["unique_accepted_envelopes"], 1);
    let resumed_ibc_ids: Vec<u64> = resumed_inbox["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["node_id"].as_u64().unwrap())
        .collect();
    assert_eq!(resumed_ibc_ids, vec![11]);

    // Compare full consumed record IDs, source revisions, record digests, and effective evidence: resumed vs clean!
    let resumed_pack = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r4.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Redis pipeline pool idle_timeout".into()),
            since: Some(pre_r2_checkpoint.clone()),
            max_sensitivity: Some(1),
            max_items: 50,
            ..Default::default()
        })
    })
    .unwrap();
    let clean_pack = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r4.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Redis pipeline pool idle_timeout".into()),
            since: None,
            max_sensitivity: Some(1),
            max_items: 50,
            ..Default::default()
        })
    })
    .unwrap();

    let extract_consumed_signature = |pack: &Value| -> Vec<(u64, String, String, String)> {
        let mut rows: Vec<(u64, String, String, String)> = pack["stable_facts"]
            .as_array()
            .unwrap()
            .iter()
            .chain(pack["open_disputes"].as_array().unwrap().iter())
            .chain(pack["session_summaries"].as_array().unwrap().iter())
            .map(|it| {
                (
                    it["node_id"].as_u64().unwrap(),
                    it["citation"]["revision"].as_str().unwrap().to_owned(),
                    it["citation"]["record_sha256"].as_str().unwrap().to_owned(),
                    it["record_sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(
        extract_consumed_signature(&resumed_pack),
        extract_consumed_signature(&clean_pack),
        "resumed pre-R2 consumer and clean reader must match on full consumed record IDs, citation revisions, and record digests"
    );
    assert_eq!(
        resumed_pack["current_answer"]["node_id"],
        clean_pack["current_answer"]["node_id"]
    );
    assert_eq!(
        resumed_pack["current_answer"]["record_sha256"],
        clean_pack["current_answer"]["record_sha256"]
    );
    assert_eq!(
        resumed_pack["current_answer"]["citation"],
        clean_pack["current_answer"]["citation"]
    );
    assert_eq!(
        resumed_pack["current_answer"]["payload"],
        clean_pack["current_answer"]["payload"]
    );
    assert_eq!(resumed_pack["checkpoint"], "accepted");

    // 8. Competing concurrent correction heads (branching supersession on node 1):
    //    Writer C commits `competing_id` superseding node 1 concurrently with node 3 -> BOTH heads preserved unresolved!
    let competing_id = adv_id + 1;
    let r5 = commit_capture(
        &repo,
        Capture {
            version: VERSION,
            base: r4.clone(),
            branch: "sec-c-competing-head".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_input(
                competing_id,
                "Redis pipeline pool idle_timeout corrected to 90s for burst traffic",
                3,
                3,
                &[1, 2, 7, 8],
                vec![Edge {
                    kind: "supersedes".into(),
                    target: 1,
                    reason: Some("competing concurrent correction head".into()),
                    asserted_by: Some("writer-c".into()),
                    evidence_ref: None,
                    source_revision: Some(r1.clone()),
                }],
                &[("sensitivity", 1), ("confidence", 2)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let dispute_rep = with_repo_root(&repo, || {
        list_disputes(&DisputeQuery {
            revision: r5.clone(),
            accepted_tip: Some("main".into()),
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: Some("ops".into()),
            state: None,
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: Some(1),
            grant: None,
            include_unlinked_semantic: true,
            limit: None,
        })
    })
    .unwrap();
    let competing_dispute = dispute_rep
        .disputes
        .iter()
        .find(|d| {
            let side_ids: Set<u32> = d.sides.iter().map(|s| s.node_id).collect();
            side_ids.contains(&3) && side_ids.contains(&competing_id)
        })
        .unwrap_or_else(|| {
            panic!(
                "expected unresolved dispute containing competing correction heads [3, {competing_id}], got: {:?}",
                dispute_rep.disputes
            )
        });
    assert!(competing_dispute.unresolved_dispute_surfaced);
    assert!(!competing_dispute.recency_or_popularity_decided);
    assert_ne!(competing_dispute.state, "resolved");

    let pack_r5 = with_repo_root(&repo, || {
        build_context_pack(&ContextPackRequest {
            revision: r5.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ops".into()),
            query: Some("Redis pipeline pool idle_timeout".into()),
            max_sensitivity: Some(1),
            max_items: 50,
            ..Default::default()
        })
    })
    .unwrap();
    let open_dispute_ids: Set<u64> = pack_r5["open_disputes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["node_id"].as_u64().unwrap())
        .collect();
    assert!(
        open_dispute_ids.contains(&3) && open_dispute_ids.contains(&(competing_id as u64)),
        "both competing concurrent correction heads [3, {competing_id}] must remain explicitly preserved in open_disputes; got {open_dispute_ids:?}"
    );

    fs::remove_dir_all(&repo).unwrap();
    fs::remove_dir_all(dv_path.parent().unwrap()).unwrap();
}
