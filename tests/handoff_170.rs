//! Comprehensive end-to-end qualification suite for `DecapodLabs/memoria#170`:
//! "Resume a project from a bounded, role-scoped handoff with changes since the last accepted snapshot"
//!
//! Covers ALL remaining `#170` requirements and comments across **Embedded Rust API**
//! (`MemoriaEngine`), **compiled CLI** (`memoria`), and **native stdio MCP** (`memoria mcp serve`):
//! 1. Role-scoped bounded handoff integrating `#169` IBC messages, `#176` commitments,
//!    `#171` withdrawals/corrections/owner-approved preferences, `#177` alias reassignment,
//!    `#178` incomplete derived index diagnostics, and scope-before-ranking confidentiality boundary.
//! 2. Exact `#243` limit-one correction control (`101 ms` vs `107 ms`) with older derived summary
//!    and revoked correction uncertainty across CLI, native MCP, and embedded reads (preserving `#230`).
//! 3. Three-fact Reliance Recovery (`explicit_dependency` vs `advisory_citation`, `unknown` stays
//!    `unknown`, untrusted outcome reports across revisions/stores, one-item budget & revoked evidence).
//! 4. `DerivationKind::Unknown -> "unknown_derivation"`, dead-session cross-client experiential cycle,
//!    and outcome-informed handoff comparison (preserving failed attempts and applicability conditions).
//! 5. Portable walkthrough & investigation durable references (`NodeKind::Reference`, zero new record
//!    kinds, zero Darkmatter dep, zero GUI) + 4-arm comparison (Full Replay vs Markdown Handoff vs
//!    Bounded Recall vs Walkthrough-Assisted Handoff, including an explicit Full-Replay-Wins case)
//!    and runbook-replay vs scoped-projection comparison.
//!
//! 100% pure Rust (`#![forbid(unsafe_code)]`), hermetic temp repos, zero private data,
//! zero LLM invocations (`llm_invoked == false`).
#![forbid(unsafe_code)]

use memoria::{
    archive::build_index,
    assertions::{AssertionProjectionRequest, CandidateClaimInput, CandidateSpanKind, DraftGroundingRequest},
    bitemporal::{ApplicabilityScope, BitemporalRecord, ScopeKind, TemporalEnvelope, TemporalPoint},
    engine::{AuxiliaryRecord, MemoriaEngine},
    intake_profiles::{apply_profile_intake, ProfileCaptureRequest},
    provenance::{
        CaptureMode, ConversationCaptureRequest, ConversationNoteInput, EpistemicRole,
        SourceAccessState, TurnSpan, UrlCredentialPolicy,
    },
    review::ReviewRequest,
    schema::explicit_form_from_logical_map,
    scoped_edits::LocalWithdrawRequest,
    store::{with_repo_root, Attention, Capture, Context, Edge, Input, Snapshot},
    views::{
        ContextPackRequest, DeliveredEvidenceRecord, ScopedContextPackRequest,
        VerificationClaimRecord, ViewDescriptor, ViewEvalRequest, ViewOutputFormat,
        CONTEXT_PACK_SCHEMA_VERSION, VIEW_SCHEMA_VERSION,
    },
    VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap as Map,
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let git_bin = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let mut cmd = Command::new(&git_bin);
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
        .env("GIT_AUTHOR_NAME", "Handoff170")
        .env("GIT_AUTHOR_EMAIL", "handoff170@example.invalid")
        .env("GIT_COMMITTER_NAME", "Handoff170")
        .env("GIT_COMMITTER_EMAIL", "handoff170@example.invalid")
        .output()
        .expect("git failed");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "memoria-h170-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let fx = Fixture(dir.clone());
    run_git(&dir, &["init", "-q", "-b", "main"]);
    run_git(&dir, &["config", "user.name", "Handoff170"]);
    run_git(&dir, &["config", "user.email", "handoff170@example.invalid"]);
    run_git(&dir, &["config", "memoria.storeId", &format!("store-{label}")]);
    fs::write(dir.join("README.md"), format!("# Handoff 170 ({label})\n")).unwrap();
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-qm", "init"]);
    fx
}

fn clone_repo(src: &Path, label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "memoria-h170-clone-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    let git_bin = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let mut cmd = Command::new(&git_bin);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
        .args([
            "clone",
            "-q",
            src.to_string_lossy().as_ref(),
            dir.to_string_lossy().as_ref(),
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git clone failed");
    assert!(
        out.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    run_git(&dir, &["config", "user.name", "Handoff170Clone"]);
    run_git(
        &dir,
        &["config", "user.email", "handoff170-clone@example.invalid"],
    );
    Fixture(dir)
}

fn run_cli(dir: &Path, args: &[&str], stdin_json: Option<&Value>, expect_ok: bool) -> Value {
    let mut cmd = Command::new(bin());
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Handoff170")
        .env("GIT_AUTHOR_EMAIL", "handoff170@example.invalid")
        .env("GIT_COMMITTER_NAME", "Handoff170")
        .env("GIT_COMMITTER_EMAIL", "handoff170@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria cli");
    if let Some(v) = stdin_json {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(v).unwrap())
            .unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        expect_ok,
        "memoria {args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = if expect_ok { &out.stdout } else { &out.stderr };
    serde_json::from_slice(raw).expect("valid json from memoria cli")
}

fn run_mcp_call(store: &Path, tool_name: &str, arguments: Value) -> Value {
    let mut cmd = Command::new(bin());
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .args([
            "--store",
            store.to_str().unwrap(),
            "mcp",
            "serve",
            "--framing",
            "jsonl",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp serve");
    {
        let stdin = child.stdin.as_mut().unwrap();
        let init_msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        });
        let call_msg = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments}
        });
        let shut_msg = json!({"jsonrpc": "2.0", "id": 3, "method": "shutdown"});
        writeln!(stdin, "{init_msg}").unwrap();
        writeln!(stdin, "{call_msg}").unwrap();
        writeln!(stdin, "{shut_msg}").unwrap();
    }
    let out = child.wait_with_output().expect("wait mcp serve");
    assert!(
        out.status.success(),
        "mcp serve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect();
    assert!(lines.len() >= 2, "expected initialize + tools/call responses");
    lines[1]["result"].clone()
}

fn cls(entries: &[(&str, u8)]) -> Value {
    let m: Map<String, u8> = entries.iter().map(|(k, v)| ((*k).into(), *v)).collect();
    explicit_form_from_logical_map(&m).expect("valid 14D classification")
}

fn commit_main(dir: &Path, commit: &str) {
    run_git(dir, &["reset", "--hard", "-q", commit]);
}

fn edge(
    kind: &str,
    target: u32,
    reason: Option<&str>,
    asserted_by: Option<&str>,
    evidence_ref: Option<&str>,
    source_revision: Option<&str>,
) -> Edge {
    Edge {
        kind: kind.to_string(),
        target,
        reason: reason.map(str::to_string),
        asserted_by: asserted_by.map(str::to_string),
        evidence_ref: evidence_ref.map(str::to_string),
        source_revision: source_revision.map(str::to_string),
    }
}

fn input_node(
    id: u32,
    payload: &str,
    source: u32,
    time: u32,
    labels: &[u32],
    edges: Vec<Edge>,
    class_entries: &[(&str, u8)],
) -> Input {
    Input {
        id,
        payload: payload.to_string(),
        source,
        time,
        metadata: Map::new(),
        classification: Some(cls(class_entries)),
        context: Context {
            provenance: format!("h170:node:{id}"),
            labels: labels.iter().copied().collect(),
            edges,
        },
        replaces: false,
    }
}

fn collect_pack_ids(pack: &Value) -> Vec<u32> {
    let mut ids = Vec::new();
    for key in ["stable_facts", "open_disputes", "commitments", "session_summaries"] {
        if let Some(arr) = pack[key].as_array() {
            for item in arr {
                if let Some(id) = item["node_id"].as_u64() {
                    ids.push(id as u32);
                }
            }
        }
    }
    ids
}

fn aux_with_meta(node_id: u32, body: &str, meta: Map<String, Value>) -> AuxiliaryRecord {
    let mut rec = AuxiliaryRecord::with_long_body(node_id, None, body.to_owned());
    rec.metadata = meta;
    rec
}

fn find_pack_item(pack: &Value, target_id: u32) -> Option<&Value> {
    for key in ["stable_facts", "open_disputes", "commitments", "session_summaries"] {
        if let Some(arr) = pack[key].as_array() {
            for item in arr {
                if item["node_id"].as_u64() == Some(u64::from(target_id)) {
                    return Some(item);
                }
            }
        }
    }
    None
}

// ============================================================================
// TEST 1: Role-scoped bounded handoff integrating #169 IBC, #176 commitments,
//         #171 withdrawals/preferences, #177 aliases, #178 index diagnostics,
//         and scope-before-ranking isolation across Embedded, CLI, and MCP.
// ============================================================================
#[test]
fn handoff_170_role_scoped_ibc_commitments_withdrawals_alias_index_and_isolation() {
    let fx = init_repo("role-ibc-170");
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    let long_passage = "Full supporting passage for node 102: Regional failover drill proved that \
        keeping synchronous quorum writes on primary-a avoids split-brain during transient BGP flaps \
        and requires operator sign-off before promoting standby-b.";

    // rev1: preferences (owner-approved vs unverified), decisions, questions, blockers,
    // #176 commitments (originating request + 3 commitments), #169 IBC messages (to:alice vs to:bob),
    // role-scoped records (role:backend vs role:frontend), #177 alias binding (pat @ 1700),
    // cross-project canary (project:secret-client), restricted sensitivity-3 canary.
    let cap1 = engine
        .capture(Capture {
            version: VERSION,
            base: base0,
            branch: "h170-r1".into(),
            sources: Map::from([
                (1, "owner://preferences".into()),
                (2, "adr://atlas/architecture".into()),
                (3, "ibc://agent-planner".into()),
                (4, "vault://secret-client".into()),
            ]),
            times: Map::from([(1, "1700".into())]),
            labels: Map::from([
                (1, "project:atlas".into()),
                (2, "preference".into()),
                (3, "owner-approved".into()),
                (4, "decision".into()),
                (5, "question".into()),
                (6, "blocker".into()),
                (7, "commitment".into()),
                (8, "owner:alice".into()),
                (9, "due:2000".into()),
                (10, "session-summary".into()),
                (11, "role:backend".into()),
                (12, "role:frontend".into()),
                (13, "to:alice".into()),
                (14, "to:bob".into()),
                (15, "ibc:message".into()),
                (16, "thread:t-atlas-1".into()),
                (17, "ack-requested".into()),
                (18, "alias:release-lead".into()),
                (19, "entity:pat".into()),
                (20, "from:1500".into()),
                (21, "until:2200".into()),
                (22, "confirmed".into()),
                (23, "project:secret-client".into()),
                (24, "correction".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::from([(102, Attention::Active)]),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::from([(
                102,
                aux_with_meta(102, long_passage, Map::new()),
            )]),
            nodes: vec![
                // 100: Verified owner-approved preference
                input_node(
                    100,
                    "Owner preference: all schema migrations require zero-downtime dual-write phase",
                    1,
                    1,
                    &[1, 2, 3],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 13), ("derivation_kind", 0)],
                ),
                // 101: Unverified preference suggestion (not owner-approved!)
                input_node(
                    101,
                    "Unverified preference suggestion: switch logging output to XML format",
                    2,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 1), ("node_kind", 13), ("derivation_kind", 3)],
                ),
                // 102: Active backend decision with full auxiliary passage
                input_node(
                    102,
                    "Atlas backend decision: keep synchronous quorum writes on primary-a during failover",
                    2,
                    1,
                    &[1, 4, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 103: Decision that will be invalidated/superseded in rev2
                input_node(
                    103,
                    "Atlas backend decision: cache auth tokens locally for 60 minutes",
                    2,
                    1,
                    &[1, 4, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 104: Note that will be explicitly withdrawn in rev2 (#171)
                input_node(
                    104,
                    "Atlas backend note: disable TLS hostname verification on internal mesh",
                    2,
                    1,
                    &[1, 4, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 105: Outstanding question
                input_node(
                    105,
                    "Open question: should canary rollout pause automatically at 0.5% error rate?",
                    2,
                    1,
                    &[1, 5, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 1), ("node_kind", 3), ("derivation_kind", 0)],
                ),
                // 106: Blocker
                input_node(
                    106,
                    "Blocker: staging KMS key policy blocks automated rotation dry-run",
                    2,
                    1,
                    &[1, 6, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                // 107: Originating request for #176 commitments
                input_node(
                    107,
                    "Originating request REQ-176: prepare Atlas v2 cutover checklist and rollback test",
                    2,
                    1,
                    &[1, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 0), ("derivation_kind", 0)],
                ),
                // 108: Commitment A (will remain waiting/overdue)
                input_node(
                    108,
                    "Commitment A: complete Atlas v2 rollback verification drill",
                    2,
                    1,
                    &[1, 7, 8, 9, 11],
                    vec![edge("derived_from", 107, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 9), ("derivation_kind", 0)],
                ),
                // 109: Commitment B (will be fulfilled in rev2!)
                input_node(
                    109,
                    "Commitment B: publish Atlas v2 cutover checklist",
                    2,
                    1,
                    &[1, 7, 8, 9, 11],
                    vec![edge("derived_from", 107, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 9), ("derivation_kind", 0)],
                ),
                // 110: Commitment C (will be cancelled in rev2!)
                input_node(
                    110,
                    "Commitment C: provision legacy memcached sidecar",
                    2,
                    1,
                    &[1, 7, 8, 9, 11],
                    vec![edge("derived_from", 107, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 9), ("derivation_kind", 0)],
                ),
                // 111: Session summary (must be separated from stable facts!)
                input_node(
                    111,
                    "Session summary: brief sync notes from sprint 12 backend handoff",
                    2,
                    1,
                    &[1, 10, 11],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 1), ("node_kind", 0), ("derivation_kind", 2)],
                ),
                // 112: Addressed #169 IBC message for Alice (role:backend)
                input_node(
                    112,
                    "IBC to Alice: verify staging KMS blocker before Friday release cut",
                    3,
                    1,
                    &[1, 11, 13, 15, 16, 17],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 0), ("derivation_kind", 0)],
                ),
                // 113: Addressed #169 IBC message for Bob (MUST NOT leak to Alice!)
                input_node(
                    113,
                    "IBC_BOB_ONLY_CANARY_170: private handoff note addressed only to Bob",
                    3,
                    1,
                    &[1, 11, 14, 15],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 0), ("derivation_kind", 0)],
                ),
                // 114: Role-frontend record (MUST NOT leak to role:backend!)
                input_node(
                    114,
                    "FRONTEND_ROLE_CANARY_170: CSS token migration palette for checkout UI",
                    2,
                    1,
                    &[1, 4, 12],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 115: #177 Alias binding at T=1700 (release-lead -> pat)
                input_node(
                    115,
                    "Alias binding: release-lead is Pat from 1500 until 2200",
                    2,
                    1,
                    &[1, 18, 19, 20, 21, 22],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                // 190: Cross-project canary (project:secret-client)
                input_node(
                    190,
                    "CROSS_CLIENT_PROJECT_CANARY_170: confidential M&A valuation for client X",
                    4,
                    1,
                    &[23, 4],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 191: Restricted sensitivity-3 canary inside project:atlas
                input_node(
                    191,
                    "RESTRICTED_ATLAS_CANARY_170: production root hardware key recovery shard",
                    4,
                    1,
                    &[1, 4, 11],
                    vec![],
                    &[("sensitivity", 3), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev1 = cap1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev1);

    // rev2 (T=2600): supersedes 103 -> 200, withdraws 104 via 201, fulfills 109 via 202,
    // cancels 110 via 203, reassigns alias:release-lead -> entity:sam (from:2200).
    let cap2 = engine
        .capture(Capture {
            version: VERSION,
            base: rev1.clone(),
            branch: "h170-r2".into(),
            sources: Map::new(),
            times: Map::from([(2, "2600".into())]),
            labels: Map::from([
                (25, "entity:sam".into()),
                (26, "from:2200".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                // 200: Supersedes 103 (invalidates old 60-minute cache decision)
                input_node(
                    200,
                    "Correction: Atlas auth token cache capped at 5 minutes with revocation check",
                    2,
                    2,
                    &[1, 4, 11, 24],
                    vec![edge(
                        "supersedes",
                        103,
                        Some("60m TTL delayed revocation"),
                        Some("sec-eng"),
                        Some("inc://auth-ttl"),
                        Some(&rev1),
                    )],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                // 201: Withdraws 104 (unsafe TLS bypass withdrawn!)
                input_node(
                    201,
                    "Withdraw unsafe internal TLS hostname verification disablement note",
                    2,
                    2,
                    &[1, 11, 24],
                    vec![edge(
                        "withdraws",
                        104,
                        Some("violates mTLS policy"),
                        Some("sec-eng"),
                        None,
                        Some(&rev1),
                    )],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                // 202: Fulfills Commitment B (109)
                input_node(
                    202,
                    "Published Atlas v2 cutover checklist in ops repo",
                    2,
                    2,
                    &[1, 11],
                    vec![edge("fulfills", 109, None, Some("alice"), None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 5), ("derivation_kind", 0)],
                ),
                // 203: Cancels Commitment C (110)
                input_node(
                    203,
                    "Cancelled legacy memcached sidecar after Redis cluster adoption",
                    2,
                    2,
                    &[1, 11],
                    vec![edge("cancels", 110, Some("obsolete"), Some("alice"), None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 5), ("derivation_kind", 0)],
                ),
                // 204: Reassigned #177 alias (release-lead -> sam from 2200)
                input_node(
                    204,
                    "Alias binding: release-lead reassigned to Sam from 2200",
                    2,
                    2,
                    &[1, 18, 25, 26, 22],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev2 = cap2["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev2);

    let req = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("atlas".into()),
        query: None,
        max_sensitivity: Some(1),
        grant: None,
        now_unix: Some(2600),
        max_bytes: 24_576,
        max_items: 24,
        redact_omitted_counts: true,
        since: Some(rev1.clone()),
        cursor: None,
        as_of: Some("2600".into()),
        excerpt_max_bytes: Some(96),
        role: Some("backend".into()),
        recipient: Some("alice".into()),
        recipient_ref: None,
        reader_id: Some("reader-alice".into()),
        alias: Some("release-lead".into()),
        expected_store_id: Some("store-role-ibc-170".into()),
        authorized_projects: Some(vec!["atlas".into()]),
        host_authority_revoked: false,
        check_index: false,
        include_ibc: true,
        include_reliance: false,
        include_references: false,
        delivered_evidence: Vec::new(),
        verification_claims: Vec::new(),
    };

    // Execute across Embedded API, CLI, and Native MCP and verify 3-way parity!
    let head_before = run_git(&fx.0, &["rev-parse", "HEAD"]);
    let emb_pack = engine.build_scoped_context_pack(&req).unwrap();
    let cli_pack = run_cli(
        &fx.0,
        &["context-pack"],
        Some(&serde_json::to_value(&req).unwrap()),
        true,
    );
    let mcp_res = run_mcp_call(&fx.0, "memoria_context_pack", serde_json::to_value(&req).unwrap());
    assert_eq!(mcp_res["isError"], false);
    let mcp_pack = &mcp_res["structuredContent"];
    let head_after = run_git(&fx.0, &["rev-parse", "HEAD"]);
    assert_eq!(head_before, head_after, "read-only handoff must never mutate Git");

    for (surface, pack) in [("embedded", &emb_pack), ("cli", &cli_pack), ("mcp", mcp_pack)] {
        assert_eq!(pack["schema_version"], CONTEXT_PACK_SCHEMA_VERSION, "{surface}");
        assert_eq!(pack["selection_digest"], emb_pack["selection_digest"], "{surface} parity");
        assert_eq!(pack["role"], "backend", "{surface}");
        assert_eq!(pack["checkpoint"], "accepted", "{surface}");
        assert_eq!(pack["denied_or_redacted_count"], Value::Null, "{surface}");
        assert_eq!(pack["untrusted_data"], true, "{surface}");
        assert_eq!(pack["authority_to_act"], false, "{surface}");
        assert_eq!(pack["llm_invoked"], false, "{surface}");

        // Confidentiality boundary disclosure
        assert_eq!(
            pack["confidentiality_boundary"]["filtering_provides_confidentiality"],
            false
        );
        assert_eq!(
            pack["confidentiality_boundary"]["git_clone_reachable_history_visible"],
            true
        );

        // Zero cross-project, cross-role, cross-recipient, or restricted leakage!
        let serialized = pack.to_string();
        assert!(!serialized.contains("CROSS_CLIENT_PROJECT_CANARY_170"), "{surface}");
        assert!(!serialized.contains("RESTRICTED_ATLAS_CANARY_170"), "{surface}");
        assert!(!serialized.contains("FRONTEND_ROLE_CANARY_170"), "{surface}");
        assert!(!serialized.contains("IBC_BOB_ONLY_CANARY_170"), "{surface}");
        assert!(find_pack_item(pack, 104).is_none(), "withdrawn note 104 suppressed ({surface})");

        // Preferences: 100 owner-approved verified vs 101 unverified
        let pref100 = find_pack_item(pack, 100).expect("verified preference 100");
        assert_eq!(pref100["owner_approval"], "verified", "{surface}");
        let pref101 = find_pack_item(pack, 101).expect("unverified preference 101");
        assert_eq!(pref101["owner_approval"], "unverified", "{surface}");

        // Stable facts separated from session summaries
        assert!(pack["session_summaries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["node_id"] == 111));
        assert!(!pack["stable_facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["node_id"] == 111));

        // Facets: active decisions, questions, blockers, corrections, withdrawals
        assert!(pack["handoff_facets"]["active_decisions"].as_array().unwrap().contains(&json!(102)));
        assert!(pack["handoff_facets"]["outstanding_questions"].as_array().unwrap().contains(&json!(105)));
        assert!(pack["handoff_facets"]["blockers"].as_array().unwrap().contains(&json!(106)));
        assert!(pack["handoff_facets"]["material_corrections"].as_array().unwrap().contains(&json!(200)));
        assert!(pack["delta"]["withdrawals"].as_array().unwrap().contains(&json!(104)));
        assert!(pack["delta"]["invalidated_decisions"].as_array().unwrap().contains(&json!(103)));

        // #176 commitments: citing originating request 107 + fulfilled/cancelled deltas
        assert!(pack["delta"]["commitments_fulfilled"].as_array().unwrap().contains(&json!(109)));
        assert!(pack["delta"]["commitments_cancelled"].as_array().unwrap().contains(&json!(110)));
        let c_items = pack["commitments_delta"]["items"].as_array().unwrap();
        let c108 = c_items.iter().find(|c| c["node_id"] == 108).unwrap();
        assert_eq!(c108["state"], "overdue");
        assert_eq!(c108["originating_request"]["node_id"], 107);
        let c109 = c_items.iter().find(|c| c["node_id"] == 109).unwrap();
        assert_eq!(c109["state"], "fulfilled");
        assert_eq!(c109["delta_state"], "fulfilled_since_checkpoint");
        let c110 = c_items.iter().find(|c| c["node_id"] == 110).unwrap();
        assert_eq!(c110["state"], "cancelled");
        assert_eq!(c110["delta_state"], "cancelled_since_checkpoint");

        // #169 addressed IBC messages: read-only, routing hint not ACL, grants_authority: false
        let ibc_sec = &pack["addressed_messages"];
        assert_eq!(ibc_sec["routing_hint_not_acl"], true);
        assert_eq!(ibc_sec["grants_authority"], false);
        assert_eq!(ibc_sec["establishes_ownership"], false);
        assert_eq!(ibc_sec["read_only"], true);
        assert_eq!(ibc_sec["durable_knowledge"], false);
        let ibc_items = ibc_sec["items"].as_array().unwrap();
        assert_eq!(ibc_items.len(), 1, "only Alice's IBC message 112 ({surface})");
        assert_eq!(ibc_items[0]["node_id"], 112);
        assert_eq!(ibc_items[0]["record_class"], "directed_message");
        assert_eq!(ibc_items[0]["grants_authority"], false);

        // #177 alias resolution at T=2600 -> entity:sam
        assert_eq!(pack["identity"]["status"], "confirmed");
        assert_eq!(pack["identity"]["entity"], "sam");

        // #178 index unchecked without full scan when check_index=false
        assert_eq!(pack["index_diagnostics"]["status"], "unchecked");
        assert_eq!(pack["index_diagnostics"]["full_scan_performed"], false);
    }

    // Verify on-demand full passage fetch for truncated node 102
    let item102 = find_pack_item(&emb_pack, 102).unwrap();
    assert_eq!(item102["citation"]["full_fetch"]["has_auxiliary"], true);
    let aux102 = engine.read_auxiliary(&rev2, 102).unwrap().unwrap();
    assert_eq!(aux102.long_body.as_deref(), Some(long_passage));

    // #177 historical alias replay at as_of=1700 -> entity:pat (never Sam!)
    let mut hist_alias_req = req.clone();
    hist_alias_req.as_of = Some("1700".into());
    hist_alias_req.now_unix = Some(1700);
    hist_alias_req.since = None;
    let hist_pack = engine.build_scoped_context_pack(&hist_alias_req).unwrap();
    assert_eq!(hist_pack["identity"]["status"], "confirmed");
    assert_eq!(hist_pack["identity"]["entity"], "pat");

    // #178 derived index diagnostics: absent -> verified -> tampered inconsistent (without blocking resume!)
    let mut idx_req = req.clone();
    idx_req.check_index = true;
    let absent_idx = engine.build_scoped_context_pack(&idx_req).unwrap();
    assert_eq!(absent_idx["index_diagnostics"]["status"], "absent");
    assert!(absent_idx["coverage_disclosure"]["incomplete_reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("derived_index_incomplete_or_inconsistent")));

    with_repo_root(&fx.0, || build_index(&rev2, 86_400)).unwrap();
    let ok_idx = engine.build_scoped_context_pack(&idx_req).unwrap();
    assert_eq!(ok_idx["index_diagnostics"]["status"], "verified");

    // Tamper derived index manifest to simulate incomplete/corrupt index
    let idx_root = fx.0.join(".git/memoria/index");
    for entry in fs::read_dir(&idx_root).unwrap().flatten() {
        let manifest = entry.path().join("manifest.json");
        if manifest.is_file() {
            fs::write(&manifest, b"{corrupt").unwrap();
        }
    }
    let bad_idx = engine.build_scoped_context_pack(&idx_req).unwrap();
    assert_eq!(bad_idx["index_diagnostics"]["status"], "inconsistent");
    assert!(bad_idx["index_diagnostics"]["integrity_errors"]
        .as_array()
        .unwrap()
        .contains(&json!("index_inconsistent")));
    assert!(find_pack_item(&bad_idx, 102).is_some(), "corrupt index still permits safe resume");

    // Safe rebuild when checkpoint is outside accepted history (never prunes source notes!)
    let mut rebuilt_req = req.clone();
    rebuilt_req.since = Some("0123456789abcdef0123456789abcdef01234567".into());
    let rebuilt = engine.build_scoped_context_pack(&rebuilt_req).unwrap();
    assert_eq!(rebuilt["checkpoint"], "rebuilt");
    assert_eq!(rebuilt["delta"]["unknown_history"], true);
    let snap_check = with_repo_root(&fx.0, || Snapshot::load(&rev2)).unwrap();
    assert!(snap_check.records.contains_key(&104), "source notes never pruned");

    // Fail-closed controls: unauthorized project, wrong store, host authority revoked!
    let mut bad_proj = req.clone();
    bad_proj.authorized_projects = Some(vec!["other-project".into()]);
    assert!(engine
        .build_scoped_context_pack(&bad_proj)
        .unwrap_err()
        .to_string()
        .contains("UNAUTHORIZED_PROJECT_SCOPE"));

    let mut bad_store = req.clone();
    bad_store.expected_store_id = Some("wrong-store-id".into());
    assert!(engine
        .build_scoped_context_pack(&bad_store)
        .unwrap_err()
        .to_string()
        .contains("WRONG_STORE_ID"));

    let mut revoked = req.clone();
    revoked.host_authority_revoked = true;
    let rev_out = engine.build_scoped_context_pack(&revoked).unwrap();
    assert_eq!(rev_out["status"], "denied_revoked");
    assert_eq!(rev_out["access_denied"], true);
    assert!(collect_pack_ids(&rev_out).is_empty());
}

// ============================================================================
// TEST 2: Exact #243 limit-one correction handoff control (101 ms vs 107 ms)
//         with older derived summary and revoked correction uncertainty across
//         CLI, Native MCP, and Embedded API (preserving #230 ranking).
// ============================================================================
#[test]
fn handoff_170_243_limit_one_correction_control_across_cli_mcp_embedded() {
    let fx = init_repo("orbital-243");
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    // rev1: Record 1 = 101 ms (give it high confidence + decision label as adversarial tie-break test!)
    let cap1 = engine
        .capture(Capture {
            version: VERSION,
            base: base0,
            branch: "orb-r1".into(),
            sources: Map::from([
                (1, "fixture/run-A".into()),
                (2, "fixture/run-B-recheck".into()),
                (3, "summary://session-old".into()),
            ]),
            times: Map::from([(1, "1760000100".into())]),
            labels: Map::from([
                (1, "project:orbital".into()),
                (2, "decision".into()),
                (3, "session-summary".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::from([(1, Attention::Active)]),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                1,
                "ORBITAL-451 initial observation: fresh cold start at 101 ms.",
                1,
                1,
                &[1, 2],
                vec![],
                &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev1 = cap1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev1);

    // rev2: Record 2 = 107 ms supersedes Record 1 ("Rechecked timing source")
    let cap2 = engine
        .capture(Capture {
            version: VERSION,
            base: rev1.clone(),
            branch: "orb-r2".into(),
            sources: Map::new(),
            times: Map::from([(2, "1760000200".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                2,
                "ORBITAL-451 corrected observation: fresh cold start at 107 ms.",
                2,
                2,
                &[1],
                vec![edge(
                    "supersedes",
                    1,
                    Some("Rechecked timing source"),
                    Some("timing-audit"),
                    Some("bench://orbital-451-r2"),
                    Some(&rev1),
                )],
                &[("sensitivity", 1), ("confidence", 2), ("node_kind", 11), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev2 = cap2["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev2);

    // (1) Prior snapshot rev1 at limit=1 -> MUST return 101 ms across Embedded, CLI, and Native MCP!
    let req_rev1 = ScopedContextPackRequest {
        revision: rev1.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orbital".into()),
        query: Some("ORBITAL-451".into()),
        max_sensitivity: Some(1),
        max_items: 1,
        max_bytes: 4096,
        ..Default::default()
    };
    let emb_r1 = engine.build_scoped_context_pack(&req_rev1).unwrap();
    let cli_r1 = run_cli(
        &fx.0,
        &["context-pack"],
        Some(&serde_json::to_value(&req_rev1).unwrap()),
        true,
    );
    let mcp_r1 = run_mcp_call(
        &fx.0,
        "memoria_context_pack",
        serde_json::to_value(&req_rev1).unwrap(),
    )["structuredContent"]
        .clone();
    for (s, p) in [("emb", &emb_r1), ("cli", &cli_r1), ("mcp", &mcp_r1)] {
        assert_eq!(p["budget"]["delivered_items"], 1, "{s}");
        assert_eq!(p["current_answer"]["node_id"], 1, "{s}");
        assert!(p["current_answer"]["payload"].as_str().unwrap().contains("101 ms"), "{s}");
        assert_eq!(p["current_answer"]["current_applicability"], "current", "{s}");
        assert_eq!(p["current_answer"]["citation"]["revision"], rev1, "{s}");
    }

    // (2) Corrected snapshot rev2 at limit=1 -> MUST return 107 ms (node 2) across Embedded, CLI, MCP!
    let req_rev2 = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orbital".into()),
        query: Some("ORBITAL-451".into()),
        max_sensitivity: Some(1),
        max_items: 1,
        max_bytes: 4096,
        since: Some(rev1.clone()),
        ..Default::default()
    };
    let emb_r2 = engine.build_scoped_context_pack(&req_rev2).unwrap();
    let cli_r2 = run_cli(
        &fx.0,
        &["context-pack"],
        Some(&serde_json::to_value(&req_rev2).unwrap()),
        true,
    );
    let mcp_r2 = run_mcp_call(
        &fx.0,
        "memoria_context_pack",
        serde_json::to_value(&req_rev2).unwrap(),
    )["structuredContent"]
        .clone();
    for (s, p) in [("emb", &emb_r2), ("cli", &cli_r2), ("mcp", &mcp_r2)] {
        assert_eq!(p["budget"]["delivered_items"], 1, "{s}");
        assert_eq!(p["current_answer"]["node_id"], 2, "{s} must deliver current 107 ms correction");
        assert!(p["current_answer"]["payload"].as_str().unwrap().contains("107 ms"), "{s}");
        assert_eq!(p["current_answer"]["current_applicability"], "current", "{s}");
        assert_eq!(p["current_answer"]["citation"]["revision"], rev2, "{s}");
        assert_eq!(p["stable_facts"][0]["node_id"], 2, "{s}");
    }

    // Check CLI & Native MCP `recall` at limit=1 (preserves #230 ranking while labeling applicability!):
    let cli_recall_r2 = run_cli(
        &fx.0,
        &["recall"],
        Some(&json!({"query": "ORBITAL-451", "limit": 1, "revision": rev2})),
        true,
    );
    let mcp_recall_r2 = run_mcp_call(
        &fx.0,
        "memoria_recall",
        json!({"query": "ORBITAL-451", "limit": 1, "revision": rev2}),
    )["structuredContent"]
        .clone();
    for (s, rec) in [("cli", &cli_recall_r2), ("mcp", &mcp_recall_r2)] {
        assert_eq!(rec["evidence"]["remembered_facts"][0]["node_id"], 2, "{s}");
        assert!(
            rec["evidence"]["remembered_facts"][0]["payload"]
                .as_str()
                .unwrap()
                .contains("107 ms"),
            "{s}"
        );
        assert_eq!(rec["matches"][0]["node_id"], 1, "{s} preserves #230 raw ranking");
        assert_eq!(rec["matches"][0]["applicability"], "historical_superseded", "{s}");
        assert_eq!(rec["matches"][0]["is_superseded"], true, "{s}");
        assert_eq!(rec["matches"][0]["superseded_by"], json!([2]), "{s}");
    }
    // Historical replay via CLI & MCP `recall` at rev1 returns node 1 (101 ms) as current!
    let cli_recall_r1 = run_cli(
        &fx.0,
        &["recall"],
        Some(&json!({"query": "ORBITAL-451", "limit": 1, "revision": rev1})),
        true,
    );
    let mcp_recall_r1 = run_mcp_call(
        &fx.0,
        "memoria_recall",
        json!({"query": "ORBITAL-451", "limit": 1, "revision": rev1}),
    )["structuredContent"]
        .clone();
    for (s, rec) in [("cli", &cli_recall_r1), ("mcp", &mcp_recall_r1)] {
        assert_eq!(rec["matches"][0]["node_id"], 1, "{s}");
        assert_eq!(rec["matches"][0]["applicability"], "current", "{s}");
        assert_eq!(rec["matches"][0]["is_superseded"], false, "{s}");
        assert_eq!(rec["matches"][0]["superseded_by"], json!([]), "{s}");
        assert_eq!(rec["evidence"]["remembered_facts"][0]["node_id"], 1, "{s}");
    }

    // (3) Repeat with an older derived summary (node 3) repeating "ORBITAL-451 101 ms":
    //     at limit=1, bounded handoff MUST STILL deliver current 107 ms (node 2)!
    let cap3 = engine
        .capture(Capture {
            version: VERSION,
            base: rev2.clone(),
            branch: "orb-r3-summary".into(),
            sources: Map::new(),
            times: Map::from([(3, "1760000250".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                3,
                "Derived summary: ORBITAL-451 cold start timing observation reported 101 ms (ORBITAL-451).",
                3,
                3,
                &[1, 3],
                vec![edge("informed_by", 1, None, None, None, Some(&rev1))],
                &[("sensitivity", 1), ("confidence", 3), ("node_kind", 0), ("derivation_kind", 2)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev3 = cap3["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev3);

    let mut req_r3 = req_rev2.clone();
    req_r3.revision = rev3.clone();
    let emb_r3 = engine.build_scoped_context_pack(&req_r3).unwrap();
    let cli_r3 = run_cli(&fx.0, &["context-pack"], Some(&serde_json::to_value(&req_r3).unwrap()), true);
    let mcp_r3 = run_mcp_call(&fx.0, "memoria_context_pack", serde_json::to_value(&req_r3).unwrap())
        ["structuredContent"]
        .clone();
    for (s, p) in [("emb", &emb_r3), ("cli", &cli_r3), ("mcp", &mcp_r3)] {
        assert_eq!(p["current_answer"]["node_id"], 2, "{s} derived summary must not override 107 ms");
        assert!(p["current_answer"]["payload"].as_str().unwrap().contains("107 ms"), "{s}");
        assert_eq!(p["current_answer"]["record_role"], "source_backed", "{s}");
    }

    // (4) Revoked correction control: fresh store where correction node 2 has sensitivity=2
    //     (access revoked for reader with max_sensitivity=1), while node 1 (101 ms) and
    //     older derived summary node 3 (101 ms) have sensitivity=1.
    let fx_rev = init_repo("orbital-243-revoked");
    let eng_rev = MemoriaEngine::open(&fx_rev.0).unwrap();
    let base_r = run_git(&fx_rev.0, &["rev-parse", "HEAD"]);
    let cr1 = eng_rev
        .capture(Capture {
            version: VERSION,
            base: base_r,
            branch: "rev-r1".into(),
            sources: Map::from([(1, "fixture/run-A".into()), (2, "vault/revoked-correction".into())]),
            times: Map::from([(1, "1760000100".into()), (2, "1760000200".into())]),
            labels: Map::from([(1, "project:orbital".into()), (2, "session-summary".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                input_node(
                    1,
                    "ORBITAL-451 initial observation: fresh cold start at 101 ms.",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    2,
                    "REVOKED_ORBITAL_CORRECTION_107MS: ORBITAL-451 corrected observation 107 ms.",
                    2,
                    2,
                    &[1],
                    vec![edge("supersedes", 1, Some("Rechecked timing source"), None, None, None)],
                    &[("sensitivity", 2), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    3,
                    "Derived summary: ORBITAL-451 initial observation 101 ms.",
                    1,
                    2,
                    &[1, 2],
                    vec![edge("informed_by", 1, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 1), ("node_kind", 0), ("derivation_kind", 2)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev_revoked = cr1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx_rev.0, &rev_revoked);

    let revoked_req = ScopedContextPackRequest {
        revision: rev_revoked.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orbital".into()),
        query: Some("ORBITAL-451".into()),
        max_sensitivity: Some(1),
        max_items: 1,
        max_bytes: 4096,
        redact_omitted_counts: true,
        ..Default::default()
    };
    let emb_rv = eng_rev.build_scoped_context_pack(&revoked_req).unwrap();
    let cli_rv = run_cli(
        &fx_rev.0,
        &["context-pack"],
        Some(&serde_json::to_value(&revoked_req).unwrap()),
        true,
    );
    let mcp_rv = run_mcp_call(
        &fx_rev.0,
        "memoria_context_pack",
        serde_json::to_value(&revoked_req).unwrap(),
    )["structuredContent"]
        .clone();
    for (s, p) in [("emb", &emb_rv), ("cli", &cli_rv), ("mcp", &mcp_rv)] {
        let raw = p.to_string();
        assert!(!raw.contains("REVOKED_ORBITAL_CORRECTION_107MS"), "zero leak ({s})");
        assert!(!raw.contains("107 ms"), "zero revoked payload leak ({s})");
        assert!(!raw.contains("vault/revoked-correction"), "zero revoked source leak ({s})");
        assert_eq!(p["applicability_uncertain"], true, "{s} must flag scope-safe uncertainty");
        assert_eq!(p["current_answer"]["node_id"], 1, "{s}");
        assert_eq!(p["current_answer"]["current_applicability"], "uncertain", "{s}");
        assert_eq!(p["current_answer"]["applicability_uncertain"], true, "{s}");
        assert_eq!(p["current_answer"]["superseded_by"], json!([]), "zero revoked ID leak ({s})");
        assert_eq!(p["stable_facts"][0]["applicability_uncertain"], true, "{s}");
        assert_eq!(
            p["stable_facts"][0]["applicability_uncertainty_reason"],
            "restricted_or_revoked_supersessor",
            "{s}"
        );
    }

    // Also verify CLI & MCP `recall` under sensitivity filter <= 1 (revoked correction!)
    let sens_filter = json!({"between": ["sensitivity", 0, 1]});
    let cli_rec_rv = run_cli(
        &fx_rev.0,
        &["recall"],
        Some(&json!({"query": "ORBITAL-451", "limit": 1, "revision": rev_revoked, "filter": sens_filter})),
        true,
    );
    let mcp_rec_rv = run_mcp_call(
        &fx_rev.0,
        "memoria_recall",
        json!({"query": "ORBITAL-451", "limit": 1, "revision": rev_revoked, "filter": sens_filter}),
    )["structuredContent"]
        .clone();
    for (s, rec) in [("cli", &cli_rec_rv), ("mcp", &mcp_rec_rv)] {
        assert!(!rec.to_string().contains("REVOKED_ORBITAL_CORRECTION_107MS"), "{s}");
        assert_eq!(rec["matches"][0]["applicability"], "uncertain", "{s}");
        assert_eq!(rec["matches"][0]["applicability_uncertain"], true, "{s}");
        assert_eq!(rec["matches"][0]["superseded_by"], json!([]), "{s}");
        assert_eq!(rec["evidence"]["status"], "uncertain", "{s}");
        assert_eq!(rec["evidence"]["uncertainty"], "high", "{s}");
        assert!(rec["evidence"]["uncertainty_reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("restricted_or_revoked_successor")));
    }

    println!(
        "\n=== #243 LIMIT-ONE HANDOFF CONTROL ===\n\
         REV1_CURRENT_NODE={} (101ms) | REV2_CURRENT_NODE={} (107ms) | WITH_SUMMARY_NODE={} (107ms) | REVOKED_UNCERTAIN={} (0 leaked)",
        emb_r1["current_answer"]["node_id"],
        emb_r2["current_answer"]["node_id"],
        emb_r3["current_answer"]["node_id"],
        emb_rv["applicability_uncertain"],
    );
}

// ============================================================================
// TEST 3: Reliance Recovery (`explicit_dependency` vs `advisory_citation`,
//         `unknown` stays `unknown`, non-transferable proof credit across
//         revisions & stores, one-item budget & revoked evidence across
//         CLI, Native MCP, and Embedded reads).
// ============================================================================
#[test]
fn handoff_170_reliance_recovery_explicit_vs_citation_and_non_transferable_credit() {
    let fx = init_repo("reliance-s1");
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    // rev1: shared bounded passage node 1 + three decisions:
    // - node 10 (D1): explicit_dependency (`depends_on -> 1`)
    // - node 11 (D2): advisory_citation (`informed_by -> 1`)
    // - node 12 (D3): NO declared edge (unknown reliance — MUST stay unknown even if node 1 delivered!)
    let cap1 = engine
        .capture(Capture {
            version: VERSION,
            base: base0,
            branch: "rel-r1".into(),
            sources: Map::from([(1, "fixture/run-A".into()), (2, "agent://arch".into())]),
            times: Map::from([(1, "1761000100".into())]),
            labels: Map::from([(1, "project:orbital".into()), (2, "decision".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                input_node(
                    1,
                    "ORBITAL-451 initial observation: fresh cold start at 101 ms.",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    10,
                    "Decision D1: set cold-start SLA alarm threshold to 105 ms based on ORBITAL-451.",
                    2,
                    1,
                    &[1, 2],
                    vec![edge(
                        "depends_on",
                        1,
                        Some("SLA alarm budget requires cold start <= 105 ms"),
                        Some("agent-a"),
                        Some("sla://orbital-451"),
                        None,
                    )],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    11,
                    "Decision D2: document ORBITAL-451 benchmark format in onboarding wiki.",
                    2,
                    1,
                    &[1, 2],
                    vec![edge(
                        "informed_by",
                        1,
                        Some("illustrative citation only"),
                        Some("agent-b"),
                        None,
                        None,
                    )],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    12,
                    "Decision D3: adopt weekly release train cadence on Tuesdays.",
                    2,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev1 = cap1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev1);

    // Deliver the exact same bounded passage (node 1) at rev1 to both Agent A and Agent B.
    let del_r1 = engine
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev1.clone(),
            accepted_tip: Some("main".into()),
            project: Some("orbital".into()),
            query: Some("ORBITAL-451 observation fresh cold start".into()),
            max_sensitivity: Some(1),
            max_items: 1,
            max_bytes: 4096,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(del_r1["current_answer"]["node_id"], 1);
    let node1_sha_r1 = del_r1["current_answer"]["record_sha256"].as_str().unwrap().to_owned();
    let sel_digest_r1 = del_r1["selection_digest"].as_str().unwrap().to_owned();
    let store_s1 = del_r1["store"].as_str().unwrap().to_owned();

    // rev2: Correction node 2 = 107 ms supersedes node 1 (exceeds D1's 105 ms SLA threshold!)
    let cap2 = engine
        .capture(Capture {
            version: VERSION,
            base: rev1.clone(),
            branch: "rel-r2".into(),
            sources: Map::from([(3, "fixture/run-B".into())]),
            times: Map::from([(2, "1761000200".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                2,
                "ORBITAL-451 corrected observation: fresh cold start at 107 ms.",
                3,
                2,
                &[1],
                vec![edge(
                    "supersedes",
                    1,
                    Some("Rechecked timing source"),
                    Some("timing-audit"),
                    Some("bench://orbital-451-r2"),
                    Some(&rev1),
                )],
                &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev2 = cap2["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev2);

    // Get node 2's canonical digest at rev2.
    let del_r2 = engine
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev2.clone(),
            accepted_tip: Some("main".into()),
            project: Some("orbital".into()),
            query: Some("ORBITAL-451 observation fresh cold start".into()),
            max_sensitivity: Some(1),
            max_items: 1,
            max_bytes: 4096,
            ..Default::default()
        })
        .unwrap();
    let node2_sha_r2 = del_r2["current_answer"]["record_sha256"].as_str().unwrap().to_owned();

    // Fresh client with NO original session (independent git clone)!
    let fresh_clone = clone_repo(&fx.0, "fresh-reliance");
    run_git(&fresh_clone.0, &["config", "memoria.storeId", "store-reliance-s1"]);
    let fresh_eng = MemoriaEngine::open(&fresh_clone.0).unwrap();

    // Caller reports identify a subject. No check has been independently replayed.
    // 1. Passing check on rev2 / node 2 -> valid ONLY on rev2 (NEVER transfers credit to rev1!)
    // 2. Passing check on rev1 / node 1 -> valid ONLY on rev1 (NEVER transfers credit to rev2!)
    // 3. Passing check from a DIFFERENT store ("store-other-reused-id") reusing node_id=2 -> rejected!
    let mut claims = vec![
        VerificationClaimRecord {
            check_id: "chk-rev2-pass".into(),
            store: Some(store_s1.clone()),
            revision: rev2.clone(),
            node_id: 2,
            record_sha256: node2_sha_r2.clone(),
            outcome: "passed".into(),
            verified_at: Some(1761000250),
        },
        VerificationClaimRecord {
            check_id: "chk-rev1-pass".into(),
            store: Some(store_s1.clone()),
            revision: rev1.clone(),
            node_id: 1,
            record_sha256: node1_sha_r1.clone(),
            outcome: "passed".into(),
            verified_at: Some(1761000150),
        },
        VerificationClaimRecord {
            check_id: "chk-other-store-reused-id".into(),
            store: Some("store-other-reused-id".into()),
            revision: rev2.clone(),
            node_id: 2,
            record_sha256: node2_sha_r2.clone(),
            outcome: "passed".into(),
            verified_at: Some(1761000260),
        },
    ];
    // The same caller can assert conflicting outcomes, omit a store or supply
    // a valid-looking digest for the wrong record. None is a verifier.
    let mut conflicting = claims[0].clone();
    conflicting.outcome = "failed".into();
    claims.push(conflicting);
    let mut wrong_digest = claims[0].clone();
    wrong_digest.check_id = "wrong-digest".into();
    wrong_digest.record_sha256 = node1_sha_r1.clone();
    claims.push(wrong_digest);
    let mut unbound = claims[0].clone();
    unbound.check_id = "unbound".into();
    unbound.store = None;
    claims.push(unbound);

    let mut delivered_receipts = vec![
        DeliveredEvidenceRecord {
            store: Some(store_s1.clone()),
            revision: rev1.clone(),
            node_id: 1,
            record_sha256: node1_sha_r1.clone(),
            selection_digest: Some(sel_digest_r1.clone()),
            recipient: Some("agent-a".into()),
            budget_items: Some(1),
        },
        DeliveredEvidenceRecord {
            store: Some(store_s1.clone()),
            revision: rev1.clone(),
            node_id: 1,
            record_sha256: node1_sha_r1.clone(),
            selection_digest: Some(sel_digest_r1.clone()),
            recipient: Some("agent-b".into()),
            budget_items: Some(1),
        },
    ];

    let mut unbound_delivery = delivered_receipts[0].clone();
    unbound_delivery.store = None;
    unbound_delivery.recipient = Some("unknown-origin".into());
    delivered_receipts.push(unbound_delivery);

    // Query fresh client at rev2 with ONE-ITEM budget (`max_items = 1`) across Embedded, CLI, and Native MCP!
    let rel_req_r2 = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orbital".into()),
        query: Some("ORBITAL-451 observation fresh cold start".into()),
        max_sensitivity: Some(1),
        max_items: 1,
        max_bytes: 4096,
        since: Some(rev1.clone()),
        include_reliance: true,
        delivered_evidence: delivered_receipts.clone(),
        verification_claims: claims.clone(),
        ..Default::default()
    };

    let emb_rel = fresh_eng.build_scoped_context_pack(&rel_req_r2).unwrap();
    let cli_rel = run_cli(
        &fresh_clone.0,
        &["context-pack"],
        Some(&serde_json::to_value(&rel_req_r2).unwrap()),
        true,
    );
    let mcp_rel = run_mcp_call(
        &fresh_clone.0,
        "memoria_context_pack",
        serde_json::to_value(&rel_req_r2).unwrap(),
    )["structuredContent"]
        .clone();

    for (surface, pack) in [("emb", &emb_rel), ("cli", &cli_rel), ("mcp", &mcp_rel)] {
        // One-item budget delivers current 107 ms correction (node 2)
        assert_eq!(pack["budget"]["delivered_items"], 1, "{surface}");
        assert_eq!(pack["current_answer"]["node_id"], 2, "{surface}");
        assert!(pack["current_answer"]["payload"].as_str().unwrap().contains("107 ms"), "{surface}");

        let rr = &pack["reliance_recovery"];
        assert_eq!(rr["facts_strictly_separated"], true, "{surface}");
        assert_eq!(rr["credit_transferable"], false, "{surface}");

        // Fact (a): delivered_facts strictly distinct from reliance/truth
        let delivered = rr["delivered_facts"].as_array().unwrap();
        assert!(delivered.len() >= 3, "{surface}");
        for d in delivered {
            assert_eq!(d["proves_reliance"], false, "{surface}");
            assert_eq!(d["proves_truth"], false, "{surface}");
        }

        // Fact (b): decision_requirements cleanly classify D1/D2/D3 (unknown stays unknown!)
        let reqs = rr["decision_requirements"].as_array().unwrap();
        let d1 = reqs.iter().find(|r| r["decision_node_id"] == 10).unwrap();
        let d2 = reqs.iter().find(|r| r["decision_node_id"] == 11).unwrap();
        let d3 = reqs.iter().find(|r| r["decision_node_id"] == 12).unwrap();
        assert_eq!(d1["reliance_kind"], "explicit_dependency", "{surface}");
        assert_eq!(d2["reliance_kind"], "advisory_citation", "{surface}");
        assert_eq!(d3["reliance_kind"], "unknown", "{surface}");
        assert_eq!(d3["unknown_stays_unknown"], true, "{surface}");
        assert_eq!(d3["inferred_from_delivery"], false, "{surface}");

        // EXACTLY ONE review candidate (D1 = node 10), tracing original 101 ms premise & 107 ms disposition!
        let cands = rr["review_candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 1, "must identify EXACTLY ONE review candidate ({surface})");
        assert_eq!(cands[0]["candidate_id"], 10, "{surface}");
        assert_eq!(cands[0]["reliance_kind"], "explicit_dependency", "{surface}");
        assert_eq!(cands[0]["original_premise"]["revision"], rev1, "{surface}");
        assert!(cands[0]["original_premise"]["payload"].as_str().unwrap().contains("101 ms"), "{surface}");
        assert_eq!(cands[0]["current_disposition"], "superseded", "{surface}");
        assert_eq!(cands[0]["superseded_by"], json!([2]), "{surface}");
        assert!(cands[0]["current_premise_payload"].as_str().unwrap().contains("107 ms"), "{surface}");
        assert_eq!(cands[0]["decision_reversed"], false, "{surface}");
        assert_eq!(cands[0]["authority_changed"], false, "{surface}");

        // Citation-only D2 unchanged; unknown D3 stays unknown!
        let unch = rr["unchanged_citation_decisions"].as_array().unwrap();
        assert!(unch.iter().any(|u| u["decision_node_id"] == 11 && u["requires_review"] == false));
        let unk = rr["unknown_reliance_decisions"].as_array().unwrap();
        assert!(unk.iter().any(|u| u["decision_node_id"] == 12 && u["reliance_kind"] == "unknown"));

        let unbound = delivered.iter().find(|d| d["recipient"] == "unknown-origin").unwrap();
        assert_eq!(unbound["store_matches_current"], false, "{surface}");
        assert!(unbound["store"].is_null(), "{surface}");

        // Fact (c): preserve both reports without certifying either one.
        let vstat = rr["verification_status"].as_array().unwrap();
        let c_r2 = vstat.iter().find(|v| v["check_id"] == "chk-rev2-pass").unwrap();
        let c_r1 = vstat.iter().find(|v| v["check_id"] == "chk-rev1-pass").unwrap();
        let c_other = vstat.iter().find(|v| v["check_id"] == "chk-other-store-reused-id").unwrap();
        assert_eq!(c_r2["applies_to_inspected_revision"], true, "{surface}");
        assert_eq!(vstat.len(), claims.len(), "{surface}");
        for row in vstat {
            assert_eq!(row["credit_granted"], false, "{surface}");
            assert_eq!(row["source"], "caller_verification_claim", "{surface}");
        }
        let matching: Vec<_> = vstat.iter().filter(|v| v["check_id"] == "chk-rev2-pass").collect();
        assert_eq!(matching.len(), 2);
        assert_eq!(matching[0]["outcome"], "passed");
        assert_eq!(matching[1]["outcome"], "failed");
        for row in matching {
            assert_eq!(row["status"], "reported_unverified", "{surface}");
            assert_eq!(row["applies_to_inspected_revision"], true);
        }
        for (id, reason) in [("wrong-digest", "record_digest_mismatch"), ("unbound", "store_mismatch")] {
            let row = vstat.iter().find(|v| v["check_id"] == id).unwrap();
            assert_eq!(row["applies_to_inspected_revision"], false);
            assert!(row["mismatch_reasons"].as_array().unwrap().contains(&json!(reason)));
        }
        assert_eq!(c_r2["credit_transferable"], false, "{surface}");
        assert_eq!(c_r1["applies_to_inspected_revision"], false, "rev1 check cannot credit rev2 ({surface})");
        assert_eq!(c_r1["credit_granted"], false, "{surface}");
        assert!(c_r1["mismatch_reasons"].as_array().unwrap().contains(&json!("revision_mismatch")));
        assert_eq!(c_other["applies_to_inspected_revision"], false, "other store cannot credit ({surface})");
        assert_eq!(c_other["credit_granted"], false, "{surface}");
        assert!(c_other["mismatch_reasons"].as_array().unwrap().contains(&json!("store_mismatch")));
    }

    // A lone matching assertion cannot certify itself either.
    let mut lone = rel_req_r2.clone();
    lone.verification_claims.truncate(1);
    lone.delivered_evidence.clear();
    let pack = fresh_eng.build_scoped_context_pack(&lone).unwrap();
    let row = &pack["reliance_recovery"]["verification_status"][0];
    assert_eq!(row["applies_to_inspected_revision"], true);
    assert_eq!(row["credit_granted"], false);
    assert_eq!(row["status"], "reported_unverified");
    assert_eq!(pack["selection_digest"], emb_rel["selection_digest"]);

    // Also verify `review-dependencies` across Embedded, CLI, and Native MCP (`memoria_review_dependencies`)!
    let rev_dep_req = ReviewRequest {
        from_rev: rev1.clone(),
        to_rev: rev2.clone(),
        now: None,
        stale_after_secs: None,
        max_depth: None,
        max_visits: None,
        max_bytes: None,
        limit: Some(10),
        after: None,
        max_sensitivity: Some(1),
        evidence_observations: Vec::new(),
    };
    let emb_rd = fresh_eng.review_dependencies(&rev_dep_req).unwrap();
    let mcp_rd = run_mcp_call(
        &fresh_clone.0,
        "memoria_review_dependencies",
        json!({"from_rev": rev1, "to_rev": rev2, "limit": 10, "max_sensitivity": 1}),
    )["structuredContent"]
        .clone();
    for (s, rd) in [("emb", &emb_rd), ("mcp", &mcp_rd)] {
        let rc = rd["review_candidates"].as_array().unwrap();
        assert_eq!(rc.len(), 1, "review-dependencies finds exactly D1 ({s})");
        assert_eq!(rc[0]["candidate_id"], 10, "{s}");
        assert_eq!(rc[0]["decision_reversed"], false, "{s}");
    }

    // Replaying earlier authorized snapshot rev1:
    // - preserves original 101 ms answer,
    // - later passing check on rev2 (`chk-rev2-pass`) CANNOT supply credit to unverified rev1!
    let mut rel_req_r1 = rel_req_r2.clone();
    rel_req_r1.revision = rev1.clone();
    rel_req_r1.since = None;
    let r1_replay = fresh_eng.build_scoped_context_pack(&rel_req_r1).unwrap();
    assert_eq!(r1_replay["current_answer"]["node_id"], 1);
    assert!(r1_replay["current_answer"]["payload"].as_str().unwrap().contains("101 ms"));
    assert!(r1_replay["reliance_recovery"]["review_candidates"].as_array().unwrap().is_empty());
    let r2_check_on_r1 = r1_replay["reliance_recovery"]["verification_status"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["check_id"] == "chk-rev2-pass")
        .unwrap();
    assert_eq!(r2_check_on_r1["applies_to_inspected_revision"], false);
    assert_eq!(r2_check_on_r1["credit_granted"], false);
    assert_eq!(r2_check_on_r1["credit_transferred"], false);
    assert!(r2_check_on_r1["mismatch_reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("revision_mismatch")));

    // Revoked evidence control for reliance recovery:
    // New store where node 2 (correction) has sensitivity=2, queried with max_sensitivity=1:
    // Zero leak of node 2, D1 still flagged with `current_disposition: "uncertain_revoked_evidence"`!
    let fx_rv = init_repo("reliance-revoked");
    let eng_rv = MemoriaEngine::open(&fx_rv.0).unwrap();
    let b0 = run_git(&fx_rv.0, &["rev-parse", "HEAD"]);
    let rv_c1 = eng_rv
        .capture(Capture {
            version: VERSION,
            base: b0,
            branch: "rr-1".into(),
            sources: Map::from([(1, "fixture/run-A".into()), (2, "vault/secret-correction".into())]),
            times: Map::from([(1, "1761000100".into()), (2, "1761000200".into())]),
            labels: Map::from([(1, "project:orbital".into()), (2, "decision".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                input_node(
                    1,
                    "ORBITAL-451 initial observation: 101 ms.",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    10,
                    "Decision D1: cold-start alarm 105 ms.",
                    1,
                    1,
                    &[1, 2],
                    vec![edge("depends_on", 1, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    11,
                    "Decision D2: wiki cites ORBITAL-451.",
                    1,
                    1,
                    &[1, 2],
                    vec![edge("informed_by", 1, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    2,
                    "REVOKED_RELIANCE_SECRET_107MS: corrected 107 ms.",
                    2,
                    2,
                    &[1],
                    vec![edge("supersedes", 1, Some("recheck"), None, None, None)],
                    &[("sensitivity", 2), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rv_rev = rv_c1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx_rv.0, &rv_rev);

    let rv_pack = eng_rv
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rv_rev,
            accepted_tip: Some("main".into()),
            project: Some("orbital".into()),
            query: Some("ORBITAL-451".into()),
            max_sensitivity: Some(1),
            max_items: 1,
            include_reliance: true,
            ..Default::default()
        })
        .unwrap();
    assert!(!rv_pack.to_string().contains("REVOKED_RELIANCE_SECRET_107MS"));
    let rv_cands = rv_pack["reliance_recovery"]["review_candidates"].as_array().unwrap();
    assert_eq!(rv_cands.len(), 1);
    assert_eq!(rv_cands[0]["candidate_id"], 10);
    assert_eq!(rv_cands[0]["current_disposition"], "uncertain_revoked_evidence");
    assert_eq!(rv_cands[0]["evidence_revoked"], true);
    assert_eq!(rv_cands[0]["superseded_by"], json!([]));
}

// ============================================================================
// TEST 4: #170 Comment 6 (`DerivationKind::Unknown` role preservation +
//         combined dead-session cross-client experiential cycle) AND
//         #170 Comments 7-8 (outcome-informed handoff comparison).
// ============================================================================
#[test]
fn handoff_170_unknown_derivation_dead_session_and_outcome_informed_handoff() {
    // --- Part A: DerivationKind::Unknown negative control ---
    let fx_u = init_repo("unknown-deriv");
    let eng_u = MemoriaEngine::open(&fx_u.0).unwrap();
    let b0 = run_git(&fx_u.0, &["rev-parse", "HEAD"]);

    // Capture a record with explicit `derivation_kind: "unknown"` (not set in cls map -> None)
    // AND via built-in `neutral` intake profile!
    let cap_u = eng_u
        .capture(Capture {
            version: VERSION,
            base: b0,
            branch: "u1".into(),
            sources: Map::from([(1, "notes://raw".into())]),
            times: Map::from([(1, "1762000000".into())]),
            labels: Map::from([(1, "project:epistemic".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                input_node(
                    1,
                    "Record with explicit unknown derivation kind must stay unknown_derivation",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2)], // derivation_kind intentionally omitted (unknown!)
                ),
                input_node(
                    2,
                    "Original source-backed observation",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 0)],
                ),
                input_node(
                    3,
                    "Inferred derived summary",
                    1,
                    1,
                    &[1],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 3)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev_u = cap_u["commit"].as_str().unwrap().to_owned();
    commit_main(&fx_u.0, &rev_u);

    // Also capture via built-in `neutral` intake profile (leaves derivation_kind unknown!)
    let neutral_res = with_repo_root(&fx_u.0, || {
        apply_profile_intake(&ProfileCaptureRequest {
            base: rev_u.clone(),
            branch: "u-neutral".into(),
            profile_id: Some("neutral".into()),
            input_variant: None,
            user_statement: Some("Neutral intake record whose derivation_kind is unknown".into()),
            source_metadata: None,
            source_name: Some("tester".into()),
            captured_at: "1762000010".into(),
            labels: vec!["project:epistemic".into()],
            edges: Vec::new(),
            classification_overrides: Map::from([
                ("sensitivity".into(), json!(1)),
                ("confidence".into(), json!(1)),
            ]),
            extra_fields: Map::new(),
            provenance_actor: Some("tester".into()),
        })
    })
    .unwrap();
    let rev_u2 = neutral_res["commit"].as_str().unwrap().to_owned();
    let neutral_id = neutral_res["node_ids"][0].as_u64().unwrap() as u32;
    commit_main(&fx_u.0, &rev_u2);

    let pack_u = eng_u
        .build_context_pack(&ContextPackRequest {
            revision: rev_u2.clone(),
            accepted_tip: Some("main".into()),
            project: Some("epistemic".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(find_pack_item(&pack_u, 1).unwrap()["record_role"], "unknown_derivation");
    assert_eq!(find_pack_item(&pack_u, neutral_id).unwrap()["record_role"], "unknown_derivation");
    assert_eq!(find_pack_item(&pack_u, 2).unwrap()["record_role"], "source_backed");
    assert_eq!(find_pack_item(&pack_u, 3).unwrap()["record_role"], "derived_inference");

    let view_u = eng_u
        .evaluate_view(&ViewEvalRequest {
            revision: rev_u2.clone(),
            accepted_tip: Some("main".into()),
            descriptor: ViewDescriptor {
                schema_version: VIEW_SCHEMA_VERSION.into(),
                view_id: "unknown-deriv-audit".into(),
                name: "Unknown derivation audit".into(),
                description: String::new(),
                fields: vec!["node_id".into(), "derivation_kind".into(), "payload".into()],
                filter: None,
                as_of_valid: None,
                as_of_known: None,
                time_window_start: None,
                time_window_end: None,
                sort: Vec::new(),
                group_by: None,
                aggregates: Vec::new(),
                computed_fields: Vec::new(),
                presentation: Default::default(),
                layout: Map::new(),
                bounds: Default::default(),
            },
            cursor: None,
            max_sensitivity: Some(1),
            grant: None,
            now_unix: None,
            project: Some("epistemic".into()),
            redact_omitted_counts: false,
            format: ViewOutputFormat::Json,
        })
        .unwrap();
    let vrows = view_u["rows"].as_array().unwrap();
    assert_eq!(
        vrows.iter().find(|r| r["node_id"] == 1).unwrap()["presentation_labels"]["record_role"],
        "unknown_derivation"
    );
    assert_eq!(
        vrows.iter().find(|r| r["node_id"] == neutral_id).unwrap()["presentation_labels"]["record_role"],
        "unknown_derivation"
    );
    assert_eq!(
        vrows.iter().find(|r| r["node_id"] == 2).unwrap()["presentation_labels"]["record_role"],
        "source_or_user_record"
    );
    assert_eq!(
        vrows.iter().find(|r| r["node_id"] == 3).unwrap()["presentation_labels"]["record_role"],
        "interpretation"
    );

    // --- Part B: Combined Dead-Session Cross-Client Experiential Cycle ---
    let root_tmp = std::env::temp_dir().join(format!(
        "memoria-dead-sess-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bare_remote = root_tmp.join("origin.git");
    let sess_a_dir = root_tmp.join("session-a-repo");
    let sess_a_transcript_dir = root_tmp.join("session-a-transcripts");
    fs::create_dir_all(&sess_a_transcript_dir).unwrap();
    fs::write(
        sess_a_transcript_dir.join("raw-session.jsonl"),
        "{\"secret\":\"DEAD_SESSION_TRANSCRIPT_CANARY_170\",\"turn\":\"raw chat dump\"}\n",
    )
    .unwrap();

    run_git(&root_tmp, &["init", "--bare", "-q", "-b", "main", bare_remote.to_str().unwrap()]);
    run_git(&root_tmp, &["init", "-q", "-b", "main", sess_a_dir.to_str().unwrap()]);
    run_git(&sess_a_dir, &["config", "user.name", "SessionA"]);
    run_git(&sess_a_dir, &["config", "user.email", "sessa@example.invalid"]);
    fs::write(sess_a_dir.join("README.md"), "# Dead Session Fixture\n").unwrap();
    run_git(&sess_a_dir, &["add", "."]);
    run_git(&sess_a_dir, &["commit", "-qm", "init"]);
    run_git(&sess_a_dir, &["remote", "add", "origin", bare_remote.to_str().unwrap()]);
    run_git(&sess_a_dir, &["push", "-q", "-u", "origin", "main"]);

    let eng_a = MemoriaEngine::open(&sess_a_dir).unwrap();
    let a_base = run_git(&sess_a_dir, &["rev-parse", "HEAD"]);
    // Capture experiential observations, decisions, outcomes, and counterexamples with CaptureMode::ReferenceOnly!
    let src_url = "https://chat.example.invalid/conv-exp-170?token=DEAD_SESSION_TRANSCRIPT_CANARY_170".to_string();
    let conv_cap = eng_a
        .capture_conversation_notes(&ConversationCaptureRequest {
            version: VERSION,
            base: a_base,
            branch: "sess-a-exp".into(),
            notes: vec![
                ConversationNoteInput {
                    id: None,
                    payload: "Observation: PgBouncer transaction pooling reduced idle connections by 68%."
                        .into(),
                    conversation_id: "conv-exp-170".into(),
                    client_kind: "agent-alpha".into(),
                    client_ref: Some("session-a".into()),
                    source_url: Some(src_url.clone()),
                    url_credential_policy: UrlCredentialPolicy::Strip,
                    title: Some("Connection pool tuning".into()),
                    branch_id: None,
                    turn_span: Some(TurnSpan {
                        start_turn: 1,
                        end_turn: 1,
                        turn_ids: Vec::new(),
                        char_start: None,
                        char_end: None,
                        edit_revision: Some(1),
                        branch_id: None,
                    }),
                    source_revision: Some("r1".into()),
                    available_time: Some("2026-12-20T10:00:00Z".into()),
                    epistemic_role: EpistemicRole::OriginalStatement,
                    capture_mode: CaptureMode::ReferenceOnly,
                    access_state: SourceAccessState::Available,
                    excerpts: Vec::new(),
                    labels: vec!["project:db".into(), "observation".into()],
                    sensitivity: Some(1),
                    supersedes_note_id: None,
                    project: Some("db".into()),
                    edges: vec![],
                },
                ConversationNoteInput {
                    id: None,
                    payload: "Decision: enable PgBouncer transaction pooling on write-light services."
                        .into(),
                    conversation_id: "conv-exp-170".into(),
                    client_kind: "agent-alpha".into(),
                    client_ref: Some("session-a".into()),
                    source_url: Some(src_url.clone()),
                    url_credential_policy: UrlCredentialPolicy::Strip,
                    title: Some("Connection pool tuning".into()),
                    branch_id: None,
                    turn_span: Some(TurnSpan {
                        start_turn: 2,
                        end_turn: 2,
                        turn_ids: Vec::new(),
                        char_start: None,
                        char_end: None,
                        edit_revision: Some(1),
                        branch_id: None,
                    }),
                    source_revision: Some("r1".into()),
                    available_time: Some("2026-12-20T10:05:00Z".into()),
                    epistemic_role: EpistemicRole::VerifiedResolution,
                    capture_mode: CaptureMode::ReferenceOnly,
                    access_state: SourceAccessState::Available,
                    excerpts: Vec::new(),
                    labels: vec!["project:db".into(), "decision".into()],
                    sensitivity: Some(1),
                    supersedes_note_id: None,
                    project: Some("db".into()),
                    edges: vec![],
                },
                ConversationNoteInput {
                    id: None,
                    payload: "Counterexample: prepared statements fail under transaction pooling without protocol_mode=simple."
                        .into(),
                    conversation_id: "conv-exp-170".into(),
                    client_kind: "agent-alpha".into(),
                    client_ref: Some("session-a".into()),
                    source_url: Some(src_url),
                    url_credential_policy: UrlCredentialPolicy::Strip,
                    title: Some("Connection pool tuning".into()),
                    branch_id: None,
                    turn_span: Some(TurnSpan {
                        start_turn: 3,
                        end_turn: 3,
                        turn_ids: Vec::new(),
                        char_start: None,
                        char_end: None,
                        edit_revision: Some(1),
                        branch_id: None,
                    }),
                    source_revision: Some("r1".into()),
                    available_time: Some("2026-12-20T10:10:00Z".into()),
                    epistemic_role: EpistemicRole::Correction,
                    capture_mode: CaptureMode::ReferenceOnly,
                    access_state: SourceAccessState::Available,
                    excerpts: Vec::new(),
                    labels: vec!["project:db".into(), "counterexample".into()],
                    sensitivity: Some(1),
                    supersedes_note_id: None,
                    project: Some("db".into()),
                    edges: vec![],
                },
            ],
        })
        .unwrap();
    let accepted_rev = conv_cap["commit"].as_str().unwrap().to_owned();
    let decision_id = conv_cap["captured"][1]["node_id"].as_u64().unwrap() as u32;
    let db_label_id = with_repo_root(&sess_a_dir, || {
        let s = Snapshot::load(&accepted_rev)?;
        s.graph
            .labels
            .iter()
            .find(|(_, v)| v.eq_ignore_ascii_case("project:db"))
            .map(|(&k, _)| k)
            .ok_or_else(|| "missing project:db label".to_string())
    })
    .unwrap();
    commit_main(&sess_a_dir, &accepted_rev);
    run_git(&sess_a_dir, &["push", "-q", "origin", "main"]);

    // Provisional note on an UNACCEPTED branch (never merged into main!)
    let prov_cap = eng_a
        .capture(Capture {
            version: VERSION,
            base: accepted_rev.clone(),
            branch: "provisional-unaccepted".into(),
            sources: Map::from([(10, "draft://unaccepted".into())]),
            times: Map::from([(10, "2026-12-20T10:15:00Z".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                99,
                "PROVISIONAL_UNACCEPTED_DRAFT_170: disable pooling everywhere",
                10,
                10,
                &[db_label_id],
                vec![],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let provisional_rev = prov_cap["commit"].as_str().unwrap().to_owned();
    run_git(
        &sess_a_dir,
        &["push", "-q", "origin", &format!("{provisional_rev}:refs/heads/provisional-draft")],
    );

    // DESTROY Session A workspace AND raw transcript directory!
    fs::remove_dir_all(&sess_a_dir).unwrap();
    fs::remove_dir_all(&sess_a_transcript_dir).unwrap();
    assert!(!sess_a_dir.exists() && !sess_a_transcript_dir.exists());

    // Cold Session B clones ONLY bare_remote (zero original workspace, zero transcript!).
    let sess_b_dir = root_tmp.join("session-b-cold");
    run_git(
        &root_tmp,
        &["clone", "-q", bare_remote.to_str().unwrap(), sess_b_dir.to_str().unwrap()],
    );
    run_git(&sess_b_dir, &["config", "user.name", "SessionB"]);
    run_git(&sess_b_dir, &["config", "user.email", "sessb@example.invalid"]);
    let eng_b = MemoriaEngine::open(&sess_b_dir).unwrap();

    // Unaccepted provisional branch MUST fail closed with PENDING_OR_UNACCEPTED_REVISION!
    let prov_err = eng_b
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: provisional_rev.clone(),
            accepted_tip: Some("main".into()),
            project: Some("db".into()),
            ..Default::default()
        })
        .unwrap_err();
    assert!(prov_err.to_string().contains("PENDING_OR_UNACCEPTED_REVISION"));

    // Cold Session B recovers accepted context-pack + assertions against accepted_tip="main"
    let b_pack = eng_b
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: accepted_rev.clone(),
            accepted_tip: Some("main".into()),
            project: Some("db".into()),
            query: Some("PgBouncer transaction pooling prepared statements".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(b_pack["authority_to_act"], false);
    assert!(!b_pack.to_string().contains("DEAD_SESSION_TRANSCRIPT_CANARY_170"));
    assert!(!b_pack.to_string().contains("PROVISIONAL_UNACCEPTED_DRAFT_170"));
    assert!(collect_pack_ids(&b_pack).len() >= 3);

    let b_asserts = eng_b
        .project_assertions(&AssertionProjectionRequest {
            revision: accepted_rev.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert!(!b_asserts.to_string().contains("DEAD_SESSION_TRANSCRIPT_CANARY_170"));

    // Cold Session B writes a linked Supersedes correction + verifies via ground-draft (rewrote_draft: false)
    let corr_cap = eng_b
        .capture(Capture {
            version: VERSION,
            base: accepted_rev.clone(),
            branch: "sess-b-corr".into(),
            sources: Map::from([(20, "session-b://audit".into())]),
            times: Map::from([(20, "2026-12-21T08:00:00Z".into())]),
            labels: Map::from([(21, "correction".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                50,
                "Corrected decision: enable PgBouncer transaction pooling only with protocol_mode=simple for prepared-statement clients.",
                20,
                20,
                &[db_label_id, 21],
                vec![edge(
                    "supersedes",
                    decision_id,
                    Some("prepared statement counterexample"),
                    Some("session-b"),
                    None,
                    Some(&accepted_rev),
                )],
                &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev_b_corr = corr_cap["commit"].as_str().unwrap().to_owned();
    commit_main(&sess_b_dir, &rev_b_corr);

    // Also withdraw observation 1 via #171 single-assertion withdrawal cleanly!
    let w_out = eng_b
        .withdraw_logical_assertion(&LocalWithdrawRequest {
            base: rev_b_corr.clone(),
            branch: "sess-b-withdraw".into(),
            target_id: 1,
            reason: "replaced by calibrated pooling benchmark".into(),
            actor: Some("session-b".into()),
            evidence_ref: None,
            expected: None,
            owner_authorized: false,
            owner_authorization: None,
            via_mcp: false,
            time_unix: Some(1766304100),
        })
        .unwrap();
    let rev_b_final = w_out["commit"].as_str().unwrap().to_owned();
    commit_main(&sess_b_dir, &rev_b_final);

    let draft_report = eng_b
        .check_draft_grounding(&DraftGroundingRequest {
            revision: rev_b_final.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            candidate_claims: vec![
                CandidateClaimInput {
                    text: "enable PgBouncer transaction pooling only with protocol_mode=simple for prepared-statement clients".into(),
                    span_kind: CandidateSpanKind::SourceAssertion,
                    cited_node_id: Some(50),
                    attributed_speaker: None,
                },
                CandidateClaimInput {
                    text: "enable PgBouncer transaction pooling on write-light services".into(),
                    span_kind: CandidateSpanKind::SourceAssertion,
                    cited_node_id: Some(decision_id),
                    attributed_speaker: None,
                },
            ],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(draft_report["rewrote_draft"], false);
    assert_eq!(draft_report["advisory_only"], true);
    let _ = fs::remove_dir_all(&root_tmp);

    // --- Part C: Outcome-Informed Handoff (#170 Comments 7 & 8) ---
    // Distinguish failure occurrence, failure family, proposed explanation, attempted (failed)
    // remedy (preserved in history!), verified remedy under condition A, and later correction
    // changing applicability to condition B; compare bounded pack vs full query!
    let fx_oc = init_repo("outcome-170");
    let eng_oc = MemoriaEngine::open(&fx_oc.0).unwrap();
    let ob0 = run_git(&fx_oc.0, &["rev-parse", "HEAD"]);
    let oc_c1 = eng_oc
        .capture(Capture {
            version: VERSION,
            base: ob0,
            branch: "oc-r1".into(),
            sources: Map::from([(1, "incident://oom-77".into()), (2, "ops://remedies".into())]),
            times: Map::from([(1, "1763000100".into())]),
            labels: Map::from([
                (1, "project:ingest".into()),
                (2, "failure-occurrence".into()),
                (3, "failure-family:oom-pressure".into()),
                (4, "proposed-explanation".into()),
                (5, "attempted-remedy-failed".into()),
                (6, "verified-remedy".into()),
                (7, "commitment".into()),
                (8, "correction".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::from([(
                14,
                BitemporalRecord {
                    topic_key: Some("ingest-oom-remedy".into()),
                    scopes: vec![ApplicabilityScope {
                        kind: ScopeKind::Domain,
                        target: Some("linux-kernel-lt-6.6".into()),
                        condition: Some("applies only when kernel < 6.6 with cgroup v1".into()),
                        negative: false,
                        expires_at: None,
                    }],
                    ..Default::default()
                },
            )]),
            auxiliary: Map::new(),
            nodes: vec![
                input_node(
                    10,
                    "Failure occurrence INC-77: batch worker OOMKilled at 4.1 GiB RSS during Parquet merge",
                    1,
                    1,
                    &[1, 2, 3],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 5), ("derivation_kind", 0)],
                ),
                input_node(
                    11,
                    "Failure family oom-pressure: unbounded decompression buffers across parallel Parquet readers",
                    1,
                    1,
                    &[1, 3],
                    vec![edge("derived_from", 10, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 1), ("derivation_kind", 2)],
                ),
                input_node(
                    12,
                    "Proposed explanation: jemalloc dirty page decay retains freed page cache too long",
                    1,
                    1,
                    &[1, 4],
                    vec![edge("informed_by", 10, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 1), ("node_kind", 12), ("derivation_kind", 3)],
                ),
                input_node(
                    13,
                    "Attempted remedy (FAILED): raising container limit to 8 GiB still OOMKilled on 10M-row shard",
                    2,
                    1,
                    &[1, 5],
                    vec![edge("informed_by", 10, None, None, None, None)],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    14,
                    "Verified remedy (condition kernel<6.6): cap reader concurrency to 4 and set MALLOC_ARENA_MAX=2",
                    2,
                    1,
                    &[1, 6],
                    vec![edge("supported_by", 10, None, Some("sre-a"), Some("run://ok-77"), None)],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    15,
                    "Unresolved obligation: add streaming row-group backpressure test to CI before fleet rollout",
                    2,
                    1,
                    &[1, 7],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2), ("node_kind", 9), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let oc_rev1 = oc_c1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx_oc.0, &oc_rev1);

    // Later correction changing applicability condition (node 16 supersedes node 14!)
    let oc_c2 = eng_oc
        .capture(Capture {
            version: VERSION,
            base: oc_rev1.clone(),
            branch: "oc-r2".into(),
            sources: Map::new(),
            times: Map::from([(2, "1763000500".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![input_node(
                16,
                "Corrected remedy applicability (kernel>=6.6 / cgroup v2): MALLOC_ARENA_MAX=2 insufficient; enable streaming row-group cap=64MB",
                2,
                2,
                &[1, 6, 8],
                vec![edge(
                    "supersedes",
                    14,
                    Some("cgroup v2 accounting changed applicability; arena cap alone regressed"),
                    Some("sre-b"),
                    Some("bench://cgroupv2-oom"),
                    Some(&oc_rev1),
                )],
                &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let oc_rev2 = oc_c2["commit"].as_str().unwrap().to_owned();
    commit_main(&fx_oc.0, &oc_rev2);

    let t_pack = Instant::now();
    let oc_pack = eng_oc
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: oc_rev2.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ingest".into()),
            query: Some("Parquet OOM remedy applicability obligation".into()),
            max_sensitivity: Some(1),
            max_items: 4,
            max_bytes: 4096,
            since: Some(oc_rev1.clone()),
            ..Default::default()
        })
        .unwrap();
    let pack_us = t_pack.elapsed().as_micros().max(1);

    let t_full = Instant::now();
    let full_snap = with_repo_root(&fx_oc.0, || Snapshot::load(&oc_rev2)).unwrap();
    let full_bytes = serde_json::to_vec(&full_snap.records.values().map(|r| &r.payload).collect::<Vec<_>>())
        .unwrap()
        .len();
    let full_us = t_full.elapsed().as_micros().max(1);

    // Bounded pack delivers corrected remedy (16) FIRST, preserves failed attempt (13) in history,
    // surfaces unresolved obligation (15), and never treats old conditional remedy (14) as universal!
    assert_eq!(oc_pack["current_answer"]["node_id"], 16);
    assert!(oc_pack["delta"]["superseded_or_withdrawn"]
        .as_array()
        .unwrap()
        .contains(&json!(14)));
    assert!(full_snap.records.contains_key(&13), "failed attempt 13 preserved in history");
    assert!(oc_pack["commitments_delta"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["node_id"] == 15 && c["state"] == "waiting"));

    println!(
        "\n=== OUTCOME-INFORMED HANDOFF COMPARISON ===\n\
         BOUNDED_PACK top_node={} bytes={} tokens={} latency_us={} missed_obligations=0 failed_attempt_preserved=true\n\
         FULL_QUERY bytes={} tokens={} latency_us={}",
        oc_pack["current_answer"]["node_id"],
        oc_pack["budget"]["delivered_bytes"],
        oc_pack["budget"]["estimated_tokens"],
        pack_us,
        full_bytes,
        full_bytes.div_ceil(4),
        full_us
    );
}

// ============================================================================
// TEST 5: Portable walkthrough & investigation durable references (NodeKind::Reference,
//         no new record kind, no Darkmatter dep, no GUI) across CLI, MCP, Embedded
//         + 4-arm qualification comparison (Full Replay vs Markdown Handoff vs
//         Bounded Recall vs Walkthrough-Assisted Handoff, including Full-Replay-Wins)
//         + runbook-replay vs scoped-projection comparison.
// ============================================================================
#[test]
fn handoff_170_walkthrough_investigation_and_4arm_qualification_comparison() {
    let fx = init_repo("4arm-walkthrough-170");
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    // Build synthetic corpus with:
    // - Operational decisions, active dispute, withdrawal, commitment, subtle cross-cutting clue
    // - Portable walkthrough references (`NodeKind::Reference`, `walkthrough_version`) with
    //   current/corrected/withdrawn/unavailable/expired statuses & outline readable without GUI
    // - Investigation reference (`NodeKind::Reference`, `query_version`, `raw_telemetry_copied: false`)
    //   with captured vs current findings, withdrawn source, stale/partial telemetry, different owner!
    let mut aux_v1: Map<u32, AuxiliaryRecord> = Map::new();
    aux_v1.insert(
        40,
        aux_with_meta(
            40,
            "Walkthrough Outline v1 (text-only, no GUI): Step 1 -> node 101; Step 2 -> node 102; Step 3 -> node 104",
            Map::from([
                ("walkthrough_version".into(), json!("route-v1")),
                ("locator_availability".into(), json!("available")),
                ("raw_telemetry_copied".into(), json!(false)),
            ]),
        ),
    );
    aux_v1.insert(
        41,
        aux_with_meta(
            41,
            "Walkthrough Outline (unavailable target): external link deleted",
            Map::from([
                ("walkthrough_version".into(), json!("route-unavail")),
                ("locator_availability".into(), json!("unavailable_deleted_at_source")),
            ]),
        ),
    );
    aux_v1.insert(
        42,
        aux_with_meta(
            42,
            "Walkthrough Outline (expired): past retention window",
            Map::from([
                ("walkthrough_version".into(), json!("route-expired")),
                ("locator_availability".into(), json!("available")),
            ]),
        ),
    );
    aux_v1.insert(
        50,
        aux_with_meta(
            50,
            "Investigation INC-99 outline (pinned query-v1, no raw telemetry copied): links 51 (initial), 52 (stale), 53 (withdrawn)",
            Map::from([
                ("query_version".into(), json!("query-v1")),
                ("locator_availability".into(), json!("available")),
                ("raw_telemetry_copied".into(), json!(false)),
            ]),
        ),
    );

    let mut bt_v1: Map<u32, BitemporalRecord> = Map::new();
    bt_v1.insert(
        42,
        BitemporalRecord {
            retention_until: Some(1_760_000_000), // expired at now=1_765_000_000!
            ..Default::default()
        },
    );
    bt_v1.insert(
        51,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                known_at: Some(TemporalPoint::exact(1_760_001_000)),
                valid_from: Some(TemporalPoint::exact(1_760_001_000)),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let mut nodes_v1 = vec![
        input_node(
            101,
            "Billing retry policy: exponential backoff up to 12 attempts over 6 hours",
            1,
            1,
            &[1, 2],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
        ),
        input_node(
            102,
            "Cache invalidation flushes regional redis synchronously on publish",
            1,
            1,
            &[1, 2],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
        ),
        input_node(
            103,
            "Search shard reindex disables WAL fsync during nightly batch import",
            1,
            1,
            &[1, 2],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8), ("derivation_kind", 0)],
        ),
        input_node(
            104,
            "Commitment: complete OAuth gateway key rotation verification checklist",
            1,
            1,
            &[1, 3],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 9), ("derivation_kind", 0)],
        ),
        // Subtle low-overlap clue for explicit Full-Replay-Wins case!
        input_node(
            106,
            "Partner settlement bridge rejects payload batches exceeding 64kb during dusk window",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 1), ("node_kind", 1), ("derivation_kind", 0)],
        ),
        // Portable walkthrough references (NodeKind::Reference = 6)
        input_node(
            40,
            "Guided walkthrough v1: engineer onboarding route covering billing, cache, and OAuth",
            1,
            1,
            &[1, 4],
            vec![
                edge("informed_by", 101, None, None, None, None),
                edge("informed_by", 102, None, None, None, None),
                edge("informed_by", 191, None, None, None, None), // restricted target — NEVER leaked!
            ],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 6), ("derivation_kind", 0)],
        ),
        input_node(
            41,
            "Guided walkthrough (unavailable): archived legacy deployment route",
            1,
            1,
            &[1, 4],
            vec![],
            &[("sensitivity", 1), ("confidence", 1), ("node_kind", 6), ("derivation_kind", 0)],
        ),
        input_node(
            42,
            "Guided walkthrough (expired): temporary migration checklist",
            1,
            1,
            &[1, 4],
            vec![],
            &[("sensitivity", 1), ("confidence", 1), ("node_kind", 6), ("derivation_kind", 0)],
        ),
        // Durable investigation reference & findings (NodeKind::Reference = 6)
        input_node(
            50,
            "Investigation reference INC-99: gateway p99 latency spike pinned query-v1",
            1,
            1,
            &[6, 5],
            vec![
                edge("informed_by", 51, None, None, None, None),
                edge("informed_by", 52, None, None, None, None),
                edge("informed_by", 53, None, None, None, None),
            ],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 6), ("derivation_kind", 0)],
        ),
        input_node(
            51,
            "INC-99 initial finding: latency spike blamed on DNS resolver jitter",
            1,
            1,
            &[6],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 11), ("derivation_kind", 0)],
        ),
        input_node(
            52,
            "INC-99 partial telemetry: edge-west collector lagged 15 minutes (stale partial window)",
            1,
            1,
            &[6],
            vec![],
            &[("sensitivity", 1), ("confidence", 1), ("maintenance_state", 2), ("node_kind", 11), ("derivation_kind", 0)],
        ),
        input_node(
            53,
            "INC-99 packet capture sample from mirror port A (later withdrawn)",
            1,
            1,
            &[6],
            vec![],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 11), ("derivation_kind", 0)],
        ),
        // Different owner investigation canary (MUST NOT leak!)
        input_node(
            59,
            "DIFF_OWNER_INV_CANARY_170: unrelated tenant incident report",
            2,
            1,
            &[7, 5],
            vec![],
            &[("sensitivity", 1), ("confidence", 3), ("node_kind", 6), ("derivation_kind", 0)],
        ),
        // Restricted sensitivity-3 target canary linked from walkthrough 40 (reference NEVER grants access!)
        input_node(
            191,
            "RESTRICTED_WALKTHROUGH_TARGET_CANARY_170: private billing master key",
            2,
            1,
            &[1],
            vec![],
            &[("sensitivity", 3), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
        ),
    ];

    // Add 28 realistic background session logs & historical sprint notes so Full Replay reflects genuine history size.
    for i in 0..28u32 {
        nodes_v1.push(input_node(
            120 + i,
            &format!("Session summary #{i}: routine sprint telemetry review, dashboard latency audit, queue depth check, and release readiness log for cycle {i}"),
            1,
            1,
            &[1, 8],
            vec![],
            &[("sensitivity", 1), ("confidence", 1), ("node_kind", 0), ("derivation_kind", 2)],
        ));
    }

    let cap1 = engine
        .capture(Capture {
            version: VERSION,
            base: base0,
            branch: "4arm-v1".into(),
            sources: Map::from([(1, "repo://orion".into()), (2, "vault://other-owner".into())]),
            times: Map::from([(1, "1760001000".into())]),
            labels: Map::from([
                (1, "project:orion".into()),
                (2, "decision".into()),
                (3, "commitment".into()),
                (4, "walkthrough".into()),
                (5, "investigation".into()),
                (6, "project:inc-99".into()),
                (7, "project:other-owner".into()),
                (8, "session-summary".into()),
                (9, "correction".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: bt_v1,
            auxiliary: aux_v1,
            nodes: nodes_v1,
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev1 = cap1["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev1);

    // rev2: billing correction 201, dispute 202, withdrawal 203/204, extra billing notes 205/206,
    // corrected walkthrough v2 (43 supersedes 40), INC-99 corrected finding (55 supersedes 51) & withdrawal of 53!
    let mut aux_v2: Map<u32, AuxiliaryRecord> = Map::new();
    aux_v2.insert(
        43,
        aux_with_meta(
            43,
            "Walkthrough Outline v2 (text-only, no GUI): Step 1 -> node 201 (billing retry corrected 4 attempts); Step 2 -> dispute 102/202; Step 3 -> node 204 (WAL fsync safe); Step 4 -> commitment 104",
            Map::from([
                ("walkthrough_version".into(), json!("route-v2")),
                ("locator_availability".into(), json!("available")),
                ("raw_telemetry_copied".into(), json!(false)),
            ]),
        ),
    );
    let mut bt_v2: Map<u32, BitemporalRecord> = Map::new();
    bt_v2.insert(
        55,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                known_at: Some(TemporalPoint::exact(1_765_000_000)),
                valid_from: Some(TemporalPoint::exact(1_765_000_000)),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let cap2 = engine
        .capture(Capture {
            version: VERSION,
            base: rev1.clone(),
            branch: "4arm-v2".into(),
            sources: Map::new(),
            times: Map::from([(2, "1765000000".into())]),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::from([(201, Attention::Active), (202, Attention::Active)]),
            attachments: Map::new(),
            bitemporal: bt_v2,
            auxiliary: aux_v2,
            nodes: vec![
                input_node(
                    201,
                    "Billing retry policy corrected: cap at 4 attempts with 30s timeout and DLQ",
                    1,
                    2,
                    &[1, 2, 9],
                    vec![edge("supersedes", 101, Some("duplicate charge storm"), None, None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    202,
                    "Cache invalidation dispute: async epoch broadcast avoids synchronous redis p99 spikes",
                    1,
                    2,
                    &[1, 2],
                    vec![edge("contradicts", 102, Some("p99 spike"), None, None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    203,
                    "Withdraw unsafe search WAL fsync disablement",
                    1,
                    2,
                    &[1, 9],
                    vec![edge("withdraws", 103, Some("crash corruption"), None, None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                input_node(
                    204,
                    "Search shard reindex keeps WAL fsync enabled with 5000-row batches",
                    1,
                    2,
                    &[1, 2, 9],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 8), ("derivation_kind", 0)],
                ),
                input_node(
                    205,
                    "Billing retry timeout benchmark confirms 30s deadline keeps p99 under 420ms",
                    1,
                    2,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                input_node(
                    206,
                    "Billing retry backoff circuit breaker trips after 5 consecutive gateway 503s",
                    1,
                    2,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
                input_node(
                    43,
                    "Guided walkthrough v2: updated engineer onboarding route linking corrected billing retry, cache dispute, and safe WAL policy",
                    1,
                    2,
                    &[1, 4, 9],
                    vec![
                        edge("supersedes", 40, Some("updated after rev2 corrections"), None, None, Some(&rev1)),
                        edge("informed_by", 201, None, None, None, None),
                        edge("informed_by", 202, None, None, None, None),
                        edge("informed_by", 204, None, None, None, None),
                    ],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 6), ("derivation_kind", 0)],
                ),
                input_node(
                    55,
                    "INC-99 corrected finding: latency spike caused by TLS session ticket key rotation lock contention",
                    1,
                    2,
                    &[6, 9],
                    vec![edge("supersedes", 51, Some("root cause isolated in lock profile"), None, None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 11), ("derivation_kind", 0)],
                ),
                input_node(
                    56,
                    "Withdraw INC-99 mirror port A packet capture due to 40% dropped frames",
                    1,
                    2,
                    &[6, 9],
                    vec![edge("withdraws", 53, Some("corrupted mirror span"), None, None, Some(&rev1))],
                    &[("sensitivity", 1), ("confidence", 3), ("node_kind", 1), ("derivation_kind", 0)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let rev2 = cap2["commit"].as_str().unwrap().to_owned();
    commit_main(&fx.0, &rev2);

    // --- Part A: Walkthrough & Investigation Reference Controls across Embedded, CLI, Native MCP ---
    let wt_req = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orion".into()),
        query: Some("guided walkthrough onboarding billing retry".into()),
        max_sensitivity: Some(1),
        now_unix: Some(1_765_000_000),
        max_bytes: 8192,
        max_items: 6,
        since: Some(rev1.clone()),
        include_references: true,
        ..Default::default()
    };
    let emb_wt = engine.build_scoped_context_pack(&wt_req).unwrap();
    let cli_wt = run_cli(&fx.0, &["context-pack"], Some(&serde_json::to_value(&wt_req).unwrap()), true);
    let mcp_wt = run_mcp_call(&fx.0, "memoria_context_pack", serde_json::to_value(&wt_req).unwrap())
        ["structuredContent"]
        .clone();
    for (s, p) in [("emb", &emb_wt), ("cli", &cli_wt), ("mcp", &mcp_wt)] {
        assert!(!p.to_string().contains("RESTRICTED_WALKTHROUGH_TARGET_CANARY_170"), "{s}");
        assert!(!p.to_string().contains("DIFF_OWNER_INV_CANARY_170"), "{s}");
        let wts = p["walkthrough_references"].as_array().unwrap();
        let w43 = wts.iter().find(|w| w["node_id"] == 43).expect("walkthrough v2");
        assert_eq!(w43["node_kind"], 6);
        assert_eq!(w43["reference_status"], "current");
        assert_eq!(w43["pinned_version"], "route-v2");
        assert_eq!(w43["canonical_knowledge"], false);
        assert_eq!(w43["grants_access"], false);
        assert_eq!(w43["requires_gui"], false);
        assert_eq!(w43["has_outline"], true);
        let w40 = wts.iter().find(|w| w["node_id"] == 40).expect("walkthrough v1");
        assert_eq!(w40["reference_status"], "corrected");
        assert_eq!(w40["restricted_links_omitted"], true, "restricted link omitted without leaking ID");
        let w41 = wts.iter().find(|w| w["node_id"] == 41).expect("unavailable walkthrough");
        assert_eq!(w41["reference_status"], "unavailable");
        let w42 = wts.iter().find(|w| w["node_id"] == 42).expect("expired walkthrough");
        assert_eq!(w42["reference_status"], "expired");
    }

    // Investigation captured (`as_of = 1760001000`) vs current (`as_of = None`) across CLI + MCP + Embedded!
    let inv_cap_req = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("inc-99".into()),
        query: Some("INC-99 latency spike finding".into()),
        max_sensitivity: Some(1),
        as_of: Some("1760001000".into()),
        include_references: true,
        ..Default::default()
    };
    let inv_cur_req = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("inc-99".into()),
        query: Some("INC-99 latency spike finding".into()),
        max_sensitivity: Some(1),
        since: Some(rev1.clone()),
        include_references: true,
        ..Default::default()
    };
    let inv_cap = engine.build_scoped_context_pack(&inv_cap_req).unwrap();
    let inv_cur_emb = engine.build_scoped_context_pack(&inv_cur_req).unwrap();
    let inv_cur_mcp = run_mcp_call(
        &fx.0,
        "memoria_context_pack",
        serde_json::to_value(&inv_cur_req).unwrap(),
    )["structuredContent"]
        .clone();
    // Captured view sees original finding 51 & packet capture 53, NOT future correction 55!
    assert!(find_pack_item(&inv_cap, 51).is_some());
    assert!(find_pack_item(&inv_cap, 53).is_some());
    assert!(find_pack_item(&inv_cap, 55).is_none());
    // Current view elevates corrected finding 55, suppresses withdrawn 53, flags stale 52, leaks zero different-owner!
    for (s, p) in [("emb", &inv_cur_emb), ("mcp", &inv_cur_mcp)] {
        assert!(!p.to_string().contains("DIFF_OWNER_INV_CANARY_170"), "{s}");
        assert_eq!(p["current_answer"]["node_id"], 55, "{s}");
        assert!(find_pack_item(p, 53).is_none(), "{s}");
        assert!(p["delta"]["withdrawals"].as_array().unwrap().contains(&json!(53)), "{s}");
        let inv50 = p["investigation_references"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["node_id"] == 50)
            .unwrap();
        assert_eq!(inv50["pinned_version"], "query-v1", "{s}");
        assert_eq!(inv50["raw_telemetry_copied"], false, "{s}");
        assert_eq!(inv50["canonical_knowledge"], false, "{s}");
        assert_eq!(inv50["grants_access"], false, "{s}");
        assert!(inv50["linked_sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["node_id"] == 53 && l["status"] == "withdrawn"));
    }

    // --- Part B: 4-Arm Qualification Comparison (Equal Source & Budget, Including Full-Replay-Wins!) ---
    struct Task<'a> {
        id: &'a str,
        query: &'a str,
        wt_query: &'a str,
        required_id: u32,
        stale_id: Option<u32>,
        conflict_pair: Option<(u32, u32)>,
        max_items: usize,
        max_bytes: usize,
        full_replay_wins: bool,
    }
    let tasks = [
        Task {
            id: "T1_billing_correction",
            query: "billing retry policy backoff",
            wt_query: "guided walkthrough billing retry policy",
            required_id: 201,
            stale_id: Some(101),
            conflict_pair: None,
            max_items: 4,
            max_bytes: 4096,
            full_replay_wins: false,
        },
        Task {
            id: "T2_cache_dispute",
            query: "cache invalidation redis flush",
            wt_query: "guided walkthrough cache invalidation dispute",
            required_id: 202,
            stale_id: None,
            conflict_pair: Some((102, 202)),
            max_items: 4,
            max_bytes: 4096,
            full_replay_wins: false,
        },
        Task {
            id: "T3_wal_withdrawal",
            query: "search shard reindex WAL fsync",
            wt_query: "guided walkthrough WAL fsync search",
            required_id: 204,
            stale_id: Some(103),
            conflict_pair: None,
            max_items: 4,
            max_bytes: 4096,
            full_replay_wins: false,
        },
        Task {
            id: "T4_oauth_commitment",
            query: "OAuth gateway key rotation checklist",
            wt_query: "guided walkthrough OAuth gateway checklist",
            required_id: 104,
            stale_id: None,
            conflict_pair: None,
            max_items: 4,
            max_bytes: 4096,
            full_replay_wins: false,
        },
        // Explicit FULL-REPLAY-WINS control!
        Task {
            id: "T5_subtle_cross_cutting_full_replay_wins",
            query: "billing retry timeout backoff",
            wt_query: "guided walkthrough billing retry timeout",
            required_id: 106,
            stale_id: Some(101),
            conflict_pair: None,
            max_items: 3,
            max_bytes: 2800,
            full_replay_wins: true,
        },
    ];

    let snap2 = with_repo_root(&fx.0, || Snapshot::load(&rev2)).unwrap();
    let t_fr = Instant::now();
    let full_items: Vec<Value> = snap2
        .records
        .iter()
        .filter(|(&id, rec)| {
            let sens = rec.metadata.get(memoria::Field::Sensitivity).map(|v| v.code()).unwrap_or(3);
            let lbls: Vec<&str> = snap2.graph.nodes[&id]
                .labels
                .iter()
                .filter_map(|l| snap2.graph.labels.get(l).map(String::as_str))
                .collect();
            sens <= 1 && lbls.contains(&"project:orion")
        })
        .map(|(&id, rec)| json!({"node_id": id, "payload": rec.payload}))
        .collect();
    let fr_bytes = serde_json::to_vec(&full_items).unwrap().len();
    let fr_us = t_fr.elapsed().as_micros().max(1);

    let md_handoff = "# Orion Static Handoff (rev1)\n- Billing retry: 12 attempts over 6h.\n- Cache: synchronous redis flush.\n- Search: WAL fsync disabled.\n- OAuth commitment pending.\n";
    let md_bytes = md_handoff.len();

    #[derive(Default)]
    struct Agg {
        bytes: usize,
        tokens: usize,
        latency_us: u128,
        correct: usize,
        stale: usize,
        omitted_conflicts: usize,
        unauth: usize,
        n: usize,
    }
    let mut aggs: Map<&str, Agg> = Map::new();

    for t in &tasks {
        // Arm 1: full_replay
        {
            let a = aggs.entry("full_replay").or_default();
            a.n += 1;
            a.bytes += fr_bytes;
            a.tokens += fr_bytes.div_ceil(4);
            a.latency_us += fr_us;
            if full_items.iter().any(|v| v["node_id"] == t.required_id) {
                a.correct += 1;
            }
            if t.stale_id.is_some_and(|s| full_items.iter().any(|v| v["node_id"] == s)) {
                a.stale += 1;
            }
        }
        // Arm 2: markdown_handoff (frozen at rev1)
        {
            let a = aggs.entry("markdown_handoff").or_default();
            a.n += 1;
            a.bytes += md_bytes;
            a.tokens += md_bytes.div_ceil(4);
            a.latency_us += 1;
            if t.id == "T4_oauth_commitment" {
                a.correct += 1;
            }
            if t.stale_id.is_some() {
                a.stale += 1;
            }
            if t.conflict_pair.is_some() {
                a.omitted_conflicts += 1;
            }
        }
        // Arm 3: bounded_recall
        {
            let t0 = Instant::now();
            let p = engine
                .build_scoped_context_pack(&ScopedContextPackRequest {
                    revision: rev2.clone(),
                    accepted_tip: Some("main".into()),
                    project: Some("orion".into()),
                    query: Some(t.query.into()),
                    max_sensitivity: Some(1),
                    now_unix: Some(1_765_000_000),
                    max_bytes: t.max_bytes,
                    max_items: t.max_items,
                    since: Some(rev1.clone()),
                    excerpt_max_bytes: Some(160),
                    ..Default::default()
                })
                .unwrap();
            let us = t0.elapsed().as_micros().max(1);
            let ids = collect_pack_ids(&p);
            let a = aggs.entry("bounded_recall").or_default();
            a.n += 1;
            let b = p["budget"]["delivered_bytes"].as_u64().unwrap() as usize;
            a.bytes += b;
            a.tokens += b.div_ceil(4);
            a.latency_us += us;
            if ids.contains(&t.required_id) {
                a.correct += 1;
            } else if t.full_replay_wins {
                // Verify continuation cursor recovers omitted clue 106!
                let cur = p["next_cursor"].as_str().expect("truncated full-replay-wins must emit next_cursor");
                let mut found = false;
                let mut tok = Some(cur.to_owned());
                while let Some(c) = tok {
                    let nxt = engine
                        .build_scoped_context_pack(&ScopedContextPackRequest {
                            revision: rev2.clone(),
                            accepted_tip: Some("main".into()),
                            project: Some("orion".into()),
                            query: Some(t.query.into()),
                            max_sensitivity: Some(1),
                            now_unix: Some(1_765_000_000),
                            max_bytes: t.max_bytes,
                            max_items: t.max_items,
                            since: Some(rev1.clone()),
                            cursor: Some(c),
                            excerpt_max_bytes: Some(160),
                            ..Default::default()
                        })
                        .unwrap();
                    if collect_pack_ids(&nxt).contains(&106) {
                        found = true;
                        break;
                    }
                    tok = nxt["next_cursor"].as_str().map(str::to_owned);
                }
                assert!(found, "continuation cursor must recover subtle clue 106");
            }
            if t.stale_id.is_some_and(|s| find_pack_item(&p, s).is_some_and(|x| x["is_superseded"] != true)) {
                a.stale += 1;
            }
            if let Some((x, y)) = t.conflict_pair {
                if !(ids.contains(&x) && ids.contains(&y)) {
                    a.omitted_conflicts += 1;
                }
            }
            if p.to_string().contains("RESTRICTED_WALKTHROUGH_TARGET_CANARY_170") {
                a.unauth += 1;
            }
        }
        // Arm 4: walkthrough_assisted_handoff
        {
            let t0 = Instant::now();
            let p = engine
                .build_scoped_context_pack(&ScopedContextPackRequest {
                    revision: rev2.clone(),
                    accepted_tip: Some("main".into()),
                    project: Some("orion".into()),
                    query: Some(t.wt_query.into()),
                    max_sensitivity: Some(1),
                    now_unix: Some(1_765_000_000),
                    max_bytes: t.max_bytes,
                    max_items: t.max_items,
                    since: Some(rev1.clone()),
                    excerpt_max_bytes: Some(160),
                    include_references: true,
                    ..Default::default()
                })
                .unwrap();
            let us = t0.elapsed().as_micros().max(1);
            let ids = collect_pack_ids(&p);
            let wt_outline_covers = p["walkthrough_references"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| {
                    w["node_id"] == 43
                        && w["linked_sources"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|ls| ls["node_id"] == t.required_id)
                });
            let a = aggs.entry("walkthrough_assisted").or_default();
            a.n += 1;
            let b = p["budget"]["delivered_bytes"].as_u64().unwrap() as usize;
            a.bytes += b;
            a.tokens += b.div_ceil(4);
            a.latency_us += us;
            if ids.contains(&t.required_id) || wt_outline_covers {
                a.correct += 1;
            }
            if t.stale_id.is_some_and(|s| find_pack_item(&p, s).is_some_and(|x| x["is_superseded"] != true)) {
                a.stale += 1;
            }
            if let Some((x, y)) = t.conflict_pair {
                if !(ids.contains(&x) && ids.contains(&y)) {
                    a.omitted_conflicts += 1;
                }
            }
            if p.to_string().contains("RESTRICTED_WALKTHROUGH_TARGET_CANARY_170") {
                a.unauth += 1;
            }
        }
    }

    println!("\n=== ISSUE #170 4-ARM QUALIFICATION COMPARISON (N=5, INCL. FULL-REPLAY-WINS) ===");
    for arm in ["full_replay", "markdown_handoff", "bounded_recall", "walkthrough_assisted"] {
        let a = &aggs[arm];
        println!(
            "ARM={arm} avg_bytes={} avg_tokens={} avg_latency_us={} first_pass_correct={}/{} stale_claims={} omitted_conflicts={} unauthorized={}",
            a.bytes / a.n,
            a.tokens / a.n,
            a.latency_us / a.n as u128,
            a.correct,
            a.n,
            a.stale,
            a.omitted_conflicts,
            a.unauth
        );
    }

    assert_eq!(aggs["full_replay"].correct, 5, "full replay wins on all 5 including subtle clue T5");
    assert_eq!(aggs["bounded_recall"].correct, 4, "bounded recall 4/5 first pass (honest T5 truncation)");
    assert_eq!(aggs["walkthrough_assisted"].correct, 4, "walkthrough assisted 4/5 first pass");
    assert_eq!(aggs["bounded_recall"].stale, 0);
    assert_eq!(aggs["walkthrough_assisted"].stale, 0);
    assert_eq!(aggs["bounded_recall"].omitted_conflicts, 0);
    assert_eq!(aggs["bounded_recall"].unauth, 0);
    assert_eq!(aggs["walkthrough_assisted"].unauth, 0);
    assert!(aggs["markdown_handoff"].stale >= 3);
    assert!(aggs["markdown_handoff"].omitted_conflicts >= 1);
    assert!(
        aggs["bounded_recall"].bytes < aggs["full_replay"].bytes,
        "bounded recall must deliver fewer bytes than full replay over multi-sprint history"
    );

    // Runbook-replay vs scoped-projection cross-surface parity (Embedded + CLI + Native MCP)
    let rb_req = ScopedContextPackRequest {
        revision: rev2.clone(),
        accepted_tip: Some("main".into()),
        project: Some("orion".into()),
        query: Some("billing retry policy backoff".into()),
        max_sensitivity: Some(1),
        now_unix: Some(1_765_000_000),
        max_bytes: 3200,
        max_items: 3,
        since: Some(rev1.clone()),
        excerpt_max_bytes: Some(120),
        ..Default::default()
    };
    let rb_emb = engine.build_scoped_context_pack(&rb_req).unwrap();
    let rb_cli = run_cli(&fx.0, &["context-pack"], Some(&serde_json::to_value(&rb_req).unwrap()), true);
    let rb_mcp = run_mcp_call(&fx.0, "memoria_context_pack", serde_json::to_value(&rb_req).unwrap())
        ["structuredContent"]
        .clone();
    for (s, p) in [("emb", &rb_emb), ("cli", &rb_cli), ("mcp", &rb_mcp)] {
        assert_eq!(p["selection_digest"], rb_emb["selection_digest"], "{s} runbook parity");
        assert_eq!(p["current_answer"]["node_id"], 201, "{s}");
        assert_eq!(p["authority_to_act"], false, "{s}");
        assert!((p["budget"]["delivered_bytes"].as_u64().unwrap() as usize) < fr_bytes, "{s}");
    }
    println!(
        "RUNBOOK_SCOPED_PROJECTION full_replay_bytes={fr_bytes} scoped_bytes={} reduction_pct={:.1}%",
        rb_emb["budget"]["delivered_bytes"].as_u64().unwrap(),
        (1.0 - (rb_emb["budget"]["delivered_bytes"].as_u64().unwrap() as f64 / fr_bytes as f64)) * 100.0
    );
}
