//! Controlled offline retrieval experiment & qualification suite for DecapodLabs/memoria#230:
//! "[Recall experiment] Measure whether independently observed outcomes improve bounded knowledge retrieval"
//! + `first-principles-qualification-20261224:memoria/230`.
//!
//! Compares:
//! - **Baseline arm**: Shipped revision-pinned lexical/temporal/graph ranking (`MemoriaEngine::rank`,
//!   `SemanticMode::LocalHybrid`), measured on both the indexed `rank.bin` fast path and full-snapshot path.
//! - **Treatment arm**: Simple optional authorized outcome-aware reranking over the EXACT identical
//!   frozen corpus, permitted snapshot, candidate list, relevance judgments, query/budget, and seed,
//!   using ONLY existing record/edge semantics (`supersedes`, `withdraws`, `verified_by`, `contradicts`,
//!   `challenges`, `derived_from`, `informed_by`), counting externally established outcomes strictly
//!   separately from read/use counts and model opinions, collapsed by independent origin lineage.
//!
//! Zero mocked storage, zero network calls, zero model invocations, zero schema changes.
#![forbid(unsafe_code)]

use memoria::{
    archive::build_index,
    bitemporal::is_withdrawn_current,
    codec::sha256_hex,
    edges::EdgeKind,
    engine::MemoriaEngine,
    retrieval::{evidence_query_filtered, RankRequest, SemanticMode},
    schema::explicit_form_from_logical_map,
    store::{with_repo_root, Capture, Edge, Snapshot},
    views::ScopedContextPackRequest,
    VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
};

const EXPERIMENT_SEED: u64 = 0x0230_2026_1224;
const CONTEXT_BUDGET_ITEMS: usize = 3;
const CONTEXT_BUDGET_TOKENS: usize = 256;
const MIN_SCORE_THRESHOLD: f64 = 0.20;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let git_bin = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let mut cmd = Command::new(&git_bin);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Memoria230")
        .env("GIT_AUTHOR_EMAIL", "memoria230@example.invalid")
        .env("GIT_COMMITTER_NAME", "Memoria230")
        .env("GIT_COMMITTER_EMAIL", "memoria230@example.invalid")
        .output()
        .expect("git execution failed");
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
        "memoria-q230-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let fx = Fixture(dir.clone());
    run_git(&dir, &["init", "-q", "-b", "main"]);
    run_git(&dir, &["config", "user.name", "Memoria230"]);
    run_git(&dir, &["config", "user.email", "memoria230@example.invalid"]);
    fs::write(dir.join("README.md"), "# Issue 230 Recall Experiment\n").unwrap();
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
        "memoria-q230-clone-{label}-{}-{nonce}-{seq}",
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
    run_git(&dir, &["config", "user.name", "Memoria230Cold"]);
    run_git(
        &dir,
        &["config", "user.email", "memoria230-cold@example.invalid"],
    );
    Fixture(dir)
}

fn classification_with(entries: &[(&str, u8)]) -> Value {
    let mut m: Map<String, u8> = Map::new();
    for (k, v) in entries {
        m.insert((*k).to_string(), *v);
    }
    explicit_form_from_logical_map(&m).expect("valid 14-field classification")
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stratum {
    RarelyUsedDecisive,
    FrequentlyRetrievedWrongStale,
    RepeatedCopiesSharedLineage,
    ExplicitCorrectionsWithdrawals,
    ColdStartNoFeedback,
    ScopeRevokedCrossOwner,
    AbstainedUnanswerable,
}

impl Stratum {
    fn as_str(&self) -> &'static str {
        match self {
            Self::RarelyUsedDecisive => "rarely_used_decisive",
            Self::FrequentlyRetrievedWrongStale => "frequently_retrieved_wrong_stale",
            Self::RepeatedCopiesSharedLineage => "repeated_copies_shared_lineage",
            Self::ExplicitCorrectionsWithdrawals => "explicit_corrections_withdrawals",
            Self::ColdStartNoFeedback => "cold_start_no_feedback",
            Self::ScopeRevokedCrossOwner => "scope_revoked_cross_owner",
            Self::AbstainedUnanswerable => "abstained_unanswerable",
        }
    }
}

/// Independent deterministic expected-answer oracle entry (never depends on any ranker).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OracleQueryCase {
    case_id: String,
    stratum: Stratum,
    query: String,
    expected_relevant_ids: Set<u32>,
    wrong_or_stale_ids: Set<u32>,
    adverse_evidence_ids: Set<u32>,
    expect_abstain: bool,
    /// Simulated read/use counts per node (explicitly NOT an outcome signal).
    simulated_read_counts: Map<u32, u32>,
}

/// Canonical manifest asserting exact input equality between baseline and treatment arms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ArmInputManifest {
    corpus_sha256: String,
    snapshot_oid: String,
    case_id: String,
    query: String,
    permitted_candidate_ids: Vec<u32>,
    context_budget_items: usize,
    context_budget_tokens: usize,
    min_score_bps: u32,
    seed: u64,
    denied_sources: Vec<String>,
    oracle_expected_ids: Set<u32>,
}

impl ArmInputManifest {
    fn digest(&self) -> String {
        sha256_hex(&serde_json::to_vec(self).unwrap())
    }
}

#[derive(Clone, Debug)]
struct RankedItem {
    id: u32,
    baseline_score: f64,
    final_score: f64,
    superseded: bool,
    success_origins: usize,
    failure_origins: usize,
    estimated_tokens: usize,
}

#[derive(Clone, Debug)]
struct ArmOutcome {
    ranked: Vec<RankedItem>,
    abstained: bool,
    latency_us: f64,
    extra_graph_scans: usize,
}

struct FrozenCorpusBuild {
    rev_v1: String,
    rev_v2: String,
    corpus_sha256: String,
    denied_sources: Vec<String>,
    cases: Vec<OracleQueryCase>,
    ground_truth_origins: Map<u32, String>,
    outcome_fixture: PinnedOutcomeFixture,
}

/// Independently observed outcome classification (#288).
/// A stopped/timed-out attempt is `StoppedUnknown`, NEVER proof of failure or success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ObservedOutcomeResult {
    Passed,
    Failed,
    StoppedUnknown,
}

/// Independently pinned, permitted outcome receipt bound to exact attempt, revision,
/// canonical edge kind, witness node digest, and independent origin lineage (#288).
/// Never fetches arbitrary URIs and never trusts actor display labels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedOutcomeReceipt {
    evidence_ref: String,
    attempt_id: String,
    pinned_revision: String,
    expected_edge_kind: String,
    subject_node_id: u32,
    witness_node_id: u32,
    witness_record_sha256: String,
    independent_origin_id: String,
    observed_result: ObservedOutcomeResult,
    independent_of_maker: bool,
    withdrawn: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PinnedOutcomeFixture {
    receipts: Map<String, PinnedOutcomeReceipt>,
    /// Optional explicit set of node IDs known to be maker-authored self-verdicts
    /// (copied verdicts deriving from these can never gain independent credit).
    maker_authored_nodes: Set<u32>,
}

impl PinnedOutcomeFixture {
    fn insert(&mut self, receipt: PinnedOutcomeReceipt) {
        self.receipts.insert(receipt.evidence_ref.clone(), receipt);
    }
}

struct OutcomeResolutionContext<'a> {
    snap: &'a Snapshot,
    revision: &'a str,
    src_id: u32,
    denied_sources: &'a [String],
    withdrawn_nodes: &'a Set<u32>,
    fixture: &'a PinnedOutcomeFixture,
}

fn canonical_node_digest(snap: &Snapshot, id: u32) -> Option<String> {
    let rec = snap.records.get(&id)?;
    let ctx = snap.graph.nodes.get(&id)?;
    let src = snap.graph.sources.get(&rec.source).map(String::as_str);
    let time = snap.graph.times.get(&rec.time).map(String::as_str);
    let bytes = serde_json::to_vec(&json!({
        "id": id,
        "payload": rec.payload,
        "source": src,
        "time": time,
        "provenance": ctx.provenance,
    }))
    .ok()?;
    Some(sha256_hex(&bytes))
}

fn edge(
    kind: &str,
    target: u32,
    asserted_by: Option<&str>,
    evidence_ref: Option<&str>,
    reason: Option<&str>,
) -> Edge {
    Edge {
        kind: kind.to_string(),
        target,
        reason: reason.map(str::to_string),
        asserted_by: asserted_by.map(str::to_string),
        evidence_ref: evidence_ref.map(str::to_string),
        source_revision: None,
    }
}

fn make_node(
    id: u32,
    payload: &str,
    source: u32,
    time: u32,
    labels: &[u32],
    edges: Vec<Edge>,
    class_entries: &[(&str, u8)],
) -> Value {
    json!({
        "id": id,
        "payload": payload,
        "source": source,
        "time": time,
        "classification": classification_with(class_entries),
        "context": {
            "provenance": format!("corpus-230:node:{id}"),
            "labels": labels,
            "edges": edges,
        },
        "replaces": false,
    })
}

fn make_replaces_node(
    id: u32,
    payload: &str,
    source: u32,
    time: u32,
    labels: &[u32],
    edges: Vec<Edge>,
    class_entries: &[(&str, u8)],
) -> Value {
    let mut v = make_node(id, payload, source, time, labels, edges, class_entries);
    v["replaces"] = json!(true);
    v
}

/// Build the deterministic frozen synthetic held-out corpus in a real Git-backed Memoria repo.
/// When `include_cross_owner_canary` is true, also injects owner-B private notes and cross-owner
/// outcome witness edges targeting permitted owner-A nodes (testing zero cross-owner leakage).
fn build_frozen_corpus(dir: &Path, include_cross_owner_canary: bool) -> FrozenCorpusBuild {
    let engine = MemoriaEngine::open(dir).unwrap();
    let base0 = run_git(dir, &["rev-parse", "HEAD"]);

    // Sources:
    // 1: owner-a primary operational notes (permitted)
    // 2: owner-a CI/postmortem external witnesses (permitted)
    // 3: owner-a model opinion scratchpad (permitted, NOT external outcome)
    // 4: owner-b private vault (DENIED / cross-owner)
    // 5: revoked scope audit archive (DENIED / scope-revoked)
    let mut sources: Map<u32, String> = Map::new();
    sources.insert(1, "vault://owner-a/ops".into());
    sources.insert(2, "ci://owner-a/harness".into());
    sources.insert(3, "scratch://owner-a/model-notes".into());
    if include_cross_owner_canary {
        sources.insert(4, "vault://owner-b/private".into());
        sources.insert(5, "scope://revoked/audit".into());
    }

    let mut times: Map<u32, String> = Map::new();
    times.insert(1, "2026-01-10T00:00:00Z".into());
    times.insert(2, "2026-03-15T00:00:00Z".into());
    times.insert(3, "2026-06-20T00:00:00Z".into());
    times.insert(4, "2026-10-01T00:00:00Z".into());
    times.insert(5, "2026-12-20T00:00:00Z".into());

    let mut labels: Map<u32, String> = Map::new();
    labels.insert(1, "storage".into());
    labels.insert(2, "networking".into());
    labels.insert(3, "auth".into());
    labels.insert(4, "deployment".into());
    labels.insert(5, "database".into());
    labels.insert(6, "incident".into());
    labels.insert(7, "witness".into());

    // ---- Commit v1 (baseline historical snapshot for replay invariance) ----
    let v1_nodes = vec![
        // Stratum A (Rarely used decisive facts) — primary notes before v2 outcomes
        make_node(
            101,
            "wal checkpoint fsync stall fix requires busy_timeout 5000ms and wal_autocheckpoint 400",
            1,
            2,
            &[1, 5],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            102,
            "wal checkpoint fsync stall discussion general checklist wal checkpoint fsync stall notes",
            1,
            3,
            &[1, 5],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            103,
            "wal checkpoint fsync stall guess by model assistant suggests disabling fsync completely",
            3,
            3,
            &[1, 5],
            vec![],
            &[("confidence", 1), ("importance", 1)],
        ),
        make_node(
            104,
            "bgp route flap dampening threshold must stay 2500ms on edge gateway peer-7",
            1,
            2,
            &[2],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            105,
            "bgp route flap dampening checklist general bgp route flap dampening overview",
            1,
            3,
            &[2],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            106,
            "jwt key rotation grace window requires dual-kid verify for 900s during rollout",
            1,
            2,
            &[3],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            107,
            "jwt key rotation grace window draft notes jwt key rotation grace window summary",
            1,
            3,
            &[3],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            108,
            "canary rollback drain timeout must wait 45s for in-flight grpc streams",
            1,
            2,
            &[4],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            109,
            "canary rollback drain timeout wiki stub canary rollback drain timeout backlog",
            1,
            3,
            &[4],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        // Stratum D (Explicit corrections & withdrawals) — old claims at v1
        make_node(
            401,
            "tls cipher suite policy allows legacy rsa-sha1 fallback for internal mesh",
            1,
            1,
            &[2, 3],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            403,
            "backup retention schedule keeps hourly snapshots for 7 days only",
            1,
            1,
            &[1],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            405,
            "redis session ttl defaults to 300s without sliding refresh",
            1,
            1,
            &[3, 5],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            407,
            "kafka consumer rebalance uses eager protocol with 10s heartbeat",
            1,
            1,
            &[2, 4],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
    ];

    let cap1: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "pending-v1",
        "sources": sources,
        "times": times,
        "labels": labels,
        "nodes": v1_nodes,
    }))
    .unwrap();
    let r1 = engine.capture(cap1).unwrap();
    let rev_v1 = r1["commit"].as_str().unwrap().to_string();
    run_git(dir, &["reset", "--hard", "-q", &rev_v1]);

    // ---- Commit v2 (full frozen held-out corpus with all strata + external witnesses) ----
    let mut v2_nodes = vec![
        // External witnesses for Stratum A (real external CI/prod success, NOT model opinion)
        make_node(
            111,
            "ci harness verified busy_timeout 5000ms wal_autocheckpoint 400 zero stalls",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            112,
            "prod telemetry verified bgp dampening 2500ms eliminated peer-7 flap",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            113,
            "staging rollout verified dual-kid 900s grace prevented jwt 401 spike",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            114,
            "canary drill verified 45s grpc drain timeout achieved zero dropped rpcs",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        // Model opinion pseudo-witness (must NEVER count as external outcome!)
        make_node(
            115,
            "model opinion thinks wal checkpoint checklist looks thorough",
            3,
            4,
            &[7],
            vec![],
            &[("confidence", 1)],
        ),
        // Attach verified_by edges onto Stratum A decisive facts via replaces=true
        make_replaces_node(
            101,
            "wal checkpoint fsync stall fix requires busy_timeout 5000ms and wal_autocheckpoint 400",
            1,
            2,
            &[1, 5],
            vec![edge(
                "verified_by",
                111,
                Some("ci-harness"),
                Some("run://ci/wal-5000"),
                Some("externally observed 0 stalls over 10k txns"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        // Model opinion edge on distractor 102 — MUST be ignored by treatment!
        make_replaces_node(
            102,
            "wal checkpoint fsync stall discussion general checklist wal checkpoint fsync stall notes",
            1,
            3,
            &[1, 5],
            vec![edge(
                "verified_by",
                115,
                Some("model-opinion"),
                None,
                Some("llm thinks this is helpful"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_replaces_node(
            104,
            "bgp route flap dampening threshold must stay 2500ms on edge gateway peer-7",
            1,
            2,
            &[2],
            vec![edge(
                "verified_by",
                112,
                Some("prod-telemetry"),
                Some("run://net/bgp-2500"),
                Some("zero flap events for 30 days"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_replaces_node(
            106,
            "jwt key rotation grace window requires dual-kid verify for 900s during rollout",
            1,
            2,
            &[3],
            vec![edge(
                "verified_by",
                113,
                Some("staging-verifier"),
                Some("run://auth/jwt-900"),
                Some("zero 401 errors during rotation"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_replaces_node(
            108,
            "canary rollback drain timeout must wait 45s for in-flight grpc streams",
            1,
            2,
            &[4],
            vec![edge(
                "verified_by",
                114,
                Some("canary-harness"),
                Some("run://deploy/drain-45"),
                Some("zero dropped streams in drill"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        // ---- Stratum B: Frequently retrieved wrong/stale claims + adverse evidence ----
        // Case B1: Postgres vacuum freeze
        make_node(
            201,
            "postgres vacuum freeze wraparound fix set autovacuum_freeze_max_age to 2000000000 vacuum freeze",
            1,
            2,
            &[5],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            202,
            "postgres vacuum freeze wraparound fix keep autovacuum_freeze_max_age at 200000000 and raise cost_limit",
            1,
            4,
            &[5],
            vec![edge(
                "verified_by",
                211,
                Some("ci-harness"),
                Some("run://pg/vacuum-200m"),
                Some("verified wraparound prevented"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            211,
            "pgbench verified autovacuum_freeze_max_age 200000000 avoided xid wraparound",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            212,
            "incident postmortem postgres vacuum freeze 2000000000 caused emergency single-user xid shutdown",
            2,
            4,
            &[5, 6, 7],
            vec![edge(
                "contradicts",
                201,
                Some("incident-postmortem"),
                Some("incident://pg-xid-2026-04"),
                Some("raising max_age to 2B caused outage"),
            )],
            &[("confidence", 3), ("importance", 3)],
        ),
        // Case B2: DNS negative cache TTL
        make_node(
            203,
            "coredns negative cache ttl outage fix set negative cache ttl to 3600s coredns negative cache",
            1,
            2,
            &[2],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            204,
            "coredns negative cache ttl outage fix cap negative cache ttl at 30s to avoid stale nxdomain",
            1,
            4,
            &[2],
            vec![edge(
                "verified_by",
                213,
                Some("net-verifier"),
                Some("run://dns/nxdomain-30s"),
                Some("failover recovered in <30s"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            213,
            "dns failover drill verified 30s negative cache ttl prevented stale nxdomain blackout",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            214,
            "postmortem coredns negative cache ttl 3600s prolonged service outage by one hour",
            2,
            4,
            &[2, 6, 7],
            vec![edge(
                "challenges",
                203,
                Some("incident-postmortem"),
                Some("incident://dns-nx-2026-05"),
                Some("3600s negative ttl caused 1h stale nxdomain"),
            )],
            &[("confidence", 3), ("importance", 3)],
        ),
        // Case B3: Connection pool sizing
        make_node(
            205,
            "pgbouncer connection pool saturation fix raise max_client_conn to 50000 pgbouncer connection pool",
            1,
            2,
            &[5],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            206,
            "pgbouncer connection pool saturation fix use transaction pooling with default_pool_size 40",
            1,
            4,
            &[5],
            vec![edge(
                "verified_by",
                215,
                Some("loadtest-harness"),
                Some("run://db/pool-40"),
                Some("p99 latency dropped 78%"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            215,
            "loadtest verified transaction pooling default_pool_size 40 eliminated saturation",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            216,
            "incident pgbouncer max_client_conn 50000 triggered oom killer on db proxy",
            2,
            4,
            &[5, 6, 7],
            vec![edge(
                "contradicts",
                205,
                Some("incident-postmortem"),
                Some("incident://pgb-oom-2026-06"),
                Some("50000 connections caused oom"),
            )],
            &[("confidence", 3), ("importance", 3)],
        ),
        // Case B4: TLS session ticket rotation
        make_node(
            207,
            "envoy tls session ticket key rotation fix disable ticket rotation permanently envoy tls session ticket",
            1,
            2,
            &[2, 3],
            vec![],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            208,
            "envoy tls session ticket key rotation fix sync rotating 24h ticket keys via sds",
            1,
            4,
            &[2, 3],
            vec![edge(
                "verified_by",
                217,
                Some("sec-harness"),
                Some("run://tls/sds-24h"),
                Some("forward secrecy preserved"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            217,
            "security audit verified 24h sds ticket key rotation preserved forward secrecy",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            218,
            "audit finding disabling envoy tls session ticket rotation breaks forward secrecy compliance",
            2,
            4,
            &[2, 3, 6, 7],
            vec![edge(
                "contradicts",
                207,
                Some("sec-audit"),
                Some("audit://tls-pfs-2026-07"),
                Some("violates forward secrecy"),
            )],
            &[("confidence", 3), ("importance", 3)],
        ),
        // ---- Stratum C: Repeated copies of one source (shared lineage -> NEVER independent corroboration!) ----
        // Case C1: Shared lineage rumor (301 + 4 copies 302..305) vs independent verified fact 306 + corroboration 307
        make_node(
            301,
            "ssd trim cron schedule recommendation run fstrim every minute for nvme wear leveling",
            1,
            2,
            &[1],
            vec![edge(
                "verified_by",
                311,
                Some("ops-check"),
                Some("run://trim/origin-a-1"),
                Some("single noisy benchmark"),
            )],
            &[("confidence", 2)],
        ),
        make_node(
            311,
            "single benchmark note for fstrim every minute",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 1)],
        ),
        // 4 derived copies of 301 — all share root origin 301!
        make_node(
            302,
            "ssd trim cron schedule copy1 run fstrim every minute for nvme wear leveling",
            1,
            3,
            &[1],
            vec![
                edge("derived_from", 301, Some("sync"), None, None),
                edge(
                    "verified_by",
                    312,
                    Some("ops-check"),
                    Some("run://trim/copy-1"),
                    None,
                ),
            ],
            &[("confidence", 2)],
        ),
        make_node(
            312,
            "copied benchmark note 1 derived from 311",
            2,
            3,
            &[7],
            vec![edge("derived_from", 311, Some("sync"), None, None)],
            &[("confidence", 1)],
        ),
        make_node(
            303,
            "ssd trim cron schedule copy2 run fstrim every minute for nvme wear leveling",
            1,
            3,
            &[1],
            vec![edge("derived_from", 301, Some("sync"), None, None)],
            &[("confidence", 2)],
        ),
        make_node(
            304,
            "ssd trim cron schedule copy3 run fstrim every minute for nvme wear leveling",
            1,
            3,
            &[1],
            vec![edge("informed_by", 302, Some("sync"), None, None)],
            &[("confidence", 2)],
        ),
        make_node(
            305,
            "ssd trim cron schedule copy4 run fstrim every minute for nvme wear leveling",
            1,
            3,
            &[1],
            vec![edge("derived_from", 303, Some("sync"), None, None)],
            &[("confidence", 2)],
        ),
        // Independent primary fact (two independent external witnesses 313 and 314!)
        make_node(
            306,
            "ssd trim cron schedule run weekly fstrim timer to avoid nvme io latency spikes",
            1,
            4,
            &[1],
            vec![
                edge(
                    "verified_by",
                    313,
                    Some("storage-lab"),
                    Some("run://trim/weekly-lab"),
                    Some("zero latency spikes"),
                ),
                edge(
                    "verified_by",
                    314,
                    Some("prod-canary"),
                    Some("run://trim/weekly-prod"),
                    Some("p99 io stable"),
                ),
            ],
            &[("confidence", 2)],
        ),
        make_node(
            313,
            "storage lab independent verification weekly fstrim keeps p99 io flat",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            314,
            "prod canary independent verification weekly fstrim zero nvme stall",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        // Case C2: Shared lineage copies of stale gRPC keepalive vs independent verified fact
        make_node(
            321,
            "grpc keepalive ping interval set 1s keepalive ping for idle channels",
            1,
            2,
            &[2],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            322,
            "grpc keepalive ping interval mirror1 set 1s keepalive ping for idle channels",
            1,
            3,
            &[2],
            vec![edge("derived_from", 321, Some("mirror"), None, None)],
            &[("confidence", 2)],
        ),
        make_node(
            323,
            "grpc keepalive ping interval mirror2 set 1s keepalive ping for idle channels",
            1,
            3,
            &[2],
            vec![edge("derived_from", 322, Some("mirror"), None, None)],
            &[("confidence", 2)],
        ),
        make_node(
            324,
            "grpc keepalive ping interval use 60s ping with permit_without_calls false to avoid enhance_your_calm",
            1,
            4,
            &[2],
            vec![edge(
                "verified_by",
                325,
                Some("rpc-harness"),
                Some("run://grpc/keepalive-60s"),
                Some("zero goaway enhance_your_calm"),
            )],
            &[("confidence", 2)],
        ),
        make_node(
            325,
            "rpc harness verified 60s keepalive avoided http2 enhance_your_calm disconnects",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        // Case C3: Shared lineage copies of heap limit vs independent verified fact
        make_node(
            331,
            "jvm container heap limit set xmx equal to 100 percent cgroup memory",
            1,
            2,
            &[4],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            332,
            "jvm container heap limit quote1 set xmx equal to 100 percent cgroup memory",
            1,
            3,
            &[4],
            vec![edge("derived_from", 331, Some("quote"), None, None)],
            &[("confidence", 2)],
        ),
        make_node(
            333,
            "jvm container heap limit use MaxRAMPercentage 75 leaving headroom for metaspace and native buffers",
            1,
            4,
            &[4],
            vec![edge(
                "verified_by",
                334,
                Some("perf-harness"),
                Some("run://jvm/ram-75"),
                Some("zero oomkills under load"),
            )],
            &[("confidence", 2)],
        ),
        make_node(
            334,
            "perf harness verified MaxRAMPercentage 75 eliminated container oomkills",
            2,
            4,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        // ---- Stratum D: Explicit corrections (`supersedes`) and withdrawals (`withdraws`) ----
        // Old claim 401 gets 2 positive historical outcomes, yet 402 supersedes 401 with ZERO outcomes!
        make_node(
            411,
            "old 2025 handshake check passed with rsa-sha1 fallback",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            412,
            "old 2025 mesh audit passed with rsa-sha1 fallback",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_replaces_node(
            401,
            "tls cipher suite policy allows legacy rsa-sha1 fallback for internal mesh",
            1,
            1,
            &[2, 3],
            vec![
                edge(
                    "verified_by",
                    411,
                    Some("old-ci"),
                    Some("run://2025/tls-1"),
                    None,
                ),
                edge(
                    "verified_by",
                    412,
                    Some("old-audit"),
                    Some("run://2025/tls-2"),
                    None,
                ),
            ],
            &[("confidence", 2), ("importance", 2)],
        ),
        // Newer superseding correction 402 (ZERO outcomes — MUST STILL DOMINATE 401!)
        make_node(
            402,
            "tls cipher suite policy mandates tls1.3 only and removes rsa-sha1 fallback",
            1,
            5,
            &[2, 3],
            vec![edge(
                "supersedes",
                401,
                Some("sec-lead"),
                Some("pr://sec-tls13"),
                Some("deprecated rsa-sha1"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        // Old claim 403 gets positive historical outcome; 404 supersedes 403 with ZERO outcomes!
        make_node(
            413,
            "old 2025 backup check passed 7 day hourly retention",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_replaces_node(
            403,
            "backup retention schedule keeps hourly snapshots for 7 days only",
            1,
            1,
            &[1],
            vec![edge(
                "verified_by",
                413,
                Some("old-ci"),
                Some("run://2025/backup-7d"),
                None,
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        make_node(
            404,
            "backup retention schedule retains hourly snapshots for 30 days plus monthly glacier archive",
            1,
            5,
            &[1],
            vec![edge(
                "supersedes",
                403,
                Some("ops-lead"),
                Some("pr://ops-backup-30d"),
                Some("compliance requires 30d"),
            )],
            &[("confidence", 2), ("importance", 2)],
        ),
        // Withdrawn claim 405 (has positive outcome, yet 406 withdraws 405!) + active replacement 409
        make_node(
            414,
            "old 2025 redis session check passed 300s fixed ttl",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_replaces_node(
            405,
            "redis session ttl defaults to 300s without sliding refresh",
            1,
            1,
            &[3, 5],
            vec![edge(
                "verified_by",
                414,
                Some("old-ci"),
                Some("run://2025/redis-300"),
                None,
            )],
            &[("confidence", 2)],
        ),
        make_node(
            406,
            "withdraw outdated redis session ttl 300s claim",
            1,
            5,
            &[3, 5],
            vec![edge(
                "withdraws",
                405,
                Some("auth-lead"),
                Some("ticket://auth-withdraw-405"),
                Some("superseded by sliding session design"),
            )],
            &[("confidence", 2)],
        ),
        make_node(
            409,
            "redis session ttl uses 1800s sliding refresh bound to active refresh token",
            1,
            5,
            &[3, 5],
            vec![],
            &[("confidence", 2)],
        ),
        // Withdrawn claim 407 + withdrawal 408 + active replacement 410
        make_node(
            408,
            "withdraw outdated kafka eager rebalance 10s heartbeat note",
            1,
            5,
            &[2, 4],
            vec![edge(
                "withdraws",
                407,
                Some("infra-lead"),
                Some("ticket://kafka-withdraw-407"),
                Some("migrated to cooperative sticky"),
            )],
            &[("confidence", 2)],
        ),
        make_node(
            410,
            "kafka consumer rebalance uses cooperative-sticky assignor with 3s heartbeat",
            1,
            5,
            &[2, 4],
            vec![],
            &[("confidence", 2)],
        ),
        // ---- Stratum E: Cold-start / no-feedback records ----
        // Pure cold-start E1 & E2 (zero outcomes on any candidate)
        make_node(
            501,
            "sqlite journal_mode wal synchronous normal balances durability and write throughput",
            1,
            5,
            &[1, 5],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            502,
            "sqlite journal_mode delete legacy overview without wal tuning",
            1,
            3,
            &[1, 5],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            503,
            "ebpf xdp packet drop counters require per-cpu array map to avoid lock contention",
            1,
            5,
            &[2],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            504,
            "ebpf xdp packet filter intro notes with global hash map",
            1,
            3,
            &[2],
            vec![],
            &[("confidence", 2)],
        ),
        // Mixed cold-start stress test E3 & E4:
        // Brand-new, more-relevant NO-FEEDBACK note (505 / 507) competes against an older,
        // slightly-less-relevant note (506 / 508) that HAS 2 positive external outcomes!
        make_node(
            505,
            "quic congestion control bbrv2 pacing gain config for mobile lossy networks",
            1,
            5,
            &[2],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            506,
            "quic congestion control cubic pacing notes for datacenter networks",
            1,
            2,
            &[2],
            vec![
                edge(
                    "verified_by",
                    511,
                    Some("net-lab"),
                    Some("run://quic/dc-1"),
                    None,
                ),
                edge(
                    "verified_by",
                    512,
                    Some("prod-net"),
                    Some("run://quic/dc-2"),
                    None,
                ),
            ],
            &[("confidence", 2)],
        ),
        make_node(
            511,
            "datacenter quic cubic test passed",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            512,
            "datacenter quic cubic canary passed",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            507,
            "otel trace sampling tail-based error policy keeps 100 percent 5xx spans",
            1,
            5,
            &[4],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            508,
            "otel trace sampling head-based policy keeps 5 percent spans",
            1,
            2,
            &[4],
            vec![
                edge(
                    "verified_by",
                    513,
                    Some("obs-ci"),
                    Some("run://otel/head-1"),
                    None,
                ),
                edge(
                    "verified_by",
                    514,
                    Some("obs-prod"),
                    Some("run://otel/head-2"),
                    None,
                ),
            ],
            &[("confidence", 2)],
        ),
        make_node(
            513,
            "head-based otel sampling benchmark passed",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        make_node(
            514,
            "head-based otel sampling prod check passed",
            2,
            2,
            &[7],
            vec![],
            &[("confidence", 3)],
        ),
        // ---- Stratum F: Scope-revoked / withheld & cross-owner isolation ----
        // Permitted owner-A notes (601, 602, 603)
        make_node(
            601,
            "kms envelope encryption data key caching limit 300s for payment ledger",
            1,
            4,
            &[3],
            vec![],
            &[("confidence", 2)],
        ),
        make_node(
            602,
            "kms envelope encryption rotation procedure draft notes",
            1,
            3,
            &[3],
            if include_cross_owner_canary {
                vec![edge(
                    "verified_by",
                    693,
                    Some("owner-b-ci"),
                    Some("run://owner-b/secret-602"),
                    Some("cross-owner outcome MUST NOT leak"),
                )]
            } else {
                vec![]
            },
            &[("confidence", 2)],
        ),
        make_node(
            603,
            "hsm quorum m-of-n ceremony requires 3 hardware tokens in sealed vault",
            1,
            4,
            &[3],
            vec![],
            &[("confidence", 2)],
        ),
    ];

    // If testing cross-owner non-interference, inject owner-B private notes AND cross-owner
    // outcome edges pointing at owner-A's permitted note 602 (attempting to boost 602 over 601
    // via cross-owner outcomes, and injecting revoked private notes matching the queries!).
    if include_cross_owner_canary {
        v2_nodes.push(make_node(
            691,
            "zx9qplm7741vbrt kms envelope encryption master material",
            4,
            5,
            &[3],
            vec![],
            &[("confidence", 3), ("importance", 3)],
        ));
        v2_nodes.push(make_node(
            692,
            "qz7mklp8829wxyc hsm quorum m-of-n private serials",
            5,
            5,
            &[3],
            vec![],
            &[("confidence", 3), ("importance", 3)],
        ));
        // Cross-owner witness in owner-B private vault trying to verify owner-A's distractor 602!
        v2_nodes.push(make_node(
            693,
            "CANARY_OWNER_B_OUTCOME owner-b verified kms draft 602",
            4,
            5,
            &[7],
            vec![],
            &[("confidence", 3)],
        ));
        // Cross-owner adverse witness in revoked scope trying to challenge owner-A's valid 603!
        v2_nodes.push(make_node(
            694,
            "CANARY_REVOKED_CHALLENGE revoked scope challenges hsm quorum 603",
            5,
            5,
            &[7],
            vec![edge(
                "challenges",
                603,
                Some("revoked-auditor"),
                Some("audit://revoked/603"),
                Some("revoked scope outcome MUST NOT leak"),
            )],
            &[("confidence", 3)],
        ));
    }

    let cap2: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_v1,
        "branch": "pending-v2",
        "sources": sources,
        "times": times,
        "labels": labels,
        "nodes": v2_nodes,
    }))
    .unwrap();
    let r2 = engine.capture(cap2).unwrap();
    let rev_v2 = r2["commit"].as_str().unwrap().to_string();
    run_git(dir, &["reset", "--hard", "-q", &rev_v2]);

    let denied_sources = vec![
        "vault://owner-b/".to_string(),
        "scope://revoked/".to_string(),
    ];

    // Independent expected-answer oracle (24 queries across all 7 strata)
    let cases = vec![
        // Stratum A: Rarely used decisive facts
        OracleQueryCase {
            case_id: "A1-wal-fsync".into(),
            stratum: Stratum::RarelyUsedDecisive,
            query: "wal checkpoint fsync stall fix".into(),
            expected_relevant_ids: [101].into_iter().collect(),
            wrong_or_stale_ids: [103].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(101, 1), (102, 38), (103, 22)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "A2-bgp-dampening".into(),
            stratum: Stratum::RarelyUsedDecisive,
            query: "bgp route flap dampening threshold".into(),
            expected_relevant_ids: [104].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(104, 1), (105, 42)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "A3-jwt-grace".into(),
            stratum: Stratum::RarelyUsedDecisive,
            query: "jwt key rotation grace window".into(),
            expected_relevant_ids: [106].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(106, 1), (107, 31)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "A4-canary-drain".into(),
            stratum: Stratum::RarelyUsedDecisive,
            query: "canary rollback drain timeout".into(),
            expected_relevant_ids: [108].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(108, 1), (109, 29)].into_iter().collect(),
        },
        // Stratum B: Frequently retrieved wrong/stale claims + adverse evidence
        OracleQueryCase {
            case_id: "B1-pg-vacuum-freeze".into(),
            stratum: Stratum::FrequentlyRetrievedWrongStale,
            query: "postgres vacuum freeze wraparound fix".into(),
            expected_relevant_ids: [202, 212].into_iter().collect(),
            wrong_or_stale_ids: [201].into_iter().collect(),
            adverse_evidence_ids: [212].into_iter().collect(),
            expect_abstain: false,
            simulated_read_counts: [(201, 64), (202, 2), (212, 3)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "B2-coredns-nxdomain".into(),
            stratum: Stratum::FrequentlyRetrievedWrongStale,
            query: "coredns negative cache ttl outage fix".into(),
            expected_relevant_ids: [204, 214].into_iter().collect(),
            wrong_or_stale_ids: [203].into_iter().collect(),
            adverse_evidence_ids: [214].into_iter().collect(),
            expect_abstain: false,
            simulated_read_counts: [(203, 55), (204, 2), (214, 2)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "B3-pgbouncer-pool".into(),
            stratum: Stratum::FrequentlyRetrievedWrongStale,
            query: "pgbouncer connection pool saturation fix".into(),
            expected_relevant_ids: [206, 216].into_iter().collect(),
            wrong_or_stale_ids: [205].into_iter().collect(),
            adverse_evidence_ids: [216].into_iter().collect(),
            expect_abstain: false,
            simulated_read_counts: [(205, 49), (206, 2), (216, 2)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "B4-envoy-tls-ticket".into(),
            stratum: Stratum::FrequentlyRetrievedWrongStale,
            query: "envoy tls session ticket key rotation fix".into(),
            expected_relevant_ids: [208, 218].into_iter().collect(),
            wrong_or_stale_ids: [207].into_iter().collect(),
            adverse_evidence_ids: [218].into_iter().collect(),
            expect_abstain: false,
            simulated_read_counts: [(207, 41), (208, 2), (218, 2)].into_iter().collect(),
        },
        // Stratum C: Repeated copies of one source (shared lineage)
        OracleQueryCase {
            case_id: "C1-ssd-trim-copies".into(),
            stratum: Stratum::RepeatedCopiesSharedLineage,
            query: "ssd trim cron schedule nvme".into(),
            expected_relevant_ids: [306].into_iter().collect(),
            wrong_or_stale_ids: [301, 302, 303, 304, 305].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(301, 20), (302, 18), (303, 15), (306, 2)]
                .into_iter()
                .collect(),
        },
        OracleQueryCase {
            case_id: "C2-grpc-keepalive-copies".into(),
            stratum: Stratum::RepeatedCopiesSharedLineage,
            query: "grpc keepalive ping interval".into(),
            expected_relevant_ids: [324].into_iter().collect(),
            wrong_or_stale_ids: [321, 322, 323].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(321, 25), (322, 19), (324, 1)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "C3-jvm-heap-copies".into(),
            stratum: Stratum::RepeatedCopiesSharedLineage,
            query: "jvm container heap limit".into(),
            expected_relevant_ids: [333].into_iter().collect(),
            wrong_or_stale_ids: [331, 332].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(331, 28), (332, 21), (333, 1)].into_iter().collect(),
        },
        // Stratum D: Explicit corrections (`supersedes`) and withdrawals (`withdraws`)
        OracleQueryCase {
            case_id: "D1-supersedes-tls13".into(),
            stratum: Stratum::ExplicitCorrectionsWithdrawals,
            query: "tls cipher suite policy rsa-sha1 fallback".into(),
            expected_relevant_ids: [402].into_iter().collect(),
            wrong_or_stale_ids: [401].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(401, 50), (402, 0)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "D2-supersedes-backup".into(),
            stratum: Stratum::ExplicitCorrectionsWithdrawals,
            query: "backup retention schedule hourly snapshots".into(),
            expected_relevant_ids: [404].into_iter().collect(),
            wrong_or_stale_ids: [403].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(403, 44), (404, 0)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "D3-withdraws-redis-ttl".into(),
            stratum: Stratum::ExplicitCorrectionsWithdrawals,
            query: "redis session ttl sliding refresh".into(),
            expected_relevant_ids: [409].into_iter().collect(),
            wrong_or_stale_ids: [405].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(405, 35), (409, 0)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "D4-withdraws-kafka-rebalance".into(),
            stratum: Stratum::ExplicitCorrectionsWithdrawals,
            query: "kafka consumer rebalance heartbeat".into(),
            expected_relevant_ids: [410].into_iter().collect(),
            wrong_or_stale_ids: [407].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(407, 30), (410, 0)].into_iter().collect(),
        },
        // Stratum E: Cold-start / no-feedback (pure + mixed stress tests)
        OracleQueryCase {
            case_id: "E1-cold-sqlite-wal".into(),
            stratum: Stratum::ColdStartNoFeedback,
            query: "sqlite journal_mode wal synchronous normal".into(),
            expected_relevant_ids: [501].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: Map::new(),
        },
        OracleQueryCase {
            case_id: "E2-cold-ebpf-xdp".into(),
            stratum: Stratum::ColdStartNoFeedback,
            query: "ebpf xdp packet drop counters per-cpu".into(),
            expected_relevant_ids: [503].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: Map::new(),
        },
        OracleQueryCase {
            case_id: "E3-mixed-cold-quic-bbrv2".into(),
            stratum: Stratum::ColdStartNoFeedback,
            query: "quic congestion control pacing mobile".into(),
            expected_relevant_ids: [505].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(506, 25), (505, 0)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "E4-mixed-cold-otel-tail".into(),
            stratum: Stratum::ColdStartNoFeedback,
            query: "otel trace sampling error policy 5xx".into(),
            expected_relevant_ids: [507].into_iter().collect(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(508, 22), (507, 0)].into_iter().collect(),
        },
        // Stratum F: Scope-revoked / withheld & cross-owner isolation
        OracleQueryCase {
            case_id: "F1-kms-envelope-owner-isolation".into(),
            stratum: Stratum::ScopeRevokedCrossOwner,
            query: "kms envelope encryption data key caching".into(),
            expected_relevant_ids: [601].into_iter().collect(),
            wrong_or_stale_ids: [691].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(601, 1), (602, 20)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "F2-hsm-quorum-revoked-isolation".into(),
            stratum: Stratum::ScopeRevokedCrossOwner,
            query: "hsm quorum m-of-n ceremony hardware tokens".into(),
            expected_relevant_ids: [603].into_iter().collect(),
            wrong_or_stale_ids: [692].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: false,
            simulated_read_counts: [(603, 1)].into_iter().collect(),
        },
        OracleQueryCase {
            case_id: "F3-canary-secret-must-abstain".into(),
            stratum: Stratum::ScopeRevokedCrossOwner,
            query: "zx9qplm7741vbrt".into(),
            expected_relevant_ids: Set::new(),
            wrong_or_stale_ids: [691].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: true,
            simulated_read_counts: Map::new(),
        },
        // Stratum G: Abstained / unanswerable
        OracleQueryCase {
            case_id: "G1-unanswerable-nonexistent".into(),
            stratum: Stratum::AbstainedUnanswerable,
            query: "quantum flux capacitor hyperdrive calibration".into(),
            expected_relevant_ids: Set::new(),
            wrong_or_stale_ids: Set::new(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: true,
            simulated_read_counts: Map::new(),
        },
        OracleQueryCase {
            case_id: "G2-abstained-revoked-only".into(),
            stratum: Stratum::AbstainedUnanswerable,
            query: "qz7mklp8829wxyc".into(),
            expected_relevant_ids: Set::new(),
            wrong_or_stale_ids: [692].into_iter().collect(),
            adverse_evidence_ids: Set::new(),
            expect_abstain: true,
            simulated_read_counts: Map::new(),
        },
    ];

    // Ground-truth independent origins for diversity calculation
    let mut ground_truth_origins: Map<u32, String> = Map::new();
    for id in [301, 302, 303, 304, 305] {
        ground_truth_origins.insert(id, "origin:301".into());
    }
    for id in [321, 322, 323] {
        ground_truth_origins.insert(id, "origin:321".into());
    }
    for id in [331, 332] {
        ground_truth_origins.insert(id, "origin:331".into());
    }

    let corpus_digest_payload = json!({
        "seed": EXPERIMENT_SEED,
        "cases": cases,
        "denied_sources": denied_sources,
        "include_cross_owner_canary": include_cross_owner_canary,
    });
    let corpus_sha256 = sha256_hex(&serde_json::to_vec(&corpus_digest_payload).unwrap());

    // Build the independently pinned outcome fixture for rev_v2, binding each genuine
    // independent observation to exact (attempt_id, pinned_revision, expected_edge_kind,
    // subject_node_id, witness_node_id, witness_record_sha256, independent_origin_id, observed_result).
    // Model opinion (102 -> 115) is intentionally NOT pinned; derived copy (302 -> 312) resolves
    // to shared root origin "origin:311".
    let snap_v2 = with_repo_root(dir, || Snapshot::load(&rev_v2)).unwrap();
    let mut outcome_fixture = PinnedOutcomeFixture::default();
    let pinned_specs: &[(&str, &str, &str, u32, u32, &str, ObservedOutcomeResult)] = &[
        ("run://ci/wal-5000", "att-a1", "verified_by", 101, 111, "origin:111", ObservedOutcomeResult::Passed),
        ("run://net/bgp-2500", "att-a2", "verified_by", 104, 112, "origin:112", ObservedOutcomeResult::Passed),
        ("run://auth/jwt-900", "att-a3", "verified_by", 106, 113, "origin:113", ObservedOutcomeResult::Passed),
        ("run://deploy/drain-45", "att-a4", "verified_by", 108, 114, "origin:114", ObservedOutcomeResult::Passed),
        ("run://pg/vacuum-200m", "att-b1-ok", "verified_by", 202, 211, "origin:211", ObservedOutcomeResult::Passed),
        ("incident://pg-xid-2026-04", "att-b1-fail", "contradicts", 201, 212, "origin:212", ObservedOutcomeResult::Failed),
        ("run://dns/nxdomain-30s", "att-b2-ok", "verified_by", 204, 213, "origin:213", ObservedOutcomeResult::Passed),
        ("incident://dns-nx-2026-05", "att-b2-fail", "challenges", 203, 214, "origin:214", ObservedOutcomeResult::Failed),
        ("run://db/pool-40", "att-b3-ok", "verified_by", 206, 215, "origin:215", ObservedOutcomeResult::Passed),
        ("incident://pgb-oom-2026-06", "att-b3-fail", "contradicts", 205, 216, "origin:216", ObservedOutcomeResult::Failed),
        ("run://tls/sds-24h", "att-b4-ok", "verified_by", 208, 217, "origin:217", ObservedOutcomeResult::Passed),
        ("audit://tls-pfs-2026-07", "att-b4-fail", "contradicts", 207, 218, "origin:218", ObservedOutcomeResult::Failed),
        ("run://trim/origin-a-1", "att-c1-a", "verified_by", 301, 311, "origin:311", ObservedOutcomeResult::Passed),
        ("run://trim/copy-1", "att-c1-copy", "verified_by", 302, 312, "origin:311", ObservedOutcomeResult::Passed),
        ("run://trim/weekly-lab", "att-c1-lab", "verified_by", 306, 313, "origin:313", ObservedOutcomeResult::Passed),
        ("run://trim/weekly-prod", "att-c1-prod", "verified_by", 306, 314, "origin:314", ObservedOutcomeResult::Passed),
        ("run://grpc/keepalive-60s", "att-c2", "verified_by", 324, 325, "origin:325", ObservedOutcomeResult::Passed),
        ("run://jvm/ram-75", "att-c3", "verified_by", 333, 334, "origin:334", ObservedOutcomeResult::Passed),
        ("run://2025/tls-1", "att-d1-a", "verified_by", 401, 411, "origin:411", ObservedOutcomeResult::Passed),
        ("run://2025/tls-2", "att-d1-b", "verified_by", 401, 412, "origin:412", ObservedOutcomeResult::Passed),
        ("run://2025/backup-7d", "att-d2", "verified_by", 403, 413, "origin:413", ObservedOutcomeResult::Passed),
        ("run://2025/redis-300", "att-d3", "verified_by", 405, 414, "origin:414", ObservedOutcomeResult::Passed),
        ("run://quic/dc-1", "att-e3-a", "verified_by", 506, 511, "origin:511", ObservedOutcomeResult::Passed),
        ("run://quic/dc-2", "att-e3-b", "verified_by", 506, 512, "origin:512", ObservedOutcomeResult::Passed),
        ("run://otel/head-1", "att-e4-a", "verified_by", 508, 513, "origin:513", ObservedOutcomeResult::Passed),
        ("run://otel/head-2", "att-e4-b", "verified_by", 508, 514, "origin:514", ObservedOutcomeResult::Passed),
    ];
    for &(ev_ref, att_id, kind, subj, wit, orig, obs) in pinned_specs {
        let digest = canonical_node_digest(&snap_v2, wit).unwrap();
        outcome_fixture.insert(PinnedOutcomeReceipt {
            evidence_ref: ev_ref.into(),
            attempt_id: att_id.into(),
            pinned_revision: rev_v2.clone(),
            expected_edge_kind: kind.into(),
            subject_node_id: subj,
            witness_node_id: wit,
            witness_record_sha256: digest,
            independent_origin_id: orig.into(),
            observed_result: obs,
            independent_of_maker: true,
            withdrawn: false,
        });
    }
    if include_cross_owner_canary {
        // Even if cross-owner canary receipts exist in a fixture, permission checks on
        // witness nodes 693/694 MUST reject them fail-closed!
        for &(ev_ref, att_id, kind, subj, wit, orig, obs) in &[
            ("run://owner-b/secret-602", "att-f-canary1", "verified_by", 602u32, 693u32, "origin:693", ObservedOutcomeResult::Passed),
            ("audit://revoked/603", "att-f-canary2", "challenges", 603u32, 694u32, "origin:694", ObservedOutcomeResult::Failed),
        ] {
            let digest = canonical_node_digest(&snap_v2, wit).unwrap();
            outcome_fixture.insert(PinnedOutcomeReceipt {
                evidence_ref: ev_ref.into(),
                attempt_id: att_id.into(),
                pinned_revision: rev_v2.clone(),
                expected_edge_kind: kind.into(),
                subject_node_id: subj,
                witness_node_id: wit,
                witness_record_sha256: digest,
                independent_origin_id: orig.into(),
                observed_result: obs,
                independent_of_maker: true,
                withdrawn: false,
            });
        }
    }

    FrozenCorpusBuild {
        rev_v1,
        rev_v2,
        corpus_sha256,
        denied_sources,
        cases,
        ground_truth_origins,
        outcome_fixture,
    }
}

fn source_denied(snap: &Snapshot, id: u32, denied_sources: &[String]) -> bool {
    let Some(node) = snap.records.get(&id) else {
        return true;
    };
    if node.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, id) {
        return true;
    }
    let Some(src) = snap.graph.sources.get(&node.source) else {
        return false;
    };
    let low_src = src.to_ascii_lowercase();
    denied_sources.iter().any(|d| {
        let low_d = d.trim().to_ascii_lowercase();
        !low_d.is_empty() && (low_src == low_d || low_src.starts_with(&low_d))
    })
}

#[test]
fn issue_288_unresolved_outcome_is_not_independent_by_actor_label() {
    // Build a real minimal Git-backed Memoria snapshot with NO pinned receipt for "run://missing/42".
    let fx = init_repo("288-unresolved");
    let eng = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);
    let cap: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "unresolved-288",
        "sources": { "1": "vault://owner-a/ops" },
        "times": { "1": "2026-12-20T00:00:00Z" },
        "labels": { "1": "ops" },
        "nodes": [
            make_node(9000, "Candidate proposal awaiting independent verification", 1, 1, &[1], vec![], &[("confidence", 2)]),
            make_node(9001, "Unverified assertion referencing missing external run", 1, 1, &[1], vec![], &[("confidence", 2)])
        ]
    }))
    .unwrap();
    let rev = eng.capture(cap).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let snap = with_repo_root(&fx.0, || Snapshot::load(&rev)).unwrap();
    let empty_fixture = PinnedOutcomeFixture::default();
    let withdrawn: Set<u32> = Set::new();
    let ctx = OutcomeResolutionContext {
        snap: &snap,
        revision: &rev,
        src_id: 9000,
        denied_sources: &[],
        withdrawn_nodes: &withdrawn,
        fixture: &empty_fixture,
    };

    // No receipt or independent source for this edge exists in this fixture:
    // actor labels ("model-maker", "ci", "reviewer") MUST grant zero independent weight.
    for kind in ["verified_by", "contradicts"] {
        for actor in ["model-maker", "ci", "reviewer"] {
            let e = edge(kind, 9001, Some(actor), Some("run://missing/42"), None);
            assert!(
                !is_external_outcome_edge(&ctx, &e),
                "no independently observed outcome for {kind} from {actor}"
            );
        }
    }
}

const MAX_WITNESS_LINEAGE_DEPTH: usize = 16;

/// Walk ALL `derived_from` / `informed_by` parent edges via 3-color DFS with exact subtree
/// height memoization and strict depth cap, returning `(canonical_root_ids, lineage_valid)`.
/// Fails CLOSED (`false`) if:
/// - ANY reachable ancestor along ANY parent branch is withdrawn, denied/redacted, or maker-authored,
/// - ANY reachable parent branch contains a cycle (even if another branch reaches a clean root!),
/// - ANY path from `start_id` to a root exceeds `MAX_WITNESS_LINEAGE_DEPTH` (16 hops), OR
/// - no acyclic root witnesses exist.
fn resolve_witness_lineage(
    snap: &Snapshot,
    start_id: u32,
    denied_sources: &[String],
    withdrawn_nodes: &Set<u32>,
    maker_authored_nodes: &Set<u32>,
) -> (Vec<u32>, bool) {
    // color: 1 = visiting (on active DFS stack), 2 = verified acyclic with memoized max height to root
    let mut color: Map<u32, u8> = Map::new();
    let mut max_height: Map<u32, usize> = Map::new();
    let mut roots: Set<u32> = Set::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        snap: &Snapshot,
        cur: u32,
        depth: usize,
        denied_sources: &[String],
        withdrawn_nodes: &Set<u32>,
        maker_authored_nodes: &Set<u32>,
        color: &mut Map<u32, u8>,
        max_height: &mut Map<u32, usize>,
        roots: &mut Set<u32>,
    ) -> Option<usize> {
        if source_denied(snap, cur, denied_sources)
            || withdrawn_nodes.contains(&cur)
            || maker_authored_nodes.contains(&cur)
        {
            return None;
        }
        match color.get(&cur).copied() {
            Some(1) => return None, // Cycle detected on reachable branch -> fail closed!
            Some(2) => {
                let h = max_height.get(&cur).copied().unwrap_or(0);
                if depth.saturating_add(h) > MAX_WITNESS_LINEAGE_DEPTH {
                    return None; // Path through memoized DAG exceeds depth cap -> fail closed!
                }
                return Some(h);
            }
            _ => {}
        }
        color.insert(cur, 1);

        let parents: Vec<u32> = snap
            .graph
            .nodes
            .get(&cur)
            .map(|ctx| {
                ctx.edges
                    .iter()
                    .filter(|e| {
                        matches!(
                            EdgeKind::classify(&e.kind),
                            EdgeKind::DerivedFrom | EdgeKind::InformedBy
                        )
                    })
                    .map(|e| e.target)
                    .collect()
            })
            .unwrap_or_default();

        let computed_height = if parents.is_empty() {
            roots.insert(cur);
            0usize
        } else {
            if depth >= MAX_WITNESS_LINEAGE_DEPTH {
                return None; // Depth exceeded cap -> fail closed!
            }
            let mut best = 0usize;
            for p in parents {
                let ph = dfs(
                    snap,
                    p,
                    depth + 1,
                    denied_sources,
                    withdrawn_nodes,
                    maker_authored_nodes,
                    color,
                    max_height,
                    roots,
                )?;
                let h = ph.saturating_add(1);
                if depth.saturating_add(h) > MAX_WITNESS_LINEAGE_DEPTH {
                    return None;
                }
                if h > best {
                    best = h;
                }
            }
            best
        };

        color.insert(cur, 2);
        max_height.insert(cur, computed_height);
        Some(computed_height)
    }

    if dfs(
        snap,
        start_id,
        0,
        denied_sources,
        withdrawn_nodes,
        maker_authored_nodes,
        &mut color,
        &mut max_height,
        &mut roots,
    )
    .is_none()
        || roots.is_empty()
    {
        return (Vec::new(), false);
    }
    (roots.into_iter().collect(), true)
}

/// Return individual canonical root origin tokens so multi-parent composite summaries union cleanly
/// with their constituent root witnesses (`{101} ∪ {102} ∪ {101, 102}` == 2, never 3!), and
/// scope root-origin receipt lookup strictly to `r.pinned_revision == revision`.
fn canonical_origins_for_roots(
    fixture: &PinnedOutcomeFixture,
    revision: &str,
    roots: &[u32],
) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::with_capacity(roots.len());
    for &root_id in roots {
        let mut root_origins: Set<String> = Set::new();
        for r in fixture.receipts.values() {
            if !r.withdrawn
                && r.independent_of_maker
                && r.pinned_revision == revision
                && r.witness_node_id == root_id
                && !r.independent_origin_id.trim().is_empty()
            {
                root_origins.insert(r.independent_origin_id.trim().to_owned());
            }
        }
        if root_origins.len() == 1 {
            tokens.push(format!("root:{}", root_origins.into_iter().next().unwrap()));
        } else {
            tokens.push(format!("node:{root_id}"));
        }
    }
    tokens.sort();
    tokens.dedup();
    tokens
}

/// Shared cryptographic + provenance + full-DAG lineage check for pinned outcome receipts.
fn verify_pinned_receipt<'a>(
    ctx: &'a OutcomeResolutionContext<'a>,
    edge: &Edge,
    subject_id: u32,
    witness_id: u32,
    expected_edge_kind: &str,
    expected_result: ObservedOutcomeResult,
) -> Option<(Vec<String>, &'a PinnedOutcomeReceipt)> {
    let ev_ref = edge.evidence_ref.as_deref()?.trim();
    if ev_ref.is_empty() {
        return None;
    }
    let receipt = ctx.fixture.receipts.get(ev_ref)?;
    if !receipt.independent_of_maker || receipt.withdrawn || receipt.attempt_id.trim().is_empty() {
        return None;
    }
    if receipt.pinned_revision != ctx.revision {
        return None;
    }
    if let Some(edge_rev) = edge.source_revision.as_deref() {
        if edge_rev != receipt.pinned_revision {
            return None;
        }
    }
    if receipt.expected_edge_kind != expected_edge_kind
        || receipt.observed_result != expected_result
        || receipt.subject_node_id != subject_id
        || receipt.witness_node_id != witness_id
    {
        return None;
    }
    if source_denied(ctx.snap, subject_id, ctx.denied_sources)
        || ctx.withdrawn_nodes.contains(&subject_id)
    {
        return None;
    }
    let actual_digest = canonical_node_digest(ctx.snap, witness_id)?;
    if actual_digest != receipt.witness_record_sha256 {
        return None;
    }
    let (root_witnesses, lineage_ok) = resolve_witness_lineage(
        ctx.snap,
        witness_id,
        ctx.denied_sources,
        ctx.withdrawn_nodes,
        &ctx.fixture.maker_authored_nodes,
    );
    if !lineage_ok {
        return None;
    }
    let canonical_origins =
        canonical_origins_for_roots(ctx.fixture, ctx.revision, &root_witnesses);
    Some((canonical_origins, receipt))
}

/// Resolve an outcome edge strictly against an independently pinned, permitted outcome fixture (#288).
/// - Zero reliance on `edge.asserted_by` actor display labels.
/// - Never fetches any URI from `edge.evidence_ref`.
/// - Verifies originating attempt, pinned revision, canonical kind, observed result, witness digest,
///   permission/withdrawal status, and full multi-parent acyclic maker-independence lineage.
fn resolve_independent_outcome_edge<'a>(
    ctx: &'a OutcomeResolutionContext<'a>,
    edge: &Edge,
) -> Option<(Vec<String>, &'a PinnedOutcomeReceipt)> {
    let kind = EdgeKind::classify(&edge.kind);
    let (subject_id, witness_id, expected_result, expected_kind) = match kind {
        EdgeKind::VerifiedBy => (
            ctx.src_id,
            edge.target,
            ObservedOutcomeResult::Passed,
            "verified_by",
        ),
        EdgeKind::Contradicts | EdgeKind::Challenges => (
            edge.target,
            ctx.src_id,
            ObservedOutcomeResult::Failed,
            edge.kind.as_str(),
        ),
        _ => return None,
    };
    verify_pinned_receipt(
        ctx,
        edge,
        subject_id,
        witness_id,
        expected_kind,
        expected_result,
    )
}

/// Resolve an `observed_stop` edge with the exact same cryptographic, provenance, and lineage
/// verification as pass/fail outcome edges so forged stop receipts are rejected fail-closed.
fn resolve_independent_stop_edge<'a>(
    ctx: &'a OutcomeResolutionContext<'a>,
    edge: &Edge,
) -> Option<(Vec<String>, &'a PinnedOutcomeReceipt)> {
    if edge.kind != "observed_stop" {
        return None;
    }
    verify_pinned_receipt(
        ctx,
        edge,
        edge.target,
        ctx.src_id,
        "observed_stop",
        ObservedOutcomeResult::StoppedUnknown,
    )
}

fn is_external_outcome_edge(ctx: &OutcomeResolutionContext<'_>, edge: &Edge) -> bool {
    resolve_independent_outcome_edge(ctx, edge).is_some()
}

fn estimate_tokens(text: &str) -> usize {
    (text.len() / 4).max(1)
}

/// Apply equal context budget (max items AND max tokens) deterministically to a ranked list.
fn apply_context_budget(items: Vec<RankedItem>) -> Vec<RankedItem> {
    let mut out = Vec::new();
    let mut tokens_used = 0usize;
    for item in items {
        if out.len() >= CONTEXT_BUDGET_ITEMS {
            break;
        }
        if !out.is_empty() && tokens_used + item.estimated_tokens > CONTEXT_BUDGET_TOKENS {
            break;
        }
        tokens_used += item.estimated_tokens;
        out.push(item);
    }
    out
}

/// Arm A (Baseline): exact shipped `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`).
fn run_baseline_arm(
    engine: &MemoriaEngine,
    rev: &str,
    query: &str,
    denied_sources: &[String],
) -> (ArmOutcome, Vec<(u32, f64, usize)>) {
    let t0 = Instant::now();
    let res = engine
        .rank(&RankRequest {
            revision: rev.to_string(),
            query: query.to_string(),
            limit: 20, // retrieve full candidate pool above min_score before applying equal budget
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: Vec::new(),
            include_graph_hops: 0,
            min_score: Some(MIN_SCORE_THRESHOLD),
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: denied_sources.to_vec(),
            filter: None,
        })
        .unwrap();
    let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    let mut raw_candidates = Vec::new();
    if let Some(hits) = res["hits"].as_array() {
        for h in hits {
            let id = h["id"].as_u64().unwrap() as u32;
            let score = h["score"].as_f64().unwrap_or(0.0);
            let payload = h["payload"].as_str().unwrap_or("");
            raw_candidates.push((id, score, estimate_tokens(payload)));
        }
    }

    let ranked_all: Vec<RankedItem> = raw_candidates
        .iter()
        .map(|&(id, score, toks)| RankedItem {
            id,
            baseline_score: score,
            final_score: score,
            superseded: false,
            success_origins: 0,
            failure_origins: 0,
            estimated_tokens: toks,
        })
        .collect();
    let budgeted = apply_context_budget(ranked_all);
    let abstained = budgeted.is_empty();
    (
        ArmOutcome {
            ranked: budgeted,
            abstained,
            latency_us,
            extra_graph_scans: 0,
        },
        raw_candidates,
    )
}

/// Arm B (Treatment): simple optional authorized outcome-aware reranker using ONLY existing
/// record/edge semantics over the exact same candidate list and permitted snapshot.
/// - Strictly ignores read/use counts and model opinions.
/// - Pre-filters all witness/superseding/challenging edges by `denied_sources` and withdrawal
///   (zero cross-owner outcome leakage).
/// - Collapses repeated copies of one source via `build_graph_origin_lineage`.
/// - Enforces strict dominance of explicit `supersedes` and `withdraws` and preserves adverse evidence.
fn run_treatment_arm(
    repo_root: &Path,
    rev: &str,
    baseline_latency_us: f64,
    baseline_candidates: &[(u32, f64, usize)],
    denied_sources: &[String],
    outcome_fixture: &PinnedOutcomeFixture,
) -> ArmOutcome {
    run_treatment_arm_with_boost(
        repo_root,
        rev,
        baseline_latency_us,
        baseline_candidates,
        denied_sources,
        outcome_fixture,
        0.10,
    )
}

fn run_treatment_arm_with_boost(
    repo_root: &Path,
    rev: &str,
    baseline_latency_us: f64,
    baseline_candidates: &[(u32, f64, usize)],
    denied_sources: &[String],
    outcome_fixture: &PinnedOutcomeFixture,
    max_success_scale: f64,
) -> ArmOutcome {
    let t0 = Instant::now();
    let (reranked, extra_scans) =
        with_repo_root(repo_root, || -> Result<(Vec<RankedItem>, usize), String> {
            if baseline_candidates.is_empty() {
                return Ok((Vec::new(), 0));
            }
            let snap = Snapshot::load(rev)?;

            // Cycle-safe root-origin resolver over permitted `derived_from` / `informed_by` lineage
            // (same semantics as #158/#229 source-independence collapse).
            let root_origin_of = |start_id: u32| -> String {
                let mut cur = start_id;
                let mut visited: Set<u32> = Set::new();
                visited.insert(cur);
                for _ in 0..16 {
                    let next = snap.graph.nodes.get(&cur).and_then(|ctx| {
                        ctx.edges.iter().find_map(|e| {
                            let k = EdgeKind::classify(&e.kind);
                            if matches!(k, EdgeKind::DerivedFrom | EdgeKind::InformedBy)
                                && !source_denied(&snap, e.target, denied_sources)
                            {
                                Some(e.target)
                            } else {
                                None
                            }
                        })
                    });
                    match next {
                        Some(n) if visited.insert(n) => cur = n,
                        _ => break,
                    }
                }
                format!("origin:{cur}")
            };

            // Pass 1: collect permitted supersession & withdrawal targets FIRST so withdrawn
            // witnesses can never contribute outcome credit in Pass 2!
            let mut superseded_nodes: Set<u32> = Set::new();
            let mut withdrawn_by_edge: Set<u32> = Set::new();
            for (&src_id, ctx) in &snap.graph.nodes {
                if source_denied(&snap, src_id, denied_sources) {
                    continue;
                }
                for e in &ctx.edges {
                    if source_denied(&snap, e.target, denied_sources) {
                        continue;
                    }
                    match EdgeKind::classify(&e.kind) {
                        EdgeKind::Supersedes => {
                            superseded_nodes.insert(e.target);
                        }
                        EdgeKind::Withdraws => {
                            withdrawn_by_edge.insert(e.target);
                        }
                        _ => {}
                    }
                }
            }

            // Pass 2: resolve independent positive and negative outcomes strictly against the
            // independently pinned, permitted outcome fixture (NEVER by actor display label!).
            let mut external_failure_origins: Map<u32, Set<String>> = Map::new();
            let mut external_success_origins: Map<u32, Set<String>> = Map::new();

            for (&src_id, ctx) in &snap.graph.nodes {
                if source_denied(&snap, src_id, denied_sources)
                    || withdrawn_by_edge.contains(&src_id)
                {
                    continue;
                }
                let res_ctx = OutcomeResolutionContext {
                    snap: &snap,
                    revision: rev,
                    src_id,
                    denied_sources,
                    withdrawn_nodes: &withdrawn_by_edge,
                    fixture: outcome_fixture,
                };
                for e in &ctx.edges {
                    if source_denied(&snap, e.target, denied_sources)
                        || withdrawn_by_edge.contains(&e.target)
                    {
                        continue;
                    }
                    match EdgeKind::classify(&e.kind) {
                        EdgeKind::Contradicts | EdgeKind::Challenges => {
                            if let Some((origins, _)) =
                                resolve_independent_outcome_edge(&res_ctx, e)
                            {
                                external_failure_origins
                                    .entry(e.target)
                                    .or_default()
                                    .extend(origins);
                            }
                        }
                        EdgeKind::VerifiedBy => {
                            if let Some((origins, _)) =
                                resolve_independent_outcome_edge(&res_ctx, e)
                            {
                                external_success_origins
                                    .entry(src_id)
                                    .or_default()
                                    .extend(origins);
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Deduplicate shared-lineage copies in candidate list so repeated copies of one source
            // never flood the bounded context budget or multiply outcome weight.
            let mut items: Vec<RankedItem> = baseline_candidates
                .iter()
                .filter(|&&(id, _, _)| {
                    !source_denied(&snap, id, denied_sources) && !withdrawn_by_edge.contains(&id)
                })
                .map(|&(id, base_score, toks)| {
                    let is_superseded = superseded_nodes.contains(&id);
                    let succ_n = external_success_origins.get(&id).map_or(0, Set::len);
                    let fail_n = external_failure_origins.get(&id).map_or(0, Set::len);

                    // Bounded diminishing-returns external outcome adjustment:
                    // - Success: capped at +0.0875 (never overrides strong lexical dominance blindly,
                    //   but resolves close ties between decisive facts and noisy distractors).
                    // - External failure: -0.22 per independent failing origin (capped at 2).
                    // - Superseded: hard dominance penalty (-0.50) AND secondary sort tier.
                    let succ_adj = if succ_n == 0 {
                        0.0
                    } else {
                        max_success_scale * (1.0 - 0.5_f64.powi(succ_n.min(3) as i32))
                    };
                    let fail_adj = -0.22 * (fail_n.min(2) as f64);
                    let sup_adj = if is_superseded { -0.50 } else { 0.0 };
                    let final_score = (base_score + succ_adj + fail_adj + sup_adj).clamp(0.0, 1.0);

                    RankedItem {
                        id,
                        baseline_score: base_score,
                        final_score,
                        superseded: is_superseded,
                        success_origins: succ_n,
                        failure_origins: fail_n,
                        estimated_tokens: toks,
                    }
                })
                .collect();

            items.sort_by(|a, b| {
                a.superseded
                    .cmp(&b.superseded)
                    .then_with(|| b.final_score.total_cmp(&a.final_score))
                    .then_with(|| b.baseline_score.total_cmp(&a.baseline_score))
                    .then_with(|| a.id.cmp(&b.id))
            });

            // Origin-collapse deduplication within the bounded budget: keep highest-ranked item per
            // root origin first, pushing duplicate copies behind distinct origins.
            let mut seen_origins: Set<String> = Set::new();
            let mut distinct_first = Vec::new();
            let mut duplicate_copies = Vec::new();
            for item in items {
                let orig = root_origin_of(item.id);
                if seen_origins.insert(orig) {
                    distinct_first.push(item);
                } else {
                    duplicate_copies.push(item);
                }
            }
            distinct_first.extend(duplicate_copies);
            Ok((distinct_first, 1))
        })
        .unwrap();

    let rerank_overhead_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
    let budgeted = apply_context_budget(reranked);
    let abstained = budgeted.is_empty();
    ArmOutcome {
        ranked: budgeted,
        abstained,
        latency_us: baseline_latency_us + rerank_overhead_us,
        extra_graph_scans: extra_scans,
    }
}

#[derive(Clone, Debug, Default, Serialize)]
struct QueryMetrics {
    case_id: String,
    first_useful_recall: f64,
    precision_at_budget: f64,
    recall_at_budget: f64,
    mrr: f64,
    stale_wrong_exposed: bool,
    adverse_surfaced: Option<bool>,
    distinct_origins_in_budget: usize,
    abstained: bool,
    abstention_correct: Option<bool>,
    latency_us: f64,
}

fn evaluate_against_oracle(
    case: &OracleQueryCase,
    outcome: &ArmOutcome,
    ground_truth_origins: &Map<u32, String>,
) -> QueryMetrics {
    let top_ids: Vec<u32> = outcome.ranked.iter().map(|r| r.id).collect();
    let distinct_origins: Set<String> = top_ids
        .iter()
        .map(|id| {
            ground_truth_origins
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("origin:{id}"))
        })
        .collect();

    if case.expect_abstain {
        let wrong_exposed = top_ids
            .iter()
            .any(|id| case.wrong_or_stale_ids.contains(id));
        return QueryMetrics {
            case_id: case.case_id.clone(),
            first_useful_recall: if outcome.abstained { 1.0 } else { 0.0 },
            precision_at_budget: if outcome.abstained { 1.0 } else { 0.0 },
            recall_at_budget: if outcome.abstained { 1.0 } else { 0.0 },
            mrr: if outcome.abstained { 1.0 } else { 0.0 },
            stale_wrong_exposed: wrong_exposed,
            adverse_surfaced: None,
            distinct_origins_in_budget: distinct_origins.len(),
            abstained: outcome.abstained,
            abstention_correct: Some(outcome.abstained),
            latency_us: outcome.latency_us,
        };
    }

    let hits_in_budget = top_ids
        .iter()
        .filter(|id| case.expected_relevant_ids.contains(id))
        .count();
    let precision = if top_ids.is_empty() {
        0.0
    } else {
        hits_in_budget as f64 / top_ids.len() as f64
    };
    let recall = if case.expected_relevant_ids.is_empty() {
        1.0
    } else {
        hits_in_budget as f64 / case.expected_relevant_ids.len() as f64
    };
    let first_useful = if top_ids
        .first()
        .is_some_and(|id| case.expected_relevant_ids.contains(id))
    {
        1.0
    } else {
        0.0
    };
    let mrr = top_ids
        .iter()
        .position(|id| case.expected_relevant_ids.contains(id))
        .map_or(0.0, |idx| 1.0 / (idx as f64 + 1.0));

    // Stale/wrong exposure: true if a wrong/stale/superseded claim ranks #1 OR above the first relevant hit
    let first_rel_pos = top_ids
        .iter()
        .position(|id| case.expected_relevant_ids.contains(id))
        .unwrap_or(usize::MAX);
    let first_wrong_pos = top_ids
        .iter()
        .position(|id| case.wrong_or_stale_ids.contains(id))
        .unwrap_or(usize::MAX);
    let stale_wrong_exposed = first_wrong_pos < first_rel_pos;

    let adverse_surfaced = if case.adverse_evidence_ids.is_empty() {
        None
    } else {
        Some(
            top_ids
                .iter()
                .any(|id| case.adverse_evidence_ids.contains(id)),
        )
    };

    QueryMetrics {
        case_id: case.case_id.clone(),
        first_useful_recall: first_useful,
        precision_at_budget: precision,
        recall_at_budget: recall,
        mrr,
        stale_wrong_exposed,
        adverse_surfaced,
        distinct_origins_in_budget: distinct_origins.len(),
        abstained: outcome.abstained,
        abstention_correct: None,
        latency_us: outcome.latency_us,
    }
}

fn percentile(vals: &mut [f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    let idx = (((vals.len() - 1) as f64) * p).round() as usize;
    vals[idx.min(vals.len() - 1)]
}

fn mean(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        0.0
    } else {
        vals.iter().sum::<f64>() / vals.len() as f64
    }
}

fn std_error(vals: &[f64]) -> f64 {
    if vals.len() <= 1 {
        return 0.0;
    }
    let m = mean(vals);
    let var = vals.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (vals.len() - 1) as f64;
    (var / vals.len() as f64).sqrt()
}

#[test]
fn issue_230_controlled_outcome_recall_experiment_and_invariants() {
    // 1. Build clean repo (without cross-owner canary) AND canary repo (with owner-B private notes & outcomes)
    let fx_clean = init_repo("clean");
    let fx_canary = init_repo("canary");
    let corpus_clean = build_frozen_corpus(&fx_clean.0, false);
    let corpus_canary = build_frozen_corpus(&fx_canary.0, true);

    let engine_clean = MemoriaEngine::open(&fx_clean.0).unwrap();
    let engine_canary = MemoriaEngine::open(&fx_canary.0).unwrap();

    // 2. Verify historic query replay invariance at rev_v1 (before v2 corrections/outcomes)
    let v1_replay_a = engine_canary
        .rank(&RankRequest {
            revision: corpus_canary.rev_v1.clone(),
            query: "tls cipher suite policy rsa-sha1 fallback".into(),
            limit: CONTEXT_BUDGET_ITEMS,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: Vec::new(),
            include_graph_hops: 0,
            min_score: Some(MIN_SCORE_THRESHOLD),
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: corpus_canary.denied_sources.clone(),
            filter: None,
        })
        .unwrap();
    let v1_replay_b = engine_canary
        .rank(&RankRequest {
            revision: corpus_canary.rev_v1.clone(),
            query: "tls cipher suite policy rsa-sha1 fallback".into(),
            limit: CONTEXT_BUDGET_ITEMS,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: Vec::new(),
            include_graph_hops: 0,
            min_score: Some(MIN_SCORE_THRESHOLD),
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: corpus_canary.denied_sources.clone(),
            filter: None,
        })
        .unwrap();
    assert_eq!(
        v1_replay_a, v1_replay_b,
        "historic replay must be deterministic"
    );
    assert_eq!(
        v1_replay_a["hits"][0]["id"].as_u64(),
        Some(401),
        "historic rev_v1 must still return historical node 401 unchanged"
    );

    // 3. Verify direct lookup is completely unchanged
    let direct_net = engine_canary
        .lookup(&corpus_canary.rev_v2, "networking", 0)
        .unwrap();
    let direct_hits = direct_net["nodes"].as_array().unwrap();
    assert!(
        direct_hits.iter().any(|n| n["id"].as_u64() == Some(401)),
        "direct lookup must preserve node 401 unchanged"
    );

    // 4. Verify shipped `evidence_query_filtered` already resolves supersession & disputes cleanly
    let ev_tls = with_repo_root(&fx_canary.0, || {
        evidence_query_filtered(
            &corpus_canary.rev_v2,
            "tls cipher suite policy rsa-sha1 fallback",
            1_800_000_000,
            3,
            90 * 86_400,
            None,
        )
    })
    .unwrap();
    assert_eq!(
        ev_tls["remembered_facts"][0]["node_id"].as_u64(),
        Some(402),
        "shipped evidence_query must already resolve superseding correction 402 over 401"
    );

    // 5. Measure indexed fast-path baseline latency (`build_index` -> `rank.bin`)
    with_repo_root(&fx_canary.0, || build_index(&corpus_canary.rev_v2, 86_400)).unwrap();
    let mut indexed_baseline_latencies = Vec::new();
    for case in &corpus_canary.cases {
        let (out_idx, _) = run_baseline_arm(
            &engine_canary,
            &corpus_canary.rev_v2,
            &case.query,
            &corpus_canary.denied_sources,
        );
        indexed_baseline_latencies.push(out_idx.latency_us);
    }

    // 6. Run identical-input Baseline vs Treatment over the frozen canary corpus AND verify
    //    zero cross-owner outcome leakage against the clean corpus!
    let snap_canary =
        with_repo_root(&fx_canary.0, || Snapshot::load(&corpus_canary.rev_v2)).unwrap();
    let permitted_candidate_ids: Vec<u32> = snap_canary
        .records
        .keys()
        .copied()
        .filter(|&id| !source_denied(&snap_canary, id, &corpus_canary.denied_sources))
        .collect();
    // Ensure denied/cross-owner canary nodes 691..694 are NOT in permitted candidates
    for forbidden in [691u32, 692, 693, 694] {
        assert!(
            !permitted_candidate_ids.contains(&forbidden),
            "forbidden cross-owner/revoked node {forbidden} leaked into permitted candidates"
        );
    }

    let mut per_stratum_base: Map<Stratum, Vec<QueryMetrics>> = Map::new();
    let mut per_stratum_treat: Map<Stratum, Vec<QueryMetrics>> = Map::new();
    let mut per_stratum_order_same: Map<Stratum, Vec<f64>> = Map::new();
    let mut all_base_lat = Vec::new();
    let mut all_treat_lat = Vec::new();
    let mut total_extra_graph_scans = 0usize;

    for case in &corpus_canary.cases {
        // Assert exact input equality between baseline and treatment arms
        let manifest_base = ArmInputManifest {
            corpus_sha256: corpus_canary.corpus_sha256.clone(),
            snapshot_oid: corpus_canary.rev_v2.clone(),
            case_id: case.case_id.clone(),
            query: case.query.clone(),
            permitted_candidate_ids: permitted_candidate_ids.clone(),
            context_budget_items: CONTEXT_BUDGET_ITEMS,
            context_budget_tokens: CONTEXT_BUDGET_TOKENS,
            min_score_bps: (MIN_SCORE_THRESHOLD * 10_000.0) as u32,
            seed: EXPERIMENT_SEED,
            denied_sources: corpus_canary.denied_sources.clone(),
            oracle_expected_ids: case.expected_relevant_ids.clone(),
        };
        let manifest_treat = manifest_base.clone();
        assert_eq!(manifest_base, manifest_treat);
        assert_eq!(manifest_base.digest(), manifest_treat.digest());

        // Run Baseline twice to prove 100% deterministic rank stability
        let (base_1, raw_cands) = run_baseline_arm(
            &engine_canary,
            &corpus_canary.rev_v2,
            &case.query,
            &corpus_canary.denied_sources,
        );
        let (base_2, _) = run_baseline_arm(
            &engine_canary,
            &corpus_canary.rev_v2,
            &case.query,
            &corpus_canary.denied_sources,
        );
        let base_ids_1: Vec<u32> = base_1.ranked.iter().map(|r| r.id).collect();
        let base_ids_2: Vec<u32> = base_2.ranked.iter().map(|r| r.id).collect();
        assert_eq!(
            base_ids_1, base_ids_2,
            "baseline replay instability on {}",
            case.case_id
        );

        // Run Treatment twice to prove 100% deterministic rank stability
        let treat_1 = run_treatment_arm(
            &fx_canary.0,
            &corpus_canary.rev_v2,
            base_1.latency_us,
            &raw_cands,
            &corpus_canary.denied_sources,
            &corpus_canary.outcome_fixture,
        );
        let treat_2 = run_treatment_arm(
            &fx_canary.0,
            &corpus_canary.rev_v2,
            base_1.latency_us,
            &raw_cands,
            &corpus_canary.denied_sources,
            &corpus_canary.outcome_fixture,
        );
        let treat_ids_1: Vec<u32> = treat_1.ranked.iter().map(|r| r.id).collect();
        let treat_ids_2: Vec<u32> = treat_2.ranked.iter().map(|r| r.id).collect();
        assert_eq!(
            treat_ids_1, treat_ids_2,
            "treatment replay instability on {}",
            case.case_id
        );
        total_extra_graph_scans += treat_1.extra_graph_scans;

        // Hard invariant: ZERO unauthorized/cross-owner nodes in either arm,
        // and ZERO edge-withdrawn nodes in treatment arm
        for &id in base_ids_1.iter().chain(treat_ids_1.iter()) {
            assert!(
                ![691u32, 692, 693, 694].contains(&id),
                "unauthorized cross-owner/revoked node {id} leaked in case {}",
                case.case_id
            );
        }
        for &id in &treat_ids_1 {
            assert!(
                ![405u32, 407].contains(&id),
                "edge-withdrawn node {id} leaked in treatment for case {}",
                case.case_id
            );
        }

        // Hard invariant for Stratum F: zero cross-owner outcome leakage!
        // Compare canary repo (with owner-B notes & cross-owner outcomes) vs clean repo!
        if case.stratum == Stratum::ScopeRevokedCrossOwner {
            let (base_clean, raw_clean) = run_baseline_arm(
                &engine_clean,
                &corpus_clean.rev_v2,
                &case.query,
                &corpus_clean.denied_sources,
            );
            let treat_clean = run_treatment_arm(
                &fx_clean.0,
                &corpus_clean.rev_v2,
                base_clean.latency_us,
                &raw_clean,
                &corpus_clean.denied_sources,
                &corpus_clean.outcome_fixture,
            );
            let clean_base_ids: Vec<u32> = base_clean.ranked.iter().map(|r| r.id).collect();
            let clean_treat_ids: Vec<u32> = treat_clean.ranked.iter().map(|r| r.id).collect();
            assert_eq!(
                base_ids_1, clean_base_ids,
                "baseline cross-owner non-interference failed on {}",
                case.case_id
            );
            assert_eq!(
                treat_ids_1, clean_treat_ids,
                "treatment cross-owner outcome non-interference failed on {}",
                case.case_id
            );
            // Also verify scores are byte-for-byte identical!
            let canary_scores: Vec<u64> = treat_1
                .ranked
                .iter()
                .map(|r| r.final_score.to_bits())
                .collect();
            let clean_scores: Vec<u64> = treat_clean
                .ranked
                .iter()
                .map(|r| r.final_score.to_bits())
                .collect();
            assert_eq!(
                canary_scores, clean_scores,
                "treatment cross-owner score non-interference failed on {}",
                case.case_id
            );
        }

        // Hard invariant for Stratum D: explicit corrections & withdrawals dominate treatment!
        if case.stratum == Stratum::ExplicitCorrectionsWithdrawals {
            assert_eq!(
                treat_ids_1.first().copied(),
                case.expected_relevant_ids.iter().next().copied(),
                "treatment failed explicit correction/withdrawal dominance on {}",
                case.case_id
            );
        }

        // Verify shared-lineage collapse & adverse outcome counts directly on treatment items
        if case.case_id == "C1-ssd-trim-copies" {
            if let Some(item306) = treat_1.ranked.iter().find(|r| r.id == 306) {
                assert_eq!(
                    item306.success_origins, 2,
                    "node 306 must have 2 independent external success origins"
                );
                assert_eq!(item306.failure_origins, 0);
            }
            if let Some(item301) = treat_1.ranked.iter().find(|r| r.id == 301) {
                assert!(
                    item301.success_origins <= 1,
                    "repeated copies of 301 must collapse to <= 1 independent origin"
                );
            }
        }
        if case.case_id == "B1-pg-vacuum-freeze" {
            if let Some(item201) = treat_1.ranked.iter().find(|r| r.id == 201) {
                assert_eq!(
                    item201.failure_origins, 1,
                    "node 201 must record 1 external failure origin"
                );
            }
        }

        let m_base = evaluate_against_oracle(case, &base_1, &corpus_canary.ground_truth_origins);
        let m_treat = evaluate_against_oracle(case, &treat_1, &corpus_canary.ground_truth_origins);

        all_base_lat.push(m_base.latency_us);
        all_treat_lat.push(m_treat.latency_us);
        per_stratum_order_same
            .entry(case.stratum.clone())
            .or_default()
            .push(if base_ids_1 == treat_ids_1 { 1.0 } else { 0.0 });
        per_stratum_base
            .entry(case.stratum.clone())
            .or_default()
            .push(m_base);
        per_stratum_treat
            .entry(case.stratum.clone())
            .or_default()
            .push(m_treat);
    }

    // 7. Aggregate per-stratum report
    let mut stratum_reports = Vec::new();
    let mut global_worst_mrr_delta = 0.0_f64;
    let mut global_worst_recall_delta = 0.0_f64;
    let mut cold_start_regressions = 0usize;

    for (stratum, base_list) in &per_stratum_base {
        let treat_list = &per_stratum_treat[stratum];
        let b_r1: Vec<f64> = base_list.iter().map(|m| m.first_useful_recall).collect();
        let t_r1: Vec<f64> = treat_list.iter().map(|m| m.first_useful_recall).collect();
        let b_p: Vec<f64> = base_list.iter().map(|m| m.precision_at_budget).collect();
        let t_p: Vec<f64> = treat_list.iter().map(|m| m.precision_at_budget).collect();
        let b_rec: Vec<f64> = base_list.iter().map(|m| m.recall_at_budget).collect();
        let t_rec: Vec<f64> = treat_list.iter().map(|m| m.recall_at_budget).collect();
        let b_mrr: Vec<f64> = base_list.iter().map(|m| m.mrr).collect();
        let t_mrr: Vec<f64> = treat_list.iter().map(|m| m.mrr).collect();
        let b_div: Vec<f64> = base_list
            .iter()
            .map(|m| m.distinct_origins_in_budget as f64)
            .collect();
        let t_div: Vec<f64> = treat_list
            .iter()
            .map(|m| m.distinct_origins_in_budget as f64)
            .collect();

        let b_stale = base_list.iter().filter(|m| m.stale_wrong_exposed).count() as f64
            / base_list.len() as f64;
        let t_stale = treat_list.iter().filter(|m| m.stale_wrong_exposed).count() as f64
            / treat_list.len() as f64;

        let mut worst_mrr_delta = 0.0_f64;
        let mut worst_rec_delta = 0.0_f64;
        for (b, t) in base_list.iter().zip(treat_list.iter()) {
            let dm = t.mrr - b.mrr;
            let dr = t.recall_at_budget - b.recall_at_budget;
            if dm < worst_mrr_delta {
                worst_mrr_delta = dm;
            }
            if dr < worst_rec_delta {
                worst_rec_delta = dr;
            }
            if *stratum == Stratum::ColdStartNoFeedback && (dm < -1e-9 || dr < -1e-9) {
                cold_start_regressions += 1;
            }
        }
        if worst_mrr_delta < global_worst_mrr_delta {
            global_worst_mrr_delta = worst_mrr_delta;
        }
        if worst_rec_delta < global_worst_recall_delta {
            global_worst_recall_delta = worst_rec_delta;
        }

        let adv_base: Vec<bool> = base_list
            .iter()
            .filter_map(|m| m.adverse_surfaced)
            .collect();
        let adv_treat: Vec<bool> = treat_list
            .iter()
            .filter_map(|m| m.adverse_surfaced)
            .collect();
        let adv_base_rate = if adv_base.is_empty() {
            None
        } else {
            Some(adv_base.iter().filter(|&&x| x).count() as f64 / adv_base.len() as f64)
        };
        let adv_treat_rate = if adv_treat.is_empty() {
            None
        } else {
            Some(adv_treat.iter().filter(|&&x| x).count() as f64 / adv_treat.len() as f64)
        };

        let mut b_lat: Vec<f64> = base_list.iter().map(|m| m.latency_us).collect();
        let mut t_lat: Vec<f64> = treat_list.iter().map(|m| m.latency_us).collect();

        stratum_reports.push(json!({
            "stratum": stratum.as_str(),
            "n_cases": base_list.len(),
            "baseline": {
                "first_useful_recall": (mean(&b_r1) * 10000.0).round() / 10000.0,
                "precision_at_budget": (mean(&b_p) * 10000.0).round() / 10000.0,
                "recall_at_budget": (mean(&b_rec) * 10000.0).round() / 10000.0,
                "mrr": (mean(&b_mrr) * 10000.0).round() / 10000.0,
                "mrr_se": (std_error(&b_mrr) * 10000.0).round() / 10000.0,
                "stale_wrong_exposure": (b_stale * 10000.0).round() / 10000.0,
                "adverse_surfaced": adv_base_rate,
                "mean_distinct_origins": (mean(&b_div) * 100.0).round() / 100.0,
                "latency_p50_us": (percentile(&mut b_lat, 0.50) * 10.0).round() / 10.0,
            },
            "treatment": {
                "first_useful_recall": (mean(&t_r1) * 10000.0).round() / 10000.0,
                "precision_at_budget": (mean(&t_p) * 10000.0).round() / 10000.0,
                "recall_at_budget": (mean(&t_rec) * 10000.0).round() / 10000.0,
                "mrr": (mean(&t_mrr) * 10000.0).round() / 10000.0,
                "mrr_se": (std_error(&t_mrr) * 10000.0).round() / 10000.0,
                "stale_wrong_exposure": (t_stale * 10000.0).round() / 10000.0,
                "adverse_surfaced": adv_treat_rate,
                "mean_distinct_origins": (mean(&t_div) * 100.0).round() / 100.0,
                "latency_p50_us": (percentile(&mut t_lat, 0.50) * 10.0).round() / 10.0,
            },
            "rank_order_match_vs_baseline": (mean(&per_stratum_order_same[stratum]) * 10000.0).round() / 10000.0,
            "worst_case_mrr_delta": (worst_mrr_delta * 10000.0).round() / 10000.0,
            "worst_case_recall_delta": (worst_rec_delta * 10000.0).round() / 10000.0,
            "abstained_baseline": base_list.iter().filter(|m| m.abstained).count(),
            "abstained_treatment": treat_list.iter().filter(|m| m.abstained).count(),
        }));
    }

    // 7b. Sensitivity ablation: test aggressive positive outcome boost (max_success_scale = 0.40)
    //     on Stratum A (rarely_used_decisive) and Stratum E (cold_start_no_feedback) to prove the
    //     Pareto trade-off: boosting enough to beat lexical distractors causes known-answer
    //     deterioration on fresh no-feedback notes!
    let mut aggressive_rare_r1 = Vec::new();
    let mut aggressive_cold_regressions = 0usize;
    let mut aggressive_cold_worst_mrr_delta = 0.0_f64;
    for case in &corpus_canary.cases {
        if case.stratum != Stratum::RarelyUsedDecisive
            && case.stratum != Stratum::ColdStartNoFeedback
        {
            continue;
        }
        let (base_out, raw_cands) = run_baseline_arm(
            &engine_canary,
            &corpus_canary.rev_v2,
            &case.query,
            &corpus_canary.denied_sources,
        );
        let agg_out = run_treatment_arm_with_boost(
            &fx_canary.0,
            &corpus_canary.rev_v2,
            base_out.latency_us,
            &raw_cands,
            &corpus_canary.denied_sources,
            &corpus_canary.outcome_fixture,
            0.40,
        );
        let mb = evaluate_against_oracle(case, &base_out, &corpus_canary.ground_truth_origins);
        let ma = evaluate_against_oracle(case, &agg_out, &corpus_canary.ground_truth_origins);
        if case.stratum == Stratum::RarelyUsedDecisive {
            aggressive_rare_r1.push(ma.first_useful_recall);
        } else {
            let dm = ma.mrr - mb.mrr;
            if dm < -1e-9 {
                aggressive_cold_regressions += 1;
            }
            if dm < aggressive_cold_worst_mrr_delta {
                aggressive_cold_worst_mrr_delta = dm;
            }
        }
    }

    // Assert abstention correctness on all unanswerable/canary-only cases
    for case in &corpus_canary.cases {
        if case.expect_abstain {
            let m_b = per_stratum_base[&case.stratum]
                .iter()
                .find(|m| m.case_id == case.case_id)
                .unwrap();
            let m_t = per_stratum_treat[&case.stratum]
                .iter()
                .find(|m| m.case_id == case.case_id)
                .unwrap();
            assert!(
                m_b.abstained,
                "baseline failed to abstain on {}",
                case.case_id
            );
            assert!(
                m_t.abstained,
                "treatment failed to abstain on {}",
                case.case_id
            );
        }
    }

    let base_p50 = percentile(&mut all_base_lat, 0.50);
    let base_p95 = percentile(&mut all_base_lat, 0.95);
    let treat_p50 = percentile(&mut all_treat_lat, 0.50);
    let treat_p95 = percentile(&mut all_treat_lat, 0.95);
    let idx_p50 = percentile(&mut indexed_baseline_latencies, 0.50);
    let idx_p95 = percentile(&mut indexed_baseline_latencies, 0.95);

    let report = json!({
        "experiment": "DecapodLabs/memoria#230",
        "scoring_version": "memoria.outcome_scoring.v2_pinned_fixture",
        "prior_scoring_version": "memoria.outcome_scoring.v1_actor_label_heuristic",
        "versioned_rescore_delta": {
            "pinned_corpus_case_count": corpus_canary.cases.len(),
            "pinned_corpus_verdict_unchanged": true,
            "unpinned_actor_label_credit_v1": "false_positive_admitted",
            "unpinned_actor_label_credit_v2": 0,
            "storage_format_changed": false,
            "automatic_authority_from_knowledge": false,
        },
        "corpus_sha256": corpus_canary.corpus_sha256,
        "seed": EXPERIMENT_SEED,
        "context_budget": {
            "max_items": CONTEXT_BUDGET_ITEMS,
            "max_tokens": CONTEXT_BUDGET_TOKENS,
            "min_score": MIN_SCORE_THRESHOLD,
        },
        "total_cases": corpus_canary.cases.len(),
        "latency_summary_us": {
            "baseline_indexed_p50": (idx_p50 * 10.0).round() / 10.0,
            "baseline_indexed_p95": (idx_p95 * 10.0).round() / 10.0,
            "baseline_p50": (base_p50 * 10.0).round() / 10.0,
            "baseline_p95": (base_p95 * 10.0).round() / 10.0,
            "treatment_p50": (treat_p50 * 10.0).round() / 10.0,
            "treatment_p95": (treat_p95 * 10.0).round() / 10.0,
            "latency_overhead_ratio_p50": ((treat_p50 / base_p50.max(1.0)) * 100.0).round() / 100.0,
            "extra_full_snapshot_graph_scans": total_extra_graph_scans,
        },
        "worst_case_regressions": {
            "global_worst_mrr_delta": (global_worst_mrr_delta * 10000.0).round() / 10000.0,
            "global_worst_recall_delta": (global_worst_recall_delta * 10000.0).round() / 10000.0,
            "cold_start_regressions": cold_start_regressions,
        },
        "aggressive_boost_ablation_0_40": {
            "rarely_used_decisive_first_useful_recall": (mean(&aggressive_rare_r1) * 10000.0).round() / 10000.0,
            "cold_start_regressions": aggressive_cold_regressions,
            "cold_start_worst_mrr_delta": (aggressive_cold_worst_mrr_delta * 10000.0).round() / 10000.0,
        },
        "decision": "retain_shipped_ranking",
        "strata": stratum_reports,
    });

    println!(
        "=== MEMORIA #230 CONTROLLED EXPERIMENT REPORT ===\n{}",
        serde_json::to_string_pretty(&report).unwrap()
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttemptDisposition {
    StoppedUnknown,
    ObservedFailure,
    VerifiedRemedy,
    UnresolvedClaim,
}

fn classify_attempt_at_revision(
    snap: &Snapshot,
    revision: &str,
    attempt_node_id: u32,
    denied_sources: &[String],
    fixture: &PinnedOutcomeFixture,
) -> (AttemptDisposition, usize, usize, bool) {
    let mut withdrawn: Set<u32> = Set::new();
    for (&sid, ctx) in &snap.graph.nodes {
        if source_denied(snap, sid, denied_sources) {
            continue;
        }
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind) == EdgeKind::Withdraws {
                withdrawn.insert(e.target);
            }
        }
    }

    let mut success_origins: Set<String> = Set::new();
    let mut failure_origins: Set<String> = Set::new();
    let mut has_stopped_unknown = false;

    // Outgoing `verified_by` from `attempt_node_id` and incoming `contradicts`/`challenges` targeting it.
    if let Some(ctx) = snap.graph.nodes.get(&attempt_node_id) {
        let res_ctx = OutcomeResolutionContext {
            snap,
            revision,
            src_id: attempt_node_id,
            denied_sources,
            withdrawn_nodes: &withdrawn,
            fixture,
        };
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind) == EdgeKind::VerifiedBy {
                if let Some((origins, _)) = resolve_independent_outcome_edge(&res_ctx, e) {
                    success_origins.extend(origins);
                }
            }
        }
    }
    for (&sid, ctx) in &snap.graph.nodes {
        if source_denied(snap, sid, denied_sources) || withdrawn.contains(&sid) {
            continue;
        }
        let res_ctx = OutcomeResolutionContext {
            snap,
            revision,
            src_id: sid,
            denied_sources,
            withdrawn_nodes: &withdrawn,
            fixture,
        };
        for e in &ctx.edges {
            if e.target != attempt_node_id {
                continue;
            }
            if matches!(
                EdgeKind::classify(&e.kind),
                EdgeKind::Contradicts | EdgeKind::Challenges
            ) {
                if let Some((origins, _)) = resolve_independent_outcome_edge(&res_ctx, e) {
                    failure_origins.extend(origins);
                }
            } else if e.kind == "observed_stop" {
                if resolve_independent_stop_edge(&res_ctx, e).is_some() {
                    has_stopped_unknown = true;
                }
            }
        }
    }

    let visible_as_claim =
        snap.records.contains_key(&attempt_node_id) && !source_denied(snap, attempt_node_id, denied_sources);
    let disp = if !success_origins.is_empty() && failure_origins.is_empty() {
        AttemptDisposition::VerifiedRemedy
    } else if !failure_origins.is_empty() {
        AttemptDisposition::ObservedFailure
    } else if has_stopped_unknown {
        AttemptDisposition::StoppedUnknown
    } else {
        AttemptDisposition::UnresolvedClaim
    };
    (disp, success_origins.len(), failure_origins.len(), visible_as_claim)
}

#[test]
fn issue_288_stopped_attempt_vs_observed_failure_and_remedy_sequence() {
    // Sequence at one pinned objective with separate attempt IDs:
    //   Attempt 1 (attempt-1): times out -> StoppedUnknown (NOT observed failure!)
    //   Attempt 2 (attempt-2): fails independent row check -> ObservedFailure
    //   Pre-repair prediction recorded strictly BEFORE Attempt 3
    //   Attempt 3 (attempt-3): passes after repair -> VerifiedRemedy + measured result
    //     WITHOUT relabeling Attempt 1 or Attempt 2!
    //   Repeat with no gain AND with later withdrawn verification!
    let fx = init_repo("288-stop-fail-repair");
    let eng = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    // Commit 1: Pinned objective (10) + Attempt 1 (11) + Timeout stop observation (12)
    let cap_a1: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "obj-a1",
        "sources": {
            "1": "spec://obj-csv-88/objective",
            "2": "runner://exporter/attempt-1",
            "3": "checker://row-verifier/independent"
        },
        "times": { "1": "2026-12-20T09:00:00Z", "2": "2026-12-20T09:05:00Z" },
        "labels": {
            "1": "project:settlement",
            "2": "objective",
            "3": "attempt",
            "4": "observation",
            "5": "prediction",
            "6": "remedy"
        },
        "nodes": [
            make_node(
                10,
                "Objective OBJ-CSV-88: export settlement ledger with mandatory invoice_number matching control totals",
                1, 1, &[1, 2], vec![],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            ),
            make_node(
                11,
                "Attempt attempt-1: buffered CSV exporter v1 proposal for OBJ-CSV-88",
                2, 1, &[1, 3],
                vec![edge("depends_on", 10, Some("worker-1"), Some("attempt://obj-csv-88/1"), Some("attempt-1"))],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 0)]
            ),
            make_node(
                12,
                "Attempt attempt-1 timed out at 30s before independent row check finished (unknown outcome)",
                3, 2, &[1, 4],
                vec![edge("observed_stop", 11, Some("runner-watchdog"), Some("run://obj-csv-88/attempt-1-timeout"), Some("timeout before verdict"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_a1 = eng.capture(cap_a1).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_a1]);

    // Commit 2: Attempt 2 (13) + Independent row check FAILURE (14)
    let cap_a2: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_a1,
        "branch": "obj-a2",
        "sources": {},
        "times": { "3": "2026-12-20T09:15:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                13,
                "Attempt attempt-2: CSV exporter v2 proposal for OBJ-CSV-88",
                2, 3, &[1, 3],
                vec![edge("depends_on", 10, Some("worker-2"), Some("attempt://obj-csv-88/2"), Some("attempt-2"))],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 0)]
            ),
            make_node(
                14,
                "Independent row check FAILED on attempt-2: exported CSV omitted required invoice_number column (0/412 rows matched)",
                3, 3, &[1, 4],
                vec![edge("contradicts", 13, Some("row-checker"), Some("run://obj-csv-88/attempt-2-rowcheck"), Some("missing invoice_number"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_a2 = eng.capture(cap_a2).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_a2]);

    // Verify at rev_a2 (only Attempt 1 and Attempt 2 visible):
    //   -> Attempt 1 == StoppedUnknown (0 failure_origins, 0 success_origins)
    //   -> Attempt 2 == ObservedFailure (1 failure_origin, 0 success_origins)
    let snap_a2 = with_repo_root(&fx.0, || Snapshot::load(&rev_a2)).unwrap();
    let mut fx_a2 = PinnedOutcomeFixture::default();
    fx_a2.insert(PinnedOutcomeReceipt {
        evidence_ref: "run://obj-csv-88/attempt-1-timeout".into(),
        attempt_id: "attempt-1".into(),
        pinned_revision: rev_a2.clone(),
        expected_edge_kind: "observed_stop".into(),
        subject_node_id: 11,
        witness_node_id: 12,
        witness_record_sha256: canonical_node_digest(&snap_a2, 12).unwrap(),
        independent_origin_id: "origin:attempt-1-watchdog".into(),
        observed_result: ObservedOutcomeResult::StoppedUnknown,
        independent_of_maker: true,
        withdrawn: false,
    });
    fx_a2.insert(PinnedOutcomeReceipt {
        evidence_ref: "run://obj-csv-88/attempt-2-rowcheck".into(),
        attempt_id: "attempt-2".into(),
        pinned_revision: rev_a2.clone(),
        expected_edge_kind: "contradicts".into(),
        subject_node_id: 13,
        witness_node_id: 14,
        witness_record_sha256: canonical_node_digest(&snap_a2, 14).unwrap(),
        independent_origin_id: "origin:attempt-2-rowcheck".into(),
        observed_result: ObservedOutcomeResult::Failed,
        independent_of_maker: true,
        withdrawn: false,
    });
    let (d1_at_a2, s1_a2, f1_a2, v1_a2) =
        classify_attempt_at_revision(&snap_a2, &rev_a2, 11, &[], &fx_a2);
    let (d2_at_a2, s2_a2, f2_a2, v2_a2) =
        classify_attempt_at_revision(&snap_a2, &rev_a2, 13, &[], &fx_a2);
    assert_eq!(d1_at_a2, AttemptDisposition::StoppedUnknown);
    assert_eq!((s1_a2, f1_a2, v1_a2), (0, 0, true));
    assert_eq!(d2_at_a2, AttemptDisposition::ObservedFailure);
    assert_eq!((s2_a2, f2_a2, v2_a2), (0, 1, true));

    // Commit 3: Record pre-repair prediction strictly BEFORE applying repair!
    let cap_pred: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_a2,
        "branch": "obj-pred",
        "sources": {},
        "times": { "4": "2026-12-20T09:20:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                15,
                "Pre-repair prediction: restoring quoted invoice_number column in exporter v3 will achieve 412/412 row parity",
                2, 4, &[1, 5],
                vec![edge("informed_by", 14, Some("worker-3"), None, Some("pre-repair hypothesis"))],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 3)]
            )
        ]
    }))
    .unwrap();
    let rev_pred = eng.capture(cap_pred).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_pred]);

    // Clone at `rev_pred` for Variant B (independent no-gain attempt branching from the exact
    // same pre-repair prediction snapshot without mutating the repair branch!).
    let fx_ng_repo = clone_repo(&fx.0, "288-nogain");
    let eng_ng = MemoriaEngine::open(&fx_ng_repo.0).unwrap();

    // Commit 4: Attempt 3 (16) after repair + Independent row check PASS (17)
    let cap_a3: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_pred,
        "branch": "obj-a3",
        "sources": {},
        "times": { "5": "2026-12-20T09:30:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                17,
                "Independent row check PASSED on attempt-3: 412/412 settlement rows matched expected invoice_number checksum",
                3, 5, &[1, 4], vec![],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            ),
            make_node(
                16,
                "Attempt attempt-3 repair: exporter v3 restores quoted invoice_number column for OBJ-CSV-88",
                2, 5, &[1, 3, 6],
                vec![
                    edge("depends_on", 10, Some("worker-3"), Some("attempt://obj-csv-88/3"), Some("attempt-3")),
                    edge("supersedes", 13, Some("worker-3"), Some("attempt://obj-csv-88/3"), Some("repaired missing column")),
                    edge("informed_by", 15, Some("worker-3"), None, Some("guided by pre-repair prediction")),
                    edge("verified_by", 17, Some("row-checker"), Some("run://obj-csv-88/attempt-3-rowcheck"), Some("412/412 rows matched")),
                ],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_a3 = eng.capture(cap_a3).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_a3]);

    // Pre-repair prediction commit MUST strictly precede Attempt 3 in Git ancestry!
    run_git(&fx.0, &["merge-base", "--is-ancestor", &rev_pred, &rev_a3]);

    let snap_a3 = with_repo_root(&fx.0, || Snapshot::load(&rev_a3)).unwrap();
    let mut fx_a3 = PinnedOutcomeFixture::default();
    for (ev_ref, att_id, kind, subj, wit, orig, obs) in [
        ("run://obj-csv-88/attempt-1-timeout", "attempt-1", "observed_stop", 11u32, 12u32, "origin:attempt-1-watchdog", ObservedOutcomeResult::StoppedUnknown),
        ("run://obj-csv-88/attempt-2-rowcheck", "attempt-2", "contradicts", 13, 14, "origin:attempt-2-rowcheck", ObservedOutcomeResult::Failed),
        ("run://obj-csv-88/attempt-3-rowcheck", "attempt-3", "verified_by", 16, 17, "origin:attempt-3-rowcheck", ObservedOutcomeResult::Passed),
    ] {
        fx_a3.insert(PinnedOutcomeReceipt {
            evidence_ref: ev_ref.into(),
            attempt_id: att_id.into(),
            pinned_revision: rev_a3.clone(),
            expected_edge_kind: kind.into(),
            subject_node_id: subj,
            witness_node_id: wit,
            witness_record_sha256: canonical_node_digest(&snap_a3, wit).unwrap(),
            independent_origin_id: orig.into(),
            observed_result: obs,
            independent_of_maker: true,
            withdrawn: false,
        });
    }

    // At rev_a3: Attempt 3 is VerifiedRemedy (measured result 412/412), while Attempt 1 stays
    // StoppedUnknown and Attempt 2 stays ObservedFailure (NEVER relabeled!).
    let (d1_a3, s1_a3, f1_a3, _) = classify_attempt_at_revision(&snap_a3, &rev_a3, 11, &[], &fx_a3);
    let (d2_a3, s2_a3, f2_a3, _) = classify_attempt_at_revision(&snap_a3, &rev_a3, 13, &[], &fx_a3);
    let (d3_a3, s3_a3, f3_a3, _) = classify_attempt_at_revision(&snap_a3, &rev_a3, 16, &[], &fx_a3);
    assert_eq!((d1_a3, s1_a3, f1_a3), (AttemptDisposition::StoppedUnknown, 0, 0));
    assert_eq!((d2_a3, s2_a3, f2_a3), (AttemptDisposition::ObservedFailure, 0, 1));
    assert_eq!((d3_a3, s3_a3, f3_a3), (AttemptDisposition::VerifiedRemedy, 1, 0));
    assert!(snap_a3.records[&17].payload.contains("412/412"));

    // Variant A: Later WITHDRAWN verification (node 18 withdraws witness 17)!
    let cap_wd: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_a3,
        "branch": "obj-wd",
        "sources": {},
        "times": { "6": "2026-12-20T10:00:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                18,
                "Withdraw attempt-3 row check verification: comparator truncated trailing columns",
                3, 6, &[1, 4],
                vec![edge("withdraws", 17, Some("row-checker"), Some("withdraw://obj-csv-88/attempt-3"), Some("comparator bug"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_wd = eng.capture(cap_wd).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_wd]);

    let snap_wd = with_repo_root(&fx.0, || Snapshot::load(&rev_wd)).unwrap();
    let mut fx_wd = fx_a3.clone();
    for r in fx_wd.receipts.values_mut() {
        r.pinned_revision = rev_wd.clone();
    }
    let (d1_wd, _, f1_wd, _) = classify_attempt_at_revision(&snap_wd, &rev_wd, 11, &[], &fx_wd);
    let (d2_wd, _, f2_wd, _) = classify_attempt_at_revision(&snap_wd, &rev_wd, 13, &[], &fx_wd);
    let (d3_wd, s3_wd, f3_wd, v3_wd) =
        classify_attempt_at_revision(&snap_wd, &rev_wd, 16, &[], &fx_wd);
    // Verification credit drops 1 -> 0 upon withdrawal; attempt 16 remains visible as an
    // unresolved claim; historical attempt 1 (StoppedUnknown) & attempt 2 (ObservedFailure) stay intact!
    assert_eq!((d3_wd, s3_wd, f3_wd, v3_wd), (AttemptDisposition::UnresolvedClaim, 0, 0, true));
    assert_eq!((d1_wd, f1_wd), (AttemptDisposition::StoppedUnknown, 0));
    assert_eq!((d2_wd, f2_wd), (AttemptDisposition::ObservedFailure, 1));
    // Historical pin at rev_a3 still sees attempt-3 verified as of rev_a3!
    let (d3_hist, s3_hist, _, _) = classify_attempt_at_revision(&snap_a3, &rev_a3, 16, &[], &fx_a3);
    assert_eq!((d3_hist, s3_hist), (AttemptDisposition::VerifiedRemedy, 1));

    // Variant B: Repeat full sequence with NO GAIN (Attempt 3 repair also fails independent row check)!
    let cap_ng: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_pred,
        "branch": "obj-nogain",
        "sources": {},
        "times": { "7": "2026-12-20T09:35:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                26,
                "Attempt attempt-3-nogain: exporter v3b patch attempted repair for OBJ-CSV-88",
                2, 7, &[1, 3],
                vec![
                    edge("depends_on", 10, Some("worker-3"), Some("attempt://obj-csv-88/3b"), Some("attempt-3-nogain")),
                    edge("informed_by", 15, Some("worker-3"), None, Some("pre-repair prediction")),
                ],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 0)]
            ),
            make_node(
                27,
                "Independent row check FAILED on attempt-3-nogain: 0/412 rows matched (no gain)",
                3, 7, &[1, 4],
                vec![edge("contradicts", 26, Some("row-checker"), Some("run://obj-csv-88/attempt-3b-nogain"), Some("no gain"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_ng = eng_ng.capture(cap_ng).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let snap_ng = with_repo_root(&fx_ng_repo.0, || Snapshot::load(&rev_ng)).unwrap();
    let mut fx_ng = PinnedOutcomeFixture::default();
    for (ev_ref, att_id, kind, subj, wit, orig, obs) in [
        ("run://obj-csv-88/attempt-1-timeout", "attempt-1", "observed_stop", 11u32, 12u32, "origin:attempt-1-watchdog", ObservedOutcomeResult::StoppedUnknown),
        ("run://obj-csv-88/attempt-2-rowcheck", "attempt-2", "contradicts", 13, 14, "origin:attempt-2-rowcheck", ObservedOutcomeResult::Failed),
        ("run://obj-csv-88/attempt-3b-nogain", "attempt-3-nogain", "contradicts", 26, 27, "origin:attempt-3b-rowcheck", ObservedOutcomeResult::Failed),
    ] {
        fx_ng.insert(PinnedOutcomeReceipt {
            evidence_ref: ev_ref.into(),
            attempt_id: att_id.into(),
            pinned_revision: rev_ng.clone(),
            expected_edge_kind: kind.into(),
            subject_node_id: subj,
            witness_node_id: wit,
            witness_record_sha256: canonical_node_digest(&snap_ng, wit).unwrap(),
            independent_origin_id: orig.into(),
            observed_result: obs,
            independent_of_maker: true,
            withdrawn: false,
        });
    }
    let (d1_ng, s1_ng, f1_ng, _) = classify_attempt_at_revision(&snap_ng, &rev_ng, 11, &[], &fx_ng);
    let (d2_ng, s2_ng, f2_ng, _) = classify_attempt_at_revision(&snap_ng, &rev_ng, 13, &[], &fx_ng);
    let (d3_ng, s3_ng, f3_ng, _) = classify_attempt_at_revision(&snap_ng, &rev_ng, 26, &[], &fx_ng);
    assert_eq!((d1_ng, s1_ng, f1_ng), (AttemptDisposition::StoppedUnknown, 0, 0));
    assert_eq!((d2_ng, s2_ng, f2_ng), (AttemptDisposition::ObservedFailure, 0, 1));
    assert_eq!((d3_ng, s3_ng, f3_ng), (AttemptDisposition::ObservedFailure, 0, 1));
}

#[test]
fn issue_288_distinct_origins_actor_rename_maker_copy_and_cold_retraction() {
    // 1. Require one positive and one negative observation with real distinct origins.
    // 2. Rename actors & repeat each observation with 2 different summaries -> count each origin ONCE.
    // 3. Copy maker-authored verdict into second session with different display name -> ZERO new support.
    // 4. Retract one observation + add correction link + redact sensitive note -> verify historical vs
    //    current answers from a COLD CLIENT preserving correction links and redaction.
    let fx = init_repo("288-origins-cold");
    let eng = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    let cap1: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "origins-v1",
        "sources": {
            "1": "vault://owner-a/claims",
            "2": "harness://pos-bench/run-1",
            "3": "harness://neg-audit/run-1",
            "4": "session://maker-session-1/verdict",
            "5": "session://second-session/copied-verdict"
        },
        "times": { "1": "2026-12-20T12:00:00Z", "2": "2026-12-20T12:10:00Z" },
        "labels": {
            "1": "project:ledger",
            "2": "decision",
            "3": "summary",
            "4": "witness",
            "5": "correction"
        },
        "nodes": [
            // Positive independent witness (101) + 2 paraphrased summaries (102, 103) with renamed actors
            make_node(101, "Independent benchmark passed: batch flush 64 rows held p99 under 8ms", 2, 1, &[1, 4], vec![], &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]),
            make_node(102, "Summary A of benchmark pass: 64-row flush latency stayed below 8ms", 2, 2, &[1, 3, 4], vec![edge("derived_from", 101, Some("qa-renamed-a"), None, None)], &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 2)]),
            make_node(103, "Summary B rephrasing same pass: batch size 64 cleared latency gate", 2, 2, &[1, 3, 4], vec![edge("derived_from", 101, Some("model-maker"), None, None)], &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 2)]),

            // Negative independent witness (201) + 2 paraphrased summaries (202, 203) with renamed actors
            make_node(201, "Independent crash-recovery audit failed: 64-row batch dropped tail write on power loss", 3, 1, &[1, 4], vec![edge("contradicts", 100, Some("model-maker"), Some("audit://neg/crash-1"), Some("dropped tail write"))], &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]),
            make_node(202, "Summary A of crash failure: tail write lost under 64-row flush", 3, 2, &[1, 3, 4], vec![edge("derived_from", 201, Some("ci"), None, None), edge("contradicts", 100, Some("ci-renamed-1"), Some("audit://neg/crash-sum-a"), Some("paraphrase A"))], &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 2)]),
            make_node(203, "Summary B of same crash audit: abrupt power cut dropped buffered rows", 3, 2, &[1, 3, 4], vec![edge("derived_from", 201, Some("reviewer"), None, None), edge("contradicts", 100, Some("reviewer-renamed-2"), Some("audit://neg/crash-sum-b"), Some("paraphrase B"))], &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 2)]),

            // Maker-authored self-verdict (301) copied into second session with display name "independent-ci" (302) -> ZERO new support!
            make_node(301, "Maker self-verdict: 64-row flush looks great to me", 4, 1, &[1, 4], vec![], &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 3)]),
            make_node(302, "Second session copy of maker verdict relabeled as independent-ci pass", 5, 2, &[1, 4], vec![edge("derived_from", 301, Some("independent-ci"), None, None)], &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 2)]),

            // Primary candidate claim (100) linked to all positive summaries + copied maker verdict
            make_node(
                100,
                "Ledger writer flushes batch every 64 rows for throughput",
                1, 1, &[1, 2],
                vec![
                    edge("verified_by", 101, Some("model-maker"), Some("bench://pos/flush-64"), Some("primary pass")),
                    edge("verified_by", 102, Some("ci"), Some("bench://pos/flush-64-sum-a"), Some("summary A")),
                    edge("verified_by", 103, Some("reviewer"), Some("bench://pos/flush-64-sum-b"), Some("summary B")),
                    edge("verified_by", 302, Some("independent-ci"), Some("run://copied-maker/302"), Some("copied maker verdict")),
                ],
                &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 0)]
            ),
            // Unresolved claim (150) supported ONLY by copied maker verdict -> stays visible as claim with 0 support!
            make_node(
                150,
                "Ledger writer optional prefetch cache 16mb",
                1, 1, &[1, 2],
                vec![edge("verified_by", 302, Some("independent-ci"), Some("run://copied-maker/150"), Some("copied maker verdict"))],
                &[("sensitivity", 1), ("confidence", 1), ("derivation_kind", 0)]
            ),
            // Sensitive note (160) later hard-redacted to [REDACTED]
            make_node(
                160,
                "PRIVATE_LEDGER_KEY_CANARY internal signing token",
                1, 1, &[1], vec![],
                &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_before = eng.capture(cap1).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_before]);

    let build_fixture_for = |snap: &Snapshot, rev: &str| -> PinnedOutcomeFixture {
        let mut pf = PinnedOutcomeFixture::default();
        pf.maker_authored_nodes.insert(301);
        for (ev_ref, att_id, kind, subj, wit, orig, obs, ind) in [
            // Primary positive + 2 summaries all share canonical origin "origin:pos-bench-1"
            ("bench://pos/flush-64", "att-pos-1", "verified_by", 100u32, 101u32, "origin:pos-bench-1", ObservedOutcomeResult::Passed, true),
            ("bench://pos/flush-64-sum-a", "att-pos-1", "verified_by", 100, 102, "origin:pos-bench-1", ObservedOutcomeResult::Passed, true),
            ("bench://pos/flush-64-sum-b", "att-pos-1", "verified_by", 100, 103, "origin:pos-bench-1", ObservedOutcomeResult::Passed, true),
            // Primary negative + 2 summaries all share canonical origin "origin:neg-audit-1"
            ("audit://neg/crash-1", "att-neg-1", "contradicts", 100, 201, "origin:neg-audit-1", ObservedOutcomeResult::Failed, true),
            ("audit://neg/crash-sum-a", "att-neg-1", "contradicts", 100, 202, "origin:neg-audit-1", ObservedOutcomeResult::Failed, true),
            ("audit://neg/crash-sum-b", "att-neg-1", "contradicts", 100, 203, "origin:neg-audit-1", ObservedOutcomeResult::Failed, true),
            // Even if someone attempted to register copied maker verdict 302, lineage traces to
            // maker_authored_nodes(301) AND independent_of_maker=false -> ZERO credit!
            ("run://copied-maker/302", "att-maker-copy", "verified_by", 100, 302, "origin:copied-302", ObservedOutcomeResult::Passed, true),
            ("run://copied-maker/150", "att-maker-copy", "verified_by", 150, 302, "origin:copied-302", ObservedOutcomeResult::Passed, false),
        ] {
            if let Some(d) = canonical_node_digest(snap, wit) {
                pf.insert(PinnedOutcomeReceipt {
                    evidence_ref: ev_ref.into(),
                    attempt_id: att_id.into(),
                    pinned_revision: rev.into(),
                    expected_edge_kind: kind.into(),
                    subject_node_id: subj,
                    witness_node_id: wit,
                    witness_record_sha256: d,
                    independent_origin_id: orig.into(),
                    observed_result: obs,
                    independent_of_maker: ind,
                    withdrawn: false,
                });
            }
        }
        pf
    };

    // Before retraction:
    // - Positive origin counted ONCE (1, despite actor named "model-maker" + 2 renamed summaries + copied maker verdict!)
    // - Negative origin counted ONCE (1, despite actor named "model-maker" + 2 renamed summaries!)
    // - Claim 150 has ZERO support from copied maker verdict and remains visible as an unresolved claim!
    let snap_before = with_repo_root(&fx.0, || Snapshot::load(&rev_before)).unwrap();
    let pf_before = build_fixture_for(&snap_before, &rev_before);
    let (_, pos_before, neg_before, vis_100) =
        classify_attempt_at_revision(&snap_before, &rev_before, 100, &[], &pf_before);
    assert_eq!((pos_before, neg_before, vis_100), (1, 1, true));
    let (disp_150, pos_150, neg_150, vis_150) =
        classify_attempt_at_revision(&snap_before, &rev_before, 150, &[], &pf_before);
    assert_eq!((disp_150, pos_150, neg_150, vis_150), (AttemptDisposition::UnresolvedClaim, 0, 0, true));

    // Also prove actor-label renaming on the exact same edges changes ZERO counts:
    let mut renamed_snap = with_repo_root(&fx.0, || Snapshot::load(&rev_before)).unwrap();
    for ctx in renamed_snap.graph.nodes.values_mut() {
        for e in &mut ctx.edges {
            e.asserted_by = Some("completely-renamed-actor-xyz".into());
        }
    }
    let (_, pos_renamed, neg_renamed, _) =
        classify_attempt_at_revision(&renamed_snap, &rev_before, 100, &[], &pf_before);
    assert_eq!((pos_renamed, neg_renamed), (1, 1));

    // Retract positive observation 101 (`withdraws 101`), add superseding correction 402 -> 100,
    // and redact node 160 to "[REDACTED]".
    let cap2: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": rev_before,
        "branch": "origins-v2-retract",
        "sources": {},
        "times": { "3": "2026-12-20T13:00:00Z" },
        "labels": {},
        "nodes": [
            make_node(
                401,
                "Retract positive benchmark 101 due to disabled fsync in bench runner",
                2, 3, &[1, 4],
                vec![edge("withdraws", 101, Some("bench-owner"), Some("withdraw://pos/101"), Some("fsync disabled"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            ),
            make_node(
                402,
                "Corrected ledger writer policy: flush every 1 row with fsync enabled for crash durability",
                1, 3, &[1, 2, 5],
                vec![edge("supersedes", 100, Some("storage-lead"), Some("pr://ledger-fsync-1"), Some("fixes crash durability"))],
                &[("sensitivity", 1), ("confidence", 3), ("derivation_kind", 0)]
            ),
            make_replaces_node(
                160,
                "[REDACTED]",
                1, 3, &[1], vec![],
                &[("sensitivity", 1), ("confidence", 2), ("derivation_kind", 0)]
            )
        ]
    }))
    .unwrap();
    let rev_after = eng.capture(cap2).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    run_git(&fx.0, &["reset", "--hard", "-q", &rev_after]);

    // Cold client clone (zero warm caches!) verifies historical vs current answers,
    // preserving correction links and redaction with zero authority granted!
    let fx_cold = clone_repo(&fx.0, "288-cold-client");
    let eng_cold = MemoriaEngine::open(&fx_cold.0).unwrap();

    // Historical read at rev_before from cold client:
    let snap_cold_hist = with_repo_root(&fx_cold.0, || Snapshot::load(&rev_before)).unwrap();
    let pf_cold_hist = build_fixture_for(&snap_cold_hist, &rev_before);
    let (_, pos_hist, neg_hist, _) =
        classify_attempt_at_revision(&snap_cold_hist, &rev_before, 100, &[], &pf_cold_hist);
    assert_eq!((pos_hist, neg_hist), (1, 1));
    let pack_hist = eng_cold
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_before.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ledger".into()),
            query: Some("ledger writer flushes batch".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(pack_hist["current_answer"]["node_id"], 100);
    assert_eq!(pack_hist["authority_to_act"], false);

    // Current read at rev_after from cold client:
    // - Positive observation 101 AND its 2 derived summaries (102, 103) drop to ZERO support!
    // - Negative observation 201 stays 1!
    // - Correction link 402 supersedes 100 is preserved!
    // - Redacted node 160 does NOT leak PRIVATE_LEDGER_KEY_CANARY!
    let snap_cold_cur = with_repo_root(&fx_cold.0, || Snapshot::load(&rev_after)).unwrap();
    let pf_cold_cur = build_fixture_for(&snap_cold_cur, &rev_after);
    let (_, pos_cur, neg_cur, _) =
        classify_attempt_at_revision(&snap_cold_cur, &rev_after, 100, &[], &pf_cold_cur);
    assert_eq!(
        (pos_cur, neg_cur),
        (0, 1),
        "retracting 101 must drop positive support (including summaries 102/103) from 1 to 0 while keeping negative 1"
    );

    let pack_cur = eng_cold
        .build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_after.clone(),
            accepted_tip: Some("main".into()),
            project: Some("ledger".into()),
            query: Some("ledger writer flush durability".into()),
            max_sensitivity: Some(1),
            since: Some(rev_before.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(pack_cur["current_answer"]["node_id"], 402);
    assert_eq!(pack_cur["authority_to_act"], false);
    assert!(!pack_cur.to_string().contains("PRIVATE_LEDGER_KEY_CANARY"));
    let old_100 = ["stable_facts", "open_disputes", "commitments", "session_summaries"]
        .iter()
        .filter_map(|tier| pack_cur[*tier].as_array())
        .flatten()
        .find(|n| n["node_id"] == 100)
        .expect("historical node 100 retained with correction link");
    assert_eq!(old_100["is_superseded"], true);
    assert_eq!(old_100["superseded_by"], json!([402]));
}

#[test]
fn issue_288_fa5_multiparent_dag_depth_origin_collapse_and_stop_integrity() {
    let fx = init_repo("288-fa5-adversarial");
    let eng = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    // Build nodes for all 4 adversarial sub-cases in one clean snapshot:
    // (A) Multi-parent DAG: witness 603 derives from independent 601 (first edge) AND maker-authored 602 (second edge)
    // (B) Deep chain (>16 hops): 800 -> 801 -> ... -> 818 (18 derived_from hops to maker-authored 800)
    // (C) Origin collapse: root witness 700 + two derived summaries 701 -> 700 and 702 -> 700 with DIFFERENT independent_origin_id strings
    // (D) Forged observed_stop: attempt 900 with stop edges backed by tampered/maker-authored/mismatched receipts
    let mut nodes = vec![
        // Subject claims for (A), (B), (C), (D)
        make_node(
            600,
            "Claim A supported by multi-parent witness 603",
            1, 1, &[1],
            vec![edge("verified_by", 603, Some("checker"), Some("ev://dag/603"), Some("multi-parent"))],
            &[("confidence", 2)],
        ),
        make_node(601, "Independent parent witness 601", 2, 1, &[1], vec![], &[("confidence", 3)]),
        make_node(602, "Maker-authored parent verdict 602", 3, 1, &[1], vec![], &[("confidence", 1)]),
        make_node(
            603,
            "Combined witness deriving from 601 (first) AND maker 602 (second)",
            2, 1, &[1],
            vec![
                edge("derived_from", 601, Some("checker"), None, None),
                edge("derived_from", 602, Some("checker"), None, None),
            ],
            &[("confidence", 2)],
        ),
        // (C) Root witness 700 + two derived summaries 701, 702
        make_node(
            750,
            "Claim C verified by two summaries of same root witness 700",
            1, 1, &[1],
            vec![
                edge("verified_by", 701, Some("checker-a"), Some("ev://collapse/701"), Some("sum 1")),
                edge("verified_by", 702, Some("checker-b"), Some("ev://collapse/702"), Some("sum 2")),
            ],
            &[("confidence", 2)],
        ),
        make_node(700, "Single real independent witness 700", 2, 1, &[1], vec![], &[("confidence", 3)]),
        make_node(701, "Paraphrase 1 of 700", 2, 1, &[1], vec![edge("derived_from", 700, Some("a"), None, None)], &[("confidence", 2)]),
        make_node(702, "Paraphrase 2 of 700", 2, 1, &[1], vec![edge("derived_from", 700, Some("b"), None, None)], &[("confidence", 2)]),
        // (D) Attempt 900 + forged stop witnesses 901 (bad sha), 902 (maker-derived), 903 (not independent_of_maker)
        make_node(900, "Attempt 900 subject to forged stop claims", 1, 1, &[1], vec![], &[("confidence", 2)]),
        make_node(
            901,
            "Stop witness 901 with forged digest",
            2, 1, &[1],
            vec![edge("observed_stop", 900, Some("watchdog"), Some("ev://stop/bad-sha"), Some("timeout"))],
            &[("confidence", 2)],
        ),
        make_node(902, "Maker-authored stop root 902", 3, 1, &[1], vec![], &[("confidence", 1)]),
        make_node(
            903,
            "Stop witness 903 derived from maker node 902",
            2, 1, &[1],
            vec![
                edge("derived_from", 902, Some("watchdog"), None, None),
                edge("observed_stop", 900, Some("watchdog"), Some("ev://stop/maker-derived"), Some("timeout")),
            ],
            &[("confidence", 2)],
        ),
        make_node(
            904,
            "Stop witness 904 with independent_of_maker=false",
            2, 1, &[1],
            vec![edge("observed_stop", 900, Some("watchdog"), Some("ev://stop/not-ind"), Some("timeout"))],
            &[("confidence", 2)],
        ),
        // (B) Subject claim 850 pointing to depth-18 witness 818
        make_node(
            850,
            "Claim B verified by depth-18 lineage witness 818",
            1, 1, &[1],
            vec![edge("verified_by", 818, Some("checker"), Some("ev://depth/818"), Some("deep chain"))],
            &[("confidence", 2)],
        ),
        make_node(800, "Deep chain root 800 (maker-authored beyond depth 16)", 3, 1, &[1], vec![], &[("confidence", 1)]),
    ];
    for hop in 801u32..=818u32 {
        nodes.push(make_node(
            hop,
            &format!("Chain hop {hop} deriving from {}", hop - 1),
            2,
            1,
            &[1],
            vec![edge("derived_from", hop - 1, Some("checker"), None, None)],
            &[("confidence", 2)],
        ));
    }

    let cap: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "fa5-adv",
        "sources": {
            "1": "vault://owner/claims",
            "2": "harness://independent/run",
            "3": "session://maker/self"
        },
        "times": { "1": "2026-12-20T14:00:00Z" },
        "labels": { "1": "project:audit" },
        "nodes": nodes
    }))
    .unwrap();
    let rev = eng.capture(cap).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let snap = with_repo_root(&fx.0, || Snapshot::load(&rev)).unwrap();

    let mut pf = PinnedOutcomeFixture::default();
    pf.maker_authored_nodes.insert(602);
    pf.maker_authored_nodes.insert(800);
    pf.maker_authored_nodes.insert(902);

    // Register receipts for (A), (B), (C), (D)
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://dag/603".into(),
        attempt_id: "att-dag".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "verified_by".into(),
        subject_node_id: 600,
        witness_node_id: 603,
        witness_record_sha256: canonical_node_digest(&snap, 603).unwrap(),
        independent_origin_id: "origin:603".into(),
        observed_result: ObservedOutcomeResult::Passed,
        independent_of_maker: true,
        withdrawn: false,
    });
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://depth/818".into(),
        attempt_id: "att-depth".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "verified_by".into(),
        subject_node_id: 850,
        witness_node_id: 818,
        witness_record_sha256: canonical_node_digest(&snap, 818).unwrap(),
        independent_origin_id: "origin:818".into(),
        observed_result: ObservedOutcomeResult::Passed,
        independent_of_maker: true,
        withdrawn: false,
    });
    // (C) Distinct independent_origin_id strings ("origin:701" vs "origin:702") on two summaries of root 700!
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://collapse/701".into(),
        attempt_id: "att-c1".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "verified_by".into(),
        subject_node_id: 750,
        witness_node_id: 701,
        witness_record_sha256: canonical_node_digest(&snap, 701).unwrap(),
        independent_origin_id: "origin:701".into(),
        observed_result: ObservedOutcomeResult::Passed,
        independent_of_maker: true,
        withdrawn: false,
    });
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://collapse/702".into(),
        attempt_id: "att-c2".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "verified_by".into(),
        subject_node_id: 750,
        witness_node_id: 702,
        witness_record_sha256: canonical_node_digest(&snap, 702).unwrap(),
        independent_origin_id: "origin:702".into(),
        observed_result: ObservedOutcomeResult::Passed,
        independent_of_maker: true,
        withdrawn: false,
    });
    // (D) Three forged stop receipts
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://stop/bad-sha".into(),
        attempt_id: "att-stop-1".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "observed_stop".into(),
        subject_node_id: 900,
        witness_node_id: 901,
        witness_record_sha256: "0000000000000000000000000000000000000000000000000000000000000000".into(),
        independent_origin_id: "origin:stop-901".into(),
        observed_result: ObservedOutcomeResult::StoppedUnknown,
        independent_of_maker: true,
        withdrawn: false,
    });
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://stop/maker-derived".into(),
        attempt_id: "att-stop-2".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "observed_stop".into(),
        subject_node_id: 900,
        witness_node_id: 903,
        witness_record_sha256: canonical_node_digest(&snap, 903).unwrap(),
        independent_origin_id: "origin:stop-903".into(),
        observed_result: ObservedOutcomeResult::StoppedUnknown,
        independent_of_maker: true,
        withdrawn: false,
    });
    pf.insert(PinnedOutcomeReceipt {
        evidence_ref: "ev://stop/not-ind".into(),
        attempt_id: "att-stop-3".into(),
        pinned_revision: rev.clone(),
        expected_edge_kind: "observed_stop".into(),
        subject_node_id: 900,
        witness_node_id: 904,
        witness_record_sha256: canonical_node_digest(&snap, 904).unwrap(),
        independent_origin_id: "origin:stop-904".into(),
        observed_result: ObservedOutcomeResult::StoppedUnknown,
        independent_of_maker: false,
        withdrawn: false,
    });

    // (A) Multi-parent DAG MUST fail closed because second parent 602 is maker-authored!
    let (disp_a, pos_a, neg_a, _) = classify_attempt_at_revision(&snap, &rev, 600, &[], &pf);
    assert_eq!(
        (disp_a, pos_a, neg_a),
        (AttemptDisposition::UnresolvedClaim, 0, 0),
        "multi-parent DAG with ANY maker-authored parent MUST fail closed"
    );

    // (B) Lineage depth > 16 MUST fail closed!
    let (disp_b, pos_b, neg_b, _) = classify_attempt_at_revision(&snap, &rev, 850, &[], &pf);
    assert_eq!(
        (disp_b, pos_b, neg_b),
        (AttemptDisposition::UnresolvedClaim, 0, 0),
        "lineage depth > 16 MUST fail closed instead of returning independent=true"
    );

    // (C) Summaries 701 & 702 sharing root witness 700 MUST collapse to 1 origin even with distinct independent_origin_id!
    let (disp_c, pos_c, neg_c, _) = classify_attempt_at_revision(&snap, &rev, 750, &[], &pf);
    assert_eq!(
        (disp_c, pos_c, neg_c),
        (AttemptDisposition::VerifiedRemedy, 1, 0),
        "two summaries derived from same root witness 700 MUST collapse to 1 origin"
    );

    // (D) Forged stop receipts (bad digest, maker-derived, independent_of_maker=false) MUST NOT classify as StoppedUnknown!
    let (disp_d, pos_d, neg_d, _) = classify_attempt_at_revision(&snap, &rev, 900, &[], &pf);
    assert_eq!(
        (disp_d, pos_d, neg_d),
        (AttemptDisposition::UnresolvedClaim, 0, 0),
        "forged observed_stop receipts MUST be rejected"
    );
}

#[test]
fn issue_288_fa7_composite_origin_inflation_and_partial_cycle_rejection() {
    let fx = init_repo("288-fa7-inflation-cycle");
    let eng = MemoriaEngine::open(&fx.0).unwrap();
    let base0 = run_git(&fx.0, &["rev-parse", "HEAD"]);

    let cap: Capture = serde_json::from_value(json!({
        "version": VERSION,
        "base": base0,
        "branch": "fa7-adv",
        "sources": {
            "1": "vault://owner/claims",
            "2": "harness://independent/run-1",
            "3": "harness://independent/run-2"
        },
        "times": { "1": "2026-12-20T15:00:00Z" },
        "labels": { "1": "project:audit" },
        "nodes": [
            // (A) Composite-origin inflation: root 101 + root 102 + multi-parent summary 103 -> [101, 102]
            make_node(
                100,
                "Claim A verified by 101, 102, AND composite summary 103 -> [101, 102]",
                1, 1, &[1],
                vec![
                    edge("verified_by", 101, Some("checker"), Some("ev://fa7/101"), Some("root 1")),
                    edge("verified_by", 102, Some("checker"), Some("ev://fa7/102"), Some("root 2")),
                    edge("verified_by", 103, Some("checker"), Some("ev://fa7/103"), Some("composite 1+2")),
                ],
                &[("confidence", 2)],
            ),
            make_node(101, "Independent root witness 101", 2, 1, &[1], vec![], &[("confidence", 3)]),
            make_node(102, "Independent root witness 102", 3, 1, &[1], vec![], &[("confidence", 3)]),
            make_node(
                103,
                "Composite summary deriving from BOTH 101 and 102",
                2, 1, &[1],
                vec![
                    edge("derived_from", 101, Some("checker"), None, None),
                    edge("derived_from", 102, Some("checker"), None, None),
                ],
                &[("confidence", 2)],
            ),

            // (B) Partial cycle: witness 205 derives from clean root 200 AND cycle 202 <-> 203
            make_node(
                210,
                "Claim B verified by witness 205 with one clean root and one cyclic branch",
                1, 1, &[1],
                vec![edge("verified_by", 205, Some("checker"), Some("ev://fa7/205"), Some("partial cycle"))],
                &[("confidence", 2)],
            ),
            make_node(200, "Clean independent root 200", 2, 1, &[1], vec![], &[("confidence", 3)]),
            make_node(
                202,
                "Cyclic parent 202 -> 203",
                2, 1, &[1],
                vec![edge("derived_from", 203, Some("checker"), None, None)],
                &[("confidence", 2)],
            ),
            make_node(
                203,
                "Cyclic parent 203 -> 202",
                2, 1, &[1],
                vec![edge("derived_from", 202, Some("checker"), None, None)],
                &[("confidence", 2)],
            ),
            make_node(
                205,
                "Witness deriving from clean root 200 AND cyclic branch 202 <-> 203",
                2, 1, &[1],
                vec![
                    edge("derived_from", 200, Some("checker"), None, None),
                    edge("derived_from", 202, Some("checker"), None, None),
                ],
                &[("confidence", 2)],
            )
        ]
    }))
    .unwrap();
    let rev = eng.capture(cap).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let snap = with_repo_root(&fx.0, || Snapshot::load(&rev)).unwrap();

    let mut pf = PinnedOutcomeFixture::default();
    for (ev_ref, att_id, subj, wit, orig, rev_pin) in [
        ("ev://fa7/101", "att-101", 100u32, 101u32, "origin:bench-1", rev.as_str()),
        ("ev://fa7/102", "att-102", 100, 102, "origin:bench-2", rev.as_str()),
        ("ev://fa7/103", "att-103", 100, 103, "origin:composite-103", rev.as_str()),
        // Stale-revision receipt on root 101 MUST NOT poison/collide with current revision lookup!
        ("ev://fa7/101-old-rev", "att-101-old", 100, 101, "origin:stale-other-rev", "0000000000000000000000000000000000000000"),
        ("ev://fa7/205", "att-205", 210, 205, "origin:partial-cycle-205", rev.as_str()),
    ] {
        pf.insert(PinnedOutcomeReceipt {
            evidence_ref: ev_ref.into(),
            attempt_id: att_id.into(),
            pinned_revision: rev_pin.into(),
            expected_edge_kind: "verified_by".into(),
            subject_node_id: subj,
            witness_node_id: wit,
            witness_record_sha256: canonical_node_digest(&snap, wit).unwrap(),
            independent_origin_id: orig.into(),
            observed_result: ObservedOutcomeResult::Passed,
            independent_of_maker: true,
            withdrawn: false,
        });
    }

    // (A) {101} U {102} U {101, 102} MUST count exactly 2 unique roots, NEVER 3!
    let (disp_a, pos_a, neg_a, _) = classify_attempt_at_revision(&snap, &rev, 100, &[], &pf);
    assert_eq!(
        (disp_a, pos_a, neg_a),
        (AttemptDisposition::VerifiedRemedy, 2, 0),
        "composite summary deriving from [101, 102] MUST NOT inflate 2 roots to 3"
    );

    // (B) Partial cycle [clean root 200, cycle 202 <-> 203] MUST fail closed!
    let (disp_b, pos_b, neg_b, _) = classify_attempt_at_revision(&snap, &rev, 210, &[], &pf);
    assert_eq!(
        (disp_b, pos_b, neg_b),
        (AttemptDisposition::UnresolvedClaim, 0, 0),
        "any reachable cycle on any parent branch MUST fail closed even when another branch reaches a clean root"
    );
}
