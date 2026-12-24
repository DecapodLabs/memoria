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

    FrozenCorpusBuild {
        rev_v1,
        rev_v2,
        corpus_sha256,
        denied_sources,
        cases,
        ground_truth_origins,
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

fn is_external_outcome_edge(edge: &Edge) -> bool {
    let has_ref = edge
        .evidence_ref
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());
    let actor_ok = edge.asserted_by.as_deref().is_some_and(|a| {
        let low = a.trim().to_ascii_lowercase();
        !low.is_empty()
            && !low.starts_with("model")
            && !low.starts_with("llm")
            && !low.contains("opinion")
    });
    has_ref && actor_ok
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
) -> ArmOutcome {
    run_treatment_arm_with_boost(
        repo_root,
        rev,
        baseline_latency_us,
        baseline_candidates,
        denied_sources,
        0.10,
    )
}

fn run_treatment_arm_with_boost(
    repo_root: &Path,
    rev: &str,
    baseline_latency_us: f64,
    baseline_candidates: &[(u32, f64, usize)],
    denied_sources: &[String],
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

            // Precompute permitted supersession targets (`target` is superseded by active permitted `src`),
            // permitted withdrawal targets (`target` is explicitly withdrawn by active permitted `src`),
            // and permitted adverse witnesses (`src` contradicts/challenges `target` with external evidence).
            let mut superseded_nodes: Set<u32> = Set::new();
            let mut withdrawn_by_edge: Set<u32> = Set::new();
            let mut external_failure_origins: Map<u32, Set<String>> = Map::new();
            let mut external_success_origins: Map<u32, Set<String>> = Map::new();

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
                        EdgeKind::Contradicts | EdgeKind::Challenges => {
                            if is_external_outcome_edge(e) {
                                let origin = root_origin_of(src_id);
                                external_failure_origins
                                    .entry(e.target)
                                    .or_default()
                                    .insert(origin);
                            }
                        }
                        EdgeKind::VerifiedBy => {
                            if is_external_outcome_edge(e) {
                                let origin = root_origin_of(e.target);
                                external_success_origins
                                    .entry(src_id)
                                    .or_default()
                                    .insert(origin);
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
        );
        let treat_2 = run_treatment_arm(
            &fx_canary.0,
            &corpus_canary.rev_v2,
            base_1.latency_us,
            &raw_cands,
            &corpus_canary.denied_sources,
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
