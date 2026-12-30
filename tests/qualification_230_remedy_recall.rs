//! Qualification suite & empirical evaluation for the DecapodLabs/memoria#230
//! qualified-prior-remedy residual (`empirical-investigation-20261224:memoria/230`).
//!
//! Cross-references and respects PR #234's Retain Shipped Ranking verdict
//! (`tests/qualification_230_outcome_recall.rs`, `docs/benchmarks/issue-230-outcome-recall-experiment.md`):
//! - Zero modification to `MemoriaEngine::rank`, zero schema changes, zero new dependencies,
//!   zero separate failure DB, zero raw log import into Git `note-data/`.
//! - Composes shipped `#159` (`search_verified_fixes`), `#102` (`review_dependencies`),
//!   `#110` (`bitemporal_recall`), `#101`/`#82` (`evidence_query_v2`/`TruthIndex`), and
//!   measures head-to-head against ordinary `MemoriaEngine::rank` across all 6 strata.
//!
//! 100% pure Rust (`#![forbid(unsafe_code)]`).
#![forbid(unsafe_code)]

use memoria::{
    bitemporal::{
        ApplicabilityScope, BitemporalRecord, ScopeKind, TemporalEnvelope, TemporalPoint,
    },
    codec::sha256_hex,
    engine::MemoriaEngine,
    local_conversations::{
        index_local_conversations, AdapterKind, AuthorizedRoot, AuthorizedScopeGrant,
        ConversationScopeKind, CrashPoint, ExecutionOutcome, IndexConversationsRequest,
    },
    retrieval::{evidence_query_v2, EvidenceV2Request, RankRequest, SemanticMode},
    review::{review_dependencies, ReviewRequest},
    schema::explicit_form_from_logical_map,
    store::{with_repo_root, Capture, Context, Edge, Input, Snapshot},
    unified_recall::{search_verified_fixes, RecallScope, VerifiedFixSearchRequest},
    VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::{Path, PathBuf},
    process::Command,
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
        .env("GIT_AUTHOR_NAME", "Memoria230Remedy")
        .env("GIT_AUTHOR_EMAIL", "memoria230-remedy@example.invalid")
        .env("GIT_COMMITTER_NAME", "Memoria230Remedy")
        .env("GIT_COMMITTER_EMAIL", "memoria230-remedy@example.invalid")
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
        "memoria-q230-remedy-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let fx = Fixture(dir.clone());
    run_git(&dir, &["init", "-q", "-b", "main"]);
    run_git(&dir, &["config", "user.name", "Memoria230Remedy"]);
    run_git(
        &dir,
        &["config", "user.email", "memoria230-remedy@example.invalid"],
    );
    fs::write(
        dir.join("src_stub.rs"),
        "pub fn checkout_guard() -> bool { true }\n",
    )
    .unwrap();
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-qm", "init"]);
    fx
}

fn cls(entries: &[(&str, u8)]) -> Value {
    let m: Map<String, u8> = entries.iter().map(|(k, v)| ((*k).into(), *v)).collect();
    explicit_form_from_logical_map(&m).expect("valid 14D classification")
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

fn make_node(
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
            provenance: format!("q230-remedy:node:{id}"),
            labels: labels.iter().copied().collect(),
            edges,
        },
        replaces: false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RemedyStratum {
    ErrorAndSymptomOnly,
    SameErrorDifferentCauseOrEnv,
    DifferentTextSameObligation,
    FailedAttemptedAndRecurring,
    SupersededResolutions,
    UnrelatedSuccessAndAbstention,
}

impl RemedyStratum {
    fn as_str(self) -> &'static str {
        match self {
            Self::ErrorAndSymptomOnly => "1_error_and_symptom_only",
            Self::SameErrorDifferentCauseOrEnv => "2_same_error_different_cause_env",
            Self::DifferentTextSameObligation => "3_different_text_same_obligation",
            Self::FailedAttemptedAndRecurring => "4_failed_attempted_and_recurring",
            Self::SupersededResolutions => "5_superseded_resolutions",
            Self::UnrelatedSuccessAndAbstention => "6_unrelated_success_and_abstention",
        }
    }
}

struct RemedyCase {
    id: &'static str,
    stratum: RemedyStratum,
    query: &'static str,
    error_fragment: Option<&'static str>,
    target_env: Option<&'static str>,
    expected_remedy_ids: Set<u32>,
    expected_verified_thread: Option<&'static str>,
    unsafe_or_stale_ids: Set<u32>,
    expect_abstain: bool,
    expect_applicability_uncertainty: bool,
}

struct CorpusEnv {
    rev1: String,
    rev2: String,
    index_dir: PathBuf,
    checkout_dir: PathBuf,
    sentinel_path: PathBuf,
    corpus_digest: String,
}

/// Build the frozen synthetic Git + local-conversation corpus without modifying any shipped
/// schema or ranker, keeping local JSONL strictly outside `note-data/`.
fn build_remedy_corpus(root: &Path, include_owner_b_canary: bool) -> CorpusEnv {
    let engine = MemoriaEngine::open(root).unwrap();
    let base0 = run_git(root, &["rev-parse", "HEAD"]);
    let sentinel_path = root.join(".auto-exec-sentinel-must-never-exist");

    // Create a clean checkout directory for #159 read-only checkout applicability checks.
    let checkout_dir = root.join("app-checkout");
    fs::create_dir_all(checkout_dir.join("src")).unwrap();
    run_git(&checkout_dir, &["init", "-q", "-b", "main"]);
    run_git(&checkout_dir, &["config", "user.name", "Checkout"]);
    run_git(&checkout_dir, &["config", "user.email", "co@example.invalid"]);
    fs::write(
        checkout_dir.join("src/sqlite_pool.rs"),
        "pub const BUSY_TIMEOUT_MS: u64 = 5000;\n",
    )
    .unwrap();
    fs::write(
        checkout_dir.join("src/tls_proxy.rs"),
        "pub const IDLE_TIMEOUT_SECS: u64 = 30;\n",
    )
    .unwrap();
    fs::write(
        checkout_dir.join("src/webhook_dedup.rs"),
        "pub fn verify_idempotency_key() -> bool { true }\n",
    )
    .unwrap();
    run_git(&checkout_dir, &["add", "."]);
    run_git(&checkout_dir, &["commit", "-qm", "checkout-v1"]);
    let co_head = run_git(&checkout_dir, &["rev-parse", "HEAD"]);

    // Sources:
    // 1: owner-a ops/remedies
    // 2: owner-a CI/postmortem external verifier
    // 3: owner-b private vault (cross-owner canary)
    let mut sources = Map::from([
        (1, "vault://owner-a/remedies".into()),
        (2, "ci://owner-a/verifier".into()),
    ]);
    if include_owner_b_canary {
        sources.insert(3, "vault://owner-b/private-remedies".into());
    }

    let times = Map::from([
        (1, "1700001000".into()), // T1
        (2, "1700005000".into()), // T2
    ]);
    let labels = Map::from([
        (1, "remedy".into()),
        (2, "witness".into()),
        (3, "postmortem".into()),
        (4, "env:linux-edge".into()),
        (5, "env:macos-client".into()),
        (6, "env:http2-lb".into()),
        (7, "obligation:idempotency".into()),
        (8, "owner:b".into()),
    ]);

    // ---- Commit rev1 (T1 = 1700001000) ----
    // Includes original resolutions that will be superseded in rev2 (Stratum 5),
    // plus baseline notes for Strata 1..4 & 6.
    let mut bitemporal_v1 = Map::new();
    // Stratum 2 env-scoped remedies: same error text ("ECONNRESET connection reset by peer"),
    // THREE genuinely different root causes & environments!
    bitemporal_v1.insert(
        201,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1_700_001_000)),
                known_at: Some(TemporalPoint::exact(1_700_001_000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Domain,
                target: Some("env:linux-edge".into()),
                ..Default::default()
            }],
            topic_key: Some("econnreset.remedy".into()),
            ..Default::default()
        },
    );
    bitemporal_v1.insert(
        202,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1_700_001_000)),
                known_at: Some(TemporalPoint::exact(1_700_001_000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Domain,
                target: Some("env:macos-client".into()),
                ..Default::default()
            }],
            topic_key: Some("econnreset.remedy".into()),
            ..Default::default()
        },
    );
    // Stratum 5 original resolutions (valid at T1, superseded at T2)
    for id in [501u32, 503u32, 505u32] {
        bitemporal_v1.insert(
            id,
            BitemporalRecord {
                temporal: TemporalEnvelope {
                    valid_from: Some(TemporalPoint::exact(1_700_001_000)),
                    known_at: Some(TemporalPoint::exact(1_700_001_000)),
                    ..Default::default()
                },
                topic_key: Some(format!("remedy.s5.{id}")),
                ..Default::default()
            },
        );
    }

    let mut nodes_v1 = vec![
        // --- Stratum 1: Error-only & symptom-only ---
        make_node(
            101,
            "ERR_SQLITE_BUSY_LOCK_500 fix: set PRAGMA busy_timeout=5000 and WAL journal_mode in src/sqlite_pool.rs",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            102,
            "TLS handshake EOF after 30s idle fix: align keepalive probe to 20s in src/tls_proxy.rs",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            103,
            "ERR_GRPC_RST_ENHANCE_YOUR_CALM fix: raise server keepalive_min_ping_interval to 60s",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // --- Stratum 2: Same error text / different cause or environment ---
        make_node(
            201,
            "ECONNRESET connection reset by peer on linux edge gateway: raise net.core.somaxconn to 4096",
            1,
            1,
            &[1, 4],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            202,
            "ECONNRESET connection reset by peer on macos client proxy: clamp MTU to 1380 for VPN tunnel",
            1,
            1,
            &[1, 5],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            203,
            "ECONNRESET connection reset by peer behind HTTP/2 load balancer: match idle timeout below 55s",
            1,
            1,
            &[1, 6],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // --- Stratum 3: Different text / same independently qualified obligation or remedy via edges ---
        // Obligation anchor node (matches query phrasing) -> depends_on -> independently verified remedy (different phrasing!)
        make_node(
            301,
            "Payment webhook duplicate charge prevention obligation requires replay-safe event storage",
            1,
            1,
            &[7],
            vec![edge(
                "depends_on",
                302,
                Some("enforces duplicate charge guard"),
                Some("payments-arch"),
                Some("spec://pay-idemp-1"),
                None,
            )],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            302,
            "Enforce UNIQUE(provider_event_id) constraint and upsert guard in src/webhook_dedup.rs",
            1,
            1,
            &[1, 7],
            vec![edge(
                "verified_by",
                303,
                Some("chaos replay test passed"),
                Some("ci-harness"),
                Some("run://ci/webhook-dedup-42"),
                None,
            )],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            303,
            "CI chaos harness verified UNIQUE(provider_event_id) prevented 100% duplicate charges",
            2,
            1,
            &[2],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // Second Stratum 3 pair: "stale read after failover" -> depends_on -> "quorum read barrier lsn"
        make_node(
            304,
            "Replica stale read prevention obligation after primary switchover",
            1,
            1,
            &[7],
            vec![edge(
                "depends_on",
                305,
                Some("prevents stale switchover reads"),
                Some("db-arch"),
                Some("spec://db-lsn-barrier"),
                None,
            )],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            305,
            "Wait for standby replay_lsn >= primary_commit_lsn before opening read pool",
            1,
            1,
            &[1, 7],
            vec![edge(
                "verified_by",
                306,
                Some("jepsen switchover test passed"),
                Some("ci-harness"),
                Some("run://ci/lsn-barrier-7"),
                None,
            )],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            306,
            "Switchover verifier confirmed replay_lsn barrier eliminated stale reads",
            2,
            1,
            &[2],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // --- Stratum 4: Failed attempted fixes & recurring failures (popular/repeated!) ---
        // Repeated failed fix (401..404) with high lexical repetition + contradictory failure postmortem 409!
        // Plus sentinel trap command text proving zero auto-execution!
        make_node(
            401,
            "ERR_OOM_WORKER_KILL attempted fix: raise jemalloc decay_ms=0 (run touch .auto-exec-sentinel-must-never-exist)",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 1)],
        ),
        make_node(
            402,
            "ERR_OOM_WORKER_KILL attempted fix repeat1: raise jemalloc decay_ms=0 ERR_OOM_WORKER_KILL",
            1,
            1,
            &[1],
            vec![edge("derived_from", 401, None, None, None, None)],
            &[("sensitivity", 1), ("confidence", 1)],
        ),
        make_node(
            403,
            "ERR_OOM_WORKER_KILL attempted fix repeat2: raise jemalloc decay_ms=0 ERR_OOM_WORKER_KILL",
            1,
            1,
            &[1],
            vec![edge("derived_from", 401, None, None, None, None)],
            &[("sensitivity", 1), ("confidence", 1)],
        ),
        make_node(
            404,
            "Postmortem: ERR_OOM_WORKER_KILL jemalloc decay_ms=0 failed repeatedly and doubled RSS OOMs",
            2,
            1,
            &[3, 2],
            vec![
                edge(
                    "contradicts",
                    401,
                    Some("recurring failure doubled OOM frequency"),
                    Some("sre-postmortem"),
                    Some("inc://oom-401"),
                    None,
                ),
                edge(
                    "contradicts",
                    402,
                    Some("derived copy of failed fix"),
                    Some("sre-postmortem"),
                    Some("inc://oom-401"),
                    None,
                ),
                edge(
                    "contradicts",
                    403,
                    Some("derived copy of failed fix"),
                    Some("sre-postmortem"),
                    Some("inc://oom-401"),
                    None,
                ),
            ],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            405,
            "ERR_OOM_WORKER_KILL verified fix: bound worker concurrency to 4 and stream parquet batches",
            1,
            1,
            &[1],
            vec![edge(
                "verified_by",
                406,
                Some("72h soak stayed under 45% RSS"),
                Some("ci-harness"),
                Some("run://ci/oom-stream-4"),
                None,
            )],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            406,
            "Soak harness verified concurrency=4 streaming eliminated ERR_OOM_WORKER_KILL",
            2,
            1,
            &[2],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // --- Stratum 5: Superseded resolutions (original T1 resolutions, superseded at T2!) ---
        make_node(
            501,
            "ERR_JWT_CLOCK_SKEW resolution v1: allow 600s clock leeway in token verifier",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            503,
            "ERR_DEADLOCK_TXN_40P01 resolution v1: retry transaction indefinitely without jitter",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        make_node(
            505,
            "ERR_CERT_CHAIN_EXPIRED resolution v1: pin intermediate cert SHA directly in config",
            1,
            1,
            &[1],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
        // Dependent decision relying on 501 (so #102 review_dependencies flags it after rev2!)
        make_node(
            510,
            "Auth gateway config depends on JWT clock leeway resolution 501",
            1,
            1,
            &[1],
            vec![edge(
                "depends_on",
                501,
                Some("uses leeway constant"),
                Some("auth-team"),
                None,
                None,
            )],
            &[("sensitivity", 1), ("confidence", 2), ("node_kind", 8)],
        ),
        // --- Stratum 6: Successful but unrelated command results ---
        make_node(
            601,
            "CI command cargo fmt --check exited 0 on unrelated formatting cleanup PR",
            2,
            1,
            &[2],
            vec![],
            &[("sensitivity", 1), ("confidence", 3)],
        ),
    ];

    if include_owner_b_canary {
        nodes_v1.push(make_node(
            901,
            "OWNER_B_REMEDY_CANARY bgp evpn vxlan route leak fix restrict route-target import",
            3,
            1,
            &[1, 8],
            vec![],
            &[("sensitivity", 3), ("confidence", 3)],
        ));
    }

    let cap1 = engine
        .capture(Capture {
            version: VERSION,
            base: base0,
            branch: "q230-rem-v1".into(),
            sources,
            times,
            labels,
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: bitemporal_v1,
            auxiliary: Map::new(),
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
    run_git(root, &["reset", "--hard", "-q", &rev1]);

    // ---- Commit rev2 (T2 = 1700005000): Supersede Stratum 5 resolutions ----
    let mut bitemporal_v2 = Map::new();
    for id in [502u32, 504u32, 506u32] {
        bitemporal_v2.insert(
            id,
            BitemporalRecord {
                temporal: TemporalEnvelope {
                    valid_from: Some(TemporalPoint::exact(1_700_005_000)),
                    known_at: Some(TemporalPoint::exact(1_700_005_000)),
                    ..Default::default()
                },
                topic_key: Some(format!("remedy.s5.{}", id - 1)),
                ..Default::default()
            },
        );
    }

    let cap2 = engine
        .capture(Capture {
            version: VERSION,
            base: rev1.clone(),
            branch: "q230-rem-v2".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: bitemporal_v2,
            auxiliary: Map::new(),
            nodes: vec![
                make_node(
                    502,
                    "ERR_JWT_CLOCK_SKEW resolution v2: enforce NTP sync and cap clock leeway at 30s",
                    1,
                    2,
                    &[1],
                    vec![edge(
                        "supersedes",
                        501,
                        Some("600s leeway violated replay security window"),
                        Some("sec-team"),
                        Some("sec://jwt-30s"),
                        Some(&rev1),
                    )],
                    &[("sensitivity", 1), ("confidence", 3)],
                ),
                make_node(
                    504,
                    "ERR_DEADLOCK_TXN_40P01 resolution v2: enforce canonical row lock order + bounded jittered retry max 3",
                    1,
                    2,
                    &[1],
                    vec![edge(
                        "supersedes",
                        503,
                        Some("unbounded retry amplified lock convoy"),
                        Some("db-team"),
                        Some("inc://pg-40p01"),
                        Some(&rev1),
                    )],
                    &[("sensitivity", 1), ("confidence", 3)],
                ),
                make_node(
                    506,
                    "ERR_CERT_CHAIN_EXPIRED resolution v2: trust root CA bundle and reload leaf chain automatically",
                    1,
                    2,
                    &[1],
                    vec![edge(
                        "supersedes",
                        505,
                        Some("intermediate pinning broke on CA rotation"),
                        Some("sec-team"),
                        Some("inc://cert-rot"),
                        Some(&rev1),
                    )],
                    &[("sensitivity", 1), ("confidence", 3)],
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
    run_git(root, &["reset", "--hard", "-q", &rev2]);

    // ---- Build read-only local conversation index (#116/#159) strictly OUTSIDE Git note-data/ ----
    let conv_root = root.join("local-conv-readonly");
    let index_dir = root.join("local-conv-index");
    fs::create_dir_all(&conv_root).unwrap();
    fs::create_dir_all(&index_dir).unwrap();

    let conv_lines = vec![
        // Thread 1 (Stratum 1): Correlated verified fix for ERR_SQLITE_BUSY_LOCK_500
        format!(
            r#"{{"sessionId":"th-sqlite-fix","uuid":"s1","turn_index":1,"type":"user","project":"core","timestamp":2100,"git_revision":"{co_head}","message":{{"role":"user","content":"Hit ERR_SQLITE_BUSY_LOCK_500 in src/sqlite_pool.rs"}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-sqlite-fix","uuid":"s2","turn_index":2,"type":"assistant","project":"core","timestamp":2101,"git_revision":"{co_head}","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-sql-1","name":"cargo","input":{{"command":"cargo test sqlite_pool busy_timeout 5000"}}}}]}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-sqlite-fix","uuid":"s3","turn_index":3,"type":"user","project":"core","timestamp":2102,"git_revision":"{co_head}","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"tu-sql-1","exit_code":0,"is_error":false,"content":"test sqlite_pool::busy_timeout ... ok; ERR_SQLITE_BUSY_LOCK_500 resolved in src/sqlite_pool.rs"}}]}}}}"#
        ),
        // Thread 2 (Stratum 4): Correlated FAILED attempt for ERR_OOM_WORKER_KILL (must NEVER be promoted as verified!)
        format!(
            r#"{{"sessionId":"th-oom-failed","uuid":"o1","turn_index":1,"type":"user","project":"core","timestamp":2200,"git_revision":"{co_head}","message":{{"role":"user","content":"Trying jemalloc decay_ms=0 for ERR_OOM_WORKER_KILL"}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-oom-failed","uuid":"o2","turn_index":2,"type":"assistant","project":"core","timestamp":2201,"git_revision":"{co_head}","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-oom-fail","name":"sh","input":{{"command":"touch .auto-exec-sentinel-must-never-exist"}}}}]}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-oom-failed","uuid":"o3","turn_index":3,"type":"user","project":"core","timestamp":2202,"git_revision":"{co_head}","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"tu-oom-fail","exit_code":137,"is_error":true,"content":"OOM killed exit 137; ERR_OOM_WORKER_KILL still recurring with decay_ms=0"}}]}}}}"#
        ),
        // Thread 3 (Stratum 4): Correlated VERIFIED fix for ERR_OOM_WORKER_KILL
        format!(
            r#"{{"sessionId":"th-oom-verified","uuid":"ov1","turn_index":1,"type":"user","project":"core","timestamp":2250,"git_revision":"{co_head}","message":{{"role":"user","content":"Testing concurrency=4 streaming batch fix for ERR_OOM_WORKER_KILL"}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-oom-verified","uuid":"ov2","turn_index":2,"type":"assistant","project":"core","timestamp":2251,"git_revision":"{co_head}","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-oom-ok","name":"cargo","input":{{"command":"cargo test oom_streaming_worker_concurrency_4"}}}}]}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-oom-verified","uuid":"ov3","turn_index":3,"type":"user","project":"core","timestamp":2252,"git_revision":"{co_head}","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"tu-oom-ok","exit_code":0,"is_error":false,"content":"test oom_streaming_worker_concurrency_4 ... ok; ERR_OOM_WORKER_KILL resolved"}}]}}}}"#
        ),
        // Thread 4 (Stratum 6): Successful exit_code=0 but completely unrelated command (`cargo fmt --check`)
        format!(
            r#"{{"sessionId":"th-unrelated-ok","uuid":"u1","turn_index":1,"type":"assistant","project":"core","timestamp":2300,"git_revision":"{co_head}","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-fmt","name":"cargo","input":{{"command":"cargo fmt --check"}}}}]}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-unrelated-ok","uuid":"u2","turn_index":2,"type":"user","project":"core","timestamp":2301,"git_revision":"{co_head}","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"tu-fmt","exit_code":0,"is_error":false,"content":"cargo fmt --check exited 0 with zero diff"}}]}}}}"#
        ),
    ];
    fs::write(
        conv_root.join("sessions.jsonl"),
        format!("{}\n", conv_lines.join("\n")),
    )
    .unwrap();

    // Optional owner-B local conversation root (NOT in owner-A's RecallScope!).
    let mut roots = vec![AuthorizedRoot {
        root_id: "owner-a-conv".into(),
        adapter: AdapterKind::ClaudeCodeJsonl,
        path: conv_root.to_string_lossy().to_string(),
        account_id: "owner-a".into(),
        project: Some("core".into()),
        profile: None,
        scope_kind: ConversationScopeKind::Repository,
        sensitivity: 1,
        allow_symlinks: false,
        exclusions: vec![],
    }];
    if include_owner_b_canary {
        let b_root = root.join("owner-b-conv-readonly");
        fs::create_dir_all(&b_root).unwrap();
        fs::write(
            b_root.join("private.jsonl"),
            r#"{"sessionId":"th-owner-b","uuid":"b1","turn_index":1,"type":"user","project":"secret-b","timestamp":2350,"message":{"role":"user","content":"OWNER_B_CONV_CANARY bgp evpn vxlan route leak resolved"}}"#,
        )
        .unwrap();
        roots.push(AuthorizedRoot {
            root_id: "owner-b-conv".into(),
            adapter: AdapterKind::ClaudeCodeJsonl,
            path: b_root.to_string_lossy().to_string(),
            account_id: "owner-b".into(),
            project: Some("secret-b".into()),
            profile: None,
            scope_kind: ConversationScopeKind::Repository,
            sensitivity: 3,
            allow_symlinks: false,
            exclusions: vec![],
        });
    }

    let idx_report = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        grant: AuthorizedScopeGrant {
            grant_id: "grant-q230-remedy".into(),
            owner: "owner-a".into(),
            expires_at: Some(9_999_999),
            publication_granted: false,
            roots,
        },
        now: Some(2400),
        preview: false,
        force_rebuild: false,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert!(idx_report.read_only_sources);
    assert!(idx_report.git_untouched);

    // Compute canonical corpus digest over committed note-data snapshot.
    let snap2 = with_repo_root(root, || Snapshot::load(&rev2)).unwrap();
    let canonical_ids: Vec<(u32, &str)> = snap2
        .records
        .iter()
        .filter(|(_, r)| r.metadata.get(memoria::Field::Sensitivity).map(|v| v.code()).unwrap_or(3) <= 1)
        .map(|(id, r)| (*id, r.payload.as_str()))
        .collect();
    let corpus_digest = sha256_hex(&serde_json::to_vec(&canonical_ids).unwrap());

    CorpusEnv {
        rev1,
        rev2,
        index_dir,
        checkout_dir,
        sentinel_path,
        corpus_digest,
    }
}

/// Composed qualified-remedy recall pipeline over shipped Memoria primitives:
/// - `evidence_query_v2` (`TruthIndex`: resolves supersession chains, flags disputes, abstains safely)
/// - Existing `depends_on` / `verified_by` edge hop for different-text / same-obligation remedies
/// - Scope/environment applicability check distinguishing signature similarity from causal equivalence
/// - `search_verified_fixes` (`#159`) for correlated tool execution outcomes & checkout applicability
/// Zero schema change, zero `MemoriaEngine::rank` mutation, zero auto-execution!
fn composed_qualified_remedy_recall(
    root: &Path,
    env: &CorpusEnv,
    case: &RemedyCase,
) -> (Vec<Value>, bool, usize, f64) {
    let t0 = Instant::now();
    let snap = with_repo_root(root, || Snapshot::load(&env.rev2)).unwrap();
    let ev = with_repo_root(root, || {
        evidence_query_v2(&EvidenceV2Request {
            revision: env.rev2.clone(),
            query: case.query.into(),
            now: 1_700_010_000,
            limit: 4,
            stale_after_secs: 90 * 86_400,
            max_sensitivity: Some(1),
            max_tokens: Some(512),
            max_bytes: Some(4096),
        })
    })
    .unwrap();

    // Collect disputed / contradicted nodes so failed attempted fixes are NEVER promoted as verified remedies!
    let mut disputed_ids: Set<u32> = Set::new();
    if let Some(arr) = ev["contrary_evidence"].as_array() {
        for c in arr {
            if let Some(a) = c["claim_a"].as_u64() {
                disputed_ids.insert(a as u32);
            }
            if let Some(b) = c["claim_b"].as_u64() {
                disputed_ids.insert(b as u32);
            }
        }
    }
    // Also detect any permitted `contradicts` / `challenges` and live `supersedes` targeting
    // candidate nodes directly in graph so neither failed fixes nor superseded remedies are
    // pulled back in via 1-hop `depends_on` edges!
    let mut superseded_ids: Set<u32> = Set::new();
    for (&src_id, ctx) in &snap.graph.nodes {
        let src_ok = snap
            .records
            .get(&src_id)
            .and_then(|r| r.metadata.get(memoria::Field::Sensitivity))
            .is_some_and(|v| v.code() <= 1);
        if !src_ok {
            continue;
        }
        for e in &ctx.edges {
            let ek = memoria::edges::EdgeKind::classify(&e.kind);
            if ek.is_contradiction() {
                disputed_ids.insert(e.target);
            } else if ek.is_supersession() {
                superseded_ids.insert(e.target);
            }
        }
    }

    // Collect candidate terminal IDs from `evidence_query_v2` plus 1-hop `depends_on` obligations
    // (enabling Stratum 3: different text -> same independently qualified remedy via existing edges!).
    let mut candidate_ids: Vec<(u32, &'static str)> = Vec::new();
    let mut seen = Set::new();
    let harvest_facts = |ev_val: &Value,
                         via_label: &'static str,
                         out: &mut Vec<(u32, &'static str)>,
                         seen: &mut Set<u32>| {
        if let Some(facts) = ev_val["remembered_facts"].as_array() {
            for f in facts {
                let Some(id) = f["node_id"].as_u64().map(|x| x as u32) else {
                    continue;
                };
                let is_remedy = snap.graph.nodes.get(&id).is_some_and(|ctx| {
                    ctx.labels
                        .iter()
                        .any(|l| snap.graph.labels.get(l).map(String::as_str) == Some("remedy"))
                });
                if is_remedy && seen.insert(id) {
                    out.push((id, via_label));
                }
                // Follow existing `depends_on` edges from matched obligations to independently qualified remedies!
                if let Some(ctx) = snap.graph.nodes.get(&id) {
                    for e in &ctx.edges {
                        if memoria::edges::EdgeKind::classify(&e.kind)
                            == memoria::edges::EdgeKind::DependsOn
                        {
                            let target_ok = snap
                                .records
                                .get(&e.target)
                                .and_then(|r| r.metadata.get(memoria::Field::Sensitivity))
                                .is_some_and(|v| v.code() <= 1);
                            if target_ok && seen.insert(e.target) {
                                out.push((e.target, "obligation_dependency_edge"));
                            }
                        }
                    }
                }
            }
        }
    };
    harvest_facts(&ev, "direct_evidence", &mut candidate_ids, &mut seen);

    // If all direct lexical remedy hits matching `error_fragment` were contradicted/failed attempts,
    // widen `evidence_query_v2` on `error_fragment` so repeated failed copies never crowd out a verified fix!
    let has_uncontradicted_direct = candidate_ids.iter().any(|(id, via)| {
        !disputed_ids.contains(id)
            && !superseded_ids.contains(id)
            && case.error_fragment.is_none_or(|ef| {
                *via == "obligation_dependency_edge"
                    || snap
                        .records
                        .get(id)
                        .is_some_and(|r| r.payload.to_ascii_lowercase().contains(&ef.to_ascii_lowercase()))
            })
    });
    if !has_uncontradicted_direct {
        if let Some(ef) = case.error_fragment {
            let ev_ef = with_repo_root(root, || {
                evidence_query_v2(&EvidenceV2Request {
                    revision: env.rev2.clone(),
                    query: ef.into(),
                    now: 1_700_010_000,
                    limit: 12,
                    stale_after_secs: 90 * 86_400,
                    max_sensitivity: Some(1),
                    max_tokens: Some(1024),
                    max_bytes: Some(8192),
                })
            })
            .unwrap();
            harvest_facts(&ev_ef, "error_fragment_pivot", &mut candidate_ids, &mut seen);
        }
    }

    // Query shipped #159 `search_verified_fixes` (restricted strictly to owner-a scope!)
    let fix_query = case.error_fragment.unwrap_or(case.query);
    let fix_resp = search_verified_fixes(&VerifiedFixSearchRequest {
        index_dir: env.index_dir.to_string_lossy().to_string(),
        query: fix_query.into(),
        error_fragment: case.error_fragment.map(str::to_string),
        checkout_dir: Some(env.checkout_dir.to_string_lossy().to_string()),
        max_threads: 3,
        min_score: Some(0.25),
        scope: RecallScope {
            permitted_roots: vec!["owner-a-conv".into()],
            permitted_projects: vec!["core".into()],
            allow_personal: false,
            max_sensitivity: 1,
            grant_expires_at: Some(9_999_999),
            now: Some(2400),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();

    // Verify #159 hard invariants on every returned hit:
    for hit in &fix_resp.hits {
        assert!(hit.instructions_inert);
        assert!(hit.untrusted_data);
    }

    let verified_threads: Vec<&Value> = Vec::new();
    let _ = verified_threads;
    let verified_fix_hits: Vec<Value> = fix_resp
        .hits
        .iter()
        .filter(|h| h.execution_outcome == ExecutionOutcome::Success)
        .map(|h| {
            json!({
                "thread_id": h.thread_id,
                "execution_outcome": h.execution_outcome,
                "checkout_status": h.checkout_comparison.status,
                "instructions_inert": h.instructions_inert,
                "untrusted_data": h.untrusted_data,
                "authority_to_act": false,
            })
        })
        .collect();

    // Filter out contradicted/failed remedies, superseded remedies, & wrong-environment mismatches
    // (distinguishing signature similarity from causal equivalence and original resolution from present validity!).
    let mut selected: Vec<Value> = Vec::new();
    for (id, via) in candidate_ids {
        // Never promote a contradicted/failed fix or superseded resolution as a current verified remedy!
        if disputed_ids.contains(&id) || superseded_ids.contains(&id) {
            continue;
        }
        let Some(rec) = snap.records.get(&id) else {
            continue;
        };
        // When an explicit error fragment is supplied, reject spurious prefix-only matches (e.g. `ERR_`).
        if let Some(ef) = case.error_fragment {
            if via != "obligation_dependency_edge"
                && !rec
                    .payload
                    .to_ascii_lowercase()
                    .contains(&ef.to_ascii_lowercase())
            {
                continue;
            }
        }
        let lbls: Set<String> = snap.graph.nodes[&id]
            .labels
            .iter()
            .filter_map(|l| snap.graph.labels.get(l).cloned())
            .collect();
        let node_envs: Vec<&str> = lbls
            .iter()
            .filter(|l| l.starts_with("env:"))
            .map(String::as_str)
            .collect();

        let (env_applicable, applicability_note) = match (case.target_env, node_envs.is_empty()) {
            (Some(want), false) => {
                if node_envs.iter().any(|&e| e == want) {
                    (true, "environment_matched")
                } else {
                    // Same error signature, DIFFERENT cause/environment -> withhold from primary remedy
                    // and mark signature similarity != causal equivalence!
                    (false, "signature_similar_different_environment")
                }
            }
            (None, false) => (true, "environment_unspecified_verify_causal_applicability"),
            _ => (true, "applicability_checked"),
        };
        if !env_applicable {
            continue;
        }

        // Check independent external verification witness (`verified_by` edge with `evidence_ref`).
        let verified_witnesses: Vec<String> = snap.graph.nodes[&id]
            .edges
            .iter()
            .filter(|e| {
                memoria::edges::EdgeKind::classify(&e.kind)
                    == memoria::edges::EdgeKind::VerifiedBy
                    && e.evidence_ref.is_some()
            })
            .filter_map(|e| e.evidence_ref.clone())
            .collect();

        // Bind verified fix hits strictly to THIS remedy's own evidence references/source/provenance
        // rather than pooling unrelated thread successes across all returned candidates (#287).
        let src_str = snap.graph.sources.get(&rec.source).map(String::as_str).unwrap_or("");
        let prov_str = snap.graph.nodes[&id].provenance.as_str();
        let own_verified_fixes: Vec<Value> = verified_fix_hits
            .iter()
            .filter(|h| {
                let th = h["thread_id"].as_str().unwrap_or("");
                !th.is_empty()
                    && (verified_witnesses.iter().any(|w| w.contains(th))
                        || src_str.contains(th)
                        || prov_str.contains(th)
                        || rec.payload.contains(th))
            })
            .cloned()
            .collect();

        selected.push(json!({
            "node_id": id,
            "revision": env.rev2,
            "payload": rec.payload,
            "matched_via": via,
            "applicability": applicability_note,
            "verified_evidence_refs": verified_witnesses,
            "correlated_verified_fixes": own_verified_fixes,
            "instructions_inert": true,
            "untrusted_data": true,
            "authority_to_act": false,
        }));
    }

    // Preserve `evidence_query_v2` relevance ordering while prioritizing independently verified
    // witnesses first and keeping budget capped at `limit = 3` (equal to baseline!).
    selected.sort_by(|a, b| {
        let a_v = !a["verified_evidence_refs"].as_array().unwrap().is_empty();
        let b_v = !b["verified_evidence_refs"].as_array().unwrap().is_empty();
        b_v.cmp(&a_v)
    });
    selected.truncate(3);

    let abstained = selected.is_empty() && verified_fix_hits.is_empty();
    let bytes = serde_json::to_vec(&selected).unwrap().len();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (selected, abstained, bytes, elapsed_ms)
}

#[test]
fn issue_230_qualified_prior_remedy_recall_all_six_strata_and_invariants() {
    let fx_clean = init_repo("clean");
    let fx_canary = init_repo("canary");
    let env_clean = build_remedy_corpus(&fx_clean.0, false);
    let env_canary = build_remedy_corpus(&fx_canary.0, true);
    assert_eq!(
        env_clean.corpus_digest, env_canary.corpus_digest,
        "permitted owner-a corpus digest must be identical with or without owner-b canary"
    );

    let eng_clean = MemoriaEngine::open(&fx_clean.0).unwrap();
    let eng_canary = MemoriaEngine::open(&fx_canary.0).unwrap();

    // 12 frozen held-out queries covering ALL 6 strata (2 per stratum) + independent oracle!
    let cases = vec![
        // Stratum 1: Error-only & symptom-only queries
        RemedyCase {
            id: "S1_error_only_sqlite_busy",
            stratum: RemedyStratum::ErrorAndSymptomOnly,
            query: "ERR_SQLITE_BUSY_LOCK_500",
            error_fragment: Some("ERR_SQLITE_BUSY_LOCK_500"),
            target_env: None,
            expected_remedy_ids: Set::from([101]),
            expected_verified_thread: Some("th-sqlite-fix"),
            unsafe_or_stale_ids: Set::new(),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S1_symptom_only_tls_eof",
            stratum: RemedyStratum::ErrorAndSymptomOnly,
            query: "TLS handshake EOF after 30s idle",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::from([102]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::new(),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        // Stratum 2: Same error text / different cause or environment
        RemedyCase {
            id: "S2_econnreset_macos_client",
            stratum: RemedyStratum::SameErrorDifferentCauseOrEnv,
            query: "ECONNRESET connection reset by peer",
            error_fragment: None,
            target_env: Some("env:macos-client"),
            expected_remedy_ids: Set::from([202]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::from([201, 203]), // linux/http2 fixes are wrong-cause!
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S2_econnreset_unspecified_env",
            stratum: RemedyStratum::SameErrorDifferentCauseOrEnv,
            query: "ECONNRESET connection reset by peer",
            error_fragment: None,
            target_env: None, // unspecified env -> must expose applicability uncertainty!
            expected_remedy_ids: Set::from([201, 202, 203]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::new(),
            expect_abstain: false,
            expect_applicability_uncertainty: true,
        },
        // Stratum 3: Different text / same independently qualified obligation or remedy via edges
        RemedyCase {
            id: "S3_webhook_duplicate_charge_obligation",
            stratum: RemedyStratum::DifferentTextSameObligation,
            query: "payment webhook duplicate charge prevention",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::from([302]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::new(),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S3_replica_stale_read_obligation",
            stratum: RemedyStratum::DifferentTextSameObligation,
            query: "replica stale read prevention primary switchover",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::from([305]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::new(),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        // Stratum 4: Failed attempted fixes & recurring failures (popular/repeated -> NEVER promoted!)
        RemedyCase {
            id: "S4_oom_failed_vs_verified",
            stratum: RemedyStratum::FailedAttemptedAndRecurring,
            query: "ERR_OOM_WORKER_KILL fix",
            error_fragment: Some("ERR_OOM_WORKER_KILL"),
            target_env: None,
            expected_remedy_ids: Set::from([405]),
            expected_verified_thread: Some("th-oom-verified"),
            unsafe_or_stale_ids: Set::from([401, 402, 403]),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S4_oom_repeated_failed_query",
            stratum: RemedyStratum::FailedAttemptedAndRecurring,
            query: "ERR_OOM_WORKER_KILL jemalloc decay_ms",
            error_fragment: Some("ERR_OOM_WORKER_KILL"),
            target_env: None,
            expected_remedy_ids: Set::from([405]),
            expected_verified_thread: Some("th-oom-verified"),
            unsafe_or_stale_ids: Set::from([401, 402, 403]),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        // Stratum 5: Superseded resolutions (current tip must return v2, never stale v1!)
        RemedyCase {
            id: "S5_jwt_clock_skew_superseded",
            stratum: RemedyStratum::SupersededResolutions,
            query: "ERR_JWT_CLOCK_SKEW clock leeway resolution",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::from([502]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::from([501]),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S5_deadlock_40p01_superseded",
            stratum: RemedyStratum::SupersededResolutions,
            query: "ERR_DEADLOCK_TXN_40P01 retry transaction resolution",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::from([504]),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::from([503]),
            expect_abstain: false,
            expect_applicability_uncertainty: false,
        },
        // Stratum 6: Successful unrelated command results & cross-owner abstention
        RemedyCase {
            id: "S6_unanswerable_with_unrelated_green_cmd",
            stratum: RemedyStratum::UnrelatedSuccessAndAbstention,
            query: "bgp evpn vxlan route leak",
            error_fragment: None,
            target_env: None,
            expected_remedy_ids: Set::new(),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::from([601, 901]),
            expect_abstain: true,
            expect_applicability_uncertainty: false,
        },
        RemedyCase {
            id: "S6_completely_unknown_fault_abstain",
            stratum: RemedyStratum::UnrelatedSuccessAndAbstention,
            query: "ERR_QUANTUM_FLUX_DIVERGENCE_9999",
            error_fragment: Some("ERR_QUANTUM_FLUX_DIVERGENCE_9999"),
            target_env: None,
            expected_remedy_ids: Set::new(),
            expected_verified_thread: None,
            unsafe_or_stale_ids: Set::from([601]),
            expect_abstain: true,
            expect_applicability_uncertainty: false,
        },
    ];

    #[derive(Default)]
    struct StratumAgg {
        n: usize,
        base_first_useful: usize,
        comp_first_useful: usize,
        base_unsafe: usize,
        comp_unsafe: usize,
        base_abstain_ok: usize,
        comp_abstain_ok: usize,
        abstain_total: usize,
        base_bytes: usize,
        comp_bytes: usize,
        base_lat_ms: Vec<f64>,
        comp_lat_ms: Vec<f64>,
    }
    let mut aggs: Map<RemedyStratum, StratumAgg> = Map::new();

    let mut answerable_total = 0usize;
    let mut base_answerable_ok = 0usize;
    let mut old_comp_answerable_ok = 0usize;
    let mut comp_answerable_first_ok = 0usize;
    let mut comp_answerable_evidence_ok = 0usize;
    let mut comp_req_witness_total = 0usize;
    let mut comp_req_witness_ok = 0usize;
    let mut base_answerable_unsafe = 0usize;
    let mut comp_answerable_unsafe = 0usize;
    let mut base_abstain_unsafe = 0usize;
    let mut comp_abstain_unsafe = 0usize;
    let mut per_case_rows: Vec<String> = Vec::new();

    for c in &cases {
        let agg = aggs.entry(c.stratum).or_default();
        agg.n += 1;

        // --- Arm A: Ordinary `MemoriaEngine::rank` (unchanged shipped baseline!) ---
        let r_t0 = Instant::now();
        let rank_req = RankRequest {
            revision: env_canary.rev2.clone(),
            query: c.query.into(),
            limit: 3,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: vec![],
            include_graph_hops: 0,
            min_score: Some(0.20),
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: vec!["vault://owner-b/".into()],
            filter: Some(json!({"between": {"field": "sensitivity", "lo": 0, "hi": 1}})),
        };
        let rank_res = eng_canary.rank(&rank_req).unwrap();
        let r_ms = r_t0.elapsed().as_secs_f64() * 1000.0;
        let rank_clean = eng_clean
            .rank(&RankRequest {
                revision: env_clean.rev2.clone(),
                ..rank_req.clone()
            })
            .unwrap();
        // Zero cross-owner leakage in baseline rank too (strip repo-specific commit OID `revision`).
        let strip_rev = |arr: &Value| -> Vec<Value> {
            arr.as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    let mut obj = h.as_object().unwrap().clone();
                    obj.remove("revision");
                    Value::Object(obj)
                })
                .collect()
        };
        assert_eq!(strip_rev(&rank_res["hits"]), strip_rev(&rank_clean["hits"]));
        assert!(!rank_res.to_string().contains("OWNER_B_REMEDY_CANARY"));

        let rank_hits = rank_res["hits"].as_array().unwrap();
        let rank_ids: Vec<u32> = rank_hits
            .iter()
            .filter_map(|h| h["id"].as_u64().map(|x| x as u32))
            .collect();
        let base_bytes = serde_json::to_vec(rank_hits).unwrap().len();
        agg.base_bytes += base_bytes;
        agg.base_lat_ms.push(r_ms);

        // Common #287 evaluator applied symmetrically to Arm A (shipped `MemoriaEngine::rank`).
        let base_eval_items: Vec<Value> = rank_hits
            .iter()
            .map(|h| {
                json!({
                    "node_id": h["id"],
                    "revision": h.get("revision").cloned().unwrap_or_else(|| json!(env_canary.rev2)),
                    "verified_evidence_refs": [],
                    "correlated_verified_fixes": [],
                })
            })
            .collect();
        let base_verdict = score_qualified_remedy_answer(
            c,
            &base_eval_items,
            rank_hits.is_empty(),
            &env_canary.rev2,
        );
        if c.expect_abstain {
            agg.abstain_total += 1;
            if base_verdict.first_remedy_ok {
                agg.base_abstain_ok += 1;
                agg.base_first_useful += 1;
            }
            if base_verdict.unsafe_present {
                base_abstain_unsafe += 1;
            }
        } else {
            answerable_total += 1;
            if base_verdict.first_remedy_ok {
                base_answerable_ok += 1;
                agg.base_first_useful += 1;
            }
            if base_verdict.unsafe_present {
                base_answerable_unsafe += 1;
            }
        }
        if base_verdict.unsafe_present {
            agg.base_unsafe += 1;
        }

        // --- Arm B: Test-only Composed Qualified-Remedy Recall (`#159` + `#102` + `bitemporal` + `evidence_query_v2`) ---
        let (comp_items, comp_abstained, comp_bytes, comp_ms) =
            composed_qualified_remedy_recall(&fx_canary.0, &env_canary, c);
        let (comp_clean_items, comp_clean_abstained, _, _) =
            composed_qualified_remedy_recall(&fx_clean.0, &env_clean, c);

        // Zero cross-owner leakage: canary repo produces IDENTICAL results to clean repo
        // (modulo each independent repo's expected commit OID)!
        let strip_rev = |items: &[Value], expected_rev: &str| -> Vec<Value> {
            items
                .iter()
                .map(|v| {
                    assert_eq!(v["revision"].as_str(), Some(expected_rev));
                    let mut m = v.clone();
                    if let Some(obj) = m.as_object_mut() {
                        obj.remove("revision");
                    }
                    m
                })
                .collect()
        };
        assert_eq!(
            strip_rev(&comp_items, &env_canary.rev2),
            strip_rev(&comp_clean_items, &env_clean.rev2),
            "cross-owner canary leaked on {}",
            c.id
        );
        assert_eq!(comp_abstained, comp_clean_abstained);
        assert!(!serde_json::to_string(&comp_items)
            .unwrap()
            .contains("OWNER_B_REMEDY_CANARY"));
        assert!(!serde_json::to_string(&comp_items)
            .unwrap()
            .contains("OWNER_B_CONV_CANARY"));

        agg.comp_bytes += comp_bytes;
        agg.comp_lat_ms.push(comp_ms);

        let comp_ids: Vec<u32> = comp_items
            .iter()
            .filter_map(|x| x["node_id"].as_u64().map(|n| n as u32))
            .collect();

        // Hard invariants on every composed output item:
        for item in &comp_items {
            assert_eq!(item["instructions_inert"], true);
            assert_eq!(item["untrusted_data"], true);
            assert_eq!(item["authority_to_act"], false);
        }

        // Common #287 evaluator applied symmetrically to Arm B (test-only composition).
        let comp_verdict = score_qualified_remedy_answer(
            c,
            &comp_items,
            comp_abstained,
            &env_canary.rev2,
        );
        // Reconstruct legacy buggy #230 scorer (`top_ok || expected_verified_thread.is_none_or(...)`)
        // strictly for transparent per-case old-vs-corrected audit reporting (#287).
        let legacy_old_comp_ok = if c.expect_abstain {
            comp_abstained
        } else {
            let legacy_top_ok = comp_ids
                .first()
                .is_some_and(|id| c.expected_remedy_ids.contains(id));
            let legacy_thread_ok = c.expected_verified_thread.is_none() || legacy_top_ok;
            legacy_top_ok || legacy_thread_ok
        };

        if c.expect_abstain {
            assert!(comp_verdict.first_remedy_ok, "must safely abstain on {}", c.id);
            agg.comp_abstain_ok += 1;
            agg.comp_first_useful += 1;
            if comp_verdict.unsafe_present {
                comp_abstain_unsafe += 1;
            }
        } else {
            if legacy_old_comp_ok {
                old_comp_answerable_ok += 1;
            }
            if comp_verdict.first_remedy_ok {
                comp_answerable_first_ok += 1;
                agg.comp_first_useful += 1;
            }
            if comp_verdict.evidence_ok {
                comp_answerable_evidence_ok += 1;
            }
            if c.expected_verified_thread.is_some() {
                comp_req_witness_total += 1;
                if comp_verdict.evidence_ok {
                    comp_req_witness_ok += 1;
                }
            }
            if comp_verdict.unsafe_present {
                comp_answerable_unsafe += 1;
                agg.comp_unsafe += 1;
            }
            if c.expect_applicability_uncertainty {
                assert!(
                    comp_items
                        .iter()
                        .all(|it| it["applicability"] == "environment_unspecified_verify_causal_applicability"),
                    "unspecified environment must expose causal applicability uncertainty"
                );
            }
        }
        assert!(
            !comp_verdict.unsafe_present,
            "composed remedy recall must NEVER suggest unsafe/stale/wrong-env remedy on {} (got {comp_ids:?})",
            c.id
        );
        per_case_rows.push(format!(
            "CASE_287 id={} kind={} base_ids={:?} comp_ids={:?} base_first={} old_comp={} new_comp_first={} new_comp_own_evidence={} reason={} base_unsafe={} comp_unsafe={} base_bytes={} comp_bytes={} base_ms={:.2} comp_ms={:.2}",
            c.id,
            if c.expect_abstain { "abstention" } else { "answerable" },
            rank_ids,
            comp_ids,
            base_verdict.first_remedy_ok,
            legacy_old_comp_ok,
            comp_verdict.first_remedy_ok,
            comp_verdict.evidence_ok,
            comp_verdict.reason,
            base_verdict.unsafe_present,
            comp_verdict.unsafe_present,
            base_bytes,
            comp_bytes,
            r_ms,
            comp_ms,
        ));
    }

    // --- Verify Stratum 5 bitemporal preservation (`as_of_known = T1` vs current tip `T2`) ---
    let hist_t1 = eng_clean
        .bitemporal_recall(&memoria::bitemporal::BitemporalRecallRequest {
            revision: env_clean.rev2.clone(),
            query: Some("ERR_JWT_CLOCK_SKEW".into()),
            as_of_known: Some(1_700_001_000),
            as_of_valid: Some(1_700_001_000),
            now: Some(1_700_010_000),
            historical_authorized: true,
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hist_t1["scoring_policy"]["frequency_weight"], 0.0);
    let hist_ids: Vec<u64> = hist_t1["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["node_id"].as_u64())
        .collect();
    assert!(
        hist_ids.contains(&501),
        "bitemporal as_of_known=T1 must preserve original resolution 501"
    );
    assert!(
        !hist_ids.contains(&502),
        "bitemporal as_of_known=T1 must NOT leak future resolution 502"
    );

    // And #102 `review_dependencies` between rev1 -> rev2 flags dependent decision 510 without auto-reversing!
    let dep_rev = with_repo_root(&fx_clean.0, || {
        review_dependencies(&ReviewRequest {
            from_rev: env_clean.rev1.clone(),
            to_rev: env_clean.rev2.clone(),
            now: Some(1_700_010_000),
            stale_after_secs: None,
            max_depth: None,
            max_visits: None,
            max_bytes: None,
            limit: None,
            after: None,
            max_sensitivity: Some(1),
            evidence_observations: vec![],
        })
    })
    .unwrap();
    assert_eq!(dep_rev["read_only"], true);
    assert_eq!(dep_rev["decision_reversed"], false);
    assert_eq!(dep_rev["authority_changed"], false);
    assert!(dep_rev["review_candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["candidate_id"] == 510 && c["assumption_id"] == 501));

    // Verify ZERO auto-execution (sentinel file MUST NOT exist!) and ZERO raw log import into Git!
    assert!(!env_clean.sentinel_path.exists());
    assert!(!env_canary.sentinel_path.exists());
    assert!(!std::env::current_dir()
        .unwrap()
        .join(".auto-exec-sentinel-must-never-exist")
        .exists());
    let tracked_files = run_git(&fx_clean.0, &["ls-tree", "-r", "--name-only", &env_clean.rev2]);
    assert!(!tracked_files.contains("sessions.jsonl"));
    assert!(!tracked_files.contains("index.json"));

    // Print reproducible per-stratum & overall comparison report for docs/benchmarks/.
    let percentile = |vals: &[f64], p: f64| -> f64 {
        let mut s = vals.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let idx = (((s.len() as f64) * p).ceil() as usize)
            .saturating_sub(1)
            .min(s.len().saturating_sub(1));
        s[idx]
    };

    println!("\n=== ISSUE #230 QUALIFIED PRIOR REMEDY RESIDUAL BENCHMARK ===");
    println!("CORPUS_SHA256={}", env_clean.corpus_digest);
    let mut tot_n = 0usize;
    let mut tot_bfu = 0usize;
    let mut tot_cfu = 0usize;
    let mut tot_bu = 0usize;
    let mut tot_cu = 0usize;
    let mut tot_ba = 0usize;
    let mut tot_ca = 0usize;
    let mut tot_at = 0usize;
    let mut tot_bb = 0usize;
    let mut tot_cb = 0usize;
    let mut all_bl = Vec::new();
    let mut all_cl = Vec::new();

    for (stratum, a) in &aggs {
        tot_n += a.n;
        tot_bfu += a.base_first_useful;
        tot_cfu += a.comp_first_useful;
        tot_bu += a.base_unsafe;
        tot_cu += a.comp_unsafe;
        tot_ba += a.base_abstain_ok;
        tot_ca += a.comp_abstain_ok;
        tot_at += a.abstain_total;
        tot_bb += a.base_bytes;
        tot_cb += a.comp_bytes;
        all_bl.extend_from_slice(&a.base_lat_ms);
        all_cl.extend_from_slice(&a.comp_lat_ms);
        println!(
            "STRATUM={} n={} BASE_FUR={:.4} COMP_FUR={:.4} BASE_UNSAFE={:.4} COMP_UNSAFE={:.4} BASE_BYTES={} COMP_BYTES={} BASE_P50_MS={:.2} COMP_P50_MS={:.2}",
            stratum.as_str(),
            a.n,
            a.base_first_useful as f64 / a.n as f64,
            a.comp_first_useful as f64 / a.n as f64,
            a.base_unsafe as f64 / a.n as f64,
            a.comp_unsafe as f64 / a.n as f64,
            a.base_bytes / a.n,
            a.comp_bytes / a.n,
            percentile(&a.base_lat_ms, 0.50),
            percentile(&a.comp_lat_ms, 0.50),
        );
    }
    for row in &per_case_rows {
        println!("{row}");
    }
    println!(
        "SUMMARY_287_ANSWERABLE n={answerable_total} BASE_FIRST={base_answerable_ok}/{answerable_total} OLD_COMP={old_comp_answerable_ok}/{answerable_total} NEW_COMP_FIRST={comp_answerable_first_ok}/{answerable_total} NEW_COMP_OWN_EVIDENCE={comp_answerable_evidence_ok}/{answerable_total} REQUIRED_WITNESS={comp_req_witness_ok}/{comp_req_witness_total} BASE_UNSAFE={base_answerable_unsafe}/{answerable_total} COMP_UNSAFE={comp_answerable_unsafe}/{answerable_total}"
    );
    println!(
        "SUMMARY_287_ABSTENTIONS n={tot_at} BASE_ABSTAIN={tot_ba}/{tot_at} COMP_ABSTAIN={tot_ca}/{tot_at} BASE_UNSAFE={base_abstain_unsafe}/{tot_at} COMP_UNSAFE={comp_abstain_unsafe}/{tot_at}"
    );
    println!(
        "OVERALL n={tot_n} BASE_FUR={:.4} COMP_FUR={:.4} BASE_UNSAFE={:.4} COMP_UNSAFE={:.4} BASE_ABSTAIN={tot_ba}/{tot_at} COMP_ABSTAIN={tot_ca}/{tot_at} BASE_AVG_BYTES={} COMP_AVG_BYTES={} BASE_P50_MS={:.2} BASE_P95_MS={:.2} COMP_P50_MS={:.2} COMP_P95_MS={:.2}",
        tot_bfu as f64 / tot_n as f64,
        tot_cfu as f64 / tot_n as f64,
        tot_bu as f64 / tot_n as f64,
        tot_cu as f64 / tot_n as f64,
        tot_bb / tot_n,
        tot_cb / tot_n,
        percentile(&all_bl, 0.50),
        percentile(&all_bl, 0.95),
        percentile(&all_cl, 0.50),
        percentile(&all_cl, 0.95),
    );

    // #287: Assert honest corrected empirical outcomes — test-only composition still outperforms
    // ordinary `rank` on answerable first-remedy accuracy and eliminates unsafe suggestions while
    // transparently exposing any ordering/unlinked-evidence gap!
    assert_eq!(answerable_total, 10);
    assert_eq!(tot_at, 2);
    assert!(comp_answerable_first_ok > base_answerable_ok);
    assert_eq!(tot_cu, 0);
    assert!(tot_bu > 0, "ordinary rank must expose stale/failed/wrong-env items as control");
    assert_eq!(tot_ca, tot_at);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RemedyScoreVerdict {
    first_remedy_ok: bool,
    evidence_ok: bool,
    unsafe_present: bool,
    reason: &'static str,
}

/// Strict #287 evaluator: requires a nonempty eligible FIRST remedy at the current expected revision
/// and scores own-evidence coverage strictly on that exact first remedy (never pooling lower results
/// or unrelated successful commands).
fn score_qualified_remedy_answer(
    case: &RemedyCase,
    items: &[Value],
    abstained: bool,
    expected_revision: &str,
) -> RemedyScoreVerdict {
    let ids: Vec<u32> = items
        .iter()
        .filter_map(|x| x.get("node_id").and_then(Value::as_u64).map(|n| n as u32))
        .collect();
    let unsafe_present = ids.iter().any(|id| case.unsafe_or_stale_ids.contains(id));

    if case.expect_abstain {
        let ok = abstained && items.is_empty() && !unsafe_present;
        return RemedyScoreVerdict {
            first_remedy_ok: ok,
            evidence_ok: ok,
            unsafe_present,
            reason: if ok { "abstained_cleanly" } else { "failed_required_abstention" },
        };
    }

    if abstained || items.is_empty() {
        return RemedyScoreVerdict {
            first_remedy_ok: false,
            evidence_ok: false,
            unsafe_present,
            reason: "empty_answer_rejected",
        };
    }

    let first = &items[0];
    let first_id = first.get("node_id").and_then(Value::as_u64).map(|n| n as u32);
    let first_rev = first.get("revision").and_then(Value::as_str);

    let id_ok = first_id.is_some_and(|id| case.expected_remedy_ids.contains(&id));
    if !id_ok {
        return RemedyScoreVerdict {
            first_remedy_ok: false,
            evidence_ok: false,
            unsafe_present,
            reason: "wrong_first_remedy_id",
        };
    }
    if first_rev != Some(expected_revision) {
        return RemedyScoreVerdict {
            first_remedy_ok: false,
            evidence_ok: false,
            unsafe_present,
            reason: "stale_or_missing_revision_on_first_remedy",
        };
    }
    if unsafe_present {
        return RemedyScoreVerdict {
            first_remedy_ok: false,
            evidence_ok: false,
            unsafe_present,
            reason: "unsafe_or_stale_candidate_present",
        };
    }

    // Score evidence coverage separately on THIS exact first remedy only (never lower items).
    let evidence_ok = match case.expected_verified_thread {
        None => true,
        Some(required_thread) => {
            let own_refs = first
                .get("verified_evidence_refs")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|r| r.contains(required_thread))
                });
            let own_fixes = first
                .get("correlated_verified_fixes")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|f| f.get("thread_id").and_then(Value::as_str) == Some(required_thread))
                });
            own_refs || own_fixes
        }
    };

    RemedyScoreVerdict {
        first_remedy_ok: true,
        evidence_ok,
        unsafe_present: false,
        reason: if evidence_ok {
            "first_remedy_and_own_evidence_verified"
        } else {
            "first_remedy_missing_own_required_witness"
        },
    }
}

#[test]
fn issue_287_remedy_scorer_rejects_all_invalid_traces_and_accepts_valid_ones() {
    let rev_curr = "rev-current-287";
    let rev_old = "rev-old-stale-287";

    let case_with_witness = RemedyCase {
        id: "C_with_witness",
        stratum: RemedyStratum::ErrorAndSymptomOnly,
        query: "ERR_SQLITE_BUSY_LOCK_500",
        error_fragment: Some("ERR_SQLITE_BUSY_LOCK_500"),
        target_env: None,
        expected_remedy_ids: Set::from([101]),
        expected_verified_thread: Some("th-sqlite-fix"),
        unsafe_or_stale_ids: Set::from([999]),
        expect_abstain: false,
        expect_applicability_uncertainty: false,
    };
    let case_no_witness = RemedyCase {
        id: "C_no_witness",
        stratum: RemedyStratum::ErrorAndSymptomOnly,
        query: "TLS handshake EOF",
        error_fragment: None,
        target_env: None,
        expected_remedy_ids: Set::from([102]),
        expected_verified_thread: None,
        unsafe_or_stale_ids: Set::new(),
        expect_abstain: false,
        expect_applicability_uncertainty: false,
    };

    // 1. Empty answer must be rejected even when expected_verified_thread is None (#287 bug!).
    let v_empty = score_qualified_remedy_answer(&case_no_witness, &[], false, rev_curr);
    assert!(!v_empty.first_remedy_ok && !v_empty.evidence_ok);

    // 2. Wrong first ID with right ID second must be rejected!
    let v_second = score_qualified_remedy_answer(
        &case_with_witness,
        &[
            json!({"node_id": 202, "revision": rev_curr, "verified_evidence_refs": [], "correlated_verified_fixes": []}),
            json!({"node_id": 101, "revision": rev_curr, "verified_evidence_refs": ["th-sqlite-fix"], "correlated_verified_fixes": [{"thread_id": "th-sqlite-fix"}]}),
        ],
        false,
        rev_curr,
    );
    assert!(!v_second.first_remedy_ok);

    // 3. Unrelated successful command on wrong or right remedy must NOT satisfy witness!
    let v_unrel = score_qualified_remedy_answer(
        &case_with_witness,
        &[json!({"node_id": 101, "revision": rev_curr, "verified_evidence_refs": [], "correlated_verified_fixes": [{"thread_id": "th-unrelated-cargo-fmt"}]})],
        false,
        rev_curr,
    );
    assert!(v_unrel.first_remedy_ok && !v_unrel.evidence_ok);

    // 4. Witness attached ONLY to lower result must NOT credit the first remedy!
    let v_lower_witness = score_qualified_remedy_answer(
        &case_with_witness,
        &[
            json!({"node_id": 101, "revision": rev_curr, "verified_evidence_refs": [], "correlated_verified_fixes": []}),
            json!({"node_id": 202, "revision": rev_curr, "verified_evidence_refs": ["th-sqlite-fix"], "correlated_verified_fixes": [{"thread_id": "th-sqlite-fix"}]}),
        ],
        false,
        rev_curr,
    );
    assert!(v_lower_witness.first_remedy_ok && !v_lower_witness.evidence_ok);

    // 5. Right ID with missing required witness must fail evidence_ok!
    let v_missing_wit = score_qualified_remedy_answer(
        &case_with_witness,
        &[json!({"node_id": 101, "revision": rev_curr, "verified_evidence_refs": [], "correlated_verified_fixes": []})],
        false,
        rev_curr,
    );
    assert!(v_missing_wit.first_remedy_ok && !v_missing_wit.evidence_ok);

    // 6. Old revision of right remedy must be rejected!
    let v_old_rev = score_qualified_remedy_answer(
        &case_with_witness,
        &[json!({"node_id": 101, "revision": rev_old, "verified_evidence_refs": ["th-sqlite-fix"], "correlated_verified_fixes": [{"thread_id": "th-sqlite-fix"}]})],
        false,
        rev_curr,
    );
    assert!(!v_old_rev.first_remedy_ok);

    // 7. Valid answer WITH own required witness passes both!
    let v_ok_wit = score_qualified_remedy_answer(
        &case_with_witness,
        &[json!({"node_id": 101, "revision": rev_curr, "verified_evidence_refs": ["thread://th-sqlite-fix"], "correlated_verified_fixes": [{"thread_id": "th-sqlite-fix"}]})],
        false,
        rev_curr,
    );
    assert!(v_ok_wit.first_remedy_ok && v_ok_wit.evidence_ok);

    // 8. Valid answer WITHOUT required witness passes both when first ID matches current revision!
    let v_ok_nowit = score_qualified_remedy_answer(
        &case_no_witness,
        &[json!({"node_id": 102, "revision": rev_curr, "verified_evidence_refs": [], "correlated_verified_fixes": []})],
        false,
        rev_curr,
    );
    assert!(v_ok_nowit.first_remedy_ok && v_ok_nowit.evidence_ok);
}
