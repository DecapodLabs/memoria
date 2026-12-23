//! Comprehensive #110 known-answer verification suite for bitemporal recall,
//! scoped exceptions, negative applicability, expired conditions, independent
//! evidence dimensions, contradiction visibility under tight budgets, withdrawn
//! guidance suppression across recall/index/summary/export, authorized historical
//! queries with retention/redaction, and explicit dependencies vs citations/inferred
//! relationships across both hot and archive tiers.

use memoria_core::{
    archive::DEFAULT_PARTITION_WINDOW_SECS,
    bitemporal::{
        ApplicabilityScope, BitemporalRecallRequest, BitemporalRecord, EvidenceDimensions,
        GuidanceStatus, ScopeKind, TemporalEnvelope, TemporalPoint, TimePrecision,
    },
    engine::MemoriaEngine,
    lineage::LineageRequest,
    retrieval::{evidence_query_v2, resurface_context, EvidenceV2Request, RankRequest, ResurfaceContextRequest, SemanticMode},
    review::ReviewRequest,
    store::{with_repo_root, Capture, Context, Edge, Input, Snapshot},
    Datagram, VERSION,
};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn temp_repo(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-bitemporal-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Bitemporal Verifier"]);
    run(&["config", "user.email", "bitemporal@test.local"]);
    fs::write(dir.join("README.md"), "bitemporal known-answer fixture\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "initial"]);
    dir
}

fn git_in(dir: &Path, args: &[&str]) -> String {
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
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn md(importance: u8, confidence: u8, sensitivity: u8, node_kind: u8) -> Map<String, u8> {
    let mut m = Map::new();
    m.insert("importance".into(), importance);
    m.insert("confidence".into(), confidence);
    m.insert("sensitivity".into(), sensitivity);
    m.insert("node_kind".into(), node_kind);
    m
}

fn node_input(
    id: u32,
    payload: &str,
    sensitivity: u8,
    node_kind: u8,
    edges: Vec<Edge>,
    replaces: bool,
) -> Input {
    let mut labels = Set::new();
    labels.insert(1);
    Input {
        id,
        payload: payload.to_string(),
        source: 1,
        time: 1,
        classification: Some(
            memoria::schema::explicit_form_from_logical_map(&md(3, 3, sensitivity, node_kind))
                .expect("valid test classification"),
        ),
        metadata: Map::new(),
        plane: memoria::DatagramPlane::AdvisoryMemory,
        context: Context {
            provenance: format!("known-answer:node-{id}"),
            labels,
            edges,
        },
        replaces,
    }
}

#[test]
fn known_answer_set_full_bitemporal_scoped_and_withdrawn_verification() {
    let dir = temp_repo("known-answer");
    let engine = MemoriaEngine::open(&dir).unwrap();
    let base = engine.head_oid().unwrap();

    let mut sources = Map::new();
    sources.insert(1, "canonical:known-answer-corpus".to_string());
    let mut times = Map::new();
    times.insert(1, "1700001000".to_string());
    let mut labels = Map::new();
    labels.insert(1, "policy".to_string());

    let mut bitemporal = Map::new();

    // Node 1: Late evidence (applies T=1000..3000, known only at T=2000; preserves source/obs/decision times & precision).
    bitemporal.insert(
        1,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::with_precision(
                    1000,
                    TimePrecision::Day,
                    Some("2026-01-01".into()),
                )),
                valid_until: Some(TemporalPoint::with_precision(
                    3000,
                    TimePrecision::Day,
                    Some("2026-01-03".into()),
                )),
                known_at: Some(TemporalPoint::exact(2000)),
                source_time: Some(TemporalPoint::with_precision(
                    950,
                    TimePrecision::Hour,
                    Some("2026-01-01T00Z".into()),
                )),
                observation_time: Some(TemporalPoint::exact(1950)),
                decision_time: Some(TemporalPoint::unknown(Some("pending-review".into()))),
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("late.evidence".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.9),
                confidence: Some(0.9),
                support: Some(3),
                freshness: Some(0.8),
                sensitivity: Some(0),
                transferability: Some(0.8),
                measured_utility: Some(0.85),
                repetition_count: 1,
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 2: General preference (Global) for topic "rust.unsafe".
    bitemporal.insert(
        2,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("rust.unsafe".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.8),
                confidence: Some(0.8),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 3: Domain exception ("systems") for topic "rust.unsafe".
    bitemporal.insert(
        3,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Domain,
                target: Some("systems".into()),
                negative: false,
                condition: None,
                expires_at: None,
            }],
            topic_key: Some("rust.unsafe".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.85),
                confidence: Some(0.85),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 4: Repository exception ("DecapodLabs/memoria") for topic "rust.unsafe" (highest specificity).
    bitemporal.insert(
        4,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Repository,
                target: Some("DecapodLabs/memoria".into()),
                negative: false,
                condition: None,
                expires_at: None,
            }],
            topic_key: Some("rust.unsafe".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.95),
                confidence: Some(0.95),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 5: Negative applicability — explicitly DOES NOT apply to DecapodLabs/memoria.
    bitemporal.insert(
        5,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![
                ApplicabilityScope::global(),
                ApplicabilityScope {
                    kind: ScopeKind::Repository,
                    target: Some("DecapodLabs/memoria".into()),
                    negative: true,
                    condition: Some("forbid_unsafe_code_repo".into()),
                    expires_at: None,
                },
            ],
            topic_key: Some("ffi.wrappers".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.9),
                confidence: Some(0.9),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 6: Expired condition (expires_at = 2000).
    bitemporal.insert(
        6,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Global,
                target: None,
                negative: false,
                condition: Some("temporary freeze".into()),
                expires_at: Some(2000),
            }],
            topic_key: Some("release.freeze".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.9),
                confidence: Some(0.9),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Nodes 7 & 8: Contradicting claims under tight budget (limit=1 and limit=2).
    bitemporal.insert(
        7,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("cache.strategy".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.92),
                confidence: Some(0.88),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );
    bitemporal.insert(
        8,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("cache.strategy".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.80),
                confidence: Some(0.80),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Nodes 9 & 10: Frequency cannot establish truth!
    // Node 9 repeated 50x with low authority/confidence; Node 10 repeated 1x with high authority/confidence.
    bitemporal.insert(
        9,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("truth.test".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.15),
                confidence: Some(0.20),
                support: Some(0),
                freshness: Some(0.5),
                sensitivity: Some(0),
                transferability: Some(0.2),
                measured_utility: Some(0.1),
                repetition_count: 50,
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );
    bitemporal.insert(
        10,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("truth.test".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.96),
                confidence: Some(0.95),
                support: Some(5),
                freshness: Some(0.9),
                sensitivity: Some(0),
                transferability: Some(0.9),
                measured_utility: Some(0.92),
                repetition_count: 1,
            },
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );

    // Node 11: Withdrawn guidance (active T=1000..2500, withdrawn at T=2500, retention_until=5000).
    bitemporal.insert(
        11,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("withdrawn.guidance".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.9),
                confidence: Some(0.9),
                sensitivity: Some(0),
                ..Default::default()
            },
            status: GuidanceStatus::Withdrawn {
                withdrawn_at: Some(2500),
                reason: Some("retracted after audit".into()),
                withdrawn_by: Some("owner".into()),
            },
            retention_until: Some(5000),
        },
    );

    // Node 12: Explicit depends_on -> 11 (becomes review candidate, NOT invalidated).
    // Node 13: Explicit derived_from -> 11 (becomes review candidate, NOT invalidated).
    // Node 14: Citation informed_by -> 11 (must NOT become review candidate).
    // Node 15: Lexical/inferred mention of withdrawn guidance (must NOT become review candidate).
    // Node 16: High-sensitivity withdrawn record (sensitivity=3) — must stay withheld even for authorized historical query when max_sensitivity=1!
    bitemporal.insert(
        16,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1000)),
                known_at: Some(TemporalPoint::exact(1000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("withdrawn.guidance".into()),
            dimensions: EvidenceDimensions {
                authority: Some(0.95),
                confidence: Some(0.95),
                sensitivity: Some(3),
                ..Default::default()
            },
            status: GuidanceStatus::Withdrawn {
                withdrawn_at: Some(2500),
                reason: Some("restricted retraction".into()),
                withdrawn_by: Some("secops".into()),
            },
            retention_until: Some(5000),
        },
    );

    let cap = engine
        .capture(Capture {
            version: VERSION,
            base: base.clone(),
            branch: "ka-base".into(),
            sources,
            times,
            labels,
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal,
            auxiliary: Map::new(),
            nodes: vec![
                node_input(1, "Late evidence: API rate limit was 100 rps in Jan", 0, 1, vec![], false),
                node_input(2, "Global preference: minimize unsafe Rust blocks", 0, 13, vec![], false),
                node_input(3, "Systems domain exception: isolate unsafe in FFI shim", 0, 13, vec![], false),
                node_input(4, "Memoria repo exception: strictly forbid unsafe_code", 0, 13, vec![], false),
                node_input(5, "FFI wrapper guidance excluded from Memoria", 0, 10, vec![], false),
                node_input(6, "Temporary release freeze condition", 0, 10, vec![], false),
                node_input(7, "Cache strategy alpha: write-through cache", 0, 8, vec![], false),
                node_input(
                    8,
                    "Cache strategy beta: write-back cache",
                    0,
                    8,
                    vec![Edge {
                        kind: "contradicts".into(),
                        target: 7,
                        reason: Some("durability vs throughput tradeoff".into()),
                        asserted_by: Some("architect".into()),
                        evidence_ref: None,
                        source_revision: None,
                    }],
                    false,
                ),
                node_input(9, "Unverified rumor repeated fifty times about checksums", 0, 1, vec![], false),
                node_input(10, "Verified canonical checksum specification", 0, 1, vec![], false),
                node_input(11, "Withdrawn obsolete deployment guidance xyz987", 0, 10, vec![], false),
                node_input(
                    12,
                    "Release checklist depending on deployment guidance",
                    0,
                    8,
                    vec![Edge {
                        kind: "depends_on".into(),
                        target: 11,
                        reason: Some("uses deployment checklist".into()),
                        asserted_by: None,
                        evidence_ref: None,
                        source_revision: None,
                    }],
                    false,
                ),
                node_input(
                    13,
                    "Runbook derived from deployment guidance",
                    0,
                    8,
                    vec![Edge {
                        kind: "derived_from".into(),
                        target: 11,
                        reason: None,
                        asserted_by: None,
                        evidence_ref: None,
                        source_revision: None,
                    }],
                    false,
                ),
                node_input(
                    14,
                    "Historical blog citing deployment guidance",
                    0,
                    6,
                    vec![Edge {
                        kind: "informed_by".into(),
                        target: 11,
                        reason: None,
                        asserted_by: None,
                        evidence_ref: None,
                        source_revision: None,
                    }],
                    false,
                ),
                node_input(15, "Unrelated note mentioning deployment guidance text", 0, 0, vec![], false),
                node_input(16, "Restricted withdrawn deployment secret xyz987", 3, 10, vec![], false),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: None,
            auto_merge: None,
            auto_push: None,
            remote: None,
        })
        .unwrap();
    let commit = cap["commit"].as_str().unwrap().to_string();
    engine.verify(&base, &commit).unwrap();

    // --- 0. Verify fixed 256-byte datagram invariance for ALL 16 nodes ---
    let snap = with_repo_root(&dir, || Snapshot::load(&commit)).unwrap();
    for id in 1..=16u32 {
        let raw = Command::new("git")
            .current_dir(&dir)
            .args(["cat-file", "blob", &format!("{commit}:note-data/{id}")])
            .output()
            .unwrap()
            .stdout;
        assert!(
            (16..=256).contains(&raw.len()),
            "node {id} violated 256-byte wire contract: {} bytes",
            raw.len()
        );
        Datagram::decode(&raw, &snap.graph).unwrap();
    }

    // Known-answer scorecard counters.
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut provenance_checked = 0usize;
    let mut provenance_complete = 0usize;

    let mut score_query = |got_ids: &[u32], expected_ids: &[u32]| {
        let got: Set<u32> = got_ids.iter().copied().collect();
        let exp: Set<u32> = expected_ids.iter().copied().collect();
        tp += got.intersection(&exp).count();
        fp += got.difference(&exp).count();
        fn_count += exp.difference(&got).count();
        assert_eq!(got, exp, "known-answer mismatch: got={got:?} expected={exp:?}");
    };

    // --- 1. Late evidence: no hindsight leak before known_at=2000, visible after ---
    let early = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("late.evidence".into()),
            as_of_valid: Some(1500),
            as_of_known: Some(1500),
            ..Default::default()
        })
        .unwrap();
    let early_ids: Vec<u32> = early["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&early_ids, &[]);
    assert!(early["exclusions"]["excluded_late_evidence"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(1)));

    let late = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("late.evidence".into()),
            as_of_valid: Some(1500),
            as_of_known: Some(2500),
            ..Default::default()
        })
        .unwrap();
    let late_ids: Vec<u32> = late["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&late_ids, &[1]);
    // Verify source/observation/decision times, precision, and unknown value preserved!
    let t_env = &late["items"][0]["temporal"];
    assert_eq!(t_env["valid_from"]["precision"], "day");
    assert_eq!(t_env["source_time"]["timestamp"], 950);
    assert_eq!(t_env["observation_time"]["timestamp"], 1950);
    assert!(t_env["decision_time"]["timestamp"].is_null());
    assert_eq!(t_env["decision_time"]["precision"], "unknown");
    provenance_checked += 1;
    if late["items"][0]["provenance"]["source"].is_string()
        && late["items"][0]["revision"].is_string()
    {
        provenance_complete += 1;
    }

    // --- 2. Scoped exceptions: Repo > Domain > Global ---
    let repo_scoped = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("rust.unsafe".into()),
            domain: Some("systems".into()),
            repository: Some("DecapodLabs/memoria".into()),
            as_of_valid: Some(1500),
            ..Default::default()
        })
        .unwrap();
    let repo_ids: Vec<u32> = repo_scoped["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&repo_ids, &[4]);
    assert_eq!(
        repo_scoped["overridden_general_preferences"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let domain_scoped = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("rust.unsafe".into()),
            domain: Some("systems".into()),
            repository: Some("OtherOrg/other".into()),
            as_of_valid: Some(1500),
            ..Default::default()
        })
        .unwrap();
    let dom_ids: Vec<u32> = domain_scoped["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&dom_ids, &[3]);

    // --- 3. Negative applicability ---
    let neg_excluded = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("ffi.wrappers".into()),
            repository: Some("DecapodLabs/memoria".into()),
            as_of_valid: Some(1500),
            ..Default::default()
        })
        .unwrap();
    let neg_ids: Vec<u32> = neg_excluded["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&neg_ids, &[]);
    assert!(neg_excluded["exclusions"]["excluded_negative_applicability"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(5)));

    // --- 4. Expired conditions ---
    let before_exp = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("release.freeze".into()),
            as_of_valid: Some(1500),
            ..Default::default()
        })
        .unwrap();
    score_query(
        &before_exp["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["node_id"].as_u64().unwrap() as u32)
            .collect::<Vec<_>>(),
        &[6],
    );
    let after_exp = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("release.freeze".into()),
            as_of_valid: Some(2500),
            ..Default::default()
        })
        .unwrap();
    score_query(
        &after_exp["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["node_id"].as_u64().unwrap() as u32)
            .collect::<Vec<_>>(),
        &[],
    );

    // --- 5. Contradictions visible under tight budgets (limit=1 and limit=2) ---
    let tight1 = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("cache.strategy".into()),
            as_of_valid: Some(1500),
            limit: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(tight1["items"].as_array().unwrap().len(), 1);
    assert_eq!(tight1["items"][0]["contradiction_visible"], true);
    assert_eq!(tight1["visible_contradictions"].as_array().unwrap().len(), 1);

    let tight2 = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("cache.strategy".into()),
            as_of_valid: Some(1500),
            limit: Some(2),
            ..Default::default()
        })
        .unwrap();
    score_query(
        &tight2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["node_id"].as_u64().unwrap() as u32)
            .collect::<Vec<_>>(),
        &[7, 8],
    );

    // --- 6. Frequency cannot establish truth ---
    let truth = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("truth.test".into()),
            as_of_valid: Some(1500),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(truth["scoring_policy"]["frequency_weight"], 0.0);
    assert_eq!(truth["scoring_policy"]["frequency_establishes_truth"], false);
    assert_eq!(truth["items"][0]["node_id"], 10); // Verified 1x beats rumor 50x!
    assert_eq!(truth["items"][1]["node_id"], 9);

    // --- 7. Withdrawn guidance suppression across recall, index, summary, export ---
    let current_w = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("withdrawn.guidance".into()),
            as_of_valid: Some(3000),
            as_of_known: Some(3000),
            now: Some(3000),
            ..Default::default()
        })
        .unwrap();
    score_query(
        &current_w["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["node_id"].as_u64().unwrap() as u32)
            .collect::<Vec<_>>(),
        &[],
    );

    // Build derived index and check rank, resurface_context, evidence_v2, and export all suppress withdrawn node 11!
    engine
        .build_index(&commit, DEFAULT_PARTITION_WINDOW_SECS)
        .unwrap();
    let ranked = engine
        .rank(&RankRequest {
            revision: commit.clone(),
            query: "xyz987".into(),
            mode: SemanticMode::LocalHybrid,
            limit: 10,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: Vec::new(),
            include_graph_hops: 0,
            min_score: None,
            fuzzy_vocab_budget: None,
            fuzzy_candidate_budget: None,
            denied_sources: Vec::new(),
            filter: None,
            max_sensitivity: None,
            allowed_plane: None,
        })
        .unwrap();
    assert!(ranked["hits"].as_array().unwrap().is_empty());

    let summary = with_repo_root(&dir, || {
        resurface_context(&ResurfaceContextRequest {
            revision: commit.clone(),
            now: 3000,
            query: "xyz987".into(),
            labels: Vec::new(),
            max_items: 10,
            max_tokens: 1000,
            stale_after_secs: 86_400,
            dismissed_ids: Vec::new(),
        })
    })
    .unwrap();
    assert!(summary["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|it| it["id"] != 11 && it["id"] != 16));

    let ev2 = with_repo_root(&dir, || {
        evidence_query_v2(&EvidenceV2Request {
            revision: commit.clone(),
            query: "xyz987".into(),
            now: 3000,
            limit: 10,
            max_sensitivity: Some(0),
            max_tokens: None,
            max_bytes: None,
            stale_after_secs: 86_400,
        })
    })
    .unwrap();
    assert_eq!(ev2["status"], "abstain");

    let exported = engine.export(&commit, "json", None, Some(3)).unwrap();
    assert!(exported["export"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|n| n["id"] != 11 && n["id"] != 16));

    // --- 8. Authorized historical query (respects retention and max_sensitivity!) ---
    let hist_ok = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("withdrawn.guidance".into()),
            as_of_valid: Some(2000),
            as_of_known: Some(2000),
            now: Some(3000),
            historical_authorized: true,
            max_sensitivity: Some(1), // permits 11 (sens=0), withholds 16 (sens=3)!
            ..Default::default()
        })
        .unwrap();
    let hist_ids: Vec<u32> = hist_ok["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["node_id"].as_u64().unwrap() as u32)
        .collect();
    score_query(&hist_ids, &[11]);
    assert_eq!(
        hist_ok["items"][0]["historical_note"],
        "active_at_as_of_known_later_withdrawn"
    );
    assert!(hist_ok["exclusions"]["suppressed_sensitivity"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(16)));

    // After retention_until=5000, even authorized historical query must withhold node 11!
    let hist_expired_ret = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("withdrawn.guidance".into()),
            as_of_valid: Some(2000),
            as_of_known: Some(2000),
            now: Some(6000),
            historical_authorized: true,
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    score_query(
        &hist_expired_ret["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["node_id"].as_u64().unwrap() as u32)
            .collect::<Vec<_>>(),
        &[],
    );
    assert!(hist_expired_ret["exclusions"]["suppressed_retention"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(11)));

    // --- 9. Explicit dependencies vs citations vs inferred across hot & archive tiers ---
    let rc_ids: Set<u32> = current_w["review_candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            assert_eq!(v["automatically_invalidated"], false);
            v["node_id"].as_u64().unwrap() as u32
        })
        .collect();
    assert_eq!(rc_ids, Set::from([12, 13])); // depends_on + derived_from ONLY!
    assert!(!rc_ids.contains(&14)); // informed_by citation must NOT propagate!
    assert!(!rc_ids.contains(&15)); // inferred/lexical mention must NOT propagate!
    assert!(current_w["non_propagating_citations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["node_id"] == 14 && v["edge_kind"] == "informed_by"));

    // Archive tier check + review_dependencies check.
    engine.archive_at(&commit, 1_800_000_000, 1).unwrap();
    let after_arch = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: commit.clone(),
            topic_key: Some("withdrawn.guidance".into()),
            as_of_valid: Some(3000),
            as_of_known: Some(3000),
            now: Some(3000),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(after_arch["measured_io"]["archive_tier_checked"], true);
    assert!(after_arch["measured_io"]["blobs_read"].as_u64().unwrap() > 0);
    let rev_dep = engine
        .review_dependencies(&ReviewRequest {
            from_rev: base.clone(),
            to_rev: commit.clone(),
            now: Some(3000),
            stale_after_secs: None,
            max_depth: None,
            max_visits: None,
            max_bytes: None,
            limit: None,
            after: None,
            max_sensitivity: None,
            evidence_observations: Vec::new(),
        })
        .unwrap();
    assert_eq!(rev_dep["read_only"], true);

    // --- 10. Divergence, merge, reversion, and identical bytes at distinct revisions ---
    git_in(&dir, &["checkout", "--quiet", "-b", "main-work", &commit]);
    // Branch left modifies node 2.
    let mut left_cap = Capture {
        version: VERSION,
        base: commit.clone(),
        branch: "left-div".into(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: Map::new(),
        nodes: vec![node_input(
            2,
            "Global preference: left branch revision",
            0,
            13,
            vec![],
            true,
        )],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    };
    let c_left = engine.capture(left_cap.clone()).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    // Branch right modifies node 2 differently (divergence!).
    left_cap.branch = "right-div".into();
    left_cap.nodes[0].payload = "Global preference: right branch revision".into();
    let c_right = engine.capture(left_cap).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_string();
    // Reversion commit restoring IDENTICAL bytes of node 2 from `commit`!
    git_in(&dir, &["checkout", "--quiet", "-b", "merge-line", &c_left]);
    let _ = Command::new("git")
        .current_dir(&dir)
        .args(["merge", "--no-ff", "-s", "ours", "-m", "merge right", &c_right])
        .output()
        .unwrap();
    let merge_head = git_in(&dir, &["rev-parse", "HEAD"]);
    let revert_cap = engine
        .capture(Capture {
            version: VERSION,
            base: merge_head.clone(),
            branch: "revert-ident".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![node_input(
                2,
                "Global preference: minimize unsafe Rust blocks",
                0,
                13,
                vec![],
                true,
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: None,
            auto_merge: None,
            auto_push: None,
            remote: None,
        })
        .unwrap();
    let c_revert = revert_cap["commit"].as_str().unwrap().to_string();

    let lin = engine
        .lineage(&LineageRequest {
            revision: c_revert.clone(),
            node_id: 2,
            repo_id: None,
            trusted_checkpoint: None,
            max_sensitivity: None,
            max_commits: None,
            max_blobs: None,
            additional_heads: vec![c_right.clone()],
            redact_omitted_counts: false,
        })
        .unwrap();
    let occs = lin["occurrences"].as_array().unwrap();
    // Distinct revisions with identical bytes (`commit` and `c_revert`) are both preserved!
    assert!(occs.len() >= 3, "expected >=3 occurrences, got {occs:?}");
    let rev_occ = occs
        .iter()
        .find(|o| o["occurrence"]["commit"] == c_revert)
        .expect("reversion occurrence present");
    let orig_occ = occs
        .iter()
        .find(|o| o["occurrence"]["commit"] == commit)
        .expect("original occurrence present");
    assert_eq!(
        rev_occ["occurrence"]["content_ref"],
        orig_occ["occurrence"]["content_ref"],
        "reverted bytes match original blob content_ref"
    );
    assert_eq!(rev_occ["recurs_prior_content"], true);
    assert_ne!(
        rev_occ["occurrence"]["commit"],
        orig_occ["occurrence"]["commit"],
        "distinct commits preserved despite identical bytes"
    );

    // --- Final Known-Answer Set Scorecard ---
    let precision = tp as f64 / (tp + fp) as f64;
    let recall = tp as f64 / (tp + fn_count) as f64;
    let provenance_ratio = provenance_complete as f64 / provenance_checked as f64;
    assert_eq!(precision, 1.0);
    assert_eq!(recall, 1.0);
    assert_eq!(fp, 0);
    assert_eq!(provenance_ratio, 1.0);

    let _ = fs::remove_dir_all(&dir);
}
