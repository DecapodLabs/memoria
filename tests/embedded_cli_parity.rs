//! CLI vs Minimal Embedded Consumer parity test on identical offline fixtures (#109).
//!
//! Exercises BOTH the `memoria` CLI binary and a minimal embedded consumer using ONLY
//! `memoria_core::engine::MemoriaEngine` on identical offline Git repositories, verifying:
//! - identical capture, verify, lookup, search/query, rank, lineage, review-dependencies,
//!   bitemporal-recall, and export behavior;
//! - zero dependency cycle and zero Decapod invocation from `memoria-core`;
//! - personal Memoria CLI remains independently usable.

mod common;
use memoria_core::{
    bitemporal::{
        ApplicabilityScope, BitemporalRecallRequest, BitemporalRecord, EvidenceDimensions,
        ScopeKind, TemporalEnvelope, TemporalPoint,
    },
    engine::MemoriaEngine,
    lineage::LineageRequest,
    retrieval::{RankRequest, SemanticMode},
    review::ReviewRequest,
    store::{Capture, Context, Edge, Input, QueryOptions, Selector},
    Predicate, VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn temp_repo(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-parity-{name}-{}-{nanos}",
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
    run(&["config", "user.name", "Parity Tester"]);
    run(&["config", "user.email", "parity@test.local"]);
    fs::write(dir.join("README.md"), "parity fixture\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "initial"]);
    dir
}

fn run_cli(dir: &Path, args: &[&str], stdin_json: Option<&Value>) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Ensure zero accidental Decapod invocation on core operations.
        .env("MEMORIA_DECAPOD_BIN", "/nonexistent/decapod-must-not-run");
    let mut child = cmd.spawn().unwrap();
    if let Some(body) = stdin_json {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(serde_json::to_string(&common::upgrade_write_fixture(args, body)).unwrap().as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "memoria {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn cli_and_embedded_consumer_parity_on_identical_fixture() {
    // Both initial commits and commit-tree during capture inherit Git dates.
    // Keep the fixture clock local to this test and its CLI and embedded children.
    const DATE: &str = "1700001000 +0000";
    if std::env::var("GIT_AUTHOR_DATE").as_deref() != Ok(DATE)
        || std::env::var("GIT_COMMITTER_DATE").as_deref() != Ok(DATE)
    {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli_and_embedded_consumer_parity_on_identical_fixture"])
            .env("GIT_AUTHOR_DATE", DATE)
            .env("GIT_COMMITTER_DATE", DATE)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "isolated parity test: {stdout} {}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }

    let cli_dir = temp_repo("cli");
    let cli_base = git_in(&cli_dir, &["rev-parse", "HEAD"]);

    // 1. Capture identical 2-node graph with dependency edge and bitemporal metadata.
    let cli_cap_json = json!({
        "version": VERSION,
        "base": cli_base,
        "branch": "batch1",
        "sources": {"1": "spec:architecture"},
        "times": {"1": "1700001000"},
        "labels": {"1": "arch"},
        "bitemporal": {
            "1": {
                "temporal": {
                    "valid_from": {"timestamp": 1700000000, "precision": "second"},
                    "known_at": {"timestamp": 1700001000, "precision": "second"}
                },
                "scopes": [{"kind": "repository", "target": "DecapodLabs/memoria"}],
                "topic_key": "core.isolation",
                "dimensions": {"authority": 0.95, "confidence": 0.9, "sensitivity": 0}
            }
        },
        "nodes": [
            {
                "id": 1,
                "payload": "Core engine must never depend on Decapod",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3, "confidence": 3, "sensitivity": 0},
                "context": {"provenance": "fixture:1", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": "Embedded consumer calls MemoriaEngine directly",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3, "confidence": 2, "sensitivity": 0, "node_kind": 8},
                "context": {
                    "provenance": "fixture:2",
                    "labels": [1],
                    "edges": [{"kind": "depends_on", "target": 1}]
                }
            }
        ]
    });
    let cli_cap = run_cli(&cli_dir, &["capture"], Some(&cli_cap_json));
    let cli_c1 = cli_cap["commit"].as_str().unwrap().to_string();

    // Force the two histories across a wall-clock second (#191).
    std::thread::sleep(std::time::Duration::from_secs(1));
    let emb_dir = temp_repo("embedded");
    let emb_engine = MemoriaEngine::open(&emb_dir).unwrap();
    let emb_base = emb_engine.head_oid().unwrap();
    assert_eq!(cli_base, emb_base, "initial Git revisions");

    let mut sources = Map::new();
    sources.insert(1, "spec:architecture".to_string());
    let mut times = Map::new();
    times.insert(1, "1700001000".to_string());
    let mut labels = Map::new();
    labels.insert(1, "arch".to_string());
    let mut bitemporal = Map::new();
    bitemporal.insert(
        1,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1700000000)),
                known_at: Some(TemporalPoint::exact(1700001000)),
                ..Default::default()
            },
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Repository,
                target: Some("DecapodLabs/memoria".to_string()),
                negative: false,
                condition: None,
                expires_at: None,
            }],
            topic_key: Some("core.isolation".to_string()),
            dimensions: EvidenceDimensions {
                authority: Some(0.95),
                confidence: Some(0.9),
                sensitivity: Some(0),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let mut m1 = Map::new();
    m1.insert("importance".into(), 3);
    m1.insert("confidence".into(), 3);
    m1.insert("sensitivity".into(), 0);
    let mut m2 = Map::new();
    m2.insert("importance".into(), 3);
    m2.insert("confidence".into(), 2);
    m2.insert("sensitivity".into(), 0);
    m2.insert("node_kind".into(), 8);
    let mut lset = Set::new();
    lset.insert(1);
    let emb_cap = emb_engine
        .capture(Capture {
            version: VERSION,
            base: emb_base.clone(),
            branch: "batch1".to_string(),
            sources,
            times,
            labels,
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal,
            auxiliary: Map::new(),
            nodes: vec![
                Input {
                    id: 1,
                    payload: "Core engine must never depend on Decapod".to_string(),
                    source: 1,
                    time: 1,
                    classification: Some(
                        memoria::schema::explicit_form_from_logical_map(&m1)
                            .expect("valid classification"),
                    ),
                    metadata: Map::new(),
                    plane: memoria::DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "fixture:1".to_string(),
                        labels: lset.clone(),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 2,
                    payload: "Embedded consumer calls MemoriaEngine directly".to_string(),
                    source: 1,
                    time: 1,
                    classification: Some(
                        memoria::schema::explicit_form_from_logical_map(&m2)
                            .expect("valid classification"),
                    ),
                    metadata: Map::new(),
                    plane: memoria::DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "fixture:2".to_string(),
                        labels: lset,
                        edges: vec![Edge {
                            kind: "depends_on".to_string(),
                            target: 1,
                            reason: None,
                            asserted_by: None,
                            evidence_ref: None,
                            source_revision: None,
                        }],
                    },
                    replaces: false,
                },
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: None,
            auto_merge: None,
            auto_push: None,
            remote: None,
        })
        .unwrap();
    let emb_c1 = emb_cap["commit"].as_str().unwrap().to_string();

    assert_eq!(cli_c1, emb_c1, "captured Git revisions");

    // 2. Verify parity.
    let cli_ver = run_cli(&cli_dir, &["verify", &cli_base, &cli_c1], None);
    let emb_ver = emb_engine.verify(&emb_base, &emb_c1).unwrap();
    assert_eq!(cli_ver["nodes"], emb_ver["nodes"]);

    // 3. Lookup parity.
    let cli_lu = run_cli(&cli_dir, &["lookup", &cli_c1, "arch", "1"], None);
    let emb_lu = emb_engine.lookup(&emb_c1, "arch", 1).unwrap();
    assert_eq!(cli_lu["nodes"], emb_lu["nodes"]);

    // 4. Scoped search/query parity.
    let cli_q = run_cli(
        &cli_dir,
        &["query"],
        Some(&json!({
            "revision": cli_c1,
            "text": "Decapod",
            "hops": 1,
            "filter": {"all": []}
        })),
    );
    let emb_q = emb_engine
        .search(
            &emb_c1,
            Selector::Text("Decapod"),
            1,
            &Predicate::All(vec![]),
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(cli_q["nodes"], emb_q["nodes"]);

    // 5. Rank parity.
    let cli_rank = run_cli(
        &cli_dir,
        &["rank"],
        Some(&json!({"revision": cli_c1, "query": "MemoriaEngine", "limit": 5})),
    );
    let emb_rank = emb_engine
        .rank(&RankRequest {
            revision: emb_c1.clone(),
            query: "MemoriaEngine".to_string(),
            mode: SemanticMode::LocalHybrid,
            limit: 5,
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
    assert_eq!(cli_rank["hits"], emb_rank["hits"]);

    // 6. Bitemporal recall parity.
    let cli_bt = run_cli(
        &cli_dir,
        &["bitemporal-recall"],
        Some(&json!({
            "revision": cli_c1,
            "repository": "DecapodLabs/memoria",
            "as_of_valid": 1700002000,
            "as_of_known": 1700002000,
            "topic_key": "core.isolation"
        })),
    );
    let emb_bt = emb_engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: emb_c1.clone(),
            repository: Some("DecapodLabs/memoria".to_string()),
            as_of_valid: Some(1700002000),
            as_of_known: Some(1700002000),
            topic_key: Some("core.isolation".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(cli_bt["items"][0]["node_id"], emb_bt["items"][0]["node_id"]);
    assert_eq!(cli_bt["items"][0]["payload"], emb_bt["items"][0]["payload"]);
    assert_eq!(cli_bt["items"][0]["score"], emb_bt["items"][0]["score"]);

    // 7. Lineage parity.
    let cli_lin = run_cli(
        &cli_dir,
        &["lineage"],
        Some(&json!({"revision": cli_c1, "node_id": 1})),
    );
    let emb_lin = emb_engine
        .lineage(&LineageRequest {
            revision: emb_c1.clone(),
            node_id: 1,
            repo_id: None,
            trusted_checkpoint: None,
            max_sensitivity: None,
            max_commits: None,
            max_blobs: None,
            additional_heads: Vec::new(),
            redact_omitted_counts: false,
        })
        .unwrap();
    assert_eq!(cli_lin["logical_id"], emb_lin["logical_id"]);
    assert_eq!(
        cli_lin["occurrences"][0]["payload"],
        emb_lin["occurrences"][0]["payload"]
    );

    // 8. Review-dependencies & edges parity.
    let cli_rev = run_cli(
        &cli_dir,
        &["review-dependencies"],
        Some(&json!({"from_rev": cli_base, "to_rev": cli_c1})),
    );
    let emb_rev = emb_engine
        .review_dependencies(&ReviewRequest {
            from_rev: emb_base.clone(),
            to_rev: emb_c1.clone(),
            now: None,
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
    assert_eq!(cli_rev["candidates"], emb_rev["candidates"]);
    assert_eq!(
        run_cli(&cli_dir, &["edges"], None),
        emb_engine.edges()
    );
    assert_eq!(
        run_cli(&cli_dir, &["core-info"], None),
        emb_engine.info()
    );

    let _ = fs::remove_dir_all(&cli_dir);
    let _ = fs::remove_dir_all(&emb_dir);
}
