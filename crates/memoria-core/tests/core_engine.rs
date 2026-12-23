//! Standalone `memoria-core` integration tests (#109).
//! Zero dependency on `memoria` CLI or Decapod.

use memoria_core::{
    bitemporal::{BitemporalRecallRequest, BitemporalRecord, EvidenceDimensions, TemporalEnvelope, TemporalPoint},
    engine::{core_info, AuxiliaryRecord, CoreError, MemoriaEngine, WriteCondition, CORE_API_VERSION},
    lineage::LineageRequest,
    store::{Capture, Context, Edge, Input, QueryOptions, Selector, Snapshot},
    Datagram, Predicate, VERSION,
};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Barrier},
};

fn temp_repo(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-core-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Memoria Core Test"]);
    run(&["config", "user.email", "core@test.local"]);
    fs::write(dir.join("README.md"), "core test repo\n").unwrap();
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

fn sample_capture(base: &str, branch: &str, id: u32, payload: &str) -> Capture {
    let mut sources = Map::new();
    sources.insert(1, "embedded:session".to_string());
    let mut times = Map::new();
    times.insert(1, "1700000000".to_string());
    let mut labels = Map::new();
    labels.insert(1, "core".to_string());
    let mut metadata = Map::new();
    metadata.insert("importance".to_string(), 3);
    metadata.insert("confidence".to_string(), 3);
    metadata.insert("sensitivity".to_string(), 0);
    let mut node_labels = Set::new();
    node_labels.insert(1);
    Capture {
        version: VERSION,
        base: base.to_string(),
        branch: branch.to_string(),
        sources,
        times,
        labels,
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: Map::new(),
        nodes: vec![Input {
            id,
            payload: payload.to_string(),
            source: 1,
            time: 1,
            classification: Some(
                memoria_core::schema::explicit_form_from_logical_map(&metadata)
                    .expect("valid test classification"),
            ),
            metadata: Map::new(),
            plane: memoria_core::DatagramPlane::AdvisoryMemory,
            context: Context {
                provenance: "embedded:test".to_string(),
                labels: node_labels,
                edges: Vec::new(),
            },
            replaces: false,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    }
}

#[test]
fn zero_decapod_dependency_and_version_policy() {
    let info = core_info();
    assert_eq!(info["crate"], "memoria-core");
    assert_eq!(info["core_api_version"], CORE_API_VERSION);
    assert_eq!(info["wire_datagram_version"], VERSION);
    assert_eq!(info["datagram_max_bytes"], 256);
    assert_eq!(info["decapod_dependency"], false);
    assert_eq!(info["decapod_executable_invocation"], false);

    // Verify Cargo.toml of memoria-core has zero decapod dependency and zero cycle with memoria.
    let manifest = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(!manifest.contains("decapod"));
    assert!(!manifest.contains("memoria\""));

    // Verify full lifecycle works with no decapod binary configured.
    let dir = temp_repo("no-decapod");
    let engine = MemoriaEngine::open(&dir).unwrap();
    let base = engine.head_oid().unwrap();
    let cap = engine
        .capture(sample_capture(&base, "c1", 1, "Standalone core note"))
        .unwrap();
    let commit = cap["commit"].as_str().unwrap();
    engine.verify(&base, commit).unwrap();
    let lu = engine.lookup(commit, "core", 0).unwrap();
    assert_eq!(lu["nodes"].as_array().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn long_body_and_auxiliary_roundtrip_preserves_256b_datagram_and_rejects_truncation() {
    let dir = temp_repo("long-body");
    let engine = MemoriaEngine::open(&dir).unwrap();
    let base = engine.head_oid().unwrap();

    // 32 KiB long body + external ID + extra relation + custom metadata.
    let long_body = "Long body paragraph for embedded Memoria consumer.\n".repeat(640);
    assert!(long_body.len() > 30_000);
    let mut aux = AuxiliaryRecord::with_long_body(
        1,
        Some("decapod:knowledge:01TESTEXTID".to_string()),
        long_body.clone(),
    );
    aux.extra_relations.push(Edge {
        kind: "informed_by".to_string(),
        target: 1,
        reason: Some("self-reference metadata".to_string()),
        asserted_by: Some("embedded".to_string()),
        evidence_ref: None,
        source_revision: None,
    });
    aux.metadata
        .insert("origin".to_string(), serde_json::json!("embedded-consumer"));

    let mut req = sample_capture(&base, "long1", 1, "Summary <= 240B for 32KiB long body");
    req.auxiliary.insert(1, aux.clone());

    let cap = engine.capture(req).unwrap();
    let commit = cap["commit"].as_str().unwrap().to_string();
    engine.verify(&base, &commit).unwrap();

    // Verify fixed 256-byte datagram invariance on disk/git blob!
    let raw_dg = Command::new("git")
        .current_dir(&dir)
        .args(["cat-file", "blob", &format!("{commit}:note-data/1")])
        .output()
        .unwrap()
        .stdout;
    assert!((16..=256).contains(&raw_dg.len()));
    let snap = memoria_core::store::with_repo_root(&dir, || Snapshot::load(&commit)).unwrap();
    let decoded = Datagram::decode(&raw_dg, &snap.graph).unwrap();
    assert_eq!(decoded.payload, "Summary <= 240B for 32KiB long body");

    // Reopen fresh engine and verify exact long-body round-trip.
    let reopened = MemoriaEngine::open(&dir).unwrap();
    let got_aux = reopened.read_auxiliary(&commit, 1).unwrap().unwrap();
    assert_eq!(got_aux, aux);
    assert_eq!(got_aux.long_body.as_deref(), Some(long_body.as_str()));

    // Truncation / corruption test: create a commit with truncated note-data/aux/1.json.
    git_in(&dir, &["checkout", "--quiet", &commit]);
    fs::write(dir.join("note-data/aux/1.json"), b"{\"node_id\":1,\"long_body\":\"trunc").unwrap();
    git_in(&dir, &["add", "note-data/aux/1.json"]);
    git_in(&dir, &["commit", "-m", "corrupt aux"]);
    let corrupt_commit = git_in(&dir, &["rev-parse", "HEAD"]);

    let err_read = reopened.read_auxiliary(&corrupt_commit, 1).unwrap_err();
    assert!(matches!(err_read, CoreError::Integrity(_)), "got {err_read:?}");
    let err_verify = reopened.verify(&commit, &corrupt_commit).unwrap_err();
    assert!(
        matches!(err_verify, CoreError::Integrity(_)),
        "got {err_verify:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_conditional_writes_and_concurrent_writers() {
    let dir = temp_repo("concurrent-cas");
    let base = MemoriaEngine::open(&dir).unwrap().head_oid().unwrap();
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();

    for i in 0..6u32 {
        let dir_c = dir.clone();
        let base_c = base.clone();
        let bar_c = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let engine = MemoriaEngine::open(&dir_c).unwrap();
            let req = sample_capture(&base_c, &format!("w{i}"), 1, &format!("Writer {i} payload"));
            bar_c.wait();
            engine.capture_conditional(
                req,
                WriteCondition::ExpectedRef {
                    ref_name: "refs/heads/memoria/shared-race".to_string(),
                    expected_oid: None,
                },
            )
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    let mut winner_commit = None;
    for h in handles {
        match h.join().unwrap() {
            Ok(v) => {
                wins += 1;
                winner_commit = Some(v["commit"].as_str().unwrap().to_string());
            }
            Err(CoreError::Conflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected non-conflict error: {other:?}"),
        }
    }
    assert_eq!(wins, 1, "exactly one concurrent CAS writer must succeed");
    assert_eq!(conflicts, 5, "all other concurrent CAS writers must get Conflict");

    let engine = MemoriaEngine::open(&dir).unwrap();
    let ref_oid = git_in(&dir, &["rev-parse", "refs/heads/memoria/shared-race"]);
    assert_eq!(Some(ref_oid.clone()), winner_commit);
    engine.verify(&base, &ref_oid).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_update_idempotent_retry_and_reopen() {
    let dir = temp_repo("interrupted-retry");
    let engine = MemoriaEngine::open(&dir).unwrap();
    let base = engine.head_oid().unwrap();

    // First write succeeds on pending branch `retry1` (caller simulates lost response).
    let first = engine
        .capture(sample_capture(&base, "retry1", 1, "Idempotent payload"))
        .unwrap();
    let first_commit = first["commit"].as_str().unwrap().to_string();

    // Reopen engine and replay identical capture -> must return the exact same commit!
    let reopened = MemoriaEngine::open(&dir).unwrap();
    let second = reopened
        .capture(sample_capture(&base, "retry1", 1, "Idempotent payload"))
        .unwrap();
    assert_eq!(second["commit"].as_str().unwrap(), first_commit);

    // Replaying a DIFFERENT capture on the same pending branch must fail with Conflict!
    let conflict = reopened
        .capture(sample_capture(&base, "retry1", 1, "Conflicting payload"))
        .unwrap_err();
    assert!(matches!(conflict, CoreError::Conflict(_)), "got {conflict:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn older_v1_minimal_repo_compatibility() {
    let dir = temp_repo("older-repo");

    // Create a minimal legacy `note-data/graph` (no attention, aliases, attachments, or bitemporal).
    let legacy_graph = serde_json::json!({
        "sources": {"1": "legacy:doc"},
        "times": {"1": "1650000000"},
        "labels": {"1": "legacy"},
        "postings": {"1": [1]},
        "nodes": {
            "1": {
                "provenance": "legacy:v1",
                "labels": [1],
                "edges": []
            }
        }
    });
    struct LegacyRefs;
    impl memoria_core::References for LegacyRefs {
        fn source(&self, id: u32) -> bool {
            id == 1
        }
        fn time(&self, id: u32) -> bool {
            id == 1
        }
    }
    let mut md = memoria_core::Metadata::default();
    md.set(memoria_core::Importance::Essential);
    md.set(memoria_core::Sensitivity::PublicSafe);
    let dg = Datagram {
        metadata: md,
        source: 1,
        time: 1,
        payload: "Legacy repository note".to_string(),
    };
    let dg_bytes = dg.encode(&LegacyRefs).unwrap();

    fs::create_dir_all(dir.join("note-data")).unwrap();
    fs::write(
        dir.join("note-data/graph"),
        serde_json::to_vec(&legacy_graph).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("note-data/1"), &dg_bytes).unwrap();
    git_in(&dir, &["add", "note-data"]);
    git_in(&dir, &["commit", "-m", "legacy note-data"]);
    let legacy_head = git_in(&dir, &["rev-parse", "HEAD"]);

    // Open with MemoriaEngine and exercise lookup, search, bitemporal_recall, lineage, and capture!
    let engine = MemoriaEngine::open(&dir).unwrap();
    let st = engine.status(&legacy_head).unwrap();
    assert_eq!(st["nodes"], 1);
    let lu = engine.lookup(&legacy_head, "legacy", 0).unwrap();
    assert_eq!(lu["nodes"][0]["payload"], "Legacy repository note");
    let sr = engine
        .search(
            &legacy_head,
            Selector::Text("Legacy"),
            0,
            &Predicate::All(vec![]),
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(sr["nodes"].as_array().unwrap().len(), 1);
    let bt = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: legacy_head.clone(),
            query: Some("Legacy".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(bt["items"].as_array().unwrap().len(), 1);
    let lin = engine
        .lineage(&LineageRequest {
            revision: legacy_head.clone(),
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
    assert_eq!(lin["logical_id"], 1);

    // Append a new bitemporal node onto the older repo without migrating existing nodes.
    let mut cap = sample_capture(&legacy_head, "upgrade-node", 2, "New bitemporal note");
    cap.sources.clear();
    cap.times.clear();
    cap.labels.clear();
    cap.bitemporal.insert(
        2,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1700000000)),
                known_at: Some(TemporalPoint::exact(1700000000)),
                ..Default::default()
            },
            dimensions: EvidenceDimensions {
                authority: Some(0.9),
                confidence: Some(0.9),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let out = engine.capture(cap).unwrap();
    let next_commit = out["commit"].as_str().unwrap();
    engine.verify(&legacy_head, next_commit).unwrap();
    let st2 = engine.status(next_commit).unwrap();
    assert_eq!(st2["nodes"], 2);
    let _ = fs::remove_dir_all(&dir);
}
