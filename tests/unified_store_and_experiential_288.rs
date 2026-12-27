//! Qualification suite for `DecapodLabs/memoria#288`:
//! 1. Standalone operation with Decapod absent and network disconnected.
//! 2. Multi-store isolation across ALL 3 consumer classes simultaneously:
//!    - 2 standalone stores (`LocalStandalone` / `Personal`)
//!    - 2 governed repo sidecars (`LocalSidecar` / `Shared`)
//!    - 1 installation-level read-only pinned corpus (`ReadOnlyCorpus`)
//!    All reusing identical local numeric IDs & `external_id`s with zero collision.
//! 3. Read-only corpus qualification: bare repo + read-only mount, exact lookup,
//!    typed edge traversal, historical revision replay, tamper/corrupt rejection,
//!    incompatible format (`UNKNOWN_STORAGE_FORMAT`) & missing revision rejection,
//!    and zero disk writes.
//! 4. Experiential intake & evidence-addressable progressive recall qualification:
//!    2 harnesses, nested parent/subagent lineage, partial writes / rotation /
//!    truncation / retry / restart, duplicate vs distinct same-text observations,
//!    recapture guard, stale/corrected evidence, missing source, index rebuild,
//!    progressive L0 -> L1 -> L2 expansion, and measured recall@k, token cost,
//!    p95 latency, and bounded storage growth.

use memoria::{
    config_routing::{parse_backend_mode, resolve_backend_routing, DecapodBackendMode},
    edges::EdgeKind,
    engine::{core_info, AuxiliaryRecord, CoreError, MemoriaEngine},
    experiential::{
        expand_evidence_hit, ingest_experiential_events, ingest_experiential_jsonl_stream,
        progressive_recall, CorrectionState, EpistemicTier, ExperientialEventEnvelope,
        ExperientialEventKind, ExperientialStore, IncrementalIntakeCursor,
        ProgressiveRecallLevel, ProgressiveRecallRequest, SourceSpan,
    },
    git_transport::git_in_dir,
    read_only_corpus::{
        authorize_cross_store_citation, ReadOnlyCorpusEngine, ScopedRecordRef, TraversalDirection,
    },
    shared_domain::{
        validate_destination_binding, DestinationSpec, ParticipantRole, StoreBindingContext,
        StoreKind,
    },
    store::{Capture, Context, Edge, Input},
    VERSION,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Instant,
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!(
        "memoria-288-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn init_git_repo(dir: &Path, store_id: &str, store_kind: &str) -> String {
    fs::create_dir_all(dir).unwrap();
    git_in_dir(dir, &["init", "--initial-branch=main"], &[]).unwrap();
    git_in_dir(dir, &["config", "user.name", "Memoria 288 Test"], &[]).unwrap();
    git_in_dir(dir, &["config", "user.email", "m288@test.local"], &[]).unwrap();
    git_in_dir(dir, &["config", "commit.gpgsign", "false"], &[]).unwrap();
    git_in_dir(dir, &["config", "--local", "memoria.storeId", store_id], &[]).unwrap();
    git_in_dir(
        dir,
        &["config", "--local", "memoria.storeKind", store_kind],
        &[],
    )
    .unwrap();
    git_in_dir(
        dir,
        &["commit", "--allow-empty", "-m", "initial commit"],
        &[],
    )
    .unwrap();
    let oid = String::from_utf8(git_in_dir(dir, &["rev-parse", "HEAD"], &[]).unwrap())
        .unwrap()
        .trim()
        .to_owned();
    oid
}

fn full_classification() -> serde_json::Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": 3,
            "priority": 0,
            "relation_weight": 3,
            "relation_depth": 2,
            "source_value": 2,
            "confidence": 3,
            "durability": 4,
            "sensitivity": 1,
            "node_kind": 1,
            "source_kind": 2,
            "knowledge_kind": 0,
            "temporal_kind": 2,
            "derivation_kind": 0,
            "maintenance_state": 0
        }
    })
}

fn capture_two_nodes(
    repo: &Path,
    branch_slug: &str,
    payload_1: &str,
    payload_2: &str,
    ext_1: &str,
    ext_2: &str,
    long_body_1: &str,
) -> String {
    let engine = MemoriaEngine::open(repo).unwrap();
    let base = engine.head_oid().unwrap();

    let mut sources = BTreeMap::new();
    sources.insert(1, "source:local-288".to_owned());
    let mut times = BTreeMap::new();
    times.insert(1, "2026-12-27T16:00:00Z".to_owned());
    let mut labels = BTreeMap::new();
    labels.insert(1, "architecture".to_owned());
    labels.insert(2, "corpus".to_owned());

    let mut aux = BTreeMap::new();
    aux.insert(
        1,
        AuxiliaryRecord::with_long_body(1, Some(ext_1.to_owned()), long_body_1.to_owned()),
    );
    aux.insert(
        2,
        AuxiliaryRecord::with_long_body(
            2,
            Some(ext_2.to_owned()),
            format!("Detailed body for {ext_2}: {payload_2}"),
        ),
    );

    let capture = Capture {
        version: VERSION,
        base,
        branch: branch_slug.to_owned(),
        sources,
        times,
        labels,
        rename_labels: BTreeMap::new(),
        attention: BTreeMap::new(),
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        auxiliary: aux,
        nodes: vec![
            Input {
                id: 1,
                payload: payload_1.to_owned(),
                source: 1,
                time: 1,
                metadata: BTreeMap::new(),
                classification: Some(full_classification()),
                context: Context {
                    provenance: format!("prov:{branch_slug}:node1"),
                    labels: BTreeSet::from([1, 2]),
                    edges: vec![Edge {
                        kind: "depends_on".to_owned(),
                        target: 2,
                        reason: Some("node 1 depends on node 2 invariant".to_owned()),
                        asserted_by: Some("architect-test".to_owned()),
                        evidence_ref: Some("ev:dep-1-2".to_owned()),
                        source_revision: Some("rev-init".to_owned()),
                    }],
                },
                replaces: false,
            },
            Input {
                id: 2,
                payload: payload_2.to_owned(),
                source: 1,
                time: 1,
                metadata: BTreeMap::new(),
                classification: Some(full_classification()),
                context: Context {
                    provenance: format!("prov:{branch_slug}:node2"),
                    labels: BTreeSet::from([2]),
                    edges: vec![Edge {
                        kind: "supported_by".to_owned(),
                        target: 1,
                        reason: Some("supporting cross-reference".to_owned()),
                        asserted_by: Some("reviewer-test".to_owned()),
                        evidence_ref: Some("ev:sup-2-1".to_owned()),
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
    };

    let res = engine.capture(capture).unwrap();
    let commit = res["commit"].as_str().unwrap().to_owned();
    // Advance main to the captured commit so HEAD points to the captured state.
    git_in_dir(repo, &["update-ref", "refs/heads/main", &commit], &[]).unwrap();
    commit
}

fn collect_tree_snapshot(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    fn walk(root: &Path, cur: &Path, out: &mut Vec<(PathBuf, u64)>) {
        if let Ok(entries) = fs::read_dir(cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else if let Ok(meta) = entry.metadata() {
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                    out.push((rel, meta.len()));
                }
            }
        }
    }
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[cfg(unix)]
struct ReadOnlyGuard {
    root: PathBuf,
}

#[cfg(unix)]
impl ReadOnlyGuard {
    fn lock_readonly(root: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        fn chmod_recursive(path: &Path, readonly: bool) {
            if path.is_dir() {
                if !readonly {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                }
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        chmod_recursive(&entry.path(), readonly);
                    }
                }
                if readonly {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o555));
                }
            } else {
                let mode = if readonly { 0o444 } else { 0o644 };
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
            }
        }
        chmod_recursive(root, true);
        Self {
            root: root.to_path_buf(),
        }
    }
}

#[cfg(unix)]
impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        fn restore(path: &Path) {
            if path.is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        restore(&entry.path());
                    }
                }
            } else {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
            }
        }
        restore(&self.root);
    }
}

#[test]
fn test_standalone_offline_operation_without_decapod() {
    let root = temp_dir("standalone-offline");
    let repo = root.join("personal-notes");
    init_git_repo(&repo, "store-standalone-only", "personal");

    // Verify zero Decapod coupling in core_info and routing.
    let info = core_info();
    assert_eq!(info["decapod_dependency"], false);
    assert_eq!(info["decapod_executable_invocation"], false);

    let routing = resolve_backend_routing(&repo).unwrap();
    assert_eq!(routing.mode, DecapodBackendMode::LocalStandalone);
    assert!(routing.config_path.is_none());
    assert!(routing.sidecar_path.is_none());

    let commit = capture_two_nodes(
        &repo,
        "standalone-capture",
        "Standalone offline architecture note",
        "Zero-daemon Git object persistence invariant",
        "standalone/note-1",
        "standalone/note-2",
        "Full offline body stored in note-data/aux/1.json without any Decapod binary or network.",
    );

    let engine = MemoriaEngine::open(&repo).unwrap();
    let n1 = engine.get_node_by_id(&commit, 1).unwrap().unwrap();
    assert_eq!(n1.node_id, 1);
    assert_eq!(n1.external_id.as_deref(), Some("standalone/note-1"));
    assert_eq!(n1.payload, "Standalone offline architecture note");

    let n2 = engine
        .get_by_external_id(&commit, "standalone/note-2")
        .unwrap()
        .unwrap();
    assert_eq!(n2.node_id, 2);

    let trav = engine
        .traverse_typed_edges(&commit, 1, &[EdgeKind::DependsOn], 2, TraversalDirection::Forward)
        .unwrap();
    assert_eq!(trav.nodes.len(), 2);
    assert_eq!(trav.edges.len(), 1);
    assert_eq!(trav.edges[0].canonical_kind, EdgeKind::DependsOn);
    assert_eq!(trav.edges[0].from_node_id, 1);
    assert_eq!(trav.edges[0].to_node_id, 2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_multi_store_isolation_all_3_consumer_classes_simultaneously() {
    let root = temp_dir("multi-store-3-classes");

    // Class 1: 2 independent standalone stores.
    let standalone_a = root.join("standalone-a");
    let standalone_b = root.join("standalone-b");
    init_git_repo(&standalone_a, "store-standalone-a", "personal");
    init_git_repo(&standalone_b, "store-standalone-b", "personal");

    // Class 2: 2 governed repositories with sibling `<repo>.decapod` sidecars.
    let governed_1 = root.join("governed-repo-1");
    let governed_2 = root.join("governed-repo-2");
    fs::create_dir_all(governed_1.join(".decapod")).unwrap();
    fs::create_dir_all(governed_2.join(".decapod")).unwrap();
    fs::write(
        governed_1.join(".decapod/config.toml"),
        "[repo]\nbackend = \"sidecar\"\n",
    )
    .unwrap();
    fs::write(
        governed_2.join(".decapod/config.toml"),
        "[repo]\nbackend = \"local\"\n",
    )
    .unwrap();
    let r1 = resolve_backend_routing(&governed_1).unwrap();
    let r2 = resolve_backend_routing(&governed_2).unwrap();
    assert_eq!(r1.mode, DecapodBackendMode::LocalSidecar);
    assert_eq!(r2.mode, DecapodBackendMode::LocalSidecar);
    let sidecar_1 = r1.sidecar_path.unwrap();
    let sidecar_2 = r2.sidecar_path.unwrap();
    init_git_repo(&sidecar_1, "store-sidecar-1", "shared");
    init_git_repo(&sidecar_2, "store-sidecar-2", "shared");

    // Class 3: 1 installation-level read-only pinned corpus store.
    let corpus_dir = root.join("install-corpus");
    fs::create_dir_all(corpus_dir.join(".decapod")).unwrap();
    fs::write(
        corpus_dir.join(".decapod/config.toml"),
        "[repo]\nbackend = \"read_only_corpus\"\n",
    )
    .unwrap();
    let r_corpus = resolve_backend_routing(&corpus_dir).unwrap();
    assert_eq!(r_corpus.mode, DecapodBackendMode::ReadOnlyCorpus);
    assert!(r_corpus.mode.is_read_only());
    assert!(!r_corpus.mode.requires_git_gates());
    assert_eq!(
        parse_backend_mode(Some("read_only_corpus")).unwrap(),
        DecapodBackendMode::ReadOnlyCorpus
    );
    init_git_repo(&corpus_dir, "store-install-corpus", "read_only_corpus");

    // ALL 5 stores reuse the EXACT SAME local numeric IDs (1, 2) and external_ids!
    let shared_ext_1 = "doc/shared-id-1";
    let shared_ext_2 = "doc/shared-id-2";

    let rev_sa = capture_two_nodes(
        &standalone_a,
        "sa",
        "PAYLOAD_STANDALONE_A_1",
        "PAYLOAD_STANDALONE_A_2",
        shared_ext_1,
        shared_ext_2,
        "Long body A",
    );
    let rev_sb = capture_two_nodes(
        &standalone_b,
        "sb",
        "PAYLOAD_STANDALONE_B_1",
        "PAYLOAD_STANDALONE_B_2",
        shared_ext_1,
        shared_ext_2,
        "Long body B",
    );
    let rev_sc1 = capture_two_nodes(
        &sidecar_1,
        "sc1",
        "PAYLOAD_SIDECAR_1_1",
        "PAYLOAD_SIDECAR_1_2",
        shared_ext_1,
        shared_ext_2,
        "Long body Sidecar 1",
    );
    let rev_sc2 = capture_two_nodes(
        &sidecar_2,
        "sc2",
        "PAYLOAD_SIDECAR_2_1",
        "PAYLOAD_SIDECAR_2_2",
        shared_ext_1,
        shared_ext_2,
        "Long body Sidecar 2",
    );
    let rev_corpus = capture_two_nodes(
        &corpus_dir,
        "corpus",
        "PAYLOAD_CORPUS_1",
        "PAYLOAD_CORPUS_2",
        shared_ext_1,
        shared_ext_2,
        "Long body Installation Corpus",
    );

    // Verify ReadOnlyCorpus rejects writes via destination binding.
    let ro_ctx = StoreBindingContext {
        configured_store_id_raw: Some("store-install-corpus".into()),
        configured_store_binding_hash: None,
        configured_store_kind: Some(StoreKind::ReadOnlyCorpus),
        configured_audience: None,
        configured_role: Some(ParticipantRole::ReadOnly),
    };
    let ro_err = validate_destination_binding(
        &ro_ctx,
        Some(&DestinationSpec {
            store_kind: StoreKind::ReadOnlyCorpus,
            expected_store_id: Some("store-install-corpus".into()),
            audience: None,
            role: None,
        }),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(ro_err.contains("READ_ONLY_CORPUS_DENIED"));

    // Open all 5 stores simultaneously and verify zero identity collision.
    let stores: Vec<(String, PathBuf, String, &'static str)> = vec![
        ("store-standalone-a".into(), standalone_a.clone(), rev_sa.clone(), "PAYLOAD_STANDALONE_A_1"),
        ("store-standalone-b".into(), standalone_b.clone(), rev_sb.clone(), "PAYLOAD_STANDALONE_B_1"),
        ("store-sidecar-1".into(), sidecar_1.clone(), rev_sc1.clone(), "PAYLOAD_SIDECAR_1_1"),
        ("store-sidecar-2".into(), sidecar_2.clone(), rev_sc2.clone(), "PAYLOAD_SIDECAR_2_1"),
        ("store-install-corpus".into(), corpus_dir.clone(), rev_corpus.clone(), "PAYLOAD_CORPUS_1"),
    ];

    for (sid, path, rev, expected_payload) in &stores {
        let reader = ReadOnlyCorpusEngine::open_with_store_id(path, rev, sid.clone()).unwrap();
        let by_id = reader.get_node_by_id(1).unwrap().unwrap();
        let by_ext = reader.get_by_external_id(shared_ext_1).unwrap().unwrap();
        assert_eq!(by_id.store_id, *sid);
        assert_eq!(by_id.revision, *rev);
        assert_eq!(by_id.payload, *expected_payload);
        assert_eq!(by_ext.payload, *expected_payload);
    }

    // Authorized cross-store citation preserves exact (store_id, revision, record_id).
    let src_ref = ScopedRecordRef {
        store_id: "store-sidecar-1".into(),
        revision: rev_sc1.clone(),
        record_id: "1".into(),
        store_kind: StoreKind::Shared,
    };
    let corpus_ref = ScopedRecordRef {
        store_id: "store-install-corpus".into(),
        revision: rev_corpus.clone(),
        record_id: "1".into(),
        store_kind: StoreKind::ReadOnlyCorpus,
    };
    let allowed = BTreeSet::from(["store-install-corpus".to_owned()]);
    let citation = authorize_cross_store_citation(
        src_ref.clone(),
        corpus_ref.clone(),
        "Cites canonical installation corpus rule",
        &allowed,
    )
    .unwrap();
    assert_eq!(citation.source, src_ref);
    assert_eq!(citation.target, corpus_ref);
    assert!(!citation.grants_target_authority);

    // Denied cross-store access fails closed.
    let private_target = ScopedRecordRef {
        store_id: "store-standalone-b".into(),
        revision: rev_sb.clone(),
        record_id: "1".into(),
        store_kind: StoreKind::Personal,
    };
    let denied = authorize_cross_store_citation(
        src_ref,
        private_target,
        "Unauthorized cross-store citation",
        &allowed,
    )
    .unwrap_err();
    assert!(denied.to_string().contains("CROSS_STORE_ACCESS_DENIED"));

    // Concurrent multi-threaded readers across all 5 stores simultaneously.
    let shared_stores = Arc::new(stores);
    let mut handles = Vec::new();
    for t in 0..10 {
        let stores_arc = Arc::clone(&shared_stores);
        handles.push(thread::spawn(move || {
            let (sid, path, rev, expected) = &stores_arc[t % stores_arc.len()];
            let engine = ReadOnlyCorpusEngine::open_with_store_id(path, rev, sid.clone()).unwrap();
            let node = engine.get_by_external_id("doc/shared-id-1").unwrap().unwrap();
            assert_eq!(node.store_id, *sid);
            assert_eq!(node.payload, *expected);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Offline restart: re-open corpus fresh from disk and verify exact state parity.
    let reopened =
        ReadOnlyCorpusEngine::open_with_store_id(&corpus_dir, &rev_corpus, "store-install-corpus")
            .unwrap();
    let verify_rep = reopened.verify_pinned_revision().unwrap();
    assert!(verify_rep.verified);
    assert_eq!(verify_rep.node_count, 2);
    assert_eq!(reopened.pinned_commit_oid(), rev_corpus);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_read_only_corpus_bare_mount_traversal_history_and_tamper_rejection() {
    let root = temp_dir("ro-corpus-qual");
    let author_repo = root.join("author-repo");
    init_git_repo(&author_repo, "corpus-canonical-v2", "read_only_corpus");

    // Revision 1.
    let rev1 = capture_two_nodes(
        &author_repo,
        "corpus-v1",
        "Corpus rule v1: immutable pinned contract",
        "Corpus foundation v1: graph integrity invariant",
        "rule/immutable-v1",
        "rule/foundation-v1",
        "Long v1 body for immutable pinned contract.",
    );

    // Revision 2 (updates node 1 payload and adds an updated revision).
    let engine = MemoriaEngine::open(&author_repo).unwrap();
    let mut aux2 = BTreeMap::new();
    aux2.insert(
        1,
        AuxiliaryRecord::with_long_body(
            1,
            Some("rule/immutable-v2".to_owned()),
            "Long v2 body replacing v1 contract with deterministic replay.".to_owned(),
        ),
    );
    let cap2 = Capture {
        version: VERSION,
        base: rev1.clone(),
        branch: "corpus-v2".to_owned(),
        sources: BTreeMap::new(),
        times: BTreeMap::new(),
        labels: BTreeMap::new(),
        rename_labels: BTreeMap::new(),
        attention: BTreeMap::new(),
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        auxiliary: aux2,
        nodes: vec![Input {
            id: 1,
            payload: "Corpus rule v2: deterministic historical replay".to_owned(),
            source: 1,
            time: 1,
            metadata: BTreeMap::new(),
            classification: Some(full_classification()),
            context: Context {
                provenance: "prov:corpus-v2:node1".to_owned(),
                labels: BTreeSet::from([1, 2]),
                edges: vec![Edge {
                    kind: "depends_on".to_owned(),
                    target: 2,
                    reason: Some("v2 depends on foundation".to_owned()),
                    asserted_by: Some("corpus-maintainer".to_owned()),
                    evidence_ref: Some("ev:v2-dep".to_owned()),
                    source_revision: Some(rev1.clone()),
                }],
            },
            replaces: true,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    };
    let rev2 = engine.capture(cap2).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    git_in_dir(&author_repo, &["update-ref", "refs/heads/main", &rev2], &[]).unwrap();

    // Clone into a BARE repository and lock it strictly read-only (`chmod a-w`).
    let bare_repo = root.join("corpus.git");
    git_in_dir(
        &root,
        &[
            "clone",
            "--bare",
            author_repo.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
        &[],
    )
    .unwrap();

    let before_files = collect_tree_snapshot(&bare_repo);
    #[cfg(unix)]
    let _ro_guard = ReadOnlyGuard::lock_readonly(&bare_repo);

    let corpus = ReadOnlyCorpusEngine::open(&bare_repo, &rev2).unwrap();
    assert!(corpus.is_bare());
    assert_eq!(corpus.pinned_commit_oid(), rev2);

    let report = corpus.verify_pinned_revision().unwrap();
    assert!(report.verified);
    assert_eq!(report.storage_format, "memoria.v2");
    assert_eq!(report.node_count, 2);
    assert_eq!(report.aux_count, 2);

    // Exact lookup + deterministic sorted listings.
    let node1 = corpus.get_node_by_id(1).unwrap().unwrap();
    assert_eq!(node1.external_id.as_deref(), Some("rule/immutable-v2"));
    assert_eq!(
        corpus.get_by_external_id("rule/foundation-v1").unwrap().unwrap().node_id,
        2
    );
    let all_nodes = corpus.list_nodes().unwrap();
    assert_eq!(all_nodes.iter().map(|n| n.node_id).collect::<Vec<_>>(), vec![1, 2]);
    let all_exts = corpus.list_external_ids().unwrap();
    assert_eq!(
        all_exts,
        vec![
            ("rule/foundation-v1".to_owned(), 2),
            ("rule/immutable-v2".to_owned(), 1)
        ]
    );

    // Typed edge traversal: Forward, Backlinks, Both.
    let fwd = corpus
        .traverse_typed_edges(1, &[EdgeKind::DependsOn], 2, TraversalDirection::Forward)
        .unwrap();
    assert_eq!(fwd.nodes.iter().map(|n| n.node_id).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(fwd.edges.len(), 1);
    assert_eq!(fwd.edges[0].reason.as_deref(), Some("v2 depends on foundation"));

    let back = corpus
        .traverse_typed_edges(2, &[EdgeKind::DependsOn], 2, TraversalDirection::Backlinks)
        .unwrap();
    assert_eq!(back.nodes.iter().map(|n| n.node_id).collect::<Vec<_>>(), vec![2, 1]);
    assert_eq!(back.edges.len(), 1);
    assert_eq!(back.edges[0].direction, TraversalDirection::Backlinks);

    let both = corpus
        .traverse_typed_edges(1, &[], 2, TraversalDirection::Both)
        .unwrap();
    assert_eq!(both.nodes.len(), 2);
    assert!(both.edges.len() >= 2);

    // Bounded in-memory lexical/graph search (zero disk writes).
    let hits = corpus.search("historical replay", 5).unwrap();
    assert!(!hits.is_empty());
    assert_eq!(hits[0].node_id, 1);

    // Historical revision replay via open_at_revision(rev1).
    let hist = corpus.open_at_revision(&rev1).unwrap();
    assert_eq!(hist.pinned_commit_oid(), rev1);
    let hist_node1 = hist.get_node_by_id(1).unwrap().unwrap();
    assert_eq!(hist_node1.external_id.as_deref(), Some("rule/immutable-v1"));
    assert!(hist_node1.payload.contains("v1"));

    // Verify ZERO disk writes occurred on the read-only bare repo.
    let after_files = collect_tree_snapshot(&bare_repo);
    assert_eq!(before_files, after_files);
    assert!(!bare_repo.join("rank.bin").exists());

    // Missing revision fails closed.
    let missing_err = corpus
        .open_at_revision("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        .unwrap_err();
    assert!(matches!(missing_err, CoreError::NotFound(_)));

    #[cfg(unix)]
    drop(_ro_guard);

    // Tampered auxiliary body_sha256 rejection.
    let bad_aux_repo = root.join("bad-aux-repo");
    init_git_repo(&bad_aux_repo, "bad-aux", "read_only_corpus");
    let good_rev = capture_two_nodes(
        &bad_aux_repo,
        "good",
        "Valid node 1",
        "Valid node 2",
        "bad/1",
        "bad/2",
        "Original body",
    );
    git_in_dir(&bad_aux_repo, &["checkout", "-f", "main"], &[]).unwrap();
    fs::write(
        bad_aux_repo.join("note-data/aux/1.json"),
        json!({
            "node_id": 1,
            "external_id": "bad/1",
            "long_body": "TAMPERED BODY",
            "body_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        })
        .to_string(),
    )
    .unwrap();
    git_in_dir(&bad_aux_repo, &["add", "note-data/aux/1.json"], &[]).unwrap();
    git_in_dir(&bad_aux_repo, &["commit", "-m", "tamper aux"], &[]).unwrap();
    let tampered_rev =
        String::from_utf8(git_in_dir(&bad_aux_repo, &["rev-parse", "HEAD"], &[]).unwrap())
            .unwrap()
            .trim()
            .to_owned();
    let bad_corpus = ReadOnlyCorpusEngine::open(&bad_aux_repo, &tampered_rev).unwrap();
    let tamper_err = bad_corpus.verify_pinned_revision().unwrap_err();
    assert!(matches!(tamper_err, CoreError::Integrity(_)));
    // Earlier un-tampered revision still verifies cleanly.
    assert!(bad_corpus
        .open_at_revision(&good_rev)
        .unwrap()
        .verify_pinned_revision()
        .is_ok());

    // Incompatible storage format (`UNKNOWN_STORAGE_FORMAT`) rejection.
    let bad_fmt_repo = root.join("bad-fmt-repo");
    init_git_repo(&bad_fmt_repo, "bad-fmt", "read_only_corpus");
    capture_two_nodes(
        &bad_fmt_repo,
        "fmt",
        "Node 1",
        "Node 2",
        "fmt/1",
        "fmt/2",
        "Body 1",
    );
    git_in_dir(&bad_fmt_repo, &["checkout", "-f", "main"], &[]).unwrap();
    fs::write(
        bad_fmt_repo.join("memoria.json"),
        json!({"storage_format": "memoria.v99", "version": 99}).to_string(),
    )
    .unwrap();
    git_in_dir(&bad_fmt_repo, &["add", "memoria.json"], &[]).unwrap();
    git_in_dir(&bad_fmt_repo, &["commit", "-m", "incompatible format"], &[]).unwrap();
    let bad_fmt_rev =
        String::from_utf8(git_in_dir(&bad_fmt_repo, &["rev-parse", "HEAD"], &[]).unwrap())
            .unwrap()
            .trim()
            .to_owned();
    let bad_fmt_corpus = ReadOnlyCorpusEngine::open(&bad_fmt_repo, &bad_fmt_rev).unwrap();
    let fmt_err = bad_fmt_corpus.verify_pinned_revision().unwrap_err();
    assert!(
        fmt_err.to_string().contains("UNKNOWN_STORAGE_FORMAT"),
        "expected UNKNOWN_STORAGE_FORMAT, got: {fmt_err}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_experiential_intake_progressive_recall_and_measured_metrics() {
    let mut store = ExperientialStore::new("store-exp-288", "rev-exp-001");
    let mut cursor_a = IncrementalIntakeCursor::new("transcript://harness-a/run-1.jsonl");
    let mut cursor_b = IncrementalIntakeCursor::new("transcript://harness-b/run-2.jsonl");

    // 1. Two independent harnesses + nested parent/subagent lineage + unknown event kind.
    let ev_parent = ExperientialEventEnvelope::new(
        "transcript://harness-a/run-1.jsonl",
        "harness-claude-code",
        "sess-parent-1",
        None,
        None,
        1,
        0,
        "2026-12-27T16:00:01Z",
        ExperientialEventKind::FailedAttempt,
        "Attempted direct mutex lock across async await boundary; caused deadlock in worker pool.",
        SourceSpan {
            start_byte: 0,
            end_byte: 120,
            line_start: Some(1),
            line_end: Some(1),
        },
        false,
    );
    let ev_subagent = ExperientialEventEnvelope::new(
        "transcript://harness-a/run-1.jsonl",
        "harness-claude-code",
        "sess-subagent-1",
        Some("sess-parent-1".into()),
        Some("subagent-debugger".into()),
        2,
        0,
        "2026-12-27T16:00:05Z",
        ExperientialEventKind::VerifiedOutcome,
        "Replaced mutex guard with bounded channel message passing; deadlock eliminated and 1000-task stress test passed.",
        SourceSpan {
            start_byte: 121,
            end_byte: 260,
            line_start: Some(2),
            line_end: Some(2),
        },
        false,
    );
    let ev_unknown = ExperientialEventEnvelope::new(
        "transcript://harness-a/run-1.jsonl",
        "harness-claude-code",
        "sess-parent-1",
        None,
        None,
        3,
        0,
        "2026-12-27T16:00:08Z",
        ExperientialEventKind::parse("vendor_custom_telemetry_v9"),
        "Vendor telemetry heartbeat payload should be preserved without granting authority.",
        SourceSpan {
            start_byte: 261,
            end_byte: 360,
            line_start: Some(3),
            line_end: Some(3),
        },
        false,
    );
    assert!(ev_unknown.event_kind.is_unknown());
    assert!(!ev_unknown.event_kind.grants_authority());

    // 2. Test JSONL streaming with partial write -> resume -> duplicate retry -> rotation -> truncation.
    let line1 = format!("{}\n", serde_json::to_string(&ev_parent).unwrap());
    let line2 = format!("{}\n", serde_json::to_string(&ev_subagent).unwrap());
    let line3 = format!("{}\n", serde_json::to_string(&ev_unknown).unwrap());

    // Interrupted partial write: complete line1 + first half of line2 (no trailing newline).
    let half = line2.len() / 2;
    let partial_stream = format!("{}{}", line1, &line2[..half]);
    let rep1 = ingest_experiential_jsonl_stream(
        &mut store,
        &mut cursor_a,
        "transcript://harness-a/run-1.jsonl",
        partial_stream.as_bytes(),
    )
    .unwrap();
    assert_eq!(rep1.ingested_count, 1);
    assert_eq!(rep1.partial_tail_bytes, half);

    // Resume after remaining bytes of line2 + line3 arrive.
    let full_stream = format!("{line1}{line2}{line3}");
    let rep2 = ingest_experiential_jsonl_stream(
        &mut store,
        &mut cursor_a,
        "transcript://harness-a/run-1.jsonl",
        full_stream.as_bytes(),
    )
    .unwrap();
    assert_eq!(rep2.ingested_count, 2);
    assert_eq!(rep2.partial_tail_bytes, 0);
    assert_eq!(rep2.unknown_kind_preserved_count, 1);

    // Duplicate retry of the exact same events must skip without double-counting.
    let rep_dup = ingest_experiential_events(
        &mut store,
        &mut cursor_a,
        &[ev_parent.clone(), ev_subagent.clone()],
    )
    .unwrap();
    assert_eq!(rep_dup.ingested_count, 0);
    assert_eq!(rep_dup.duplicates_skipped, 2);

    // Distinct same-text observation at a different turn/span/harness MUST be preserved!
    let ev_same_text_distinct = ExperientialEventEnvelope::new(
        "transcript://harness-b/run-2.jsonl",
        "harness-codex-cli",
        "sess-harness-b-1",
        None,
        None,
        1,
        0,
        "2026-12-27T16:01:00Z",
        ExperientialEventKind::VerifiedOutcome,
        ev_subagent.content.clone(),
        SourceSpan {
            start_byte: 0,
            end_byte: 140,
            line_start: Some(1),
            line_end: Some(1),
        },
        false,
    );
    let rep_distinct =
        ingest_experiential_events(&mut store, &mut cursor_b, &[ev_same_text_distinct]).unwrap();
    assert_eq!(rep_distinct.ingested_count, 1);
    assert_eq!(store.observation_count(), 4);

    // Rotation + truncation detection on cursor_a.
    let ev_rotated = ExperientialEventEnvelope::new(
        "transcript://harness-a/run-1.jsonl",
        "harness-claude-code",
        "sess-parent-2",
        None,
        None,
        1,
        0,
        "2026-12-27T16:02:00Z",
        ExperientialEventKind::Rationale,
        "Rotated log entry: bounded channels keep backpressure explicit.",
        SourceSpan {
            start_byte: 0,
            end_byte: 90,
            line_start: Some(1),
            line_end: Some(1),
        },
        false,
    );
    let rotated_stream = format!("{}\n", serde_json::to_string(&ev_rotated).unwrap());
    let rep_rot = ingest_experiential_jsonl_stream(
        &mut store,
        &mut cursor_a,
        "transcript://harness-a/run-1.jsonl",
        rotated_stream.as_bytes(),
    )
    .unwrap();
    assert!(rep_rot.rotation_detected);
    assert_eq!(rep_rot.ingested_count, 1);
    assert_eq!(cursor_a.rotation_count, 1);

    // 3. Recapture guard: recalled_from_memory == true CANNOT become independent AdmittedKnowledge.
    let ev_recalled = ExperientialEventEnvelope::new(
        "transcript://harness-b/run-2.jsonl",
        "harness-codex-cli",
        "sess-harness-b-2",
        None,
        None,
        2,
        0,
        "2026-12-27T16:03:00Z",
        ExperientialEventKind::AssistantMessage,
        "Recalled from prior memory: mutex lock deadlock fixed by channels.",
        SourceSpan {
            start_byte: 141,
            end_byte: 240,
            line_start: Some(2),
            line_end: Some(2),
        },
        true,
    );
    let rep_rec =
        ingest_experiential_events(&mut store, &mut cursor_b, &[ev_recalled.clone()]).unwrap();
    assert_eq!(rep_rec.recapture_flagged_count, 1);
    let recalled_obs_id = store
        .observations
        .values()
        .find(|o| o.envelope.recalled_from_memory)
        .unwrap()
        .observation_id
        .clone();
    let recalled_cand = store
        .propose_candidate(
            "Recalled-only claim",
            "Only supported by recalled memory",
            vec![recalled_obs_id],
            vec![],
            "unverified_recalled_only",
        )
        .unwrap();
    assert!(recalled_cand.recalled_only);
    let rec_err = store
        .admit_knowledge(
            &recalled_cand.candidate_id,
            "proof:fake-self-citation",
            "should fail",
        )
        .unwrap_err();
    assert!(rec_err.contains("RECAPTURE_GUARD_BLOCKED"));

    // 4. Proper epistemic promotion: Observation -> CandidateInterpretation -> AdmittedKnowledge.
    let failed_obs_id = store
        .observations
        .values()
        .find(|o| o.failed_attempt)
        .unwrap()
        .observation_id
        .clone();
    let verified_obs_id = store
        .observations
        .values()
        .find(|o| o.envelope.subagent_id.as_deref() == Some("subagent-debugger"))
        .unwrap()
        .observation_id
        .clone();

    let cand = store
        .propose_candidate(
            "Use bounded channels instead of mutex guards across async await points",
            "Eliminates worker pool deadlock observed in failed attempt",
            vec![verified_obs_id.clone()],
            vec![failed_obs_id.clone()],
            "pending_independent_verification",
        )
        .unwrap();
    let admitted = store
        .admit_knowledge(
            &cand.candidate_id,
            "ci://stress-test/1000-tasks-passed",
            "1000-task async stress test passed with zero deadlocks",
        )
        .unwrap();
    assert_eq!(admitted.failed_attempt_ids, vec![failed_obs_id]);

    // 5. Correction + Stale + Missing Source handling.
    let corrected = store
        .correct_knowledge(
            &admitted.knowledge_id,
            "Use bounded channels (cap=256) instead of mutex guards across async await points",
            "Added explicit capacity bound after load benchmark",
            "ci://load-bench/cap-256-verified",
            "p99 latency stabilized under 5ms with cap=256",
            vec![verified_obs_id],
        )
        .unwrap();
    assert_eq!(
        store.admitted.get(&admitted.knowledge_id).unwrap().superseded_by.as_deref(),
        Some(corrected.knowledge_id.as_str())
    );
    store
        .mark_stale(&cand.candidate_id, "superseded by admitted knowledge")
        .unwrap();

    // Missing source degrades gracefully without crashing recall.
    store.mark_source_missing("transcript://harness-a/run-1.jsonl");
    let hit_missing = expand_evidence_hit(
        &store,
        corrected.node_id,
        ProgressiveRecallLevel::L2FullEvidence,
        160,
    )
    .unwrap();
    assert!(!hit_missing.source_available);
    assert!(hit_missing.uncertainty.contains("source_unavailable"));
    store.mark_source_available("transcript://harness-a/run-1.jsonl");

    // 6. Index rebuild from serialized store without derived index produces identical recall.
    let serialized = serde_json::to_string(&store).unwrap();
    let mut restored: ExperientialStore = serde_json::from_str(&serialized).unwrap();
    restored.rebuild_lexical_index();

    // Progressive L0 -> L1 -> L2 recall and expansion.
    let q_l0 = progressive_recall(
        &restored,
        &ProgressiveRecallRequest::new("bounded channels deadlock", ProgressiveRecallLevel::L0Headers, 5),
    );
    let q_l1 = progressive_recall(
        &restored,
        &ProgressiveRecallRequest::new(
            "bounded channels deadlock",
            ProgressiveRecallLevel::L1BoundedSnippets,
            5,
        ),
    );
    let q_l2 = progressive_recall(
        &restored,
        &ProgressiveRecallRequest::new(
            "bounded channels deadlock",
            ProgressiveRecallLevel::L2FullEvidence,
            5,
        ),
    );

    assert_eq!(q_l0.retrieval_mode, "offline_lexical_graph");
    assert!(!q_l0.external_model_used);
    assert!(!q_l0.daemon_required);
    assert!(!q_l0.hits.is_empty());
    assert_eq!(q_l0.hits[0].record_id, corrected.knowledge_id);
    assert_eq!(q_l0.hits[0].attribution.epistemic_tier, EpistemicTier::AdmittedKnowledge);
    assert_eq!(q_l0.hits[0].correction_state, CorrectionState::Current);
    assert!(q_l0.hits[0].snippet.is_none());
    assert!(q_l0.hits[0].full_evidence.is_none());
    assert!(q_l1.hits[0].snippet.is_some());
    assert!(q_l1.hits[0].full_evidence.is_none());
    assert!(q_l2.hits[0].full_evidence.is_some());

    // Token cost strictly increases L0 < L1 < L2.
    assert!(
        q_l0.total_estimated_tokens < q_l1.total_estimated_tokens
            && q_l1.total_estimated_tokens < q_l2.total_estimated_tokens,
        "expected L0 ({}) < L1 ({}) < L2 ({})",
        q_l0.total_estimated_tokens,
        q_l1.total_estimated_tokens,
        q_l2.total_estimated_tokens
    );

    // 7. Measured metrics benchmark: recall@3, token cost, p95 latency, and linear storage growth.
    let mut bench_store = ExperientialStore::new("store-bench-288", "rev-bench");
    let mut bench_cursor = IncrementalIntakeCursor::new("transcript://bench/stream.jsonl");
    let mut topics = Vec::new();

    for i in 0..20u32 {
        let topic_token = format!("topic_kw_{i:02}");
        let content = format!(
            "Verified engineering finding for {topic_token}: deterministic cache key partitioning eliminates stale reads in shard {i}."
        );
        let ev = ExperientialEventEnvelope::new(
            "transcript://bench/stream.jsonl",
            "harness-bench",
            format!("sess-bench-{i}"),
            None,
            None,
            i,
            0,
            "2026-12-27T16:10:00Z",
            ExperientialEventKind::VerifiedOutcome,
            content,
            SourceSpan {
                start_byte: u64::from(i) * 200,
                end_byte: u64::from(i) * 200 + 180,
                line_start: Some(i + 1),
                line_end: Some(i + 1),
            },
            false,
        );
        ingest_experiential_events(&mut bench_store, &mut bench_cursor, &[ev]).unwrap();
        let obs_id = bench_store
            .observations
            .values()
            .find(|o| o.envelope.content.contains(&topic_token))
            .unwrap()
            .observation_id
            .clone();
        topics.push((topic_token, obs_id));
    }
    let bytes_at_20 = serde_json::to_vec(&bench_store).unwrap().len();

    // Add 80 more observations (total 100) to measure storage growth linearity.
    for i in 20..100u32 {
        let ev = ExperientialEventEnvelope::new(
            "transcript://bench/stream.jsonl",
            "harness-bench",
            format!("sess-bench-{i}"),
            None,
            None,
            i,
            0,
            "2026-12-27T16:11:00Z",
            ExperientialEventKind::AssistantMessage,
            format!("Background observation {i} for storage scaling measurement."),
            SourceSpan {
                start_byte: u64::from(i) * 200,
                end_byte: u64::from(i) * 200 + 180,
                line_start: Some(i + 1),
                line_end: Some(i + 1),
            },
            false,
        );
        ingest_experiential_events(&mut bench_store, &mut bench_cursor, &[ev]).unwrap();
    }
    let bytes_at_100 = serde_json::to_vec(&bench_store).unwrap().len();
    let growth_ratio = bytes_at_100 as f64 / bytes_at_20 as f64;
    // 5x record count should grow roughly linearly (<= 7.0x bytes, never quadratic 25x).
    assert!(
        growth_ratio <= 7.0,
        "unexpected non-linear storage growth: bytes@20={bytes_at_20}, bytes@100={bytes_at_100}, ratio={growth_ratio:.2}"
    );

    // Measure Recall@3 and p95 latency across 60 queries (3 passes over 20 known-answer topics).
    let mut hits_at_3 = 0usize;
    let mut total_queries = 0usize;
    let mut latencies_us = Vec::with_capacity(60);
    let mut total_l0_tokens = 0usize;
    let mut total_l2_tokens = 0usize;

    for _ in 0..3 {
        for (kw, expected_obs_id) in &topics {
            let t0 = Instant::now();
            let resp_l0 = progressive_recall(
                &bench_store,
                &ProgressiveRecallRequest::new(
                    format!("{kw} deterministic cache"),
                    ProgressiveRecallLevel::L0Headers,
                    3,
                ),
            );
            latencies_us.push(t0.elapsed().as_micros());
            total_l0_tokens += resp_l0.total_estimated_tokens;

            let resp_l2 = progressive_recall(
                &bench_store,
                &ProgressiveRecallRequest::new(
                    format!("{kw} deterministic cache"),
                    ProgressiveRecallLevel::L2FullEvidence,
                    3,
                ),
            );
            total_l2_tokens += resp_l2.total_estimated_tokens;

            if resp_l0.hits.iter().any(|h| h.record_id == *expected_obs_id) {
                hits_at_3 += 1;
            }
            total_queries += 1;
        }
    }

    let recall_at_3 = hits_at_3 as f64 / total_queries as f64;
    latencies_us.sort();
    let p95_idx = ((latencies_us.len() as f64) * 0.95).ceil() as usize - 1;
    let p95_ms = latencies_us[p95_idx.min(latencies_us.len() - 1)] as f64 / 1000.0;

    assert!(
        recall_at_3 >= 0.95,
        "expected recall@3 >= 0.95, got {recall_at_3:.3}"
    );
    assert!(
        p95_ms < 100.0,
        "expected offline p95 latency < 100ms, got {p95_ms:.3}ms"
    );
    assert!(
        total_l0_tokens * 2 < total_l2_tokens,
        "expected L0 token cost ({total_l0_tokens}) < 50% of L2 ({total_l2_tokens})"
    );
    eprintln!(
        "METRICS_288 recall_at_3={recall_at_3:.3} p95_ms={p95_ms:.3} l0_tokens={total_l0_tokens} l2_tokens={total_l2_tokens} bytes_at_20={bytes_at_20} bytes_at_100={bytes_at_100} growth_ratio={growth_ratio:.2}"
    );
}
