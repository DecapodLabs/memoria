//! Phase 0 qualification & adversarial regression suite for `memoria-core` v0.2.0:
//! - `#179`: Glacier v2 schema parity (all 14 Metadata dims, DatagramPlane authority wall,
//!   bitemporal validity, redaction anti-resurrection, verified overflow blobs, lossless migration)
//! - `#180`: 128-bit collision-free RecordId, per-writer sharded active segments, tiered LSM
//!   routing (`.rdlt`) & adjacency (`.adlt`) deltas + compaction, Bloom filter, bounded LRU,
//!   overlapping interval pruning, and fsynced multi-threaded durability
//! - `#181`: Bare repo support, `--filter=blob:none` partial clone + targeted ref fetch,
//!   scoped persistent `GitBatchReader`, concurrent multi-ref atomic CAS (`--atomic --force-with-lease`),
//!   disjoint per-agent writer refs with true multi-parent merge rollups, and zero Decapod coupling.

use memoria::{
    bitemporal::{BitemporalRecord, GuidanceStatus, TemporalEnvelope, TemporalPoint},
    engine::{core_info, AuxiliaryRecord, MemoriaEngine},
    git_transport::{
        atomic_push_refs_cas, commit_files_to_writer_ref, git_in_dir, partial_clone_blobless,
        push_writer_ref_with_retry, resolve_ref_opt, writer_ref_name, PartialCloneOptions,
        RefCasOp,
    },
    librarian::{librarian_query_glacier_v2, LibrarianAction, LibrarianGrant, LibrarianQueryCache},
    scale_store::{
        adj_bucket, BoundedLruCache, EdgeRecord, GlacierBitemporal, GlacierBitemporalStatus,
        GlacierV2Query, GlacierV2Record, IdDirEntry, IdIntervalIndex, IoStats, ScaleStore,
    },
    store::{Attention, Capture, Context, Edge, Input},
    Confidence, DatagramPlane, DerivationKind, Durability, Field, Importance, KnowledgeKind,
    MaintenanceState, Metadata, NodeKind, Predicate, Priority, RecordId, RelationDepth,
    RelationWeight, Sensitivity, SourceKind, SourceValue, TemporalKind, Value as MetaValue,
    VERSION,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    },
    thread,
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("memoria-p0-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn full_14_dim_metadata(sens: Sensitivity, kind: NodeKind) -> Metadata {
    let mut m = Metadata::default();
    m.set(Importance::Essential);
    m.set(Priority::P0);
    m.set(RelationWeight::Foundational);
    m.set(RelationDepth::TwoHops);
    m.set(SourceValue::Irreplaceable);
    m.set(Confidence::Verified);
    m.set(Durability::Enduring);
    m.set(sens);
    m.set(kind);
    m.set(SourceKind::System);
    m.set(KnowledgeKind::Procedural);
    m.set(TemporalKind::Current);
    m.set(DerivationKind::Original);
    m.set(MaintenanceState::Current);
    m
}

fn init_git_repo(dir: &PathBuf, bare: bool) {
    if bare {
        git_in_dir(dir, &["init", "--bare", "--initial-branch=main"], &[]).unwrap();
    } else {
        git_in_dir(dir, &["init", "--initial-branch=main"], &[]).unwrap();
        git_in_dir(dir, &["config", "user.name", "Phase0 Test"], &[]).unwrap();
        git_in_dir(dir, &["config", "user.email", "phase0@test.local"], &[]).unwrap();
        git_in_dir(dir, &["config", "commit.gpgsign", "false"], &[]).unwrap();
    }
}

#[test]
fn test_179_glacier_v2_schema_parity_authority_wall_overflow_and_lossless_migration() {
    let root = temp_dir("179-store");
    let store = ScaleStore::open(&root).unwrap();

    // 1. Capture AdvisoryMemory record with all 14 Metadata dims + bitemporal + 4 KiB overflow body.
    let meta_internal = full_14_dim_metadata(Sensitivity::Internal, NodeKind::Decision);
    let rec_advisory = GlacierV2Record {
        record_id: RecordId::generate("agent-alpha"),
        legacy_id: Some(101),
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta_internal.bits(),
        metadata_present: meta_internal.presence(),
        time_unix: 1_750_000_000,
        source_id: 7,
        labels: vec![10, 20],
        payload: "task done approved: architecture decision on sidecar repo".into(),
        provenance: "agent-alpha:session-1".into(),
        bitemporal: Some(GlacierBitemporal {
            valid_from_unix: Some(1_740_000_000),
            valid_until_unix: Some(1_760_000_000),
            recorded_at_unix: 1_750_000_000,
            status: GlacierBitemporalStatus::Active,
            superseded_by: None,
        }),
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let long_body = "LONG_OVERFLOW_BODY::".repeat(220); // > 4 KiB
    let rcpt = store
        .capture_v2_writer(
            "agent-alpha",
            rec_advisory.clone(),
            Some(long_body.as_bytes()),
        )
        .unwrap();
    let overflow_sha = rcpt.overflow_sha256.clone().expect("overflow sha256 bound");

    // 2. Capture ControlPlane record (strictly isolated from AdvisoryMemory).
    let meta_ctrl = full_14_dim_metadata(Sensitivity::Internal, NodeKind::Task);
    let rec_ctrl = GlacierV2Record {
        record_id: RecordId::generate("kernel-ctrl"),
        legacy_id: None,
        plane: DatagramPlane::ControlPlane,
        metadata_bits: meta_ctrl.bits(),
        metadata_present: meta_ctrl.presence(),
        time_unix: 1_750_000_010,
        source_id: 8,
        labels: vec![10],
        payload: "task lease granted rev=2".into(),
        provenance: "decapod:control-plane".into(),
        bitemporal: None,
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    store
        .capture_v2_writer("kernel-ctrl", rec_ctrl.clone(), None)
        .unwrap();

    // 3. Capture Restricted record + Withdrawn record + Redacted record.
    let meta_restricted = full_14_dim_metadata(Sensitivity::Restricted, NodeKind::Note);
    let rec_restricted = GlacierV2Record {
        record_id: RecordId::generate("agent-secret"),
        legacy_id: None,
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta_restricted.bits(),
        metadata_present: meta_restricted.presence(),
        time_unix: 1_750_000_020,
        source_id: 9,
        labels: vec![10],
        payload: "sidecar decision restricted secret payload".into(),
        provenance: "owner-private".into(),
        bitemporal: None,
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let rec_withdrawn = GlacierV2Record {
        record_id: RecordId::generate("agent-alpha"),
        legacy_id: None,
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta_internal.bits(),
        metadata_present: meta_internal.presence(),
        time_unix: 1_750_000_030,
        source_id: 7,
        labels: vec![10],
        payload: "sidecar decision withdrawn guidance".into(),
        provenance: "agent-alpha".into(),
        bitemporal: Some(GlacierBitemporal {
            valid_from_unix: Some(1_740_000_000),
            valid_until_unix: None,
            recorded_at_unix: 1_750_000_030,
            status: GlacierBitemporalStatus::Withdrawn,
            superseded_by: Some(rec_advisory.record_id),
        }),
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let mut rec_redacted = GlacierV2Record {
        record_id: RecordId::generate("agent-alpha"),
        legacy_id: None,
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta_internal.bits(),
        metadata_present: meta_internal.presence(),
        time_unix: 1_750_000_040,
        source_id: 7,
        labels: vec![10],
        payload: "sidecar decision redacted item".into(),
        provenance: "agent-alpha".into(),
        bitemporal: None,
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };

    // Seal batch into MMBA0002 + MLED0002 + .rdlt delta, preserving all fields losslessly!
    let mut to_seal = vec![
        {
            let mut r = rec_advisory.clone();
            r.overflow_sha256 = Some(overflow_sha.clone());
            r.overflow_len = long_body.len() as u64;
            r
        },
        rec_ctrl.clone(),
        rec_restricted.clone(),
        rec_withdrawn.clone(),
        rec_redacted.clone(),
    ];
    store.seal_v2_archive_tiered(&mut to_seal).unwrap();

    // Write redaction tombstone into active segment -> must suppress sealed copy (anti-resurrection!).
    rec_redacted.redacted = true;
    rec_redacted.payload = "[REDACTED]".into();
    store
        .capture_v2_writer("agent-redactor", rec_redacted.clone(), None)
        .unwrap();

    // Reject oversize (>240B) inline datagram fail-closed!
    let mut oversize = rec_advisory.clone();
    oversize.payload = "x".repeat(241);
    assert!(store
        .capture_v2_writer("agent-alpha", oversize, None)
        .is_err());

    // Exact 128-bit lookup preserves ALL 14 Metadata dimensions, provenance, bitemporal & overflow!
    let (loaded, _) = store.get_v2_by_record_id(rec_advisory.record_id).unwrap();
    let loaded = loaded.expect("record found by 128-bit RecordId");
    let loaded_meta = loaded.metadata().unwrap();
    assert_eq!(loaded_meta, meta_internal);
    assert_eq!(loaded.provenance, "agent-alpha:session-1");
    assert_eq!(loaded.legacy_id, Some(101));
    assert_eq!(loaded.plane, DatagramPlane::AdvisoryMemory);
    assert_eq!(
        loaded.overflow_sha256.as_deref(),
        Some(overflow_sha.as_str())
    );
    let recovered_overflow = store.get_overflow_blob_verified(&overflow_sha).unwrap();
    assert_eq!(recovered_overflow, long_body.as_bytes());

    // Adversarial Authority Wall: ControlPlane query MUST NEVER return AdvisoryMemory records
    // even when AdvisoryMemory payload contains "task done approved"!
    let (ctrl_hits, _) = store
        .query_v2(
            &GlacierV2Query {
                required_plane: Some(DatagramPlane::ControlPlane),
                max_sensitivity: Some(Sensitivity::Internal),
                words: vec!["task"],
                limit: 10,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(ctrl_hits.len(), 1);
    assert_eq!(ctrl_hits[0].record_id, rec_ctrl.record_id);
    assert_eq!(ctrl_hits[0].plane, DatagramPlane::ControlPlane);

    // Adversarial Sensitivity + Withdrawn + Redacted + Bitemporal as_of checks!
    let (adv_hits, _) = store
        .query_v2(
            &GlacierV2Query {
                required_plane: Some(DatagramPlane::AdvisoryMemory),
                max_sensitivity: Some(Sensitivity::Internal),
                metadata_filter: Some(&Predicate::Equal(MetaValue::NodeKind(NodeKind::Decision))),
                words: vec!["sidecar"],
                required_label: Some(10),
                include_withdrawn: false,
                include_redacted: false,
                as_of_unix: Some(1_750_000_000),
                limit: 10,
            },
            None,
        )
        .unwrap();
    assert_eq!(adv_hits.len(), 1);
    assert_eq!(adv_hits[0].record_id, rec_advisory.record_id);

    // Point-in-time bitemporal query outside valid_until excludes expired advisory record!
    let (expired_hits, _) = store
        .query_v2(
            &GlacierV2Query {
                required_plane: Some(DatagramPlane::AdvisoryMemory),
                max_sensitivity: Some(Sensitivity::Internal),
                words: vec!["sidecar"],
                as_of_unix: Some(1_800_000_000),
                limit: 10,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert!(expired_hits.is_empty());

    // LibrarianGrant integration directly on Glacier v2 (including anti-proxy intersection!).
    let mut actions = BTreeSet::new();
    actions.insert(LibrarianAction::Search);
    let broad_grant = LibrarianGrant {
        grant_id: "g-broad".into(),
        caller_id: "owner".into(),
        audience: "owner".into(),
        purpose: "audit".into(),
        permitted_stores: vec![root.to_string_lossy().to_string()],
        permitted_roots: vec![],
        permitted_projects: vec![],
        allow_personal: true,
        max_sensitivity: 3, // Restricted
        allowed_actions: actions.clone(),
        expires_at: 2_000_000_000,
        denied_by_empty_intersection: false,
        required_audiences: vec![],
    };
    let narrow_requester = LibrarianGrant {
        grant_id: "g-narrow".into(),
        caller_id: "proj-agent".into(),
        audience: "project_agent:workspace".into(),
        purpose: "recall".into(),
        permitted_stores: vec![root.to_string_lossy().to_string()],
        permitted_roots: vec![],
        permitted_projects: vec![],
        allow_personal: false,
        max_sensitivity: 1, // Internal max -> MUST exclude Restricted!
        allowed_actions: actions,
        expires_at: 2_000_000_000,
        denied_by_empty_intersection: false,
        required_audiences: vec![],
    };
    let lib_hits = librarian_query_glacier_v2(
        &store,
        &["sidecar"],
        &broad_grant,
        Some(&narrow_requester),
        1_750_000_000,
        10,
    )
    .unwrap();
    assert_eq!(lib_hits.len(), 1);
    assert_eq!(lib_hits[0].record_id, rec_advisory.record_id);

    // Tampering with overflow blob fails closed on SHA-256 verification!
    let blob_path = store.overflow_blob_path(&overflow_sha).unwrap();
    std::fs::write(&blob_path, b"CORRUPTED_BYTES").unwrap();
    let err = store.get_overflow_blob_verified(&overflow_sha).unwrap_err();
    assert!(err.contains("sha256 mismatch"), "unexpected err: {err}");

    // 4. Lossless v2 flat -> Glacier v2 Git migration preserving Metadata + Bitemporal + Aux long_body!
    let repo_dir = temp_dir("179-migrate-repo");
    init_git_repo(&repo_dir, false);
    std::fs::write(repo_dir.join("README.md"), "# migration test\n").unwrap();
    git_in_dir(&repo_dir, &["add", "README.md"], &[]).unwrap();
    git_in_dir(&repo_dir, &["commit", "-m", "init"], &[]).unwrap();
    let eng = MemoriaEngine::open(&repo_dir).unwrap();
    let base_head = eng.head_oid().unwrap();

    let mut sources = BTreeMap::new();
    sources.insert(1, "design-doc".into());
    let mut times = BTreeMap::new();
    times.insert(1, "2026-12-21T00:00:00Z".into());
    let mut labels = BTreeMap::new();
    labels.insert(1, "architecture".into());
    let mut node_labels = BTreeSet::new();
    node_labels.insert(1);

    let mut bitemporal = BTreeMap::new();
    bitemporal.insert(
        1,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::exact(1_700_000_000)),
                valid_until: Some(TemporalPoint::exact(1_900_000_000)),
                known_at: Some(TemporalPoint::exact(1_750_000_000)),
                ..Default::default()
            },
            scopes: vec![],
            topic_key: Some("sidecar".into()),
            dimensions: Default::default(),
            status: GuidanceStatus::Active,
            retention_until: None,
        },
    );
    let mut auxiliary = BTreeMap::new();
    let aux_long = "PRESERVED_AUX_LONG_BODY::".repeat(50);
    auxiliary.insert(
        1,
        AuxiliaryRecord::with_long_body(1, Some("ext-1".into()), aux_long.clone()),
    );
    let mut attention = BTreeMap::new();
    attention.insert(1, Attention::Active);

    let cap = Capture {
        version: VERSION,
        base: base_head,
        branch: "seed-v2".into(),
        sources,
        times,
        labels,
        rename_labels: BTreeMap::new(),
        nodes: vec![Input {
            id: 1,
            source: 1,
            time: 1,
            payload: "lossless sidecar note".into(),
            classification: Some({
                let mut m = Metadata::default();
                m.set(MetaValue::Sensitivity(Sensitivity::Internal));
                m.set(MetaValue::NodeKind(NodeKind::Decision));
                m.set(MetaValue::Importance(Importance::Essential));
                m.set(MetaValue::Confidence(Confidence::Verified));
                memoria::schema::explicit_form_from_metadata(m)
            }),
            metadata: BTreeMap::new(),
            context: Context {
                provenance: "migrated-provenance".into(),
                labels: node_labels,
                edges: vec![Edge {
                    kind: "depends_on".into(),
                    target: 1,
                    reason: None,
                    asserted_by: Some("migrated-provenance".into()),
                    evidence_ref: None,
                    source_revision: None,
                }],
            },
            replaces: false,
        }],
        attention,
        attachments: BTreeMap::new(),
        bitemporal,
        auxiliary,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    };
    let seeded = eng.capture(cap).unwrap();
    let v2_commit = seeded["commit"].as_str().unwrap().to_owned();

    let migrated = eng
        .migrate_to_glacier_v2(&v2_commit, "to-glacier-v2")
        .unwrap();
    assert_eq!(migrated["storage_format"], "memoria.scale.v2");
    assert_eq!(migrated["lossless_metadata"], true);
    assert_eq!(migrated["overflow_blobs_migrated"], 1);
    let gv2_commit = migrated["commit"].as_str().unwrap();

    let queried = eng
        .query_glacier_v2(
            gv2_commit,
            &GlacierV2Query {
                required_plane: Some(DatagramPlane::AdvisoryMemory),
                max_sensitivity: Some(Sensitivity::Internal),
                words: vec!["lossless"],
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(queried.len(), 1);
    let q0 = &queried[0];
    assert_eq!(q0.legacy_id, Some(1));
    assert_eq!(q0.provenance, "migrated-provenance");
    assert_eq!(q0.sensitivity().unwrap(), Some(Sensitivity::Internal));
    assert_eq!(
        q0.metadata().unwrap().get(Field::NodeKind),
        Some(MetaValue::NodeKind(NodeKind::Decision))
    );
    assert_eq!(
        q0.metadata().unwrap().get(Field::Confidence),
        Some(MetaValue::Confidence(Confidence::Verified))
    );
    let bt = q0.bitemporal.as_ref().expect("bitemporal preserved");
    assert_eq!(bt.valid_from_unix, Some(1_700_000_000));
    assert_eq!(bt.valid_until_unix, Some(1_900_000_000));
    let migrated_sha = q0
        .overflow_sha256
        .as_deref()
        .expect("overflow sha preserved");
    let migrated_body = eng.read_glacier_overflow(gv2_commit, migrated_sha).unwrap();
    assert_eq!(migrated_body, aux_long.as_bytes());

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&repo_dir);
}

#[test]
fn test_180_128bit_ids_tiered_lsm_write_amp_bloom_lru_and_multithreaded_durability() {
    let root = temp_dir("180-scale");
    let store = Arc::new(ScaleStore::open(&root).unwrap());

    // 1. 16 concurrent threads writing 100 records each (1,600 total) via sharded writer segments
    //    with collision-free 128-bit RecordIds -> 0 collisions, 0 temp-file races, O(1) per-write!
    let threads = 16usize;
    let per_thread = 100usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for t in 0..threads {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let writer = format!("agent-{t:02}");
            let meta = full_14_dim_metadata(Sensitivity::Internal, NodeKind::Note);
            let mut ids = Vec::with_capacity(per_thread);
            let mut max_write_bytes = 0u64;
            b.wait();
            for i in 0..per_thread {
                let id = RecordId::generate(&writer);
                let rec = GlacierV2Record {
                    record_id: id,
                    legacy_id: None,
                    plane: DatagramPlane::AdvisoryMemory,
                    metadata_bits: meta.bits(),
                    metadata_present: meta.presence(),
                    time_unix: 1_750_000_000 + i as u64,
                    source_id: t as u32,
                    labels: vec![(t as u32) + 1],
                    payload: format!("parallel writer {t} note {i} token_w{t}_n{i}"),
                    provenance: writer.clone(),
                    bitemporal: None,
                    overflow_sha256: None,
                    overflow_len: 0,
                    redacted: false,
                };
                let rcpt = s.capture_v2_writer(&writer, rec, None).unwrap();
                max_write_bytes = max_write_bytes.max(rcpt.bytes_written);
                ids.push(id);
            }
            (ids, max_write_bytes)
        }));
    }
    let mut all_ids = HashSet::new();
    let mut worst_single_write_bytes = 0u64;
    for h in handles {
        let (ids, max_b) = h.join().unwrap();
        worst_single_write_bytes = worst_single_write_bytes.max(max_b);
        for id in ids {
            assert!(all_ids.insert(id), "128-bit RecordId collision detected!");
        }
    }
    assert_eq!(all_ids.len(), threads * per_thread);
    // O(1) single-write bound: each capture wrote ONLY its own tiny <512B segment (zero O(W^2) churn!).
    assert!(
        worst_single_write_bytes < 512,
        "expected O(1) <512B sharded write, got {worst_single_write_bytes}"
    );

    // 2. Seal 4 archives using tiered `.rdlt` routing deltas -> ZERO monolithic `.rtg` shards created!
    let mut stats = IoStats::default();
    let mut all_recs = store.load_all_v2_writer_segments(&mut stats).unwrap();
    assert_eq!(all_recs.len(), threads * per_thread);
    let mut total_rdlt_bytes = 0u64;
    for chunk in all_recs.chunks_mut(400) {
        let (entry, seal_stats) = store.seal_v2_archive_tiered(chunk).unwrap();
        let rdlt_path = store.routing_delta_path(entry.archive_id);
        assert!(rdlt_path.exists());
        total_rdlt_bytes += std::fs::metadata(&rdlt_path).unwrap().len();
        assert!(seal_stats.bytes_written > 0);
    }
    // Verify NO monolithic `.rtg` shard was rewritten during rollover!
    let rtg_count = std::fs::read_dir(root.join("routing/terms"))
        .unwrap()
        .filter_map(|e| e.ok())
        .count();
    assert_eq!(
        rtg_count, 0,
        "tiered rollover must not rewrite monolithic .rtg shards"
    );
    assert!(
        total_rdlt_bytes < 512 * 1024,
        "tiered deltas must stay compact"
    );

    // Remove active writer segments so queries strictly exercise sealed archives + `.rdlt` + LRU!
    std::fs::remove_dir_all(root.join("active/writers")).unwrap();

    // Query with Bloom fast-rejection on missing term -> 0 blocks inflated!
    let mut cache = BoundedLruCache::new(4);
    let (miss_hits, miss_stats) = store
        .query_v2(
            &GlacierV2Query {
                words: vec!["nonexistent_rare_term_xyz999"],
                limit: 10,
                ..Default::default()
            },
            Some(&mut cache),
        )
        .unwrap();
    assert!(miss_hits.is_empty());
    assert_eq!(miss_stats.blocks_inflated, 0);

    // Query hitting across uncompacted `.rdlt` deltas + bounded LRU cache!
    let (hit_pre, _) = store
        .query_v2(
            &GlacierV2Query {
                words: vec!["token_w5_n42"],
                limit: 10,
                ..Default::default()
            },
            Some(&mut cache),
        )
        .unwrap();
    assert_eq!(hit_pre.len(), 1);
    assert!(cache.len() <= cache.capacity());

    // Compact `.rdlt` deltas into base `.rtg` shards and verify identical query results!
    let compact_rep = store.compact_routing_deltas().unwrap();
    assert_eq!(compact_rep.deltas_folded, 4);
    assert!(compact_rep.buckets_updated > 0);
    let (hit_post, _) = store
        .query_v2(
            &GlacierV2Query {
                words: vec!["token_w5_n42"],
                limit: 10,
                ..Default::default()
            },
            Some(&mut cache),
        )
        .unwrap();
    assert_eq!(hit_post, hit_pre);

    // 3. Tiered adjacency deltas (`.adlt`) + compaction: live traversal before & after compaction!
    store
        .upsert_edge_delta(EdgeRecord {
            src: 1001,
            dst: 1002,
            kind: "depends_on".into(),
            version: 1,
            active: true,
            source_revision: "rev-a".into(),
            asserted_by: "agent-0".into(),
            evidence_ref: "ev-1".into(),
        })
        .unwrap();
    store
        .upsert_edge_delta(EdgeRecord {
            src: 1002,
            dst: 1003,
            kind: "depends_on".into(),
            version: 1,
            active: true,
            source_revision: "rev-a".into(),
            asserted_by: "agent-0".into(),
            evidence_ref: "ev-2".into(),
        })
        .unwrap();
    let (rev_pre, _) = store.reverse_dependencies(1003, 3, 10).unwrap();
    assert_eq!(rev_pre.candidates.len(), 2);
    store.compact_adj_deltas(adj_bucket(1002)).unwrap();
    store.compact_adj_deltas(adj_bucket(1003)).unwrap();
    let (rev_post, _) = store.reverse_dependencies(1003, 3, 10).unwrap();
    assert_eq!(rev_post.candidates, rev_pre.candidates);

    // 4. Overlapping `[min_id, max_id]` interval pruning (`IdIntervalIndex`)!
    let dir = vec![
        IdDirEntry {
            archive_id: 0,
            min_id: 1,
            max_id: 1000,
            count: 100,
            mba_sha256: [0; 32],
        },
        IdDirEntry {
            archive_id: 1,
            min_id: 500,
            max_id: 1500,
            count: 100,
            mba_sha256: [0; 32],
        },
        IdDirEntry {
            archive_id: 2,
            min_id: 2000,
            max_id: 3000,
            count: 100,
            mba_sha256: [0; 32],
        },
        IdDirEntry {
            archive_id: 3,
            min_id: 4000,
            max_id: 5000,
            count: 100,
            mba_sha256: [0; 32],
        },
    ];
    let idx = IdIntervalIndex::from_entries(&dir);
    assert_eq!(idx.covering_archive_ids(750), vec![0, 1]);
    assert_eq!(idx.covering_archive_ids(1750), Vec::<u32>::new());
    assert_eq!(idx.covering_archive_ids(2500), vec![2]);

    // 5. Bounded LibrarianQueryCache capacity check!
    let cache_lib = LibrarianQueryCache::with_capacity(3);
    assert_eq!(cache_lib.capacity(), 3);
    assert!(cache_lib.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_181_bare_repo_partial_clone_batch_reader_multi_ref_cas_and_2parent_writer_rollup() {
    // 0. Zero Decapod coupling verification.
    let info = core_info();
    assert_eq!(info["decapod_dependency"], false);
    assert_eq!(info["decapod_executable_invocation"], false);
    assert_eq!(info["glacier_v2"], true);
    assert_eq!(info["bare_repo_supported"], true);
    assert_eq!(info["partial_clone_supported"], true);
    assert_eq!(info["multi_ref_cas_supported"], true);
    let disc = memoria::store::discover().to_string();
    assert!(
        !disc.contains("decapod.upgrade"),
        "memoria-core discover() must not leak Decapod contract strings"
    );

    // 1. Bare Git repository opened directly via MemoriaEngine!
    let remote_bare = temp_dir("181-remote-bare");
    init_git_repo(&remote_bare, true);
    // Enable uploadpack.allowFilter so local file:// partial clone works on all Git versions.
    git_in_dir(
        &remote_bare,
        &["config", "uploadpack.allowFilter", "true"],
        &[],
    )
    .unwrap();

    let bare_eng = MemoriaEngine::open(&remote_bare).unwrap();
    assert!(bare_eng.is_bare());

    // Disjoint per-agent writer refs + Glacier v2 CAS capture + overflow blob directly on bare repo!
    let ref_a = writer_ref_name("refs/decapod/writers", "agent-a").unwrap();
    let ref_b = writer_ref_name("refs/decapod/writers", "agent-b").unwrap();
    let meta = full_14_dim_metadata(Sensitivity::Internal, NodeKind::Note);

    let rec_a = GlacierV2Record {
        record_id: RecordId::generate("agent-a"),
        legacy_id: None,
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta.bits(),
        metadata_present: meta.presence(),
        time_unix: 1_750_000_100,
        source_id: 1,
        labels: vec![1],
        payload: "bare repo writer A decision".into(),
        provenance: "agent-a".into(),
        bitemporal: None,
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let overflow_a = b"OVERFLOW_FROM_BARE_REPO_AGENT_A_PAYLOAD";
    let cap_a = bare_eng
        .capture_glacier_v2_cas(
            None,
            &ref_a,
            None,
            "agent-a",
            rec_a.clone(),
            Some(overflow_a),
        )
        .unwrap();
    let tip_a = cap_a["commit"].as_str().unwrap().to_owned();
    let sha_a = cap_a["overflow_sha256"].as_str().unwrap().to_owned();

    // CAS must reject stale expected_old_oid=None on already-existing writer ref!
    let stale_cas =
        bare_eng.capture_glacier_v2_cas(None, &ref_a, None, "agent-a", rec_a.clone(), None);
    assert!(
        stale_cas.is_err(),
        "CAS must fail closed on stale expected_old_oid"
    );

    let rec_b = GlacierV2Record {
        record_id: RecordId::generate("agent-b"),
        legacy_id: None,
        plane: DatagramPlane::AdvisoryMemory,
        metadata_bits: meta.bits(),
        metadata_present: meta.presence(),
        time_unix: 1_750_000_200,
        source_id: 2,
        labels: vec![2],
        payload: "bare repo writer B finding".into(),
        provenance: "agent-b".into(),
        bitemporal: None,
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let cap_b = bare_eng
        .capture_glacier_v2_cas(None, &ref_b, None, "agent-b", rec_b.clone(), None)
        .unwrap();
    let tip_b = cap_b["commit"].as_str().unwrap().to_owned();

    // Persistent scoped GitBatchReader reads directly from bare repo!
    {
        let mut reader = bare_eng.batch_reader().unwrap();
        let seg_path = cap_a["segment_path"].as_str().unwrap();
        for _ in 0..50 {
            let blob = reader
                .read_blob(&tip_a, seg_path)
                .unwrap()
                .expect("blob exists");
            assert!(!blob.is_empty());
        }
        assert_eq!(reader.reads(), 50);
    }
    let overflow_read = bare_eng.read_glacier_overflow(&tip_a, &sha_a).unwrap();
    assert_eq!(overflow_read, overflow_a);

    // 2. True multi-parent merge rollup commit preserving causal ancestry of both writer tips!
    let tree_a = String::from_utf8(
        git_in_dir(
            &remote_bare,
            &["rev-parse", &format!("{tip_a}^{{tree}}")],
            &[],
        )
        .unwrap(),
    )
    .unwrap()
    .trim()
    .to_owned();
    let merge_oid = bare_eng
        .rollup_writer_refs_two_parent(
            "refs/decapod/glacier/main",
            None,
            &[&tip_a, &tip_b],
            &tree_a,
            "Rollup writer A and B",
        )
        .unwrap();
    let parents_line = String::from_utf8(
        git_in_dir(
            &remote_bare,
            &["rev-list", "--parents", "-n", "1", &merge_oid],
            &[],
        )
        .unwrap(),
    )
    .unwrap();
    let parent_oids: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(
        parent_oids.len(),
        3,
        "expected merge commit + 2 parents: {parents_line}"
    );
    assert_eq!(parent_oids[1], tip_a);
    assert_eq!(parent_oids[2], tip_b);

    // Seed `refs/heads/main` so partial clone has a default branch.
    bare_eng
        .advance_ref_cas("refs/heads/main", &merge_oid, None)
        .unwrap();

    // 3. Real `--filter=blob:none` partial clone (bare) + targeted ref fetch!
    let remote_url = format!("file://{}", remote_bare.display());
    let partial_bare = temp_dir("181-partial-bare").join("sidecar.decapod");
    partial_clone_blobless(
        &remote_url,
        &partial_bare,
        &PartialCloneOptions {
            bare: true,
            no_checkout: true,
            single_branch: Some("main".into()),
        },
    )
    .unwrap();
    let partial_eng = MemoriaEngine::open(&partial_bare).unwrap();
    assert!(partial_eng.is_bare());
    // Initially `refs/decapod/writers/agent-a` was NOT cloned; targeted fetch brings ONLY it!
    assert!(resolve_ref_opt(&partial_bare, &ref_a).unwrap().is_none());
    partial_eng
        .fetch_targeted_refs("origin", &[&format!("{ref_a}:{ref_a}")], true)
        .unwrap();
    assert_eq!(
        resolve_ref_opt(&partial_bare, &ref_a).unwrap().as_deref(),
        Some(tip_a.as_str())
    );
    assert!(resolve_ref_opt(&partial_bare, &ref_b).unwrap().is_none());
    let queried_from_partial = partial_eng
        .query_glacier_v2(
            &ref_a,
            &GlacierV2Query {
                words: vec!["decision"],
                limit: 5,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(queried_from_partial.len(), 1);
    assert_eq!(queried_from_partial[0].record_id, rec_a.record_id);

    // 4. Concurrent 12-agent multi-ref atomic CAS race (`--atomic --force-with-lease`)!
    //    All 12 clones race to claim BOTH `refs/decapod/leases/task-hot` AND
    //    `refs/decapod/resources/prod-db` atomically -> MUST yield EXACTLY 1 WINNER, 0 partial!
    let racers = 12usize;
    let barrier = Arc::new(Barrier::new(racers));
    let winners = Arc::new(AtomicUsize::new(0));
    let lease_ref = "refs/decapod/leases/task-hot";
    let res_ref = "refs/decapod/resources/prod-db";
    let mut racer_dirs = Vec::new();
    let mut handles = Vec::new();
    for r in 0..racers {
        let clone_dir = temp_dir(&format!("181-racer-{r}")).join("sidecar.decapod");
        partial_clone_blobless(&remote_url, &clone_dir, &PartialCloneOptions::default()).unwrap();
        racer_dirs.push(clone_dir.clone());
        let b = Arc::clone(&barrier);
        let w = Arc::clone(&winners);
        handles.push(thread::spawn(move || {
            let wref = writer_ref_name("refs/decapod/writers", &format!("racer-{r:02}")).unwrap();
            let commit = commit_files_to_writer_ref(
                &clone_dir,
                &wref,
                &[(
                    format!("leases/racer-{r:02}.json"),
                    format!("{{\"holder\":\"racer-{r:02}\",\"gen\":1}}").into_bytes(),
                )],
                "Acquire exclusive lease + resource lock",
            )
            .unwrap();
            // Also push our disjoint writer ref (always succeeds across all 12 racers!).
            let attempts = push_writer_ref_with_retry(&clone_dir, "origin", &wref, 5).unwrap();
            assert!(attempts >= 1);

            // Now race simultaneously for the shared lease + shared resource in ONE atomic CAS push!
            b.wait();
            let res = atomic_push_refs_cas(
                &clone_dir,
                "origin",
                &[
                    RefCasOp::Update {
                        ref_name: lease_ref.into(),
                        new_oid: commit.clone(),
                        expected_old_oid: None,
                    },
                    RefCasOp::Update {
                        ref_name: res_ref.into(),
                        new_oid: commit.clone(),
                        expected_old_oid: None,
                    },
                ],
            );
            if res.is_ok() {
                w.fetch_add(1, Ordering::SeqCst);
                Some((clone_dir, commit))
            } else {
                None
            }
        }));
    }
    let mut winner_info = None;
    for h in handles {
        if let Some(info) = h.join().unwrap() {
            winner_info = Some(info);
        }
    }
    assert_eq!(
        winners.load(Ordering::SeqCst),
        1,
        "concurrent multi-ref atomic CAS must admit EXACTLY ONE winner"
    );
    let (winner_dir, winner_oid) = winner_info.expect("one winner exists");
    // Verify BOTH refs on remote point atomically to the exact winner commit!
    assert_eq!(
        resolve_ref_opt(&remote_bare, lease_ref).unwrap().as_deref(),
        Some(winner_oid.as_str())
    );
    assert_eq!(
        resolve_ref_opt(&remote_bare, res_ref).unwrap().as_deref(),
        Some(winner_oid.as_str())
    );

    // Winner atomically prunes both lease & resource refs on task completion!
    atomic_push_refs_cas(
        &winner_dir,
        "origin",
        &[
            RefCasOp::Delete {
                ref_name: lease_ref.into(),
                expected_old_oid: winner_oid.clone(),
            },
            RefCasOp::Delete {
                ref_name: res_ref.into(),
                expected_old_oid: winner_oid,
            },
        ],
    )
    .unwrap();
    assert!(resolve_ref_opt(&remote_bare, lease_ref).unwrap().is_none());
    assert!(resolve_ref_opt(&remote_bare, res_ref).unwrap().is_none());

    // Verify all 12 disjoint writer refs landed cleanly on remote!
    for r in 0..racers {
        let wref = writer_ref_name("refs/decapod/writers", &format!("racer-{r:02}")).unwrap();
        assert!(resolve_ref_opt(&remote_bare, &wref).unwrap().is_some());
    }

    let _ = std::fs::remove_dir_all(&remote_bare);
    let _ = std::fs::remove_dir_all(partial_bare.parent().unwrap());
    for d in racer_dirs {
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }
}
