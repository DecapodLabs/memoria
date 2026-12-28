//! Comprehensive qualification suite for Workstream C (`#179`, `#167`, `#132`, `#134`, `#136`, `#137`, `#169`, `#60`):
//! - Lossless `migrate_v2_to_glacier_v2` metadata preservation + `memoria.scale.v2` `get_node_by_id`
//!   & fail-closed `verify_glacier_provenance` (both `scale.v1` and `scale.v2`)
//! - Canonical Git `note-data/relevance/` PRISM persistence + fresh-clone reproducibility + T1/T2/T3
//!   "What changed?" incremental-vs-clean diff + scoped association correction
//! - Synthetic multi-version tailoring anti-weakening guard + private-source withholding control
//! - Two-library deferred-enrichment idempotent retry state machine
//! - Opt-in non-mutating per-reader IBC cursor + adversarial multi-client & revocation controls
//! - Honest Glacier single-note capture durability & latency profiling

use memoria::{
    bitemporal::{
        ApplicabilityScope, BitemporalRecord, GuidanceStatus, ScopeKind, TemporalEnvelope,
        TemporalPoint, TimePrecision,
    },
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    exchange::{
        PrincipalTrustRegistry, ReaderCursorStore, ReaderPrincipal, READER_CURSOR_SCHEMA_VERSION,
    },
    glacier_cli::{
        get_node_by_id, get_node_by_id_v2, glacier_capture, glacier_read_overflow_git,
        migrate_v2_to_glacier, migrate_v2_to_glacier_v2, read_glacier_v2_preservation,
        verify_glacier_provenance, verify_glacier_provenance_v2,
    },
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    prism::{
        evaluate_tailoring_anti_weakening, TailoringCandidateBullet, TailoringGuardRequest,
        TAILORING_GUARD_SCHEMA,
    },
    relevance::{
        canonical_relevance_commit_in, inspect_link_in, load_record_canonical_only_in,
        save_link_in, scoped_association_correction_in, what_changed_in, why_now_in, why_then_in,
        DeferredEnrichmentQueue, EnrichmentState, RelevanceCache, SaveLinkRequest,
        WhatChangedRequest, WhyNowRequest, RELEVANCE_CANONICAL_REF,
    },
    store::{with_repo_root, Attachment, Attention, Capture, Context, Edge, Graph, Snapshot},
    Confidence, Datagram, DerivationKind, Durability, Importance, KnowledgeKind, MaintenanceState,
    Metadata, NodeKind, Priority, RecordId, RelationDepth, RelationWeight, Sensitivity, SourceKind,
    SourceValue, TemporalKind,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo(PathBuf);

impl Drop for TempRepo {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let note_data = self.0.join("note-data");
            if note_data.exists() {
                let _ = fs::set_permissions(&note_data, fs::Permissions::from_mode(0o755));
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_dir(tag: &str) -> TempRepo {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-qual-c-{tag}-{}-{ts}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempRepo(dir)
}

fn git_run(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> Vec<u8> {
    let mut cmd = Command::new("git");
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
        .env("GIT_AUTHOR_NAME", "QualC")
        .env("GIT_AUTHOR_EMAIL", "qual-c@example.invalid")
        .env("GIT_COMMITTER_NAME", "QualC")
        .env("GIT_COMMITTER_EMAIL", "qual-c@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git");
    if !stdin_bytes.is_empty() {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn git_str(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(git_run(dir, args, &[]))
        .unwrap()
        .trim()
        .to_owned()
}

fn init_empty_repo(tag: &str) -> TempRepo {
    let repo = unique_dir(tag);
    git_run(&repo.0, &["init", "-q", "-b", "main"], &[]);
    git_run(&repo.0, &["config", "user.name", "QualC"], &[]);
    git_run(
        &repo.0,
        &["config", "user.email", "qual-c@example.invalid"],
        &[],
    );
    fs::write(repo.0.join("README.md"), "workstream-c qualification\n").unwrap();
    git_run(&repo.0, &["add", "README.md"], &[]);
    git_run(&repo.0, &["commit", "-qm", "init"], &[]);
    repo
}

/// Commit a `v2_flat` Snapshot plus optional `note-data/aux/<id>.json` auxiliary files onto `branch`.
fn commit_v2_snapshot(
    repo: &Path,
    branch: &str,
    snap: &Snapshot,
    aux_records: &[AuxiliaryRecord],
    msg: &str,
) -> String {
    let parent = git_str(repo, &["rev-parse", branch]);
    let mut stream = Vec::new();
    stream.extend_from_slice(
        format!(
            "commit {branch}\ncommitter QualC <qual-c@example.invalid> 1766000000 +0000\ndata {}\n{msg}\nfrom {parent}\nD note-data\n",
            msg.len()
        )
        .as_bytes(),
    );

    let mut graph_for_write: Graph =
        serde_json::from_slice(&serde_json::to_vec(&snap.graph).unwrap()).unwrap();
    graph_for_write.postings.clear();
    for (&id, ctx) in &graph_for_write.nodes {
        for &lid in &ctx.labels {
            graph_for_write.postings.entry(lid).or_default().insert(id);
        }
    }
    let graph_bytes = serde_json::to_vec_pretty(&graph_for_write).unwrap();
    stream.extend_from_slice(
        format!(
            "M 100644 inline note-data/graph\ndata {}\n",
            graph_bytes.len()
        )
        .as_bytes(),
    );
    stream.extend_from_slice(&graph_bytes);
    stream.push(b'\n');

    for (&id, dg) in &snap.records {
        let raw = dg.encode(&graph_for_write).unwrap();
        stream.extend_from_slice(
            format!("M 100644 inline note-data/{id}\ndata {}\n", raw.len()).as_bytes(),
        );
        stream.extend_from_slice(&raw);
        stream.push(b'\n');
    }

    for aux in aux_records {
        let aux_bytes = serde_json::to_vec_pretty(aux).unwrap();
        stream.extend_from_slice(
            format!(
                "M 100644 inline note-data/aux/{}.json\ndata {}\n",
                aux.node_id,
                aux_bytes.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(&aux_bytes);
        stream.push(b'\n');
    }

    stream.extend_from_slice(b"done\n");
    git_run(repo, &["fast-import", "--quiet"], &stream);
    git_str(repo, &["rev-parse", branch])
}

/// Create a tampered branch derived from `base_commit` by replacing or deleting one path under `note-data/`.
fn commit_tampered_path(
    repo: &Path,
    base_commit: &str,
    new_ref: &str,
    path: &str,
    new_bytes: Option<&[u8]>,
) -> String {
    let msg = format!("tamper {path}");
    let mut stream = Vec::new();
    stream.extend_from_slice(
        format!(
            "commit {new_ref}\ncommitter QualC <qual-c@example.invalid> 1766000099 +0000\ndata {}\n{msg}\nfrom {base_commit}\n",
            msg.len()
        )
        .as_bytes(),
    );
    match new_bytes {
        Some(bytes) => {
            stream.extend_from_slice(
                format!("M 100644 inline {path}\ndata {}\n", bytes.len()).as_bytes(),
            );
            stream.extend_from_slice(bytes);
            stream.push(b'\n');
        }
        None => {
            stream.extend_from_slice(format!("D {path}\n").as_bytes());
        }
    }
    stream.extend_from_slice(b"done\n");
    git_run(repo, &["fast-import", "--quiet"], &stream);
    git_str(repo, &["rev-parse", new_ref])
}

fn full_14d_metadata() -> Metadata {
    let mut m = Metadata::default();
    m.set(Importance::Essential);
    m.set(Priority::P0);
    m.set(RelationWeight::ValuableReference);
    m.set(RelationDepth::OneHop);
    m.set(SourceValue::Irreplaceable);
    m.set(Confidence::Verified);
    m.set(Durability::Enduring);
    m.set(Sensitivity::Internal);
    m.set(NodeKind::Decision);
    m.set(SourceKind::Document);
    m.set(KnowledgeKind::Conceptual);
    m.set(TemporalKind::Current);
    m.set(DerivationKind::Original);
    m.set(MaintenanceState::Current);
    m
}

fn full_14d_classification_json() -> Value {
    let mut known = BTreeMap::new();
    known.insert("importance".to_owned(), 2u8);
    memoria::schema::explicit_form_from_logical_map(&known).unwrap()
}

fn clone_snapshot(snap: &Snapshot) -> Snapshot {
    let graph: Graph = serde_json::from_slice(&serde_json::to_vec(&snap.graph).unwrap()).unwrap();
    Snapshot {
        graph,
        records: snap.records.clone(),
    }
}

// ===========================================================================
// 1. Glacier v2 Lossless Metadata Migration & Provenance Verification (#179, #167)
// ===========================================================================

#[test]
fn glacier_v2_lossless_migration_and_fail_closed_provenance_controls() {
    let repo = init_empty_repo("glacier-v2-lossless");

    let mut graph = Graph::default();
    graph.sources.insert(1, "design-review-notebook".into());
    graph.sources.insert(2, "architecture-adr".into());
    graph.times.insert(1, "2026-12-20T10:00:00Z".into());
    graph.times.insert(2, "2026-12-21T12:30:00Z".into());
    graph.labels.insert(1, "glacier".into());
    graph.labels.insert(2, "provenance".into());
    graph.aliases.insert("glacier-v2".into(), 1);

    let mut labels1 = BTreeSet::new();
    labels1.insert(1);
    labels1.insert(2);
    graph.nodes.insert(
        1,
        Context {
            provenance: "adr://storage/glacier-v2-lossless".into(),
            labels: labels1.clone(),
            edges: vec![Edge {
                kind: "supersedes".into(),
                target: 2,
                reason: Some("replaces flat-only storage with lossless scale.v2".into()),
                source_revision: Some("rev-seed-1".into()),
                asserted_by: Some("reviewer-alice".into()),
                evidence_ref: Some("adr://storage/042".into()),
            }],
        },
    );
    graph.nodes.insert(
        2,
        Context {
            provenance: "adr://storage/legacy-flat".into(),
            labels: labels1,
            edges: vec![],
        },
    );
    graph
        .attention
        .insert(1, Attention::Deferred(1_766_300_000));
    graph.attention.insert(2, Attention::Active);
    graph.attachments.insert(
        1,
        vec![Attachment {
            kind: "diagram".into(),
            content_ref: "blobs/diagram.svg".into(),
            sha256: Some("a".repeat(64)),
            label: Some("Glacier v2 layout".into()),
            asserted_by: Some("reviewer-alice".into()),
            verified: true,
        }],
    );

    graph.bitemporal.insert(
        1,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::with_precision(
                    1_766_224_800,
                    TimePrecision::Second,
                    Some("2026-12-20T10:00:00Z".into()),
                )),
                valid_until: None,
                known_at: Some(TemporalPoint::with_precision(
                    1_766_224_800,
                    TimePrecision::Second,
                    Some("2026-12-20T10:00:00Z".into()),
                )),
                ..TemporalEnvelope::default()
            },
            status: GuidanceStatus::Active,
            scopes: vec![ApplicabilityScope {
                kind: ScopeKind::Domain,
                target: Some("storage".into()),
                negative: false,
                condition: None,
                expires_at: None,
            }],
            topic_key: Some("storage.glacier_v2".into()),
            ..BitemporalRecord::default()
        },
    );
    graph.bitemporal.insert(
        2,
        BitemporalRecord {
            temporal: TemporalEnvelope {
                valid_from: Some(TemporalPoint::with_precision(
                    1_766_000_000,
                    TimePrecision::Day,
                    Some("2026-12-17".into()),
                )),
                valid_until: Some(TemporalPoint::with_precision(
                    1_766_224_800,
                    TimePrecision::Second,
                    Some("2026-12-20T10:00:00Z".into()),
                )),
                known_at: Some(TemporalPoint::with_precision(
                    1_766_224_800,
                    TimePrecision::Second,
                    Some("2026-12-20T10:00:00Z".into()),
                )),
                ..TemporalEnvelope::default()
            },
            status: GuidanceStatus::Superseded {
                by: 1,
                reason: Some("migrated to lossless glacier v2".into()),
            },
            scopes: vec![ApplicabilityScope::global()],
            topic_key: Some("storage.glacier_v2".into()),
            ..BitemporalRecord::default()
        },
    );

    let meta1 = full_14d_metadata();
    let meta2 = Metadata::default();
    let mut records = BTreeMap::new();
    records.insert(
        1,
        Datagram {
            metadata: meta1,
            source: 1,
            time: 1,
            payload: "Lossless Glacier v2 anchor note with rich 14D and aux metadata.".into(),
        },
    );
    records.insert(
        2,
        Datagram {
            metadata: meta2,
            source: 2,
            time: 2,
            payload: "Superseded legacy layout design note.".into(),
        },
    );

    let long_body = "Long analytical appendix exceeding the 240-byte datagram ceiling so migration must preserve it as a content-addressed SHA-256 overflow blob AND retain full auxiliary JSON metadata side-by-side in note-data/meta/v2_preservation.json without dropping any field or descriptor bit.".to_owned();
    assert!(long_body.len() > 240);
    let mut aux_meta = BTreeMap::new();
    aux_meta.insert("review_board".into(), json!("architecture-council"));
    aux_meta.insert("checksum_policy".into(), json!("strict-sha256"));
    aux_meta.insert("14d_tag".into(), json!(true));
    let mut aux1 = AuxiliaryRecord::with_long_body(1, Some("ext-adr-1".into()), long_body.clone());
    aux1.metadata = aux_meta.clone();

    let snap = Snapshot { graph, records };
    commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[aux1], "seed rich v2");

    // 1. Migrate to memoria.scale.v2 and verify lossless metadata preservation (#179).
    let mig = with_repo_root(&repo.0, || {
        migrate_v2_to_glacier_v2("HEAD", "glacier-v2-lossless")
    })
    .expect("migrate_v2_to_glacier_v2");
    assert_eq!(mig["status"], "migrated");
    assert_eq!(mig["storage_format"], "memoria.scale.v2");
    assert_eq!(mig["lossless_metadata"], true);
    assert_eq!(mig["records_migrated"], 2);
    assert_eq!(mig["overflow_blobs_migrated"], 1);
    assert_eq!(mig["auxiliary_records_preserved"], 1);
    assert_eq!(mig["bitemporal_records_preserved"], 2);
    assert_eq!(mig["attachments_preserved"], 1);
    let v2_commit = mig["commit"].as_str().unwrap().to_owned();
    let pres_sha = mig["preservation_sha256"].as_str().unwrap().to_owned();
    assert_eq!(pres_sha.len(), 64);

    // 2. Deterministic round-trip readback of `note-data/meta/v2_preservation.json`.
    let pres = with_repo_root(&repo.0, || read_glacier_v2_preservation(&v2_commit))
        .expect("read preservation")
        .expect("preservation present");
    assert_eq!(pres.preservation_sha256, pres_sha);
    let p1 = pres.nodes.get(&1).expect("node 1 preserved");
    assert_eq!(p1.metadata_bits, meta1.bits());
    assert_eq!(p1.metadata_present, meta1.presence());
    assert_eq!(p1.attention, Some(Attention::Deferred(1_766_300_000)));
    assert_eq!(p1.attachments.len(), 1);
    assert_eq!(p1.attachments[0].content_ref, "blobs/diagram.svg");
    assert_eq!(p1.edges.len(), 1);
    assert_eq!(
        p1.edges[0].reason.as_deref(),
        Some("replaces flat-only storage with lossless scale.v2")
    );
    assert_eq!(p1.edges[0].asserted_by.as_deref(), Some("reviewer-alice"));
    assert_eq!(
        p1.edges[0].evidence_ref.as_deref(),
        Some("adr://storage/042")
    );
    let restored_aux = p1.auxiliary.as_ref().expect("auxiliary preserved");
    assert_eq!(restored_aux.metadata, aux_meta);
    assert_eq!(restored_aux.long_body.as_deref(), Some(long_body.as_str()));
    let restored_bt2 = pres.nodes.get(&2).unwrap().bitemporal.as_ref().unwrap();
    assert!(matches!(
        restored_bt2.status,
        GuidanceStatus::Superseded { by: 1, .. }
    ));

    // 3. `get_node_by_id` resolves migrated `memoria.scale.v2` cleanly (NO UNSUPPORTED_STORAGE_FORMAT)
    //    and matches `get_node_by_id_v2`.
    let got_v1_entry =
        with_repo_root(&repo.0, || get_node_by_id(&v2_commit, 1)).expect("get_node_by_id on v2");
    let got_v2_entry = with_repo_root(&repo.0, || {
        get_node_by_id_v2(&v2_commit, RecordId::from_u32(1))
    })
    .expect("get_node_by_id_v2");
    assert_eq!(got_v1_entry["storage_format"], "memoria.scale.v2");
    assert_eq!(got_v1_entry["found"], true);
    assert_eq!(got_v1_entry["preservation_verified"], true);
    assert_eq!(got_v1_entry["node"]["metadata_bits"], meta1.bits());
    assert_eq!(got_v1_entry["node"]["metadata_present"], meta1.presence());
    assert_eq!(got_v1_entry["node"]["source"], "design-review-notebook");
    assert_eq!(got_v1_entry["node"]["time"], "2026-12-20T10:00:00Z");
    assert_eq!(
        got_v1_entry["node"]["auxiliary"]["metadata"]["review_board"],
        "architecture-council"
    );
    assert_eq!(got_v1_entry["node"], got_v2_entry["node"]);

    // Verify overflow blob bytes round-trip with SHA-256 verification.
    let overflow_sha = got_v1_entry["node"]["overflow_sha256"]
        .as_str()
        .expect("overflow sha256");
    let overflow_bytes = with_repo_root(&repo.0, || {
        glacier_read_overflow_git(&v2_commit, overflow_sha)
    })
    .expect("read verified overflow");
    assert_eq!(String::from_utf8(overflow_bytes).unwrap(), long_body);

    // 4. `verify_glacier_provenance` positive verification on `memoria.scale.v2`.
    let prov = with_repo_root(&repo.0, || verify_glacier_provenance(&v2_commit, 1, None))
        .expect("verify_glacier_provenance v2");
    assert_eq!(prov["verified"], true);
    assert_eq!(prov["storage_format"], "memoria.scale.v2");
    assert_eq!(prov["archive_verified"], true);
    assert_eq!(prov["preservation_verified"], true);
    assert_eq!(prov["overflow_verified"], true);
    assert_eq!(prov["cache_status"], "absent");
    let rec_sha = prov["record_sha256"].as_str().unwrap().to_owned();
    let prov_pinned = with_repo_root(&repo.0, || {
        verify_glacier_provenance_v2(&v2_commit, RecordId::from_u32(1), Some(&rec_sha))
    })
    .expect("verify_glacier_provenance_v2 with pinned digest");
    assert_eq!(prov_pinned["verified"], true);

    // 5. Negative control A: mismatched record digest fails closed.
    let bad_digest_err = with_repo_root(&repo.0, || {
        verify_glacier_provenance(&v2_commit, 1, Some(&"0".repeat(64)))
    })
    .unwrap_err();
    assert!(
        bad_digest_err.contains("RECORD_DIGEST_MISMATCH"),
        "expected RECORD_DIGEST_MISMATCH, got: {bad_digest_err}"
    );

    // 6. Negative control B: corrupt local derived cache fails closed (`CORRUPT_DERIVED_CACHE`).
    let note_tree = git_str(&repo.0, &["rev-parse", &format!("{v2_commit}:note-data")]);
    let idx_dir = repo.0.join(".git/memoria/index").join(&note_tree);
    fs::create_dir_all(&idx_dir).unwrap();
    fs::write(
        idx_dir.join("manifest.json"),
        serde_json::to_vec(&json!({"note_data_tree": note_tree})).unwrap(),
    )
    .unwrap();
    fs::write(idx_dir.join("rank.bin"), b"corrupted-rank-payload").unwrap();
    fs::write(idx_dir.join("rank.sha256"), "f".repeat(64)).unwrap();

    let corrupt_cache_err =
        with_repo_root(&repo.0, || verify_glacier_provenance(&v2_commit, 1, None)).unwrap_err();
    assert!(
        corrupt_cache_err.contains("CORRUPT_DERIVED_CACHE"),
        "expected CORRUPT_DERIVED_CACHE, got: {corrupt_cache_err}"
    );
    // Deleting the disposable corrupt cache restores clean canonical verification.
    fs::remove_dir_all(&idx_dir).unwrap();
    assert!(with_repo_root(&repo.0, || verify_glacier_provenance(&v2_commit, 1, None)).is_ok());

    // 7. Negative control C: tampered `.mba` archive bytes fail closed (`TAMPERED_ARCHIVE_BYTES`).
    let v2_mba_path = git_str(
        &repo.0,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            &v2_commit,
            "note-data/archives_v2",
        ],
    )
    .lines()
    .find(|p| p.ends_with(".mba"))
    .expect("sealed v2 .mba archive path")
    .to_owned();
    let mut tampered_mba = git_run(
        &repo.0,
        &["cat-file", "-p", &format!("{v2_commit}:{v2_mba_path}")],
        &[],
    );
    let last = tampered_mba.len() - 1;
    tampered_mba[last] ^= 0xff;
    let tampered_mba_commit = commit_tampered_path(
        &repo.0,
        &v2_commit,
        "refs/heads/memoria/tampered-v2-mba",
        &v2_mba_path,
        Some(&tampered_mba),
    );
    let err_tampered = with_repo_root(&repo.0, || {
        verify_glacier_provenance(&tampered_mba_commit, 1, None)
    })
    .unwrap_err();
    assert!(
        err_tampered.contains("TAMPERED_ARCHIVE_BYTES"),
        "expected TAMPERED_ARCHIVE_BYTES, got: {err_tampered}"
    );
    let err_get_tampered =
        with_repo_root(&repo.0, || get_node_by_id(&tampered_mba_commit, 1)).unwrap_err();
    assert!(err_get_tampered.contains("TAMPERED_ARCHIVE_BYTES"));

    // 8. Negative control D: missing `.mba` archive object fails closed (`MISSING_ARCHIVE_OBJECT`).
    let missing_mba_commit = commit_tampered_path(
        &repo.0,
        &v2_commit,
        "refs/heads/memoria/missing-v2-mba",
        &v2_mba_path,
        None,
    );
    let err_missing = with_repo_root(&repo.0, || {
        verify_glacier_provenance(&missing_mba_commit, 1, None)
    })
    .unwrap_err();
    assert!(
        err_missing.contains("MISSING_ARCHIVE_OBJECT"),
        "expected MISSING_ARCHIVE_OBJECT, got: {err_missing}"
    );

    // 9. Negative control E: tampered `v2_preservation.json` fails closed (`TAMPERED_PRESERVATION_META`).
    let mut tampered_pres = pres.clone();
    tampered_pres.nodes.get_mut(&1).unwrap().provenance = "forged://origin".into();
    let tampered_pres_bytes = serde_json::to_vec(&tampered_pres).unwrap();
    let tampered_pres_commit = commit_tampered_path(
        &repo.0,
        &v2_commit,
        "refs/heads/memoria/tampered-v2-pres",
        "note-data/meta/v2_preservation.json",
        Some(&tampered_pres_bytes),
    );
    let err_pres = with_repo_root(&repo.0, || {
        verify_glacier_provenance(&tampered_pres_commit, 1, None)
    })
    .unwrap_err();
    assert!(
        err_pres.contains("TAMPERED_PRESERVATION_META"),
        "expected TAMPERED_PRESERVATION_META, got: {err_pres}"
    );

    // 10. Negative control F: tampered `dictionaries.json` fails closed (`TAMPERED_DICTIONARIES`).
    let mut dict_val: Value = serde_json::from_slice(&git_run(
        &repo.0,
        &[
            "cat-file",
            "-p",
            &format!("{v2_commit}:note-data/meta/dictionaries.json"),
        ],
        &[],
    ))
    .unwrap();
    dict_val["sources"]["1"] = json!("forged-source");
    let tampered_dict_commit = commit_tampered_path(
        &repo.0,
        &v2_commit,
        "refs/heads/memoria/tampered-v2-dict",
        "note-data/meta/dictionaries.json",
        Some(&serde_json::to_vec(&dict_val).unwrap()),
    );
    let err_dict = with_repo_root(&repo.0, || {
        verify_glacier_provenance(&tampered_dict_commit, 1, None)
    })
    .unwrap_err();
    assert!(
        err_dict.contains("TAMPERED_DICTIONARIES"),
        "expected TAMPERED_DICTIONARIES, got: {err_dict}"
    );

    // 11. Glacier v1 (`memoria.scale.v1`) provenance positive + negative controls (#167):
    //     First verify active-segment v1 provenance on the 2-node repo, then seal a real
    //     4,096-record v1 MMBA0001 archive to verify archive SHA-256 tamper & missing rejection!
    let mig_v1 = with_repo_root(&repo.0, || migrate_v2_to_glacier("HEAD", "glacier-v1-qual"))
        .expect("migrate_v2_to_glacier v1");
    let v1_commit = mig_v1["commit"].as_str().unwrap().to_owned();
    let prov_v1 = with_repo_root(&repo.0, || verify_glacier_provenance(&v1_commit, 1, None))
        .expect("verify_glacier_provenance v1 active");
    assert_eq!(prov_v1["verified"], true);
    assert_eq!(prov_v1["storage_format"], "memoria.scale.v1");
    assert_eq!(prov_v1["storage_tier"], "active_segment");

    // Seed a 4,096-record v1 sealed archive repo and verify sealed archive tamper/missing controls!
    let sealed_v1_repo = init_empty_repo("glacier-v1-sealed-prov");
    let mut sealed_snap = Snapshot::default();
    sealed_snap.graph.sources.insert(1, "sealed-src".into());
    sealed_snap
        .graph
        .times
        .insert(1, "2026-12-20T00:00:00Z".into());
    for id in 1..=4096u32 {
        sealed_snap.graph.nodes.insert(
            id,
            Context {
                provenance: format!("sealed://{id}"),
                labels: BTreeSet::new(),
                edges: vec![],
            },
        );
        sealed_snap.records.insert(
            id,
            Datagram {
                metadata: Metadata::default(),
                source: 1,
                time: 1,
                payload: format!("Sealed Glacier v1 record {id}."),
            },
        );
    }
    commit_v2_snapshot(
        &sealed_v1_repo.0,
        "refs/heads/main",
        &sealed_snap,
        &[],
        "seed 4096 v1 records",
    );
    let mig_v1_sealed = with_repo_root(&sealed_v1_repo.0, || {
        migrate_v2_to_glacier("HEAD", "glacier-v1-sealed")
    })
    .expect("migrate_v2_to_glacier 4096");
    let v1_sealed_commit = mig_v1_sealed["commit"].as_str().unwrap().to_owned();
    let prov_v1_sealed = with_repo_root(&sealed_v1_repo.0, || {
        verify_glacier_provenance(&v1_sealed_commit, 42, None)
    })
    .expect("verify_glacier_provenance v1 sealed");
    assert_eq!(prov_v1_sealed["verified"], true);
    assert_eq!(prov_v1_sealed["storage_format"], "memoria.scale.v1");
    assert_eq!(prov_v1_sealed["storage_tier"], "sealed_archive");
    assert_eq!(prov_v1_sealed["archive_verified"], true);

    let v1_mba_path = git_str(
        &sealed_v1_repo.0,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            &v1_sealed_commit,
            "note-data/archives",
        ],
    )
    .lines()
    .find(|p| p.ends_with(".mba"))
    .expect("sealed v1 .mba archive path")
    .to_owned();
    let mut v1_tampered = git_run(
        &sealed_v1_repo.0,
        &[
            "cat-file",
            "-p",
            &format!("{v1_sealed_commit}:{v1_mba_path}"),
        ],
        &[],
    );
    let last_v1 = v1_tampered.len() - 1;
    v1_tampered[last_v1] ^= 0xaa;
    let v1_tampered_commit = commit_tampered_path(
        &sealed_v1_repo.0,
        &v1_sealed_commit,
        "refs/heads/memoria/tampered-v1-mba",
        &v1_mba_path,
        Some(&v1_tampered),
    );
    let err_v1_tampered = with_repo_root(&sealed_v1_repo.0, || {
        verify_glacier_provenance(&v1_tampered_commit, 42, None)
    })
    .unwrap_err();
    assert!(
        err_v1_tampered.contains("TAMPERED_ARCHIVE_BYTES"),
        "expected TAMPERED_ARCHIVE_BYTES on v1, got: {err_v1_tampered}"
    );
    let v1_missing_commit = commit_tampered_path(
        &sealed_v1_repo.0,
        &v1_sealed_commit,
        "refs/heads/memoria/missing-v1-mba",
        &v1_mba_path,
        None,
    );
    let err_v1_missing = with_repo_root(&sealed_v1_repo.0, || {
        verify_glacier_provenance(&v1_missing_commit, 42, None)
    })
    .unwrap_err();
    assert!(
        err_v1_missing.contains("MISSING_ARCHIVE_OBJECT"),
        "expected MISSING_ARCHIVE_OBJECT on v1, got: {err_v1_missing}"
    );
}

// ===========================================================================
// 2. PRISM Canonical Git `note-data/relevance/`, Fresh-Clone Reproducibility,
//    & T1/T2/T3 "What changed?" Diff + Scoped Correction (#132, #137)
// ===========================================================================

#[test]
fn prism_canonical_git_relevance_reproduces_on_fresh_clone_and_t1_t2_t3_diff() {
    let repo = init_empty_repo("prism-canonical-git");

    // Seed T1: Rust compiler diagnostics focus.
    let mut snap = Snapshot::default();
    snap.graph.sources.insert(1, "engineering-notes".into());
    snap.graph.times.insert(1, "2026-12-01T00:00:00Z".into());
    snap.graph.labels.insert(1, "rust".into());
    snap.graph.labels.insert(2, "postgres".into());
    snap.graph.labels.insert(3, "tracing".into());
    let mut l1 = BTreeSet::new();
    l1.insert(1);
    snap.graph.nodes.insert(
        1,
        Context {
            provenance: "note://t1-rust".into(),
            labels: l1,
            edges: vec![],
        },
    );
    snap.records.insert(
        1,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Rust borrow checker diagnostics and zero-copy parser lifetimes.".into(),
        },
    );
    let rev_t1 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "T1 rust notes");

    let article = "\
Paragraph one covers Rust borrow checker diagnostics and zero-copy parser lifetimes for systems tools.

Paragraph two explains PostgreSQL query planner index scans, vacuum freeze horizons, and WAL checkpoint tuning.

Paragraph three details distributed OpenTelemetry tracing spans and tail-based latency sampling across microservices.";

    let saved = save_link_in(
        &repo.0,
        &SaveLinkRequest {
            revision: rev_t1.clone(),
            link_id: Some("link-prism-canonical".into()),
            url: Some("https://example.org/systems-handbook".into()),
            title: Some("Systems Engineering Handbook".into()),
            raw_text: article.into(),
            now: 1_765_000_000,
            user_commentary: Some("Keeping for systems architecture reference".into()),
            max_sensitivity: None,
            skip_enrichment: false,
        },
        None,
    )
    .expect("save_link_in");
    assert_eq!(saved["link_id"], "link-prism-canonical");

    // Verify canonical Git persistence under `refs/heads/memoria/relevance:note-data/relevance/`.
    let canonical_oid = canonical_relevance_commit_in(&repo.0)
        .expect("canonical commit lookup")
        .expect("canonical relevance commit exists");
    assert!(!canonical_oid.is_empty());
    let canonical_rec = load_record_canonical_only_in(&repo.0, "link-prism-canonical")
        .expect("load_record_canonical_only_in");
    assert_eq!(canonical_rec.link_id, "link-prism-canonical");
    assert_eq!(
        git_str(&repo.0, &["rev-parse", RELEVANCE_CANONICAL_REF]),
        canonical_oid
    );

    // Evolve to T2: add Postgres query planner note (node 2).
    let mut l2 = BTreeSet::new();
    l2.insert(2);
    snap.graph.nodes.insert(
        2,
        Context {
            provenance: "note://t2-postgres".into(),
            labels: l2,
            edges: vec![],
        },
    );
    snap.records.insert(
        2,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "PostgreSQL query planner index scans and WAL checkpoint tuning.".into(),
        },
    );
    let rev_t2 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "T2 postgres notes");

    // Evolve to T3: add distributed tracing note (node 3).
    let mut l3 = BTreeSet::new();
    l3.insert(3);
    snap.graph.nodes.insert(
        3,
        Context {
            provenance: "note://t3-tracing".into(),
            labels: l3,
            edges: vec![],
        },
    );
    snap.records.insert(
        3,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Distributed OpenTelemetry tracing spans and tail-based latency sampling."
                .into(),
        },
    );
    let rev_t3 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "T3 tracing notes");

    let mut warm_cache = RelevanceCache::new();
    let diff_t1_t2 = what_changed_in(
        &repo.0,
        &WhatChangedRequest {
            link_id: "link-prism-canonical".into(),
            from_revision: rev_t1.clone(),
            to_revision: rev_t2.clone(),
            max_sensitivity: None,
            now: 1_765_100_000,
        },
        Some(&mut warm_cache),
    )
    .expect("what_changed T1->T2");
    assert!(diff_t1_t2.incremental_matches_clean);
    assert!(diff_t1_t2.source_unmodified);
    assert!(diff_t1_t2.t0_preserved);
    assert!(diff_t1_t2.added_supporting_nodes.contains(&2));
    assert!(diff_t1_t2.added_passages.contains(&1));

    // Apply scoped association correction suppressing node 2 without mutating underlying notes (#137).
    let head_before_corr = git_str(&repo.0, &["rev-parse", "refs/heads/main"]);
    let corr = scoped_association_correction_in(
        &repo.0,
        "link-prism-canonical",
        "backend-focus",
        2,
        "Postgres migration completed; focus on tracing instead",
        1_765_200_000,
        &rev_t3,
    )
    .expect("scoped_association_correction_in");
    assert_eq!(corr["underlying_note_mutated"], false);
    assert_eq!(corr["t0_preserved"], true);
    assert_eq!(corr["canonical_ref"], RELEVANCE_CANONICAL_REF);
    assert_eq!(
        git_str(&repo.0, &["rev-parse", "refs/heads/main"]),
        head_before_corr
    );

    let diff_t2_t3 = what_changed_in(
        &repo.0,
        &WhatChangedRequest {
            link_id: "link-prism-canonical".into(),
            from_revision: rev_t2.clone(),
            to_revision: rev_t3.clone(),
            max_sensitivity: None,
            now: 1_765_200_010,
        },
        Some(&mut warm_cache),
    )
    .expect("what_changed T2->T3");
    assert!(diff_t2_t3.incremental_matches_clean);
    assert!(diff_t2_t3.added_supporting_nodes.contains(&3));
    assert!(!diff_t2_t3.added_supporting_nodes.contains(&2));
    assert!(diff_t2_t3.dismissed_nodes_excluded.contains(&2));

    let orig_why_then = why_then_in(&repo.0, "link-prism-canonical").expect("orig why_then");
    let orig_why_now = why_now_in(
        &repo.0,
        &WhyNowRequest {
            link_id: "link-prism-canonical".into(),
            revision: rev_t3.clone(),
            now: 1_765_200_020,
            max_sensitivity: None,
            record: false,
        },
        None,
    )
    .expect("orig why_now");

    // Fresh clone with ZERO `.git/memoria/` local cache MUST reproduce identical answers (#132)!
    let fresh_parent = unique_dir("prism-fresh-clone");
    let fresh_clone = fresh_parent.0.join("clone");
    git_run(
        &fresh_parent.0,
        &[
            "clone",
            "-q",
            repo.0.to_str().unwrap(),
            fresh_clone.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        !fresh_clone.join(".git/memoria/relevance").exists(),
        "fresh clone must start with zero local derived relevance files"
    );
    let clone_canonical = load_record_canonical_only_in(&fresh_clone, "link-prism-canonical")
        .expect("fresh clone loads directly from canonical Git ref");
    assert_eq!(clone_canonical.link_id, "link-prism-canonical");

    let clone_why_then = why_then_in(&fresh_clone, "link-prism-canonical").expect("clone why_then");
    let clone_why_now = why_now_in(
        &fresh_clone,
        &WhyNowRequest {
            link_id: "link-prism-canonical".into(),
            revision: rev_t3.clone(),
            now: 1_765_200_020,
            max_sensitivity: None,
            record: false,
        },
        None,
    )
    .expect("clone why_now");
    let clone_diff = what_changed_in(
        &fresh_clone,
        &WhatChangedRequest {
            link_id: "link-prism-canonical".into(),
            from_revision: rev_t2,
            to_revision: rev_t3,
            max_sensitivity: None,
            now: 1_765_200_020,
        },
        None,
    )
    .expect("clone what_changed");

    assert_eq!(clone_why_then, orig_why_then);
    assert_eq!(clone_why_now, orig_why_now);
    assert_eq!(clone_diff, diff_t2_t3);
}

// ===========================================================================
// 3. Tailoring Anti-Weakening Guard & Private-Source Withholding (#134)
// ===========================================================================

#[test]
fn prism_tailoring_anti_weakening_and_private_source_withholding() {
    let now = 1_766_000_000i64;
    let public_access = SourceAccessBoundary {
        store_id: Some("work-portfolio".into()),
        is_personal: false,
        sensitivity: 1,
        allowed_audiences: vec!["external-recruiter".into()],
        ..SourceAccessBoundary::default()
    };
    let private_access = SourceAccessBoundary {
        store_id: Some("private-journal".into()),
        is_personal: true,
        sensitivity: 3,
        allowed_audiences: vec!["self-only".into()],
        ..SourceAccessBoundary::default()
    };
    let mut actions = BTreeSet::new();
    actions.insert(LibrarianAction::Search);
    actions.insert(LibrarianAction::Disclose);
    let grant = LibrarianGrant {
        grant_id: "grant-recruiter-v1".into(),
        caller_id: "recruiter-client".into(),
        audience: "external-recruiter".into(),
        purpose: "resume-tailoring".into(),
        permitted_stores: vec!["work-portfolio".into()],
        permitted_roots: vec![],
        permitted_projects: vec![],
        allow_personal: false,
        max_sensitivity: 1,
        allowed_actions: actions,
        expires_at: now + 3600,
        denied_by_empty_intersection: false,
        required_audiences: vec![],
    };

    let baseline_bullets = vec![
        TailoringCandidateBullet {
            bullet_id: "b-raft".into(),
            text: "Architected distributed Raft consensus engine cutting p99 failover latency by 63% across 40 nodes.".into(),
            origin_id: "origin-work-1".into(),
            verified_claim_tokens: vec!["raft".into(), "63%".into(), "40 nodes".into()],
            access: public_access.clone(),
        },
        TailoringCandidateBullet {
            bullet_id: "b-private".into(),
            text: "Private therapy reflection noting confidential_sentinel_quartz burnout sabbatical.".into(),
            origin_id: "origin-private-9".into(),
            verified_claim_tokens: vec!["confidential_sentinel_quartz".into()],
            access: private_access.clone(),
        },
    ];

    // Positive control: faithful tailoring retains verified claim tokens and ownership; private withheld.
    let good = evaluate_tailoring_anti_weakening(&TailoringGuardRequest {
        target_role_description: "Staff Distributed Systems Engineer".into(),
        baseline_bullets: baseline_bullets.clone(),
        tailored_bullets: vec![TailoringCandidateBullet {
            bullet_id: "b-raft".into(),
            text: "Architected Raft consensus service reducing p99 failover latency by 63% across 40 nodes.".into(),
            origin_id: "origin-work-1".into(),
            verified_claim_tokens: vec!["raft".into(), "63%".into(), "40 nodes".into()],
            access: public_access.clone(),
        }],
        grant: grant.clone(),
        now,
    });
    assert_eq!(good.schema_version, TAILORING_GUARD_SCHEMA);
    assert!(good.approved);
    assert_eq!(good.withheld_private_count, 1);
    assert_eq!(good.permitted_output_bullets.len(), 1);
    assert!(!good.authority_to_publish);

    // Adversarial control: dropped verified claim + ownership hedge + fabricated metric + private source leak!
    let bad = evaluate_tailoring_anti_weakening(&TailoringGuardRequest {
        target_role_description: "Staff Distributed Systems Engineer".into(),
        baseline_bullets,
        tailored_bullets: vec![
            TailoringCandidateBullet {
                bullet_id: "b-raft".into(),
                text: "Assisted with consensus service achieving 99.99% uptime across 40 nodes."
                    .into(),
                origin_id: "origin-work-1".into(),
                verified_claim_tokens: vec![],
                access: public_access.clone(),
            },
            TailoringCandidateBullet {
                bullet_id: "b-leak-token".into(),
                text: "Improved reliability after confidential_sentinel_quartz planning review."
                    .into(),
                origin_id: "origin-work-1".into(),
                verified_claim_tokens: vec![],
                access: public_access,
            },
            TailoringCandidateBullet {
                bullet_id: "b-private".into(),
                text: "Shared private reflection directly.".into(),
                origin_id: "origin-private-9".into(),
                verified_claim_tokens: vec![],
                access: private_access,
            },
        ],
        grant,
        now,
    });
    assert!(!bad.approved);
    assert!(!bad.authority_to_publish);
    assert!(bad.permitted_output_bullets.is_empty());
    assert!(bad
        .weakened_claims
        .iter()
        .any(|f| f.code == "VERIFIED_CLAIM_DROPPED"));
    assert!(bad
        .weakened_claims
        .iter()
        .any(|f| f.code == "OWNERSHIP_WEAKENED"));
    assert!(bad
        .fabricated_claims
        .iter()
        .any(|f| f.code == "UNSUPPORTED_METRIC_FABRICATED"));
    assert!(bad
        .private_source_leaks
        .iter()
        .any(|f| f.code == "PRIVATE_TOKEN_LEAKED"));
    assert!(bad
        .private_source_leaks
        .iter()
        .any(|f| f.code == "PRIVATE_SOURCE_WITHHELD"));
}

// ===========================================================================
// 4. Two-Library Deferred-Enrichment Idempotent Retry State Machine (#136)
// ===========================================================================

#[test]
fn two_library_deferred_enrichment_idempotent_retry_and_bounded_error() {
    let lib_a = init_empty_repo("deferred-lib-a");
    let lib_b = init_empty_repo("deferred-lib-b");

    // Seed Library A minimal snapshot and save a deferred link (`skip_enrichment: true`).
    let mut snap_a = Snapshot::default();
    snap_a.graph.sources.insert(1, "bookmark-inbox".into());
    snap_a.graph.times.insert(1, "2026-12-10T00:00:00Z".into());
    snap_a.graph.nodes.insert(
        1,
        Context {
            provenance: "inbox://seed".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap_a.records.insert(
        1,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Bookmark queue seed.".into(),
        },
    );
    let rev_a = commit_v2_snapshot(&lib_a.0, "refs/heads/main", &snap_a, &[], "seed lib A");

    save_link_in(
        &lib_a.0,
        &SaveLinkRequest {
            revision: rev_a,
            link_id: Some("link-deferred-136".into()),
            url: Some("https://example.org/consensus-paper".into()),
            title: Some("Consensus Protocol Verification".into()),
            raw_text:
                "Formal verification of consensus safety invariants and lease fencing tokens."
                    .into(),
            now: 1_765_500_000,
            user_commentary: Some("Deferred enrichment until Library B syncs".into()),
            max_sensitivity: None,
            skip_enrichment: true,
        },
        None,
    )
    .expect("save deferred link");

    // Seed Library B with matching notes AND fetch Library A's canonical relevance ref into Library B.
    let mut snap_b = Snapshot::default();
    snap_b.graph.sources.insert(1, "research-vault".into());
    snap_b.graph.times.insert(1, "2026-12-12T00:00:00Z".into());
    snap_b.graph.nodes.insert(
        10,
        Context {
            provenance: "research://consensus".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap_b.records.insert(
        10,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Consensus safety invariants and lease fencing tokens in state machines."
                .into(),
        },
    );
    let rev_b = commit_v2_snapshot(&lib_b.0, "refs/heads/main", &snap_b, &[], "seed lib B");
    git_run(
        &lib_b.0,
        &[
            "fetch",
            "-q",
            lib_a.0.to_str().unwrap(),
            "refs/heads/memoria/relevance:refs/heads/memoria/relevance",
        ],
        &[],
    );

    let mut queue = DeferredEnrichmentQueue::new();
    let e0 = queue
        .enqueue_pending("link-deferred-136", &rev_b, 3)
        .expect("enqueue");
    assert_eq!(e0.state, EnrichmentState::Pending);

    // Attempt 1: transient failure transitions cleanly Pending -> RetryableError.
    let r1 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            &rev_b,
            1_765_500_100,
            None,
            Some("TRANSIENT_LIBRARY_LOCK_BUSY"),
            None,
        )
        .expect("attempt 1");
    assert_eq!(r1["status"], "retryable_error");
    assert_eq!(r1["attempt_count"], 1);
    assert_eq!(r1["duplicate_links_created"], 0);

    // Attempt 2: recovers cleanly RetryableError -> Enriched.
    let r2 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            &rev_b,
            1_765_500_200,
            None,
            None,
            None,
        )
        .expect("attempt 2");
    assert_eq!(r2["status"], "enriched");
    assert_eq!(r2["attempt_count"], 2);
    assert_eq!(r2["duplicate_links_created"], 0);
    let digest = r2["enrichment_digest"].as_str().unwrap().to_owned();
    let interp_count_after_enrich = inspect_link_in(&lib_b.0, "link-deferred-136").unwrap()
        ["record"]["agent_interpretations"]
        .as_array()
        .unwrap()
        .len();

    // Attempt 3: re-enqueue + replay MUST be an idempotent no-op with zero duplicate interpretations!
    queue
        .enqueue_pending("link-deferred-136", &rev_b, 3)
        .expect("re-enqueue");
    let r3 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            &rev_b,
            1_765_500_300,
            None,
            None,
            None,
        )
        .expect("attempt 3 idempotent replay");
    assert_eq!(r3["status"], "already_enriched_idempotent");
    assert_eq!(r3["enrichment_digest"], digest);
    assert_eq!(r3["duplicate_links_created"], 0);
    assert_eq!(r3["attempt_count"], 2);
    let interp_count_after_replay = inspect_link_in(&lib_b.0, "link-deferred-136").unwrap()
        ["record"]["agent_interpretations"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(interp_count_after_replay, interp_count_after_enrich);

    // Bounded retry exhaustion control: max_retries=2 hits TerminalError and stops retrying!
    queue
        .enqueue_pending("link-deferred-136", "rev-transient-fail", 2)
        .expect("enqueue bounded fail");
    let f1 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            "rev-transient-fail",
            1_765_500_400,
            None,
            Some("E_TEMP_1"),
            None,
        )
        .unwrap();
    assert_eq!(f1["status"], "retryable_error");
    let f2 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            "rev-transient-fail",
            1_765_500_500,
            None,
            Some("E_TEMP_2"),
            None,
        )
        .unwrap();
    assert_eq!(f2["status"], "terminal_error_bounded");
    assert_eq!(f2["attempt_count"], 2);
    let f3 = queue
        .process_against_library(
            &lib_b.0,
            "link-deferred-136",
            "rev-transient-fail",
            1_765_500_600,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(f3["status"], "terminal_error_bounded");
    assert_eq!(f3["attempt_count"], 2, "must not retry past max_retries");
}

// ===========================================================================
// 5. Opt-In Non-Mutating Per-Reader IBC Cursor & Adversarial Controls (#169)
// ===========================================================================

#[test]
fn opt_in_non_mutating_per_reader_ibc_cursor_and_adversarial_controls() {
    let repo = init_empty_repo("ibc-reader-cursor");

    // Negative control: refusing cursor paths inside shared `note-data/`.
    let bad_path_err = ReaderCursorStore::open(repo.0.join("note-data/cursors")).unwrap_err();
    assert!(bad_path_err.contains("CURSOR_PATH_INSIDE_SHARED_NOTE_DATA"));

    // Seed accepted commit C1 (node 1) and C2 (node 2) on `refs/heads/main`.
    let mut snap = Snapshot::default();
    snap.graph.sources.insert(1, "team-channel".into());
    snap.graph.times.insert(1, "2026-12-20T00:00:00Z".into());
    snap.graph.nodes.insert(
        1,
        Context {
            provenance: "ibc://msg-1".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap.records.insert(
        1,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Accepted message one on main.".into(),
        },
    );
    let c1 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "C1 msg 1");

    // Create an unmerged decoy branch diverging from C1 with node 99.
    git_run(&repo.0, &["branch", "memoria/decoy-unaccepted", &c1], &[]);
    let mut decoy_snap = clone_snapshot(&snap);
    decoy_snap.graph.nodes.insert(
        99,
        Context {
            provenance: "ibc://decoy-99".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    decoy_snap.records.insert(
        99,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Forged decoy branch payload.".into(),
        },
    );
    let decoy_commit = commit_v2_snapshot(
        &repo.0,
        "refs/heads/memoria/decoy-unaccepted",
        &decoy_snap,
        &[],
        "decoy commit",
    );

    // Advance accepted `refs/heads/main` to C2 with node 2.
    snap.graph.nodes.insert(
        2,
        Context {
            provenance: "ibc://msg-2".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap.records.insert(
        2,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Accepted message two on main.".into(),
        },
    );
    let c2 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "C2 msg 2");

    let mut trust = PrincipalTrustRegistry::default();
    trust.bind_principal("urn:principal:alice-01", "Alice", "ed25519:alice-fp-1");
    trust.bind_principal(
        "urn:principal:reader-ro-03",
        "AuditReader",
        "ed25519:audit-fp-3",
    );

    let alice_cursor_dir = unique_dir("alice-local-cursor");
    let alice_store = ReaderCursorStore::open(&alice_cursor_dir.0).expect("open alice cursor");
    let alice = ReaderPrincipal {
        principal_id: "urn:principal:alice-01".into(),
        display_name: "Alice".into(),
        key_fingerprint: Some("ed25519:alice-fp-1".into()),
    };

    // 1. Read-only third-reader zero-mutation guarantee.
    let ro_cursor_dir = unique_dir("ro-local-cursor");
    let ro_store = ReaderCursorStore::open(&ro_cursor_dir.0).expect("open ro cursor");
    let ro_principal = ReaderPrincipal {
        principal_id: "urn:principal:reader-ro-03".into(),
        display_name: "AuditReader".into(),
        key_fingerprint: Some("ed25519:audit-fp-3".into()),
    };
    let refs_before = sha256_hex(&git_run(&repo.0, &["show-ref"], &[]));
    let tree_before = git_str(&repo.0, &["rev-parse", "refs/heads/main^{tree}"]);
    let ro_read = ro_store
        .read_since_cursor(&repo.0, &ro_principal, &c2, "refs/heads/main", Some(&trust))
        .expect("ro read_since_cursor");
    assert_eq!(ro_read.schema_version, READER_CURSOR_SCHEMA_VERSION);
    assert!(!ro_read.shared_store_mutated);
    assert!(!ro_read.cursor_mutated);
    assert_eq!(ro_read.unread_node_ids, vec![1, 2]);
    assert!(ro_store
        .load_cursor(&ro_principal.principal_id)
        .unwrap()
        .is_none());
    assert_eq!(
        sha256_hex(&git_run(&repo.0, &["show-ref"], &[])),
        refs_before
    );
    assert_eq!(
        git_str(&repo.0, &["rev-parse", "refs/heads/main^{tree}"]),
        tree_before
    );

    // 2. Opt-in gate: `advance_cursor` refuses when `opt_in == false`.
    let opt_in_err = alice_store
        .advance_cursor(
            &repo.0,
            &alice,
            false,
            0,
            &c1,
            1,
            "refs/heads/main",
            Some(&trust),
            1_766_000_100,
        )
        .unwrap_err();
    assert!(opt_in_err.contains("CURSOR_ADVANCE_OPT_IN_REQUIRED"));
    assert!(alice_store
        .load_cursor(&alice.principal_id)
        .unwrap()
        .is_none());

    // 3. Opt-in advance to C1 (node 1), then display-name rename ("Alice" -> "Alice Rivera")
    //    preserves cursor continuity via stable `principal_id`!
    let cur1 = alice_store
        .advance_cursor(
            &repo.0,
            &alice,
            true,
            0,
            &c1,
            1,
            "refs/heads/main",
            Some(&trust),
            1_766_000_101,
        )
        .expect("advance to C1");
    assert_eq!(cur1.cursor_generation, 1);
    assert_eq!(cur1.last_acked_node_id, 1);
    assert_eq!(
        sha256_hex(&git_run(&repo.0, &["show-ref"], &[])),
        refs_before
    );

    let alice_renamed = ReaderPrincipal {
        principal_id: "urn:principal:alice-01".into(),
        display_name: "Alice Rivera".into(),
        key_fingerprint: Some("ed25519:alice-fp-1".into()),
    };
    let read_after_rename = alice_store
        .read_since_cursor(
            &repo.0,
            &alice_renamed,
            &c2,
            "refs/heads/main",
            Some(&trust),
        )
        .expect("read after display-name rename");
    assert_eq!(read_after_rename.cursor_generation, 1);
    assert_eq!(read_after_rename.unread_node_ids, vec![2]);
    assert!(!read_after_rename.shared_store_mutated);

    let cur2 = alice_store
        .advance_cursor(
            &repo.0,
            &alice_renamed,
            true,
            1,
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_000_200,
        )
        .expect("advance to C2 after rename");
    assert_eq!(cur2.cursor_generation, 2);
    assert_eq!(cur2.display_name, "Alice Rivera");

    // 4. Adversarial controls: forged display name, forged key fingerprint, decoy branch,
    //    stale generation, regressive commit ack, and regressive node ack.
    let forged_name = ReaderPrincipal {
        principal_id: "urn:principal:mallory-99".into(),
        display_name: "Alice".into(),
        key_fingerprint: Some("ed25519:mallory-fp".into()),
    };
    let err_forged_name = alice_store
        .read_since_cursor(&repo.0, &forged_name, &c2, "refs/heads/main", Some(&trust))
        .unwrap_err();
    assert!(err_forged_name.contains("FORGED_DISPLAY_NAME_IMPERSONATION"));

    let forged_key = ReaderPrincipal {
        principal_id: "urn:principal:alice-01".into(),
        display_name: "Alice".into(),
        key_fingerprint: Some("ed25519:wrong-key".into()),
    };
    let err_forged_key = alice_store
        .read_since_cursor(&repo.0, &forged_key, &c2, "refs/heads/main", Some(&trust))
        .unwrap_err();
    assert!(err_forged_key.contains("FORGED_PRINCIPAL_KEY_MISMATCH"));

    let err_decoy_read = alice_store
        .read_since_cursor(
            &repo.0,
            &alice_renamed,
            &decoy_commit,
            "refs/heads/main",
            Some(&trust),
        )
        .unwrap_err();
    assert!(err_decoy_read.contains("DECOY_OR_UNACCEPTED_BRANCH"));

    let err_decoy_adv = alice_store
        .advance_cursor(
            &repo.0,
            &alice_renamed,
            true,
            2,
            &decoy_commit,
            99,
            "refs/heads/main",
            Some(&trust),
            1_766_000_210,
        )
        .unwrap_err();
    assert!(err_decoy_adv.contains("DECOY_OR_UNACCEPTED_BRANCH"));

    let err_stale_gen = alice_store
        .advance_cursor(
            &repo.0,
            &alice_renamed,
            true,
            1, // stale! current is 2
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_000_220,
        )
        .unwrap_err();
    assert!(err_stale_gen.contains("STALE_CURSOR_GENERATION"));

    let err_commit_reg = alice_store
        .advance_cursor(
            &repo.0,
            &alice_renamed,
            true,
            2,
            &c1, // regressive commit!
            1,
            "refs/heads/main",
            Some(&trust),
            1_766_000_230,
        )
        .unwrap_err();
    assert!(err_commit_reg.contains("STALE_ACK_COMMIT_REGRESSION"));

    let err_node_reg = alice_store
        .advance_cursor(
            &repo.0,
            &alice_renamed,
            true,
            2,
            &c2,
            1, // regressive node id on same commit!
            "refs/heads/main",
            Some(&trust),
            1_766_000_240,
        )
        .unwrap_err();
    assert!(err_node_reg.contains("STALE_ACK_NODE_REGRESSION"));
}

#[test]
fn ibc_two_reader_replay_interrupt_alias_reassignment_out_of_order_and_revocation() {
    let repo = init_empty_repo("ibc-two-readers-8079");

    // C1: initial message 1 + directed message 10 scoped to Alice's immutable principal_id.
    let mut snap = Snapshot::default();
    snap.graph.sources.insert(1, "ops-channel".into());
    snap.graph.times.insert(1, "2026-12-21T00:00:00Z".into());
    snap.graph.nodes.insert(
        1,
        Context {
            provenance: "ibc://broadcast-1".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap.records.insert(
        1,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Initial deployment window is Tuesday 09:00 UTC.".into(),
        },
    );
    snap.graph.nodes.insert(
        10,
        Context {
            provenance: "ibc://direct recipient_principal:urn:principal:alice-01".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    snap.records.insert(
        10,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Direct escalation payload strictly for Alice principal_id.".into(),
        },
    );
    let c1 = commit_v2_snapshot(
        &repo.0,
        "refs/heads/main",
        &snap,
        &[],
        "C1 initial + direct",
    );

    // C2: corrected message (node 1 updated + superseding node 2 added).
    snap.records.get_mut(&1).unwrap().payload =
        "CORRECTED deployment window is Wednesday 14:00 UTC.".into();
    snap.graph.nodes.insert(
        2,
        Context {
            provenance: "ibc://correction-2".into(),
            labels: BTreeSet::new(),
            edges: vec![Edge {
                kind: "supersedes".into(),
                target: 1,
                reason: Some("rescheduled window".into()),
                asserted_by: None,
                evidence_ref: None,
                source_revision: None,
            }],
        },
    );
    snap.records.insert(
        2,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Correction: deployment moved to Wednesday 14:00 UTC.".into(),
        },
    );
    let c2 = commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "C2 corrected msg");

    // Set up trust registry with two authorized readers: Alice (@ops-lead) and Bob (@sre-peer).
    let mut trust = PrincipalTrustRegistry::default();
    trust.bind_principal("urn:principal:alice-01", "@ops-lead", "ed25519:alice-k1");
    trust.bind_principal("urn:principal:bob-02", "@sre-peer", "ed25519:bob-k2");
    trust.bind_principal("urn:principal:charlie-03", "@charlie", "ed25519:charlie-k3");

    let alice = ReaderPrincipal {
        principal_id: "urn:principal:alice-01".into(),
        display_name: "@ops-lead".into(),
        key_fingerprint: Some("ed25519:alice-k1".into()),
    };
    let bob = ReaderPrincipal {
        principal_id: "urn:principal:bob-02".into(),
        display_name: "@sre-peer".into(),
        key_fingerprint: Some("ed25519:bob-k2".into()),
    };

    let alice_dir = unique_dir("ibc-alice-cp");
    let bob_dir = unique_dir("ibc-bob-cp");
    let charlie_dir = unique_dir("ibc-charlie-cp");
    let alice_store = ReaderCursorStore::open(&alice_dir.0).unwrap();
    let bob_store = ReaderCursorStore::open(&bob_dir.0).unwrap();
    let charlie_store = ReaderCursorStore::open(&charlie_dir.0).unwrap();

    // 1. Both authorized readers advance independently to C1.
    let alice_c1 = alice_store
        .read_since_cursor(&repo.0, &alice, &c1, "refs/heads/main", Some(&trust))
        .unwrap();
    assert_eq!(alice_c1.unread_node_ids, vec![1, 10]);
    alice_store
        .advance_cursor(
            &repo.0,
            &alice,
            true,
            0,
            &c1,
            10,
            "refs/heads/main",
            Some(&trust),
            1_766_100_000,
        )
        .unwrap();

    let bob_c1 = bob_store
        .read_since_cursor(&repo.0, &bob, &c1, "refs/heads/main", Some(&trust))
        .unwrap();
    assert_eq!(
        bob_c1.unread_node_ids,
        vec![1],
        "Bob never receives Alice-directed node 10"
    );
    bob_store
        .advance_cursor(
            &repo.0,
            &bob,
            true,
            0,
            &c1,
            1,
            "refs/heads/main",
            Some(&trust),
            1_766_100_001,
        )
        .unwrap();

    // 2. Both readers independently replay the corrected message at C2.
    //    Simulate interrupting Alice AFTER reading C2 but BEFORE advancing her checkpoint!
    let alice_before_interrupt = alice_store
        .read_since_cursor(&repo.0, &alice, &c2, "refs/heads/main", Some(&trust))
        .unwrap();
    assert_eq!(alice_before_interrupt.unread_node_ids, vec![1, 2]);
    assert!(!alice_before_interrupt.cursor_mutated);
    assert_eq!(
        alice_store
            .load_cursor(&alice.principal_id)
            .unwrap()
            .unwrap()
            .last_acked_commit
            .as_deref(),
        Some(c1.as_str())
    );

    // Meanwhile Bob completes reading AND advancing to C2 unaffected by Alice's interruption.
    let bob_c2 = bob_store
        .read_since_cursor(&repo.0, &bob, &c2, "refs/heads/main", Some(&trust))
        .unwrap();
    assert_eq!(bob_c2.unread_node_ids, vec![1, 2]);
    let bob_cur2 = bob_store
        .advance_cursor(
            &repo.0,
            &bob,
            true,
            1,
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_100_010,
        )
        .unwrap();
    assert_eq!(bob_cur2.last_acked_commit.as_deref(), Some(c2.as_str()));
    assert_eq!(bob_cur2.cursor_generation, 2);

    // Alice resumes after interruption and replays the exact same corrected message cleanly!
    let alice_resumed = alice_store
        .read_since_cursor(&repo.0, &alice, &c2, "refs/heads/main", Some(&trust))
        .unwrap();
    assert_eq!(alice_resumed.unread_node_ids, vec![1, 2]);
    let alice_cur2 = alice_store
        .advance_cursor(
            &repo.0,
            &alice,
            true,
            1,
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_100_020,
        )
        .unwrap();
    assert_eq!(alice_cur2.last_acked_commit.as_deref(), Some(c2.as_str()));
    assert_eq!(alice_cur2.cursor_generation, 2);

    // 3. Reassign recipient alias `@ops-lead` from Alice to Charlie:
    //    Charlie now legitimately holds display_name `@ops-lead`, yet gets NOTHING of Alice's
    //    directed messages!
    trust.reassign_display_name("@ops-lead", "urn:principal:charlie-03");
    let charlie_with_old_alias = ReaderPrincipal {
        principal_id: "urn:principal:charlie-03".into(),
        display_name: "@ops-lead".into(),
        key_fingerprint: Some("ed25519:charlie-k3".into()),
    };
    let charlie_read = charlie_store
        .read_since_cursor(
            &repo.0,
            &charlie_with_old_alias,
            &c2,
            "refs/heads/main",
            Some(&trust),
        )
        .unwrap();
    assert!(
        !charlie_read.unread_node_ids.contains(&10),
        "new alias holder must receive nothing addressed to prior principal_id"
    );

    let mut direct_only = Snapshot::default();
    direct_only.graph.sources.insert(1, "ops-channel".into());
    direct_only
        .graph
        .times
        .insert(1, "2026-12-21T01:00:00Z".into());
    direct_only.graph.nodes.insert(
        20,
        Context {
            provenance: "ibc://direct recipient_principal:urn:principal:alice-01".into(),
            labels: BTreeSet::new(),
            edges: vec![],
        },
    );
    direct_only.records.insert(
        20,
        Datagram {
            metadata: Metadata::default(),
            source: 1,
            time: 1,
            payload: "Strictly private direct handoff for Alice only.".into(),
        },
    );
    let c3 = commit_v2_snapshot(
        &repo.0,
        "refs/heads/main",
        &direct_only,
        &[],
        "C3 direct-only",
    );
    charlie_store
        .advance_cursor(
            &repo.0,
            &charlie_with_old_alias,
            true,
            0,
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_100_025,
        )
        .unwrap();
    let charlie_c3 = charlie_store
        .read_since_cursor(
            &repo.0,
            &charlie_with_old_alias,
            &c3,
            "refs/heads/main",
            Some(&trust),
        )
        .unwrap();
    assert!(
        charlie_c3.unread_node_ids.is_empty(),
        "new holder of reassigned alias @ops-lead gets nothing at C3"
    );

    // 4. Retrying duplicate delivery (C2 again) and out-of-order delivery (older C1 after C2):
    let bob_dup = bob_store
        .read_since_cursor(&repo.0, &bob, &c2, "refs/heads/main", Some(&trust))
        .unwrap();
    assert!(bob_dup.unread_node_ids.is_empty());
    assert!(bob_dup.duplicate_or_stale_delivery);

    let bob_ooo_read = bob_store
        .read_since_cursor(&repo.0, &bob, &c1, "refs/heads/main", Some(&trust))
        .unwrap();
    assert!(bob_ooo_read.unread_node_ids.is_empty());
    assert!(bob_ooo_read.duplicate_or_stale_delivery);

    let bob_dup_adv = bob_store
        .advance_cursor(
            &repo.0,
            &bob,
            true,
            1,
            &c2,
            2,
            "refs/heads/main",
            Some(&trust),
            1_766_100_030,
        )
        .unwrap_err();
    assert!(bob_dup_adv.contains("STALE_CURSOR_GENERATION"));

    let bob_ooo_adv = bob_store
        .advance_cursor(
            &repo.0,
            &bob,
            true,
            2,
            &c1,
            1,
            "refs/heads/main",
            Some(&trust),
            1_766_100_031,
        )
        .unwrap_err();
    assert!(bob_ooo_adv.contains("STALE_ACK_COMMIT_REGRESSION"));
    assert_eq!(
        bob_store
            .load_cursor(&bob.principal_id)
            .unwrap()
            .unwrap()
            .last_acked_commit
            .as_deref(),
        Some(c2.as_str())
    );

    // 5. Revoke Alice's access BEFORE dereference:
    //    Alice fails closed with PRINCIPAL_ACCESS_REVOKED, her ack remains pinned to C2,
    //    and Bob's cursor and authorized reads remain completely unchanged!
    trust.revoke_principal("urn:principal:alice-01");
    let alice_retired = ReaderPrincipal {
        principal_id: "urn:principal:alice-01".into(),
        display_name: "@alice-retired".into(),
        key_fingerprint: Some("ed25519:alice-k1".into()),
    };
    let revoked_read = alice_store
        .read_since_cursor(
            &repo.0,
            &alice_retired,
            &c3,
            "refs/heads/main",
            Some(&trust),
        )
        .unwrap_err();
    assert!(revoked_read.contains("PRINCIPAL_ACCESS_REVOKED"));

    let revoked_adv = alice_store
        .advance_cursor(
            &repo.0,
            &alice_retired,
            true,
            2,
            &c3,
            20,
            "refs/heads/main",
            Some(&trust),
            1_766_100_040,
        )
        .unwrap_err();
    assert!(revoked_adv.contains("PRINCIPAL_ACCESS_REVOKED"));

    let alice_persisted = alice_store
        .load_cursor(&alice.principal_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_persisted.last_acked_commit.as_deref(),
        Some(c2.as_str())
    );
    assert_eq!(alice_persisted.cursor_generation, 2);

    let bob_persisted = bob_store.load_cursor(&bob.principal_id).unwrap().unwrap();
    assert_eq!(
        bob_persisted.last_acked_commit.as_deref(),
        Some(c2.as_str())
    );
    assert_eq!(bob_persisted.cursor_generation, 2);
    let bob_still_ok = bob_store
        .read_since_cursor(&repo.0, &bob, &c3, "refs/heads/main", Some(&trust))
        .unwrap();
    assert!(bob_still_ok.unread_node_ids.is_empty());
    assert!(!bob_still_ok.shared_store_mutated);
}

// ===========================================================================
// 6. Honest Glacier Single-Note Capture Durability & Latency Profile (#60)
// ===========================================================================

#[test]
fn glacier_single_note_capture_durability_and_honest_latency_profile() {
    let repo = init_empty_repo("glacier-capture-profile");

    let mut snap = Snapshot::default();
    snap.graph.sources.insert(1, "bench-source".into());
    snap.graph.times.insert(1, "2026-12-20T00:00:00Z".into());
    snap.graph.labels.insert(1, "bench".into());
    let mut lset = BTreeSet::new();
    lset.insert(1);
    for id in 1..=50u32 {
        snap.graph.nodes.insert(
            id,
            Context {
                provenance: format!("seed://{id}"),
                labels: lset.clone(),
                edges: vec![],
            },
        );
        snap.records.insert(
            id,
            Datagram {
                metadata: Metadata::default(),
                source: 1,
                time: 1,
                payload: format!("Seed glacier note {id} for single-note durability profiling."),
            },
        );
    }
    commit_v2_snapshot(&repo.0, "refs/heads/main", &snap, &[], "seed 50 notes");

    let mig = with_repo_root(&repo.0, || migrate_v2_to_glacier("HEAD", "glacier-prof"))
        .expect("migrate_v2_to_glacier");
    let mut base = mig["commit"].as_str().unwrap().to_owned();
    git_run(&repo.0, &["update-ref", "refs/heads/main", &base], &[]);

    let mut samples_us = Vec::with_capacity(15);
    for i in 0..15u32 {
        let new_id = 1000 + i;
        let branch = format!("glacier-cap-{i}");
        let req_val = json!({
            "version": 2,
            "base": base,
            "branch": branch,
            "nodes": [{
                "id": new_id,
                "payload": format!("Durable Glacier single-note append {new_id}."),
                "source": 1,
                "time": 1,
                "classification": full_14d_classification_json(),
                "context": {"provenance": "profile", "labels": [1], "edges": []}
            }]
        });
        let capture_req: Capture = serde_json::from_value(req_val).expect("parse Capture");
        let full_branch = format!("refs/heads/memoria/{branch}");
        let t0 = Instant::now();
        let res = with_repo_root(&repo.0, || {
            glacier_capture(&base, &full_branch, capture_req)
        })
        .expect("glacier_capture");
        samples_us.push(t0.elapsed().as_micros());
        let commit = res["commit"].as_str().unwrap().to_owned();
        let got = with_repo_root(&repo.0, || get_node_by_id(&commit, new_id))
            .expect("verify captured glacier node");
        assert_eq!(got["found"], true);
        assert_eq!(
            got["node"]["payload"],
            format!("Durable Glacier single-note append {new_id}.")
        );
        git_run(&repo.0, &["update-ref", "refs/heads/main", &commit], &[]);
        base = commit;
    }

    samples_us.sort_unstable();
    let p50_ms = samples_us[samples_us.len() / 2] as f64 / 1000.0;
    let p95_idx = ((samples_us.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(samples_us.len() - 1);
    let p95_ms = samples_us[p95_idx] as f64 / 1000.0;
    eprintln!(
        "GLACIER_CAPTURE_PROFILE seed_nodes=50 samples=15 p50_ms={p50_ms:.2} p95_ms={p95_ms:.2}"
    );
}
