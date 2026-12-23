//! Issue #179 Glacier v2 (`memoria.scale.v2`) schema parity + 2026-12-22 transcript
//! wire-byte acceptance regression suite.
//!
//! Links independent qualification to #172/#173/#167 and verifies #186/#127 classification
//! admission parity across v2-flat, migrated Glacier, sealed `.mba` archives, fresh clones,
//! pre-commit/connector admission, and embedded `MemoriaEngine` read paths.

use memoria::{
    admission::{
        verify_admission_with_receipt, verify_data_only, verify_staged,
        write_staged_admission_receipt,
    },
    bitemporal::{
        ApplicabilityScope, BitemporalRecallRequest, BitemporalRecord, GuidanceStatus, ScopeKind,
        TemporalEnvelope, TemporalPoint,
    },
    codec::gzip_decompress,
    derived_views::{ingest_glacier_claims, DerivedViewStore},
    engine::{AuxiliaryRecord, MemoriaEngine},
    glacier_cli::{glacier_get_record, is_glacier_commit, reconcile_glacier_commits},
    librarian::{LibrarianAction, LibrarianGrant},
    lineage::LineageRequest,
    prism::{PrismBounds, PrismRelevanceRequest},
    retrieval::{RankRequest, SemanticMode},
    scale_store::{
        decode_records, encode_record, encode_record_v1, verify_glacier_blobs, ScaleStore,
        ARCHIVE_CAPACITY, BLOCK_DIR_ROW, SCALE_FORMAT_V2,
    },
    schema::AdmissionReceipt,
    store::{with_repo_root, Attachment, Attention, Capture, Context, Edge, Input, QueryOptions, Selector},
    unified_recall::{RecallScope, UnifiedSearchRequest},
    Confidence, DatagramPlane, Durability, Field, MaintenanceState, Metadata, NodeKind, Predicate,
    Priority, Sensitivity, PRESENCE_MASK, VERSION,
};
use serde_json::{json, Map as JsonMap, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_repo(tag: &str) -> TempDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-179-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    git(&p, &["init", "-b", "main"]);
    git(&p, &["config", "user.name", "Test179"]);
    git(&p, &["config", "user.email", "test179@example.invalid"]);
    fs::write(p.join("README.md"), "# glacier v2 parity test\n").unwrap();
    git(&p, &["add", "README.md"]);
    git(&p, &["commit", "-m", "init"]);
    TempDir(p)
}

fn run_raw(dir: &Path, program: &str, args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test179")
        .env("GIT_AUTHOR_EMAIL", "test179@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test179")
        .env("GIT_COMMITTER_EMAIL", "test179@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = run_raw(dir, "git", args, &[]);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn git_bytes(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = run_raw(dir, "git", args, &[]);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn memoria_cli(dir: &Path, args: &[&str], stdin_str: &str) -> (bool, Value) {
    let out = run_raw(dir, env!("CARGO_BIN_EXE_memoria"), args, stdin_str.as_bytes());
    let raw = if out.status.success() {
        &out.stdout
    } else {
        &out.stderr
    };
    let parsed: Value = serde_json::from_slice(raw).unwrap_or_else(|e| {
        panic!(
            "non-json output for {args:?} (ok={}): {e}\nstdout={}\nstderr={}",
            out.status.success(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

fn full_classification(overrides: &[(&str, Value)]) -> Value {
    let mut fields = JsonMap::new();
    for f in Field::ALL {
        fields.insert(f.name().to_string(), json!("unknown"));
    }
    for (k, v) in overrides {
        fields.insert((*k).to_string(), v.clone());
    }
    json!({
        "schema_version": VERSION,
        "fields": fields
    })
}

fn all_14_assessed_classification(
    importance: u8,
    priority: Value,
    sensitivity: Value,
    node_kind: u8,
) -> Value {
    full_classification(&[
        ("importance", json!(importance)),
        ("priority", priority),
        ("relation_weight", json!(2)),
        ("relation_depth", json!(1)),
        ("source_value", json!(3)),
        ("confidence", json!(0)), // known-zero Unsupported
        ("durability", json!(1)), // logical 1 -> wire code 0 (Fleeting)
        ("sensitivity", sensitivity),
        ("node_kind", json!(node_kind)),
        ("source_kind", json!(1)),
        ("knowledge_kind", json!(0)), // known-zero Declarative
        ("temporal_kind", json!(2)),
        ("derivation_kind", json!(0)), // known-zero Original
        ("maintenance_state", json!(0)), // known-zero Current
    ])
}

/// Inspect raw wire bytes of a single `ScaleRecord` inside `segment.bin` or a decompressed
/// `.mba` block, returning `(metadata_bits, metadata_present, raw_6_byte_trailer)` directly
/// from the binary wire stream (NOT from JSON display!).
fn extract_wire_metadata_from_scale_bytes(raw: &[u8], target_id: u32) -> Option<(u32, u16, [u8; 6])> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let id = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let lc_byte = raw[pos + 16];
        let has_meta = (lc_byte & 0x80) != 0;
        let has_v2 = (lc_byte & 0x40) != 0;
        let lc = (lc_byte & 0x3f) as usize;
        pos += 17 + lc * 4;
        let plen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2 + plen;
        let trailer = if has_meta {
            let t: [u8; 6] = raw[pos..pos + 6].try_into().unwrap();
            pos += 6;
            Some(t)
        } else {
            None
        };
        if has_v2 {
            let ext_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4 + ext_len;
        }
        if id == target_id {
            let t = trailer.unwrap_or([0; 6]);
            let bits = u32::from_le_bytes(t[0..4].try_into().unwrap());
            let present = u16::from_le_bytes(t[4..6].try_into().unwrap());
            return Some((bits, present, t));
        }
    }
    None
}

#[test]
fn glacier_v2_lossless_roundtrip_migration_seal_reconcile_and_v1_compat() {
    let repo = temp_repo("lossless");
    let engine = MemoriaEngine::open(&repo.0).unwrap();
    let head0 = engine.head_oid().unwrap();

    // 1. Capture rich v2-flat records with all 14 Metadata dims, DatagramPlane, provenance,
    //    Attention, Attachments, BitemporalRecord (including Withdrawn), and >240B overflow blob.
    let long_body = "OVERFLOW_BODY_CONTENT_".repeat(25); // > 500 bytes (> 240B datagram ceiling)
    assert!(long_body.len() > 240);
    let aux_1 = AuxiliaryRecord::with_long_body(1, Some("ext-doc-1".into()), long_body.clone());
    let expected_aux_sha = aux_1.body_sha256.clone().unwrap();

    let bt_1 = BitemporalRecord {
        temporal: TemporalEnvelope {
            valid_from: Some(TemporalPoint {
                timestamp: Some(1_700_000_000),
                precision: Default::default(),
                raw: Some("2023-11-14".into()),
            }),
            valid_until: Some(TemporalPoint {
                timestamp: Some(1_900_000_000),
                precision: Default::default(),
                raw: Some("2030-03-19".into()),
            }),
            known_at: Some(TemporalPoint {
                timestamp: Some(1_700_000_100),
                precision: Default::default(),
                raw: None,
            }),
            ..Default::default()
        },
        scopes: vec![ApplicabilityScope {
            kind: ScopeKind::Repository,
            target: Some("memoria-glacier".into()),
            negative: false,
            condition: None,
            expires_at: None,
        }],
        status: GuidanceStatus::Active,
        topic_key: Some("glacier-schema".into()),
        ..Default::default()
    };

    let bt_withdrawn = BitemporalRecord {
        status: GuidanceStatus::Withdrawn {
            withdrawn_at: Some(1_700_050_000),
            reason: Some("retracted by author".into()),
            withdrawn_by: Some("owner".into()),
        },
        topic_key: Some("glacier-schema".into()),
        ..Default::default()
    };

    let mut sources = Map::new();
    sources.insert(1, "agent-session-179".into());
    let mut times = Map::new();
    times.insert(1, "2026-12-22T10:00:00Z".into());
    let mut labels = Map::new();
    labels.insert(1, "glacier-parity".into());

    let mut attention = Map::new();
    attention.insert(1, Attention::Deferred(1_750_000_000));
    let mut attachments = Map::new();
    attachments.insert(
        1,
        vec![Attachment {
            kind: "citation".into(),
            content_ref: "https://example.invalid/spec".into(),
            sha256: Some("abc123".into()),
            label: Some("spec".into()),
            asserted_by: Some("tester".into()),
            verified: true,
        }],
    );
    let mut bitemporal = Map::new();
    bitemporal.insert(1, bt_1.clone());
    bitemporal.insert(3, bt_withdrawn.clone());
    let mut auxiliary = Map::new();
    auxiliary.insert(1, aux_1.clone());

    let cap = engine
        .capture(Capture {
            version: VERSION,
            base: head0.clone(),
            branch: "seed-v2".into(),
            sources,
            times,
            labels,
            rename_labels: Map::new(),
            attention,
            attachments,
            bitemporal,
            auxiliary,
            nodes: vec![
                Input {
                    id: 1,
                    payload: "Primary advisory memory with overflow blob and bitemporal scope".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(
                        3,
                        json!(0),
                        json!(1),
                        8,
                    )),
                    plane: DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "classifier:v2:agent-179".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 2,
                    payload: "CONTROL_PLANE_AUTHORITY_RECORD_DO_NOT_LEAK".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(
                        3,
                        json!(0),
                        json!(0),
                        10,
                    )),
                    plane: DatagramPlane::ControlPlane,
                    context: Context {
                        provenance: "control-plane:kernel".into(),
                        labels: Set::from([1]),
                        edges: vec![Edge {
                            kind: "depends_on".into(),
                            target: 1,
                            reason: None,
                            asserted_by: Some("kernel".into()),
                            evidence_ref: Some("ref:2".into()),
                            source_revision: None,
                        }],
                    },
                    replaces: false,
                },
                Input {
                    id: 3,
                    payload: "Withdrawn advisory guidance should never resurface".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(
                        2,
                        json!(1),
                        json!(1),
                        1,
                    )),
                    plane: DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "classifier:v2:withdrawn".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let v2_commit = cap["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &v2_commit]);

    // 2. Migrate v2 -> Glacier v2 and verify 0 field loss!
    let mig = engine.migrate_to_glacier("HEAD", "to-glacier-v2").unwrap();
    assert_eq!(mig["status"], "migrated");
    assert_eq!(mig["storage_format"], SCALE_FORMAT_V2);
    let glacier_commit = mig["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &glacier_commit]);

    // Confirm `note-data/graph` is GONE (pure Glacier v2 tree, no v2 flat fallback!).
    assert!(!run_raw(&repo.0, "git", &["cat-file", "-e", "HEAD:note-data/graph"], &[])
        .status
        .success());
    assert!(with_repo_root(&repo.0, || is_glacier_commit(&glacier_commit)));

    // Inspect decoded Glacier records directly.
    let (rec1, rec2, rec3) = with_repo_root(&repo.0, || {
        (
            glacier_get_record(&glacier_commit, 1).unwrap().unwrap().0,
            glacier_get_record(&glacier_commit, 2).unwrap().unwrap().0,
            glacier_get_record(&glacier_commit, 3).unwrap().unwrap().0,
        )
    });
    assert_eq!(rec1.plane, DatagramPlane::AdvisoryMemory);
    assert_eq!(rec1.provenance, "classifier:v2:agent-179");
    assert_eq!(rec1.attention, Some(Attention::Deferred(1_750_000_000)));
    assert_eq!(rec1.bitemporal, Some(bt_1));
    assert_eq!(rec1.aux_sha256.as_deref(), Some(expected_aux_sha.as_str()));
    assert!(rec1.aux_blob_oid.is_some());
    assert!(rec1.attachments.iter().any(|a| a.kind == "citation"));
    assert!(rec1.attachments.iter().any(|a| a.kind == "long_body"));

    // Verify >240B overflow blob round-trips with SHA-256 verification via MemoriaEngine::read_auxiliary!
    let read_aux = engine.read_auxiliary("HEAD", 1).unwrap().unwrap();
    assert_eq!(read_aux.long_body.as_deref(), Some(long_body.as_str()));
    assert_eq!(read_aux.body_sha256.as_deref(), Some(expected_aux_sha.as_str()));

    assert_eq!(rec2.plane, DatagramPlane::ControlPlane);
    assert_eq!(rec2.provenance, "control-plane:kernel");
    assert_eq!(rec3.bitemporal, Some(bt_withdrawn));

    // 3. Archive seal + v1 backward compatibility round-trip in ScaleStore.
    let stage = temp_repo("seal-stage");
    let store = ScaleStore::open(stage.0.join("scale")).unwrap();
    let mut stats = Default::default();
    let mut batch = vec![rec1.clone(), rec2.clone(), rec3.clone()];
    store.seal_archive(0, &mut batch, &mut stats).unwrap();
    let (sealed_rec1, _) = store.get_by_id(1).unwrap();
    let (sealed_rec2, _) = store.get_by_id(2).unwrap();
    let (sealed_rec3, _) = store.get_by_id(3).unwrap();
    assert_eq!(sealed_rec1.unwrap(), rec1);
    assert_eq!(sealed_rec2.unwrap(), rec2);
    assert_eq!(sealed_rec3.unwrap(), rec3);

    // Legacy memoria.scale.v1 record decodes cleanly alongside v2!
    let mut v1_bytes = Vec::new();
    encode_record_v1(&mut v1_bytes, &rec1);
    let mut mixed_bytes = v1_bytes;
    encode_record(&mut mixed_bytes, &rec2);
    let decoded_mixed = decode_records(&mixed_bytes).unwrap();
    assert_eq!(decoded_mixed.len(), 2);
    assert_eq!(decoded_mixed[0].id, 1);
    assert_eq!(decoded_mixed[0].metadata_bits, rec1.metadata_bits);
    assert_eq!(decoded_mixed[0].metadata_present, rec1.metadata_present);
    assert_eq!(decoded_mixed[0].plane, DatagramPlane::AdvisoryMemory);
    assert_eq!(decoded_mixed[1], rec2);

    // 4. Redaction + anti-resurrection on Glacier!
    let red = engine.redact("HEAD", 3, "redact-3").unwrap();
    let red_commit = red["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &red_commit]);
    let (red_rec, _, _) = with_repo_root(&repo.0, || {
        glacier_get_record(&red_commit, 3).unwrap().unwrap()
    });
    assert_eq!(red_rec.payload, "[REDACTED]");
    assert_eq!(red_rec.attention, Some(Attention::Dismissed));
    assert_eq!(
        red_rec.metadata().unwrap().get(Field::MaintenanceState),
        Some(MaintenanceState::Superseded.into())
    );
    // Attempting to resurrect redacted node 3 MUST fail!
    let resurrect = engine.capture(Capture {
        version: VERSION,
        base: red_commit.clone(),
        branch: "try-resurrect".into(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: Map::new(),
        nodes: vec![Input {
            id: 3,
            payload: "Resurrected secret".into(),
            source: 1,
            time: 1,
            metadata: Map::new(),
            classification: Some(all_14_assessed_classification(2, json!(1), json!(1), 1)),
            plane: DatagramPlane::AdvisoryMemory,
            context: Context {
                provenance: "evil".into(),
                labels: Set::from([1]),
                edges: Vec::new(),
            },
            replaces: true,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    });
    assert!(resurrect.is_err(), "silent resurrection on Glacier must fail");

    // 5. Diverged 3-way Glacier reconciliation preserves v2 fields + aux blobs!
    let left_aux = AuxiliaryRecord::with_long_body(4, Some("left-4".into()), "L".repeat(300));
    let mut left_aux_map = Map::new();
    left_aux_map.insert(4, left_aux.clone());
    let left_cap = engine
        .capture(Capture {
            version: VERSION,
            base: red_commit.clone(),
            branch: "left-4".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: left_aux_map,
            nodes: vec![Input {
                id: 4,
                payload: "Left writer note with overflow".into(),
                source: 1,
                time: 1,
                metadata: Map::new(),
                classification: Some(all_14_assessed_classification(2, json!(1), json!(0), 0)),
                plane: DatagramPlane::AdvisoryMemory,
                context: Context {
                    provenance: "left-writer".into(),
                    labels: Set::from([1]),
                    edges: Vec::new(),
                },
                replaces: false,
            }],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let left_commit = left_cap["commit"].as_str().unwrap().to_string();

    let right_aux = AuxiliaryRecord::with_long_body(5, Some("right-5".into()), "R".repeat(300));
    let mut right_aux_map = Map::new();
    right_aux_map.insert(5, right_aux.clone());
    let right_cap = engine
        .capture(Capture {
            version: VERSION,
            base: red_commit.clone(),
            branch: "right-5".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: right_aux_map,
            nodes: vec![Input {
                id: 5,
                payload: "Right writer control plane note".into(),
                source: 1,
                time: 1,
                metadata: Map::new(),
                classification: Some(all_14_assessed_classification(3, json!(0), json!(2), 10)),
                plane: DatagramPlane::ControlPlane,
                context: Context {
                    provenance: "right-kernel".into(),
                    labels: Set::from([1]),
                    edges: Vec::new(),
                },
                replaces: false,
            }],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let right_commit = right_cap["commit"].as_str().unwrap().to_string();

    let merged_tree = with_repo_root(&repo.0, || {
        reconcile_glacier_commits(&red_commit, &left_commit, &right_commit)
    })
    .unwrap();
    let merged_commit = git(
        &repo.0,
        &[
            "commit-tree",
            &merged_tree,
            "-p",
            &left_commit,
            "-p",
            &right_commit,
            "-m",
            "reconcile glacier v2",
        ],
    );
    git(&repo.0, &["reset", "--hard", &merged_commit]);

    let (m4, m5) = with_repo_root(&repo.0, || {
        (
            glacier_get_record(&merged_commit, 4).unwrap().unwrap().0,
            glacier_get_record(&merged_commit, 5).unwrap().unwrap().0,
        )
    });
    assert_eq!(m4.provenance, "left-writer");
    assert_eq!(m4.plane, DatagramPlane::AdvisoryMemory);
    assert_eq!(m5.provenance, "right-kernel");
    assert_eq!(m5.plane, DatagramPlane::ControlPlane);
    assert_eq!(
        engine.read_auxiliary("HEAD", 4).unwrap().unwrap().long_body.as_deref(),
        Some("L".repeat(300).as_str())
    );
    assert_eq!(
        engine.read_auxiliary("HEAD", 5).unwrap().unwrap().long_body.as_deref(),
        Some("R".repeat(300).as_str())
    );
}

#[test]
fn glacier_v2_adversarial_sensitivity_plane_separation_and_subsystems() {
    let repo = temp_repo("adversarial");
    let engine = MemoriaEngine::open(&repo.0).unwrap();
    let head0 = engine.head_oid().unwrap();

    let mut sources = Map::new();
    sources.insert(1, "sec-audit".into());
    let mut times = Map::new();
    times.insert(1, "2026-12-22T12:00:00Z".into());
    let mut labels = Map::new();
    labels.insert(1, "audit".into());

    let cap = engine
        .capture(Capture {
            version: VERSION,
            base: head0,
            branch: "seed".into(),
            sources,
            times,
            labels,
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                Input {
                    id: 1,
                    payload: "glacier telemetry public advisory note".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(2, json!(1), json!(0), 0)),
                    plane: DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "origin:public".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 2,
                    payload: "glacier telemetry CANARY_RESTRICTED_SECRET".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(3, json!(0), json!(3), 0)),
                    plane: DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "origin:restricted".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 3,
                    payload: "glacier telemetry CANARY_UNKNOWN_SENSITIVITY".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(
                        2,
                        json!(1),
                        json!("unknown"),
                        0,
                    )),
                    plane: DatagramPlane::AdvisoryMemory,
                    context: Context {
                        provenance: "origin:unknown-sens".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
                Input {
                    id: 4,
                    payload: "glacier telemetry CANARY_CONTROL_PLANE_AUTHORITY".into(),
                    source: 1,
                    time: 1,
                    metadata: Map::new(),
                    classification: Some(all_14_assessed_classification(3, json!(0), json!(0), 10)),
                    plane: DatagramPlane::ControlPlane,
                    context: Context {
                        provenance: "origin:control-plane".into(),
                        labels: Set::from([1]),
                        edges: Vec::new(),
                    },
                    replaces: false,
                },
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    git(&repo.0, &["merge", "--ff-only", cap["commit"].as_str().unwrap()]);
    let mig = engine.migrate_to_glacier("HEAD", "glacier").unwrap();
    let g_commit = mig["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &g_commit]);

    // 1. Glacier rank with max_sensitivity=1 MUST return ONLY node 1 (fail closed on Restricted, unknown sensitivity, and ControlPlane!).
    let ranked = engine
        .rank(&RankRequest {
            revision: "HEAD".into(),
            query: "glacier telemetry".into(),
            limit: 10,
            mode: SemanticMode::LocalHybrid,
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
            max_sensitivity: Some(1),
            allowed_plane: None,
        })
        .unwrap();
    let hit_ids: Vec<u64> = ranked["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_u64().unwrap())
        .collect();
    assert_eq!(hit_ids, vec![1], "rank leaked restricted/unknown/control-plane: {ranked}");

    // 2. Explicit ControlPlane query sees ONLY node 4!
    let cp_ranked = engine
        .rank(&RankRequest {
            revision: "HEAD".into(),
            query: "glacier telemetry".into(),
            limit: 10,
            mode: SemanticMode::LocalHybrid,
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
            max_sensitivity: Some(1),
            allowed_plane: Some(DatagramPlane::ControlPlane),
        })
        .unwrap();
    let cp_ids: Vec<u64> = cp_ranked["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_u64().unwrap())
        .collect();
    assert_eq!(cp_ids, vec![4]);

    // 3. LibrarianGrant fail-closed check on Glacier records!
    let grant = LibrarianGrant::narrow_project_default(
        "g-179",
        "project-agent",
        "audit",
        repo.0.to_str().unwrap(),
        2_000_000_000,
    );
    let now = 1_800_000_000i64;
    with_repo_root(&repo.0, || {
        let r1 = glacier_get_record(&g_commit, 1).unwrap().unwrap().0;
        let r2 = glacier_get_record(&g_commit, 2).unwrap().unwrap().0;
        let r3 = glacier_get_record(&g_commit, 3).unwrap().unwrap().0;
        let r4 = glacier_get_record(&g_commit, 4).unwrap().unwrap().0;
        assert!(grant.permits_glacier_record(&r1, now, LibrarianAction::Disclose));
        assert!(!grant.permits_glacier_record(&r2, now, LibrarianAction::Disclose));
        assert!(!grant.permits_glacier_record(&r3, now, LibrarianAction::Disclose));
        assert!(!grant.permits_glacier_record(&r4, now, LibrarianAction::Disclose));
        // Expired grant fails closed even for public advisory record 1!
        assert!(!grant.permits_glacier_record(&r1, 2_000_000_001, LibrarianAction::Disclose));
    });

    // 4. unified_recall directly against Glacier v2 store!
    let ur = engine
        .search_history(&UnifiedSearchRequest {
            index_dir: repo.0.to_str().unwrap().into(),
            query: "glacier telemetry".into(),
            scope: RecallScope {
                permitted_roots: Vec::new(),
                permitted_projects: Vec::new(),
                allow_personal: false,
                max_sensitivity: 1,
                grant_expires_at: None,
                now: Some(now),
                deny_all: false,
            },
            note_revision: Some("HEAD".into()),
            speaker: None,
            client_kind: None,
            project: None,
            date_from: None,
            date_to: None,
            context_window: 2,
            max_threads: 10,
            min_score: Some(0.05),
            filter: None,
        })
        .unwrap();
    let ur_notes = ur["notes"].as_array().unwrap();
    assert_eq!(ur_notes.len(), 1, "unified_recall leaked: {ur}");
    assert_eq!(ur_notes[0]["node_id"], 1);

    // 5. bitemporal_recall directly against Glacier v2 store!
    let bt_out = engine
        .bitemporal_recall(&BitemporalRecallRequest {
            revision: "HEAD".into(),
            query: Some("glacier telemetry".into()),
            topic_key: None,
            domain: None,
            repository: None,
            path: None,
            now: Some(1_800_000_000),
            as_of_valid: Some(1_800_000_000),
            as_of_known: Some(1_800_000_000),
            max_sensitivity: Some(1),
            historical_authorized: false,
            include_review_candidates: false,
            limit: Some(10),
            filter: None,
        })
        .unwrap();
    let bt_serialized = bt_out.to_string();
    assert!(!bt_serialized.contains("CANARY_RESTRICTED_SECRET"));
    assert!(!bt_serialized.contains("CANARY_UNKNOWN_SENSITIVITY"));
    assert!(!bt_serialized.contains("CANARY_CONTROL_PLANE_AUTHORITY"));

    // 6. derived_views directly against Glacier v2 store!
    let mut dv_store = DerivedViewStore::default();
    let added = with_repo_root(&repo.0, || {
        ingest_glacier_claims(&mut dv_store, "HEAD", "q:telemetry", &grant, now)
    })
    .unwrap();
    assert_eq!(added, 1, "derived_views should ingest only permitted advisory node 1");
    assert!(dv_store.claims.contains_key("glacier:q:telemetry:1"));

    // 7. PRISM directly against Glacier v2 store!
    let prism_resp = engine
        .derive_prism_relevance_glacier(&PrismRelevanceRequest {
            passage: "glacier telemetry public advisory note".into(),
            question: "what glacier telemetry exists?".into(),
            exclude_source_id: None,
            library_revision: "HEAD".into(),
            now,
            grant: grant.clone(),
            delegated_for: None,
            personalization_enabled: true,
            bounds: PrismBounds::default(),
        })
        .unwrap();
    assert_eq!(prism_resp.status, "ok");
    assert!(!prism_resp.authority_to_act);
    assert!(!prism_resp.authority_to_publish);
    assert_eq!(prism_resp.reasons.len(), 1);
    assert_eq!(prism_resp.reasons[0].source_id, "note:1");
    assert_eq!(prism_resp.reasons[0].origin_id, "origin:public");

    // 8. Lineage across v2 -> Glacier migration boundary!
    let lin = engine
        .lineage(&LineageRequest {
            revision: "HEAD".into(),
            node_id: 1,
            repo_id: None,
            trusted_checkpoint: None,
            max_sensitivity: Some(1),
            max_commits: Some(32),
            max_blobs: Some(32),
            additional_heads: Vec::new(),
            redact_omitted_counts: false,
        })
        .unwrap();
    assert!(lin["occurrences"].as_array().unwrap().len() >= 1);

    // 9. Zero Decapod Cargo dependencies in memoria-core!
    let core_toml = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/memoria-core/Cargo.toml"),
    )
    .unwrap();
    let deps_section = core_toml
        .split_once("[dependencies]")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    assert!(
        !deps_section.to_ascii_lowercase().contains("decapod"),
        "memoria-core [dependencies] must have zero Decapod dependencies"
    );
}

#[test]
fn transcript_2026_12_22_wire_byte_admission_and_cross_format_parity() {
    let repo = temp_repo("wire-parity");
    let engine = MemoriaEngine::open(&repo.0).unwrap();

    // 1. Capture two SAME-TEXT records via installed CLI (`memoria remember`) with different
    //    dimensional values:
    //    - Record 1: priority = 0 (known-zero P0), sensitivity = 0 (PublicSafe), all 14 assessed.
    //    - Record 2: priority = "unknown", sensitivity = 2 (Confidential), explicit unknown on priority.
    let shared_text = "Identical text payload for cross-format dimensional wire verification";
    let cls_known_zero = all_14_assessed_classification(3, json!(0), json!(0), 8);
    let cls_unknown_prio = all_14_assessed_classification(1, json!("unknown"), json!(2), 1);

    let (ok1, r1) = memoria_cli(
        &repo.0,
        &["remember"],
        &json!({
            "text": shared_text,
            "source": "cli-wire-test",
            "classification": cls_known_zero,
            "sync": false
        })
        .to_string(),
    );
    assert!(ok1, "remember 1 failed: {r1}");
    let id1 = r1["node_ids"][0].as_u64().unwrap() as u32;
    let c1 = r1["pending_commit"]
        .as_str()
        .expect("remember must return pending_commit");
    git(&repo.0, &["merge", "--ff-only", c1]);
    let head_after_1 = git(&repo.0, &["rev-parse", "HEAD"]);
    let id2 = id1 + 1;
    let (ok2, r2) = memoria_cli(
        &repo.0,
        &["capture"],
        &json!({
            "version": VERSION,
            "base": head_after_1,
            "branch": "same-text-diff-dims",
            "sources": { "2": "cli-capture-2" },
            "times": { "2": "2026-12-22T10:05:00Z" },
            "nodes": [{
                "id": id2,
                "payload": shared_text,
                "source": 2,
                "time": 2,
                "classification": cls_unknown_prio,
                "context": {
                    "provenance": "cli-capture:same-text-diff-dims",
                    "labels": [],
                    "edges": []
                }
            }]
        })
        .to_string(),
    );
    assert!(ok2, "capture 2 failed: {r2}");
    git(&repo.0, &["merge", "--ff-only", r2["commit"].as_str().unwrap()]);
    assert_ne!(id1, id2);

    // 2. Inspect ACTUAL RAW WIRE BYTES in v2-flat (`git cat-file blob HEAD:note-data/<id>`),
    //    confirming normative 32-bit descriptor (bytes[0..4]) + 14-bit presence mask (bytes[4..6])
    //    = 6 bytes (NOT 64-bit!), followed by source[6..10], time[10..14], VERSION[14], len[15].
    let raw_v2_1 = git_bytes(&repo.0, &["cat-file", "blob", &format!("HEAD:note-data/{id1}")]);
    let raw_v2_2 = git_bytes(&repo.0, &["cat-file", "blob", &format!("HEAD:note-data/{id2}")]);
    assert_eq!(raw_v2_1[14], VERSION);
    assert_eq!(usize::from(raw_v2_1[15]), shared_text.len());
    assert_eq!(raw_v2_2[14], VERSION);
    assert_eq!(usize::from(raw_v2_2[15]), shared_text.len());
    assert_eq!(&raw_v2_1[16..], shared_text.as_bytes());
    assert_eq!(&raw_v2_2[16..], shared_text.as_bytes());

    let bits_v2_1 = u32::from_le_bytes(raw_v2_1[0..4].try_into().unwrap());
    let pres_v2_1 = u16::from_le_bytes(raw_v2_1[4..6].try_into().unwrap());
    let bits_v2_2 = u32::from_le_bytes(raw_v2_2[0..4].try_into().unwrap());
    let pres_v2_2 = u16::from_le_bytes(raw_v2_2[4..6].try_into().unwrap());

    // Confirm normative 14-bit presence mask (0x3fff), zero reserved high bits!
    assert_eq!(pres_v2_1, PRESENCE_MASK, "all 14 fields assessed -> 0x3fff");
    assert_eq!(pres_v2_1 & !PRESENCE_MASK, 0);
    // Known-zero priority (P0 = code 0) has Priority presence bit SET, bits == 0!
    assert_ne!(pres_v2_1 & Field::Priority.presence(), 0);
    assert_eq!(bits_v2_1 & Field::Priority.mask(), 0);
    // Unknown priority has Priority presence bit CLEAR and bits == 0!
    assert_eq!(pres_v2_2 & Field::Priority.presence(), 0);
    assert_eq!(bits_v2_2 & Field::Priority.mask(), 0);
    assert_eq!(pres_v2_2, PRESENCE_MASK & !Field::Priority.presence());

    // Verify multi-predicate query on v2-flat distinguishes same-text records!
    let pred_zero = Predicate::All(vec![
        Predicate::Equal(Priority::P0.into()),
        Predicate::Equal(Sensitivity::PublicSafe.into()),
        Predicate::Equal(Confidence::Unsupported.into()),
        Predicate::Equal(Durability::Fleeting.into()),
        Predicate::Equal(NodeKind::Decision.into()),
    ]);
    let pred_unknown = Predicate::All(vec![
        Predicate::Unknown(Field::Priority),
        Predicate::Equal(Sensitivity::Confidential.into()),
    ]);
    let v2_q1 = engine
        .search(
            "HEAD",
            Selector::Text("Identical text payload"),
            0,
            &pred_zero,
            None,
            QueryOptions::default(),
        )
        .unwrap();
    let v2_q2 = engine
        .search(
            "HEAD",
            Selector::Text("Identical text payload"),
            0,
            &pred_unknown,
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(v2_q1["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(v2_q1["nodes"][0]["id"], id1);
    assert_eq!(v2_q2["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(v2_q2["nodes"][0]["id"], id2);

    // 3. Migrate to Glacier v2 via CLI (`memoria migrate-glacier`) and inspect ACTUAL RAW WIRE BYTES
    //    in `active/segment.bin`!
    let (ok_mig, mig) = memoria_cli(&repo.0, &["migrate-glacier", "HEAD", "glacier-wire"], "");
    assert!(ok_mig, "migrate-glacier failed: {mig}");
    let g_commit = mig["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &g_commit]);

    let seg_bytes = git_bytes(&repo.0, &["cat-file", "blob", "HEAD:note-data/active/segment.bin"]);
    let (g_bits_1, g_pres_1, g_raw6_1) =
        extract_wire_metadata_from_scale_bytes(&seg_bytes, id1).unwrap();
    let (g_bits_2, g_pres_2, g_raw6_2) =
        extract_wire_metadata_from_scale_bytes(&seg_bytes, id2).unwrap();
    assert_eq!(g_bits_1, bits_v2_1, "Glacier wire bits drifted from v2!");
    assert_eq!(g_pres_1, pres_v2_1, "Glacier wire presence drifted from v2!");
    assert_eq!(g_raw6_1, raw_v2_1[0..6]);
    assert_eq!(g_bits_2, bits_v2_2);
    assert_eq!(g_pres_2, pres_v2_2);
    assert_eq!(g_raw6_2, raw_v2_2[0..6]);

    // Multi-predicate query on Glacier returns the exact same single hits!
    let g_q1 = engine
        .search(
            "HEAD",
            Selector::Text("Identical text payload"),
            0,
            &pred_zero,
            None,
            QueryOptions::default(),
        )
        .unwrap();
    let g_q2 = engine
        .search(
            "HEAD",
            Selector::Text("Identical text payload"),
            0,
            &pred_unknown,
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(g_q1["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(g_q1["nodes"][0]["id"], id1);
    assert_eq!(g_q2["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(g_q2["nodes"][0]["id"], id2);

    // 4. Fresh `git clone` of the Glacier repo -> verify raw wire bytes + embedded read paths!
    let clone_parent = temp_repo("clone-parent");
    let clone_dir = clone_parent.0.join("fresh-clone");
    git(
        &clone_parent.0,
        &["clone", repo.0.to_str().unwrap(), clone_dir.to_str().unwrap()],
    );
    let clone_seg = git_bytes(
        &clone_dir,
        &["cat-file", "blob", "HEAD:note-data/active/segment.bin"],
    );
    assert_eq!(clone_seg, seg_bytes);
    let clone_engine = MemoriaEngine::open(&clone_dir).unwrap();
    let clone_get1 = clone_engine.get_by_id("HEAD", id1).unwrap();
    assert_eq!(clone_get1["node"]["metadata_bits"], bits_v2_1);
    assert_eq!(clone_get1["node"]["metadata_present"], pres_v2_1);
    assert!(!clone_get1["node"]["provenance"].as_str().unwrap().is_empty());

    // 5. Sealed `.mba` archive wire-byte inspection (decompress actual `.mba` block bytes!).
    let seal_stage = temp_repo("mba-wire");
    let scale = ScaleStore::open(seal_stage.0.join("scale")).unwrap();
    let mut recs = decode_records(&seg_bytes).unwrap();
    let mut io = Default::default();
    scale.seal_archive(0, &mut recs, &mut io).unwrap();
    let mba_bytes = fs::read(scale.archive_mba_path(0)).unwrap();
    let row = &mba_bytes[20..20 + BLOCK_DIR_ROW];
    let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
    let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
    let block_raw = gzip_decompress(&mba_bytes[off..off + clen]).unwrap();
    let (mba_bits_1, mba_pres_1, mba_raw6_1) =
        extract_wire_metadata_from_scale_bytes(&block_raw, id1).unwrap();
    assert_eq!(mba_bits_1, bits_v2_1);
    assert_eq!(mba_pres_1, pres_v2_1);
    assert_eq!(mba_raw6_1, raw_v2_1[0..6]);

    // 6. Malformed reserved values & absent-with-payload MUST fail closed at wire decode AND Glacier verifier!
    let malformed_cases: [([u8; 6], &str); 4] = [
        // Importance code 0 is reserved (valid codes 1..=3) while Importance present bit 0 is set!
        ([0x00, 0x00, 0x00, 0x00, 0x01, 0x00], "reserved Importance code 0"),
        // Priority code 3 is reserved (valid codes 0..=2) while Priority present bit 1 is set!
        ([0x0c, 0x00, 0x00, 0x00, 0x02, 0x00], "reserved Priority code 3"),
        // Reserved presence bit 14 (0x4000) set!
        ([0x00, 0x00, 0x00, 0x00, 0x00, 0x40], "reserved presence bit 14"),
        // Absent-with-payload: Importance present bit 0 is CLEAR, but Importance bits == 1!
        ([0x01, 0x00, 0x00, 0x00, 0x00, 0x00], "absent with payload"),
    ];
    for (bad_meta, desc) in malformed_cases {
        assert!(Metadata::decode(bad_meta).is_err(), "{desc} must fail Metadata::decode");
        let mut bad_seg = seg_bytes.clone();
        // Overwrite record 1's 6-byte trailer in raw wire bytes
        let idx = bad_seg
            .windows(6)
            .position(|w| w == g_raw6_1)
            .expect("trailer in segment");
        bad_seg[idx..idx + 6].copy_from_slice(&bad_meta);
        assert!(
            decode_records(&bad_seg).is_err(),
            "{desc} must fail Glacier decode_records"
        );
        assert!(
            verify_glacier_blobs(&[("note-data/active/segment.bin".into(), bad_seg)]).is_err(),
            "{desc} must fail verify_glacier_blobs"
        );
    }

    // 7. Exact-candidate admission parity on Glacier (`verify_staged` + `verify_admission_with_receipt`)!
    let base_g = engine.head_oid().unwrap();
    let cap_g = engine
        .capture(Capture {
            version: VERSION,
            base: base_g.clone(),
            branch: "glacier-admitted".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::new(),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![Input {
                id: 99,
                payload: "Admitted Glacier v2 record with exact receipt".into(),
                source: 1,
                time: 1,
                metadata: Map::new(),
                classification: Some(all_14_assessed_classification(2, json!(2), json!(1), 0)),
                plane: DatagramPlane::AdvisoryMemory,
                context: Context {
                    provenance: "glacier:admitted:99".into(),
                    labels: Set::new(),
                    edges: Vec::new(),
                },
                replaces: false,
            }],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })
        .unwrap();
    let cand_commit = cap_g["commit"].as_str().unwrap().to_string();
    let rcpt: AdmissionReceipt =
        serde_json::from_value(cap_g["admission_receipt"].clone()).unwrap();

    with_repo_root(&repo.0, || {
        // Exact candidate + receipt passes!
        let v_ok = verify_admission_with_receipt(&base_g, &cand_commit, &rcpt).unwrap();
        assert_eq!(v_ok["classification_admitted"], true);
        assert_eq!(v_ok["storage_format"], SCALE_FORMAT_V2);

        // Tampered receipt (wrong metadata_bits) MUST fail closed!
        let mut bad_rcpt = rcpt.clone();
        bad_rcpt.records[0].metadata_bits ^= 1;
        assert!(
            verify_admission_with_receipt(&base_g, &cand_commit, &bad_rcpt).is_err(),
            "tampered Glacier admission receipt must fail"
        );

        // Verify exact staged tree via `verify_staged`!
        let _ = git(&repo.0, &["read-tree", &cand_commit]);
        // Without staged receipt -> MUST fail!
        assert!(verify_staged().is_err());
        // With exact receipt -> MUST pass!
        write_staged_admission_receipt(&rcpt).unwrap();
        let staged_ok = verify_staged().unwrap();
        assert_eq!(staged_ok["verified"], true);
        assert_eq!(staged_ok["classification_admitted"], true);
        // With tampered receipt -> MUST fail!
        write_staged_admission_receipt(&bad_rcpt).unwrap();
        assert!(verify_staged().is_err());
    });
    // Clean up index & receipt
    let _ = fs::remove_file(repo.0.join(".git/memoria-admission.json"));
    git(&repo.0, &["reset", "--hard", &base_g]);
    let _ = verify_data_only;
    let _ = ARCHIVE_CAPACITY;
}
