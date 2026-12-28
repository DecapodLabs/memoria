//! Comprehensive behavioral parity and adversarial security tests for:
//! - RFC 4648 pure-Rust Base64 (`codec::base64_{encode,decode}`)
//! - Full S3-style `memoria.object-store.v1` storage backend across `GitFsBackend`,
//!   `InMemoryBackend`, and `CloudObjectStoreBackend` (over `InMemoryBackend::handle_wire_{write,read}`)
//! - Unified backend-agnostic `DecapodStateMachine`
//! - `.decapod/config.toml` `[repo].backend` routing & machine-local Cloud custody discovery

use memoria_core::{
    codec::{base64_decode, base64_encode, sha256_hex},
    config_routing::{
        compute_device_key_scope_key, compute_origin_session_scope_name,
        compute_session_scope_hash, detect_container_signer_socket_from, parse_backend_mode,
        parse_decapod_config_toml, resolve_backend_routing, resolve_local_sidecar_path,
        resolve_machine_data_dir_with_env, CloudCustodyPaths, DecapodBackendMode,
        DEFAULT_CLOUD_ORIGIN,
    },
    decapod_state::{
        AgentPresence, DecapodStateMachine, DynDecapodStateMachine, KnowledgePutRequest,
        KnowledgeQueryRequest, PolicyGrantDoc, TodoAddInput, TodoFilter, TodoStatus,
        TodoUpdateInput, GOVERNANCE_AUDIT_LEDGER,
    },
    scale_store::{EdgeRecord, GlacierBitemporal, GlacierBitemporalStatus},
    storage_backend::{
        compute_ledger_entry_sha256, ArchiveFormat, ArchiveListQuery, AtomicCommitRequest,
        BinaryObjectRecord, CloudObjectStoreBackend, CloudRpcTransport, EdgeLookupQuery,
        GitFsBackend, InMemoryBackend, LedgerAppendRequest, LedgerReadQuery, MemoriaBackendKind,
        MemoriaStorageBackend, ObjectListQuery, RecordIndexHints, StorageRefCasOp,
        StoredObjectKind, MAX_NATIVE_OBJECT_BYTES, MEMORIA_LEDGER_GENESIS_SHA256,
        MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
    },
    DatagramPlane, Metadata, NodeKind, Sensitivity,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "memoria-objstore-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum TamperMode {
    None,
    CorruptObjectByte,
    BreakLedgerChain,
    SkipLedgerSeq,
}

/// Wire transport wrapper over `InMemoryBackend::handle_wire_{write,read}` with optional
/// adversarial tamper injection to verify fail-closed verification in `CloudObjectStoreBackend`.
struct AdversarialLoopbackTransport {
    inner: Arc<InMemoryBackend>,
    tamper: Mutex<TamperMode>,
}

impl AdversarialLoopbackTransport {
    fn new() -> Self {
        Self {
            inner: Arc::new(InMemoryBackend::new()),
            tamper: Mutex::new(TamperMode::None),
        }
    }

    fn set_tamper(&self, mode: TamperMode) {
        *self.tamper.lock().unwrap() = mode;
    }
}

impl CloudRpcTransport for AdversarialLoopbackTransport {
    fn call_memoria_write(&self, payload: &Value) -> Result<Value, String> {
        self.inner.handle_wire_write(payload)
    }

    fn call_memoria_read(&self, payload: &Value) -> Result<Value, String> {
        let mut resp = self.inner.handle_wire_read(payload)?;
        let mode = *self.tamper.lock().unwrap();
        match mode {
            TamperMode::None => {}
            TamperMode::CorruptObjectByte => {
                if let Some(arr) = resp.get_mut("objects").and_then(Value::as_array_mut) {
                    if let Some(first) = arr.first_mut() {
                        if let Some(b64) = first.get("data_b64").and_then(Value::as_str) {
                            let mut bytes = base64_decode(b64).unwrap();
                            if !bytes.is_empty() {
                                bytes[0] ^= 0xff;
                            } else {
                                bytes.push(0x42);
                            }
                            first["data_b64"] = json!(base64_encode(&bytes));
                        }
                    }
                }
            }
            TamperMode::BreakLedgerChain => {
                if let Some(entries) = resp
                    .pointer_mut("/ledger_page/entries")
                    .and_then(Value::as_array_mut)
                {
                    if let Some(last) = entries.last_mut() {
                        // Replace prev_entry_sha256 with a forged hash and recompute entry_sha256
                        // so single-entry check would pass if chain linkage weren't enforced.
                        let forged_prev =
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
                        let lname = last["ledger_name"].as_str().unwrap().to_owned();
                        let seq = last["seq"].as_u64().unwrap();
                        let kind = last["entry_kind"].as_str().unwrap().to_owned();
                        let psha = last["payload_sha256"].as_str().unwrap().to_owned();
                        let forged_entry_sha =
                            compute_ledger_entry_sha256(&lname, seq, forged_prev, &kind, &psha);
                        last["prev_entry_sha256"] = json!(forged_prev);
                        last["entry_sha256"] = json!(forged_entry_sha);
                    }
                }
            }
            TamperMode::SkipLedgerSeq => {
                if let Some(entries) = resp
                    .pointer_mut("/ledger_page/entries")
                    .and_then(Value::as_array_mut)
                {
                    if entries.len() >= 2 {
                        // Drop the middle entry to simulate server-side omission / censorship.
                        entries.remove(0);
                    }
                }
            }
        }
        Ok(resp)
    }
}

fn make_three_backends() -> (
    TempDir,
    Vec<(MemoriaBackendKind, Arc<dyn MemoriaStorageBackend>)>,
) {
    let dir = TempDir::new("parity-gitfs");
    let gitfs: Arc<dyn MemoriaStorageBackend> = Arc::new(GitFsBackend::open_repo(&dir.0).unwrap());
    let mem: Arc<dyn MemoriaStorageBackend> = Arc::new(InMemoryBackend::new());
    let cloud: Arc<dyn MemoriaStorageBackend> =
        Arc::new(CloudObjectStoreBackend::new(InMemoryBackend::new()));
    (
        dir,
        vec![
            (MemoriaBackendKind::GitFs, gitfs),
            (MemoriaBackendKind::InMemory, mem),
            (MemoriaBackendKind::CloudObjectStore, cloud),
        ],
    )
}

// ============================================================================
// 1. RFC 4648 Base64 & Canonical Ledger Hash Tests
// ============================================================================

#[test]
fn base64_rfc4648_vectors_and_strict_adversarial_rejection() {
    // RFC 4648 Section 10 test vectors.
    let vectors = [
        (b"".as_slice(), ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for (raw, expected) in vectors {
        assert_eq!(base64_encode(raw), expected);
        assert_eq!(base64_decode(expected).unwrap(), raw);
    }

    // Full binary alphabet round-trip.
    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    let encoded = base64_encode(&all_bytes);
    assert_eq!(base64_decode(&encoded).unwrap(), all_bytes);

    // Strict rejection cases.
    assert!(base64_decode("abc").is_err(), "non-multiple-of-4 length");
    assert!(base64_decode("Zm9v!===").is_err(), "invalid alphabet");
    assert!(base64_decode("Zg==Zg==").is_err(), "stray middle padding");
    assert!(base64_decode("Zh==").is_err(), "non-canonical trailing bits (2-pad)");
    assert!(base64_decode("Zm9=").is_err(), "non-canonical trailing bits (1-pad)");
}

#[test]
fn canonical_ledger_hash_matches_spec_byte_for_byte() {
    let payload_sha = sha256_hex(b"{\"event\":\"boot\"}");
    let expected = sha256_hex(
        format!(
            "memoria.ledger.v1\ndecapod/governance/audit\n1\n{MEMORIA_LEDGER_GENESIS_SHA256}\naudit.boot\n{payload_sha}"
        )
        .as_bytes(),
    );
    let actual = compute_ledger_entry_sha256(
        "decapod/governance/audit",
        1,
        MEMORIA_LEDGER_GENESIS_SHA256,
        "audit.boot",
        &payload_sha,
    );
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 64);
    assert_eq!(MEMORIA_OBJECT_STORE_SCHEMA_VERSION, "memoria.object-store.v1");
}

// ============================================================================
// 2. 3-Way Parity: S3 Objects, Head, Cursor Pagination, if_none_match, Tamper
// ============================================================================

#[test]
fn three_backend_parity_s3_objects_head_list_and_if_none_match() {
    let (_tmp, backends) = make_three_backends();

    for (expected_kind, backend) in backends {
        assert_eq!(backend.backend_kind(), expected_kind);
        assert_eq!(
            backend.requires_git_gates(),
            expected_kind == MemoriaBackendKind::GitFs
        );

        // Put 5 objects across two prefixes & kinds.
        let items = [
            ("docs/a.txt", StoredObjectKind::Raw, b"alpha".as_slice()),
            ("docs/b.txt", StoredObjectKind::Raw, b"bravo".as_slice()),
            ("docs/c.txt", StoredObjectKind::Manifest, b"charlie".as_slice()),
            ("docs/d.txt", StoredObjectKind::Raw, b"delta".as_slice()),
            ("other/z.bin", StoredObjectKind::OverflowBlob, b"\x00\x01\x02".as_slice()),
        ];
        for (k, kind, body) in items {
            let obj = BinaryObjectRecord::new(k, kind, body.to_vec())
                .unwrap()
                .with_content_type("application/octet-stream")
                .with_metadata(json!({"tag": k}))
                .with_if_none_match(true);
            let resp = backend.put_object(obj, "tester").unwrap();
            assert_eq!(resp.objects_written, 1);
        }

        // `if_none_match` MUST reject overwriting an existing key!
        let dup = BinaryObjectRecord::new("docs/a.txt", StoredObjectKind::Raw, b"mutated".to_vec())
            .unwrap()
            .with_if_none_match(true);
        let err = backend.put_object(dup, "tester").unwrap_err();
        assert!(
            err.contains("MEMORIA_OBJECT_EXISTS"),
            "[{expected_kind:?}] expected MEMORIA_OBJECT_EXISTS, got: {err}"
        );

        // Exact `get_object` returns verified payload & metadata.
        let got = backend.get_object("docs/a.txt").unwrap().unwrap();
        assert_eq!(got.bytes, b"alpha");
        assert_eq!(got.content_sha256, sha256_hex(b"alpha"));
        assert_eq!(got.metadata["tag"], "docs/a.txt");

        // Zero-body `head_objects` returns exact metadata without reading payloads.
        let heads = backend
            .head_objects(&["docs/a.txt", "docs/c.txt", "docs/missing.txt"])
            .unwrap();
        assert_eq!(heads.len(), 2);
        assert_eq!(heads[0].object_key, "docs/a.txt");
        assert_eq!(heads[0].byte_len, 5);
        assert_eq!(heads[0].etag, sha256_hex(b"alpha"));
        assert_eq!(heads[1].object_key, "docs/c.txt");
        assert_eq!(heads[1].object_kind, StoredObjectKind::Manifest);

        // Cursor-paginated `list_objects` with prefix filter & zero-body (`include_data: false`).
        let page1 = backend
            .list_objects(ObjectListQuery {
                prefix: Some("docs/".into()),
                object_kind: None,
                cursor: None,
                limit: 2,
                include_data: false,
            })
            .unwrap();
        assert_eq!(page1.heads.len(), 2);
        assert!(page1.objects.is_empty(), "include_data=false must return zero bodies");
        assert!(page1.truncated);
        assert_eq!(page1.next_cursor.as_deref(), Some("docs/b.txt"));
        assert_eq!(page1.heads[0].object_key, "docs/a.txt");
        assert_eq!(page1.heads[1].object_key, "docs/b.txt");

        let page2 = backend
            .list_objects(ObjectListQuery {
                prefix: Some("docs/".into()),
                object_kind: None,
                cursor: page1.next_cursor.clone(),
                limit: 2,
                include_data: true,
            })
            .unwrap();
        assert_eq!(page2.heads.len(), 2);
        assert_eq!(page2.objects.len(), 2, "include_data=true returns verified bodies");
        assert!(!page2.truncated);
        assert!(page2.next_cursor.is_none());
        assert_eq!(page2.heads[0].object_key, "docs/c.txt");
        assert_eq!(page2.heads[1].object_key, "docs/d.txt");

        // `object_kind` filter parity.
        let manifests = backend
            .list_objects(ObjectListQuery {
                prefix: Some("docs/".into()),
                object_kind: Some(StoredObjectKind::Manifest),
                cursor: None,
                limit: 10,
                include_data: false,
            })
            .unwrap();
        assert_eq!(manifests.heads.len(), 1);
        assert_eq!(manifests.heads[0].object_key, "docs/c.txt");

        // Tampered `BinaryObjectRecord` fails closed before hitting backend.
        let mut tampered =
            BinaryObjectRecord::new("docs/tampered.txt", StoredObjectKind::Raw, b"clean".to_vec())
                .unwrap();
        tampered.bytes[0] = b'X';
        let err = backend.put_object(tampered, "tester").unwrap_err();
        assert!(
            err.contains("MEMORIA_OBJECT_CORRUPT"),
            "[{expected_kind:?}] expected MEMORIA_OBJECT_CORRUPT, got: {err}"
        );
    }
}

// ============================================================================
// 3. 3-Way Parity: Hash-Chained Ledgers, Idempotency, Streaming & Rollback
// ============================================================================

#[test]
fn three_backend_parity_hash_chained_ledgers_and_idempotency() {
    let (_tmp, backends) = make_three_backends();

    let mut golden_hashes: Option<Vec<String>> = None;

    for (kind, backend) in backends {
        let e1 = backend
            .append_ledger(
                LedgerAppendRequest::from_json(
                    "ops/events",
                    "event.init",
                    &json!({"step": 1}),
                )
                .unwrap()
                .with_idempotency_key("idem-1"),
                "agent-a",
            )
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_entry_sha256, MEMORIA_LEDGER_GENESIS_SHA256);
        e1.verify_integrity().unwrap();

        // Exact idempotent replay returns same entry without appending seq 2.
        let e1_replay = backend
            .append_ledger(
                LedgerAppendRequest::from_json(
                    "ops/events",
                    "event.init",
                    &json!({"step": 1}),
                )
                .unwrap()
                .with_idempotency_key("idem-1"),
                "agent-a",
            )
            .unwrap();
        assert_eq!(e1_replay.seq, 1);
        assert_eq!(e1_replay.entry_sha256, e1.entry_sha256);

        // Conflicting payload for same `idempotency_key` MUST fail with `ledger_idempotency_conflict`!
        let conflict = backend
            .append_ledger(
                LedgerAppendRequest::from_json(
                    "ops/events",
                    "event.init",
                    &json!({"step": 999}),
                )
                .unwrap()
                .with_idempotency_key("idem-1"),
                "agent-a",
            )
            .unwrap_err();
        assert!(
            conflict.contains("ledger_idempotency_conflict"),
            "[{kind:?}] expected ledger_idempotency_conflict, got: {conflict}"
        );

        // Append seq 2 & seq 3 atomically in ONE commit and verify chaining!
        let batch = backend
            .commit_atomic(&AtomicCommitRequest {
                ledger_appends: vec![
                    LedgerAppendRequest::from_json(
                        "ops/events",
                        "event.work",
                        &json!({"step": 2}),
                    )
                    .unwrap()
                    .with_expected_prev(1, e1.entry_sha256.clone()),
                    LedgerAppendRequest::from_json(
                        "ops/events",
                        "event.done",
                        &json!({"step": 3}),
                    )
                    .unwrap(),
                ],
                actor: "agent-b".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(batch.ledger_entries.len(), 2);
        let e2 = &batch.ledger_entries[0];
        let e3 = &batch.ledger_entries[1];
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_entry_sha256, e1.entry_sha256);
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_entry_sha256, e2.entry_sha256);

        // Bounded cursor streaming with anchor verification across pages!
        let p1 = backend
            .stream_ledger(LedgerReadQuery {
                ledger_name: "ops/events".into(),
                after_seq: 0,
                entry_kind: None,
                limit: 2,
                expected_anchor_sha256: None,
            })
            .unwrap();
        assert_eq!(p1.entries.len(), 2);
        assert!(p1.has_more);
        assert_eq!(p1.head_seq, 3);
        assert_eq!(p1.next_after_seq, 2);

        let p2 = backend
            .stream_ledger(LedgerReadQuery {
                ledger_name: "ops/events".into(),
                after_seq: p1.next_after_seq,
                entry_kind: None,
                limit: 2,
                expected_anchor_sha256: Some(p1.entries.last().unwrap().entry_sha256.clone()),
            })
            .unwrap();
        assert_eq!(p2.entries.len(), 1);
        assert!(!p2.has_more);
        assert_eq!(p2.entries[0].seq, 3);
        assert_eq!(p2.entries[0].entry_sha256, p2.head_sha256);

        // Wrong anchor hash MUST fail closed!
        let bad_anchor = backend
            .stream_ledger(LedgerReadQuery {
                ledger_name: "ops/events".into(),
                after_seq: 2,
                entry_kind: None,
                limit: 2,
                expected_anchor_sha256: Some(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                ),
            })
            .unwrap_err();
        assert!(bad_anchor.contains("MEMORIA_LEDGER_CORRUPT"));

        // Verify byte-for-byte identical entry hashes across all 3 backends!
        let hashes = vec![
            e1.entry_sha256.clone(),
            e2.entry_sha256.clone(),
            e3.entry_sha256.clone(),
        ];
        match &golden_hashes {
            None => golden_hashes = Some(hashes),
            Some(expected) => assert_eq!(
                &hashes, expected,
                "[{kind:?}] ledger hashes diverged across backends"
            ),
        }
    }
}

// ============================================================================
// 4. 3-Way Parity: >1 MiB Chunked Immutable Archives, Immutability & ACID Rollback
// ============================================================================

#[test]
fn three_backend_parity_chunked_immutable_archives_and_acid_rollback() {
    let (_tmp, backends) = make_three_backends();

    // Deterministic >2.2 MiB archive payload exceeding single 1 MiB object limit!
    let mut big_payload = vec![0u8; MAX_NATIVE_OBJECT_BYTES * 2 + 123_456];
    for (i, b) in big_payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8;
    }
    let expected_sha = sha256_hex(&big_payload);

    for (kind, backend) in backends {
        let sealed = backend
            .seal_chunked_archive(
                "arch-2026-001",
                ArchiveFormat::Mmba0002,
                &big_payload,
                4096,
                Some("00000000000000000000000000000001".into()),
                Some("00000000000000000000000000001000".into()),
                json!({"tier": "cold"}),
                "compactor",
            )
            .unwrap();
        assert_eq!(sealed.chunk_keys.len(), 3, "[{kind:?}] expected 3 chunks for >2 MiB payload");
        assert_eq!(sealed.archive_sha256, expected_sha);
        assert_eq!(sealed.total_bytes, big_payload.len() as u64);

        // Reassemble & verify every chunk SHA-256 + full archive SHA-256!
        let (rec, reassembled) = backend.read_reassembled_archive("arch-2026-001").unwrap();
        assert_eq!(rec.archive_sha256, expected_sha);
        assert_eq!(reassembled, big_payload);

        // Resealing identical archive is idempotent.
        let idempotent = backend
            .seal_chunked_archive(
                "arch-2026-001",
                ArchiveFormat::Mmba0002,
                &big_payload,
                4096,
                None,
                None,
                json!({}),
                "compactor",
            )
            .unwrap();
        assert_eq!(idempotent.archive_sha256, expected_sha);

        // Attempting to overwrite sealed archive with DIFFERENT bytes MUST fail closed!
        let conflict = backend
            .seal_chunked_archive(
                "arch-2026-001",
                ArchiveFormat::Mmba0002,
                b"forged replacement archive",
                1,
                None,
                None,
                json!({}),
                "attacker",
            )
            .unwrap_err();
        assert!(
            conflict.contains("MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT"),
            "[{kind:?}] expected immutability conflict, got: {conflict}"
        );

        // List archives with prefix & format filter.
        let listed = backend
            .list_archives(ArchiveListQuery {
                prefix: Some("arch-2026-".into()),
                format: Some(ArchiveFormat::Mmba0002),
                cursor: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(listed.archives.len(), 1);
        assert_eq!(listed.archives[0].archive_id, "arch-2026-001");

        // ACID rollback check: object + ledger + ref CAS where ref CAS fails MUST leave ZERO side effects!
        let obj = BinaryObjectRecord::new(
            "rollback/should-not-exist.bin",
            StoredObjectKind::Raw,
            b"ephemeral".to_vec(),
        )
        .unwrap();
        let bad_commit = backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name: "refs/test/nonexistent".into(),
                new_oid: sha256_hex(b"v2"),
                expected_oid: Some(sha256_hex(b"wrong-expected")),
                expected_generation: Some(1),
            }],
            ledger_appends: vec![LedgerAppendRequest::from_json(
                "rollback/ledger",
                "should.not.commit",
                &json!({"x": 1}),
            )
            .unwrap()],
            actor: "tester".into(),
            ..Default::default()
        });
        assert!(bad_commit.is_err());
        assert!(
            backend
                .get_object("rollback/should-not-exist.bin")
                .unwrap()
                .is_none(),
            "[{kind:?}] failed CAS must roll back staged object"
        );
        let rolled_ledger = backend
            .stream_ledger(LedgerReadQuery::new("rollback/ledger"))
            .unwrap();
        assert_eq!(
            rolled_ledger.head_seq, 0,
            "[{kind:?}] failed CAS must roll back staged ledger append"
        );

        // Edges parity check.
        backend
            .upsert_edges(
                vec![EdgeRecord {
                    src: 10,
                    dst: 20,
                    kind: "depends_on".into(),
                    version: 1,
                    active: true,
                    source_revision: "rev1".into(),
                    asserted_by: "tester".into(),
                    evidence_ref: "ev1".into(),
                }],
                "tester",
            )
            .unwrap();
        let edges = backend
            .query_edges(EdgeLookupQuery {
                src: Some(10),
                dst: None,
                kind: Some("depends_on".into()),
                active_only: true,
                limit: 10,
            })
            .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].dst, 20);
    }
}

// ============================================================================
// 5. Cloud Wire Adversarial Tamper Rejection Tests
// ============================================================================

#[test]
fn cloud_object_store_rejects_wire_object_and_ledger_and_archive_tampering() {
    let transport = Arc::new(AdversarialLoopbackTransport::new());
    let cloud = CloudObjectStoreBackend::new(Arc::clone(&transport));

    // Seed clean object, ledger (3 entries), and chunked archive.
    cloud
        .put_object(
            BinaryObjectRecord::new("sec/secret.bin", StoredObjectKind::Raw, b"authentic".to_vec())
                .unwrap(),
            "tester",
        )
        .unwrap();
    for i in 1..=3 {
        cloud
            .append_ledger(
                LedgerAppendRequest::from_json("sec/audit", "audit.step", &json!({"n": i}))
                    .unwrap(),
                "tester",
            )
            .unwrap();
    }
    cloud
        .seal_chunked_archive_with_chunk_size(
            "sec-archive-1",
            ArchiveFormat::SnapshotV1,
            b"chunk-one-and-chunk-two-payload",
            12,
            2,
            None,
            None,
            json!({}),
            "tester",
        )
        .unwrap();

    // 1. Corrupt object bytes in transit -> fail-closed SHA-256 rejection!
    transport.set_tamper(TamperMode::CorruptObjectByte);
    let obj_err = cloud.get_object("sec/secret.bin").unwrap_err();
    assert!(
        obj_err.contains("MEMORIA_OBJECT_CORRUPT"),
        "expected MEMORIA_OBJECT_CORRUPT, got: {obj_err}"
    );
    let arch_err = cloud.read_reassembled_archive("sec-archive-1").unwrap_err();
    assert!(
        arch_err.contains("MEMORIA_OBJECT_CORRUPT") || arch_err.contains("MEMORIA_ARCHIVE_CORRUPT"),
        "expected archive tamper rejection, got: {arch_err}"
    );

    // 2. Broken ledger hash chain -> fail-closed rejection!
    transport.set_tamper(TamperMode::BreakLedgerChain);
    let chain_err = cloud
        .stream_ledger(LedgerReadQuery::new("sec/audit"))
        .unwrap_err();
    assert!(
        chain_err.contains("MEMORIA_LEDGER_CORRUPT"),
        "expected MEMORIA_LEDGER_CORRUPT on broken chain, got: {chain_err}"
    );

    // 3. Censored/omitted ledger sequence number -> fail-closed rejection!
    transport.set_tamper(TamperMode::SkipLedgerSeq);
    let gap_err = cloud
        .stream_ledger(LedgerReadQuery::new("sec/audit"))
        .unwrap_err();
    assert!(
        gap_err.contains("MEMORIA_LEDGER_CORRUPT"),
        "expected MEMORIA_LEDGER_CORRUPT on omitted entry, got: {gap_err}"
    );

    // 4. Clean mode recovers immediately.
    transport.set_tamper(TamperMode::None);
    assert_eq!(cloud.get_object("sec/secret.bin").unwrap().unwrap().bytes, b"authentic");
    assert_eq!(
        cloud
            .stream_ledger(LedgerReadQuery::new("sec/audit"))
            .unwrap()
            .entries
            .len(),
        3
    );
    assert_eq!(
        cloud.read_reassembled_archive("sec-archive-1").unwrap().1,
        b"chunk-one-and-chunk-two-payload"
    );
}

// ============================================================================
// 6. Full Unified DecapodStateMachine 3-Way Parity Test
// ============================================================================

#[test]
fn decapod_state_machine_full_lifecycle_parity_across_all_three_backends() {
    let (_tmp, backends) = make_three_backends();

    for (kind, backend) in backends {
        let sm: DynDecapodStateMachine =
            DecapodStateMachine::new(backend, "agent-alpha").with_repository_scope("org/repo");

        // --- A. Todos & Frontier DAG ---
        let t1 = sm
            .todo_add(TodoAddInput {
                id: "task-1".into(),
                title: "Build core backend".into(),
                description: "S3 objects + ledger".into(),
                priority: 1,
                depends_on: vec![],
                tags: vec!["core".into()],
                owner: Some("agent-alpha".into()),
                now_unix: 1000,
            })
            .unwrap();
        assert_eq!(t1.status, TodoStatus::Open);

        let t2 = sm
            .todo_add(TodoAddInput {
                id: "task-2".into(),
                title: "Wire CLI routing".into(),
                description: "Depends on task-1".into(),
                priority: 2,
                depends_on: vec!["task-1".into()],
                tags: vec!["cli".into()],
                owner: None,
                now_unix: 1001,
            })
            .unwrap();
        assert_eq!(t2.depends_on, vec!["task-1"]);

        // Missing dependency rejected.
        assert!(sm
            .todo_add(TodoAddInput {
                id: "task-bad".into(),
                title: "Invalid dep".into(),
                description: String::new(),
                priority: 2,
                depends_on: vec!["nonexistent".into()],
                tags: vec![],
                owner: None,
                now_unix: 1002,
            })
            .is_err());

        // `ready_only` returns ONLY task-1 while task-1 is still Open!
        let ready = sm
            .todo_list(&TodoFilter {
                ready_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, "task-1");

        // --- B. Exclusive Task Leases & Monotonic Generation Fencing ---
        let l1 = sm.lease_claim("task-1", "agent-alpha", 600, 1010).unwrap();
        assert_eq!(l1.lease_generation, 1);
        assert!(!l1.released);

        // Concurrent claim by agent-beta while active MUST fail!
        let conflict = sm.lease_claim("task-1", "agent-beta", 600, 1020).unwrap_err();
        assert!(
            conflict.contains("DECAPOD_LEASE_HELD"),
            "[{kind:?}] expected DECAPOD_LEASE_HELD, got: {conflict}"
        );

        // Renew extends expiry while preserving fencing token.
        let l1_renew = sm
            .lease_renew("task-1", "agent-alpha", l1.lease_generation, 900, 1050)
            .unwrap();
        assert_eq!(l1_renew.expires_at_unix, 1950);

        // Release & re-claim increments monotonic generation to 2!
        let rel = sm
            .lease_release("task-1", "agent-alpha", l1.lease_generation, 1060)
            .unwrap();
        assert!(rel.released);
        assert!(sm.lease_get("task-1").unwrap().is_none());

        let l2 = sm.lease_claim("task-1", "agent-beta", 600, 1070).unwrap();
        assert_eq!(l2.lease_generation, 2);
        assert_eq!(l2.holder, "agent-beta");

        // Stale holder presenting generation 1 is fenced out!
        let stale_err = sm
            .todo_update(
                "task-1",
                TodoUpdateInput {
                    status: Some(TodoStatus::InProgress),
                    now_unix: 1080,
                    ..Default::default()
                },
                Some(("agent-alpha", 1)),
            )
            .unwrap_err();
        assert!(stale_err.contains("DECAPOD_LEASE_FENCE"));

        // Valid holder updates and completes task-1 atomically (releasing lease in same commit!).
        let updated = sm
            .todo_update(
                "task-1",
                TodoUpdateInput {
                    status: Some(TodoStatus::InProgress),
                    now_unix: 1080,
                    ..Default::default()
                },
                Some(("agent-beta", 2)),
            )
            .unwrap();
        assert_eq!(updated.status, TodoStatus::InProgress);

        // task-2 cannot complete before task-1 is Done!
        let l_t2 = sm.lease_claim("task-2", "agent-beta", 600, 1085).unwrap();
        let unmet = sm
            .todo_done("task-2", "agent-beta", l_t2.lease_generation, None, 1090)
            .unwrap_err();
        assert!(unmet.contains("DECAPOD_DEPENDENCY_UNMET"));

        let done1 = sm
            .todo_done(
                "task-1",
                "agent-beta",
                2,
                Some("proof:sha256:abc".into()),
                1100,
            )
            .unwrap();
        assert_eq!(done1.status, TodoStatus::Done);
        assert!(sm.lease_get("task-1").unwrap().is_none());
        assert_eq!(sm.todo_get("task-1").unwrap().unwrap().status, TodoStatus::Done);

        // Now task-2 IS ready and can complete!
        let ready2 = sm
            .todo_list(&TodoFilter {
                ready_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ready2.len(), 1);
        assert_eq!(ready2[0].id, "task-2");
        let done2 = sm
            .todo_done("task-2", "agent-beta", l_t2.lease_generation, None, 1110)
            .unwrap();
        assert_eq!(done2.status, TodoStatus::Done);

        // --- C. Resource Locks ---
        let lk1 = sm
            .lock_acquire("crates/memoria-core/src/lib.rs", "agent-alpha", Some("task-1".into()), 300, 1200)
            .unwrap();
        assert_eq!(lk1.fencing_token, 1);
        assert!(sm
            .lock_acquire("crates/memoria-core/src/lib.rs", "agent-beta", None, 300, 1250)
            .is_err());
        assert_eq!(
            sm.lock_inspect("crates/memoria-core/src/lib.rs")
                .unwrap()
                .unwrap()
                .holder,
            "agent-alpha"
        );
        sm.lock_release("crates/memoria-core/src/lib.rs", "agent-alpha", 1, 1260)
            .unwrap();
        assert!(sm.lock_inspect("crates/memoria-core/src/lib.rs").unwrap().is_none());
        let lk2 = sm
            .lock_acquire("crates/memoria-core/src/lib.rs", "agent-beta", None, 300, 1270)
            .unwrap();
        assert_eq!(lk2.fencing_token, 2);

        // --- D. Dual-Plane Knowledge, Overflow Blobs, Sensitivity & Redaction Anti-Resurrection ---
        let mut meta_adv = Metadata::default();
        meta_adv.set(NodeKind::Note);
        let long_advisory = format!("advisory harbor architecture {}", "detail ".repeat(60));
        assert!(long_advisory.len() > 240);
        let cap_adv = sm
            .knowledge_put(KnowledgePutRequest {
                writer_id: "agent-alpha".into(),
                record_id: None,
                plane: DatagramPlane::AdvisoryMemory,
                sensitivity: Sensitivity::Internal,
                metadata: meta_adv,
                payload: long_advisory.clone(),
                overflow_bytes: None,
                provenance: "session:alpha".into(),
                time_unix: 1300,
                source_id: 1,
                labels: vec![7],
                bitemporal: None,
                hints: RecordIndexHints {
                    scope: Some("arch".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(cap_adv.overflow_sha256.is_some());

        let mut meta_ctrl = Metadata::default();
        meta_ctrl.set(NodeKind::Decision);
        let cap_ctrl = sm
            .knowledge_put(KnowledgePutRequest {
                writer_id: "agent-alpha".into(),
                record_id: None,
                plane: DatagramPlane::ControlPlane,
                sensitivity: Sensitivity::Restricted,
                metadata: meta_ctrl,
                payload: "control harbor policy gate approval".into(),
                overflow_bytes: None,
                provenance: "kernel:audit".into(),
                time_unix: 1305,
                source_id: 2,
                labels: vec![7],
                bitemporal: Some(GlacierBitemporal {
                    valid_from_unix: Some(1300),
                    valid_until_unix: Some(2000),
                    recorded_at_unix: 1305,
                    status: GlacierBitemporalStatus::Active,
                    superseded_by: None,
                }),
                hints: RecordIndexHints {
                    scope: Some("arch".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // Plane separation: AdvisoryMemory query NEVER returns ControlPlane records!
        let adv_hits = sm
            .knowledge_query(&KnowledgeQueryRequest {
                required_plane: Some(DatagramPlane::AdvisoryMemory),
                words: vec!["harbor".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(adv_hits.len(), 1);
        assert_eq!(adv_hits[0].record_id, cap_adv.record_id);

        // Overflow blob fetched & SHA-256 verified!
        let view = sm.knowledge_get(cap_adv.record_id, true).unwrap().unwrap();
        assert_eq!(view.overflow_bytes.unwrap(), long_advisory.as_bytes());

        // Sensitivity ceiling excludes Restricted when max_sensitivity == Confidential!
        let capped = sm
            .knowledge_query(&KnowledgeQueryRequest {
                required_plane: Some(DatagramPlane::ControlPlane),
                max_sensitivity: Some(Sensitivity::Confidential),
                words: vec!["harbor".into()],
                ..Default::default()
            })
            .unwrap();
        assert!(capped.is_empty());

        let allowed_ctrl = sm
            .knowledge_query(&KnowledgeQueryRequest {
                required_plane: Some(DatagramPlane::ControlPlane),
                max_sensitivity: Some(Sensitivity::Restricted),
                words: vec!["harbor".into()],
                as_of_unix: Some(1500),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(allowed_ctrl.len(), 1);
        assert_eq!(allowed_ctrl[0].record_id, cap_ctrl.record_id);

        // Redaction + Anti-Resurrection!
        sm.knowledge_redact("agent-alpha", cap_adv.record_id, "pii cleanup", 1400)
            .unwrap();
        let after_redact = sm
            .knowledge_query(&KnowledgeQueryRequest {
                required_plane: Some(DatagramPlane::AdvisoryMemory),
                words: vec!["harbor".into()],
                ..Default::default()
            })
            .unwrap();
        assert!(after_redact.is_empty());
        let tomb = sm.knowledge_get(cap_adv.record_id, true).unwrap().unwrap();
        assert!(tomb.record.redacted);
        assert!(tomb.overflow_bytes.is_none());

        // Attempting to resurrect the redacted RecordId MUST fail closed!
        let resurrect_err = sm
            .knowledge_put(KnowledgePutRequest {
                writer_id: "agent-beta".into(),
                record_id: Some(cap_adv.record_id),
                plane: DatagramPlane::AdvisoryMemory,
                sensitivity: Sensitivity::PublicSafe,
                metadata: meta_adv,
                payload: "attempted resurrection".into(),
                overflow_bytes: None,
                provenance: "attacker".into(),
                time_unix: 1410,
                source_id: 1,
                labels: vec![],
                bitemporal: None,
                hints: RecordIndexHints::default(),
            })
            .unwrap_err();
        assert!(
            resurrect_err.contains("DECAPOD_REDACTION_ANTI_RESURRECTION"),
            "[{kind:?}] expected anti-resurrection rejection, got: {resurrect_err}"
        );

        // --- E. Policy Grants CAS & Disjoint Presence ---
        let mut grants = BTreeMap::new();
        grants.insert("merge_gate".into(), json!({"required": true}));
        let p_ref1 = sm
            .policy_put_cas(
                PolicyGrantDoc {
                    grants: grants.clone(),
                    updated_at_unix: 1500,
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(p_ref1.generation, 1);

        // Wrong expected_generation fails CAS!
        assert!(sm
            .policy_put_cas(
                PolicyGrantDoc {
                    grants: grants.clone(),
                    updated_at_unix: 1501,
                    ..Default::default()
                },
                None,
            )
            .is_err());

        grants.insert("deploy_gate".into(), json!({"approvals": 2}));
        let p_ref2 = sm
            .policy_put_cas(
                PolicyGrantDoc {
                    grants,
                    updated_at_unix: 1502,
                    ..Default::default()
                },
                Some(1),
            )
            .unwrap();
        assert_eq!(p_ref2.generation, 2);
        let (pdoc, _) = sm.policy_get().unwrap().unwrap();
        assert_eq!(pdoc.grants.len(), 2);

        sm.presence_heartbeat(AgentPresence {
            agent_id: "agent-alpha".into(),
            status: "active".into(),
            active_task_id: None,
            heartbeat_at_unix: 1510,
            metadata: json!({"host": "dev-1"}),
        })
        .unwrap();
        sm.presence_heartbeat(AgentPresence {
            agent_id: "agent-beta".into(),
            status: "idle".into(),
            active_task_id: None,
            heartbeat_at_unix: 1511,
            metadata: json!({"host": "dev-2"}),
        })
        .unwrap();
        let pres = sm.presence_list().unwrap();
        assert_eq!(pres.len(), 2);
        assert_eq!(pres[0].agent_id, "agent-alpha");
        assert_eq!(pres[1].agent_id, "agent-beta");

        // --- F. Governance Audit Ledger & Verifiable State Snapshot Archive ---
        let explicit_audit = sm
            .audit_append(
                "custom.checkpoint",
                &json!({"milestone": "m1"}),
                Some("ckpt-m1"),
            )
            .unwrap();
        let explicit_audit_replay = sm
            .audit_append(
                "custom.checkpoint",
                &json!({"milestone": "m1"}),
                Some("ckpt-m1"),
            )
            .unwrap();
        assert_eq!(explicit_audit.seq, explicit_audit_replay.seq);
        assert_eq!(explicit_audit.entry_sha256, explicit_audit_replay.entry_sha256);

        let snap_archive = sm.seal_state_archive("state-snap-001", 1600).unwrap();
        assert_eq!(snap_archive.format, ArchiveFormat::SnapshotV1);
        let listed_snaps = sm.list_state_archives(ArchiveListQuery::default()).unwrap();
        assert_eq!(listed_snaps.archives.len(), 1);
        let (_arec, snap_val) = sm.read_state_archive("state-snap-001").unwrap();
        assert_eq!(snap_val["frontier"]["todos"]["task-1"]["status"], "done");
        assert_eq!(snap_val["presence"].as_array().unwrap().len(), 2);
        assert_eq!(
            snap_val["audit_head"]["ledger_name"],
            GOVERNANCE_AUDIT_LEDGER
        );

        // Full audit stream verifies unbroken hash chain from genesis to head!
        let full_audit = sm.audit_stream(0, 100, None).unwrap();
        assert!(full_audit.entries.len() >= 9);
        assert!(!full_audit.has_more);
        assert_eq!(full_audit.entries[0].seq, 1);
        assert_eq!(
            full_audit.entries[0].prev_entry_sha256,
            MEMORIA_LEDGER_GENESIS_SHA256
        );
    }
}

// ============================================================================
// 7. `.decapod/config.toml` Routing & Shared Cloud Custody Formula Tests
// ============================================================================

#[test]
fn config_routing_parses_all_backend_modes_and_custody_hashes_match_decapod() {
    // 1. Direct TOML parsing for every mode + comments + fail-closed unknown values.
    let parsed_cloud = parse_decapod_config_toml(
        r#"
        # Top comment
        [repo]
        product_name = "Demo"
        backend = "cloud" # inline comment
        [cloud]
        origin = "https://api.decapodlabs.ai"
        repository = "DecapodLabs/demo"
        "#,
    )
    .unwrap();
    assert_eq!(parsed_cloud.backend.as_deref(), Some("cloud"));
    assert_eq!(
        parse_backend_mode(parsed_cloud.backend.as_deref()).unwrap(),
        DecapodBackendMode::CloudObjectStore
    );
    assert_eq!(
        parsed_cloud.cloud_origin.as_deref(),
        Some("https://api.decapodlabs.ai")
    );
    assert_eq!(
        parsed_cloud.cloud_repository.as_deref(),
        Some("DecapodLabs/demo")
    );

    assert_eq!(
        parse_backend_mode(Some("darkmatter")).unwrap(),
        DecapodBackendMode::CloudObjectStore
    );
    assert_eq!(
        parse_backend_mode(Some("local")).unwrap(),
        DecapodBackendMode::LocalSidecar
    );
    assert_eq!(
        parse_backend_mode(Some("state")).unwrap(),
        DecapodBackendMode::LocalSidecar
    );
    assert_eq!(
        parse_backend_mode(Some("sidecar")).unwrap(),
        DecapodBackendMode::LocalSidecar
    );
    assert_eq!(
        parse_backend_mode(None).unwrap(),
        DecapodBackendMode::LocalStandalone
    );
    assert!(parse_backend_mode(Some("unknown_backend"))
        .unwrap_err()
        .contains("UNSUPPORTED_REPO_BACKEND"));

    // 2. Filesystem routing resolution across cloud, darkmatter, local, state, and standalone dirs.
    let root = TempDir::new("routing-matrix");

    let standalone = root.0.join("standalone");
    fs::create_dir_all(standalone.join(".git")).unwrap();
    let r_standalone = resolve_backend_routing(&standalone).unwrap();
    assert_eq!(r_standalone.mode, DecapodBackendMode::LocalStandalone);
    assert!(r_standalone.sidecar_path.is_none());

    let local_repo = root.0.join("my-local-repo");
    fs::create_dir_all(local_repo.join(".decapod")).unwrap();
    fs::write(
        local_repo.join(".decapod/config.toml"),
        "[repo]\nbackend = \"local\"\n",
    )
    .unwrap();
    let r_local = resolve_backend_routing(&local_repo).unwrap();
    assert_eq!(r_local.mode, DecapodBackendMode::LocalSidecar);
    assert_eq!(
        r_local.sidecar_path.unwrap(),
        resolve_local_sidecar_path(&local_repo).unwrap()
    );

    let state_repo = root.0.join("my-state-repo");
    fs::create_dir_all(state_repo.join(".decapod")).unwrap();
    fs::write(
        state_repo.join(".decapod/config.toml"),
        "[repo]\nbackend = \"state\"\n",
    )
    .unwrap();
    let r_state = resolve_backend_routing(&state_repo).unwrap();
    assert_eq!(r_state.mode, DecapodBackendMode::LocalSidecar);
    assert!(r_state
        .sidecar_path
        .unwrap()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .ends_with(".decapod"));

    for val in ["cloud", "darkmatter"] {
        let cloud_repo = root.0.join(format!("repo-{val}"));
        let nested = cloud_repo.join("sub/dir");
        fs::create_dir_all(cloud_repo.join(".decapod")).unwrap();
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            cloud_repo.join(".decapod/config.toml"),
            format!("[repo]\nbackend = \"{val}\"\n"),
        )
        .unwrap();
        let r = resolve_backend_routing(&nested).unwrap();
        assert_eq!(r.mode, DecapodBackendMode::CloudObjectStore);
        assert!(r.mode.is_cloud());
        assert!(!r.mode.requires_git_gates());
        assert_eq!(r.cloud_origin.as_deref(), Some(DEFAULT_CLOUD_ORIGIN));
    }

    // 3. Machine data dir & exact Decapod hashing formulas!
    let xdg_dir = resolve_machine_data_dir_with_env(Some("/custom/xdg"), Some("/home/u")).unwrap();
    assert_eq!(xdg_dir, PathBuf::from("/custom/xdg/decapod"));
    let home_dir = resolve_machine_data_dir_with_env(None, Some("/home/u")).unwrap();
    assert_eq!(home_dir, PathBuf::from("/home/u/.local/share/decapod"));
    assert!(resolve_machine_data_dir_with_env(None, None).is_err());

    let origin = "https://api.decapodlabs.ai";
    let repo_slug = "DecapodLabs/memoria";
    let main_root = PathBuf::from("/tmp/example-main-root");

    let expected_proj_hash = sha256_hex(main_root.as_os_str().as_encoded_bytes());
    let expected_session_hash = sha256_hex(
        format!(
            r#"[1,{{"origin":"{origin}","repository":"{repo_slug}","project":"{expected_proj_hash}"}}]"#
        )
        .as_bytes(),
    );
    assert_eq!(
        compute_session_scope_hash(origin, repo_slug, &main_root),
        expected_session_hash
    );

    let expected_origin_name = format!(
        "origin-{}",
        sha256_hex(format!(r#"[1,"{origin}"]"#).as_bytes())
    );
    assert_eq!(
        compute_origin_session_scope_name(origin),
        expected_origin_name
    );

    let mut dpop_input = Vec::new();
    dpop_input.extend_from_slice(origin.as_bytes());
    dpop_input.push(0u8);
    dpop_input.extend_from_slice(repo_slug.as_bytes());
    let expected_device_key = &sha256_hex(&dpop_input)[..32];
    assert_eq!(
        compute_device_key_scope_key("https://api.decapodlabs.ai/", repo_slug),
        expected_device_key
    );

    // Custody path discovery rejects paths inside repository and detects signer socket!
    let outside_data = root.0.join("machine-data/decapod");
    let custody = CloudCustodyPaths::discover_in(
        &outside_data,
        origin,
        repo_slug,
        &local_repo,
        detect_container_signer_socket_from(Some("/run/decapod/signer.sock")),
    )
    .unwrap();
    assert!(custody.has_any_auth_material());
    assert!(custody
        .device_key_path
        .ends_with(format!("device-keys/{expected_device_key}.pkcs8.json")));
    assert!(CloudCustodyPaths::discover_in(
        &local_repo.join("leak"),
        origin,
        repo_slug,
        &local_repo,
        None
    )
    .unwrap_err()
    .contains("CLOUD_CUSTODY_FORBIDDEN"));
}

#[test]
fn three_backend_parity_git_object_store_push_fetch_clone_chunking_tamper_and_remote_helper() {
    use memoria_core::{
        git_object_store::{
            clone_from_cloud, fetch_git_refs, git_object_key, list_remote_git_refs, push_git_refs,
            run_git_remote_helper, verify_remote_git_store, GitCloudCloneOptions,
            GitCloudFetchOptions, GitCloudPushOptions, GIT_OBJECT_STORE_SCHEMA_VERSION,
            GIT_PUSH_LEDGER_NAME,
        },
        git_transport::{git_in_dir, resolve_ref_opt},
        storage_backend::{
            AtomicCommitRequest, BinaryObjectRecord, LedgerReadQuery, StorageRefCasOp,
            StoredObjectKind,
        },
    };
    use std::io::Cursor;

    let root = TempDir::new("git-obj-store-parity");
    let src_repo = root.0.join("source-git-repo");
    fs::create_dir_all(&src_repo).unwrap();

    // Initialize a real Git repo with nested trees, blobs, annotated tag, and a >1 MiB blob.
    git_in_dir(&src_repo, &["init", "-b", "main"], &[]).unwrap();
    git_in_dir(&src_repo, &["config", "user.name", "Memoria Tester"], &[]).unwrap();
    git_in_dir(
        &src_repo,
        &["config", "user.email", "tester@memoria.invalid"],
        &[],
    )
    .unwrap();

    fs::create_dir_all(src_repo.join("note-data/nested")).unwrap();
    fs::write(src_repo.join("note-data/hello.txt"), b"hello git object store\n").unwrap();
    let large_payload: Vec<u8> = (0..1_050_000usize)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
        .collect();
    fs::write(src_repo.join("note-data/nested/large.bin"), &large_payload).unwrap();
    git_in_dir(&src_repo, &["add", "."], &[]).unwrap();
    git_in_dir(&src_repo, &["commit", "-m", "initial commit with >1 MiB blob"], &[]).unwrap();
    let commit1 = resolve_ref_opt(&src_repo, "refs/heads/main").unwrap().unwrap();
    git_in_dir(
        &src_repo,
        &["tag", "-a", "v1.0.0", "-m", "annotated release tag"],
        &[],
    )
    .unwrap();
    let tag1 = resolve_ref_opt(&src_repo, "refs/tags/v1.0.0").unwrap().unwrap();

    let (_tmp_guard, three_backends) = make_three_backends();
    let backends: Vec<(String, &dyn MemoriaStorageBackend)> = three_backends
        .iter()
        .map(|(k, b)| (k.as_str().to_owned(), b.as_ref()))
        .collect();

    // Seed an operational `refs/decapod/frontier` ref on every backend to verify strict isolation.
    for (_, b) in &backends {
        b.commit_atomic(&AtomicCommitRequest {
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name: "refs/decapod/frontier".into(),
                new_oid: "11".repeat(32),
                expected_oid: None,
                expected_generation: None,
            }],
            actor: "decapod".into(),
            message: "seed operational ref".into(),
            ..Default::default()
        })
        .unwrap();
    }

    // 1. Push commit1 + annotated tag across all 3 backends and verify byte-identical clone & fsck!
    for (name, b) in &backends {
        let mut push_opts = GitCloudPushOptions::for_current_branch("device-a");
        push_opts.all_refs = true;
        let report = push_git_refs(&src_repo, *b, &push_opts).unwrap();
        assert_eq!(report.schema_version, GIT_OBJECT_STORE_SCHEMA_VERSION, "{name}");
        assert!(report.objects_uploaded >= 5, "{name}: {report:?}");
        assert!(
            report.chunks_uploaded >= 2,
            "{name}: >1 MiB blob must be transparently chunked: {report:?}"
        );
        assert_eq!(report.ledger_seq, Some(1), "{name}");

        // Operational `refs/decapod/frontier` must be excluded from Git ref listings!
        let snap = list_remote_git_refs(*b).unwrap();
        assert_eq!(snap.refs.len(), 2, "{name}: {snap:?}");
        assert!(snap.refs.iter().all(|r| !r.ref_name.starts_with("refs/decapod/")));
        assert_eq!(
            snap.head.as_ref().unwrap().symbolic_ref,
            "refs/heads/main",
            "{name}"
        );

        // Pure-remote verification with zero local checkout.
        let verified = verify_remote_git_store(*b).unwrap();
        assert_eq!(verified.status, "verified", "{name}");
        assert_eq!(verified.commits_verified, 1, "{name}");
        assert_eq!(verified.tags_verified, 1, "{name}");
        assert_eq!(verified.chunked_objects_verified, 1, "{name}");

        // Audit ledger entry recorded cleanly in `git/push-log`.
        let page = b
            .stream_ledger(LedgerReadQuery::new(GIT_PUSH_LEDGER_NAME))
            .unwrap();
        assert_eq!(page.entries.len(), 1, "{name}");
        assert_eq!(page.entries[0].entry_kind, "git.push", "{name}");

        // Hydrate fresh clone and verify byte-for-byte identical commit SHA, tag SHA, large blob, and `git fsck --strict`!
        let clone_dir = root.0.join(format!("clone-{name}"));
        let clone_rep = clone_from_cloud(*b, &clone_dir, &GitCloudCloneOptions::default()).unwrap();
        assert!(clone_rep.fsck_verified, "{name}");
        assert_eq!(clone_rep.head_oid.as_deref(), Some(commit1.as_str()), "{name}");
        assert_eq!(
            resolve_ref_opt(&clone_dir, "refs/tags/v1.0.0").unwrap().as_deref(),
            Some(tag1.as_str()),
            "{name}"
        );
        assert_eq!(
            fs::read(clone_dir.join("note-data/nested/large.bin")).unwrap(),
            large_payload,
            "{name}: reassembled >1 MiB blob mismatch"
        );
    }

    // 2. Delta push on second commit uploads ONLY new objects (never re-uploads the 1.05 MiB blob!).
    fs::write(src_repo.join("note-data/second.txt"), b"second delta note\n").unwrap();
    git_in_dir(&src_repo, &["add", "."], &[]).unwrap();
    git_in_dir(&src_repo, &["commit", "-m", "second delta commit"], &[]).unwrap();
    let commit2 = resolve_ref_opt(&src_repo, "refs/heads/main").unwrap().unwrap();

    for (name, b) in &backends {
        let delta = push_git_refs(
            &src_repo,
            *b,
            &GitCloudPushOptions::for_current_branch("device-a"),
        )
        .unwrap();
        assert_eq!(delta.chunks_uploaded, 0, "{name}: unchanged 1.05 MiB blob must not re-upload");
        assert!(delta.bytes_uploaded < 16_384, "{name}: delta bytes too large: {}", delta.bytes_uploaded);
        assert_eq!(delta.refs[0].status, "fast_forward", "{name}");
        assert_eq!(delta.refs[0].generation, 2, "{name}");

        // Fetch delta into existing clone & verify tracking ref advanced.
        let clone_dir = root.0.join(format!("clone-{name}"));
        let fetch_rep = fetch_git_refs(
            &clone_dir,
            *b,
            &GitCloudFetchOptions {
                refs: vec!["refs/heads/main".into()],
                remote_tracking_name: Some("cloud".into()),
            },
        )
        .unwrap();
        assert_eq!(fetch_rep.refs[0].oid, commit2, "{name}");
        assert_eq!(fetch_rep.chunks_reassembled, 0, "{name}");
    }

    // 3. Non-fast-forward push fails closed with `GIT_CLOUD_NON_FAST_FORWARD`!
    let mem = three_backends[0].1.as_ref();
    let diverged_repo = root.0.join(format!("clone-{}", three_backends[0].0.as_str()));
    fs::write(diverged_repo.join("note-data/diverge.txt"), b"diverged\n").unwrap();
    git_in_dir(&diverged_repo, &["config", "user.name", "Device B"], &[]).unwrap();
    git_in_dir(
        &diverged_repo,
        &["config", "user.email", "b@memoria.invalid"],
        &[],
    )
    .unwrap();
    git_in_dir(&diverged_repo, &["add", "."], &[]).unwrap();
    git_in_dir(&diverged_repo, &["commit", "-m", "diverged local commit"], &[]).unwrap();
    let err_nff = push_git_refs(
        &diverged_repo,
        mem,
        &GitCloudPushOptions::for_current_branch("device-b"),
    )
    .unwrap_err();
    assert!(
        err_nff.contains("GIT_CLOUD_NON_FAST_FORWARD"),
        "expected non-fast-forward refusal, got: {err_nff}"
    );

    // 4. Standard `gitremote-helpers(7)` protocol round-trip (`capabilities`, `list`, `push`, `fetch`, delete).
    let helper_repo = root.0.join("helper-repo");
    fs::create_dir_all(&helper_repo).unwrap();
    git_in_dir(&helper_repo, &["init", "-b", "main"], &[]).unwrap();
    let proto_in = format!(
        "capabilities\nlist\nfetch {commit2} refs/heads/main\n\n"
    );
    let mut proto_out = Vec::new();
    run_git_remote_helper(
        &helper_repo,
        "cloud",
        mem,
        Cursor::new(proto_in.as_bytes()),
        &mut proto_out,
    )
    .unwrap();
    let out_str = String::from_utf8(proto_out).unwrap();
    assert!(out_str.contains("list\nfetch\npush\n\n"));
    assert!(out_str.contains(&format!("{commit2} refs/heads/main\n")));
    assert!(out_str.contains("@refs/heads/main HEAD\n"));
    assert_eq!(
        resolve_ref_opt(&helper_repo, "refs/remotes/cloud/main")
            .unwrap()
            .as_deref(),
        Some(commit2.as_str())
    );

    // 5. Tamper negative control: corrupt 1 byte of commit2 object in backend (even with valid transport SHA-256)
    //    -> verify_remote_git_store and clone_from_cloud MUST fail closed with `GIT_OBJECT_OID_MISMATCH`!
    let commit2_key = git_object_key(&commit2).unwrap();
    let mut orig = mem.get_object(&commit2_key).unwrap().unwrap().bytes;
    let last = orig.len() - 1;
    orig[last] ^= 0x01;
    let tampered_rec = BinaryObjectRecord::new(commit2_key, StoredObjectKind::Raw, orig).unwrap();
    mem.put_object(tampered_rec, "adversary").unwrap();

    let tamper_err = verify_remote_git_store(mem).unwrap_err();
    assert!(
        tamper_err.contains("GIT_OBJECT_OID_MISMATCH"),
        "tampered Git object must fail OID check, got: {tamper_err}"
    );
    let bad_clone = root.0.join("tampered-clone");
    let clone_err =
        clone_from_cloud(mem, &bad_clone, &GitCloudCloneOptions::default()).unwrap_err();
    assert!(
        clone_err.contains("GIT_OBJECT_OID_MISMATCH"),
        "tampered clone must fail closed, got: {clone_err}"
    );
}

#[test]
fn pinned_knowledge_is_incremental_verifiable_and_disposable() {
    use memoria_core::{
        git_object_store::{
            push_git_refs, rebuild_git_projection, verify_git_projection, GitCloudPushOptions,
        },
        git_transport::{git_in_dir, resolve_ref_opt},
        store::{Context, Edge, Graph},
        Datagram,
    };
    let root = TempDir::new("revision-knowledge");
    let repo = &root.0;
    let git = |args: &[&str]| git_in_dir(repo, args, &[]).unwrap();
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    let dir = repo.join("note-data");
    fs::create_dir(&dir).unwrap();
    let commit = |payload: &str, linked: bool| {
        let mut graph = Graph::default();
        for id in [1, 256] {
            let edges = if id == 1 && linked {
                vec![Edge {
                    kind: "supports".into(),
                    target: 256,
                    reason: Some("evidence".into()),
                    asserted_by: Some("tester".into()),
                    evidence_ref: None,
                    source_revision: None,
                }]
            } else {
                vec![]
            };
            graph.nodes.insert(
                id,
                Context {
                    provenance: "test".into(),
                    labels: Default::default(),
                    edges,
                },
            );
            let node = Datagram {
                metadata: Metadata::default(),
                source: 0,
                time: 0,
                payload: if id == 1 {
                    payload.into()
                } else {
                    "untouched".into()
                },
            };
            fs::write(dir.join(id.to_string()), node.encode(&graph).unwrap()).unwrap();
        }
        fs::write(dir.join("graph"), serde_json::to_vec(&graph).unwrap()).unwrap();
        git(&["add", "note-data"]);
        git(&["commit", "-m", payload]);
        resolve_ref_opt(repo, "refs/heads/main").unwrap().unwrap()
    };
    let (_guard, backends) = make_three_backends();
    let opts = GitCloudPushOptions::for_current_branch("a");
    let first = commit("original", true);
    for (_, b) in &backends {
        push_git_refs(repo, b.as_ref(), &opts).unwrap();
    }
    let second = commit("corrected", false);
    git(&["branch", "reused", &second]);
    let alias = "refs/heads/reused";
    let alias_opts = GitCloudPushOptions {
        refs: vec![alias.to_owned()],
        ..opts.clone()
    };
    // Projection must not depend on mutable checkout contents.
    fs::write(dir.join("graph"), b"not committed").unwrap();
    for (_, b) in &backends {
        let b = b.as_ref();
        push_git_refs(repo, b, &opts).unwrap();
        let old = verify_git_projection(b, &first).unwrap();
        let new = verify_git_projection(b, &second).unwrap();
        assert_eq!(old.snapshot().unwrap().records[&1].payload, "original");
        assert_eq!(old.snapshot().unwrap().graph.nodes[&1].edges[0].target, 256);
        assert_eq!(new.snapshot().unwrap().records[&1].payload, "corrected");
        assert!(new.snapshot().unwrap().graph.nodes[&1].edges.is_empty());
        let key = |id: &str| format!("git/knowledge/v1/commits/{id}");
        let manifest = |id: &str| {
            serde_json::from_slice::<Value>(&b.get_object(&key(id)).unwrap().unwrap().bytes)
                .unwrap()
        };
        let prev = manifest(&first);
        let current = manifest(&second);
        assert_ne!(prev["blocks"][0], current["blocks"][0]);
        assert_eq!(prev["blocks"][1], current["blocks"][1]);
        assert!(current["blocks"][1].is_string());
        let head = b.get_ref("refs/heads/main").unwrap();
        // A storage digest covers bytes. It cannot establish the object type.
        let mut mistyped = b.get_object(&key(&second)).unwrap().unwrap();
        mistyped.object_kind = StoredObjectKind::Raw;
        b.put_object(mistyped.with_if_none_match(false), "tamper")
            .unwrap();
        assert!(
            verify_git_projection(b, &second).is_err(),
            "accepted mistyped manifest"
        );
        assert!(
            push_git_refs(repo, b, &opts).is_err(),
            "accepted mistyped reused tip"
        );
        rebuild_git_projection(b, &second, "repair").unwrap();
        // A valid storage digest for another revision is insufficient.
        b.put_object(
            BinaryObjectRecord::new(
                key(&second),
                StoredObjectKind::Manifest,
                serde_json::to_vec(&prev).unwrap(),
            )
            .unwrap(),
            "tamper",
        )
        .unwrap();
        assert!(verify_git_projection(b, &second).is_err());
        // Neither an unchanged branch nor a new alias uploads the commit.
        // Both must reject a corrupt projection before reporting success.
        assert!(
            push_git_refs(repo, b, &opts).is_err(),
            "accepted corrupt unchanged target"
        );
        assert!(
            push_git_refs(repo, b, &alias_opts).is_err(),
            "accepted corrupt alias"
        );
        assert!(b.get_ref(alias).unwrap().is_none());
        verify_git_projection(b, &first).unwrap();
        rebuild_git_projection(b, &second, "repair").unwrap();
        assert_eq!(manifest(&second), current);
        let noop = push_git_refs(repo, b, &opts).unwrap();
        assert_eq!(noop.commit_batches, 0);
        assert_eq!(noop.refs[0].status, "up_to_date");
        let new_ref = push_git_refs(repo, b, &alias_opts).unwrap();
        assert_eq!(new_ref.objects_uploaded, 0);
        assert_eq!(b.get_ref(alias).unwrap().unwrap().target_oid, second);
        assert_eq!(b.get_ref("refs/heads/main").unwrap(), head);
        assert!(verify_git_projection(b, "refs/heads/main").is_err());
    }
    fs::write(dir.join("graph"), b"invalid committed graph").unwrap();
    git(&["add", "note-data"]);
    git(&["commit", "-m", "broken"]);
    for (_, b) in &backends {
        assert!(push_git_refs(repo, b.as_ref(), &opts).is_err());
        assert_eq!(
            b.get_ref("refs/heads/main").unwrap().unwrap().target_oid,
            second
        );
    }
}

#[test]
fn stage_native_merge_without_checkout_then_verify_with_git() {
    use memoria_core::storage_backend::{AtomicCommitRequest, StorageRefCasOp};
    use memoria_core::{
        git_object_store::{
            clone_from_cloud, list_git_files, read_git_file, stage_git_commit,
            GitCloudCloneOptions, GitCommitDraft, GitFileEdit, GitHashAlgo, RemoteGitHead,
            GIT_HEAD_OBJECT_KEY, GIT_OBJECT_STORE_SCHEMA_VERSION,
        },
        git_transport::git_in_dir,
    };
    use std::collections::BTreeMap;
    let identity = "First Writer <writer@example.invalid> 1760000000 +0000";
    let committer = "Second Writer <other@example.invalid> 1760000010 -0700";
    let large = vec![0xc5; 950_000];
    let mut control = BTreeMap::new();
    for hash in [GitHashAlgo::Sha1, GitHashAlgo::Sha256] {
        let (dir, stores) = make_three_backends();
        for (kind, store) in &stores {
            let backend = store.as_ref();
            let stage = |parents: &[&str], edits: &[GitFileEdit], message: &str| {
                stage_git_commit(
                    backend,
                    &GitCommitDraft {
                        hash,
                        parents,
                        author: identity,
                        committer,
                        message,
                        edits,
                    },
                    "writer",
                )
            };
            use GitFileEdit::{Delete, Put};
            let root = stage(
                &[],
                &[
                    Put {
                        path: "folder/item",
                        bytes: b"first",
                        executable: false,
                    },
                    Put {
                        path: "folder.txt",
                        bytes: b"before",
                        executable: false,
                    },
                    Put {
                        path: "bin/entry",
                        bytes: b"executable",
                        executable: true,
                    },
                    Put {
                        path: "large",
                        bytes: &large,
                        executable: false,
                    },
                ],
                "root\n",
            )
            .unwrap();
            let left = stage(
                &[&root],
                &[Put {
                    path: "folder/item",
                    bytes: b"left",
                    executable: false,
                }],
                "left\n",
            )
            .unwrap();
            let right = stage(&[&root], &[Delete { path: "folder.txt" }], "right\n").unwrap();
            let merged = stage(
                &[&left, &right],
                &[Delete { path: "folder.txt" }],
                "merge\n",
            )
            .unwrap();
            assert_eq!(
                read_git_file(backend, &merged, "folder/item")
                    .unwrap()
                    .unwrap(),
                b"left"
            );
            assert_eq!(
                read_git_file(backend, &root, "folder/item")
                    .unwrap()
                    .unwrap(),
                b"first"
            );
            assert!(read_git_file(backend, &merged, "folder.txt")
                .unwrap()
                .is_none());
            assert_eq!(
                control
                    .entry(hash.as_str())
                    .or_insert_with(|| merged.clone()),
                &merged
            );
            assert_eq!(
                list_git_files(backend, &merged, "").unwrap(),
                ["bin/entry", "folder/item", "large"]
            );
            assert_eq!(
                list_git_files(backend, &merged, "folder").unwrap(),
                ["folder/item"]
            );
            assert_eq!(
                list_git_files(backend, &root, "folder.txt").unwrap(),
                ["folder.txt"]
            );
            assert!(list_git_files(backend, &merged, "folder.txt")
                .unwrap()
                .is_empty());
            assert!(list_git_files(backend, &merged, "folder/../bin").is_err());
            let branch = format!("refs/heads/{}", hash.as_str());
            assert!(backend.get_ref(&branch).unwrap().is_none());
            let publish = |new_oid: &str| {
                backend.commit_atomic(&AtomicCommitRequest {
                    ref_ops: vec![StorageRefCasOp::Update {
                        ref_name: branch.clone(),
                        new_oid: new_oid.to_owned(),
                        expected_oid: None,
                        expected_generation: None,
                    }],
                    actor: "writer".into(),
                    ..Default::default()
                })
            };
            publish(&merged).unwrap();
            assert!(publish(&right).is_err());
            for path in [
                "../outside",
                "x//y",
                "/absolute",
                ".git/config",
                "bin/entry/data",
                "folder",
            ] {
                assert!(stage(
                    &[&merged],
                    &[Put {
                        path,
                        bytes: b"x",
                        executable: false
                    }],
                    "bad\n"
                )
                .is_err());
            }
            assert!(stage(
                &[&merged],
                &[Delete { path: "large" }, Delete { path: "large" }],
                "bad"
            )
            .is_err());
            assert!(stage(&[&merged, &merged], &[], "bad").is_err());
            assert!(stage(&[&"a".repeat(hash.hex_len())], &[], "bad").is_err());
            assert_eq!(
                backend.get_ref(&branch).unwrap().unwrap().target_oid,
                merged
            );
            let fresh = dir.0.join(format!("clone-{kind:?}-{}", hash.as_str()));
            let report = clone_from_cloud(
                backend,
                &fresh,
                &GitCloudCloneOptions {
                    branch: Some(branch.clone()),
                    verify_fsck: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(report.fsck_verified);
            assert_eq!(report.head_oid.as_deref(), Some(merged.as_str()));
            let git = |args: &[&str]| {
                String::from_utf8(git_in_dir(&fresh, args, &[]).unwrap())
                    .unwrap()
                    .trim()
                    .to_string()
            };
            let tree = git(&["write-tree"]);
            let raw=format!("tree {tree}\nparent {left}\nparent {right}\nauthor {identity}\ncommitter {committer}\n\nmerge\n");
            assert_eq!(
                git_in_dir(&fresh, &["cat-file", "commit", "HEAD"], &[]).unwrap(),
                raw.as_bytes()
            );
            let computed = git_in_dir(
                &fresh,
                &["hash-object", "-t", "commit", "--stdin"],
                raw.as_bytes(),
            )
            .unwrap();
            assert_eq!(String::from_utf8(computed).unwrap().trim(), merged);
            assert_eq!(git(&["rev-list", "--count", "HEAD"]), "4");
            assert!(git(&["ls-tree", "HEAD", "bin/entry"]).starts_with("100755 "));
            assert_eq!(std::fs::read(fresh.join("large")).unwrap(), large);
            let opposite = if hash == GitHashAlgo::Sha1 {
                GitHashAlgo::Sha256
            } else {
                GitHashAlgo::Sha1
            };
            let head = RemoteGitHead {
                schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.into(),
                symbolic_ref: branch.clone(),
                git_hash: opposite,
            };
            backend
                .put_object(
                    BinaryObjectRecord::new(
                        GIT_HEAD_OBJECT_KEY,
                        StoredObjectKind::Manifest,
                        serde_json::to_vec(&head).unwrap(),
                    )
                    .unwrap(),
                    "writer",
                )
                .unwrap();
            assert!(stage(&[&merged], &[], "wrong format")
                .unwrap_err()
                .contains("object format"));
            assert_eq!(
                backend.get_ref(&branch).unwrap().unwrap().target_oid,
                merged
            );
        }
    }
}

#[test]
fn native_draft_replay_reuses_only_byte_identical_immutable_objects() {
    use memoria_core::git_object_store::{
        git_object_key, read_git_file, stage_git_commit, GitCommitDraft, GitFileEdit, GitHashAlgo,
    };
    let (_dir, stores) = make_three_backends();
    for (_, store) in stores {
        let backend = store.as_ref();
        let stage = |message: &str| {
            stage_git_commit(
                backend,
                &GitCommitDraft {
                    hash: GitHashAlgo::Sha1,
                    parents: &[],
                    author: "Writer <writer@example.invalid> 1760000000 +0000",
                    committer: "Writer <writer@example.invalid> 1760000000 +0000",
                    message,
                    edits: &[GitFileEdit::Put {
                        path: "shared",
                        bytes: b"unchanged",
                        executable: false,
                    }],
                },
                "writer",
            )
        };
        let first = stage("first").unwrap();
        assert_eq!(stage("first").unwrap(), first);
        let next = stage("next").unwrap();
        assert_ne!(first, next);
        assert_eq!(
            read_git_file(backend, &next, "shared").unwrap().unwrap(),
            b"unchanged"
        );
        let key = git_object_key(&first).unwrap();
        backend
            .put_object(
                BinaryObjectRecord::new(&key, StoredObjectKind::Raw, b"changed".to_vec()).unwrap(),
                "fixture",
            )
            .unwrap();
        assert!(stage("first").unwrap_err().contains("GIT_OBJECT_CONFLICT"));
        assert_eq!(backend.get_object(&key).unwrap().unwrap().bytes, b"changed");
        assert!(backend.get_ref("refs/heads/main").unwrap().is_none());
    }
}

#[test]
fn deleted_refs_fence_stale_writers_after_recreation() {
    let (dir, stores) = make_three_backends();
    let name = "refs/heads/fenced";
    let oid = "a".repeat(40);
    let request = |ops| AtomicCommitRequest {
        ref_ops: ops,
        actor: "writer".into(),
        ..Default::default()
    };
    let create = StorageRefCasOp::Update {
        ref_name: name.into(),
        new_oid: oid.clone(),
        expected_oid: None,
        expected_generation: None,
    };
    let change = |generation| StorageRefCasOp::Update {
        ref_name: name.into(),
        new_oid: "b".repeat(40),
        expected_oid: Some(oid.clone()),
        expected_generation: Some(generation),
    };
    for (kind, backend) in stores {
        let first = backend
            .commit_atomic(&request(vec![create.clone()]))
            .unwrap();
        assert_eq!(first.refs[0].generation, 1);
        let remove = StorageRefCasOp::Delete {
            ref_name: name.into(),
            expected_oid: oid.clone(),
            expected_generation: Some(1),
        };
        backend
            .commit_atomic(&request(vec![remove.clone()]))
            .unwrap();
        assert!(backend.get_ref(name).unwrap().is_none());
        assert!(backend.list_refs("refs/heads/").unwrap().is_empty());
        let backend: Arc<dyn MemoriaStorageBackend> = if kind == MemoriaBackendKind::GitFs {
            Arc::new(GitFsBackend::open_repo(&dir.0).unwrap())
        } else {
            backend
        };
        let again = backend
            .commit_atomic(&request(vec![create.clone()]))
            .unwrap();
        let stale = backend.commit_atomic(&request(vec![change(1)]));
        assert!(stale.is_err(), "{kind:?} accepted a stale writer");
        assert_eq!(again.refs[0].generation, 2);
        assert!(backend.commit_atomic(&request(vec![remove])).is_err());
        assert!(backend
            .commit_atomic(&request(vec![change(2), change(2)]))
            .is_err());
        let fresh = backend.commit_atomic(&request(vec![change(2)])).unwrap();
        assert_eq!(fresh.refs[0].generation, 3);
    }
}

#[test]
fn independently_opened_git_clients_cannot_both_win_ref_cas() {
    let dir = TempDir::new("exclusive-publication");
    let store = GitFsBackend::open_repo(&dir.0).unwrap();
    let name = "refs/heads/race";
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let clients: Vec<_> = ['a', 'b']
        .into_iter()
        .map(|id| {
            let client = GitFsBackend::open_repo(&dir.0).unwrap();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let req = AtomicCommitRequest {
                    ref_ops: vec![StorageRefCasOp::Update {
                        ref_name: name.into(),
                        new_oid: id.to_string().repeat(40),
                        expected_oid: None,
                        expected_generation: None,
                    }],
                    actor: format!("writer-{id}"),
                    ..Default::default()
                };
                barrier.wait();
                client.commit_atomic(&req)
            })
        })
        .collect();
    let results: Vec<_> = clients.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let accepted = results.iter().find_map(|r| r.as_ref().ok()).unwrap();
    assert_eq!(store.get_ref(name).unwrap().as_ref(), accepted.refs.first());
    assert!(results
        .iter()
        .find_map(|r| r.as_ref().err())
        .unwrap()
        .contains("MEMORIA_CAS_CONFLICT"));
}

#[test]
fn corrupt_or_exhausted_ref_fence_never_resets_generation() {
    let dir = TempDir::new("generation-overflow");
    let store = GitFsBackend::open_repo(&dir.0).unwrap();
    let name = "refs/heads/fenced";
    let request = AtomicCommitRequest {
        ref_ops: vec![StorageRefCasOp::Update {
            ref_name: name.into(),
            new_oid: "a".repeat(40),
            expected_oid: None,
            expected_generation: None,
        }],
        actor: "writer".into(),
        ..Default::default()
    };
    let fence = dir.0.join("note-data/refs_meta").join(format!(
        "{}.fence",
        memoria_core::codec::sha256_hex(name.as_bytes())
    ));
    for entry in [
        json!({"invalid":true}),
        json!(["refs/heads/other", 7]),
        json!([name, 0]),
        json!([name, u64::MAX]),
    ] {
        fs::write(&fence, serde_json::to_vec(&entry).unwrap()).unwrap();
        assert!(store.commit_atomic(&request).is_err());
        assert!(store.get_ref(name).unwrap().is_none());
    }
}

#[test]
fn ref_publication_requires_the_exact_update_receipt() {
    struct Reply(Value);
    impl CloudRpcTransport for Reply {
        fn call_memoria_write(&self, _: &Value) -> Result<Value, String> {
            Ok(self.0.clone())
        }
        fn call_memoria_read(&self, _: &Value) -> Result<Value, String> {
            Err("unexpected read".into())
        }
    }
    let oid = "a".repeat(40);
    let update = |name: &str| StorageRefCasOp::Update {
        ref_name: name.into(),
        new_oid: oid.clone(),
        expected_oid: Some("b".repeat(40)),
        expected_generation: Some(7),
    };
    let req = AtomicCommitRequest {
        actor: "producer".into(),
        ref_ops: vec![update("refs/heads/a"), update("refs/heads/b")],
        ..Default::default()
    };
    let publish = |refs: Value| {
        CloudObjectStoreBackend::new(Reply(json!({
            "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
            "ok":true, "refs":refs, "commit_revision":8
        })))
        .commit_atomic(&req)
    };
    let record = |name: &str, gen: u64| json!({"ref_name":name,"target_oid":oid,"generation":gen});
    let a = record("refs/heads/a", 8);
    let b = record("refs/heads/b", 8);
    assert!(publish(json!([b, a])).is_ok());
    let mut wrong = a.clone();
    wrong["target_oid"] = json!("c".repeat(40));
    for refs in [
        json!([]),
        json!([a]),
        json!([a, a]),
        json!([a, b, a]),
        json!([wrong, b]),
        json!([a, record("refs/heads/b", 7)]),
        json!([a, record("refs/heads/b", 9)]),
        json!([a, record("refs/heads/c", 8)]),
    ] {
        assert!(
            publish(refs.clone()).is_err(),
            "accepted incorrect receipt {refs}"
        );
    }
}

#[test]
fn recreated_branch_cannot_reuse_an_earlier_publication_receipt() {
    use memoria_core::git_object_store::{
        push_git_refs, GitCloudPushOptions, GIT_PUSH_LEDGER_NAME,
    };
    use memoria_core::git_transport::git_in_dir;
    let repo = TempDir::new("ref-audit");
    let git = |args: &[&str]| git_in_dir(&repo.0, args, &[]).unwrap();
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "user.email", "fixture@example.invalid"]);
    git(&["commit", "--allow-empty", "-m", "base"]);
    let (_root, stores) = make_three_backends();
    for (kind, backend) in stores {
        let options = |name: &str| GitCloudPushOptions {
            refs: vec![name.into()],
            record_audit_ledger: true,
            ..Default::default()
        };
        let push = |name: &str| push_git_refs(&repo.0, backend.as_ref(), &options(name)).unwrap();
        let first = push("refs/heads/main");
        assert_eq!(first.ledger_seq, Some(1));
        for cycle in 1..=3 {
            git(&["branch", "alias", "main"]);
            let report = push("refs/heads/alias");
            assert_eq!(report.refs[0].generation, cycle, "{kind:?}");
            assert_eq!(report.ledger_seq, Some(cycle * 2), "{kind:?}");
            let page = backend
                .stream_ledger(LedgerReadQuery::new(GIT_PUSH_LEDGER_NAME))
                .unwrap();
            let entry = page.entries.last().unwrap();
            let payload: Value = serde_json::from_slice(&entry.payload).unwrap();
            let audit = &payload["refs"][0];
            assert_eq!(audit["new_oid"], report.refs[0].new_oid.clone().unwrap());
            assert!(
                audit["generation"] == cycle
                    || (audit["generation"].is_null()
                        && audit["generation_source"] == "atomic_receipt"),
                "audit incorrectly predicts generation {audit}"
            );
            git(&["branch", "-D", "alias"]);
            let released = push("refs/heads/alias");
            assert_eq!(released.ledger_seq, Some(cycle * 2 + 1), "{kind:?}");
            assert!(backend.get_ref("refs/heads/alias").unwrap().is_none());
        }
    }
}
