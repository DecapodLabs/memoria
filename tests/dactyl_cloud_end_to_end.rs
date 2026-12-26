//! End-to-end live loopback HTTP/DPoP wire qualification suite for `DecapodLabs/memoria#240`
//! (`memoria-core` `<state machine>` -> `dactyl-db` `0.30.0` `<data handler>` -> `memoria.object-store.v1`).
//!
//! Spins up a real TCP loopback HTTP server verifying RFC 9449 `DPoP` + `decapod_req` v1
//! request-integrity headers on every call and serving `InMemoryBackend::handle_wire_{write,read}`
//! over `/functions/v1/decapod-onboarding/cloud-control`.
#![cfg(feature = "cloud-dactyl")]

use memoria::{
    codec::{base64_decode, base64_encode, sha256_hex},
    config_routing::{CloudCustodyPaths, DecapodBackendMode, ResolvedBackendRouting},
    dactyl_transport::{DactylCloudTransport, DeviceKeySessionProvider},
    data_handler::{
        CloudConnector, DactylError, MemoriaCommitReconciliation, MemoriaCommitRequest,
        MemoriaObject, MemoriaObjectKind, MemoriaReadRequest, RequestProof, RequestProofInput,
        RequestProofSigner, SupabaseRpcConfig, MEMORIA_OBJECT_STORE_CONTRACT_VERSION,
    },
    decapod_state::{
        AgentPresence, DecapodStateMachine, KnowledgePutRequest, KnowledgeQueryRequest,
        PolicyGrantDoc, TodoAddInput, TodoFilter, TodoStatus, TodoUpdateInput,
    },
    ops::{
        get_via_backend, provenance_via_backend, query_via_backend, recall_via_backend,
        remember_via_backend, revise_via_backend, status_via_backend, RecallRequest,
        RememberRequest, ReviseRequest,
    },
    storage_backend::{
        compute_ledger_entry_sha256, ArchiveFormat, ArchiveListQuery, BinaryObjectRecord,
        CloudObjectStoreBackend, InMemoryBackend, LedgerAppendRequest, LedgerReadQuery,
        MemoriaBackendKind, MemoriaStorageBackend, ObjectListQuery, RecordIndexHints,
        StoredObjectKind, MAX_NATIVE_OBJECT_BYTES, MEMORIA_LEDGER_GENESIS_SHA256,
        MEMORIA_READ_RPC, MEMORIA_WRITE_RPC,
    },
    DatagramPlane, Metadata, NodeKind, Sensitivity,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const TEST_PUB_KEY: &str = "sb_publishable_memoria_e2e_test_key";
const TEST_ACCESS_TOKEN: &str = "dpc_at_memoria_e2e_test_access_token";
const TEST_SCOPE: &str = "DecapodLabs/memoria";

const TAMPER_NONE: u8 = 0;
const TAMPER_OBJECT_BYTE: u8 = 1;
const TAMPER_LEDGER_CHAIN: u8 = 2;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-Rust Base64url + Test DPoP Proof Signer (RFC 9449 + `decapod_req` v1)
// ============================================================================

fn base64url_encode(bytes: &[u8]) -> String {
    base64_encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut std_b64 = input.replace('-', "+").replace('_', "/");
    while std_b64.len() % 4 != 0 {
        std_b64.push('=');
    }
    base64_decode(&std_b64)
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i + 1 < raw.len() {
        let hi = (raw[i] as char).to_digit(16).unwrap() as u8;
        let lo = (raw[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn sha256_b64url(bytes: &[u8]) -> String {
    base64url_encode(&hex_to_bytes(&sha256_hex(bytes)))
}

struct LoopbackDpopSigner {
    jti_seq: AtomicU64,
}

impl LoopbackDpopSigner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            jti_seq: AtomicU64::new(1),
        })
    }
}

impl RequestProofSigner for LoopbackDpopSigner {
    fn sign_request(&self, input: &RequestProofInput<'_>) -> Result<RequestProof, DactylError> {
        let jti = format!(
            "memoria-e2e-jti-{}",
            self.jti_seq.fetch_add(1, Ordering::Relaxed)
        );
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": base64url_encode(&[7u8; 32]),
            }
        });
        let mut claims = serde_json::Map::new();
        claims.insert("htm".into(), json!(input.method()));
        claims.insert("htu".into(), json!(input.canonical_url()));
        claims.insert("iat".into(), json!(1_798_200_000i64));
        claims.insert("jti".into(), json!(jti));
        if let Some(ath) = input.access_token_sha256() {
            claims.insert("ath".into(), json!(ath));
        }
        if let Some(nonce) = input.nonce() {
            claims.insert("nonce".into(), json!(nonce));
        }
        if let Some(integrity) = input.request_integrity() {
            claims.insert(
                "decapod_req".into(),
                json!({
                    "version": integrity.version(),
                    "target_sha256": integrity.target_sha256(),
                    "body_sha256": integrity.body_sha256(),
                }),
            );
        }
        let h_b64 = base64url_encode(&serde_json::to_vec(&header).unwrap());
        let p_b64 = base64url_encode(&serde_json::to_vec(&Value::Object(claims)).unwrap());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig_b64 = sha256_b64url(signing_input.as_bytes());
        RequestProof::dpop(format!("{signing_input}.{sig_b64}"))
    }
}

// ============================================================================
// Pure-Stdlib Loopback HTTP Server backed by `InMemoryBackend::handle_wire_*`
// ============================================================================

struct LoopbackMemoriaServer {
    origin: String,
    tamper_mode: Arc<AtomicU8>,
    verified_dpop_proofs: Arc<AtomicUsize>,
    write_calls: Arc<AtomicUsize>,
    read_calls: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackMemoriaServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        listener.set_nonblocking(true).unwrap();

        let backend = Arc::new(InMemoryBackend::new());
        let tamper_mode = Arc::new(AtomicU8::new(TAMPER_NONE));
        let verified_dpop_proofs = Arc::new(AtomicUsize::new(0));
        let write_calls = Arc::new(AtomicUsize::new(0));
        let read_calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let origin_bg = origin.clone();
        let backend_bg = Arc::clone(&backend);
        let tamper_bg = Arc::clone(&tamper_mode);
        let dpop_bg = Arc::clone(&verified_dpop_proofs);
        let writes_bg = Arc::clone(&write_calls);
        let reads_bg = Arc::clone(&read_calls);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let o = origin_bg.clone();
                        let b = Arc::clone(&backend_bg);
                        let t = Arc::clone(&tamper_bg);
                        let d = Arc::clone(&dpop_bg);
                        let w = Arc::clone(&writes_bg);
                        let r = Arc::clone(&reads_bg);
                        thread::spawn(move || {
                            handle_http_connection(stream, &o, &b, &t, &d, &w, &r);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            origin,
            tamper_mode,
            verified_dpop_proofs,
            write_calls,
            read_calls,
            stop,
            handle: Some(handle),
        }
    }

    fn set_tamper(&self, mode: u8) {
        self.tamper_mode.store(mode, Ordering::SeqCst);
    }

    fn cloud_backend(&self) -> CloudObjectStoreBackend<DactylCloudTransport> {
        CloudObjectStoreBackend::new(self.transport())
    }

    fn transport(&self) -> DactylCloudTransport {
        let cfg = SupabaseRpcConfig::v1(&self.origin, TEST_PUB_KEY)
            .with_strict_request_proof()
            .with_device_gateway();
        let connector = CloudConnector::with_config(cfg)
            .expect("configure CloudConnector")
            .with_proof_signer(LoopbackDpopSigner::new());
        DactylCloudTransport::new(connector, TEST_SCOPE)
            .expect("create DactylCloudTransport")
            .with_bearer_token(TEST_ACCESS_TOKEN)
    }
}

impl Drop for LoopbackMemoriaServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let mut rem = vec![0u8; (content_len - body.len()).min(65536)];
        let n = stream.read(&mut rem).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&rem[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let raw = serde_json::to_vec(body).unwrap();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        raw.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&raw);
    let _ = stream.flush();
}

fn verify_dpop_request(
    origin: &str,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    raw_body: &[u8],
) -> Result<(), String> {
    let auth = headers
        .get("authorization")
        .ok_or("missing Authorization header")?;
    let token = auth
        .strip_prefix("DPoP ")
        .ok_or("Authorization must use DPoP scheme")?;
    if token != TEST_ACCESS_TOKEN {
        return Err("unexpected access token".into());
    }
    let dpop = headers.get("dpop").ok_or("missing DPoP header")?;
    let parts: Vec<&str> = dpop.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed DPoP JWT".into());
    }
    let claims_bytes = base64url_decode(parts[1])?;
    let claims: Value = serde_json::from_slice(&claims_bytes).map_err(|e| e.to_string())?;
    let expected_url = format!("{origin}{path}");
    if claims.get("htm").and_then(Value::as_str) != Some(method) {
        return Err("DPoP htm mismatch".into());
    }
    if claims.get("htu").and_then(Value::as_str) != Some(expected_url.as_str()) {
        return Err("DPoP htu mismatch".into());
    }
    if claims.get("ath").and_then(Value::as_str) != Some(sha256_b64url(token.as_bytes()).as_str()) {
        return Err("DPoP ath mismatch".into());
    }
    let req_int = claims
        .get("decapod_req")
        .ok_or("missing decapod_req integrity claim")?;
    if req_int.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("decapod_req version != 1".into());
    }
    if req_int.get("target_sha256").and_then(Value::as_str)
        != Some(sha256_b64url(expected_url.as_bytes()).as_str())
    {
        return Err("decapod_req target_sha256 mismatch".into());
    }
    if req_int.get("body_sha256").and_then(Value::as_str)
        != Some(sha256_b64url(raw_body).as_str())
    {
        return Err("decapod_req body_sha256 mismatch".into());
    }
    Ok(())
}

fn handle_http_connection(
    mut stream: TcpStream,
    origin: &str,
    backend: &InMemoryBackend,
    tamper_mode: &AtomicU8,
    verified_dpop_proofs: &AtomicUsize,
    write_calls: &AtomicUsize,
    read_calls: &AtomicUsize,
) {
    let Some((method, path, headers, raw_body)) = read_http_request(&mut stream) else {
        return;
    };

    if let Err(err) = verify_dpop_request(origin, &method, &path, &headers, &raw_body) {
        write_http_json(
            &mut stream,
            401,
            &json!({ "error": { "code": "invalid_dpop_proof", "message": err } }),
        );
        return;
    }
    verified_dpop_proofs.fetch_add(1, Ordering::SeqCst);

    let outer: Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            write_http_json(
                &mut stream,
                400,
                &json!({ "error": { "code": "invalid_json" } }),
            );
            return;
        }
    };

    let (function_name, inner_req) = if path.ends_with("/cloud-control") {
        let func = outer
            .get("function")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let req = outer.get("request").cloned().unwrap_or(Value::Null);
        (func, req)
    } else if let Some(func) = path.strip_prefix("/rest/v1/rpc/") {
        let req = outer.get("request").cloned().unwrap_or(outer);
        (func.to_owned(), req)
    } else {
        write_http_json(&mut stream, 404, &json!({ "error": { "code": "not_found" } }));
        return;
    };

    if function_name == MEMORIA_WRITE_RPC {
        write_calls.fetch_add(1, Ordering::SeqCst);
        match backend.handle_wire_write(&inner_req) {
            Ok(resp) => {
                let is_ok = resp.get("ok").and_then(Value::as_bool) == Some(true);
                let status = if is_ok { 200 } else { 409 };
                write_http_json(&mut stream, status, &resp);
            }
            Err(err) => {
                write_http_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": { "code": "bad_write", "message": err } }),
                );
            }
        }
    } else if function_name == MEMORIA_READ_RPC {
        read_calls.fetch_add(1, Ordering::SeqCst);
        match backend.handle_wire_read(&inner_req) {
            Ok(mut resp) => {
                match tamper_mode.load(Ordering::SeqCst) {
                    TAMPER_OBJECT_BYTE => {
                        if let Some(first) = resp
                            .get_mut("objects")
                            .and_then(Value::as_array_mut)
                            .and_then(|a| a.first_mut())
                        {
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
                    TAMPER_LEDGER_CHAIN => {
                        if let Some(last) = resp
                            .pointer_mut("/ledger_page/entries")
                            .and_then(Value::as_array_mut)
                            .and_then(|a| a.last_mut())
                        {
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
                            if let Some(lp) = resp.get_mut("ledger_page") {
                                lp["last_entry_sha256"] = json!(forged_entry_sha);
                                lp["head_sha256"] = json!(forged_entry_sha);
                            }
                        }
                    }
                    _ => {}
                }
                write_http_json(&mut stream, 200, &resp);
            }
            Err(err) => {
                write_http_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": { "code": "bad_read", "message": err } }),
                );
            }
        }
    } else {
        write_http_json(
            &mut stream,
            404,
            &json!({ "error": { "code": "unknown_rpc" } }),
        );
    }
}

// ============================================================================
// Live HTTP/DPoP End-to-End Qualification Tests
// ============================================================================

#[test]
fn live_http_dpop_s3_objects_head_list_and_tamper_rejection() {
    let srv = LoopbackMemoriaServer::start();
    let cloud = srv.cloud_backend();
    assert_eq!(cloud.backend_kind(), MemoriaBackendKind::CloudObjectStore);
    assert!(!cloud.requires_git_gates());

    // Put 3 objects over live HTTP/DPoP.
    for (k, body) in [
        ("e2e/a.txt", b"alpha-bytes".as_slice()),
        ("e2e/b.txt", b"bravo-bytes".as_slice()),
        ("e2e/c.txt", b"charlie-bytes".as_slice()),
    ] {
        let obj = BinaryObjectRecord::new(k, StoredObjectKind::Raw, body.to_vec())
            .unwrap()
            .with_if_none_match(true)
            .with_metadata(json!({ "src": "e2e" }));
        let resp = cloud.put_object(obj, "e2e-agent").unwrap();
        assert_eq!(resp.objects_written, 1);
    }

    // Duplicate `if_none_match` fails with HTTP 409 -> MEMORIA_OBJECT_EXISTS!
    let dup = BinaryObjectRecord::new("e2e/a.txt", StoredObjectKind::Raw, b"overwrite".to_vec())
        .unwrap()
        .with_if_none_match(true);
    let dup_err = cloud.put_object(dup, "e2e-agent").unwrap_err();
    assert!(
        dup_err.contains("MEMORIA_OBJECT_EXISTS"),
        "expected MEMORIA_OBJECT_EXISTS over HTTP, got: {dup_err}"
    );

    // Get verified object.
    let got = cloud.get_object("e2e/b.txt").unwrap().unwrap();
    assert_eq!(got.bytes, b"bravo-bytes");
    assert_eq!(got.content_sha256, sha256_hex(b"bravo-bytes"));

    // Zero-body HEAD across multiple keys.
    let heads = cloud.head_objects(&["e2e/a.txt", "e2e/c.txt"]).unwrap();
    assert_eq!(heads.len(), 2);
    assert_eq!(heads[0].object_key, "e2e/a.txt");
    assert_eq!(heads[1].object_key, "e2e/c.txt");

    // Cursor-paginated LIST (`include_data: false` then `true`).
    let p1 = cloud
        .list_objects(ObjectListQuery {
            prefix: Some("e2e/".into()),
            object_kind: None,
            cursor: None,
            limit: 2,
            include_data: false,
        })
        .unwrap();
    assert_eq!(p1.heads.len(), 2);
    assert!(p1.objects.is_empty());
    assert!(p1.truncated);
    assert_eq!(p1.next_cursor.as_deref(), Some("e2e/b.txt"));

    let p2 = cloud
        .list_objects(ObjectListQuery {
            prefix: Some("e2e/".into()),
            object_kind: None,
            cursor: p1.next_cursor,
            limit: 2,
            include_data: true,
        })
        .unwrap();
    assert_eq!(p2.heads.len(), 1);
    assert_eq!(p2.objects.len(), 1);
    assert!(!p2.truncated);
    assert_eq!(p2.objects[0].bytes, b"charlie-bytes");

    // Live wire byte corruption fails closed inside dactyl-db + CloudObjectStoreBackend!
    srv.set_tamper(TAMPER_OBJECT_BYTE);
    let err = cloud.get_object("e2e/a.txt").unwrap_err();
    assert!(
        err.contains("MEMORIA_OBJECT_CORRUPT"),
        "expected fail-closed MEMORIA_OBJECT_CORRUPT, got: {err}"
    );
    srv.set_tamper(TAMPER_NONE);

    assert!(srv.verified_dpop_proofs.load(Ordering::SeqCst) >= 8);
    assert!(srv.write_calls.load(Ordering::SeqCst) >= 4);
    assert!(srv.read_calls.load(Ordering::SeqCst) >= 4);
}

#[test]
fn live_http_dpop_hash_chained_ledger_stream_and_tamper_rejection() {
    let srv = LoopbackMemoriaServer::start();
    let cloud = srv.cloud_backend();

    let e1 = cloud
        .append_ledger(
            LedgerAppendRequest::from_json("e2e/audit", "step.one", &json!({"n": 1}))
                .unwrap()
                .with_idempotency_key("e2e-idem-1"),
            "e2e-agent",
        )
        .unwrap();
    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev_entry_sha256, MEMORIA_LEDGER_GENESIS_SHA256);

    // Idempotent replay succeeds with identical hash.
    let e1_dup = cloud
        .append_ledger(
            LedgerAppendRequest::from_json("e2e/audit", "step.one", &json!({"n": 1}))
                .unwrap()
                .with_idempotency_key("e2e-idem-1"),
            "e2e-agent",
        )
        .unwrap();
    assert_eq!(e1_dup.seq, 1);
    assert_eq!(e1_dup.entry_sha256, e1.entry_sha256);

    // Conflicting idempotency key fails with HTTP 409 -> ledger_idempotency_conflict!
    let err = cloud
        .append_ledger(
            LedgerAppendRequest::from_json("e2e/audit", "step.one", &json!({"n": 999}))
                .unwrap()
                .with_idempotency_key("e2e-idem-1"),
            "e2e-agent",
        )
        .unwrap_err();
    assert!(
        err.contains("ledger_idempotency_conflict"),
        "expected ledger_idempotency_conflict, got: {err}"
    );

    let e2 = cloud
        .append_ledger(
            LedgerAppendRequest::from_json("e2e/audit", "step.two", &json!({"n": 2}))
                .unwrap()
                .with_idempotency_key("e2e-idem-2"),
            "e2e-agent",
        )
        .unwrap();
    let e3 = cloud
        .append_ledger(
            LedgerAppendRequest::from_json("e2e/audit", "step.three", &json!({"n": 3}))
                .unwrap()
                .with_idempotency_key("e2e-idem-3"),
            "e2e-agent",
        )
        .unwrap();
    assert_eq!(e2.prev_entry_sha256, e1.entry_sha256);
    assert_eq!(e3.prev_entry_sha256, e2.entry_sha256);

    // Multi-page verified cursor streaming over HTTP!
    let p1 = cloud
        .stream_ledger(LedgerReadQuery {
            ledger_name: "e2e/audit".into(),
            after_seq: 0,
            entry_kind: None,
            limit: 2,
            expected_anchor_sha256: None,
        })
        .unwrap();
    assert_eq!(p1.entries.len(), 2);
    assert!(p1.has_more);

    let p2 = cloud
        .stream_ledger(LedgerReadQuery {
            ledger_name: "e2e/audit".into(),
            after_seq: p1.next_after_seq,
            entry_kind: None,
            limit: 2,
            expected_anchor_sha256: Some(p1.entries.last().unwrap().entry_sha256.clone()),
        })
        .unwrap();
    assert_eq!(p2.entries.len(), 1);
    assert!(!p2.has_more);
    assert_eq!(p2.entries[0].seq, 3);

    // Tampered hash chain over HTTP fails closed!
    srv.set_tamper(TAMPER_LEDGER_CHAIN);
    let chain_err = cloud
        .stream_ledger(LedgerReadQuery::new("e2e/audit"))
        .unwrap_err();
    assert!(
        chain_err.contains("MEMORIA_LEDGER_CORRUPT"),
        "expected MEMORIA_LEDGER_CORRUPT, got: {chain_err}"
    );
    srv.set_tamper(TAMPER_NONE);
}

#[test]
fn live_http_dpop_chunked_archive_over_1mib_and_reassembly() {
    let srv = LoopbackMemoriaServer::start();
    let cloud = srv.cloud_backend();

    // 2.2 MiB payload (>2x MAX_NATIVE_OBJECT_BYTES -> 3 chunks, batched cleanly under 4 MiB HTTP wire budget!).
    let mut big = vec![0u8; MAX_NATIVE_OBJECT_BYTES * 2 + 150_000];
    for (i, b) in big.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(17) ^ (i >> 9)) & 0xff) as u8;
    }
    let expected_sha = sha256_hex(&big);

    let sealed = cloud
        .seal_chunked_archive(
            "e2e-arch-big-01",
            ArchiveFormat::Mmba0002,
            &big,
            4096,
            None,
            None,
            json!({ "origin": "live-http" }),
            "e2e-agent",
        )
        .unwrap();
    assert_eq!(sealed.chunk_keys.len(), 3);
    assert_eq!(sealed.archive_sha256, expected_sha);

    let (rec, reassembled) = cloud.read_reassembled_archive("e2e-arch-big-01").unwrap();
    assert_eq!(rec.archive_sha256, expected_sha);
    assert_eq!(reassembled, big);

    let listed = cloud
        .list_archives(ArchiveListQuery {
            prefix: Some("e2e-arch-".into()),
            format: Some(ArchiveFormat::Mmba0002),
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(listed.archives.len(), 1);

    // Immutability conflict over HTTP 409!
    let conflict = cloud
        .seal_chunked_archive(
            "e2e-arch-big-01",
            ArchiveFormat::Mmba0002,
            b"forged bytes",
            1,
            None,
            None,
            json!({}),
            "attacker",
        )
        .unwrap_err();
    assert!(conflict.contains("MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT"));

    // Wire chunk tamper fails closed during reassembly!
    srv.set_tamper(TAMPER_OBJECT_BYTE);
    assert!(cloud.read_reassembled_archive("e2e-arch-big-01").is_err());
    srv.set_tamper(TAMPER_NONE);
}

#[test]
fn live_http_dpop_decapod_state_machine_full_lifecycle() {
    let srv = LoopbackMemoriaServer::start();
    let sm = DecapodStateMachine::new(srv.cloud_backend(), "agent-e2e")
        .with_repository_scope(TEST_SCOPE);

    // Todos & Frontier DAG over real HTTP/DPoP.
    sm.todo_add(TodoAddInput {
        id: "t-core".into(),
        title: "Ship Dactyl cloud bridge".into(),
        description: "End-to-end HTTP/DPoP".into(),
        priority: 1,
        depends_on: vec![],
        tags: vec!["cloud".into()],
        owner: Some("agent-e2e".into()),
        now_unix: 2000,
    })
    .unwrap();
    sm.todo_add(TodoAddInput {
        id: "t-next".into(),
        title: "Wire governor".into(),
        description: String::new(),
        priority: 2,
        depends_on: vec!["t-core".into()],
        tags: vec!["cloud".into()],
        owner: None,
        now_unix: 2001,
    })
    .unwrap();
    assert_eq!(
        sm.todo_list(&TodoFilter {
            ready_only: true,
            ..Default::default()
        })
        .unwrap()
        .len(),
        1
    );

    // Exclusive lease fencing + atomic todo completion.
    let lease = sm.lease_claim("t-core", "agent-e2e", 600, 2010).unwrap();
    assert_eq!(lease.lease_generation, 1);
    assert!(sm.lease_claim("t-core", "agent-rival", 600, 2020).is_err());
    sm.todo_update(
        "t-core",
        TodoUpdateInput {
            status: Some(TodoStatus::InProgress),
            now_unix: 2030,
            ..Default::default()
        },
        Some(("agent-e2e", 1)),
    )
    .unwrap();
    let done = sm
        .todo_done("t-core", "agent-e2e", 1, Some("proof:e2e".into()), 2040)
        .unwrap();
    assert_eq!(done.status, TodoStatus::Done);
    assert!(sm.lease_get("t-core").unwrap().is_none());

    // Resource lock, Policy Grants CAS, Presence.
    let lk = sm
        .lock_acquire("src/config.rs", "agent-e2e", Some("t-next".into()), 300, 2050)
        .unwrap();
    assert_eq!(lk.fencing_token, 1);
    sm.lock_release("src/config.rs", "agent-e2e", 1, 2060)
        .unwrap();

    let mut grants = BTreeMap::new();
    grants.insert("cloud_publish".into(), json!({"enabled": true}));
    let p_ref = sm
        .policy_put_cas(
            PolicyGrantDoc {
                grants,
                updated_at_unix: 2070,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(p_ref.generation, 1);

    sm.presence_heartbeat(AgentPresence {
        agent_id: "agent-e2e".into(),
        status: "running".into(),
        active_task_id: Some("t-next".into()),
        heartbeat_at_unix: 2080,
        metadata: json!({}),
    })
    .unwrap();
    assert_eq!(sm.presence_list().unwrap().len(), 1);

    // Dual-plane Knowledge + >240B OverflowBlob + Redaction Anti-Resurrection over HTTP/DPoP!
    let mut meta = Metadata::default();
    meta.set(NodeKind::Decision);
    let long_body = format!("glacier cloud knowledge {}", "payload ".repeat(50));
    let cap = sm
        .knowledge_put(KnowledgePutRequest {
            writer_id: "agent-e2e".into(),
            record_id: None,
            plane: DatagramPlane::AdvisoryMemory,
            sensitivity: Sensitivity::Internal,
            metadata: meta,
            payload: long_body.clone(),
            overflow_bytes: None,
            provenance: "e2e:http".into(),
            time_unix: 2090,
            source_id: 1,
            labels: vec![1],
            bitemporal: None,
            hints: RecordIndexHints::default(),
        })
        .unwrap();
    let hits = sm
        .knowledge_query(&KnowledgeQueryRequest {
            required_plane: Some(DatagramPlane::AdvisoryMemory),
            words: vec!["glacier".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    let full = sm.knowledge_get(cap.record_id, true).unwrap().unwrap();
    assert_eq!(full.overflow_bytes.unwrap(), long_body.as_bytes());
    sm.knowledge_redact("agent-e2e", cap.record_id, "cleanup", 2100)
        .unwrap();
    assert!(sm
        .knowledge_query(&KnowledgeQueryRequest {
            required_plane: Some(DatagramPlane::AdvisoryMemory),
            words: vec!["glacier".into()],
            ..Default::default()
        })
        .unwrap()
        .is_empty());

    // State archive + unbroken audit ledger chain over HTTP/DPoP!
    let snap = sm.seal_state_archive("e2e-state-snap-1", 2110).unwrap();
    assert_eq!(snap.format, ArchiveFormat::SnapshotV1);
    let (_, snap_val) = sm.read_state_archive("e2e-state-snap-1").unwrap();
    assert_eq!(snap_val["frontier"]["todos"]["t-core"]["status"], "done");
    let audit = sm.audit_stream(0, 100, None).unwrap();
    assert!(audit.entries.len() >= 6);
    assert!(!audit.has_more);
}

#[test]
fn live_http_dpop_memoria_ops_typed_reconcile_and_custody_provider() {
    // Verify `memoria::data_handler` re-exports dactyl-db 0.30.0 cleanly.
    assert_eq!(
        MEMORIA_OBJECT_STORE_CONTRACT_VERSION,
        "memoria.object-store.v1"
    );

    let srv = LoopbackMemoriaServer::start();
    let cloud = srv.cloud_backend();

    // 1. High-level `ops::*_via_backend` over live TCP HTTP/DPoP!
    let cap = remember_via_backend(
        &cloud,
        &RememberRequest {
            text: "End-to-end live DPoP note persisted through Dactyl 0.30.0".into(),
            title: Some("Dactyl".into()),
            source: Some("e2e:agent".into()),
            url: None,
            labels: vec!["cloud".into()],
            time: Some(1_798_200_100),
            classification: None,
            importance: Some(3),
            confidence: Some(3),
            durability: Some(3),
            sensitivity: Some(1),
            sync: None,
            branch: Some("writer-e2e".into()),
            supersedes: None,
            supersedes_reason: None,
            asserted_by: None,
            source_revision: None,
            links: Vec::new(),
            preview: false,
            approval: None,
            expected: None,
            no_pr: true,
            destination: None,
            expected_store_id: None,
            audience: None,
            store_kind: None,
        },
    )
    .unwrap();
    let rec_id = cap["record_id"].as_str().unwrap().to_owned();

    let st = status_via_backend(&cloud).unwrap();
    assert_eq!(st["nodes"], 1);
    assert_eq!(st["backend"], "cloud_object_store");
    assert_eq!(st["requires_git_gates"], false);

    let recalled = recall_via_backend(
        &cloud,
        &RecallRequest {
            query: "dactyl".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        },
    )
    .unwrap();
    assert_eq!(recalled["matches"].as_array().unwrap().len(), 1);
    assert_eq!(recalled["matches"][0]["record_id"], rec_id);

    let got = get_via_backend(&cloud, &rec_id).unwrap();
    assert_eq!(got["found"], true);
    let prov = provenance_via_backend(&cloud, &rec_id).unwrap();
    assert_eq!(prov["provenance"], "e2e:agent");

    let rev = revise_via_backend(
        &cloud,
        &ReviseRequest {
            expected: None,
            target_id: None,
            query: Some(rec_id.clone()),
            new_text: "Revised live DPoP note through Dactyl 0.30.0".into(),
            reason: Some("updated".into()),
            source: None,
            labels: Vec::new(),
            classification: None,
            sync: None,
            no_pr: true,
            revision: None,
            destination: None,
            expected_store_id: None,
            audience: None,
            store_kind: None,
        },
    )
    .unwrap();
    assert_eq!(rev["supersedes_record_id"], rec_id);
    assert_eq!(
        query_via_backend(&cloud, Some("revised"), None, Some(5)).unwrap()["nodes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. Typed `DactylCloudTransport::{commit_typed, read_typed, reconcile_commit}`!
    let transport = srv.transport();
    let mut commit_req = MemoriaCommitRequest::new(TEST_SCOPE, "typed-commit-e2e-1");
    commit_req.actor = Some("e2e-agent".into());
    commit_req.objects.push(
        MemoriaObject::from_bytes(
            "typed/reconcile.bin",
            MemoriaObjectKind::Raw,
            b"reconcile-payload",
        )
        .unwrap(),
    );
    let (commit_resp, _meta) = transport.commit_typed(&commit_req, None).unwrap();
    assert_eq!(commit_resp.objects_written, 1);

    let mut read_req = MemoriaReadRequest::new(TEST_SCOPE);
    read_req.object_keys.push("typed/reconcile.bin".into());
    let (read_resp, _meta) = transport.read_typed(&read_req).unwrap();
    assert_eq!(read_resp.objects.len(), 1);
    assert_eq!(
        read_resp.objects[0].decode_verified_bytes().unwrap(),
        b"reconcile-payload"
    );

    let (reconciled, _meta) = transport.reconcile_commit(&commit_req).unwrap();
    assert!(
        matches!(reconciled, MemoriaCommitReconciliation::Committed(_)),
        "expected Committed reconciliation, got: {reconciled:?}"
    );

    // 3. `DeviceKeySessionProvider` custody discovery + expiry rejection + fail-closed zero-fallback!
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("memoria-custody-e2e-{}-{seq}", std::process::id()));
    let repo_dir = base.join("repo");
    let data_dir = base.join("xdg/decapod");
    fs::create_dir_all(&repo_dir).unwrap();
    let custody = CloudCustodyPaths::discover_in(
        &data_dir,
        &srv.origin,
        TEST_SCOPE,
        &repo_dir,
        None,
    )
    .unwrap();
    fs::create_dir_all(&custody.session_dir).unwrap();
    fs::write(
        &custody.session_state_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "state": {
                "phase": "ready",
                "session": {
                    "access_token": "tok_live_custody",
                    "expires_at": 2_000_000_000i64
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let resolved_live = DeviceKeySessionProvider::load_from_custody_paths(&custody, 1_700_000_000)
        .unwrap();
    assert_eq!(
        resolved_live,
        Some(("tok_live_custody".to_owned(), "custody:repo_session"))
    );

    // Expired token is rejected cleanly!
    let resolved_expired =
        DeviceKeySessionProvider::load_from_custody_paths(&custody, 2_500_000_000).unwrap();
    assert!(resolved_expired.is_none());

    // Fail-closed `from_env_or_custody` with no credentials returns CLOUD_AUTH_REQUIRED!
    let empty_routing = ResolvedBackendRouting {
        mode: DecapodBackendMode::CloudObjectStore,
        configured_backend: Some("cloud".into()),
        config_path: None,
        repo_root: repo_dir,
        sidecar_path: None,
        cloud_origin: Some(srv.origin.clone()),
        cloud_repository: Some(TEST_SCOPE.into()),
    };
    let err = DactylCloudTransport::from_env_or_custody(&empty_routing, None).unwrap_err();
    assert!(
        err.contains("CLOUD_AUTH_REQUIRED") || err.contains("CLOUD_TRANSPORT_UNAVAILABLE"),
        "expected fail-closed cloud error, got: {err}"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn live_http_dpop_git_object_store_push_clone_semantic_3way_sync_and_tamper_refusal() {
    use memoria::{
        git_object_store::{
            clone_from_cloud, git_object_key, list_remote_git_refs, push_git_refs,
            verify_remote_git_store, GitCloudCloneOptions, GitCloudPushOptions,
        },
        git_transport::{git_in_dir, resolve_ref_opt},
        sync::sync_git_with_cloud,
    };
    use std::process::Command;

    let srv = LoopbackMemoriaServer::start();
    let cloud = srv.cloud_backend();

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "memoria-dpop-git-cloud-{}-{seq}",
        std::process::id()
    ));
    let dev_a = base.join("device-a");
    let dev_b = base.join("device-b");
    fs::create_dir_all(&dev_a).unwrap();

    let bin = env!("CARGO_BIN_EXE_memoria");
    let run_mem = |dir: &std::path::Path, args: &[&str], stdin_json: Option<&str>| {
        let mut cmd = Command::new(bin);
        cmd.current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Memoria E2E")
            .env("GIT_AUTHOR_EMAIL", "e2e@memoria.invalid")
            .env("GIT_COMMITTER_NAME", "Memoria E2E")
            .env("GIT_COMMITTER_EMAIL", "e2e@memoria.invalid");
        if stdin_json.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        }
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(body) = stdin_json {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "memoria {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let make_note = |text: &str, label: &str| {
        json!({
            "text": text,
            "source": "agent",
            "labels": [label],
            "classification": {
                "schema_version": 2,
                "fields": {
                    "importance": "essential", "priority": "p1",
                    "relation_weight": "foundational", "relation_depth": "self_only",
                    "source_value": "significant", "confidence": "verified",
                    "durability": "enduring", "sensitivity": "internal",
                    "node_kind": "decision", "source_kind": "system",
                    "knowledge_kind": "conceptual", "temporal_kind": "current",
                    "derivation_kind": "original", "maintenance_state": "unknown"
                }
            }
        })
        .to_string()
    };

    // 1. Device A initializes a real local Memoria Git store, saves Note 1, and pushes over live DPoP HTTP!
    run_mem(&dev_a, &["init", dev_a.to_str().unwrap(), "--local-only"], None);
    for args in [
        ["config", "user.name", "Device A"],
        ["config", "user.email", "a@memoria.invalid"],
    ] {
        git_in_dir(&dev_a, &args, &[]).unwrap();
    }
    run_mem(
        &dev_a,
        &["remember"],
        Some(&make_note("Initial cloud architecture note from Device A.", "device:a")),
    );
    let head_a1 = resolve_ref_opt(&dev_a, "refs/heads/main").unwrap().unwrap();

    let push1 = push_git_refs(
        &dev_a,
        &cloud,
        &GitCloudPushOptions::for_current_branch("device-a"),
    )
    .unwrap();
    assert_eq!(push1.refs[0].status, "created");
    assert_eq!(push1.refs[0].generation, 1);
    assert!(push1.objects_uploaded >= 3);

    // Verify remote Git object store over live DPoP HTTP!
    let verified = verify_remote_git_store(&cloud).unwrap();
    assert_eq!(verified.status, "verified");
    assert!(verified.commits_verified >= 1);

    // 2. Device B hydrates directly from the DPoP cloud object store into an empty directory!
    let cloned = clone_from_cloud(&cloud, &dev_b, &GitCloudCloneOptions::default()).unwrap();
    assert!(cloned.fsck_verified);
    assert_eq!(cloned.head_oid.as_deref(), Some(head_a1.as_str()));
    for args in [
        ["config", "user.name", "Device B"],
        ["config", "user.email", "b@memoria.invalid"],
    ] {
        git_in_dir(&dev_b, &args, &[]).unwrap();
    }
    let recall_b1 = run_mem(&dev_b, &["recall", "architecture"], None);
    assert!(
        recall_b1.contains("Initial cloud architecture note from Device A."),
        "Device B must recall Device A's note from hydrated Git store: {recall_b1}"
    );

    // 3. Concurrent divergence: Device A saves Note A locally, Device B saves Note B & pushes first!
    run_mem(
        &dev_a,
        &["remember"],
        Some(&make_note("Concurrent offline discovery from Device A.", "branch:a")),
    );
    run_mem(
        &dev_b,
        &["remember"],
        Some(&make_note("Concurrent online milestone from Device B.", "branch:b")),
    );
    let push_b = push_git_refs(
        &dev_b,
        &cloud,
        &GitCloudPushOptions::for_current_branch("device-b"),
    )
    .unwrap();
    assert_eq!(push_b.refs[0].status, "fast_forward");
    assert_eq!(push_b.refs[0].generation, 2);

    // 4. Device A runs `sync_git_with_cloud` over live DPoP HTTP -> automatic semantic 3-way merge + CAS push!
    let sync_a = sync_git_with_cloud(&dev_a, &cloud, "cloud", Some("main"), true, "device-a")
        .unwrap();
    assert_eq!(sync_a["sync_state"], "reconciled_and_pushed");
    let merged_sha = sync_a["commit"].as_str().unwrap().to_owned();
    assert!(sync_a["merged_revision"].as_str().is_some());

    // 5. Device B syncs -> fast-forwards cleanly to merged_sha and sees BOTH Device A & Device B notes!
    let sync_b = sync_git_with_cloud(&dev_b, &cloud, "cloud", Some("main"), true, "device-b")
        .unwrap();
    assert_eq!(sync_b["sync_state"], "fast_forwarded_local");
    assert_eq!(sync_b["commit"], merged_sha);

    let recall_both = run_mem(&dev_b, &["recall", "Concurrent"], None);
    assert!(
        recall_both.contains("Concurrent offline discovery from Device A.")
            && recall_both.contains("Concurrent online milestone from Device B."),
        "both concurrent notes must survive semantic 3-way cloud Git sync: {recall_both}"
    );

    // 6. Remote ref advanced monotonically to generation 3; DPoP headers verified on every request!
    let final_refs = list_remote_git_refs(&cloud).unwrap();
    assert_eq!(final_refs.refs[0].target_oid, merged_sha);
    assert_eq!(final_refs.refs[0].generation, 3);
    assert!(srv.verified_dpop_proofs.load(Ordering::SeqCst) >= 8);

    // 7. Live DPoP tamper refusal: corrupt merged_sha commit object on server (even with valid transport SHA-256)
    //    -> verify_remote_git_store fails closed with GIT_OBJECT_OID_MISMATCH!
    let merged_key = git_object_key(&merged_sha).unwrap();
    let mut bad_bytes = cloud.get_object(&merged_key).unwrap().unwrap().bytes;
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0x01;
    cloud
        .put_object(
            BinaryObjectRecord::new(merged_key, StoredObjectKind::Raw, bad_bytes).unwrap(),
            "adversary",
        )
        .unwrap();
    let tamper_err = verify_remote_git_store(&cloud).unwrap_err();
    assert!(
        tamper_err.contains("GIT_OBJECT_OID_MISMATCH"),
        "expected OID mismatch on live DPoP tamper, got: {tamper_err}"
    );

    let _ = fs::remove_dir_all(&base);
}
