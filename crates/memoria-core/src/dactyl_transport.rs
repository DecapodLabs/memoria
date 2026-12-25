//! Live Dactyl `<data handler>` cloud transport adapter (`dactyl-db` -> `CloudRpcTransport`).
//!
//! Bridges `memoria-core`'s S3-style `CloudObjectStoreBackend` onto `dactyl_db::CloudConnector`'s
//! authenticated, DPoP / `decapod_req` v1 integrity-protected `memoria.object-store.v1`
//! RPC surface (`memoria_commit`, `memoria_read`, `memoria_reconcile_commit`).
//!
//! Invariants:
//! - `#![forbid(unsafe_code)]`
//! - Zero silent fallback to local Git or SQLite on any auth, transport, or integrity error
//! - Redacted `Debug` (never logs bearer tokens or raw payload bytes)
//! - Fail-closed SHA-256 and hash-chain verification enforced in both `dactyl-db` and `memoria-core`

use crate::{
    codec::sha256_hex,
    config_routing::{
        detect_container_signer_socket, CloudCustodyPaths, ResolvedBackendRouting,
        DEFAULT_CLOUD_ORIGIN,
    },
    storage_backend::{
        ArchiveFormat, CloudRpcTransport, MEMORIA_LEDGER_GENESIS_SHA256,
        MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
    },
};
use dactyl_db::{
    AdapterErrorKind, CloudConnector, CloudResponseMetadata, DactylError, MemoriaArchiveFormat,
    MemoriaArchiveListQuery, MemoriaArchiveRecord, MemoriaArchiveSealRequest,
    MemoriaCommitDisposition, MemoriaCommitReconciliation, MemoriaCommitRequest,
    MemoriaCommitResponse, MemoriaEdgeQuery, MemoriaEdgeRecord, MemoriaLedgerAppendRequest,
    MemoriaLedgerEntry, MemoriaLedgerReadQuery, MemoriaObject, MemoriaObjectKind,
    MemoriaObjectListQuery, MemoriaReadRequest, MemoriaReadResponse, MemoriaRecordIndexRow,
    MemoriaRecordQuery, MemoriaRefCasOp, MemoriaTransportConfig, OperationAttempt,
    RequestProofSigner, ResourceBudget, SupabaseRpcConfig, MAX_MEMORIA_LIST_LIMIT,
};
use serde_json::{json, Value};
use std::{
    fmt, fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, String>;

const MAX_CUSTODY_SESSION_BYTES: u64 = 64 * 1024;

// ============================================================================
// Shared Machine-Local Cloud Session Custody Reader
// ============================================================================

/// Resolved cloud session parameters discovered from environment or machine-local custody.
/// Access tokens are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedCloudSession {
    pub origin: String,
    pub repository_scope: String,
    pub access_token: String,
    pub publishable_key: Option<String>,
    pub container_signer_socket: Option<PathBuf>,
    pub use_device_gateway: bool,
    pub source: &'static str,
}

impl fmt::Debug for ResolvedCloudSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedCloudSession")
            .field("origin", &self.origin)
            .field("repository_scope", &self.repository_scope)
            .field("access_token", &"[REDACTED]")
            .field("has_publishable_key", &self.publishable_key.is_some())
            .field("container_signer_socket", &self.container_signer_socket)
            .field("use_device_gateway", &self.use_device_gateway)
            .field("source", &self.source)
            .finish()
    }
}

/// Discovers authenticated Cloud sessions from environment variables or Decapod's shared
/// machine-local custody paths (`<XDG_DATA_HOME|~/.local/share>/decapod/cloud-sessions/`).
pub struct DeviceKeySessionProvider;

impl DeviceKeySessionProvider {
    /// Resolve an authenticated cloud session for `routing`, failing closed with
    /// `CLOUD_AUTH_REQUIRED:` when no valid session/token exists.
    pub fn resolve(routing: &ResolvedBackendRouting) -> Result<ResolvedCloudSession> {
        let origin = env_non_empty("MEMORIA_CLOUD_ORIGIN")
            .or_else(|| env_non_empty("DECAPOD_CLOUD_ORIGIN"))
            .or_else(|| routing.cloud_origin.clone())
            .unwrap_or_else(|| DEFAULT_CLOUD_ORIGIN.to_owned());

        let repository_scope = env_non_empty("MEMORIA_CLOUD_REPOSITORY")
            .or_else(|| env_non_empty("DECAPOD_CLOUD_REPOSITORY"))
            .or_else(|| routing.cloud_repository.clone())
            .or_else(|| {
                routing
                    .repo_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "default".to_owned());

        let publishable_key = env_non_empty("MEMORIA_CLOUD_PUBLISHABLE_KEY")
            .or_else(|| env_non_empty("DECAPOD_CLOUD_PUBLISHABLE_KEY"));
        let container_signer_socket = detect_container_signer_socket();
        let use_device_gateway = !matches!(
            std::env::var("MEMORIA_CLOUD_DIRECT_RPC").as_deref(),
            Ok("1" | "true" | "TRUE")
        );

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        if let Some(token) = env_non_empty("MEMORIA_CLOUD_TOKEN") {
            return Ok(ResolvedCloudSession {
                origin,
                repository_scope,
                access_token: token,
                publishable_key,
                container_signer_socket,
                use_device_gateway,
                source: "env:MEMORIA_CLOUD_TOKEN",
            });
        }
        if let Some(token) = env_non_empty("DECAPOD_CLOUD_ACCESS_TOKEN") {
            return Ok(ResolvedCloudSession {
                origin,
                repository_scope,
                access_token: token,
                publishable_key,
                container_signer_socket,
                use_device_gateway,
                source: "env:DECAPOD_CLOUD_ACCESS_TOKEN",
            });
        }

        if let Ok(paths) = CloudCustodyPaths::discover(&origin, &repository_scope, &routing.repo_root)
        {
            if let Some((token, source)) = Self::load_from_custody_paths(&paths, now_unix)? {
                return Ok(ResolvedCloudSession {
                    origin,
                    repository_scope,
                    access_token: token,
                    publishable_key,
                    container_signer_socket: paths.container_signer_socket,
                    use_device_gateway,
                    source,
                });
            }
        }

        let backend_label = routing.configured_backend.as_deref().unwrap_or("cloud");
        if container_signer_socket.is_some() {
            return Err(format!(
                "CLOUD_TRANSPORT_UNAVAILABLE: [repo].backend = \"{backend_label}\" detected container signer socket without an active cloud access token/relay binding (origin={origin}, scope={repository_scope}); refusing silent fallback to local Git/filesystem"
            ));
        }
        Err(format!(
            "CLOUD_AUTH_REQUIRED: [repo].backend = \"{backend_label}\" requires an authenticated cloud session or token (origin={origin}, scope={repository_scope}); refusing silent fallback to local Git/filesystem"
        ))
    }

    /// Inspect Decapod's shared machine-local `state.json` and `origin-.../session.json`
    /// custody files for an unexpired access token.
    pub fn load_from_custody_paths(
        paths: &CloudCustodyPaths,
        now_unix: i64,
    ) -> Result<Option<(String, &'static str)>> {
        if let Some(tok) = read_repo_session_token(&paths.session_state_path, now_unix)? {
            return Ok(Some((tok, "custody:repo_session")));
        }
        if let Some(tok) = read_origin_session_token(&paths.origin_session_path, now_unix)? {
            return Ok(Some((tok, "custody:origin_session")));
        }
        Ok(None)
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_bounded_json(path: &std::path::Path) -> Result<Option<Value>> {
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("CLOUD_AUTH_REQUIRED: cannot read {}: {e}", path.display())),
    };
    if meta.len() > MAX_CUSTODY_SESSION_BYTES {
        return Err(format!(
            "CLOUD_AUTH_REQUIRED: custody session file {} exceeds size limit",
            path.display()
        ));
    }
    let raw = fs::read(path)
        .map_err(|e| format!("CLOUD_AUTH_REQUIRED: cannot read {}: {e}", path.display()))?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(v) => Ok(Some(v)),
        Err(_) => Ok(None),
    }
}

fn read_repo_session_token(path: &std::path::Path, now_unix: i64) -> Result<Option<String>> {
    let Some(doc) = read_bounded_json(path)? else {
        return Ok(None);
    };
    let Some(session) = doc.pointer("/state/session") else {
        return Ok(None);
    };
    extract_unexpired_token(session, now_unix)
}

fn read_origin_session_token(path: &std::path::Path, now_unix: i64) -> Result<Option<String>> {
    let Some(doc) = read_bounded_json(path)? else {
        return Ok(None);
    };
    let Some(session) = doc.get("session") else {
        return Ok(None);
    };
    extract_unexpired_token(session, now_unix)
}

fn extract_unexpired_token(session: &Value, now_unix: i64) -> Result<Option<String>> {
    let Some(token) = session
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if let Some(exp) = session.get("expires_at").and_then(Value::as_i64) {
        if exp <= now_unix {
            return Ok(None);
        }
    }
    Ok(Some(token.to_owned()))
}

// ============================================================================
// DactylCloudTransport
// ============================================================================

/// Live `CloudRpcTransport` backed by `dactyl_db::CloudConnector` (`memoria.object-store.v1`).
pub struct DactylCloudTransport {
    connector: CloudConnector,
    config: MemoriaTransportConfig,
    repository_scope: String,
    bearer_token: Option<String>,
    dpop_nonce: Option<String>,
    budget: ResourceBudget,
    attempt_seq: AtomicU64,
}

impl fmt::Debug for DactylCloudTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DactylCloudTransport")
            .field("config", &self.config)
            .field("repository_scope", &self.repository_scope)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_dpop_nonce", &self.dpop_nonce.is_some())
            .field("uses_device_gateway", &self.connector.uses_device_gateway())
            .finish()
    }
}

impl DactylCloudTransport {
    /// Wrap an already-configured `dactyl_db::CloudConnector`.
    pub fn new(connector: CloudConnector, repository_scope: impl Into<String>) -> Result<Self> {
        let repository_scope = repository_scope.into();
        if repository_scope.trim().is_empty() {
            return Err("DactylCloudTransport requires a non-empty repository_scope".into());
        }
        Ok(Self {
            connector,
            config: MemoriaTransportConfig::default(),
            repository_scope,
            bearer_token: None,
            dpop_nonce: None,
            budget: ResourceBudget::v1(),
            attempt_seq: AtomicU64::new(1),
        })
    }

    /// Build a strict DPoP/request-proof-enforced transport targeting an explicit origin and
    /// publishable key (ideal for staging, private gateways, and loopback HTTP qualification).
    pub fn from_origin_and_key(
        origin: &str,
        publishable_key: &str,
        repository_scope: impl Into<String>,
        use_device_gateway: bool,
        proof_signer: Option<Arc<dyn RequestProofSigner>>,
    ) -> Result<Self> {
        let mut rpc_cfg =
            SupabaseRpcConfig::v1(origin, publishable_key).with_strict_request_proof();
        if use_device_gateway {
            rpc_cfg = rpc_cfg.with_device_gateway();
        }
        let mut connector = CloudConnector::with_config(rpc_cfg)
            .map_err(|e| format!("CLOUD_TRANSPORT_UNAVAILABLE: {e}"))?;
        if let Some(signer) = proof_signer {
            connector = connector.with_proof_signer(signer);
        }
        Self::new(connector, repository_scope)
    }

    /// Construct a live transport from environment overrides or Decapod's shared machine-local
    /// cloud custody files. Fails closed with `CLOUD_AUTH_REQUIRED` / `CLOUD_TRANSPORT_UNAVAILABLE`
    /// and NEVER silently falls back to local Git or SQLite.
    pub fn from_env_or_custody(
        routing: &ResolvedBackendRouting,
        proof_signer: Option<Arc<dyn RequestProofSigner>>,
    ) -> Result<Self> {
        let session = DeviceKeySessionProvider::resolve(routing)?;
        let mut connector = if let Some(ref pub_key) = session.publishable_key {
            let mut rpc_cfg =
                SupabaseRpcConfig::v1(&session.origin, pub_key).with_strict_request_proof();
            if session.use_device_gateway {
                rpc_cfg = rpc_cfg.with_device_gateway();
            }
            CloudConnector::with_config(rpc_cfg)
                .map_err(|e| format!("CLOUD_TRANSPORT_UNAVAILABLE: {e}"))?
        } else {
            let discovered = CloudConnector::discover(&session.origin)
                .map_err(|e| format!("CLOUD_TRANSPORT_UNAVAILABLE: {e}"))?
                .with_strict_request_proof();
            if session.use_device_gateway {
                discovered.with_device_gateway()
            } else {
                discovered
            }
        };
        if let Some(signer) = proof_signer {
            connector = connector.with_proof_signer(signer);
        }
        let transport =
            Self::new(connector, &session.repository_scope)?.with_bearer_token(session.access_token);
        Ok(transport)
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn with_dpop_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.dpop_nonce = Some(nonce.into());
        self
    }

    pub fn with_transport_config(mut self, config: MemoriaTransportConfig) -> Result<Self> {
        config
            .validate()
            .map_err(|e| format!("invalid MemoriaTransportConfig: {e}"))?;
        self.config = config;
        Ok(self)
    }

    pub fn with_budget(mut self, budget: ResourceBudget) -> Self {
        self.budget = budget;
        self
    }

    pub fn connector(&self) -> &CloudConnector {
        &self.connector
    }

    pub fn repository_scope(&self) -> &str {
        &self.repository_scope
    }

    pub fn transport_config(&self) -> &MemoriaTransportConfig {
        &self.config
    }

    /// Execute a typed `MemoriaCommitRequest`, returning the full `MemoriaCommitDisposition`
    /// plus server response metadata.
    pub fn commit_disposition_typed(
        &self,
        req: &MemoriaCommitRequest,
        attempt: Option<&OperationAttempt>,
    ) -> Result<(MemoriaCommitDisposition, CloudResponseMetadata)> {
        let resolved_attempt = match attempt {
            Some(a) => a.clone(),
            None => OperationAttempt::new(&req.idempotency_key)
                .map_err(|e| format!("invalid commit idempotency_key: {e}"))?,
        };
        let mut metadata = CloudResponseMetadata::default();
        let disposition = self
            .connector
            .memoria_commit(
                &self.config.write_rpc,
                req,
                self.bearer_token.as_deref(),
                self.dpop_nonce.as_deref(),
                &resolved_attempt,
                self.budget,
                &mut metadata,
            )
            .map_err(map_dactyl_error)?;
        Ok((disposition, metadata))
    }

    /// Execute a typed `MemoriaCommitRequest`, requiring `Committed` or `DuplicateIdempotent`
    /// and failing closed on conflicts, denials, unavailability, or uncertain outcomes.
    pub fn commit_typed(
        &self,
        req: &MemoriaCommitRequest,
        attempt: Option<&OperationAttempt>,
    ) -> Result<(MemoriaCommitResponse, CloudResponseMetadata)> {
        let (disp, metadata) = self.commit_disposition_typed(req, attempt)?;
        match disp {
            MemoriaCommitDisposition::Committed(resp)
            | MemoriaCommitDisposition::DuplicateIdempotent(resp) => Ok((resp, metadata)),
            MemoriaCommitDisposition::Conflict { code, detail, .. } => {
                Err(format!("MEMORIA_CLOUD_CONFLICT ({code}): {detail}"))
            }
            MemoriaCommitDisposition::Denied { code, detail, .. } => {
                Err(classify_denied_error(&code, &detail))
            }
            MemoriaCommitDisposition::Retryable { code, detail, .. }
            | MemoriaCommitDisposition::Unavailable { code, detail, .. } => {
                Err(format!("CLOUD_TRANSPORT_UNAVAILABLE ({code}): {detail}"))
            }
            MemoriaCommitDisposition::Unknown { code, detail, .. } => {
                Err(format!("MEMORIA_CLOUD_OUTCOME_UNKNOWN ({code}): {detail}"))
            }
        }
    }

    /// Execute a typed strictly read-only `MemoriaReadRequest` with fail-closed SHA-256 and
    /// hash-chain verification inside `dactyl-db`.
    pub fn read_typed(
        &self,
        req: &MemoriaReadRequest,
    ) -> Result<(MemoriaReadResponse, CloudResponseMetadata)> {
        let mut metadata = CloudResponseMetadata::default();
        let resp = self
            .connector
            .memoria_read(
                &self.config.read_rpc,
                req,
                self.bearer_token.as_deref(),
                self.dpop_nonce.as_deref(),
                self.budget,
                &mut metadata,
            )
            .map_err(map_dactyl_error)?;
        Ok((resp, metadata))
    }

    /// Reconcile an uncertain commit attempt via strictly read-only server readback without
    /// replaying the mutation.
    pub fn reconcile_commit(
        &self,
        req: &MemoriaCommitRequest,
    ) -> Result<(MemoriaCommitReconciliation, CloudResponseMetadata)> {
        let mut metadata = CloudResponseMetadata::default();
        let rec = self
            .connector
            .memoria_reconcile_commit(
                &self.config.read_rpc,
                req,
                self.bearer_token.as_deref(),
                self.dpop_nonce.as_deref(),
                self.budget,
                &mut metadata,
            )
            .map_err(map_dactyl_error)?;
        Ok((rec, metadata))
    }

    fn next_attempt_key(&self, payload: &Value) -> String {
        let seq = self.attempt_seq.fetch_add(1, Ordering::Relaxed);
        let bytes = serde_json::to_vec(payload).unwrap_or_default();
        let digest = sha256_hex(&bytes);
        format!("memoria-{seq:08}-{}", &digest[..24])
    }
}

impl CloudRpcTransport for DactylCloudTransport {
    fn call_memoria_write(&self, payload: &Value) -> Result<Value> {
        let idempotency_key = payload
            .get("idempotency_key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| self.next_attempt_key(payload));
        let scope = payload
            .get("repository_scope")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.repository_scope)
            .to_owned();

        let typed_req = wire_json_to_dactyl_commit(payload, &scope, &idempotency_key)?;
        let attempt = OperationAttempt::new(&idempotency_key)
            .map_err(|e| format!("invalid commit attempt key: {e}"))?;
        let (disposition, _meta) = self.commit_disposition_typed(&typed_req, Some(&attempt))?;

        match disposition {
            MemoriaCommitDisposition::Committed(resp)
            | MemoriaCommitDisposition::DuplicateIdempotent(resp) => {
                Ok(dactyl_commit_response_to_wire_json(&resp))
            }
            MemoriaCommitDisposition::Conflict { code, detail, .. } => {
                let mut err_obj = json!({
                    "ok": false,
                    "detail": detail,
                });
                match code.as_str() {
                    "ref_cas_conflict" => {
                        err_obj["cas_conflict"] = json!(true);
                    }
                    "ledger_idempotency_conflict" => {
                        err_obj["ledger_idempotency_conflict"] = json!(true);
                    }
                    "object_already_exists" | "object_exists_conflict" | "object_exists" => {
                        err_obj["object_exists"] = json!(true);
                    }
                    "archive_immutable_conflict" | "archive_conflict" => {
                        err_obj["archive_conflict"] = json!(true);
                    }
                    "idempotency_conflict" | "commit_idempotency_conflict" => {
                        err_obj["commit_idempotency_conflict"] = json!(true);
                    }
                    _ => {
                        if detail.contains("ledger_idempotency_conflict") {
                            err_obj["ledger_idempotency_conflict"] = json!(true);
                        } else if detail.contains("MEMORIA_OBJECT_EXISTS") {
                            err_obj["object_exists"] = json!(true);
                        } else if detail.contains("MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT") {
                            err_obj["archive_conflict"] = json!(true);
                        } else if detail.contains("MEMORIA_CAS_CONFLICT") {
                            err_obj["cas_conflict"] = json!(true);
                        }
                    }
                }
                Ok(err_obj)
            }
            MemoriaCommitDisposition::Denied { code, detail, .. } => {
                Err(classify_denied_error(&code, &detail))
            }
            MemoriaCommitDisposition::Retryable { code, detail, .. }
            | MemoriaCommitDisposition::Unavailable { code, detail, .. } => {
                Err(format!("CLOUD_TRANSPORT_UNAVAILABLE ({code}): {detail}"))
            }
            MemoriaCommitDisposition::Unknown { code, detail, .. } => {
                Err(format!("MEMORIA_CLOUD_OUTCOME_UNKNOWN ({code}): {detail}"))
            }
        }
    }

    fn call_memoria_read(&self, payload: &Value) -> Result<Value> {
        let entry_kind_filter = payload
            .pointer("/ledger_read/entry_kind")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let typed_req = wire_json_to_dactyl_read(payload, &self.repository_scope)?;
        let (resp, _meta) = self.read_typed(&typed_req)?;
        Ok(dactyl_read_response_to_wire_json(
            &resp,
            entry_kind_filter.as_deref(),
        ))
    }
}

// ============================================================================
// Wire Conversion Helpers (memoria-core <-> dactyl-db)
// ============================================================================

fn map_dactyl_error(err: DactylError) -> String {
    match err.adapter_code() {
        Some("content_digest_mismatch") => format!("MEMORIA_OBJECT_CORRUPT: {err}"),
        Some("ledger_chain_mismatch") => format!("MEMORIA_LEDGER_CORRUPT: {err}"),
        Some("device_proof_required") => {
            format!("CLOUD_AUTH_REQUIRED: device DPoP proof signer required: {err}")
        }
        Some(code) => match err.adapter_kind() {
            Some(AdapterErrorKind::Authentication | AdapterErrorKind::Authorization) => {
                format!("CLOUD_AUTH_REQUIRED ({code}): {err}")
            }
            Some(AdapterErrorKind::Corrupt) => format!("MEMORIA_OBJECT_CORRUPT ({code}): {err}"),
            Some(AdapterErrorKind::Conflict) => format!("MEMORIA_CAS_CONFLICT ({code}): {err}"),
            Some(
                AdapterErrorKind::Unavailable
                | AdapterErrorKind::Timeout
                | AdapterErrorKind::Transport,
            ) => format!("CLOUD_TRANSPORT_UNAVAILABLE ({code}): {err}"),
            _ => format!("MEMORIA_CLOUD_ERROR ({code}): {err}"),
        },
        None => match err.adapter_kind() {
            Some(AdapterErrorKind::Authentication | AdapterErrorKind::Authorization) => {
                format!("CLOUD_AUTH_REQUIRED: {err}")
            }
            Some(
                AdapterErrorKind::Unavailable
                | AdapterErrorKind::Timeout
                | AdapterErrorKind::Transport,
            ) => format!("CLOUD_TRANSPORT_UNAVAILABLE: {err}"),
            _ => format!("MEMORIA_CLOUD_ERROR: {err}"),
        },
    }
}

fn classify_denied_error(code: &str, detail: &str) -> String {
    if matches!(
        code,
        "device_proof_required"
            | "authentication_required"
            | "unauthorized"
            | "forbidden"
            | "invalid_token"
    ) {
        format!("CLOUD_AUTH_REQUIRED ({code}): {detail}")
    } else {
        format!("MEMORIA_CLOUD_DENIED ({code}): {detail}")
    }
}

fn parse_dactyl_object_kind(raw: Option<&str>) -> MemoriaObjectKind {
    match raw.unwrap_or("raw") {
        "glacier_v2_segment" => MemoriaObjectKind::GlacierV2Segment,
        "glacier_v2_archive_block" => MemoriaObjectKind::GlacierV2ArchiveBlock,
        "glacier_v2_ledger" => MemoriaObjectKind::GlacierV2Ledger,
        "glacier_v2_directory" => MemoriaObjectKind::GlacierV2Directory,
        "overflow_blob" => MemoriaObjectKind::OverflowBlob,
        "ledger_segment" => MemoriaObjectKind::LedgerSegment,
        "archive_manifest" => MemoriaObjectKind::ArchiveManifest,
        "archive_chunk" => MemoriaObjectKind::ArchiveChunk,
        "frontier_state" => MemoriaObjectKind::FrontierState,
        "lease_state" => MemoriaObjectKind::LeaseState,
        "resource_lock" => MemoriaObjectKind::ResourceLock,
        "policy_grants" => MemoriaObjectKind::PolicyGrants,
        "governance_audit" => MemoriaObjectKind::GovernanceAudit,
        "presence" => MemoriaObjectKind::Presence,
        "manifest" => MemoriaObjectKind::Manifest,
        _ => MemoriaObjectKind::Raw,
    }
}

fn parse_dactyl_archive_format(raw: &str) -> Result<MemoriaArchiveFormat> {
    match ArchiveFormat::parse(raw)? {
        ArchiveFormat::Mmba0002 => Ok(MemoriaArchiveFormat::Mmba0002),
        ArchiveFormat::Mmba0001 => Ok(MemoriaArchiveFormat::Mmba0001),
        ArchiveFormat::TarGz => Ok(MemoriaArchiveFormat::TarGz),
        ArchiveFormat::SnapshotV1 => Ok(MemoriaArchiveFormat::SnapshotV1),
    }
}

fn dactyl_archive_format_to_core_str(fmt: MemoriaArchiveFormat) -> &'static str {
    match fmt {
        MemoriaArchiveFormat::Mmba0002 => "mmba0002",
        MemoriaArchiveFormat::Mmba0001 => "mmba0001",
        MemoriaArchiveFormat::TarGz => "tar_gz",
        MemoriaArchiveFormat::SnapshotV1 => "snapshot_v1",
    }
}

fn wire_json_to_dactyl_commit(
    payload: &Value,
    scope: &str,
    commit_idempotency_key: &str,
) -> Result<MemoriaCommitRequest> {
    let mut req = MemoriaCommitRequest::new(scope, commit_idempotency_key);
    req.actor = payload
        .get("actor")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    if let Some(arr) = payload.get("objects").and_then(Value::as_array) {
        for ov in arr {
            let object_key = ov
                .get("object_key")
                .and_then(Value::as_str)
                .ok_or("commit object missing object_key")?
                .to_owned();
            let content_sha256 = ov
                .get("content_sha256")
                .and_then(Value::as_str)
                .ok_or("commit object missing content_sha256")?
                .to_owned();
            let data_b64 = ov
                .get("data_b64")
                .and_then(Value::as_str)
                .ok_or("commit object missing data_b64")?
                .to_owned();
            let byte_len = ov
                .get("byte_len")
                .and_then(Value::as_u64)
                .ok_or("commit object missing byte_len")? as usize;
            let content_type = ov
                .get("content_type")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);
            let metadata = ov.get("metadata").cloned().filter(|m| {
                m.as_object()
                    .is_some_and(|map| !map.is_empty())
            });
            let if_none_match = match ov.get("if_none_match") {
                Some(Value::Bool(true)) => Some("*".to_owned()),
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                _ => None,
            };
            req.objects.push(MemoriaObject {
                object_key,
                content_sha256,
                object_kind: parse_dactyl_object_kind(
                    ov.get("object_kind").and_then(Value::as_str),
                ),
                byte_len,
                content_type,
                data_b64,
                metadata,
                if_none_match,
            });
        }
    }

    if let Some(arr) = payload.get("ref_ops").and_then(Value::as_array) {
        for rv in arr {
            let op = rv
                .get("op")
                .and_then(Value::as_str)
                .ok_or("ref_op missing op")?;
            let ref_name = rv
                .get("ref_name")
                .and_then(Value::as_str)
                .ok_or("ref_op missing ref_name")?;
            let expected_oid = rv
                .get("expected_target_oid")
                .or_else(|| rv.get("expected_oid"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let expected_generation = rv.get("expected_generation").and_then(Value::as_u64);
            match op {
                "update" => {
                    let new_oid = rv
                        .get("new_target_oid")
                        .or_else(|| rv.get("new_oid"))
                        .and_then(Value::as_str)
                        .ok_or("ref update missing new_oid")?;
                    req.ref_ops.push(MemoriaRefCasOp::update(
                        ref_name,
                        expected_oid,
                        expected_generation,
                        new_oid,
                    ));
                }
                "delete" => {
                    req.ref_ops.push(MemoriaRefCasOp::delete(
                        ref_name,
                        expected_oid,
                        expected_generation,
                    ));
                }
                other => return Err(format!("unknown ref_op '{other}'")),
            }
        }
    }

    if let Some(arr) = payload.get("ledger_appends").and_then(Value::as_array) {
        for (idx, lv) in arr.iter().enumerate() {
            let ledger_name = lv
                .get("ledger_name")
                .and_then(Value::as_str)
                .ok_or("ledger_append missing ledger_name")?
                .to_owned();
            let entry_kind = lv
                .get("entry_kind")
                .and_then(Value::as_str)
                .ok_or("ledger_append missing entry_kind")?
                .to_owned();
            let payload_sha256 = lv
                .get("payload_sha256")
                .and_then(Value::as_str)
                .ok_or("ledger_append missing payload_sha256")?
                .to_owned();
            let payload_b64 = lv
                .get("payload_b64")
                .and_then(Value::as_str)
                .ok_or("ledger_append missing payload_b64")?
                .to_owned();
            let byte_len = lv
                .get("byte_len")
                .and_then(Value::as_u64)
                .ok_or("ledger_append missing byte_len")? as usize;
            let idem_key = lv
                .get("idempotency_key")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("{commit_idempotency_key}-l{idx}-{}", &payload_sha256[..12])
                });
            let expected_prev_sha256 = lv
                .get("expected_prev_sha256")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let payload_meta = lv
                .get("metadata")
                .or_else(|| lv.get("payload_meta"))
                .cloned()
                .filter(|m| m.as_object().is_some_and(|map| !map.is_empty()));
            req.ledger_appends.push(MemoriaLedgerAppendRequest {
                ledger_name,
                idempotency_key: idem_key,
                entry_kind,
                expected_prev_sha256,
                payload_sha256,
                byte_len,
                payload_b64,
                payload_meta,
            });
        }
    }

    if let Some(arr) = payload.get("archive_seals").and_then(Value::as_array) {
        for av in arr {
            let archive_id = av
                .get("archive_id")
                .and_then(Value::as_str)
                .ok_or("archive_seal missing archive_id")?
                .to_owned();
            let fmt_str = av
                .get("archive_format")
                .or_else(|| av.get("format"))
                .and_then(Value::as_str)
                .ok_or("archive_seal missing format")?;
            let archive_format = parse_dactyl_archive_format(fmt_str)?;
            let chunk_keys: Vec<String> = av
                .get("chunk_keys")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid archive_seal chunk_keys: {e}"))?
                .unwrap_or_default();
            let manifest_object_key = av
                .get("manifest_object_key")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| chunk_keys.first().cloned())
                .unwrap_or_else(|| format!("archives/manifests/{archive_id}.json"));
            let archive_sha256 = av
                .get("archive_sha256")
                .and_then(Value::as_str)
                .ok_or("archive_seal missing archive_sha256")?
                .to_owned();
            let total_bytes = av.get("total_bytes").and_then(Value::as_u64).unwrap_or(0);
            let record_count = av.get("record_count").and_then(Value::as_u64).unwrap_or(0);
            let min_record_id = av
                .get("min_record_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let max_record_id = av
                .get("max_record_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let metadata = av
                .get("metadata")
                .cloned()
                .filter(|m| m.as_object().is_some_and(|map| !map.is_empty()));
            req.archive_seals.push(MemoriaArchiveSealRequest {
                archive_id,
                archive_format,
                manifest_object_key,
                ledger_object_key: None,
                chunk_keys,
                archive_sha256,
                ledger_sha256: None,
                record_count,
                total_bytes,
                min_record_id,
                max_record_id,
                metadata,
            });
        }
    }

    if let Some(arr) = payload.get("index_rows").and_then(Value::as_array) {
        for iv in arr {
            let row: MemoriaRecordIndexRow = serde_json::from_value(iv.clone())
                .map_err(|e| format!("invalid index_row for dactyl-db: {e}"))?;
            req.index_rows.push(row);
        }
    }

    if let Some(arr) = payload.get("edges").and_then(Value::as_array) {
        for ev in arr {
            let edge: MemoriaEdgeRecord = serde_json::from_value(ev.clone())
                .map_err(|e| format!("invalid edge for dactyl-db: {e}"))?;
            req.edges.push(edge);
        }
    }

    req.validate().map_err(map_dactyl_error)?;
    Ok(req)
}

fn wire_json_to_dactyl_read(payload: &Value, scope: &str) -> Result<MemoriaReadRequest> {
    let mut req = MemoriaReadRequest::new(scope);
    let head_only = payload
        .get("head_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let object_keys: Vec<String> = payload
        .get("object_keys")
        .cloned()
        .filter(|v| !v.is_null())
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid object_keys: {e}"))?
        .unwrap_or_default();
    if head_only {
        req.head_keys = object_keys;
    } else {
        req.object_keys = object_keys;
    }

    req.object_sha256s = payload
        .get("object_sha256s")
        .cloned()
        .filter(|v| !v.is_null())
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid object_sha256s: {e}"))?
        .unwrap_or_default();

    if let Some(ol) = payload.get("object_list").filter(|v| !v.is_null()) {
        let limit = ol
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as u32).clamp(1, MAX_MEMORIA_LIST_LIMIT));
        req.list_objects = Some(MemoriaObjectListQuery {
            prefix: ol.get("prefix").and_then(Value::as_str).map(str::to_owned),
            object_kind: ol
                .get("object_kind")
                .and_then(Value::as_str)
                .map(|s| parse_dactyl_object_kind(Some(s))),
            cursor: ol.get("cursor").and_then(Value::as_str).map(str::to_owned),
            limit,
            include_data: ol
                .get("include_data")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    }

    req.ref_names = payload
        .get("ref_names")
        .cloned()
        .filter(|v| !v.is_null())
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid ref_names: {e}"))?
        .unwrap_or_default();

    if let Some(pfx) = payload
        .get("ref_prefix")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        req.ref_prefixes.push(pfx.to_owned());
    }

    if let Some(lq) = payload.get("ledger_read").filter(|v| !v.is_null()) {
        let ledger_name = lq
            .get("ledger_name")
            .and_then(Value::as_str)
            .ok_or("ledger_read missing ledger_name")?
            .to_owned();
        let after_seq = lq.get("after_seq").and_then(Value::as_u64).unwrap_or(0);
        let limit = lq
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as u32).clamp(1, MAX_MEMORIA_LIST_LIMIT));
        let expected_prev_sha256 = lq
            .get("expected_anchor_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned);
        req.ledger_query = Some(MemoriaLedgerReadQuery {
            ledger_name,
            after_seq,
            expected_prev_sha256,
            max_items: limit,
            max_bytes: None,
            include_payload: true,
        });
    }

    req.archive_ids = payload
        .get("archive_ids")
        .cloned()
        .filter(|v| !v.is_null())
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid archive_ids: {e}"))?
        .unwrap_or_default();

    if let Some(al) = payload.get("archive_list").filter(|v| !v.is_null()) {
        let archive_format = al
            .get("format")
            .and_then(Value::as_str)
            .map(parse_dactyl_archive_format)
            .transpose()?;
        let limit = al
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as u32).clamp(1, MAX_MEMORIA_LIST_LIMIT));
        req.list_archives = Some(MemoriaArchiveListQuery {
            prefix: al.get("prefix").and_then(Value::as_str).map(str::to_owned),
            archive_format,
            cursor: al.get("cursor").and_then(Value::as_str).map(str::to_owned),
            limit,
        });
    }

    if let Some(rq) = payload.get("record_query").filter(|v| !v.is_null()) {
        let mut parsed: MemoriaRecordQuery = serde_json::from_value(rq.clone())
            .map_err(|e| format!("invalid record_query for dactyl-db: {e}"))?;
        if let Some(lim) = parsed.limit {
            parsed.limit = Some(lim.clamp(1, MAX_MEMORIA_LIST_LIMIT));
        }
        req.record_query = Some(parsed);
    }

    if let Some(eq) = payload.get("edge_query").filter(|v| !v.is_null()) {
        let mut parsed: MemoriaEdgeQuery = serde_json::from_value(eq.clone())
            .map_err(|e| format!("invalid edge_query for dactyl-db: {e}"))?;
        if let Some(lim) = parsed.limit {
            parsed.limit = Some(lim.clamp(1, MAX_MEMORIA_LIST_LIMIT));
        }
        req.edge_query = Some(parsed);
    }

    req.validate().map_err(map_dactyl_error)?;
    Ok(req)
}

fn dactyl_ledger_entry_to_wire_json(e: &MemoriaLedgerEntry) -> Value {
    json!({
        "ledger_name": e.ledger_name,
        "seq": e.seq,
        "prev_entry_sha256": e.prev_entry_sha256,
        "entry_sha256": e.entry_sha256,
        "entry_kind": e.entry_kind,
        "payload_b64": e.payload_b64.as_deref().unwrap_or(""),
        "payload_sha256": e.payload_sha256,
        "byte_len": e.byte_len,
        "metadata": e.payload_meta.clone().unwrap_or_else(|| json!({})),
        "idempotency_key": e.idempotency_key,
        "actor": e.actor.as_deref().unwrap_or(""),
        "created_at": e.created_at.as_deref().unwrap_or(""),
    })
}

fn dactyl_archive_record_to_wire_json(a: &MemoriaArchiveRecord) -> Value {
    json!({
        "archive_id": a.archive_id,
        "format": dactyl_archive_format_to_core_str(a.archive_format),
        "archive_sha256": a.archive_sha256,
        "total_bytes": a.total_bytes,
        "chunk_keys": a.chunk_keys,
        "record_count": a.record_count,
        "min_record_id": a.min_record_id,
        "max_record_id": a.max_record_id,
        "metadata": a.metadata.clone().unwrap_or_else(|| json!({})),
        "sealed_by": a.sealed_by.as_deref().unwrap_or(""),
        "sealed_at": a.sealed_at.as_deref().unwrap_or(""),
    })
}

fn dactyl_commit_response_to_wire_json(resp: &MemoriaCommitResponse) -> Value {
    let refs: Vec<Value> = resp
        .refs
        .iter()
        .map(|r| {
            json!({
                "ref_name": r.ref_name,
                "target_oid": r.target_oid,
                "generation": r.generation,
                "updated_by": "",
                "updated_at": "",
            })
        })
        .collect();
    let ledger_entries: Vec<Value> = resp
        .ledger_entries
        .iter()
        .map(dactyl_ledger_entry_to_wire_json)
        .collect();
    let archives_sealed: Vec<Value> = resp
        .archives_sealed
        .iter()
        .map(dactyl_archive_record_to_wire_json)
        .collect();
    json!({
        "ok": true,
        "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
        "commit_revision": resp.commit_revision,
        "objects_written": resp.objects_written,
        "bytes_written": 0,
        "refs": refs,
        "ledger_entries": ledger_entries,
        "archives_sealed": archives_sealed,
        "index_rows_upserted": resp.index_rows_upserted,
        "edges_upserted": resp.edges_upserted,
    })
}

fn dactyl_read_response_to_wire_json(
    resp: &MemoriaReadResponse,
    entry_kind_filter: Option<&str>,
) -> Value {
    let objects: Vec<Value> = resp
        .objects
        .iter()
        .map(|o| {
            json!({
                "object_key": o.object_key,
                "content_sha256": o.content_sha256,
                "object_kind": o.object_kind.as_str(),
                "byte_len": o.byte_len,
                "content_type": o.content_type.as_deref().unwrap_or("application/octet-stream"),
                "data_b64": o.data_b64,
                "metadata": o.metadata.clone().unwrap_or_else(|| json!({})),
                "if_none_match": o.if_none_match.is_some(),
            })
        })
        .collect();
    let object_heads: Vec<Value> = resp
        .heads
        .iter()
        .map(|h| {
            json!({
                "object_key": h.object_key,
                "content_sha256": h.content_sha256,
                "etag": h.etag.as_deref().unwrap_or(&h.content_sha256),
                "object_kind": h.object_kind.as_str(),
                "byte_len": h.byte_len,
                "content_type": h.content_type.as_deref().unwrap_or("application/octet-stream"),
                "metadata": h.metadata.clone().unwrap_or_else(|| json!({})),
                "created_by": h.created_by.as_deref().unwrap_or(""),
                "created_at": h.created_at.as_deref().unwrap_or(""),
            })
        })
        .collect();
    let refs: Vec<Value> = resp
        .refs
        .iter()
        .map(|r| {
            json!({
                "ref_name": r.ref_name,
                "target_oid": r.target_oid,
                "generation": r.generation,
                "updated_by": "",
                "updated_at": "",
            })
        })
        .collect();
    let ledger_page = resp.ledger_page.as_ref().map(|lp| {
        let entries: Vec<Value> = lp
            .entries
            .iter()
            .filter(|e| entry_kind_filter.is_none_or(|k| e.entry_kind == k))
            .map(dactyl_ledger_entry_to_wire_json)
            .collect();
        let head_seq = if lp.truncated {
            lp.next_after_seq.saturating_add(1)
        } else {
            lp.next_after_seq
        };
        let head_sha256 = lp
            .last_entry_sha256
            .clone()
            .unwrap_or_else(|| MEMORIA_LEDGER_GENESIS_SHA256.to_owned());
        json!({
            "ledger_name": lp.ledger_name,
            "entries": entries,
            "head_seq": head_seq,
            "head_sha256": head_sha256,
            "next_after_seq": lp.next_after_seq,
            "has_more": lp.truncated,
        })
    });
    let archives: Vec<Value> = resp
        .archives
        .iter()
        .map(dactyl_archive_record_to_wire_json)
        .collect();

    json!({
        "ok": true,
        "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
        "objects": objects,
        "object_heads": object_heads,
        "object_list_next_cursor": resp.next_object_cursor,
        "object_list_truncated": resp.objects_truncated,
        "refs": refs,
        "ledger_page": ledger_page,
        "archives": archives,
        "archive_list_next_cursor": resp.next_archive_cursor,
        "archive_list_truncated": resp.archives_truncated,
        "records": resp.records,
        "edges": resp.edges,
    })
}
