//! Pluggable S3-style Memoria storage backend (`memoria.object-store.v1`).
//!
//! Decouples Memoria's Glacier v2 binary object format (`MSV20001` segments, compressed
//! `MMBA0002` blocks, SHA-256 content-addressed overflow blobs, adjacency edges),
//! S3-style objects with metadata heads and cursor pagination, append-only hash-chained
//! ledgers, immutable chunked archives, and atomic multi-ref CAS from local Git/filesystem
//! subprocesses.
//!
//! Provides three 100%-parity backend implementations:
//! 1. `CloudObjectStoreBackend<T: CloudRpcTransport>` — hosted cloud object/ledger/archive RPC backend
//! 2. `InMemoryBackend` — deterministic ACID in-memory backend + canonical `memoria.object-store.v1` wire handlers
//! 3. `GitFsBackend` — local `<repo>.decapod` / Git-filesystem adapter (`requires_git_gates() == true`)
//!
//! Zero extra crate dependencies, `#![forbid(unsafe_code)]`, and fail-closed SHA-256 /
//! hash-chain integrity verification on every read and write.

use crate::{
    codec::{base64_decode, base64_encode, sha256_hex},
    scale_store::{
        decode_v2_records, encode_v2_records, normalize_words, EdgeRecord, GlacierBitemporalStatus,
        GlacierV2Query, GlacierV2Record, ScaleStore,
    },
    DatagramPlane, Field, Metadata, RecordId, Value as MetaValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
};

type Result<T> = std::result::Result<T, String>;

/// Both supported release platforms supply a system random device. Never
/// substitute timestamps or process-local counters after restart.
#[cfg(unix)]
pub(crate) fn attempt_nonce() -> std::io::Result<u128> {
    use std::{io::Read, os::unix::fs::FileTypeExt};

    let mut source = fs::File::open("/dev/urandom")?;
    if !source.metadata()?.file_type().is_char_device() {
        return Err(std::io::Error::other("invalid system random device"));
    }
    let mut bytes = [0; 16];
    source.read_exact(&mut bytes)?;
    Ok(u128::from_be_bytes(bytes))
}

#[cfg(not(unix))]
pub(crate) fn attempt_nonce() -> std::io::Result<u128> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// A new decision gets a fresh attempt key, including after process restart.
/// Retries of that decision must reuse the key supplied on the request.
pub(crate) fn fresh_attempt_key() -> Result<String> {
    let id = attempt_nonce()
        .map_err(|_| "MEMORIA_ATTEMPT_UNAVAILABLE: cannot allocate publication ID".to_string())?;
    Ok(format!("memoria-{id:032x}"))
}

/// Canonical S3-style wire schema version shared across `memoria-core`, cloud transports, and CLI.
pub const MEMORIA_OBJECT_STORE_SCHEMA_VERSION: &str = "memoria.object-store.v1";
/// Backward-compatible schema version alias.
pub const MEMORIA_NATIVE_SCHEMA_VERSION: &str = "memoria.supabase-native.v1";
/// Canonical hosted atomic write RPC name.
pub const MEMORIA_WRITE_RPC: &str = "propodus_memoria_write_v1";
/// Canonical hosted read-only lookup/object/ledger/archive RPC name.
pub const MEMORIA_READ_RPC: &str = "propodus_memoria_read_v1";
/// Genesis hash anchor for `seq == 1` of every hash-chained ledger.
pub const MEMORIA_LEDGER_GENESIS_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum single binary object payload size (1 MiB).
pub const MAX_NATIVE_OBJECT_BYTES: usize = 1_048_576;
/// Maximum binary objects per atomic commit.
pub const MAX_OBJECTS_PER_COMMIT: usize = 64;
/// Maximum atomic ref CAS operations per commit.
pub const MAX_REF_CAS_PER_COMMIT: usize = 64;
/// Maximum hash-chained ledger appends per commit.
pub const MAX_LEDGER_APPENDS_PER_COMMIT: usize = 64;
/// Maximum payload bytes per single ledger entry (256 KiB).
pub const MAX_LEDGER_PAYLOAD_BYTES: usize = 262_144;
/// Maximum immutable archive seal operations per commit.
pub const MAX_ARCHIVE_SEALS_PER_COMMIT: usize = 16;
/// Maximum chunks referenced by a single sealed archive.
pub const MAX_ARCHIVE_CHUNKS: usize = 256;
/// Maximum page size for object, ledger, or archive list queries.
pub const MAX_LIST_LIMIT: usize = 500;

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_list_limit() -> usize {
    100
}

fn default_content_type() -> String {
    "application/octet-stream".to_owned()
}

fn default_empty_json_object() -> Value {
    Value::Object(serde_json::Map::new())
}

fn format_logical_timestamp(seq: u64) -> String {
    format!("seq:{seq:020}")
}

/// Canonical ledger hash function matching the cloud SQL & transport contract byte-for-byte:
/// `sha256_hex("memoria.ledger.v1\n{ledger_name}\n{seq}\n{prev_entry_sha256}\n{entry_kind}\n{payload_sha256}")`.
pub fn compute_ledger_entry_sha256(
    ledger_name: &str,
    seq: u64,
    prev_entry_sha256: &str,
    entry_kind: &str,
    payload_sha256: &str,
) -> String {
    sha256_hex(
        format!(
            "memoria.ledger.v1\n{ledger_name}\n{seq}\n{prev_entry_sha256}\n{entry_kind}\n{payload_sha256}"
        )
        .as_bytes(),
    )
}

/// Logical storage backend backing a Memoria store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoriaBackendKind {
    /// Offline Git + local filesystem storage (`<repo>.decapod` or local store).
    GitFs,
    /// Hosted S3-style cloud object + ledger + archive + CAS ref storage.
    CloudObjectStore,
    /// Deterministic in-memory ACID backend for offline conformance & parity tests.
    InMemory,
}

impl MemoriaBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitFs => "git_fs",
            Self::CloudObjectStore => "cloud_object_store",
            Self::InMemory => "in_memory",
        }
    }

    /// Returns `true` ONLY for `GitFs`. Cloud object store and in-memory backends
    /// require no local Git checkout, sidecar Git repo, or Git ref/push/fetch gates.
    pub const fn requires_git_gates(self) -> bool {
        matches!(self, Self::GitFs)
    }
}

/// Discriminator for binary files stored in `memoria_objects`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredObjectKind {
    /// `MSV20001` Glacier v2 binary segment (`active/writers/<writer>/<id>.seg`).
    GlacierV2Segment,
    /// `MMBA0002` compressed 256-record Glacier v2 archive block.
    GlacierV2ArchiveBlock,
    /// `MLED0002` Bloom-filtered Glacier v2 ledger.
    GlacierV2Ledger,
    /// `routing/v2_directory.bin` archive directory.
    GlacierV2Directory,
    /// SHA-256 content-addressed overflow payload (`aux/<xx>/<sha>.blob`).
    OverflowBlob,
    /// Serialized ledger segment object.
    LedgerSegment,
    /// Sealed archive manifest payload.
    ArchiveManifest,
    /// Content-addressed immutable archive chunk (`archives/chunks/...`).
    ArchiveChunk,
    /// Active task frontier DAG snapshot (`frontier/...`).
    FrontierState,
    /// Exclusive task lease object (`leases/...`).
    LeaseState,
    /// Exclusive cross-task resource lock object (`resources/...`).
    ResourceLock,
    /// Policy approval grants & single-use receipts (`policy/...`).
    PolicyGrants,
    /// Immutable `ControlPlane` governance/completion/audit payload.
    GovernanceAudit,
    /// Disjoint per-agent presence record (`presence/...`).
    Presence,
    /// Store manifest (`meta/manifest.json`).
    Manifest,
    /// Generic opaque binary object.
    #[default]
    Raw,
}

impl StoredObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GlacierV2Segment => "glacier_v2_segment",
            Self::GlacierV2ArchiveBlock => "glacier_v2_archive_block",
            Self::GlacierV2Ledger => "glacier_v2_ledger",
            Self::GlacierV2Directory => "glacier_v2_directory",
            Self::OverflowBlob => "overflow_blob",
            Self::LedgerSegment => "ledger_segment",
            Self::ArchiveManifest => "archive_manifest",
            Self::ArchiveChunk => "archive_chunk",
            Self::FrontierState => "frontier_state",
            Self::LeaseState => "lease_state",
            Self::ResourceLock => "resource_lock",
            Self::PolicyGrants => "policy_grants",
            Self::GovernanceAudit => "governance_audit",
            Self::Presence => "presence",
            Self::Manifest => "manifest",
            Self::Raw => "raw",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim() {
            "glacier_v2_segment" => Ok(Self::GlacierV2Segment),
            "glacier_v2_archive_block" => Ok(Self::GlacierV2ArchiveBlock),
            "glacier_v2_ledger" => Ok(Self::GlacierV2Ledger),
            "glacier_v2_directory" => Ok(Self::GlacierV2Directory),
            "overflow_blob" => Ok(Self::OverflowBlob),
            "ledger_segment" => Ok(Self::LedgerSegment),
            "archive_manifest" => Ok(Self::ArchiveManifest),
            "archive_chunk" => Ok(Self::ArchiveChunk),
            "frontier_state" => Ok(Self::FrontierState),
            "lease_state" => Ok(Self::LeaseState),
            "resource_lock" => Ok(Self::ResourceLock),
            "policy_grants" => Ok(Self::PolicyGrants),
            "governance_audit" => Ok(Self::GovernanceAudit),
            "presence" => Ok(Self::Presence),
            "manifest" => Ok(Self::Manifest),
            "raw" => Ok(Self::Raw),
            other => Err(format!("unknown StoredObjectKind '{other}'")),
        }
    }
}

/// Content-addressed S3-style binary object stored in `memoria_objects`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryObjectRecord {
    pub object_key: String,
    pub content_sha256: String,
    pub object_kind: StoredObjectKind,
    pub byte_len: usize,
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub metadata: Value,
    pub if_none_match: bool,
}

impl BinaryObjectRecord {
    /// Construct a validated binary object, computing its exact lowercase hex SHA-256 digest.
    pub fn new(
        object_key: impl Into<String>,
        object_kind: StoredObjectKind,
        bytes: Vec<u8>,
    ) -> Result<Self> {
        let object_key = object_key.into();
        validate_object_key(&object_key)?;
        if bytes.len() > MAX_NATIVE_OBJECT_BYTES {
            return Err(format!(
                "MEMORIA_OBJECT_TOO_LARGE: object '{}' is {} bytes (max {})",
                object_key,
                bytes.len(),
                MAX_NATIVE_OBJECT_BYTES
            ));
        }
        let content_sha256 = sha256_hex(&bytes);
        let byte_len = bytes.len();
        Ok(Self {
            object_key,
            content_sha256,
            object_kind,
            byte_len,
            content_type: default_content_type(),
            bytes,
            metadata: default_empty_json_object(),
            if_none_match: false,
        })
    }

    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = content_type.into();
        self
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn with_if_none_match(mut self, if_none_match: bool) -> Self {
        self.if_none_match = if_none_match;
        self
    }

    /// Fail-closed verification of key safety, byte limit, `byte_len`, and SHA-256 digest.
    pub fn verify(&self) -> Result<()> {
        validate_object_key(&self.object_key)?;
        validate_sha256_hex("content_sha256", &self.content_sha256)?;
        if self.bytes.len() > MAX_NATIVE_OBJECT_BYTES {
            return Err(format!(
                "MEMORIA_OBJECT_TOO_LARGE: object '{}' is {} bytes (max {})",
                self.object_key,
                self.bytes.len(),
                MAX_NATIVE_OBJECT_BYTES
            ));
        }
        if self.byte_len != self.bytes.len() {
            return Err(format!(
                "MEMORIA_OBJECT_CORRUPT: byte_len {} != actual {} for '{}'",
                self.byte_len,
                self.bytes.len(),
                self.object_key
            ));
        }
        let actual = sha256_hex(&self.bytes);
        if actual != self.content_sha256 {
            return Err(format!(
                "MEMORIA_OBJECT_CORRUPT: sha256 mismatch for '{}': expected {}, got {}",
                self.object_key, self.content_sha256, actual
            ));
        }
        Ok(())
    }

    pub fn to_head(&self, created_by: &str, created_at: &str) -> ObjectHead {
        ObjectHead {
            object_key: self.object_key.clone(),
            content_sha256: self.content_sha256.clone(),
            etag: self.content_sha256.clone(),
            object_kind: self.object_kind,
            byte_len: self.bytes.len() as u64,
            content_type: self.content_type.clone(),
            metadata: self.metadata.clone(),
            created_by: created_by.to_owned(),
            created_at: created_at.to_owned(),
        }
    }

    /// Serialize to canonical `memoria.object-store.v1` wire JSON using strict RFC 4648 base64.
    pub fn to_wire_json(&self) -> Value {
        let mut obj = json!({
            "object_key": self.object_key,
            "content_sha256": self.content_sha256,
            "object_kind": self.object_kind.as_str(),
            "byte_len": self.bytes.len(),
            "content_type": self.content_type,
            "data_b64": base64_encode(&self.bytes),
            "metadata": self.metadata,
        });
        if self.if_none_match {
            obj["if_none_match"] = json!("*");
        }
        obj
    }

    /// Decode and fail-closed SHA-256-verify a wire object.
    pub fn from_wire_json(v: &Value) -> Result<Self> {
        let object_key = v
            .get("object_key")
            .and_then(Value::as_str)
            .ok_or("wire object missing object_key")?
            .to_owned();
        let content_sha256 = v
            .get("content_sha256")
            .and_then(Value::as_str)
            .ok_or("wire object missing content_sha256")?
            .to_owned();
        let object_kind: StoredObjectKind = v
            .get("object_kind")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire object_kind: {e}"))?
            .unwrap_or(StoredObjectKind::Raw);
        let data_b64 = v
            .get("data_b64")
            .and_then(Value::as_str)
            .ok_or("wire object missing data_b64")?;
        let bytes = base64_decode(data_b64)?;
        let byte_len = match v.get("byte_len").and_then(Value::as_u64) {
            Some(declared) => declared as usize,
            None => bytes.len(),
        };
        let content_type = v
            .get("content_type")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(default_content_type);
        let metadata = v
            .get("metadata")
            .or_else(|| v.get("payload_meta"))
            .cloned()
            .filter(|m| !m.is_null())
            .unwrap_or_else(default_empty_json_object);
        let if_none_match = match v.get("if_none_match") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => !s.trim().is_empty(),
            _ => false,
        };
        let rec = Self {
            object_key,
            content_sha256,
            object_kind,
            byte_len,
            content_type,
            bytes,
            metadata,
            if_none_match,
        };
        rec.verify()?;
        Ok(rec)
    }
}

/// Zero-body S3-style object metadata header (`HeadObject` / `ListObjectsV2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectHead {
    pub object_key: String,
    pub content_sha256: String,
    pub etag: String,
    pub object_kind: StoredObjectKind,
    pub byte_len: u64,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default = "default_empty_json_object")]
    pub metadata: Value,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at: String,
}

/// Bounded S3-style object listing query with prefix, kind, cursor, and optional body fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_kind: Option<StoredObjectKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default = "default_list_limit")]
    pub limit: usize,
    #[serde(default)]
    pub include_data: bool,
}

impl Default for ObjectListQuery {
    fn default() -> Self {
        Self {
            prefix: None,
            object_kind: None,
            cursor: None,
            limit: default_list_limit(),
            include_data: false,
        }
    }
}

/// Paginated result returned by `MemoriaStorageBackend::list_objects`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectListPage {
    pub heads: Vec<ObjectHead>,
    pub objects: Vec<BinaryObjectRecord>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

/// Named logical pointer persisted in `memoria_refs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefState {
    pub ref_name: String,
    pub target_oid: String,
    pub generation: u64,
    #[serde(default)]
    pub updated_by: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Single operation inside an atomic multi-ref CAS transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StorageRefCasOp {
    /// Atomically create or advance `ref_name` to `new_oid` iff current target equals
    /// `expected_oid` (`None` requires absence) and optional `expected_generation` matches.
    Update {
        ref_name: String,
        #[serde(alias = "new_target_oid")]
        new_oid: String,
        #[serde(default, alias = "expected_target_oid", skip_serializing_if = "Option::is_none")]
        expected_oid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_generation: Option<u64>,
    },
    /// Atomically delete `ref_name` iff current target equals `expected_oid`.
    Delete {
        ref_name: String,
        #[serde(alias = "expected_target_oid")]
        expected_oid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_generation: Option<u64>,
    },
}

/// Append request for a hash-chained append-only ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerAppendRequest {
    pub ledger_name: String,
    pub entry_kind: String,
    pub payload: Vec<u8>,
    pub payload_sha256: String,
    pub metadata: Value,
    pub idempotency_key: Option<String>,
    pub expected_prev_seq: Option<u64>,
    pub expected_prev_sha256: Option<String>,
}

impl LedgerAppendRequest {
    pub fn new(
        ledger_name: impl Into<String>,
        entry_kind: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self> {
        let ledger_name = ledger_name.into();
        let entry_kind = entry_kind.into();
        validate_ledger_name(&ledger_name)?;
        validate_entry_kind(&entry_kind)?;
        if payload.len() > MAX_LEDGER_PAYLOAD_BYTES {
            return Err(format!(
                "MEMORIA_LEDGER_PAYLOAD_TOO_LARGE: {} bytes (max {})",
                payload.len(),
                MAX_LEDGER_PAYLOAD_BYTES
            ));
        }
        let payload_sha256 = sha256_hex(&payload);
        Ok(Self {
            ledger_name,
            entry_kind,
            payload,
            payload_sha256,
            metadata: default_empty_json_object(),
            idempotency_key: None,
            expected_prev_seq: None,
            expected_prev_sha256: None,
        })
    }

    pub fn from_json(
        ledger_name: impl Into<String>,
        entry_kind: impl Into<String>,
        payload: &Value,
    ) -> Result<Self> {
        let bytes =
            serde_json::to_vec(payload).map_err(|e| format!("failed serializing ledger json: {e}"))?;
        Self::new(ledger_name, entry_kind, bytes)
    }

    pub fn with_idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn with_expected_prev(mut self, seq: u64, prev_sha256: impl Into<String>) -> Self {
        self.expected_prev_seq = Some(seq);
        self.expected_prev_sha256 = Some(prev_sha256.into());
        self
    }

    pub fn verify(&self) -> Result<()> {
        validate_ledger_name(&self.ledger_name)?;
        validate_entry_kind(&self.entry_kind)?;
        if self.payload.len() > MAX_LEDGER_PAYLOAD_BYTES {
            return Err(format!(
                "MEMORIA_LEDGER_PAYLOAD_TOO_LARGE: {} bytes (max {})",
                self.payload.len(),
                MAX_LEDGER_PAYLOAD_BYTES
            ));
        }
        let actual = sha256_hex(&self.payload);
        if actual != self.payload_sha256 {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: payload_sha256 mismatch: expected {}, got {}",
                self.payload_sha256, actual
            ));
        }
        if let Some(ref k) = self.idempotency_key {
            if k.trim().is_empty() || k.len() > 256 {
                return Err("invalid ledger idempotency_key".into());
            }
        }
        if let Some(ref sha) = self.expected_prev_sha256 {
            validate_sha256_hex("expected_prev_sha256", sha)?;
        }
        Ok(())
    }

    pub fn to_wire_json(&self) -> Value {
        json!({
            "ledger_name": self.ledger_name,
            "entry_kind": self.entry_kind,
            "payload_b64": base64_encode(&self.payload),
            "payload_sha256": self.payload_sha256,
            "byte_len": self.payload.len(),
            "metadata": self.metadata,
            "idempotency_key": self.idempotency_key,
            "expected_prev_seq": self.expected_prev_seq,
            "expected_prev_sha256": self.expected_prev_sha256,
        })
    }

    pub fn from_wire_json(v: &Value) -> Result<Self> {
        let ledger_name = v
            .get("ledger_name")
            .and_then(Value::as_str)
            .ok_or("wire ledger append missing ledger_name")?
            .to_owned();
        let entry_kind = v
            .get("entry_kind")
            .and_then(Value::as_str)
            .ok_or("wire ledger append missing entry_kind")?
            .to_owned();
        let payload = if let Some(b64) = v.get("payload_b64").and_then(Value::as_str) {
            base64_decode(b64)?
        } else if let Some(pj) = v.get("payload_json") {
            serde_json::to_vec(pj).map_err(|e| format!("invalid payload_json: {e}"))?
        } else {
            return Err("wire ledger append missing payload_b64".into());
        };
        let payload_sha256 = v
            .get("payload_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| sha256_hex(&payload));
        let metadata = v
            .get("metadata")
            .or_else(|| v.get("payload_meta"))
            .cloned()
            .filter(|m| !m.is_null())
            .unwrap_or_else(default_empty_json_object);
        let idempotency_key = v
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let expected_prev_seq = v.get("expected_prev_seq").and_then(Value::as_u64);
        let expected_prev_sha256 = v
            .get("expected_prev_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let req = Self {
            ledger_name,
            entry_kind,
            payload,
            payload_sha256,
            metadata,
            idempotency_key,
            expected_prev_seq,
            expected_prev_sha256,
        };
        req.verify()?;
        Ok(req)
    }
}

/// Persisted immutable entry in a hash-chained append-only ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub ledger_name: String,
    pub seq: u64,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
    pub entry_kind: String,
    pub payload: Vec<u8>,
    pub payload_sha256: String,
    pub byte_len: usize,
    pub metadata: Value,
    pub idempotency_key: Option<String>,
    pub actor: String,
    pub created_at: String,
}

impl LedgerEntry {
    /// Fail-closed cryptographic verification of payload digest, genesis rule, and hash-chain link.
    pub fn verify_integrity(&self) -> Result<()> {
        validate_ledger_name(&self.ledger_name)?;
        validate_entry_kind(&self.entry_kind)?;
        if self.seq == 0 {
            return Err("MEMORIA_LEDGER_CORRUPT: seq must be >= 1".into());
        }
        if self.payload.len() > MAX_LEDGER_PAYLOAD_BYTES {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: entry seq {} exceeds max payload bytes",
                self.seq
            ));
        }
        if self.byte_len != self.payload.len() {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: entry seq {} byte_len {} != actual {}",
                self.seq,
                self.byte_len,
                self.payload.len()
            ));
        }
        validate_sha256_hex("prev_entry_sha256", &self.prev_entry_sha256)?;
        validate_sha256_hex("entry_sha256", &self.entry_sha256)?;
        validate_sha256_hex("payload_sha256", &self.payload_sha256)?;
        if self.seq == 1 && self.prev_entry_sha256 != MEMORIA_LEDGER_GENESIS_SHA256 {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: seq 1 prev_entry_sha256 must be genesis, got {}",
                self.prev_entry_sha256
            ));
        }
        let actual_payload_sha = sha256_hex(&self.payload);
        if actual_payload_sha != self.payload_sha256 {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: payload_sha256 mismatch at seq {}: expected {}, got {}",
                self.seq, self.payload_sha256, actual_payload_sha
            ));
        }
        let expected_entry_sha = compute_ledger_entry_sha256(
            &self.ledger_name,
            self.seq,
            &self.prev_entry_sha256,
            &self.entry_kind,
            &self.payload_sha256,
        );
        if expected_entry_sha != self.entry_sha256 {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: entry_sha256 mismatch at seq {}: expected {}, got {}",
                self.seq, expected_entry_sha, self.entry_sha256
            ));
        }
        Ok(())
    }

    pub fn payload_json(&self) -> Result<Value> {
        serde_json::from_slice(&self.payload)
            .map_err(|e| format!("ledger payload at seq {} is not valid JSON: {e}", self.seq))
    }

    pub fn to_wire_json(&self) -> Value {
        let idem = self
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("seq:{}:{}", self.seq, &self.entry_sha256[..16]));
        json!({
            "ledger_name": self.ledger_name,
            "seq": self.seq,
            "prev_entry_sha256": self.prev_entry_sha256,
            "entry_sha256": self.entry_sha256,
            "entry_kind": self.entry_kind,
            "payload_b64": base64_encode(&self.payload),
            "payload_sha256": self.payload_sha256,
            "byte_len": self.byte_len,
            "metadata": self.metadata,
            "payload_meta": self.metadata,
            "idempotency_key": idem,
            "actor": self.actor,
            "created_at": self.created_at,
        })
    }

    pub fn from_wire_json(v: &Value) -> Result<Self> {
        let ledger_name = v
            .get("ledger_name")
            .and_then(Value::as_str)
            .ok_or("wire ledger entry missing ledger_name")?
            .to_owned();
        let seq = v
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or("wire ledger entry missing seq")?;
        let prev_entry_sha256 = v
            .get("prev_entry_sha256")
            .and_then(Value::as_str)
            .ok_or("wire ledger entry missing prev_entry_sha256")?
            .to_owned();
        let entry_sha256 = v
            .get("entry_sha256")
            .and_then(Value::as_str)
            .ok_or("wire ledger entry missing entry_sha256")?
            .to_owned();
        let entry_kind = v
            .get("entry_kind")
            .and_then(Value::as_str)
            .ok_or("wire ledger entry missing entry_kind")?
            .to_owned();
        let payload = if let Some(b64) = v.get("payload_b64").and_then(Value::as_str) {
            base64_decode(b64)?
        } else if let Some(pj) = v.get("payload_json") {
            serde_json::to_vec(pj).map_err(|e| format!("invalid payload_json: {e}"))?
        } else {
            return Err("wire ledger entry missing payload_b64".into());
        };
        let payload_sha256 = v
            .get("payload_sha256")
            .and_then(Value::as_str)
            .ok_or("wire ledger entry missing payload_sha256")?
            .to_owned();
        let byte_len = v
            .get("byte_len")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(payload.len());
        let metadata = v
            .get("metadata")
            .or_else(|| v.get("payload_meta"))
            .cloned()
            .filter(|m| !m.is_null())
            .unwrap_or_else(default_empty_json_object);
        let idempotency_key = v
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let actor = v
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let created_at = v
            .get("created_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let entry = Self {
            ledger_name,
            seq,
            prev_entry_sha256,
            entry_sha256,
            entry_kind,
            payload,
            payload_sha256,
            byte_len,
            metadata,
            idempotency_key,
            actor,
            created_at,
        };
        entry.verify_integrity()?;
        Ok(entry)
    }
}

/// Bounded streaming cursor query for a hash-chained ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerReadQuery {
    pub ledger_name: String,
    #[serde(default)]
    pub after_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_kind: Option<String>,
    #[serde(default = "default_list_limit")]
    pub limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_anchor_sha256: Option<String>,
}

impl LedgerReadQuery {
    pub fn new(ledger_name: impl Into<String>) -> Self {
        Self {
            ledger_name: ledger_name.into(),
            after_seq: 0,
            entry_kind: None,
            limit: default_list_limit(),
            expected_anchor_sha256: None,
        }
    }
}

/// Bounded verified page returned from streaming a hash-chained ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerPage {
    pub ledger_name: String,
    pub entries: Vec<LedgerEntry>,
    pub head_seq: u64,
    pub head_sha256: String,
    pub next_after_seq: u64,
    pub has_more: bool,
}

impl LedgerPage {
    /// Fail-closed verification of every entry's integrity, ordering, anchor continuity,
    /// and contiguous hash-chain linkage across the entire page.
    pub fn verify_against_query(&self, query: &LedgerReadQuery) -> Result<()> {
        validate_ledger_name(&query.ledger_name)?;
        if self.ledger_name != query.ledger_name {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: page ledger '{}' != queried '{}'",
                self.ledger_name, query.ledger_name
            ));
        }
        validate_sha256_hex("head_sha256", &self.head_sha256)?;
        if self.head_seq == 0 && self.head_sha256 != MEMORIA_LEDGER_GENESIS_SHA256 {
            return Err(format!(
                "MEMORIA_LEDGER_CORRUPT: empty ledger head_sha256 must be genesis, got {}",
                self.head_sha256
            ));
        }
        let unfiltered = query.entry_kind.is_none();
        let mut prev_seq = query.after_seq;
        let mut prev_hash = if query.after_seq == 0 {
            Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned())
        } else {
            query.expected_anchor_sha256.clone()
        };

        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.ledger_name != query.ledger_name {
                return Err(format!(
                    "MEMORIA_LEDGER_CORRUPT: entry ledger '{}' != '{}'",
                    entry.ledger_name, query.ledger_name
                ));
            }
            entry.verify_integrity()?;
            if entry.seq <= prev_seq {
                return Err(format!(
                    "MEMORIA_LEDGER_CORRUPT: non-monotonic seq {} after {}",
                    entry.seq, prev_seq
                ));
            }
            if entry.seq > self.head_seq {
                return Err(format!(
                    "MEMORIA_LEDGER_CORRUPT: entry seq {} exceeds head_seq {}",
                    entry.seq, self.head_seq
                ));
            }
            if let Some(ref kind) = query.entry_kind {
                if &entry.entry_kind != kind {
                    return Err(format!(
                        "MEMORIA_LEDGER_CORRUPT: entry kind '{}' != filter '{}'",
                        entry.entry_kind, kind
                    ));
                }
            }
            if unfiltered {
                if entry.seq != prev_seq + 1 {
                    return Err(format!(
                        "MEMORIA_LEDGER_CORRUPT: gap in ledger sequence at index {idx}: expected {}, got {}",
                        prev_seq + 1,
                        entry.seq
                    ));
                }
                if let Some(ref expected_prev) = prev_hash {
                    if &entry.prev_entry_sha256 != expected_prev {
                        return Err(format!(
                            "MEMORIA_LEDGER_CORRUPT: broken hash chain at seq {}: expected prev {}, got {}",
                            entry.seq, expected_prev, entry.prev_entry_sha256
                        ));
                    }
                }
                prev_hash = Some(entry.entry_sha256.clone());
            }
            prev_seq = entry.seq;
        }

        if unfiltered && !self.has_more {
            if let Some(last) = self.entries.last() {
                if last.seq != self.head_seq || last.entry_sha256 != self.head_sha256 {
                    return Err(format!(
                        "MEMORIA_LEDGER_CORRUPT: terminal page tail ({}, {}) != head ({}, {})",
                        last.seq, last.entry_sha256, self.head_seq, self.head_sha256
                    ));
                }
            } else if query.after_seq < self.head_seq {
                return Err(format!(
                    "MEMORIA_LEDGER_CORRUPT: empty non-truncated page while after_seq {} < head_seq {}",
                    query.after_seq, self.head_seq
                ));
            }
        }
        Ok(())
    }

    pub fn to_wire_json(&self) -> Value {
        let last_entry_sha256 = self
            .entries
            .last()
            .map(|e| e.entry_sha256.clone())
            .or_else(|| {
                if self.head_seq == 0 {
                    Some(MEMORIA_LEDGER_GENESIS_SHA256.to_owned())
                } else {
                    None
                }
            });
        json!({
            "ledger_name": self.ledger_name,
            "entries": self.entries.iter().map(LedgerEntry::to_wire_json).collect::<Vec<_>>(),
            "head_seq": self.head_seq,
            "head_sha256": self.head_sha256,
            "next_after_seq": self.next_after_seq,
            "last_entry_sha256": last_entry_sha256,
            "has_more": self.has_more,
            "truncated": self.has_more,
        })
    }

    pub fn from_wire_json(v: &Value) -> Result<Self> {
        let ledger_name = v
            .get("ledger_name")
            .and_then(Value::as_str)
            .ok_or("wire ledger page missing ledger_name")?
            .to_owned();
        let entries_val = v
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("wire ledger page missing entries")?;
        let mut entries = Vec::with_capacity(entries_val.len());
        for ev in entries_val {
            entries.push(LedgerEntry::from_wire_json(ev)?);
        }
        let head_seq = v.get("head_seq").and_then(Value::as_u64).unwrap_or(0);
        let head_sha256 = v
            .get("head_sha256")
            .and_then(Value::as_str)
            .unwrap_or(MEMORIA_LEDGER_GENESIS_SHA256)
            .to_owned();
        let next_after_seq = v
            .get("next_after_seq")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| entries.last().map(|e| e.seq).unwrap_or(0));
        let has_more = v.get("has_more").and_then(Value::as_bool).unwrap_or(false);
        Ok(Self {
            ledger_name,
            entries,
            head_seq,
            head_sha256,
            next_after_seq,
            has_more,
        })
    }
}

/// Format discriminator for sealed immutable archives in `memoria_archives`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Mmba0002,
    Mmba0001,
    #[serde(alias = "tar.gz")]
    TarGz,
    SnapshotV1,
}

impl ArchiveFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mmba0002 => "mmba0002",
            Self::Mmba0001 => "mmba0001",
            Self::TarGz => "tar_gz",
            Self::SnapshotV1 => "snapshot_v1",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim() {
            "mmba0002" => Ok(Self::Mmba0002),
            "mmba0001" => Ok(Self::Mmba0001),
            "tar_gz" | "tar.gz" => Ok(Self::TarGz),
            "snapshot_v1" => Ok(Self::SnapshotV1),
            other => Err(format!("unknown ArchiveFormat '{other}'")),
        }
    }
}

/// Request to atomically seal an immutable archive referencing 1..=256 ordered chunk object keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSealRequest {
    pub archive_id: String,
    #[serde(alias = "archive_format")]
    pub format: ArchiveFormat,
    pub archive_sha256: String,
    pub total_bytes: u64,
    pub chunk_keys: Vec<String>,
    #[serde(default)]
    pub record_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_record_id: Option<String>,
    #[serde(default = "default_empty_json_object")]
    pub metadata: Value,
}

impl ArchiveSealRequest {
    pub fn verify(&self) -> Result<()> {
        validate_archive_id(&self.archive_id)?;
        validate_sha256_hex("archive_sha256", &self.archive_sha256)?;
        if self.chunk_keys.is_empty() || self.chunk_keys.len() > MAX_ARCHIVE_CHUNKS {
            return Err(format!(
                "MEMORIA_ARCHIVE_INVALID: archive '{}' must reference 1..={} chunks, got {}",
                self.archive_id,
                MAX_ARCHIVE_CHUNKS,
                self.chunk_keys.len()
            ));
        }
        for key in &self.chunk_keys {
            validate_object_key(key)?;
        }
        Ok(())
    }
}

/// Sealed immutable archive catalog record persisted in `memoria_archives`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRecord {
    pub archive_id: String,
    #[serde(alias = "archive_format")]
    pub format: ArchiveFormat,
    pub archive_sha256: String,
    pub total_bytes: u64,
    pub chunk_keys: Vec<String>,
    #[serde(default)]
    pub record_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_record_id: Option<String>,
    #[serde(default = "default_empty_json_object")]
    pub metadata: Value,
    #[serde(default)]
    pub sealed_by: String,
    #[serde(default)]
    pub sealed_at: String,
}

/// Bounded archive listing query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveListQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<ArchiveFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default = "default_list_limit")]
    pub limit: usize,
}

impl Default for ArchiveListQuery {
    fn default() -> Self {
        Self {
            prefix: None,
            format: None,
            cursor: None,
            limit: default_list_limit(),
        }
    }
}

/// Paginated result returned by `MemoriaStorageBackend::list_archives`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveListPage {
    pub archives: Vec<ArchiveRecord>,
    pub next_cursor: Option<String>,
    pub truncated: bool,
}

/// Optional application hints attached to a `GlacierV2Record` lookup row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordIndexHints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub extra_terms: Vec<String>,
}

/// Narrow indexed lookup row persisted alongside binary segments for 1-RTT queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLookupRow {
    pub record_id: RecordId,
    pub plane: DatagramPlane,
    #[serde(default)]
    pub sensitivity: Option<u8>,
    pub metadata_bits: u32,
    pub metadata_present: u16,
    pub status: GlacierBitemporalStatus,
    #[serde(default)]
    pub valid_from_unix: Option<u64>,
    #[serde(default)]
    pub valid_until_unix: Option<u64>,
    pub recorded_at_unix: u64,
    pub redacted: bool,
    pub writer_id: String,
    #[serde(default)]
    pub entry_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub merge_key: Option<String>,
    #[serde(default)]
    pub supersedes_id: Option<String>,
    pub object_key: String,
    #[serde(default)]
    pub block_idx: u32,
    #[serde(default)]
    pub overflow_sha256: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub search_terms: Vec<String>,
    #[serde(default)]
    pub labels: Vec<u32>,
}

impl RecordLookupRow {
    /// Derive a canonical lookup row directly from a validated `GlacierV2Record`.
    pub fn from_v2_record(
        writer_id: &str,
        object_key: &str,
        rec: &GlacierV2Record,
        hints: &RecordIndexHints,
    ) -> Result<Self> {
        Self::from_v2_record_with_overflow(writer_id, object_key, rec, None, hints)
    }

    /// Derive a canonical lookup row from a validated `GlacierV2Record` and optional verified
    /// UTF-8 overflow body so tail-only tokens beyond the 240-byte inline datagram prefix remain
    /// searchable (#311).
    pub fn from_v2_record_with_overflow(
        writer_id: &str,
        object_key: &str,
        rec: &GlacierV2Record,
        overflow_bytes: Option<&[u8]>,
        hints: &RecordIndexHints,
    ) -> Result<Self> {
        rec.validate()?;
        let sensitivity = rec.sensitivity()?.map(|s| s as u8);
        let (status, valid_from_unix, valid_until_unix, recorded_at_unix) =
            if let Some(ref bt) = rec.bitemporal {
                (
                    bt.status,
                    bt.valid_from_unix,
                    bt.valid_until_unix,
                    bt.recorded_at_unix,
                )
            } else {
                (GlacierBitemporalStatus::Active, None, None, rec.time_unix)
            };

        let mut terms_set: BTreeSet<String> = normalize_words(&rec.payload).into_iter().collect();
        if let Some(ov) = overflow_bytes {
            if let Ok(full_text) = std::str::from_utf8(ov) {
                for w in normalize_words(full_text) {
                    terms_set.insert(w);
                }
            }
        }
        if let Some(ref title) = hints.title {
            for w in normalize_words(title) {
                terms_set.insert(w);
            }
        }
        for extra in &hints.extra_terms {
            for w in normalize_words(extra) {
                terms_set.insert(w);
            }
        }
        let search_terms: Vec<String> = terms_set.into_iter().take(4096).collect();

        Ok(Self {
            record_id: rec.record_id,
            plane: rec.plane,
            sensitivity,
            metadata_bits: rec.metadata_bits,
            metadata_present: rec.metadata_present,
            status,
            valid_from_unix,
            valid_until_unix,
            recorded_at_unix,
            redacted: rec.redacted,
            writer_id: writer_id.to_owned(),
            entry_id: hints.entry_id.clone(),
            scope: hints.scope.clone(),
            merge_key: hints.merge_key.clone(),
            supersedes_id: hints.supersedes_id.clone(),
            object_key: object_key.to_owned(),
            block_idx: 0,
            overflow_sha256: rec.overflow_sha256.clone(),
            title: hints.title.clone().unwrap_or_default(),
            search_terms,
            labels: rec.labels.clone(),
        })
    }

    pub fn metadata(&self) -> Result<Metadata> {
        let mut raw = [0u8; 6];
        raw[..4].copy_from_slice(&self.metadata_bits.to_le_bytes());
        raw[4..6].copy_from_slice(&self.metadata_present.to_le_bytes());
        Metadata::decode(raw).map_err(|e| format!("invalid lookup row metadata: {e:?}"))
    }
}

/// Indexed 1-RTT record lookup query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLookupQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_plane: Option<DatagramPlane>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub record_ids: Vec<RecordId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_label: Option<u32>,
    #[serde(default)]
    pub terms: Vec<String>,
    #[serde(default)]
    pub include_withdrawn: bool,
    #[serde(default)]
    pub include_redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_unix: Option<u64>,
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub include_objects: bool,
}

/// Adjacency edge query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeLookupQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default = "default_true")]
    pub active_only: bool,
    #[serde(default)]
    pub limit: usize,
}

fn default_true() -> bool {
    true
}

/// Complete atomic transaction request sent in 1 RTT.
#[derive(Clone, Debug, Default)]
pub struct AtomicCommitRequest {
    pub objects: Vec<BinaryObjectRecord>,
    pub ref_ops: Vec<StorageRefCasOp>,
    pub ledger_appends: Vec<LedgerAppendRequest>,
    pub archive_seals: Vec<ArchiveSealRequest>,
    pub index_rows: Vec<RecordLookupRow>,
    pub edges: Vec<EdgeRecord>,
    pub idempotency_key: Option<String>,
    pub actor: String,
    pub repository_scope: Option<String>,
    pub message: String,
}

impl AtomicCommitRequest {
    pub fn validate_limits(&self) -> Result<()> {
        if self.objects.len() > MAX_OBJECTS_PER_COMMIT {
            return Err(format!(
                "MEMORIA_COMMIT_LIMIT: {} objects exceeds max {}",
                self.objects.len(),
                MAX_OBJECTS_PER_COMMIT
            ));
        }
        if self.ref_ops.len() > MAX_REF_CAS_PER_COMMIT {
            return Err(format!(
                "MEMORIA_COMMIT_LIMIT: {} ref_ops exceeds max {}",
                self.ref_ops.len(),
                MAX_REF_CAS_PER_COMMIT
            ));
        }
        let mut names = BTreeSet::new();
        for op in &self.ref_ops {
            let name = match op {
                StorageRefCasOp::Update { ref_name, .. }
                | StorageRefCasOp::Delete { ref_name, .. } => ref_name,
            };
            if !names.insert(name) {
                return Err(format!(
                    "MEMORIA_CAS_CONFLICT: duplicate operation for '{name}'"
                ));
            }
        }
        if self.ledger_appends.len() > MAX_LEDGER_APPENDS_PER_COMMIT {
            return Err(format!(
                "MEMORIA_COMMIT_LIMIT: {} ledger_appends exceeds max {}",
                self.ledger_appends.len(),
                MAX_LEDGER_APPENDS_PER_COMMIT
            ));
        }
        if self.archive_seals.len() > MAX_ARCHIVE_SEALS_PER_COMMIT {
            return Err(format!(
                "MEMORIA_COMMIT_LIMIT: {} archive_seals exceeds max {}",
                self.archive_seals.len(),
                MAX_ARCHIVE_SEALS_PER_COMMIT
            ));
        }
        if let Some(ref key) = self.idempotency_key {
            if key.trim().is_empty() || key.len() > 256 {
                return Err("invalid commit idempotency_key".into());
            }
        }
        for obj in &self.objects {
            obj.verify()?;
        }
        for op in &self.ref_ops {
            match op {
                StorageRefCasOp::Update { ref_name, .. }
                | StorageRefCasOp::Delete { ref_name, .. } => {
                    validate_storage_ref_name(ref_name)?;
                }
            }
        }
        for append in &self.ledger_appends {
            append.verify()?;
        }
        for seal in &self.archive_seals {
            seal.verify()?;
        }
        Ok(())
    }

    /// Canonical SHA-256 fingerprint of commit inputs for commit-level idempotency verification.
    pub fn canonical_digest(&self) -> String {
        let payload = self.to_wire_json();
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        sha256_hex(&bytes)
    }

    pub fn to_wire_json(&self) -> Value {
        json!({
            "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
            "objects": self.objects.iter().map(BinaryObjectRecord::to_wire_json).collect::<Vec<_>>(),
            "ref_ops": self.ref_ops,
            "ledger_appends": self.ledger_appends.iter().map(LedgerAppendRequest::to_wire_json).collect::<Vec<_>>(),
            "archive_seals": self.archive_seals,
            "index_rows": self.index_rows,
            "edges": self.edges,
            "idempotency_key": self.idempotency_key,
            "actor": self.actor,
            "repository_scope": self.repository_scope,
            "message": self.message,
        })
    }
}

/// Receipt returned from a successful atomic commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicCommitResponse {
    pub commit_revision: u64,
    pub objects_written: usize,
    pub bytes_written: u64,
    pub refs: Vec<RefState>,
    pub ledger_entries: Vec<LedgerEntry>,
    pub archives_sealed: Vec<ArchiveRecord>,
    pub index_rows_upserted: usize,
    pub edges_upserted: usize,
}

impl AtomicCommitResponse {
    /// Require positive, one-to-one evidence of each update before returning
    /// success. Deleted names are absent from the update receipt by design.
    pub fn verify_ref_updates(&self, requested: &[StorageRefCasOp]) -> Result<()> {
        let invalid = || "MEMORIA_PUBLICATION_UNVERIFIED: inconsistent ref receipt".to_owned();
        let mut returned = BTreeMap::new();
        for r in &self.refs {
            if r.generation == 0 || returned.insert(&r.ref_name, r).is_some() {
                return Err(invalid());
            }
        }
        for op in requested {
            if let StorageRefCasOp::Update {
                ref_name,
                new_oid,
                expected_generation,
                ..
            } = op
            {
                let r = returned.remove(ref_name).ok_or_else(invalid)?;
                if r.target_oid != *new_oid
                    || expected_generation.is_some_and(|g| g.checked_add(1) != Some(r.generation))
                {
                    return Err(invalid());
                }
            }
        }
        if !returned.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn to_wire_json(&self) -> Value {
        json!({
            "ok": true,
            "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
            "commit_revision": self.commit_revision,
            "objects_written": self.objects_written,
            "bytes_written": self.bytes_written,
            "refs": self.refs,
            "ledger_entries": self.ledger_entries.iter().map(LedgerEntry::to_wire_json).collect::<Vec<_>>(),
            "archives_sealed": self.archives_sealed,
            "index_rows_upserted": self.index_rows_upserted,
            "edges_upserted": self.edges_upserted,
        })
    }

    pub fn from_wire_json(v: &Value) -> Result<Self> {
        let commit_revision = v.get("commit_revision").and_then(Value::as_u64).unwrap_or(0);
        let objects_written = v
            .get("objects_written")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let bytes_written = v.get("bytes_written").and_then(Value::as_u64).unwrap_or(0);
        let refs: Vec<RefState> = v
            .get("refs")
            .cloned()
            .filter(|x| !x.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid commit refs: {e}"))?
            .unwrap_or_default();
        let mut ledger_entries = Vec::new();
        if let Some(arr) = v.get("ledger_entries").and_then(Value::as_array) {
            for ev in arr {
                ledger_entries.push(LedgerEntry::from_wire_json(ev)?);
            }
        }
        let archives_sealed: Vec<ArchiveRecord> = v
            .get("archives_sealed")
            .cloned()
            .filter(|x| !x.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid commit archives_sealed: {e}"))?
            .unwrap_or_default();
        let index_rows_upserted = v
            .get("index_rows_upserted")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let edges_upserted = v
            .get("edges_upserted")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        Ok(Self {
            commit_revision,
            objects_written,
            bytes_written,
            refs,
            ledger_entries,
            archives_sealed,
            index_rows_upserted,
            edges_upserted,
        })
    }
}

/// Batched 1-RTT read request across objects, object heads/lists, refs, ledgers, archives,
/// Glacier v2 records, and adjacency edges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadLookupRequest {
    #[serde(default)]
    pub object_keys: Vec<String>,
    #[serde(default)]
    pub object_sha256s: Vec<String>,
    /// When true, `object_keys` and `object_sha256s` return zero-body `object_heads` only.
    #[serde(default)]
    pub head_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_list: Option<ObjectListQuery>,
    #[serde(default)]
    pub ref_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_read: Option<LedgerReadQuery>,
    #[serde(default)]
    pub archive_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_list: Option<ArchiveListQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_query: Option<RecordLookupQuery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_query: Option<EdgeLookupQuery>,
}

/// Batched 1-RTT read response.
#[derive(Clone, Debug, Default)]
pub struct ReadLookupResponse {
    pub objects: Vec<BinaryObjectRecord>,
    pub object_heads: Vec<ObjectHead>,
    pub object_list_next_cursor: Option<String>,
    pub object_list_truncated: bool,
    pub refs: Vec<RefState>,
    pub ledger_page: Option<LedgerPage>,
    pub archives: Vec<ArchiveRecord>,
    pub archive_list_next_cursor: Option<String>,
    pub archive_list_truncated: bool,
    pub records: Vec<RecordLookupRow>,
    pub edges: Vec<EdgeRecord>,
}

/// Receipt returned by `MemoriaStorageBackend::put_v2_record`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeCaptureReceipt {
    pub backend: MemoriaBackendKind,
    pub record_id: RecordId,
    pub writer_id: String,
    pub object_key: String,
    pub content_sha256: String,
    pub overflow_sha256: Option<String>,
    pub writer_ref: String,
    pub ref_generation: u64,
    pub bytes_written: u64,
}

// ============================================================================
// Storage Backend Trait
// ============================================================================

/// Pluggable storage backend trait shared by local Git/FS, in-memory, and cloud object stores.
pub trait MemoriaStorageBackend: Send + Sync {
    fn backend_kind(&self) -> MemoriaBackendKind;

    fn requires_git_gates(&self) -> bool {
        self.backend_kind().requires_git_gates()
    }

    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse>;

    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse>;

    fn put_object(&self, obj: BinaryObjectRecord, actor: &str) -> Result<AtomicCommitResponse> {
        let key = obj.object_key.clone();
        self.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            actor: actor.to_owned(),
            message: format!("memoria put object {key}"),
            ..Default::default()
        })
    }

    fn get_object(&self, object_key: &str) -> Result<Option<BinaryObjectRecord>> {
        validate_object_key(object_key)?;
        let resp = self.read_batch(&ReadLookupRequest {
            object_keys: vec![object_key.to_owned()],
            ..Default::default()
        })?;
        let obj = resp
            .objects
            .into_iter()
            .find(|o| o.object_key == object_key);
        if let Some(ref o) = obj {
            o.verify()?;
        }
        Ok(obj)
    }

    /// Zero-body S3-style `HEAD` across one or more object keys.
    fn head_objects(&self, keys: &[&str]) -> Result<Vec<ObjectHead>> {
        let mut owned = Vec::with_capacity(keys.len());
        for &k in keys {
            validate_object_key(k)?;
            owned.push(k.to_owned());
        }
        let resp = self.read_batch(&ReadLookupRequest {
            object_keys: owned,
            head_only: true,
            ..Default::default()
        })?;
        Ok(resp.object_heads)
    }

    /// Bounded S3-style `ListObjectsV2` with optional prefix, kind, cursor, and data fetch.
    fn list_objects(&self, query: ObjectListQuery) -> Result<ObjectListPage> {
        let resp = self.read_batch(&ReadLookupRequest {
            object_list: Some(query),
            ..Default::default()
        })?;
        for obj in &resp.objects {
            obj.verify()?;
        }
        Ok(ObjectListPage {
            heads: resp.object_heads,
            objects: resp.objects,
            next_cursor: resp.object_list_next_cursor,
            truncated: resp.object_list_truncated,
        })
    }

    /// Append a single entry to a hash-chained append-only ledger.
    fn append_ledger(&self, append: LedgerAppendRequest, actor: &str) -> Result<LedgerEntry> {
        append.verify()?;
        let ledger_name = append.ledger_name.clone();
        let resp = self.commit_atomic(&AtomicCommitRequest {
            ledger_appends: vec![append],
            actor: actor.to_owned(),
            message: format!("memoria ledger append {ledger_name}"),
            ..Default::default()
        })?;
        let entry = resp
            .ledger_entries
            .into_iter()
            .next()
            .ok_or_else(|| format!("backend returned no ledger entry for '{ledger_name}'"))?;
        entry.verify_integrity()?;
        Ok(entry)
    }

    /// Stream and fail-closed verify a bounded hash-chained ledger page.
    fn stream_ledger(&self, query: LedgerReadQuery) -> Result<LedgerPage> {
        validate_ledger_name(&query.ledger_name)?;
        let resp = self.read_batch(&ReadLookupRequest {
            ledger_read: Some(query.clone()),
            ..Default::default()
        })?;
        let page = resp.ledger_page.unwrap_or_else(|| LedgerPage {
            ledger_name: query.ledger_name.clone(),
            entries: Vec::new(),
            head_seq: 0,
            head_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
            next_after_seq: query.after_seq,
            has_more: false,
        });
        page.verify_against_query(&query)?;
        Ok(page)
    }

    /// Atomically commit objects (optional) and seal an immutable archive manifest.
    fn seal_archive(
        &self,
        req: ArchiveSealRequest,
        objects: Vec<BinaryObjectRecord>,
        actor: &str,
    ) -> Result<ArchiveRecord> {
        req.verify()?;
        let archive_id = req.archive_id.clone();
        let resp = self.commit_atomic(&AtomicCommitRequest {
            objects,
            archive_seals: vec![req],
            actor: actor.to_owned(),
            message: format!("memoria seal archive {archive_id}"),
            ..Default::default()
        })?;
        resp.archives_sealed
            .into_iter()
            .find(|a| a.archive_id == archive_id)
            .ok_or_else(|| format!("backend returned no archive record for '{archive_id}'"))
    }

    /// Transparently split an arbitrarily large archive payload (>1 MiB supported, up to
    /// `MAX_ARCHIVE_CHUNKS * MAX_NATIVE_OBJECT_BYTES`) into deterministic content-addressed
    /// `ArchiveChunk` objects and seal an immutable `ArchiveRecord`.
    #[allow(clippy::too_many_arguments)]
    fn seal_chunked_archive(
        &self,
        archive_id: &str,
        format: ArchiveFormat,
        payload: &[u8],
        record_count: u64,
        min_record_id: Option<String>,
        max_record_id: Option<String>,
        metadata: Value,
        actor: &str,
    ) -> Result<ArchiveRecord> {
        self.seal_chunked_archive_with_chunk_size(
            archive_id,
            format,
            payload,
            MAX_NATIVE_OBJECT_BYTES,
            record_count,
            min_record_id,
            max_record_id,
            metadata,
            actor,
        )
    }

    /// Deterministic chunked archive sealing with an explicit `chunk_size` (`1..=MAX_NATIVE_OBJECT_BYTES`).
    #[allow(clippy::too_many_arguments)]
    fn seal_chunked_archive_with_chunk_size(
        &self,
        archive_id: &str,
        format: ArchiveFormat,
        payload: &[u8],
        chunk_size: usize,
        record_count: u64,
        min_record_id: Option<String>,
        max_record_id: Option<String>,
        metadata: Value,
        actor: &str,
    ) -> Result<ArchiveRecord> {
        validate_archive_id(archive_id)?;
        if chunk_size == 0 || chunk_size > MAX_NATIVE_OBJECT_BYTES {
            return Err(format!(
                "invalid chunk_size {chunk_size} (must be 1..={MAX_NATIVE_OBJECT_BYTES})"
            ));
        }
        let archive_sha256 = sha256_hex(payload);
        let slices: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(chunk_size).collect()
        };
        if slices.len() > MAX_ARCHIVE_CHUNKS {
            return Err(format!(
                "MEMORIA_ARCHIVE_TOO_MANY_CHUNKS: archive '{}' requires {} chunks (max {})",
                archive_id,
                slices.len(),
                MAX_ARCHIVE_CHUNKS
            ));
        }

        let mut chunk_objs = Vec::with_capacity(slices.len());
        let mut chunk_keys = Vec::with_capacity(slices.len());
        for (idx, slice) in slices.iter().enumerate() {
            let csha = sha256_hex(slice);
            let key = format!("archives/chunks/{archive_id}/{idx:04}-{}.chunk", &csha[..16]);
            let obj = BinaryObjectRecord::new(&key, StoredObjectKind::ArchiveChunk, slice.to_vec())?
                .with_metadata(json!({
                    "archive_id": archive_id,
                    "chunk_index": idx,
                    "chunk_count": slices.len(),
                }));
            chunk_keys.push(key);
            chunk_objs.push(obj);
        }

        let seal = ArchiveSealRequest {
            archive_id: archive_id.to_owned(),
            format,
            archive_sha256,
            total_bytes: payload.len() as u64,
            chunk_keys,
            record_count,
            min_record_id,
            max_record_id,
            metadata,
        };

        // For hosted cloud HTTP transport (`CloudObjectStore`), bound each write batch to <= 1 MiB
        // raw payload (~1.39 MiB base64 JSON) so every `/cloud-control` POST stays strictly inside
        // the 1.5 MiB proxy/edge request cap (#244). Local/in-memory backends preserve 2 MiB batching.
        let max_raw_bytes_per_batch = if self.backend_kind() == MemoriaBackendKind::CloudObjectStore
        {
            MAX_NATIVE_OBJECT_BYTES
        } else {
            MAX_NATIVE_OBJECT_BYTES * 2
        };
        let mut batches: Vec<Vec<BinaryObjectRecord>> = Vec::new();
        let mut cur_batch: Vec<BinaryObjectRecord> = Vec::new();
        let mut cur_bytes: usize = 0;
        for obj in chunk_objs {
            if !cur_batch.is_empty()
                && (cur_batch.len() >= MAX_OBJECTS_PER_COMMIT
                    || cur_bytes.saturating_add(obj.byte_len) > max_raw_bytes_per_batch)
            {
                batches.push(cur_batch);
                cur_batch = Vec::new();
                cur_bytes = 0;
            }
            cur_bytes = cur_bytes.saturating_add(obj.byte_len);
            cur_batch.push(obj);
        }
        if !cur_batch.is_empty() {
            batches.push(cur_batch);
        }

        let last_batch = batches.pop().unwrap_or_default();
        for batch in batches {
            self.commit_atomic(&AtomicCommitRequest {
                objects: batch,
                actor: actor.to_owned(),
                message: format!("memoria archive chunks batch {archive_id}"),
                ..Default::default()
            })?;
        }
        self.seal_archive(seal, last_batch, actor)
    }

    /// Fetch an archive manifest, download and verify every chunk's SHA-256, reassemble the
    /// exact byte stream, and fail-closed verify the full `archive_sha256` and `total_bytes`.
    fn read_reassembled_archive(&self, archive_id: &str) -> Result<(ArchiveRecord, Vec<u8>)> {
        let record = self
            .get_archive(archive_id)?
            .ok_or_else(|| format!("MEMORIA_ARCHIVE_NOT_FOUND: archive '{archive_id}' not found"))?;
        if record.chunk_keys.is_empty() || record.chunk_keys.len() > MAX_ARCHIVE_CHUNKS {
            return Err(format!(
                "MEMORIA_ARCHIVE_CORRUPT: archive '{}' has invalid chunk count {}",
                archive_id,
                record.chunk_keys.len()
            ));
        }

        // Bound each read batch to <= 2 chunks when payloads exceed 1 MiB so every HTTP
        // response stays cleanly inside the 4 MiB wire budget.
        let read_batch_size = if record.total_bytes > MAX_NATIVE_OBJECT_BYTES as u64 {
            2
        } else {
            MAX_OBJECTS_PER_COMMIT
        };
        let mut reassembled = Vec::with_capacity(record.total_bytes as usize);
        for batch in record.chunk_keys.chunks(read_batch_size) {
            let resp = self.read_batch(&ReadLookupRequest {
                object_keys: batch.to_vec(),
                ..Default::default()
            })?;
            let mut by_key: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
            for obj in resp.objects {
                obj.verify()?;
                by_key.insert(obj.object_key.clone(), obj);
            }
            for key in batch {
                let obj = by_key.get(key).ok_or_else(|| {
                    format!(
                        "MEMORIA_ARCHIVE_CORRUPT: archive '{}' missing chunk '{}'",
                        archive_id, key
                    )
                })?;
                reassembled.extend_from_slice(&obj.bytes);
            }
        }

        if reassembled.len() as u64 != record.total_bytes {
            return Err(format!(
                "MEMORIA_ARCHIVE_CORRUPT: archive '{}' reassembled {} bytes != expected {}",
                archive_id,
                reassembled.len(),
                record.total_bytes
            ));
        }
        let actual_sha = sha256_hex(&reassembled);
        if actual_sha != record.archive_sha256 {
            return Err(format!(
                "MEMORIA_ARCHIVE_CORRUPT: archive '{}' sha256 mismatch: expected {}, got {}",
                archive_id, record.archive_sha256, actual_sha
            ));
        }
        Ok((record, reassembled))
    }

    fn get_archive(&self, archive_id: &str) -> Result<Option<ArchiveRecord>> {
        validate_archive_id(archive_id)?;
        let resp = self.read_batch(&ReadLookupRequest {
            archive_ids: vec![archive_id.to_owned()],
            ..Default::default()
        })?;
        Ok(resp
            .archives
            .into_iter()
            .find(|a| a.archive_id == archive_id))
    }

    fn list_archives(&self, query: ArchiveListQuery) -> Result<ArchiveListPage> {
        let resp = self.read_batch(&ReadLookupRequest {
            archive_list: Some(query),
            ..Default::default()
        })?;
        Ok(ArchiveListPage {
            archives: resp.archives,
            next_cursor: resp.archive_list_next_cursor,
            truncated: resp.archive_list_truncated,
        })
    }

    /// Store a `GlacierV2Record` (plus optional content-addressed overflow blob) into a disjoint
    /// per-writer binary segment (`MSV20001`), index it for 1-RTT lookup, and atomically advance
    /// `refs/memoria/writers/<writer_id>`.
    fn put_v2_record(
        &self,
        writer_id: &str,
        mut rec: GlacierV2Record,
        overflow_bytes: Option<&[u8]>,
        hints: &RecordIndexHints,
        actor: &str,
    ) -> Result<NativeCaptureReceipt> {
        let clean_writer = sanitize_writer_id(writer_id)?;
        let mut objects = Vec::with_capacity(2);
        let mut overflow_sha = None;
        if let Some(blob) = overflow_bytes {
            let sha = sha256_hex(blob);
            let overflow_key = format!("aux/{}/{sha}.blob", &sha[..2]);
            let obj = BinaryObjectRecord::new(
                overflow_key,
                StoredObjectKind::OverflowBlob,
                blob.to_vec(),
            )?;
            rec.overflow_sha256 = Some(sha.clone());
            rec.overflow_len = blob.len() as u64;
            overflow_sha = Some(sha);
            objects.push(obj);
        }
        rec.validate()?;

        let seg_key = format!(
            "active/writers/{clean_writer}/{}.seg",
            rec.record_id.to_hex()
        );
        let seg_bytes = encode_v2_records(&[rec.clone()]);
        let seg_obj =
            BinaryObjectRecord::new(&seg_key, StoredObjectKind::GlacierV2Segment, seg_bytes)?;
        let seg_sha = seg_obj.content_sha256.clone();
        objects.push(seg_obj);

        let index_row = RecordLookupRow::from_v2_record_with_overflow(
            &clean_writer,
            &seg_key,
            &rec,
            overflow_bytes,
            hints,
        )?;
        let writer_ref = format!("refs/memoria/writers/{clean_writer}");
        let prev = self.get_ref(&writer_ref)?;
        let ref_op = StorageRefCasOp::Update {
            ref_name: writer_ref.clone(),
            new_oid: seg_sha.clone(),
            expected_oid: prev.as_ref().map(|r| r.target_oid.clone()),
            expected_generation: prev.as_ref().map(|r| r.generation),
        };

        let commit = self.commit_atomic(&AtomicCommitRequest {
            objects,
            ref_ops: vec![ref_op],
            index_rows: vec![index_row],
            actor: actor.to_owned(),
            message: format!("memoria capture v2 {}", rec.record_id.to_hex()),
            ..Default::default()
        })?;
        let ref_generation = commit
            .refs
            .iter()
            .find(|r| r.ref_name == writer_ref)
            .map(|r| r.generation)
            .unwrap_or(1);

        Ok(NativeCaptureReceipt {
            backend: self.backend_kind(),
            record_id: rec.record_id,
            writer_id: clean_writer,
            object_key: seg_key,
            content_sha256: seg_sha,
            overflow_sha256: overflow_sha,
            writer_ref,
            ref_generation,
            bytes_written: commit.bytes_written,
        })
    }

    /// Atomically supersede an existing `target_id` with `replacement` (plus optional full UTF-8
    /// overflow blob), clearing stale overflow on short replacements, preserving `target_id`'s
    /// original immutable segment/overflow objects for historical lookup, marking `target_id`'s
    /// lookup row `Superseded` so old-tail current queries exclude it, and enforcing single-winner
    /// CAS via `refs/memoria/records/<target_hex>/superseded` against competing successors (#311).
    fn supersede_v2_record(
        &self,
        writer_id: &str,
        target_id: RecordId,
        mut replacement: GlacierV2Record,
        overflow_bytes: Option<&[u8]>,
        hints: &RecordIndexHints,
        actor: &str,
    ) -> Result<NativeCaptureReceipt> {
        let clean_writer = sanitize_writer_id(writer_id)?;
        let target_hex = target_id.to_hex();
        let target_resp = self.read_batch(&ReadLookupRequest {
            record_query: Some(RecordLookupQuery {
                record_ids: vec![target_id],
                include_withdrawn: true,
                include_redacted: true,
                limit: 8,
                include_objects: true,
                ..Default::default()
            }),
            ..Default::default()
        })?;
        let mut target_row = target_resp
            .records
            .into_iter()
            .find(|r| r.record_id == target_id)
            .ok_or_else(|| format!("target record '{target_hex}' not found"))?;
        if target_row.redacted {
            return Err(format!(
                "MEMORIA_TARGET_REDACTED: target record '{target_hex}' is redacted and cannot be superseded"
            ));
        }
        if target_row.status == GlacierBitemporalStatus::Superseded {
            return Err(format!(
                "MEMORIA_TARGET_ALREADY_SUPERSEDED: target record '{target_hex}' already has an accepted successor"
            ));
        }
        target_row.status = GlacierBitemporalStatus::Superseded;

        let mut objects = Vec::with_capacity(2);
        let mut overflow_sha = None;
        if let Some(blob) = overflow_bytes {
            let sha = sha256_hex(blob);
            let overflow_key = format!("aux/{}/{sha}.blob", &sha[..2]);
            let obj = BinaryObjectRecord::new(
                overflow_key,
                StoredObjectKind::OverflowBlob,
                blob.to_vec(),
            )?;
            replacement.overflow_sha256 = Some(sha.clone());
            replacement.overflow_len = blob.len() as u64;
            overflow_sha = Some(sha);
            objects.push(obj);
        } else {
            replacement.overflow_sha256 = None;
            replacement.overflow_len = 0;
        }
        replacement.validate()?;

        let seg_key = format!(
            "active/writers/{clean_writer}/{}.seg",
            replacement.record_id.to_hex()
        );
        let seg_bytes = encode_v2_records(&[replacement.clone()]);
        let seg_obj =
            BinaryObjectRecord::new(&seg_key, StoredObjectKind::GlacierV2Segment, seg_bytes)?;
        let seg_sha = seg_obj.content_sha256.clone();
        objects.push(seg_obj);

        let mut next_hints = hints.clone();
        if next_hints.supersedes_id.is_none() {
            next_hints.supersedes_id = Some(target_hex.clone());
        }
        let new_row = RecordLookupRow::from_v2_record_with_overflow(
            &clean_writer,
            &seg_key,
            &replacement,
            overflow_bytes,
            &next_hints,
        )?;

        let writer_ref = format!("refs/memoria/writers/{clean_writer}");
        let prev = self.get_ref(&writer_ref)?;
        let writer_ref_op = StorageRefCasOp::Update {
            ref_name: writer_ref.clone(),
            new_oid: seg_sha.clone(),
            expected_oid: prev.as_ref().map(|r| r.target_oid.clone()),
            expected_generation: prev.as_ref().map(|r| r.generation),
        };
        let supersede_ref = format!("refs/memoria/records/{target_hex}/superseded");
        let supersede_ref_op = StorageRefCasOp::Update {
            ref_name: supersede_ref,
            new_oid: seg_sha.clone(),
            expected_oid: None,
            expected_generation: None,
        };

        let commit = self.commit_atomic(&AtomicCommitRequest {
            objects,
            ref_ops: vec![writer_ref_op, supersede_ref_op],
            index_rows: vec![new_row, target_row],
            actor: actor.to_owned(),
            message: format!(
                "memoria supersede v2 {} -> {}",
                target_hex,
                replacement.record_id.to_hex()
            ),
            ..Default::default()
        })?;
        let ref_generation = commit
            .refs
            .iter()
            .find(|r| r.ref_name == writer_ref)
            .map(|r| r.generation)
            .unwrap_or(1);

        Ok(NativeCaptureReceipt {
            backend: self.backend_kind(),
            record_id: replacement.record_id,
            writer_id: clean_writer,
            object_key: seg_key,
            content_sha256: seg_sha,
            overflow_sha256: overflow_sha,
            writer_ref,
            ref_generation,
            bytes_written: commit.bytes_written,
        })
    }

    /// Execute a fail-closed 1-RTT Glacier v2 lookup and decode all matching binary segments.
    /// When `query.words` is non-empty and candidate records reference overflow blobs, verifies
    /// and inspects the full content-addressed overflow body instead of stopping at the 240-byte
    /// inline prefix (#311).
    fn query_v2_records(
        &self,
        query: &GlacierV2Query<'_>,
        scope: Option<&str>,
    ) -> Result<Vec<GlacierV2Record>> {
        let limit = if query.limit == 0 { 64 } else { query.limit };
        let norm_terms: Vec<String> = query
            .words
            .iter()
            .flat_map(|w| normalize_words(w))
            .collect();
        let lookup = RecordLookupQuery {
            required_plane: query.required_plane,
            max_sensitivity: query.max_sensitivity.map(|s| s as u8),
            record_ids: Vec::new(),
            entry_id: None,
            writer_id: None,
            scope: scope.map(str::to_owned),
            required_label: query.required_label,
            terms: norm_terms,
            include_withdrawn: query.include_withdrawn,
            include_redacted: query.include_redacted,
            as_of_unix: query.as_of_unix,
            limit: limit.saturating_mul(2).max(64),
            include_objects: true,
        };
        let resp = self.read_batch(&ReadLookupRequest {
            record_query: Some(lookup),
            ..Default::default()
        })?;

        let mut objs_by_key: BTreeMap<&str, &BinaryObjectRecord> = BTreeMap::new();
        for obj in &resp.objects {
            obj.verify()?;
            objs_by_key.insert(obj.object_key.as_str(), obj);
        }

        let mut decoded_candidates: Vec<(RecordLookupRow, GlacierV2Record)> = Vec::new();
        let mut redacted_ids: HashSet<RecordId> = HashSet::new();
        let mut overflow_shas_needed: BTreeSet<String> = BTreeSet::new();

        for row in &resp.records {
            if row.redacted {
                redacted_ids.insert(row.record_id);
            }
            if !query.include_withdrawn && row.status != GlacierBitemporalStatus::Active {
                continue;
            }
            let Some(obj) = objs_by_key.get(row.object_key.as_str()) else {
                continue;
            };
            for rec in decode_v2_records(&obj.bytes)? {
                if rec.record_id != row.record_id {
                    continue;
                }
                if rec.redacted {
                    redacted_ids.insert(rec.record_id);
                }
                if !query.words.is_empty() && !rec.redacted {
                    if let Some(ref sha) = rec.overflow_sha256 {
                        validate_sha256_hex("overflow_sha256", sha)?;
                        overflow_shas_needed.insert(sha.clone());
                    }
                }
                decoded_candidates.push((row.clone(), rec));
            }
        }

        // Batch-fetch and SHA-256-verify any overflow blobs required for full-body word matching (#311).
        let mut overflow_texts: BTreeMap<String, String> = BTreeMap::new();
        if !overflow_shas_needed.is_empty() {
            let keys: Vec<String> = overflow_shas_needed
                .iter()
                .map(|sha| format!("aux/{}/{sha}.blob", &sha[..2]))
                .collect();
            let shas: Vec<String> = overflow_shas_needed.iter().cloned().collect();
            let ov_resp = self.read_batch(&ReadLookupRequest {
                object_keys: keys,
                object_sha256s: shas,
                ..Default::default()
            })?;
            let mut by_sha: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
            for obj in ov_resp.objects {
                obj.verify()?;
                by_sha.insert(obj.content_sha256.clone(), obj);
            }
            for sha in &overflow_shas_needed {
                let obj = by_sha.get(sha).ok_or_else(|| {
                    format!("MEMORIA_OVERFLOW_MISSING: missing verified overflow blob {sha}")
                })?;
                let text = std::str::from_utf8(&obj.bytes)
                    .map_err(|e| format!("MEMORIA_OVERFLOW_INVALID_UTF8 ({sha}): {e}"))?;
                overflow_texts.insert(sha.clone(), text.to_owned());
            }
        }

        let mut by_id: BTreeMap<RecordId, GlacierV2Record> = BTreeMap::new();
        for (_row, rec) in decoded_candidates {
            let full_text = match rec.overflow_sha256.as_deref() {
                Some(sha) if !query.words.is_empty() && !rec.redacted => {
                    let txt = overflow_texts.get(sha).ok_or_else(|| {
                        format!("MEMORIA_OVERFLOW_MISSING: missing verified overflow blob {sha}")
                    })?;
                    if txt.len() as u64 != rec.overflow_len {
                        return Err(format!(
                            "MEMORIA_OVERFLOW_CORRUPT: length mismatch for {sha}: expected {}, got {}",
                            rec.overflow_len,
                            txt.len()
                        ));
                    }
                    Some(txt.as_str())
                }
                _ => None,
            };
            if !record_matches_v2_with_overflow(&rec, full_text, query) {
                continue;
            }
            match by_id.get(&rec.record_id) {
                Some(prev) if prev.redacted && !rec.redacted => {}
                _ => {
                    by_id.insert(rec.record_id, rec);
                }
            }
        }
        if !query.include_redacted {
            by_id.retain(|id, rec| !rec.redacted && !redacted_ids.contains(id));
        }
        let mut out: Vec<GlacierV2Record> = by_id.into_values().collect();
        out.sort_by(|a, b| {
            b.time_unix
                .cmp(&a.time_unix)
                .then_with(|| a.record_id.cmp(&b.record_id))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Exact 128-bit `RecordId` lookup returning the SHA-256-verified decoded `GlacierV2Record`
    /// while preserving redaction anti-resurrection.
    fn get_v2_record(&self, id: RecordId) -> Result<Option<GlacierV2Record>> {
        let resp = self.read_batch(&ReadLookupRequest {
            record_query: Some(RecordLookupQuery {
                record_ids: vec![id],
                include_withdrawn: true,
                include_redacted: true,
                limit: 8,
                include_objects: true,
                ..Default::default()
            }),
            ..Default::default()
        })?;
        let mut best: Option<GlacierV2Record> = None;
        for obj in &resp.objects {
            obj.verify()?;
            for rec in decode_v2_records(&obj.bytes)? {
                if rec.record_id != id {
                    continue;
                }
                match &best {
                    Some(prev) if prev.redacted && !rec.redacted => {}
                    _ => best = Some(rec),
                }
            }
        }
        Ok(best)
    }

    /// Fetch and SHA-256-verify a content-addressed overflow blob.
    fn get_overflow_blob_verified(&self, expected_sha256: &str) -> Result<Vec<u8>> {
        validate_sha256_hex("overflow_sha256", expected_sha256)?;
        let key = format!("aux/{}/{expected_sha256}.blob", &expected_sha256[..2]);
        let resp = self.read_batch(&ReadLookupRequest {
            object_keys: vec![key],
            object_sha256s: vec![expected_sha256.to_owned()],
            ..Default::default()
        })?;
        let obj = resp
            .objects
            .into_iter()
            .find(|o| o.content_sha256 == expected_sha256)
            .ok_or_else(|| format!("missing overflow blob {expected_sha256}"))?;
        obj.verify()?;
        Ok(obj.bytes)
    }

    fn get_ref(&self, ref_name: &str) -> Result<Option<RefState>> {
        validate_storage_ref_name(ref_name)?;
        let resp = self.read_batch(&ReadLookupRequest {
            ref_names: vec![ref_name.to_owned()],
            ..Default::default()
        })?;
        Ok(resp.refs.into_iter().find(|r| r.ref_name == ref_name))
    }

    fn list_refs(&self, prefix: &str) -> Result<Vec<RefState>> {
        let resp = self.read_batch(&ReadLookupRequest {
            ref_prefix: Some(prefix.to_owned()),
            ..Default::default()
        })?;
        Ok(resp.refs)
    }

    fn upsert_edges(&self, edges: Vec<EdgeRecord>, actor: &str) -> Result<AtomicCommitResponse> {
        self.commit_atomic(&AtomicCommitRequest {
            edges,
            actor: actor.to_owned(),
            message: "memoria upsert edges".into(),
            ..Default::default()
        })
    }

    fn query_edges(&self, q: EdgeLookupQuery) -> Result<Vec<EdgeRecord>> {
        let resp = self.read_batch(&ReadLookupRequest {
            edge_query: Some(q),
            ..Default::default()
        })?;
        Ok(resp.edges)
    }
}

impl<B: MemoriaStorageBackend + ?Sized> MemoriaStorageBackend for Arc<B> {
    fn backend_kind(&self) -> MemoriaBackendKind {
        (**self).backend_kind()
    }

    fn requires_git_gates(&self) -> bool {
        (**self).requires_git_gates()
    }

    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse> {
        (**self).commit_atomic(req)
    }

    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse> {
        (**self).read_batch(req)
    }
}

fn record_matches_v2_with_overflow(
    rec: &GlacierV2Record,
    overflow_text: Option<&str>,
    q: &GlacierV2Query<'_>,
) -> bool {
    if !q.include_redacted && rec.redacted {
        return false;
    }
    if let Some(req_plane) = q.required_plane {
        if rec.plane != req_plane {
            return false;
        }
    }
    if let Some(max_sens) = q.max_sensitivity {
        match rec.sensitivity() {
            Ok(Some(s)) if (s as u8) <= (max_sens as u8) => {}
            _ => return false,
        }
    }
    if let Some(ref bt) = rec.bitemporal {
        if !q.include_withdrawn && bt.status != GlacierBitemporalStatus::Active {
            return false;
        }
        if let Some(as_of) = q.as_of_unix {
            if bt.valid_from_unix.is_some_and(|vf| as_of < vf) {
                return false;
            }
            if bt.valid_until_unix.is_some_and(|vu| as_of > vu) {
                return false;
            }
        }
    }
    if let Some(lid) = q.required_label {
        if !rec.labels.contains(&lid) {
            return false;
        }
    }
    if let Some(pred) = q.metadata_filter {
        match rec.metadata() {
            Ok(m) if pred.matches(m) => {}
            _ => return false,
        }
    }
    if !q.words.is_empty() {
        let mut rec_words: HashSet<String> = normalize_words(&rec.payload).into_iter().collect();
        if let Some(full) = overflow_text {
            for w in normalize_words(full) {
                rec_words.insert(w);
            }
        }
        for w in &q.words {
            for nw in normalize_words(w) {
                if !rec_words.contains(&nw) {
                    return false;
                }
            }
        }
    }
    true
}

fn row_matches_lookup(
    row: &RecordLookupRow,
    rq: &RecordLookupQuery,
    id_filter: &HashSet<RecordId>,
    norm_terms: &[String],
) -> bool {
    if !id_filter.is_empty() && !id_filter.contains(&row.record_id) {
        return false;
    }
    if let Some(ref eid) = rq.entry_id {
        if row.entry_id.as_deref() != Some(eid.as_str()) {
            return false;
        }
    }
    if let Some(ref w) = rq.writer_id {
        if &row.writer_id != w {
            return false;
        }
    }
    if let Some(ref sc) = rq.scope {
        if row.scope.as_deref() != Some(sc.as_str()) {
            return false;
        }
    }
    if let Some(plane) = rq.required_plane {
        if row.plane != plane {
            return false;
        }
    }
    if let Some(max_s) = rq.max_sensitivity {
        match row.sensitivity {
            Some(s) if s <= max_s => {}
            _ => return false,
        }
    }
    if !rq.include_redacted && row.redacted {
        return false;
    }
    if !rq.include_withdrawn && row.status != GlacierBitemporalStatus::Active {
        return false;
    }
    if let Some(as_of) = rq.as_of_unix {
        if row.valid_from_unix.is_some_and(|vf| as_of < vf) {
            return false;
        }
        if row.valid_until_unix.is_some_and(|vu| as_of > vu) {
            return false;
        }
    }
    if let Some(lid) = rq.required_label {
        if !row.labels.contains(&lid) {
            return false;
        }
    }
    if !norm_terms.is_empty()
        && !norm_terms
            .iter()
            .all(|t| row.search_terms.iter().any(|rt| rt == t))
    {
        return false;
    }
    true
}

// ============================================================================
// 1. Hosted Cloud Object Store Backend (`CloudObjectStoreBackend`)
// ============================================================================

/// Transport abstraction injected by the host runtime (e.g. DPoP-authenticated HTTPS RPC client
/// or in-process loopback harness). Keeps `memoria-core` zero-HTTP-dependency.
pub trait CloudRpcTransport: Send + Sync {
    /// Invoke `MEMORIA_WRITE_RPC` (`propodus_memoria_write_v1`) with a `memoria.object-store.v1` JSON payload.
    fn call_memoria_write(&self, payload: &Value) -> Result<Value>;
    /// Invoke `MEMORIA_READ_RPC` (`propodus_memoria_read_v1`) with a `memoria.object-store.v1` JSON payload.
    fn call_memoria_read(&self, payload: &Value) -> Result<Value>;
}

/// Backward-compatible dynamic transport alias.
pub type SupabaseRpcTransport = dyn CloudRpcTransport;

/// Cloud S3-style object + hash-chained ledger + immutable archive + multi-ref CAS backend
/// (`requires_git_gates() == false`). Fail-closed verifies every returned object SHA-256
/// and every returned ledger page's hash-chain integrity.
pub struct CloudObjectStoreBackend<T: CloudRpcTransport> {
    transport: T,
}

impl<T: CloudRpcTransport> CloudObjectStoreBackend<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: CloudRpcTransport> MemoriaStorageBackend for CloudObjectStoreBackend<T> {
    fn backend_kind(&self) -> MemoriaBackendKind {
        MemoriaBackendKind::CloudObjectStore
    }

    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse> {
        req.validate_limits()?;
        let wire = req.to_wire_json();
        let resp = self.transport.call_memoria_write(&wire)?;

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let detail = resp
                .get("detail")
                .or_else(|| resp.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("cloud atomic commit rejected");
            if resp.get("cas_conflict").and_then(Value::as_bool) == Some(true) {
                return Err(format!("MEMORIA_CAS_CONFLICT: {detail}"));
            }
            if resp
                .get("ledger_idempotency_conflict")
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Err(format!(
                    "MEMORIA_LEDGER_IDEMPOTENCY_CONFLICT: ledger_idempotency_conflict: {detail}"
                ));
            }
            if resp.get("object_exists").and_then(Value::as_bool) == Some(true) {
                return Err(format!("MEMORIA_OBJECT_EXISTS: {detail}"));
            }
            if resp.get("archive_conflict").and_then(Value::as_bool) == Some(true) {
                return Err(format!("MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT: {detail}"));
            }
            if resp
                .get("commit_idempotency_conflict")
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Err(format!("MEMORIA_COMMIT_IDEMPOTENCY_CONFLICT: {detail}"));
            }
            return Err(format!("MEMORIA_CLOUD_WRITE_ERROR: {detail}"));
        }

        let parsed = AtomicCommitResponse::from_wire_json(&resp)?;
        parsed.verify_ref_updates(&req.ref_ops)?;
        for entry in &parsed.ledger_entries {
            entry.verify_integrity()?;
        }
        Ok(parsed)
    }

    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse> {
        for k in &req.object_keys {
            validate_object_key(k)?;
        }
        for r in &req.ref_names {
            validate_storage_ref_name(r)?;
        }
        if let Some(ref lq) = req.ledger_read {
            validate_ledger_name(&lq.ledger_name)?;
        }
        for aid in &req.archive_ids {
            validate_archive_id(aid)?;
        }

        let wire = json!({
            "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
            "object_keys": req.object_keys,
            "object_sha256s": req.object_sha256s,
            "head_only": req.head_only,
            "object_list": req.object_list,
            "ref_names": req.ref_names,
            "ref_prefix": req.ref_prefix,
            "ledger_read": req.ledger_read,
            "archive_ids": req.archive_ids,
            "archive_list": req.archive_list,
            "record_query": req.record_query,
            "edge_query": req.edge_query,
        });
        let resp = self.transport.call_memoria_read(&wire)?;
        if resp.get("ok").and_then(Value::as_bool) == Some(false) {
            let detail = resp
                .get("detail")
                .or_else(|| resp.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("cloud read rejected");
            return Err(format!("MEMORIA_CLOUD_READ_ERROR: {detail}"));
        }

        let mut objects = Vec::new();
        if let Some(arr) = resp.get("objects").and_then(Value::as_array) {
            for ov in arr {
                // Fail-closed SHA-256 verification on every single returned object!
                objects.push(BinaryObjectRecord::from_wire_json(ov)?);
            }
        }
        let object_heads: Vec<ObjectHead> = resp
            .get("object_heads")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire object_heads: {e}"))?
            .unwrap_or_default();
        let object_list_next_cursor = resp
            .get("object_list_next_cursor")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let object_list_truncated = resp
            .get("object_list_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let refs: Vec<RefState> = resp
            .get("refs")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire refs: {e}"))?
            .unwrap_or_default();

        let ledger_page = match resp.get("ledger_page").filter(|v| !v.is_null()) {
            Some(lp_val) => {
                let page = LedgerPage::from_wire_json(lp_val)?;
                if let Some(ref lq) = req.ledger_read {
                    // Fail-closed hash-chain verification!
                    page.verify_against_query(lq)?;
                }
                Some(page)
            }
            None => None,
        };

        let archives: Vec<ArchiveRecord> = resp
            .get("archives")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire archives: {e}"))?
            .unwrap_or_default();
        let archive_list_next_cursor = resp
            .get("archive_list_next_cursor")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let archive_list_truncated = resp
            .get("archive_list_truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let records: Vec<RecordLookupRow> = resp
            .get("records")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire records: {e}"))?
            .unwrap_or_default();
        let edges: Vec<EdgeRecord> = resp
            .get("edges")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid wire edges: {e}"))?
            .unwrap_or_default();

        Ok(ReadLookupResponse {
            objects,
            object_heads,
            object_list_next_cursor,
            object_list_truncated,
            refs,
            ledger_page,
            archives,
            archive_list_next_cursor,
            archive_list_truncated,
            records,
            edges,
        })
    }
}

// ============================================================================
// 2. Deterministic In-Memory ACID Backend + Wire RPC Handlers
// ============================================================================

#[derive(Clone)]
struct StoredObjectSlot {
    record: BinaryObjectRecord,
    head: ObjectHead,
}

#[derive(Clone, Default)]
struct LedgerStore {
    entries: Vec<LedgerEntry>,
    idempotency: BTreeMap<String, usize>,
}

impl LedgerStore {
    fn head_seq(&self) -> u64 {
        self.entries.last().map(|e| e.seq).unwrap_or(0)
    }

    fn head_sha256(&self) -> &str {
        self.entries
            .last()
            .map(|e| e.entry_sha256.as_str())
            .unwrap_or(MEMORIA_LEDGER_GENESIS_SHA256)
    }
}

#[derive(Clone)]
struct CommitReceiptRecord {
    request_digest: String,
    response: AtomicCommitResponse,
}

#[derive(Default)]
struct InMemoryState {
    commit_revision: u64,
    objects_by_key: BTreeMap<String, StoredObjectSlot>,
    objects_by_sha: BTreeMap<String, String>,
    refs: BTreeMap<String, RefState>,
    deleted_generations: BTreeMap<String, u64>,
    ledgers: BTreeMap<String, LedgerStore>,
    archives: BTreeMap<String, ArchiveRecord>,
    index: BTreeMap<RecordId, RecordLookupRow>,
    edges: BTreeMap<(u32, u32, String), EdgeRecord>,
    commit_idempotency: BTreeMap<String, CommitReceiptRecord>,
}

/// Deterministic in-memory ACID backend with exact `memoria.object-store.v1` JSON wire handlers.
#[derive(Default)]
pub struct InMemoryBackend {
    state: RwLock<InMemoryState>,
}

impl InMemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Server-side wire handler for `MEMORIA_WRITE_RPC` (`memoria.object-store.v1`).
    pub fn handle_wire_write(&self, request: &Value) -> Result<Value> {
        let mut objects = Vec::new();
        if let Some(arr) = request.get("objects").and_then(Value::as_array) {
            for ov in arr {
                objects.push(BinaryObjectRecord::from_wire_json(ov)?);
            }
        }
        let ref_ops: Vec<StorageRefCasOp> = request
            .get("ref_ops")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid ref_ops: {e}"))?
            .unwrap_or_default();
        let mut ledger_appends = Vec::new();
        if let Some(arr) = request.get("ledger_appends").and_then(Value::as_array) {
            for lv in arr {
                ledger_appends.push(LedgerAppendRequest::from_wire_json(lv)?);
            }
        }
        let archive_seals: Vec<ArchiveSealRequest> = request
            .get("archive_seals")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid archive_seals: {e}"))?
            .unwrap_or_default();
        let index_rows: Vec<RecordLookupRow> = request
            .get("index_rows")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid index_rows: {e}"))?
            .unwrap_or_default();
        let edges: Vec<EdgeRecord> = request
            .get("edges")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid edges: {e}"))?
            .unwrap_or_default();
        let idempotency_key = request
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let actor = request
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or("system")
            .to_owned();
        let repository_scope = request
            .get("repository_scope")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let message = request
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        let commit_req = AtomicCommitRequest {
            objects,
            ref_ops,
            ledger_appends,
            archive_seals,
            index_rows,
            edges,
            idempotency_key,
            actor,
            repository_scope,
            message,
        };

        match self.commit_atomic(&commit_req) {
            Ok(resp) => {
                let wire_archives: Vec<Value> = resp
                    .archives_sealed
                    .iter()
                    .map(archive_record_to_wire_json)
                    .collect();
                Ok(json!({
                    "ok": true,
                    "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
                    "commit_revision": resp.commit_revision,
                    "objects_written": resp.objects_written,
                    "bytes_written": resp.bytes_written,
                    "refs": resp.refs,
                    "ledger_entries": resp.ledger_entries.iter().map(LedgerEntry::to_wire_json).collect::<Vec<_>>(),
                    "archives_sealed": wire_archives,
                    "index_rows_upserted": resp.index_rows_upserted,
                    "edges_upserted": resp.edges_upserted,
                }))
            }
            Err(err) if err.starts_with("MEMORIA_CAS_CONFLICT:") => Ok(json!({
                "ok": false,
                "cas_conflict": true,
                "detail": err,
                "error": { "code": "ref_cas_conflict", "message": err },
            })),
            Err(err) if err.starts_with("MEMORIA_LEDGER_IDEMPOTENCY_CONFLICT:") => Ok(json!({
                "ok": false,
                "ledger_idempotency_conflict": true,
                "detail": err,
                "error": { "code": "ledger_idempotency_conflict", "message": err },
            })),
            Err(err) if err.starts_with("MEMORIA_OBJECT_EXISTS:") => Ok(json!({
                "ok": false,
                "object_exists": true,
                "detail": err,
                "error": { "code": "object_already_exists", "message": err },
            })),
            Err(err) if err.starts_with("MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT:") => Ok(json!({
                "ok": false,
                "archive_conflict": true,
                "detail": err,
                "error": { "code": "archive_conflict", "message": err },
            })),
            Err(err) if err.starts_with("MEMORIA_COMMIT_IDEMPOTENCY_CONFLICT:") => Ok(json!({
                "ok": false,
                "commit_idempotency_conflict": true,
                "detail": err,
                "error": { "code": "idempotency_conflict", "message": err },
            })),
            Err(err) => Ok(json!({
                "ok": false,
                "detail": err,
                "error": { "code": "memoria_write_rejected", "message": err },
            })),
        }
    }

    /// Server-side wire handler for `MEMORIA_READ_RPC` (`memoria.object-store.v1`).
    /// Accepts both native `storage_backend` field names and `dactyl-db` control-body aliases.
    pub fn handle_wire_read(&self, request: &Value) -> Result<Value> {
        let mut object_keys: Vec<String> = request
            .get("object_keys")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid object_keys: {e}"))?
            .unwrap_or_default();
        let head_keys: Vec<String> = request
            .get("head_keys")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid head_keys: {e}"))?
            .unwrap_or_default();
        let mut head_only = request
            .get("head_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !head_keys.is_empty() && object_keys.is_empty() {
            object_keys = head_keys.clone();
            head_only = true;
        }

        let object_list: Option<ObjectListQuery> = request
            .get("object_list")
            .or_else(|| request.get("list_objects"))
            .filter(|v| !v.is_null())
            .cloned()
            .map(|mut v| {
                if let Some(obj) = v.as_object_mut() {
                    if obj.get("limit").is_some_and(Value::is_null) {
                        obj.remove("limit");
                    }
                }
                serde_json::from_value(v)
            })
            .transpose()
            .map_err(|e| format!("invalid object_list: {e}"))?;

        let ref_prefixes: Vec<String> = request
            .get("ref_prefixes")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("invalid ref_prefixes: {e}"))?
            .unwrap_or_default();
        let ref_prefix = request
            .get("ref_prefix")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| ref_prefixes.first().cloned());

        let ledger_read: Option<LedgerReadQuery> = request
            .get("ledger_read")
            .or_else(|| request.get("ledger_query"))
            .filter(|v| !v.is_null())
            .map(|v| {
                let ledger_name = v
                    .get("ledger_name")
                    .and_then(Value::as_str)
                    .ok_or("ledger query missing ledger_name")?
                    .to_owned();
                let after_seq = v.get("after_seq").and_then(Value::as_u64).unwrap_or(0);
                let entry_kind = v
                    .get("entry_kind")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let limit = v
                    .get("limit")
                    .or_else(|| v.get("max_items"))
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or_else(default_list_limit);
                let expected_anchor_sha256 = v
                    .get("expected_anchor_sha256")
                    .or_else(|| v.get("expected_prev_sha256"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Ok::<LedgerReadQuery, String>(LedgerReadQuery {
                    ledger_name,
                    after_seq,
                    entry_kind,
                    limit,
                    expected_anchor_sha256,
                })
            })
            .transpose()?;

        let archive_list: Option<ArchiveListQuery> = request
            .get("archive_list")
            .or_else(|| request.get("list_archives"))
            .filter(|v| !v.is_null())
            .map(|v| {
                let prefix = v.get("prefix").and_then(Value::as_str).map(str::to_owned);
                let format = v
                    .get("format")
                    .or_else(|| v.get("archive_format"))
                    .and_then(Value::as_str)
                    .map(ArchiveFormat::parse)
                    .transpose()?;
                let cursor = v.get("cursor").and_then(Value::as_str).map(str::to_owned);
                let limit = v
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or_else(default_list_limit);
                Ok::<ArchiveListQuery, String>(ArchiveListQuery {
                    prefix,
                    format,
                    cursor,
                    limit,
                })
            })
            .transpose()?;

        let req = ReadLookupRequest {
            object_keys,
            object_sha256s: request
                .get("object_sha256s")
                .cloned()
                .filter(|v| !v.is_null())
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid object_sha256s: {e}"))?
                .unwrap_or_default(),
            head_only,
            object_list,
            ref_names: request
                .get("ref_names")
                .cloned()
                .filter(|v| !v.is_null())
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid ref_names: {e}"))?
                .unwrap_or_default(),
            ref_prefix,
            ledger_read,
            archive_ids: request
                .get("archive_ids")
                .cloned()
                .filter(|v| !v.is_null())
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid archive_ids: {e}"))?
                .unwrap_or_default(),
            archive_list,
            record_query: request
                .get("record_query")
                .filter(|v| !v.is_null())
                .cloned()
                .map(|mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        if obj.get("limit").is_some_and(Value::is_null) {
                            obj.remove("limit");
                        }
                    }
                    serde_json::from_value(v)
                })
                .transpose()
                .map_err(|e| format!("invalid record_query: {e}"))?,
            edge_query: request
                .get("edge_query")
                .filter(|v| !v.is_null())
                .cloned()
                .map(|mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        if obj.get("limit").is_some_and(Value::is_null) {
                            obj.remove("limit");
                        }
                    }
                    serde_json::from_value(v)
                })
                .transpose()
                .map_err(|e| format!("invalid edge_query: {e}"))?,
        };
        let mut resp = self.read_batch(&req)?;
        // Also collect any extra head_keys or ref_prefixes if mixed with object_keys/ref_prefix.
        if !head_keys.is_empty() && !head_only {
            let extra_heads = self.head_objects(
                &head_keys.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
            for h in extra_heads {
                if !resp.object_heads.iter().any(|x| x.object_key == h.object_key) {
                    resp.object_heads.push(h);
                }
            }
        }
        if ref_prefixes.len() > 1 {
            for pfx in &ref_prefixes[1..] {
                for rs in self.list_refs(pfx)? {
                    if !resp.refs.iter().any(|x| x.ref_name == rs.ref_name) {
                        resp.refs.push(rs);
                    }
                }
            }
        }
        let wire_archives: Vec<Value> = resp
            .archives
            .iter()
            .map(archive_record_to_wire_json)
            .collect();
        Ok(json!({
            "ok": true,
            "schema_version": MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
            "objects": resp.objects.iter().map(BinaryObjectRecord::to_wire_json).collect::<Vec<_>>(),
            "heads": resp.object_heads,
            "object_heads": resp.object_heads,
            "next_object_cursor": resp.object_list_next_cursor,
            "object_list_next_cursor": resp.object_list_next_cursor,
            "objects_truncated": resp.object_list_truncated,
            "object_list_truncated": resp.object_list_truncated,
            "refs": resp.refs,
            "ledger_page": resp.ledger_page.as_ref().map(LedgerPage::to_wire_json),
            "archives": wire_archives,
            "next_archive_cursor": resp.archive_list_next_cursor,
            "archive_list_next_cursor": resp.archive_list_next_cursor,
            "archives_truncated": resp.archive_list_truncated,
            "archive_list_truncated": resp.archive_list_truncated,
            "records": resp.records,
            "edges": resp.edges,
        }))
    }
}

fn archive_record_to_wire_json(rec: &ArchiveRecord) -> Value {
    let dactyl_fmt = match rec.format {
        ArchiveFormat::Mmba0002 => "mmba0002",
        ArchiveFormat::Mmba0001 => "mmba0001",
        ArchiveFormat::TarGz => "tar.gz",
        ArchiveFormat::SnapshotV1 => "snapshot_v1",
    };
    let manifest_key = rec
        .chunk_keys
        .first()
        .cloned()
        .unwrap_or_else(|| format!("archives/manifests/{}.json", rec.archive_id));
    json!({
        "archive_id": rec.archive_id,
        "archive_format": dactyl_fmt,
        "manifest_object_key": manifest_key,
        "chunk_keys": rec.chunk_keys,
        "archive_sha256": rec.archive_sha256,
        "record_count": rec.record_count,
        "total_bytes": rec.total_bytes,
        "min_record_id": rec.min_record_id,
        "max_record_id": rec.max_record_id,
        "metadata": rec.metadata,
        "sealed_by": rec.sealed_by,
        "sealed_at": rec.sealed_at,
    })
}

impl CloudRpcTransport for InMemoryBackend {
    fn call_memoria_write(&self, payload: &Value) -> Result<Value> {
        self.handle_wire_write(payload)
    }

    fn call_memoria_read(&self, payload: &Value) -> Result<Value> {
        self.handle_wire_read(payload)
    }
}

impl<T: CloudRpcTransport + ?Sized> CloudRpcTransport for Arc<T> {
    fn call_memoria_write(&self, payload: &Value) -> Result<Value> {
        (**self).call_memoria_write(payload)
    }

    fn call_memoria_read(&self, payload: &Value) -> Result<Value> {
        (**self).call_memoria_read(payload)
    }
}

impl MemoriaStorageBackend for InMemoryBackend {
    fn backend_kind(&self) -> MemoriaBackendKind {
        MemoriaBackendKind::InMemory
    }

    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse> {
        req.validate_limits()?;
        let req_digest = req.idempotency_key.as_ref().map(|_| req.canonical_digest());

        let mut st = self
            .state
            .write()
            .map_err(|_| "in-memory backend lock poisoned".to_string())?;

        // Phase 0: Commit-level idempotency check.
        if let (Some(ref key), Some(ref digest)) = (&req.idempotency_key, &req_digest) {
            if let Some(prev) = st.commit_idempotency.get(key) {
                if &prev.request_digest == digest {
                    return Ok(prev.response.clone());
                }
                return Err(format!(
                    "MEMORIA_COMMIT_IDEMPOTENCY_CONFLICT: idempotency_key '{key}' reused with different payload"
                ));
            }
        }

        let next_rev = st.commit_revision.saturating_add(1);
        let ts_str = format_logical_timestamp(next_rev);

        // Phase 1a: Validate objects & `if_none_match` preconditions.
        let mut staged_objs: BTreeMap<String, StoredObjectSlot> = BTreeMap::new();
        for obj in &req.objects {
            if obj.if_none_match
                && (st.objects_by_key.contains_key(&obj.object_key)
                    || staged_objs.contains_key(&obj.object_key))
            {
                return Err(format!(
                    "MEMORIA_OBJECT_EXISTS: object '{}' already exists (if_none_match)",
                    obj.object_key
                ));
            }
            let head = obj.to_head(&req.actor, &ts_str);
            staged_objs.insert(
                obj.object_key.clone(),
                StoredObjectSlot {
                    record: obj.clone(),
                    head,
                },
            );
        }

        // Phase 1b: Validate ALL ref CAS preconditions before mutating anything.
        let mut staged_refs: BTreeMap<String, Option<RefState>> = BTreeMap::new();
        for op in &req.ref_ops {
            match op {
                StorageRefCasOp::Update {
                    ref_name,
                    new_oid,
                    expected_oid,
                    expected_generation,
                } => {
                    let cur: Option<&RefState> = match staged_refs.get(ref_name) {
                        Some(v) => v.as_ref(),
                        None => st.refs.get(ref_name),
                    };
                    if cur.map(|r| r.target_oid.as_str()) != expected_oid.as_deref() {
                        return Err(format!(
                            "MEMORIA_CAS_CONFLICT: ref '{ref_name}' expected {:?}, found {:?}",
                            expected_oid,
                            cur.map(|r| &r.target_oid)
                        ));
                    }
                    if let Some(exp_gen) = expected_generation {
                        if cur.map(|r| r.generation) != Some(*exp_gen) {
                            return Err(format!(
                                "MEMORIA_CAS_CONFLICT: ref '{ref_name}' expected generation {exp_gen}, found {:?}",
                                cur.map(|r| r.generation)
                            ));
                        }
                    }
                    let previous = cur
                        .map(|r| r.generation)
                        .or_else(|| st.deleted_generations.get(ref_name).copied());
                    let next_gen = next_ref_generation(previous)?;
                    staged_refs.insert(
                        ref_name.clone(),
                        Some(RefState {
                            ref_name: ref_name.clone(),
                            target_oid: new_oid.clone(),
                            generation: next_gen,
                            updated_by: req.actor.clone(),
                            updated_at: ts_str.clone(),
                        }),
                    );
                }
                StorageRefCasOp::Delete {
                    ref_name,
                    expected_oid,
                    expected_generation,
                } => {
                    let cur: Option<&RefState> = match staged_refs.get(ref_name) {
                        Some(v) => v.as_ref(),
                        None => st.refs.get(ref_name),
                    };
                    if cur.map(|r| r.target_oid.as_str()) != Some(expected_oid.as_str()) {
                        return Err(format!(
                            "MEMORIA_CAS_CONFLICT: delete ref '{ref_name}' expected {expected_oid}, found {:?}",
                            cur.map(|r| &r.target_oid)
                        ));
                    }
                    if let Some(exp_gen) = expected_generation {
                        if cur.map(|r| r.generation) != Some(*exp_gen) {
                            return Err(format!(
                                "MEMORIA_CAS_CONFLICT: delete ref '{ref_name}' expected generation {exp_gen}, found {:?}",
                                cur.map(|r| r.generation)
                            ));
                        }
                    }
                    staged_refs.insert(ref_name.clone(), None);
                }
            }
        }

        // Phase 1c: Validate & stage hash-chained ledger appends (including idempotency).
        let mut staged_ledgers: BTreeMap<String, LedgerStore> = BTreeMap::new();
        let mut out_ledger_entries: Vec<LedgerEntry> = Vec::with_capacity(req.ledger_appends.len());
        for append in &req.ledger_appends {
            let store = staged_ledgers
                .entry(append.ledger_name.clone())
                .or_insert_with(|| st.ledgers.get(&append.ledger_name).cloned().unwrap_or_default());

            if let Some(ref idem_key) = append.idempotency_key {
                if let Some(&existing_idx) = store.idempotency.get(idem_key) {
                    let existing = &store.entries[existing_idx];
                    if existing.entry_kind == append.entry_kind
                        && existing.payload_sha256 == append.payload_sha256
                    {
                        out_ledger_entries.push(existing.clone());
                        continue;
                    }
                    return Err(format!(
                        "MEMORIA_LEDGER_IDEMPOTENCY_CONFLICT: ledger_idempotency_conflict for ledger '{}' key '{}'",
                        append.ledger_name, idem_key
                    ));
                }
            }

            let cur_seq = store.head_seq();
            let cur_sha = store.head_sha256().to_owned();
            if let Some(exp_seq) = append.expected_prev_seq {
                if cur_seq != exp_seq {
                    return Err(format!(
                        "MEMORIA_CAS_CONFLICT: ledger '{}' expected_prev_seq {}, found {}",
                        append.ledger_name, exp_seq, cur_seq
                    ));
                }
            }
            if let Some(ref exp_sha) = append.expected_prev_sha256 {
                if &cur_sha != exp_sha {
                    return Err(format!(
                        "MEMORIA_CAS_CONFLICT: ledger '{}' expected_prev_sha256 {}, found {}",
                        append.ledger_name, exp_sha, cur_sha
                    ));
                }
            }

            let next_seq = cur_seq + 1;
            let entry_sha256 = compute_ledger_entry_sha256(
                &append.ledger_name,
                next_seq,
                &cur_sha,
                &append.entry_kind,
                &append.payload_sha256,
            );
            let entry = LedgerEntry {
                ledger_name: append.ledger_name.clone(),
                seq: next_seq,
                prev_entry_sha256: cur_sha,
                entry_sha256,
                entry_kind: append.entry_kind.clone(),
                payload: append.payload.clone(),
                payload_sha256: append.payload_sha256.clone(),
                byte_len: append.payload.len(),
                metadata: append.metadata.clone(),
                idempotency_key: append.idempotency_key.clone(),
                actor: req.actor.clone(),
                created_at: ts_str.clone(),
            };
            entry.verify_integrity()?;
            let new_idx = store.entries.len();
            if let Some(ref idem_key) = append.idempotency_key {
                store.idempotency.insert(idem_key.clone(), new_idx);
            }
            store.entries.push(entry.clone());
            out_ledger_entries.push(entry);
        }

        // Phase 1d: Validate & stage immutable archive seals (verify chunks + digest).
        let mut staged_archives: BTreeMap<String, ArchiveRecord> = BTreeMap::new();
        let mut out_archives: Vec<ArchiveRecord> = Vec::with_capacity(req.archive_seals.len());
        for seal in &req.archive_seals {
            if let Some(existing) = staged_archives
                .get(&seal.archive_id)
                .or_else(|| st.archives.get(&seal.archive_id))
            {
                if existing.archive_sha256 == seal.archive_sha256
                    && existing.format == seal.format
                    && existing.total_bytes == seal.total_bytes
                    && existing.chunk_keys == seal.chunk_keys
                {
                    out_archives.push(existing.clone());
                    continue;
                }
                return Err(format!(
                    "MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT: archive '{}' is already sealed with different digest/chunks",
                    seal.archive_id
                ));
            }
            let mut combined = Vec::with_capacity(seal.total_bytes as usize);
            for ck in &seal.chunk_keys {
                let slot = staged_objs
                    .get(ck)
                    .or_else(|| st.objects_by_key.get(ck))
                    .ok_or_else(|| {
                        format!(
                            "MEMORIA_ARCHIVE_MISSING_CHUNK: archive '{}' references missing chunk '{}'",
                            seal.archive_id, ck
                        )
                    })?;
                combined.extend_from_slice(&slot.record.bytes);
            }
            if combined.len() as u64 != seal.total_bytes {
                return Err(format!(
                    "MEMORIA_ARCHIVE_DIGEST_MISMATCH: archive '{}' chunk bytes {} != total_bytes {}",
                    seal.archive_id,
                    combined.len(),
                    seal.total_bytes
                ));
            }
            let actual_sha = sha256_hex(&combined);
            if actual_sha != seal.archive_sha256 {
                return Err(format!(
                    "MEMORIA_ARCHIVE_DIGEST_MISMATCH: archive '{}' actual sha256 {} != declared {}",
                    seal.archive_id, actual_sha, seal.archive_sha256
                ));
            }
            let rec = ArchiveRecord {
                archive_id: seal.archive_id.clone(),
                format: seal.format,
                archive_sha256: seal.archive_sha256.clone(),
                total_bytes: seal.total_bytes,
                chunk_keys: seal.chunk_keys.clone(),
                record_count: seal.record_count,
                min_record_id: seal.min_record_id.clone(),
                max_record_id: seal.max_record_id.clone(),
                metadata: seal.metadata.clone(),
                sealed_by: req.actor.clone(),
                sealed_at: ts_str.clone(),
            };
            staged_archives.insert(seal.archive_id.clone(), rec.clone());
            out_archives.push(rec);
        }

        // Phase 2: All preconditions passed — apply ALL mutations atomically!
        st.commit_revision = next_rev;
        let mut bytes_written = 0u64;
        for (key, slot) in staged_objs {
            bytes_written += slot.record.bytes.len() as u64;
            st.objects_by_sha
                .insert(slot.record.content_sha256.clone(), key.clone());
            st.objects_by_key.insert(key, slot);
        }
        let mut out_refs = Vec::new();
        for (name, next_state) in staged_refs {
            match next_state {
                Some(rs) => {
                    out_refs.push(rs.clone());
                    st.refs.insert(name, rs);
                }
                None => {
                    if let Some(old) = st.refs.remove(&name) {
                        st.deleted_generations.insert(name, old.generation);
                    }
                }
            }
        }
        for (lname, lstore) in staged_ledgers {
            st.ledgers.insert(lname, lstore);
        }
        for (aid, arec) in staged_archives {
            st.archives.insert(aid, arec);
        }
        for row in &req.index_rows {
            // Anti-resurrection invariant: a redacted tombstone can never be un-redacted.
            if let Some(prev) = st.index.get(&row.record_id) {
                if prev.redacted && !row.redacted {
                    continue;
                }
            }
            st.index.insert(row.record_id, row.clone());
        }
        for edge in &req.edges {
            let key = (edge.src, edge.dst, edge.kind.clone());
            match st.edges.get(&key) {
                Some(prev) if prev.version > edge.version => {}
                _ => {
                    st.edges.insert(key, edge.clone());
                }
            }
        }

        let response = AtomicCommitResponse {
            commit_revision: next_rev,
            objects_written: req.objects.len(),
            bytes_written,
            refs: out_refs,
            ledger_entries: out_ledger_entries,
            archives_sealed: out_archives,
            index_rows_upserted: req.index_rows.len(),
            edges_upserted: req.edges.len(),
        };
        if let (Some(key), Some(digest)) = (&req.idempotency_key, req_digest) {
            st.commit_idempotency.insert(
                key.clone(),
                CommitReceiptRecord {
                    request_digest: digest,
                    response: response.clone(),
                },
            );
        }
        Ok(response)
    }

    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse> {
        let st = self
            .state
            .read()
            .map_err(|_| "in-memory backend lock poisoned".to_string())?;

        let mut head_keys_needed: BTreeSet<String> = BTreeSet::new();
        let mut data_keys_needed: BTreeSet<String> = BTreeSet::new();

        for k in &req.object_keys {
            validate_object_key(k)?;
            if st.objects_by_key.contains_key(k) {
                head_keys_needed.insert(k.clone());
                if !req.head_only {
                    data_keys_needed.insert(k.clone());
                }
            }
        }
        for sha in &req.object_sha256s {
            if let Some(k) = st.objects_by_sha.get(sha) {
                head_keys_needed.insert(k.clone());
                if !req.head_only {
                    data_keys_needed.insert(k.clone());
                }
            }
        }

        let mut object_list_next_cursor = None;
        let mut object_list_truncated = false;
        if let Some(ref ol) = req.object_list {
            let limit = ol.limit.clamp(1, MAX_LIST_LIMIT);
            let mut matched: Vec<&StoredObjectSlot> = st
                .objects_by_key
                .values()
                .filter(|slot| {
                    if let Some(ref pfx) = ol.prefix {
                        if !slot.head.object_key.starts_with(pfx) {
                            return false;
                        }
                    }
                    if let Some(kind) = ol.object_kind {
                        if slot.head.object_kind != kind {
                            return false;
                        }
                    }
                    if let Some(ref cur) = ol.cursor {
                        if slot.head.object_key.as_str() <= cur.as_str() {
                            return false;
                        }
                    }
                    true
                })
                .take(limit + 1)
                .collect();
            if matched.len() > limit {
                object_list_truncated = true;
                matched.truncate(limit);
                object_list_next_cursor = matched.last().map(|s| s.head.object_key.clone());
            }
            for slot in matched {
                head_keys_needed.insert(slot.head.object_key.clone());
                if ol.include_data {
                    data_keys_needed.insert(slot.head.object_key.clone());
                }
            }
        }

        let mut refs_by_name: BTreeMap<String, RefState> = BTreeMap::new();
        for rname in &req.ref_names {
            validate_storage_ref_name(rname)?;
            if let Some(rs) = st.refs.get(rname) {
                refs_by_name.insert(rname.clone(), rs.clone());
            }
        }
        if let Some(ref pfx) = req.ref_prefix {
            for (k, v) in &st.refs {
                if k.starts_with(pfx) {
                    refs_by_name.insert(k.clone(), v.clone());
                }
            }
        }

        let ledger_page = if let Some(ref lq) = req.ledger_read {
            validate_ledger_name(&lq.ledger_name)?;
            let limit = lq.limit.clamp(1, MAX_LIST_LIMIT);
            match st.ledgers.get(&lq.ledger_name) {
                Some(lstore) => {
                    let mut matched: Vec<LedgerEntry> = lstore
                        .entries
                        .iter()
                        .filter(|e| {
                            e.seq > lq.after_seq
                                && lq
                                    .entry_kind
                                    .as_deref()
                                    .is_none_or(|k| e.entry_kind == k)
                        })
                        .take(limit + 1)
                        .cloned()
                        .collect();
                    let has_more = matched.len() > limit;
                    if has_more {
                        matched.truncate(limit);
                    }
                    let next_after_seq = matched.last().map(|e| e.seq).unwrap_or(lq.after_seq);
                    Some(LedgerPage {
                        ledger_name: lq.ledger_name.clone(),
                        entries: matched,
                        head_seq: lstore.head_seq(),
                        head_sha256: lstore.head_sha256().to_owned(),
                        next_after_seq,
                        has_more,
                    })
                }
                None => Some(LedgerPage {
                    ledger_name: lq.ledger_name.clone(),
                    entries: Vec::new(),
                    head_seq: 0,
                    head_sha256: MEMORIA_LEDGER_GENESIS_SHA256.to_owned(),
                    next_after_seq: lq.after_seq,
                    has_more: false,
                }),
            }
        } else {
            None
        };

        let mut archives_by_id: BTreeMap<String, ArchiveRecord> = BTreeMap::new();
        for aid in &req.archive_ids {
            validate_archive_id(aid)?;
            if let Some(a) = st.archives.get(aid) {
                archives_by_id.insert(aid.clone(), a.clone());
            }
        }
        let mut archive_list_next_cursor = None;
        let mut archive_list_truncated = false;
        if let Some(ref al) = req.archive_list {
            let limit = al.limit.clamp(1, MAX_LIST_LIMIT);
            let mut matched: Vec<&ArchiveRecord> = st
                .archives
                .values()
                .filter(|a| {
                    if let Some(ref pfx) = al.prefix {
                        if !a.archive_id.starts_with(pfx) {
                            return false;
                        }
                    }
                    if let Some(fmt) = al.format {
                        if a.format != fmt {
                            return false;
                        }
                    }
                    if let Some(ref cur) = al.cursor {
                        if a.archive_id.as_str() <= cur.as_str() {
                            return false;
                        }
                    }
                    true
                })
                .take(limit + 1)
                .collect();
            if matched.len() > limit {
                archive_list_truncated = true;
                matched.truncate(limit);
                archive_list_next_cursor = matched.last().map(|a| a.archive_id.clone());
            }
            for a in matched {
                archives_by_id.insert(a.archive_id.clone(), a.clone());
            }
        }

        let mut matched_records = Vec::new();
        if let Some(ref rq) = req.record_query {
            let id_filter: HashSet<RecordId> = rq.record_ids.iter().copied().collect();
            let norm_terms: Vec<String> = rq
                .terms
                .iter()
                .flat_map(|t| normalize_words(t))
                .collect();
            for row in st.index.values() {
                if row_matches_lookup(row, rq, &id_filter, &norm_terms) {
                    matched_records.push(row.clone());
                }
            }
            matched_records.sort_by(|a, b| {
                b.recorded_at_unix
                    .cmp(&a.recorded_at_unix)
                    .then_with(|| a.record_id.cmp(&b.record_id))
            });
            let lim = if rq.limit == 0 { 64 } else { rq.limit };
            matched_records.truncate(lim);
            if rq.include_objects {
                for r in &matched_records {
                    data_keys_needed.insert(r.object_key.clone());
                    head_keys_needed.insert(r.object_key.clone());
                }
            }
        }

        let mut object_heads = Vec::with_capacity(head_keys_needed.len());
        for k in &head_keys_needed {
            if let Some(slot) = st.objects_by_key.get(k) {
                object_heads.push(slot.head.clone());
            }
        }
        let mut objects = Vec::with_capacity(data_keys_needed.len());
        for k in &data_keys_needed {
            if let Some(slot) = st.objects_by_key.get(k) {
                objects.push(slot.record.clone());
            }
        }

        let mut edges = Vec::new();
        if let Some(ref eq) = req.edge_query {
            for e in st.edges.values() {
                if eq.active_only && !e.active {
                    continue;
                }
                if eq.src.is_some_and(|s| e.src != s) {
                    continue;
                }
                if eq.dst.is_some_and(|d| e.dst != d) {
                    continue;
                }
                if eq.kind.as_deref().is_some_and(|k| e.kind != k) {
                    continue;
                }
                edges.push(e.clone());
            }
            let lim = if eq.limit == 0 { 64 } else { eq.limit };
            edges.truncate(lim);
        }

        Ok(ReadLookupResponse {
            objects,
            object_heads,
            object_list_next_cursor,
            object_list_truncated,
            refs: refs_by_name.into_values().collect(),
            ledger_page,
            archives: archives_by_id.into_values().collect(),
            archive_list_next_cursor,
            archive_list_truncated,
            records: matched_records,
            edges,
        })
    }
}

// ============================================================================
// 3. Local Git + Filesystem Backend Adapter (`GitFsBackend`)
// ============================================================================

/// Local `<repo>.decapod` / Git-filesystem adapter implementing `MemoriaStorageBackend`
/// (`requires_git_gates() == true`) with 100% behavioral parity with `InMemoryBackend`
/// and `CloudObjectStoreBackend`.
///
/// Layout under `<repo_root>/note-data/`:
/// - `scale/<object_key>` — raw binary object bytes (Glacier v2 segments, overflow blobs, archive chunks, state objects)
/// - `objects_meta/<sha256(key)>.json` — S3 `ObjectHead` metadata sidecars
/// - `refs_meta/<sha256(ref_name)>.json` — atomic `RefState` pointers with monotonic generation fencing
/// - `ledgers/<ledger_name>/seq-<seq:020>.json` — append-only hash-chained ledger entries
/// - `archives_meta/<archive_id>.json` — immutable sealed archive manifests
/// - `index_meta/<record_id>.json` — 1-RTT Glacier v2 lookup rows (preserving anti-resurrection)
/// - `edges_meta/` + `scale/edges/` — adjacency edges
/// - `commits_meta/` — monotonic commit revision & commit-level idempotency receipts
pub struct GitFsBackend {
    repo_root: PathBuf,
    note_data_root: PathBuf,
    scale_root: PathBuf,
    tx_lock: Mutex<()>,
}

#[derive(Serialize, Deserialize)]
struct PersistedCommitReceipt {
    request_digest: String,
    response: Value,
}

#[derive(Serialize, Deserialize, Default)]
struct PersistedRevision {
    commit_revision: u64,
}

impl GitFsBackend {
    /// Open a local filesystem/Git backend rooted at `repo_root` with Glacier data at `<repo_root>/note-data/scale`.
    pub fn open_repo(repo_root: impl AsRef<Path>) -> Result<Self> {
        let repo_root = repo_root.as_ref().to_path_buf();
        let scale_root = repo_root.join("note-data").join("scale");
        Self::open(&repo_root, &scale_root)
    }

    pub fn open(repo_root: impl AsRef<Path>, scale_root: impl AsRef<Path>) -> Result<Self> {
        let repo_root = repo_root.as_ref().to_path_buf();
        let scale_root = scale_root.as_ref().to_path_buf();
        let note_data_root = if scale_root.file_name().and_then(|n| n.to_str()) == Some("scale") {
            scale_root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| repo_root.join("note-data"))
        } else {
            repo_root.join("note-data")
        };
        for dir in [
            scale_root.clone(),
            note_data_root.join("objects_meta"),
            note_data_root.join("refs_meta"),
            note_data_root.join("ledgers"),
            note_data_root.join("archives_meta"),
            note_data_root.join("index_meta"),
            note_data_root.join("edges_meta"),
            note_data_root.join("commits_meta").join("idempotency"),
        ] {
            fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
        }
        Ok(Self {
            repo_root,
            note_data_root,
            scale_root,
            tx_lock: Mutex::new(()),
        })
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn note_data_root(&self) -> &Path {
        &self.note_data_root
    }

    pub fn scale_root(&self) -> &Path {
        &self.scale_root
    }

    fn object_meta_path(&self, key: &str) -> PathBuf {
        self.note_data_root
            .join("objects_meta")
            .join(format!("{}.json", sha256_hex(key.as_bytes())))
    }

    fn ref_meta_path(&self, ref_name: &str) -> PathBuf {
        self.note_data_root
            .join("refs_meta")
            .join(format!("{}.json", sha256_hex(ref_name.as_bytes())))
    }

    fn ledger_dir(&self, ledger_name: &str) -> PathBuf {
        let mut p = self.note_data_root.join("ledgers");
        for seg in ledger_name.split('/') {
            p.push(seg);
        }
        p
    }

    fn archive_meta_path(&self, archive_id: &str) -> PathBuf {
        self.note_data_root
            .join("archives_meta")
            .join(format!("{archive_id}.json"))
    }

    fn index_meta_path(&self, record_id: RecordId) -> PathBuf {
        self.note_data_root
            .join("index_meta")
            .join(format!("{}.json", record_id.to_hex()))
    }

    fn edge_meta_path(&self, src: u32, dst: u32, kind: &str) -> PathBuf {
        let h = sha256_hex(format!("{src}:{dst}:{kind}").as_bytes());
        self.note_data_root
            .join("edges_meta")
            .join(format!("{h}.json"))
    }

    fn commit_rev_path(&self) -> PathBuf {
        self.note_data_root.join("commits_meta").join("revision.json")
    }

    fn commit_idem_path(&self, key: &str) -> PathBuf {
        self.note_data_root
            .join("commits_meta")
            .join("idempotency")
            .join(format!("{}.json", sha256_hex(key.as_bytes())))
    }

    fn read_object_head(&self, key: &str) -> Result<Option<ObjectHead>> {
        let p = self.object_meta_path(key);
        if !p.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&p).map_err(|e| format!("failed reading object head '{}': {e}", key))?;
        let head: ObjectHead =
            serde_json::from_slice(&raw).map_err(|e| format!("corrupt object head '{}': {e}", key))?;
        Ok(Some(head))
    }

    fn read_object_record(&self, key: &str) -> Result<Option<(BinaryObjectRecord, ObjectHead)>> {
        let disk_path = self.scale_root.join(key);
        if !disk_path.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&disk_path).map_err(|e| format!("failed reading object '{key}': {e}"))?;
        let head = match self.read_object_head(key)? {
            Some(h) => h,
            None => {
                let obj = BinaryObjectRecord::new(key, StoredObjectKind::Raw, bytes.clone())?;
                obj.to_head("", "")
            }
        };
        let rec = BinaryObjectRecord {
            object_key: key.to_owned(),
            content_sha256: head.content_sha256.clone(),
            object_kind: head.object_kind,
            byte_len: head.byte_len as usize,
            content_type: head.content_type.clone(),
            bytes,
            metadata: head.metadata.clone(),
            if_none_match: false,
        };
        rec.verify()?;
        Ok(Some((rec, head)))
    }

    fn read_all_object_heads(&self) -> Result<BTreeMap<String, ObjectHead>> {
        let mut out = BTreeMap::new();
        let dir = self.note_data_root.join("objects_meta");
        if !dir.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = ent.map_err(|e| e.to_string())?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let head: ObjectHead = serde_json::from_slice(&raw)
                .map_err(|e| format!("corrupt object head {}: {e}", path.display()))?;
            out.insert(head.object_key.clone(), head);
        }
        Ok(out)
    }

    // The existing mutex protects one handle only. Independently opened clients
    // must serialize the entire read/precondition/write sequence too.
    fn transaction_guard(&self, write: bool) -> Result<fs::File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(
                self.note_data_root
                    .join("commits_meta")
                    .join("transaction.lock"),
            )
            .map_err(|e| format!("opening transaction lock: {e}"))?;
        if write {
            file.lock()
        } else {
            file.lock_shared()
        }
        .map_err(|e| format!("locking transaction: {e}"))?;
        Ok(file)
    }

    fn deleted_generation(&self, name: &str) -> Result<Option<u64>> {
        let path = self.ref_meta_path(name).with_extension("fence");
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("reading ref fence: {e}")),
        };
        let (stored, generation): (String, u64) = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid ref fence for '{name}': {e}"))?;
        if stored != name || generation == 0 {
            return Err(format!("invalid ref fence for '{name}'"));
        }
        Ok(Some(generation))
    }

    fn read_ref_state(&self, ref_name: &str) -> Result<Option<RefState>> {
        let raw = match fs::read(self.ref_meta_path(ref_name)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("reading ref '{ref_name}': {e}")),
        };
        let rs: RefState = serde_json::from_slice(&raw)
            .map_err(|e| format!("corrupt ref state '{ref_name}': {e}"))?;
        if rs.ref_name != ref_name || rs.generation == 0 {
            return Err(format!("corrupt ref state '{ref_name}'"));
        }
        Ok(Some(rs))
    }

    fn read_all_refs(&self) -> Result<BTreeMap<String, RefState>> {
        let mut out = BTreeMap::new();
        let dir = self.note_data_root.join("refs_meta");
        if !dir.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = ent.map_err(|e| e.to_string())?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let rs: RefState = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            out.insert(rs.ref_name.clone(), rs);
        }
        Ok(out)
    }

    fn load_ledger_store(&self, ledger_name: &str) -> Result<LedgerStore> {
        let dir = self.ledger_dir(ledger_name);
        let mut store = LedgerStore::default();
        if !dir.is_dir() {
            return Ok(store);
        }
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("seq-") && n.ends_with(".json"))
            })
            .collect();
        files.sort();
        for f in files {
            let raw = fs::read(&f).map_err(|e| e.to_string())?;
            let val: Value = serde_json::from_slice(&raw)
                .map_err(|e| format!("corrupt ledger file {}: {e}", f.display()))?;
            let entry = LedgerEntry::from_wire_json(&val)?;
            let idx = store.entries.len();
            if let Some(ref k) = entry.idempotency_key {
                store.idempotency.insert(k.clone(), idx);
            }
            store.entries.push(entry);
        }
        Ok(store)
    }

    fn read_archive_record(&self, archive_id: &str) -> Result<Option<ArchiveRecord>> {
        let p = self.archive_meta_path(archive_id);
        if !p.is_file() {
            return Ok(None);
        }
        let raw = fs::read(&p).map_err(|e| e.to_string())?;
        let rec: ArchiveRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("corrupt archive manifest '{archive_id}': {e}"))?;
        Ok(Some(rec))
    }

    fn read_all_archives(&self) -> Result<BTreeMap<String, ArchiveRecord>> {
        let mut out = BTreeMap::new();
        let dir = self.note_data_root.join("archives_meta");
        if !dir.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = ent.map_err(|e| e.to_string())?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let rec: ArchiveRecord = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            out.insert(rec.archive_id.clone(), rec);
        }
        Ok(out)
    }

    fn read_all_index_rows(&self) -> Result<BTreeMap<RecordId, RecordLookupRow>> {
        let mut out = BTreeMap::new();
        let dir = self.note_data_root.join("index_meta");
        if !dir.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = ent.map_err(|e| e.to_string())?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let row: RecordLookupRow = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            out.insert(row.record_id, row);
        }
        Ok(out)
    }

    fn read_all_edges(&self) -> Result<BTreeMap<(u32, u32, String), EdgeRecord>> {
        let mut out = BTreeMap::new();
        let dir = self.note_data_root.join("edges_meta");
        if !dir.is_dir() {
            return Ok(out);
        }
        for ent in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = ent.map_err(|e| e.to_string())?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let edge: EdgeRecord = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            out.insert((edge.src, edge.dst, edge.kind.clone()), edge);
        }
        Ok(out)
    }

    fn read_commit_revision(&self) -> Result<u64> {
        let p = self.commit_rev_path();
        if !p.is_file() {
            return Ok(0);
        }
        let raw = fs::read(&p).map_err(|e| e.to_string())?;
        let rev: PersistedRevision = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        Ok(rev.commit_revision)
    }
}

fn next_ref_generation(previous: Option<u64>) -> Result<u64> {
    previous
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| "MEMORIA_CAS_CONFLICT: ref generation exhausted".to_string())
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent dir {}: {e}", parent.display()))?;
    }
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("failed writing temp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed renaming {} -> {}: {e}", tmp.display(), path.display())
    })
}

impl MemoriaStorageBackend for GitFsBackend {
    fn backend_kind(&self) -> MemoriaBackendKind {
        MemoriaBackendKind::GitFs
    }

    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse> {
        req.validate_limits()?;
        let req_digest = req.idempotency_key.as_ref().map(|_| req.canonical_digest());

        let _guard = self
            .tx_lock
            .lock()
            .map_err(|_| "git_fs backend lock poisoned".to_string())?;
        let _file = self.transaction_guard(true)?;

        // Phase 0: Commit-level idempotency check.
        if let (Some(ref key), Some(ref digest)) = (&req.idempotency_key, &req_digest) {
            let p = self.commit_idem_path(key);
            if p.is_file() {
                let raw = fs::read(&p).map_err(|e| e.to_string())?;
                let saved: PersistedCommitReceipt =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                if &saved.request_digest == digest {
                    return AtomicCommitResponse::from_wire_json(&saved.response);
                }
                return Err(format!(
                    "MEMORIA_COMMIT_IDEMPOTENCY_CONFLICT: idempotency_key '{key}' reused with different payload"
                ));
            }
        }

        let next_rev = self.read_commit_revision()?.saturating_add(1);
        let ts_str = format_logical_timestamp(next_rev);

        // Phase 1a: Validate objects & `if_none_match`.
        let mut staged_objs: BTreeMap<String, StoredObjectSlot> = BTreeMap::new();
        for obj in &req.objects {
            if obj.if_none_match
                && (self.object_meta_path(&obj.object_key).is_file()
                    || self.scale_root.join(&obj.object_key).is_file()
                    || staged_objs.contains_key(&obj.object_key))
            {
                return Err(format!(
                    "MEMORIA_OBJECT_EXISTS: object '{}' already exists (if_none_match)",
                    obj.object_key
                ));
            }
            let head = obj.to_head(&req.actor, &ts_str);
            staged_objs.insert(
                obj.object_key.clone(),
                StoredObjectSlot {
                    record: obj.clone(),
                    head,
                },
            );
        }

        // Phase 1b: Validate ALL ref CAS preconditions.
        let mut staged_refs: BTreeMap<String, Option<RefState>> = BTreeMap::new();
        for op in &req.ref_ops {
            match op {
                StorageRefCasOp::Update {
                    ref_name,
                    new_oid,
                    expected_oid,
                    expected_generation,
                } => {
                    let cur: Option<RefState> = match staged_refs.get(ref_name) {
                        Some(v) => v.clone(),
                        None => self.read_ref_state(ref_name)?,
                    };
                    if cur.as_ref().map(|r| r.target_oid.as_str()) != expected_oid.as_deref() {
                        return Err(format!(
                            "MEMORIA_CAS_CONFLICT: ref '{ref_name}' expected {:?}, found {:?}",
                            expected_oid,
                            cur.as_ref().map(|r| &r.target_oid)
                        ));
                    }
                    if let Some(exp_gen) = expected_generation {
                        if cur.as_ref().map(|r| r.generation) != Some(*exp_gen) {
                            return Err(format!(
                                "MEMORIA_CAS_CONFLICT: ref '{ref_name}' expected generation {exp_gen}, found {:?}",
                                cur.as_ref().map(|r| r.generation)
                            ));
                        }
                    }
                    let previous = match &cur {
                        Some(rs) => Some(rs.generation),
                        None => self.deleted_generation(ref_name)?,
                    };
                    let next_gen = next_ref_generation(previous)?;
                    staged_refs.insert(
                        ref_name.clone(),
                        Some(RefState {
                            ref_name: ref_name.clone(),
                            target_oid: new_oid.clone(),
                            generation: next_gen,
                            updated_by: req.actor.clone(),
                            updated_at: ts_str.clone(),
                        }),
                    );
                }
                StorageRefCasOp::Delete {
                    ref_name,
                    expected_oid,
                    expected_generation,
                } => {
                    let cur: Option<RefState> = match staged_refs.get(ref_name) {
                        Some(v) => v.clone(),
                        None => self.read_ref_state(ref_name)?,
                    };
                    if cur.as_ref().map(|r| r.target_oid.as_str()) != Some(expected_oid.as_str()) {
                        return Err(format!(
                            "MEMORIA_CAS_CONFLICT: delete ref '{ref_name}' expected {expected_oid}, found {:?}",
                            cur.as_ref().map(|r| &r.target_oid)
                        ));
                    }
                    if let Some(exp_gen) = expected_generation {
                        if cur.as_ref().map(|r| r.generation) != Some(*exp_gen) {
                            return Err(format!(
                                "MEMORIA_CAS_CONFLICT: delete ref '{ref_name}' expected generation {exp_gen}, found {:?}",
                                cur.as_ref().map(|r| r.generation)
                            ));
                        }
                    }
                    staged_refs.insert(ref_name.clone(), None);
                }
            }
        }

        // Phase 1c: Validate & stage hash-chained ledger appends.
        let mut staged_ledgers: BTreeMap<String, LedgerStore> = BTreeMap::new();
        let mut new_ledger_writes: Vec<LedgerEntry> = Vec::new();
        let mut out_ledger_entries: Vec<LedgerEntry> = Vec::with_capacity(req.ledger_appends.len());
        for append in &req.ledger_appends {
            if !staged_ledgers.contains_key(&append.ledger_name) {
                let loaded = self.load_ledger_store(&append.ledger_name)?;
                staged_ledgers.insert(append.ledger_name.clone(), loaded);
            }
            let store = staged_ledgers.get_mut(&append.ledger_name).unwrap();

            if let Some(ref idem_key) = append.idempotency_key {
                if let Some(&existing_idx) = store.idempotency.get(idem_key) {
                    let existing = &store.entries[existing_idx];
                    if existing.entry_kind == append.entry_kind
                        && existing.payload_sha256 == append.payload_sha256
                    {
                        out_ledger_entries.push(existing.clone());
                        continue;
                    }
                    return Err(format!(
                        "MEMORIA_LEDGER_IDEMPOTENCY_CONFLICT: ledger_idempotency_conflict for ledger '{}' key '{}'",
                        append.ledger_name, idem_key
                    ));
                }
            }

            let cur_seq = store.head_seq();
            let cur_sha = store.head_sha256().to_owned();
            if let Some(exp_seq) = append.expected_prev_seq {
                if cur_seq != exp_seq {
                    return Err(format!(
                        "MEMORIA_CAS_CONFLICT: ledger '{}' expected_prev_seq {}, found {}",
                        append.ledger_name, exp_seq, cur_seq
                    ));
                }
            }
            if let Some(ref exp_sha) = append.expected_prev_sha256 {
                if &cur_sha != exp_sha {
                    return Err(format!(
                        "MEMORIA_CAS_CONFLICT: ledger '{}' expected_prev_sha256 {}, found {}",
                        append.ledger_name, exp_sha, cur_sha
                    ));
                }
            }

            let next_seq = cur_seq + 1;
            let entry_sha256 = compute_ledger_entry_sha256(
                &append.ledger_name,
                next_seq,
                &cur_sha,
                &append.entry_kind,
                &append.payload_sha256,
            );
            let entry = LedgerEntry {
                ledger_name: append.ledger_name.clone(),
                seq: next_seq,
                prev_entry_sha256: cur_sha,
                entry_sha256,
                entry_kind: append.entry_kind.clone(),
                payload: append.payload.clone(),
                payload_sha256: append.payload_sha256.clone(),
                byte_len: append.payload.len(),
                metadata: append.metadata.clone(),
                idempotency_key: append.idempotency_key.clone(),
                actor: req.actor.clone(),
                created_at: ts_str.clone(),
            };
            entry.verify_integrity()?;
            let new_idx = store.entries.len();
            if let Some(ref idem_key) = append.idempotency_key {
                store.idempotency.insert(idem_key.clone(), new_idx);
            }
            store.entries.push(entry.clone());
            new_ledger_writes.push(entry.clone());
            out_ledger_entries.push(entry);
        }

        // Phase 1d: Validate & stage immutable archive seals.
        let mut staged_archives: BTreeMap<String, ArchiveRecord> = BTreeMap::new();
        let mut out_archives: Vec<ArchiveRecord> = Vec::with_capacity(req.archive_seals.len());
        for seal in &req.archive_seals {
            let existing = if let Some(a) = staged_archives.get(&seal.archive_id) {
                Some(a.clone())
            } else {
                self.read_archive_record(&seal.archive_id)?
            };
            if let Some(existing) = existing {
                if existing.archive_sha256 == seal.archive_sha256
                    && existing.format == seal.format
                    && existing.total_bytes == seal.total_bytes
                    && existing.chunk_keys == seal.chunk_keys
                {
                    out_archives.push(existing);
                    continue;
                }
                return Err(format!(
                    "MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT: archive '{}' is already sealed with different digest/chunks",
                    seal.archive_id
                ));
            }

            let mut combined = Vec::with_capacity(seal.total_bytes as usize);
            for ck in &seal.chunk_keys {
                if let Some(slot) = staged_objs.get(ck) {
                    combined.extend_from_slice(&slot.record.bytes);
                } else if let Some((rec, _)) = self.read_object_record(ck)? {
                    combined.extend_from_slice(&rec.bytes);
                } else {
                    return Err(format!(
                        "MEMORIA_ARCHIVE_MISSING_CHUNK: archive '{}' references missing chunk '{}'",
                        seal.archive_id, ck
                    ));
                }
            }
            if combined.len() as u64 != seal.total_bytes {
                return Err(format!(
                    "MEMORIA_ARCHIVE_DIGEST_MISMATCH: archive '{}' chunk bytes {} != total_bytes {}",
                    seal.archive_id,
                    combined.len(),
                    seal.total_bytes
                ));
            }
            let actual_sha = sha256_hex(&combined);
            if actual_sha != seal.archive_sha256 {
                return Err(format!(
                    "MEMORIA_ARCHIVE_DIGEST_MISMATCH: archive '{}' actual sha256 {} != declared {}",
                    seal.archive_id, actual_sha, seal.archive_sha256
                ));
            }
            let rec = ArchiveRecord {
                archive_id: seal.archive_id.clone(),
                format: seal.format,
                archive_sha256: seal.archive_sha256.clone(),
                total_bytes: seal.total_bytes,
                chunk_keys: seal.chunk_keys.clone(),
                record_count: seal.record_count,
                min_record_id: seal.min_record_id.clone(),
                max_record_id: seal.max_record_id.clone(),
                metadata: seal.metadata.clone(),
                sealed_by: req.actor.clone(),
                sealed_at: ts_str.clone(),
            };
            staged_archives.insert(seal.archive_id.clone(), rec.clone());
            out_archives.push(rec);
        }

        // Phase 2: Persist all staged artifacts atomically.
        let mut bytes_written = 0u64;
        for (key, slot) in &staged_objs {
            let disk_path = self.scale_root.join(key);
            atomic_write_file(&disk_path, &slot.record.bytes)?;
            let meta_bytes =
                serde_json::to_vec(&slot.head).map_err(|e| format!("serialize head: {e}"))?;
            atomic_write_file(&self.object_meta_path(key), &meta_bytes)?;
            bytes_written += slot.record.bytes.len() as u64;
        }

        let mut out_refs = Vec::new();
        for (name, next_state) in staged_refs {
            let rpath = self.ref_meta_path(&name);
            match next_state {
                Some(rs) => {
                    let raw = serde_json::to_vec(&rs).map_err(|e| e.to_string())?;
                    atomic_write_file(&rpath, &raw)?;
                    out_refs.push(rs);
                }
                None => {
                    let old = self
                        .read_ref_state(&name)?
                        .ok_or_else(|| format!("MEMORIA_CAS_CONFLICT: missing ref '{name}'"))?;
                    let raw =
                        serde_json::to_vec(&(&name, old.generation)).map_err(|e| e.to_string())?;
                    // Persist the fence before making the name available again.
                    atomic_write_file(&rpath.with_extension("fence"), &raw)?;
                    fs::remove_file(&rpath).map_err(|e| e.to_string())?;
                }
            }
        }

        for entry in &new_ledger_writes {
            let lpath = self
                .ledger_dir(&entry.ledger_name)
                .join(format!("seq-{:020}.json", entry.seq));
            let raw = serde_json::to_vec(&entry.to_wire_json()).map_err(|e| e.to_string())?;
            atomic_write_file(&lpath, &raw)?;
        }

        for (aid, arec) in &staged_archives {
            let raw = serde_json::to_vec(arec).map_err(|e| e.to_string())?;
            atomic_write_file(&self.archive_meta_path(aid), &raw)?;
        }

        for row in &req.index_rows {
            let ipath = self.index_meta_path(row.record_id);
            if ipath.is_file() {
                let raw = fs::read(&ipath).map_err(|e| e.to_string())?;
                let prev: RecordLookupRow =
                    serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                // Anti-resurrection invariant.
                if prev.redacted && !row.redacted {
                    continue;
                }
            }
            let raw = serde_json::to_vec(row).map_err(|e| e.to_string())?;
            atomic_write_file(&ipath, &raw)?;
        }

        if !req.edges.is_empty() {
            let store = ScaleStore::open(&self.scale_root)?;
            for edge in &req.edges {
                let epath = self.edge_meta_path(edge.src, edge.dst, &edge.kind);
                if epath.is_file() {
                    let raw = fs::read(&epath).map_err(|e| e.to_string())?;
                    let prev: EdgeRecord =
                        serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                    if prev.version > edge.version {
                        continue;
                    }
                }
                let st = store.upsert_edge_delta(edge.clone())?;
                bytes_written += st.bytes_written;
                let raw = serde_json::to_vec(edge).map_err(|e| e.to_string())?;
                atomic_write_file(&epath, &raw)?;
            }
        }

        let rev_bytes = serde_json::to_vec(&PersistedRevision {
            commit_revision: next_rev,
        })
        .map_err(|e| e.to_string())?;
        atomic_write_file(&self.commit_rev_path(), &rev_bytes)?;

        let response = AtomicCommitResponse {
            commit_revision: next_rev,
            objects_written: req.objects.len(),
            bytes_written,
            refs: out_refs,
            ledger_entries: out_ledger_entries,
            archives_sealed: out_archives,
            index_rows_upserted: req.index_rows.len(),
            edges_upserted: req.edges.len(),
        };

        if let (Some(key), Some(digest)) = (&req.idempotency_key, req_digest) {
            let saved = PersistedCommitReceipt {
                request_digest: digest,
                response: response.to_wire_json(),
            };
            let raw = serde_json::to_vec(&saved).map_err(|e| e.to_string())?;
            atomic_write_file(&self.commit_idem_path(key), &raw)?;
        }

        Ok(response)
    }

    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse> {
        let _guard = self
            .tx_lock
            .lock()
            .map_err(|_| "git_fs backend lock poisoned".to_string())?;
        let _file = self.transaction_guard(false)?;

        let all_heads = if !req.object_sha256s.is_empty() || req.object_list.is_some() {
            Some(self.read_all_object_heads()?)
        } else {
            None
        };

        let mut head_keys_needed: BTreeSet<String> = BTreeSet::new();
        let mut data_keys_needed: BTreeSet<String> = BTreeSet::new();

        for k in &req.object_keys {
            validate_object_key(k)?;
            if self.object_meta_path(k).is_file() || self.scale_root.join(k).is_file() {
                head_keys_needed.insert(k.clone());
                if !req.head_only {
                    data_keys_needed.insert(k.clone());
                }
            }
        }

        if let Some(ref heads_map) = all_heads {
            for sha in &req.object_sha256s {
                if let Some(h) = heads_map.values().find(|h| &h.content_sha256 == sha) {
                    head_keys_needed.insert(h.object_key.clone());
                    if !req.head_only {
                        data_keys_needed.insert(h.object_key.clone());
                    }
                } else if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let k = format!("aux/{}/{sha}.blob", &sha[..2]);
                    if self.scale_root.join(&k).is_file() {
                        head_keys_needed.insert(k.clone());
                        if !req.head_only {
                            data_keys_needed.insert(k);
                        }
                    }
                }
            }
        }

        let mut object_list_next_cursor = None;
        let mut object_list_truncated = false;
        if let (Some(ref ol), Some(ref heads_map)) = (&req.object_list, &all_heads) {
            let limit = ol.limit.clamp(1, MAX_LIST_LIMIT);
            let mut matched: Vec<&ObjectHead> = heads_map
                .values()
                .filter(|head| {
                    if let Some(ref pfx) = ol.prefix {
                        if !head.object_key.starts_with(pfx) {
                            return false;
                        }
                    }
                    if let Some(kind) = ol.object_kind {
                        if head.object_kind != kind {
                            return false;
                        }
                    }
                    if let Some(ref cur) = ol.cursor {
                        if head.object_key.as_str() <= cur.as_str() {
                            return false;
                        }
                    }
                    true
                })
                .take(limit + 1)
                .collect();
            if matched.len() > limit {
                object_list_truncated = true;
                matched.truncate(limit);
                object_list_next_cursor = matched.last().map(|h| h.object_key.clone());
            }
            for h in matched {
                head_keys_needed.insert(h.object_key.clone());
                if ol.include_data {
                    data_keys_needed.insert(h.object_key.clone());
                }
            }
        }

        let mut refs_by_name: BTreeMap<String, RefState> = BTreeMap::new();
        for rname in &req.ref_names {
            validate_storage_ref_name(rname)?;
            if let Some(rs) = self.read_ref_state(rname)? {
                refs_by_name.insert(rname.clone(), rs);
            }
        }
        if let Some(ref pfx) = req.ref_prefix {
            for (k, v) in self.read_all_refs()? {
                if k.starts_with(pfx) {
                    refs_by_name.insert(k, v);
                }
            }
        }

        let ledger_page = if let Some(ref lq) = req.ledger_read {
            validate_ledger_name(&lq.ledger_name)?;
            let limit = lq.limit.clamp(1, MAX_LIST_LIMIT);
            let lstore = self.load_ledger_store(&lq.ledger_name)?;
            let mut matched: Vec<LedgerEntry> = lstore
                .entries
                .iter()
                .filter(|e| {
                    e.seq > lq.after_seq
                        && lq
                            .entry_kind
                            .as_deref()
                            .is_none_or(|k| e.entry_kind == k)
                })
                .take(limit + 1)
                .cloned()
                .collect();
            let has_more = matched.len() > limit;
            if has_more {
                matched.truncate(limit);
            }
            let next_after_seq = matched.last().map(|e| e.seq).unwrap_or(lq.after_seq);
            Some(LedgerPage {
                ledger_name: lq.ledger_name.clone(),
                entries: matched,
                head_seq: lstore.head_seq(),
                head_sha256: lstore.head_sha256().to_owned(),
                next_after_seq,
                has_more,
            })
        } else {
            None
        };

        let mut archives_by_id: BTreeMap<String, ArchiveRecord> = BTreeMap::new();
        for aid in &req.archive_ids {
            validate_archive_id(aid)?;
            if let Some(a) = self.read_archive_record(aid)? {
                archives_by_id.insert(aid.clone(), a);
            }
        }
        let mut archive_list_next_cursor = None;
        let mut archive_list_truncated = false;
        if let Some(ref al) = req.archive_list {
            let limit = al.limit.clamp(1, MAX_LIST_LIMIT);
            let all_archives = self.read_all_archives()?;
            let mut matched: Vec<ArchiveRecord> = all_archives
                .into_values()
                .filter(|a| {
                    if let Some(ref pfx) = al.prefix {
                        if !a.archive_id.starts_with(pfx) {
                            return false;
                        }
                    }
                    if let Some(fmt) = al.format {
                        if a.format != fmt {
                            return false;
                        }
                    }
                    if let Some(ref cur) = al.cursor {
                        if a.archive_id.as_str() <= cur.as_str() {
                            return false;
                        }
                    }
                    true
                })
                .take(limit + 1)
                .collect();
            if matched.len() > limit {
                archive_list_truncated = true;
                matched.truncate(limit);
                archive_list_next_cursor = matched.last().map(|a| a.archive_id.clone());
            }
            for a in matched {
                archives_by_id.insert(a.archive_id.clone(), a);
            }
        }

        let mut matched_records = Vec::new();
        if let Some(ref rq) = req.record_query {
            let id_filter: HashSet<RecordId> = rq.record_ids.iter().copied().collect();
            let norm_terms: Vec<String> = rq
                .terms
                .iter()
                .flat_map(|t| normalize_words(t))
                .collect();
            let all_rows = self.read_all_index_rows()?;
            if !all_rows.is_empty() {
                for row in all_rows.values() {
                    if row_matches_lookup(row, rq, &id_filter, &norm_terms) {
                        matched_records.push(row.clone());
                    }
                }
            } else {
                // Fallback scan over raw Glacier v2 segments written directly via ScaleStore.
                let store = ScaleStore::open(&self.scale_root)?;
                let mut stats = Default::default();
                let segs = store.load_all_v2_writer_segments(&mut stats)?;
                let words_refs: Vec<&str> = rq.terms.iter().map(String::as_str).collect();
                let max_sens = rq
                    .max_sensitivity
                    .and_then(|c| Field::Sensitivity.value(c).ok())
                    .and_then(|v| match v {
                        MetaValue::Sensitivity(s) => Some(s),
                        _ => None,
                    });
                let gq = GlacierV2Query {
                    required_plane: rq.required_plane,
                    max_sensitivity: max_sens,
                    metadata_filter: None,
                    words: words_refs,
                    required_label: rq.required_label,
                    include_withdrawn: rq.include_withdrawn,
                    include_redacted: rq.include_redacted,
                    as_of_unix: rq.as_of_unix,
                    limit: rq.limit,
                };
                let mut matched_segs: Vec<(GlacierV2Record, Option<Vec<u8>>)> = Vec::new();
                for r in segs {
                    if !id_filter.is_empty() && !id_filter.contains(&r.record_id) {
                        continue;
                    }
                    let ov_bytes = if !gq.words.is_empty() && !r.redacted {
                        if let Some(ref sha) = r.overflow_sha256 {
                            validate_sha256_hex("overflow_sha256", sha)?;
                            let ov_key = format!("aux/{}/{sha}.blob", &sha[..2]);
                            let (ov_obj, _) = self.read_object_record(&ov_key)?.ok_or_else(|| {
                                format!("MEMORIA_OVERFLOW_MISSING: missing verified overflow blob {sha}")
                            })?;
                            ov_obj.verify()?;
                            if ov_obj.content_sha256 != *sha || ov_obj.bytes.len() as u64 != r.overflow_len {
                                return Err(format!("MEMORIA_OVERFLOW_CORRUPT: digest/length mismatch for {sha}"));
                            }
                            Some(ov_obj.bytes)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let ov_str = ov_bytes
                        .as_deref()
                        .map(|b| {
                            std::str::from_utf8(b)
                                .map_err(|e| format!("MEMORIA_OVERFLOW_INVALID_UTF8: {e}"))
                        })
                        .transpose()?;
                    if record_matches_v2_with_overflow(&r, ov_str, &gq) {
                        matched_segs.push((r, ov_bytes));
                    }
                }
                let writers_dir = self.scale_root.join("active/writers");
                for (rec, ov_bytes) in matched_segs {
                    let seg_name = format!("{}.seg", rec.record_id.to_hex());
                    if let Ok(entries) = fs::read_dir(&writers_dir) {
                        for ent in entries.flatten() {
                            if ent.path().join(&seg_name).is_file() {
                                let w = ent.file_name().to_string_lossy().to_string();
                                let obj_key = format!("active/writers/{w}/{seg_name}");
                                let row = RecordLookupRow::from_v2_record_with_overflow(
                                    &w,
                                    &obj_key,
                                    &rec,
                                    ov_bytes.as_deref(),
                                    &RecordIndexHints::default(),
                                )?;
                                matched_records.push(row);
                                break;
                            }
                        }
                    }
                }
            }
            matched_records.sort_by(|a, b| {
                b.recorded_at_unix
                    .cmp(&a.recorded_at_unix)
                    .then_with(|| a.record_id.cmp(&b.record_id))
            });
            let lim = if rq.limit == 0 { 64 } else { rq.limit };
            matched_records.truncate(lim);
            if rq.include_objects {
                for r in &matched_records {
                    data_keys_needed.insert(r.object_key.clone());
                    head_keys_needed.insert(r.object_key.clone());
                }
            }
        }

        let mut object_heads = Vec::with_capacity(head_keys_needed.len());
        let mut objects = Vec::with_capacity(data_keys_needed.len());
        for k in &head_keys_needed {
            if data_keys_needed.contains(k) {
                if let Some((rec, head)) = self.read_object_record(k)? {
                    object_heads.push(head);
                    objects.push(rec);
                }
            } else if let Some(head) = self.read_object_head(k)? {
                object_heads.push(head);
            } else if let Some((_, head)) = self.read_object_record(k)? {
                object_heads.push(head);
            }
        }

        let mut edges = Vec::new();
        if let Some(ref eq) = req.edge_query {
            let all_edges = self.read_all_edges()?;
            if !all_edges.is_empty() {
                for e in all_edges.values() {
                    if eq.active_only && !e.active {
                        continue;
                    }
                    if eq.src.is_some_and(|s| e.src != s) {
                        continue;
                    }
                    if eq.dst.is_some_and(|d| e.dst != d) {
                        continue;
                    }
                    if eq.kind.as_deref().is_some_and(|k| e.kind != k) {
                        continue;
                    }
                    edges.push(e.clone());
                }
            } else if let Some(src) = eq.src {
                let store = ScaleStore::open(&self.scale_root)?;
                let mut stats = Default::default();
                let loaded = store
                    .load_adj_bucket_merged(crate::scale_store::adj_bucket(src), &mut stats)?;
                for e in loaded {
                    if e.src == src
                        && (!eq.active_only || e.active)
                        && eq.dst.is_none_or(|d| e.dst == d)
                        && eq.kind.as_deref().is_none_or(|k| e.kind == k)
                    {
                        edges.push(e);
                    }
                }
            }
            let lim = if eq.limit == 0 { 64 } else { eq.limit };
            edges.truncate(lim);
        }

        Ok(ReadLookupResponse {
            objects,
            object_heads,
            object_list_next_cursor,
            object_list_truncated,
            refs: refs_by_name.into_values().collect(),
            ledger_page,
            archives: archives_by_id.into_values().collect(),
            archive_list_next_cursor,
            archive_list_truncated,
            records: matched_records,
            edges,
        })
    }
}

// ============================================================================
// Validation Helpers
// ============================================================================

pub fn validate_sha256_hex(label: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "MEMORIA_INVALID_SHA256: invalid lowercase 64-hex {label} '{value}'"
        ));
    }
    Ok(())
}

pub fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 256 {
        return Err(format!("invalid object_key length: {}", key.len()));
    }
    if key.starts_with('/') || key.ends_with('/') || key.contains("//") || key.contains('\\') {
        return Err(format!("invalid object_key path separators: '{key}'"));
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid object_key segment in '{key}'"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid object_key character in '{key}'"));
        }
    }
    Ok(())
}

pub fn validate_storage_ref_name(ref_name: &str) -> Result<()> {
    if !ref_name.starts_with("refs/") || ref_name.len() > 256 || ref_name.ends_with('/') {
        return Err(format!("invalid ref_name '{ref_name}'"));
    }
    if ref_name.contains("..") || ref_name.contains("//") || ref_name.contains('\\') {
        return Err(format!("unsafe ref_name '{ref_name}'"));
    }
    for seg in ref_name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid ref_name segment in '{ref_name}'"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid ref_name character in '{ref_name}'"));
        }
    }
    Ok(())
}

pub fn validate_ledger_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("invalid ledger_name length: {}", name.len()));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") || name.contains('\\') {
        return Err(format!("invalid ledger_name '{name}'"));
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid ledger_name segment in '{name}'"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid ledger_name character in '{name}'"));
        }
    }
    Ok(())
}

pub fn validate_entry_kind(kind: &str) -> Result<()> {
    if kind.is_empty() || kind.len() > 128 {
        return Err(format!("invalid ledger entry_kind length: {}", kind.len()));
    }
    if !kind
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(format!("invalid ledger entry_kind '{kind}'"));
    }
    Ok(())
}

pub fn validate_archive_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 || id == "." || id == ".." {
        return Err(format!("invalid archive_id '{id}'"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid archive_id '{id}'"));
    }
    Ok(())
}

pub fn sanitize_writer_id(writer_id: &str) -> Result<String> {
    let trimmed = writer_id.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(format!("invalid writer_id length: {}", trimmed.len()));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid writer_id '{trimmed}'"));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("invalid writer_id '{trimmed}'"));
    }
    Ok(trimmed.to_owned())
}
