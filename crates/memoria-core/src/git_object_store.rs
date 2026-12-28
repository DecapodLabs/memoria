//! Git-structured S3-style binary object store bridge (`memoria.git-object-store.v1`).
//!
//! Preserves Memoria's exact Git repository structure (`blob`, `tree`, `commit`, `tag` objects
//! plus atomic CAS `refs/heads/*` and `refs/tags/*` pointers) over any [`MemoriaStorageBackend`]
//! — including DPoP-authenticated cloud PostgreSQL object stores via `dactyl-db`, local
//! `GitFsBackend`, and `InMemoryBackend`.
//!
//! Layout inside `memoria_objects` / `memoria_refs`:
//! - `git/objects/<2-hex>/<rest>`: canonical Git framed object (`<type> <size>\0<body>`)
//!   for objects `<= MAX_GIT_INLINE_OBJECT_BYTES`, OR a JSON chunk manifest
//!   (`application/vnd.memoria.git-object-manifest+json`) referencing deterministic chunks at
//!   `git/objects/<2-hex>/<rest>.chunks/<idx:04>` for objects `> MAX_GIT_INLINE_OBJECT_BYTES`.
//! - `git/HEAD`: symbolic default-branch manifest (`{"schema_version":...,"symbolic_ref":"refs/heads/main","git_hash":"sha1|sha256"}`).
//! - `refs/heads/*`, `refs/tags/*` in `memoria_refs`: atomic generation-tracked CAS refs storing
//!   exact 40-char SHA-1 or 64-char SHA-256 Git OIDs (coexisting cleanly alongside operational
//!   `refs/decapod/*` pointers without collision).
//! - `git/push-log` (optional append-only hash-chained ledger): auditable push receipts.
//!
//! Security & integrity invariants:
//! - `#![forbid(unsafe_code)]`, zero external cryptographic or network dependencies
//! - Every pushed and fetched object is verified against BOTH its SHA-256 transport digest AND
//!   its recomputed canonical Git OID (SHA-1 or SHA-256); any single-bit mismatch fails closed
//! - Objects are always persisted bottom-up (`blob` -> `tree` -> `commit` -> `tag`) BEFORE any
//!   CAS ref update, preventing dangling remote refs
//! - Non-fast-forward remote updates fail closed unless `force_with_lease` is explicitly set
//! - Batch sizes stay strictly bounded (`<= 48` objects and `<= 860 KiB` raw bytes per commit)
//!   so base64-encoded requests stay safely inside 1.5 MiB HTTP gateway limits

#[path = "git_projection.rs"]
mod projection;
#[path = "git_staging.rs"]
mod staging;
pub use projection::{rebuild_git_projection, verify_git_projection, GlacierGraph, RevisionGraph};
pub use staging::{list_git_files, read_git_file, stage_git_commit, GitCommitDraft, GitFileEdit};

use crate::{
    codec::{sha1_hex, sha256_hex},
    git_transport::{
        atomic_update_refs_local, git_in_dir, git_in_dir_with_env, is_git_repository,
        resolve_ref_opt, GitBatchReader, RefCasOp, ZERO_OID,
    },
    storage_backend::{
        validate_sha256_hex, AtomicCommitRequest, BinaryObjectRecord, LedgerAppendRequest,
        MemoriaStorageBackend, ReadLookupRequest, RefState, StorageRefCasOp, StoredObjectKind,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write as _,
    fs,
    io::{BufRead, Write},
    path::Path,
};

type Result<T> = std::result::Result<T, String>;

/// Schema version for Memoria's Git-over-Object-Store wire & manifest layout.
pub const GIT_OBJECT_STORE_SCHEMA_VERSION: &str = "memoria.git-object-store.v1";
/// Object-key prefix under which Git loose objects and chunked manifests live.
pub const GIT_OBJECTS_PREFIX: &str = "git/objects/";
/// Object key storing the symbolic default branch and repository hash algorithm.
pub const GIT_HEAD_OBJECT_KEY: &str = "git/HEAD";
/// Default append-only hash-chained ledger recording verified Git pushes.
pub const GIT_PUSH_LEDGER_NAME: &str = "git/push-log";
/// Content type for inline canonical framed Git objects (`<type> <size>\0<body>`).
pub const GIT_OBJECT_CONTENT_TYPE: &str = "application/x-git-object";
/// Content type for chunked Git object manifests (`> MAX_GIT_INLINE_OBJECT_BYTES`).
pub const GIT_CHUNKED_MANIFEST_CONTENT_TYPE: &str = "application/vnd.memoria.git-object-manifest+json";
/// Content type for the remote `git/HEAD` manifest.
pub const GIT_HEAD_CONTENT_TYPE: &str = "application/vnd.memoria.git-head+json";

/// Maximum framed Git object size stored inline as a single object (900 KiB raw -> ~1.2 MiB base64).
pub const MAX_GIT_INLINE_OBJECT_BYTES: usize = 900_000;
/// Deterministic chunk size for Git objects exceeding `MAX_GIT_INLINE_OBJECT_BYTES` (768 KiB).
pub const GIT_CHUNK_SIZE_BYTES: usize = 768 * 1024;
/// Maximum raw object payload bytes packed into a single `AtomicCommitRequest`.
pub const MAX_GIT_COMMIT_BATCH_BYTES: usize = 860_000;
/// Maximum number of objects packed into a single `AtomicCommitRequest` (<= 64 wire limit).
pub const MAX_GIT_COMMIT_BATCH_OBJECTS: usize = 48;
/// Maximum number of object keys requested in a single `ReadLookupRequest`.
pub const MAX_GIT_READ_BATCH_OBJECTS: usize = 32;
/// Maximum chunks permitted per large Git object manifest (256 * 768 KiB = 192 MiB).
pub const MAX_GIT_OBJECT_CHUNKS: usize = 256;

/// Supported Git object hash algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitHashAlgo {
    Sha1,
    Sha256,
}

impl GitHashAlgo {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub const fn raw_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub const fn zero_oid(self) -> &'static str {
        match self {
            Self::Sha1 => ZERO_OID,
            Self::Sha256 => "0000000000000000000000000000000000000000000000000000000000000000",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            other => Err(format!("unsupported Git hash algorithm '{other}'")),
        }
    }

    pub fn hash_framed(self, framed: &[u8]) -> String {
        match self {
            Self::Sha1 => sha1_hex(framed),
            Self::Sha256 => sha256_hex(framed),
        }
    }
}

/// Canonical Git object kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitObjectType {
    Blob = 0,
    Tree = 1,
    Commit = 2,
    Tag = 3,
}

impl GitObjectType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "blob" => Ok(Self::Blob),
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            "tag" => Ok(Self::Tag),
            other => Err(format!("GIT_OBJECT_INVALID: unsupported Git object type '{other}'")),
        }
    }
}

/// Validate a Git object OID (strict lowercase 40-hex SHA-1 or 64-hex SHA-256).
pub fn validate_git_oid(oid: &str) -> Result<GitHashAlgo> {
    let is_lower_hex = oid
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !is_lower_hex {
        return Err(format!("GIT_OID_INVALID: '{oid}' is not lowercase hex"));
    }
    match oid.len() {
        40 => Ok(GitHashAlgo::Sha1),
        64 => Ok(GitHashAlgo::Sha256),
        n => Err(format!(
            "GIT_OID_INVALID: expected 40-hex SHA-1 or 64-hex SHA-256 OID, got {n} chars"
        )),
    }
}

/// Return true if `ref_name` is a Git branch or tag reference managed by Git-over-Object-Store
/// (`refs/heads/*` or `refs/tags/*`), keeping operational `refs/decapod/*` pointers cleanly isolated.
pub fn is_git_managed_ref(ref_name: &str) -> bool {
    (ref_name.starts_with("refs/heads/") && ref_name.len() > "refs/heads/".len())
        || (ref_name.starts_with("refs/tags/") && ref_name.len() > "refs/tags/".len())
}

/// Canonical S3-style object key for a Git object: `git/objects/<2-hex>/<rest>`.
pub fn git_object_key(oid: &str) -> Result<String> {
    let _ = validate_git_oid(oid)?;
    Ok(format!("{GIT_OBJECTS_PREFIX}{}/{}", &oid[..2], &oid[2..]))
}

/// Deterministic chunk key for a large Git object exceeding `MAX_GIT_INLINE_OBJECT_BYTES`.
pub fn git_object_chunk_key(oid: &str, chunk_index: usize) -> Result<String> {
    let _ = validate_git_oid(oid)?;
    Ok(format!(
        "{GIT_OBJECTS_PREFIX}{}/{}.chunks/{chunk_index:04}",
        &oid[..2],
        &oid[2..]
    ))
}

/// Encode a Git object into canonical Git loose framing (`<type> <body.len()>\0<body>`).
pub fn encode_git_object(kind: GitObjectType, body: &[u8]) -> Vec<u8> {
    let header = format!("{} {}\0", kind.as_str(), body.len());
    let mut framed = Vec::with_capacity(header.len() + body.len());
    framed.extend_from_slice(header.as_bytes());
    framed.extend_from_slice(body);
    framed
}

/// Parse canonical Git framing (`<type> <size>\0<body>`) and fail-closed verify that the
/// recomputed Git OID matches `expected_oid` byte-for-byte.
pub fn decode_and_verify_git_object(
    expected_oid: &str,
    framed: &[u8],
) -> Result<(GitObjectType, Vec<u8>)> {
    let algo = validate_git_oid(expected_oid)?;
    let actual_oid = algo.hash_framed(framed);
    if actual_oid != expected_oid {
        return Err(format!(
            "GIT_OBJECT_OID_MISMATCH: expected {expected_oid}, computed {actual_oid}"
        ));
    }
    let nul_pos = framed
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("GIT_OBJECT_CORRUPT: missing NUL header delimiter for {expected_oid}"))?;
    let header = std::str::from_utf8(&framed[..nul_pos])
        .map_err(|_| format!("GIT_OBJECT_CORRUPT: non-UTF8 Git header for {expected_oid}"))?;
    let (kind_str, size_str) = header
        .split_once(' ')
        .ok_or_else(|| format!("GIT_OBJECT_CORRUPT: malformed Git header '{header}'"))?;
    let kind = GitObjectType::parse(kind_str)?;
    let declared_size: usize = size_str
        .parse()
        .map_err(|_| format!("GIT_OBJECT_CORRUPT: invalid Git object size '{size_str}'"))?;
    let body = &framed[nul_pos + 1..];
    if body.len() != declared_size {
        return Err(format!(
            "GIT_OBJECT_CORRUPT: declared size {declared_size} != actual body length {} for {expected_oid}",
            body.len()
        ));
    }
    Ok((kind, body.to_vec()))
}

/// Manifest stored at `git/objects/<2-hex>/<rest>` when a framed Git object exceeds
/// `MAX_GIT_INLINE_OBJECT_BYTES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkedGitObjectManifest {
    pub schema_version: String,
    pub git_oid: String,
    pub git_type: GitObjectType,
    pub git_hash: GitHashAlgo,
    pub git_size: u64,
    pub framed_byte_len: u64,
    pub framed_sha256: String,
    pub chunk_keys: Vec<String>,
    pub chunk_sha256s: Vec<String>,
}

/// Remote symbolic `HEAD` descriptor persisted at `git/HEAD`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGitHead {
    pub schema_version: String,
    pub symbolic_ref: String,
    pub git_hash: GitHashAlgo,
}

/// Snapshot of remote Git refs and symbolic `HEAD` observed in a storage backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGitRefsSnapshot {
    pub schema_version: String,
    pub backend: String,
    pub head: Option<RemoteGitHead>,
    pub refs: Vec<RefState>,
}

/// Options controlling [`push_git_refs`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GitCloudPushOptions {
    /// Specific full Git refs (`refs/heads/main`, `refs/tags/v1`) to push.
    /// When empty and `all_refs == false`, pushes the repository's current `HEAD` branch.
    pub refs: Vec<String>,
    /// Push all local `refs/heads/*` and `refs/tags/*`.
    pub all_refs: bool,
    /// Allow non-fast-forward updates strictly guarded by the observed remote CAS generation/OID.
    pub force_with_lease: bool,
    /// Explicit symbolic HEAD ref to record at `git/HEAD` (defaults to current HEAD branch when unset remotely).
    pub update_head_symbolic_ref: Option<String>,
    /// Actor identity recorded on commits and ledger entries.
    pub actor: String,
    /// Append a hash-chained push receipt to `git/push-log` ledger (default: `true`).
    pub record_audit_ledger: bool,
    /// Maximum inline framed Git object byte size before splitting into chunks (defaults to `MAX_GIT_INLINE_OBJECT_BYTES`).
    pub inline_threshold_bytes: Option<usize>,
    /// Deterministic chunk size when splitting large objects (defaults to `GIT_CHUNK_SIZE_BYTES`).
    pub chunk_size_bytes: Option<usize>,
}

impl GitCloudPushOptions {
    pub fn for_current_branch(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            record_audit_ledger: true,
            ..Self::default()
        }
    }
}

/// Per-ref outcome recorded by [`push_git_refs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRefPushOutcome {
    pub ref_name: String,
    pub old_oid: Option<String>,
    pub new_oid: Option<String>,
    pub generation: u64,
    pub status: String,
}

/// Report returned by [`push_git_refs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCloudPushReport {
    pub schema_version: String,
    pub backend: String,
    pub git_hash: GitHashAlgo,
    pub objects_uploaded: usize,
    pub chunks_uploaded: usize,
    pub bytes_uploaded: u64,
    pub commit_batches: usize,
    pub refs: Vec<GitRefPushOutcome>,
    pub head_symbolic_ref: Option<String>,
    pub ledger_seq: Option<u64>,
}

/// Options controlling [`fetch_git_refs`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GitCloudFetchOptions {
    /// Specific remote refs (`refs/heads/main`, etc.) to fetch; empty fetches all `refs/heads/*` and `refs/tags/*`.
    pub refs: Vec<String>,
    /// When `Some("cloud")`, maps `refs/heads/<branch>` -> `refs/remotes/cloud/<branch>` (tags stay `refs/tags/*`).
    /// When `None`, writes directly to the exact remote ref names (`refs/heads/*`, `refs/tags/*`).
    pub remote_tracking_name: Option<String>,
}

/// Per-ref outcome recorded by [`fetch_git_refs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRefFetchOutcome {
    pub remote_ref: String,
    pub local_ref: String,
    pub oid: String,
    pub remote_generation: u64,
    pub updated: bool,
}

/// Report returned by [`fetch_git_refs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCloudFetchReport {
    pub schema_version: String,
    pub backend: String,
    pub objects_fetched: usize,
    pub objects_already_local: usize,
    pub chunks_reassembled: usize,
    pub bytes_fetched: u64,
    pub refs: Vec<GitRefFetchOutcome>,
    pub head: Option<RemoteGitHead>,
}

/// Options controlling [`clone_from_cloud`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCloudCloneOptions {
    pub bare: bool,
    pub remote_name: String,
    pub branch: Option<String>,
    pub verify_fsck: bool,
}

impl Default for GitCloudCloneOptions {
    fn default() -> Self {
        Self {
            bare: false,
            remote_name: "cloud".to_owned(),
            branch: None,
            verify_fsck: true,
        }
    }
}

/// Report returned by [`clone_from_cloud`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCloudCloneReport {
    pub schema_version: String,
    pub backend: String,
    pub target_dir: String,
    pub bare: bool,
    pub git_hash: GitHashAlgo,
    pub checked_out_ref: Option<String>,
    pub head_oid: Option<String>,
    pub objects_fetched: usize,
    pub chunks_reassembled: usize,
    pub bytes_fetched: u64,
    pub refs_count: usize,
    pub fsck_verified: bool,
}

/// Report returned by [`verify_remote_git_store`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCloudVerifyReport {
    pub schema_version: String,
    pub backend: String,
    pub status: String,
    pub head: Option<RemoteGitHead>,
    pub refs_verified: usize,
    pub commits_verified: usize,
    pub trees_verified: usize,
    pub blobs_verified: usize,
    pub tags_verified: usize,
    pub chunked_objects_verified: usize,
    pub total_verified_bytes: u64,
}

// ============================================================================
// Pure-Rust Git Object Reference Parsers (Commits, Binary Trees, Tags)
// ============================================================================

/// Extract `(tree_oid, parent_oids)` from a raw Git commit body.
pub fn parse_git_commit_refs(body: &[u8]) -> Result<(String, Vec<String>)> {
    let text = std::str::from_utf8(body)
        .map_err(|_| "GIT_COMMIT_CORRUPT: commit body is not valid UTF-8".to_owned())?;
    let mut tree_oid: Option<String> = None;
    let mut parents = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("tree ") {
            let oid = rest.trim();
            validate_git_oid(oid)?;
            tree_oid = Some(oid.to_owned());
        } else if let Some(rest) = line.strip_prefix("parent ") {
            let oid = rest.trim();
            validate_git_oid(oid)?;
            parents.push(oid.to_owned());
        }
    }
    let tree = tree_oid.ok_or_else(|| "GIT_COMMIT_CORRUPT: commit missing tree header".to_owned())?;
    Ok((tree, parents))
}

/// Extract child object OIDs from a raw binary Git tree body (`<mode> <name>\0<20|32-byte raw hash>`).
/// Submodule gitlink entries (`mode == "160000"`) are skipped because their target commits reside
/// in external repositories.
pub fn parse_git_tree_child_oids(body: &[u8], algo: GitHashAlgo) -> Result<Vec<String>> {
    Ok(parse_tree_entries(body, algo)?
        .into_iter()
        .filter(|(mode, _, _)| *mode != "160000")
        .map(|(_, _, oid)| oid)
        .collect())
}

type TreeEntry<'a> = (&'a str, &'a [u8], String);

fn parse_tree_entries(body: &[u8], algo: GitHashAlgo) -> Result<Vec<TreeEntry<'_>>> {
    let hash_len = algo.raw_len();
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let space_rel = body[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| "GIT_TREE_CORRUPT: missing space after mode".to_owned())?;
        let mode = std::str::from_utf8(&body[pos..pos + space_rel])
            .map_err(|_| "GIT_TREE_CORRUPT: non-UTF8 mode".to_owned())?;
        pos += space_rel + 1;
        let nul_rel = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "GIT_TREE_CORRUPT: missing NUL after entry name".to_owned())?;
        if nul_rel == 0 {
            return Err("GIT_TREE_CORRUPT: empty entry name".to_owned());
        }
        let name = &body[pos..pos + nul_rel];
        pos += nul_rel + 1;
        if pos + hash_len > body.len() {
            return Err("GIT_TREE_CORRUPT: truncated binary object hash".to_owned());
        }
        let raw_hash = &body[pos..pos + hash_len];
        pos += hash_len;
        let mut hex = String::with_capacity(hash_len * 2);
        for &byte in raw_hash {
            let _ = write!(hex, "{byte:02x}");
        }
        out.push((mode, name, hex));
    }
    Ok(out)
}

/// Extract the target object OID from a raw annotated Git tag body.
pub fn parse_git_tag_target_oid(body: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(body)
        .map_err(|_| "GIT_TAG_CORRUPT: tag body is not valid UTF-8".to_owned())?;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("object ") {
            let oid = rest.trim();
            validate_git_oid(oid)?;
            return Ok(oid.to_owned());
        }
    }
    Err("GIT_TAG_CORRUPT: tag missing object header".to_owned())
}

// ============================================================================
// Remote Head & Refs Discovery
// ============================================================================

/// Read the remote symbolic `HEAD` descriptor at `git/HEAD`, if present.
pub fn read_remote_git_head(backend: &dyn MemoriaStorageBackend) -> Result<Option<RemoteGitHead>> {
    let Some(obj) = backend.get_object(GIT_HEAD_OBJECT_KEY)? else {
        return Ok(None);
    };
    let head: RemoteGitHead = serde_json::from_slice(&obj.bytes)
        .map_err(|e| format!("GIT_CLOUD_HEAD_CORRUPT: invalid git/HEAD manifest: {e}"))?;
    if head.schema_version != GIT_OBJECT_STORE_SCHEMA_VERSION {
        return Err(format!(
            "GIT_CLOUD_HEAD_CORRUPT: unsupported schema_version '{}'",
            head.schema_version
        ));
    }
    if !is_git_managed_ref(&head.symbolic_ref) {
        return Err(format!(
            "GIT_CLOUD_HEAD_CORRUPT: unsafe symbolic_ref '{}'",
            head.symbolic_ref
        ));
    }
    Ok(Some(head))
}

/// List all Git-managed refs (`refs/heads/*`, `refs/tags/*`) and symbolic `HEAD` from `backend`.
pub fn list_remote_git_refs(
    backend: &dyn MemoriaStorageBackend,
) -> Result<RemoteGitRefsSnapshot> {
    let mut refs: Vec<RefState> = backend
        .list_refs("refs/")?
        .into_iter()
        .filter(|r| is_git_managed_ref(&r.ref_name))
        .collect();
    refs.sort_by(|a, b| a.ref_name.cmp(&b.ref_name));
    let head = read_remote_git_head(backend)?;
    Ok(RemoteGitRefsSnapshot {
        schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
        backend: backend.backend_kind().as_str().to_owned(),
        head,
        refs,
    })
}

// ============================================================================
// Push: Local Git Repository -> S3-Style Binary Object Store + CAS Refs
// ============================================================================

fn detect_local_git_hash_algo(repo_root: &Path) -> GitHashAlgo {
    if let Ok(out) = git_in_dir(repo_root, &["rev-parse", "--show-object-format"], &[]) {
        let s = String::from_utf8_lossy(&out).trim().to_ascii_lowercase();
        if s == "sha256" {
            return GitHashAlgo::Sha256;
        }
    }
    GitHashAlgo::Sha1
}

fn current_local_head_symbolic_ref(repo_root: &Path) -> Option<String> {
    let out = git_in_dir(repo_root, &["symbolic-ref", "-q", "HEAD"], &[]).ok()?;
    let s = String::from_utf8_lossy(&out).trim().to_owned();
    if is_git_managed_ref(&s) {
        Some(s)
    } else {
        None
    }
}

const EMPTY_TREE_OID_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const EMPTY_TREE_OID_SHA256: &str =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

fn is_empty_tree_oid(oid: &str) -> bool {
    oid == EMPTY_TREE_OID_SHA1 || oid == EMPTY_TREE_OID_SHA256
}

fn local_object_exists(repo_root: &Path, oid: &str) -> bool {
    // Git's `cat-file -e` reports the hardcoded synthetic empty tree as existing even
    // when it has never been materialized in `.git/objects/`, which fails `git fsck --strict`.
    // Return false for the empty tree unless explicitly persisted, so fetches always write it.
    if is_empty_tree_oid(oid) {
        return false;
    }
    git_in_dir(repo_root, &["cat-file", "-e", oid], &[]).is_ok()
}

fn is_local_ancestor(repo_root: &Path, ancestor: &str, descendant: &str) -> bool {
    git_in_dir(
        repo_root,
        &["merge-base", "--is-ancestor", ancestor, descendant],
        &[],
    )
    .is_ok()
}

fn list_all_local_git_refs(repo_root: &Path) -> Result<Vec<(String, String)>> {
    let out = git_in_dir(
        repo_root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads",
            "refs/tags",
        ],
        &[],
    )?;
    let text = String::from_utf8(out).map_err(|_| "invalid UTF-8 from git for-each-ref")?;
    let mut refs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, oid)) = line.split_once(' ') else {
            continue;
        };
        if is_git_managed_ref(name) {
            validate_git_oid(oid)?;
            refs.push((name.to_owned(), oid.to_owned()));
        }
    }
    refs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(refs)
}

/// Delta-push local Git commits, trees, blobs, tags, and refs to `backend` while preserving exact
/// Git object structure, bottom-up dependency order, >900 KiB transparent chunking, fast-forward
/// enforcement, and atomic CAS ref advancement.
pub fn push_git_refs(
    repo_root: &Path,
    backend: &dyn MemoriaStorageBackend,
    opts: &GitCloudPushOptions,
) -> Result<GitCloudPushReport> {
    if !is_git_repository(repo_root) {
        return Err(format!(
            "{} is not a Git repository",
            repo_root.display()
        ));
    }

    let actor = if opts.actor.trim().is_empty() {
        "memoria-cloud-git".to_owned()
    } else {
        opts.actor.trim().to_owned()
    };
    let git_hash = detect_local_git_hash_algo(repo_root);
    let inline_threshold = opts
        .inline_threshold_bytes
        .unwrap_or(MAX_GIT_INLINE_OBJECT_BYTES)
        .clamp(64, MAX_GIT_INLINE_OBJECT_BYTES);
    let chunk_size = opts
        .chunk_size_bytes
        .unwrap_or(GIT_CHUNK_SIZE_BYTES)
        .clamp(64, MAX_GIT_INLINE_OBJECT_BYTES);

    // 1. Resolve target local refs -> Option<oid> (None means delete if explicitly requested via push spec).
    let mut target_refs: BTreeMap<String, Option<String>> = BTreeMap::new();
    if opts.all_refs {
        for (ref_name, oid) in list_all_local_git_refs(repo_root)? {
            target_refs.insert(ref_name, Some(oid));
        }
    } else if !opts.refs.is_empty() {
        for spec in &opts.refs {
            let ref_name = normalize_git_ref_name(spec)?;
            let oid = resolve_ref_opt(repo_root, &ref_name)?;
            target_refs.insert(ref_name, oid);
        }
    } else if let Some(head_ref) = current_local_head_symbolic_ref(repo_root) {
        let oid = resolve_ref_opt(repo_root, &head_ref)?.ok_or_else(|| {
            format!("GIT_CLOUD_EMPTY_BRANCH: current branch '{head_ref}' has no commits yet")
        })?;
        target_refs.insert(head_ref, Some(oid));
    } else {
        return Err("GIT_CLOUD_DETACHED_HEAD: pass explicit --ref <refs/heads/...> or --all when HEAD is detached".to_owned());
    }

    if target_refs.is_empty() {
        return Err("GIT_CLOUD_NO_REFS: no local Git refs found to push".to_owned());
    }

    // 2. Inspect current remote refs & HEAD.
    let remote_snap = list_remote_git_refs(backend)?;
    let remote_by_name: BTreeMap<String, RefState> = remote_snap
        .refs
        .into_iter()
        .map(|r| (r.ref_name.clone(), r))
        .collect();

    // 3. Classify each target ref and enforce fast-forward safety before uploading anything.
    let mut push_oids: BTreeSet<String> = BTreeSet::new();
    let mut ref_cas_ops: Vec<StorageRefCasOp> = Vec::new();
    let mut pending_outcomes: Vec<GitRefPushOutcome> = Vec::new();

    for (ref_name, local_oid_opt) in &target_refs {
        let remote_state = remote_by_name.get(ref_name);
        match (local_oid_opt, remote_state) {
            (Some(local_oid), Some(rem)) if rem.target_oid == *local_oid => {
                pending_outcomes.push(GitRefPushOutcome {
                    ref_name: ref_name.clone(),
                    old_oid: Some(rem.target_oid.clone()),
                    new_oid: Some(local_oid.clone()),
                    generation: rem.generation,
                    status: "up_to_date".to_owned(),
                });
            }
            (Some(local_oid), Some(rem)) => {
                let is_ff = local_object_exists(repo_root, &rem.target_oid)
                    && is_local_ancestor(repo_root, &rem.target_oid, local_oid);
                if !is_ff && !opts.force_with_lease {
                    return Err(format!(
                        "GIT_CLOUD_NON_FAST_FORWARD: remote ref '{ref_name}' is at {} (gen {}) which is not an ancestor of local {}; run cloud-git fetch/sync or pass --force-with-lease",
                        rem.target_oid, rem.generation, local_oid
                    ));
                }
                push_oids.insert(local_oid.clone());
                ref_cas_ops.push(StorageRefCasOp::Update {
                    ref_name: ref_name.clone(),
                    new_oid: local_oid.clone(),
                    expected_oid: Some(rem.target_oid.clone()),
                    expected_generation: Some(rem.generation),
                });
                pending_outcomes.push(GitRefPushOutcome {
                    ref_name: ref_name.clone(),
                    old_oid: Some(rem.target_oid.clone()),
                    new_oid: Some(local_oid.clone()),
                    generation: rem.generation.saturating_add(1),
                    status: if is_ff {
                        "fast_forward".to_owned()
                    } else {
                        "force_with_lease".to_owned()
                    },
                });
            }
            (Some(local_oid), None) => {
                push_oids.insert(local_oid.clone());
                ref_cas_ops.push(StorageRefCasOp::Update {
                    ref_name: ref_name.clone(),
                    new_oid: local_oid.clone(),
                    expected_oid: None,
                    expected_generation: None,
                });
                pending_outcomes.push(GitRefPushOutcome {
                    ref_name: ref_name.clone(),
                    old_oid: None,
                    new_oid: Some(local_oid.clone()),
                    generation: 1,
                    status: "created".to_owned(),
                });
            }
            (None, Some(rem)) => {
                ref_cas_ops.push(StorageRefCasOp::Delete {
                    ref_name: ref_name.clone(),
                    expected_oid: rem.target_oid.clone(),
                    expected_generation: Some(rem.generation),
                });
                pending_outcomes.push(GitRefPushOutcome {
                    ref_name: ref_name.clone(),
                    old_oid: Some(rem.target_oid.clone()),
                    new_oid: None,
                    generation: rem.generation,
                    status: "deleted".to_owned(),
                });
            }
            (None, None) => {
                pending_outcomes.push(GitRefPushOutcome {
                    ref_name: ref_name.clone(),
                    old_oid: None,
                    new_oid: None,
                    generation: 0,
                    status: "already_absent".to_owned(),
                });
            }
        }
    }

    // Decide whether `git/HEAD` should be written/updated.
    let desired_head_ref = opts.update_head_symbolic_ref.clone().or_else(|| {
        if remote_snap.head.is_none() {
            current_local_head_symbolic_ref(repo_root).or_else(|| {
                target_refs
                    .keys()
                    .find(|r| r.starts_with("refs/heads/"))
                    .cloned()
            })
        } else {
            None
        }
    });
    if let Some(ref sym) = desired_head_ref {
        if !is_git_managed_ref(sym) {
            return Err(format!("invalid head symbolic ref '{sym}'"));
        }
    }

    // 4. Enumerate reachable Git objects not already anchored by known remote refs.
    let mut rev_list_args: Vec<String> = vec!["rev-list".into(), "--objects".into()];
    for oid in &push_oids {
        rev_list_args.push(oid.clone());
    }
    let known_remote_oids: BTreeSet<String> = remote_by_name
        .values()
        .map(|r| r.target_oid.clone())
        .filter(|oid| local_object_exists(repo_root, oid))
        .collect();
    if !known_remote_oids.is_empty() {
        rev_list_args.push("--not".into());
        for oid in &known_remote_oids {
            rev_list_args.push(oid.clone());
        }
    }

    let mut missing_oids: Vec<String> = Vec::new();
    let mut seen_oids: BTreeSet<String> = BTreeSet::new();
    if !push_oids.is_empty() {
        let arg_refs: Vec<&str> = rev_list_args.iter().map(String::as_str).collect();
        let raw = git_in_dir(repo_root, &arg_refs, &[])?;
        let text = String::from_utf8(raw).map_err(|_| "invalid UTF-8 from git rev-list")?;
        for line in text.lines() {
            let oid = line.split_whitespace().next().unwrap_or("");
            if !oid.is_empty() && seen_oids.insert(oid.to_owned()) {
                validate_git_oid(oid)?;
                missing_oids.push(oid.to_owned());
            }
        }
    }

    // A target excluded by rev-list --not does not pass through projection
    // staging below. Check its remote canonical objects and all derived bytes.
    let mut checked = BTreeSet::new();
    for (name, target) in &target_refs {
        if !name.starts_with("refs/heads/") {
            continue;
        }
        if let Some(oid) = target {
            if !seen_oids.contains(oid) && checked.insert(oid) {
                projection::verify_reused_tip(backend, oid)?;
            }
        }
    }

    if ref_cas_ops.is_empty() && desired_head_ref.is_none() {
        return Ok(GitCloudPushReport {
            schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
            backend: backend.backend_kind().as_str().to_owned(),
            git_hash,
            objects_uploaded: 0,
            chunks_uploaded: 0,
            bytes_uploaded: 0,
            commit_batches: 0,
            refs: pending_outcomes,
            head_symbolic_ref: remote_snap.head.map(|h| h.symbolic_ref),
            ledger_seq: None,
        });
    }

    // 5. Read missing Git objects via scoped persistent `git cat-file --batch`, verify exact OIDs,
    //    and sort strictly bottom-up: blob -> tree -> commit -> tag.
    let mut staged: Vec<StagedGitObject> = Vec::with_capacity(missing_oids.len());
    if !missing_oids.is_empty() {
        let mut reader = GitBatchReader::open(repo_root)?;
        for oid in &missing_oids {
            let (actual_oid, kind_str, body) = reader.read_object(oid)?.ok_or_else(|| {
                format!("GIT_OBJECT_MISSING_LOCAL: object {oid} not found in local repo")
            })?;
            if actual_oid != *oid {
                return Err(format!(
                    "GIT_OBJECT_OID_MISMATCH: local repo returned {actual_oid} for {oid}"
                ));
            }
            let kind = GitObjectType::parse(&kind_str)?;
            let framed = encode_git_object(kind, &body);
            let computed = git_hash.hash_framed(&framed);
            if computed != *oid {
                return Err(format!(
                    "GIT_OBJECT_OID_MISMATCH: locally framed {kind_str} hashed to {computed}, expected {oid}"
                ));
            }
            staged.push(StagedGitObject {
                oid: oid.clone(),
                kind,
                body_len: body.len(),
                framed,
            });
        }
    }

    staged.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.oid.cmp(&b.oid)));

    // 6. Pack into dependency-ordered BinaryObjectRecords (chunks ALWAYS precede their manifest,
    //    and all objects precede ref CAS updates!).
    let commits: Vec<_> = staged
        .iter()
        .filter(|o| o.kind == GitObjectType::Commit)
        .map(|o| o.oid.clone())
        .collect();
    let objects_uploaded = staged.len();
    let mut upload_records = pack_git_objects(staged, git_hash, inline_threshold, chunk_size)?;
    let chunks_uploaded = upload_records.len() - objects_uploaded;
    let bytes_uploaded: u64 = upload_records.iter().map(|o| o.byte_len as u64).sum();

    // A commit-specific projection can be staged before the ref CAS. The
    // accepted revision is selected only through the atomically published ref.
    projection::stage(repo_root, backend, &commits, &mut upload_records)?;

    // 7. Flush object batches within strict HTTP/Postgres bounds.
    let mut commit_batches = upload_git_records(
        backend,
        &actor,
        "memoria git-object-store upload batch",
        upload_records,
    )?;

    // 8. Final atomic commit: CAS-advance all refs + optional git/HEAD + optional audit ledger entry.
    let mut final_objects = Vec::new();
    if let Some(ref sym) = desired_head_ref {
        let head_doc = RemoteGitHead {
            schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
            symbolic_ref: sym.clone(),
            git_hash,
        };
        let head_bytes = serde_json::to_vec(&head_doc)
            .map_err(|e| format!("serialize git/HEAD failed: {e}"))?;
        final_objects.push(
            BinaryObjectRecord::new(GIT_HEAD_OBJECT_KEY, StoredObjectKind::Manifest, head_bytes)?
                .with_content_type(GIT_HEAD_CONTENT_TYPE)
                .with_metadata(json!({
                    "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                    "symbolic_ref": sym,
                    "git_hash": git_hash.as_str(),
                })),
        );
    }

    let mut ledger_appends = Vec::new();
    let attempt = crate::storage_backend::fresh_attempt_key()?;
    if opts.record_audit_ledger && !ref_cas_ops.is_empty() {
        // A name that is absent may have been deleted. Its generation is
        // determined by the atomic writer, never guessed from absence.
        let mut refs = json!(pending_outcomes);
        if let Some(rows) = refs.as_array_mut() {
            for row in rows {
                if row["status"] == "created" {
                    row["generation"] = serde_json::Value::Null;
                    row["generation_source"] = json!("atomic_receipt");
                }
            }
        }
        let receipt_payload = serde_json::to_vec(&json!({
            "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
            "publication_id": attempt,
            "git_hash": git_hash.as_str(),
            "objects_uploaded": objects_uploaded,
            "chunks_uploaded": chunks_uploaded,
            "bytes_uploaded": bytes_uploaded,
            "refs": refs,
        }))
        .map_err(|e| format!("serialize push ledger receipt failed: {e}"))?;
        let ledger_req =
            LedgerAppendRequest::new(GIT_PUSH_LEDGER_NAME, "git.push", receipt_payload)?
                .with_idempotency_key(attempt.clone());
        ledger_appends.push(ledger_req);
    }

    let request = AtomicCommitRequest {
        objects: final_objects,
        idempotency_key: Some(attempt),
        ref_ops: ref_cas_ops,
        ledger_appends,
        actor,
        message: "memoria git-object-store atomic ref advancement".to_owned(),
        ..Default::default()
    };
    let final_resp = backend.commit_atomic(&request)?;
    final_resp.verify_ref_updates(&request.ref_ops)?;
    if let Some(expected) = request.ledger_appends.first() {
        let [entry] = final_resp.ledger_entries.as_slice() else {
            return Err("MEMORIA_PUBLICATION_UNVERIFIED: missing push ledger entry".into());
        };
        entry.verify_integrity()?;
        if entry.ledger_name != expected.ledger_name
            || entry.entry_kind != expected.entry_kind
            || entry.idempotency_key != expected.idempotency_key
            || entry.payload != expected.payload
        {
            return Err("MEMORIA_PUBLICATION_UNVERIFIED: push ledger mismatch".into());
        }
    }
    commit_batches += 1;

    // Reflect exact committed generations returned by the backend.
    let updated_gens: BTreeMap<String, u64> = final_resp
        .refs
        .iter()
        .map(|r| (r.ref_name.clone(), r.generation))
        .collect();
    for outcome in &mut pending_outcomes {
        if let Some(&gen) = updated_gens.get(&outcome.ref_name) {
            outcome.generation = gen;
        }
    }

    let ledger_seq = final_resp.ledger_entries.first().map(|e| e.seq);
    let head_symbolic_ref = desired_head_ref.or_else(|| remote_snap.head.map(|h| h.symbolic_ref));

    Ok(GitCloudPushReport {
        schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
        backend: backend.backend_kind().as_str().to_owned(),
        git_hash,
        objects_uploaded,
        chunks_uploaded,
        bytes_uploaded,
        commit_batches,
        refs: pending_outcomes,
        head_symbolic_ref,
        ledger_seq,
    })
}

// ============================================================================
// Object Retrieval & Fail-Closed Reassembly (Inline + Chunked > 900 KiB)
// ============================================================================

struct StagedGitObject {
    oid: String,
    kind: GitObjectType,
    body_len: usize,
    framed: Vec<u8>,
}

fn pack_git_objects(
    staged: Vec<StagedGitObject>,
    git_hash: GitHashAlgo,
    inline_threshold: usize,
    chunk_size: usize,
) -> Result<Vec<BinaryObjectRecord>> {
    let mut upload_records = Vec::new();
    for obj in staged {
        let key = git_object_key(&obj.oid)?;
        if obj.framed.len() <= inline_threshold {
            let meta = json!({
                "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                "git_oid": obj.oid,
                "git_type": obj.kind.as_str(),
                "git_size": obj.body_len as u64,
                "git_hash": git_hash.as_str(),
                "chunked": false,
            });
            let rec = BinaryObjectRecord::new(key, StoredObjectKind::Raw, obj.framed)?
                .with_content_type(GIT_OBJECT_CONTENT_TYPE)
                .with_metadata(meta);
            upload_records.push(rec);
        } else {
            let framed_sha256 = sha256_hex(&obj.framed);
            let total_chunks = obj.framed.len().div_ceil(chunk_size);
            if total_chunks > MAX_GIT_OBJECT_CHUNKS {
                return Err(format!(
                    "GIT_OBJECT_TOO_LARGE: object {} requires {total_chunks} chunks (max {MAX_GIT_OBJECT_CHUNKS})",
                    obj.oid
                ));
            }
            let mut chunk_keys = Vec::with_capacity(total_chunks);
            let mut chunk_sha256s = Vec::with_capacity(total_chunks);
            for (idx, part) in obj.framed.chunks(chunk_size).enumerate() {
                let ckey = git_object_chunk_key(&obj.oid, idx)?;
                let csha = sha256_hex(part);
                chunk_keys.push(ckey.clone());
                chunk_sha256s.push(csha);
                let crec =
                    BinaryObjectRecord::new(ckey, StoredObjectKind::ArchiveChunk, part.to_vec())?
                        .with_content_type("application/octet-stream")
                        .with_metadata(json!({
                            "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                            "git_oid": obj.oid,
                            "chunk_index": idx as u64,
                            "chunk_count": total_chunks as u64,
                        }));
                upload_records.push(crec);
            }
            let manifest = ChunkedGitObjectManifest {
                schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
                git_oid: obj.oid.clone(),
                git_type: obj.kind,
                git_hash,
                git_size: obj.body_len as u64,
                framed_byte_len: obj.framed.len() as u64,
                framed_sha256,
                chunk_keys,
                chunk_sha256s,
            };
            let manifest_bytes = serde_json::to_vec(&manifest)
                .map_err(|e| format!("serialize chunked Git manifest failed: {e}"))?;
            let mrec = BinaryObjectRecord::new(key, StoredObjectKind::Manifest, manifest_bytes)?
                .with_content_type(GIT_CHUNKED_MANIFEST_CONTENT_TYPE)
                .with_metadata(json!({
                    "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                    "git_oid": obj.oid,
                    "git_type": obj.kind.as_str(),
                    "git_size": obj.body_len as u64,
                    "git_hash": git_hash.as_str(),
                    "chunked": true,
                    "chunk_count": total_chunks as u64,
                }));
            upload_records.push(mrec);
        }
    }

    Ok(upload_records)
}

/// Flush in dependency order without collecting another copy of the upload.
fn upload_git_records(
    backend: &dyn MemoriaStorageBackend,
    actor: &str,
    message: &str,
    records: impl IntoIterator<Item = BinaryObjectRecord>,
) -> Result<usize> {
    let mut batches = 0;
    let mut flush = |objects| -> Result<()> {
        let mut req = AtomicCommitRequest {
            objects,
            actor: actor.to_owned(),
            message: message.to_owned(),
            ..Default::default()
        };
        loop {
            match backend.commit_atomic(&req) {
                Ok(_) => {
                    batches += 1;
                    return Ok(());
                }
                Err(err) if err.starts_with("MEMORIA_OBJECT_EXISTS:") => {
                    // An identical subtree or an interrupted upload can have
                    // published some of the immutable objects. Never convert
                    // a conflicting create into an overwrite. Each retry must
                    // remove at least one independently verified object.
                    let keys: Vec<_> = req
                        .objects
                        .iter()
                        .filter(|o| o.if_none_match)
                        .map(|o| o.object_key.clone())
                        .collect();
                    if keys.is_empty() {
                        return Err(err);
                    }
                    let reply = backend.read_batch(&ReadLookupRequest {
                        object_keys: keys,
                        ..Default::default()
                    })?;
                    let mut matched = BTreeSet::new();
                    for found in reply.objects {
                        found.verify()?;
                        if !req.objects.iter().any(|o| {
                            o.if_none_match
                                && o.object_key == found.object_key
                                && o.object_kind == found.object_kind
                                && o.content_type == found.content_type
                                && o.bytes == found.bytes
                        }) || !matched.insert(found.object_key)
                        {
                            return Err(
                                "GIT_OBJECT_CONFLICT: incompatible existing immutable object"
                                    .into(),
                            );
                        }
                    }
                    if matched.is_empty() {
                        return Err(err);
                    }
                    req.objects
                        .retain(|o| !o.if_none_match || !matched.contains(&o.object_key));
                    if req.objects.is_empty() {
                        return Ok(());
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };
    let mut pending = Vec::new();
    let mut bytes = 0usize;
    for record in records {
        if !pending.is_empty()
            && (pending.len() >= MAX_GIT_COMMIT_BATCH_OBJECTS
                || bytes.saturating_add(record.byte_len) > MAX_GIT_COMMIT_BATCH_BYTES)
        {
            flush(std::mem::take(&mut pending))?;
            bytes = 0;
        }
        bytes = bytes.saturating_add(record.byte_len);
        pending.push(record);
    }
    if !pending.is_empty() {
        flush(pending)?;
    }
    Ok(batches)
}

struct FetchedGitObject {
    oid: String,
    kind: GitObjectType,
    body: Vec<u8>,
    framed_bytes: usize,
    chunks_reassembled: usize,
}

fn fetch_and_verify_git_object_batch(
    backend: &dyn MemoriaStorageBackend,
    oids: &[String],
) -> Result<Vec<FetchedGitObject>> {
    fetch_git_batch(backend, oids, None)
}

// A projection lookup can require the revision manifest in the same
// request as its commit. Presence only permits independent verification.
fn fetch_git_batch(
    backend: &dyn MemoriaStorageBackend,
    oids: &[String],
    required_manifest: Option<&str>,
) -> Result<Vec<FetchedGitObject>> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut key_to_oid: BTreeMap<String, String> = BTreeMap::new();
    let mut keys = Vec::with_capacity(oids.len());
    for oid in oids {
        let k = git_object_key(oid)?;
        key_to_oid.insert(k.clone(), oid.clone());
        keys.push(k);
    }

    if let Some(key) = required_manifest {
        if keys.len() != 1 {
            return Err("GIT_PROJECTION_INVALID: expected one commit".into());
        }
        keys.push(key.to_owned());
    }
    let resp = backend.read_batch(&ReadLookupRequest {
        object_keys: keys,
        ..Default::default()
    })?;

    let mut returned: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
    for obj in resp.objects {
        obj.verify()?;
        if returned.insert(obj.object_key.clone(), obj).is_some() {
            return Err("GIT_OBJECT_CORRUPT: duplicate object response".into());
        }
    }
    if let Some(key) = required_manifest {
        if returned.remove(key).is_none_or(|o| {
            o.object_kind != StoredObjectKind::Manifest || o.content_type != "application/json"
        }) {
            return Err("GIT_PROJECTION_INVALID: missing or mistyped manifest".into());
        }
    }
    if returned.keys().any(|k| !key_to_oid.contains_key(k)) {
        return Err("GIT_OBJECT_CORRUPT: unsolicited object response".into());
    }

    let mut out = Vec::with_capacity(oids.len());
    for (key, oid) in key_to_oid {
        let obj = returned.remove(&key).ok_or_else(|| {
            format!("GIT_CLOUD_OBJECT_MISSING: required Git object {oid} ({key}) not found in cloud store")
        })?;
        let is_chunked = obj.object_kind == StoredObjectKind::Manifest
            && (obj.content_type == GIT_CHUNKED_MANIFEST_CONTENT_TYPE
                || obj
                    .metadata
                    .get("chunked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false));

        let (framed, chunks_reassembled) = if is_chunked {
            let manifest: ChunkedGitObjectManifest = serde_json::from_slice(&obj.bytes)
                .map_err(|e| format!("GIT_OBJECT_CORRUPT: invalid chunked manifest for {oid}: {e}"))?;
            if manifest.schema_version != GIT_OBJECT_STORE_SCHEMA_VERSION {
                return Err(format!(
                    "GIT_OBJECT_CORRUPT: unsupported chunked manifest schema '{}' for {oid}",
                    manifest.schema_version
                ));
            }
            if manifest.git_oid != oid {
                return Err(format!(
                    "GIT_OBJECT_OID_MISMATCH: chunked manifest claims {} inside slot {oid}",
                    manifest.git_oid
                ));
            }
            validate_sha256_hex("framed_sha256", &manifest.framed_sha256)?;
            if manifest.chunk_keys.is_empty()
                || manifest.chunk_keys.len() != manifest.chunk_sha256s.len()
                || manifest.chunk_keys.len() > MAX_GIT_OBJECT_CHUNKS
            {
                return Err(format!(
                    "GIT_OBJECT_CORRUPT: invalid chunk list for {oid}"
                ));
            }
            let mut reassembled = Vec::with_capacity(manifest.framed_byte_len as usize);
            // Fetch 2 chunks per read batch to stay well inside 4 MiB wire response budgets.
            for chunk_pair in manifest
                .chunk_keys
                .iter()
                .zip(manifest.chunk_sha256s.iter())
                .collect::<Vec<_>>()
                .chunks(2)
            {
                let req_keys: Vec<String> = chunk_pair.iter().map(|(k, _)| (*k).clone()).collect();
                let cresp = backend.read_batch(&ReadLookupRequest {
                    object_keys: req_keys,
                    ..Default::default()
                })?;
                let mut cmap: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
                for cobj in cresp.objects {
                    cobj.verify()?;
                    cmap.insert(cobj.object_key.clone(), cobj);
                }
                for &(ckey, expected_sha) in chunk_pair {
                    let cobj = cmap.remove(ckey).ok_or_else(|| {
                        format!("GIT_CLOUD_OBJECT_MISSING: chunk '{ckey}' missing for {oid}")
                    })?;
                    if cobj.content_sha256 != *expected_sha {
                        return Err(format!(
                            "GIT_OBJECT_CORRUPT: chunk '{ckey}' sha256 mismatch (expected {expected_sha}, got {})",
                            cobj.content_sha256
                        ));
                    }
                    reassembled.extend_from_slice(&cobj.bytes);
                }
            }
            if reassembled.len() as u64 != manifest.framed_byte_len {
                return Err(format!(
                    "GIT_OBJECT_CORRUPT: reassembled length {} != manifest framed_byte_len {} for {oid}",
                    reassembled.len(),
                    manifest.framed_byte_len
                ));
            }
            let actual_framed_sha = sha256_hex(&reassembled);
            if actual_framed_sha != manifest.framed_sha256 {
                return Err(format!(
                    "GIT_OBJECT_CORRUPT: reassembled framed_sha256 {actual_framed_sha} != manifest {} for {oid}",
                    manifest.framed_sha256
                ));
            }
            let nchunks = manifest.chunk_keys.len();
            (reassembled, nchunks)
        } else {
            (obj.bytes, 0)
        };

        let framed_bytes = framed.len();
        let (kind, body) = decode_and_verify_git_object(&oid, &framed)?;
        out.push(FetchedGitObject {
            oid,
            kind,
            body,
            framed_bytes,
            chunks_reassembled,
        });
    }
    Ok(out)
}

fn child_oids_of_git_object(
    kind: GitObjectType,
    body: &[u8],
    algo: GitHashAlgo,
) -> Result<Vec<String>> {
    match kind {
        GitObjectType::Blob => Ok(Vec::new()),
        GitObjectType::Tree => parse_git_tree_child_oids(body, algo),
        GitObjectType::Commit => {
            let (tree, mut parents) = parse_git_commit_refs(body)?;
            let mut out = Vec::with_capacity(1 + parents.len());
            out.push(tree);
            out.append(&mut parents);
            Ok(out)
        }
        GitObjectType::Tag => Ok(vec![parse_git_tag_target_oid(body)?]),
    }
}

// ============================================================================
// Fetch: S3-Style Binary Object Store -> Local Git Repository
// ============================================================================

// Send bounded, length-delimited blob groups through Git plumbing. No
// branch instructions are generated. Each returned object ID must agree
// with its independently verified framed bytes before any local ref moves.
fn write_verified_blobs(repo_root: &Path, mut blobs: &[FetchedGitObject]) -> Result<()> {
    while !blobs.is_empty() {
        let mut input = Vec::new();
        let mut count = 0;
        for obj in blobs.iter().take(96) {
            if count > 0 && input.len() + obj.body.len() > 8 * 1024 * 1024 {
                break;
            }
            count += 1;
            input.extend_from_slice(
                format!("blob\nmark :{count}\ndata {}\n", obj.body.len()).as_bytes(),
            );
            input.extend_from_slice(&obj.body);
            input.extend_from_slice(format!("\nget-mark :{count}\n").as_bytes());
        }
        input.extend_from_slice(b"done\n");
        let output = git_in_dir(repo_root, &["fast-import", "--quiet", "--done"], &input)?;
        let ids = std::str::from_utf8(&output).map_err(|_| "invalid Git blob response")?;
        if !ids
            .lines()
            .eq(blobs[..count].iter().map(|obj| obj.oid.as_str()))
        {
            return Err("GIT_OBJECT_OID_MISMATCH: local Git blob import".into());
        }
        blobs = &blobs[count..];
    }
    Ok(())
}

/// Fail-closed fetch of remote Git refs and all reachable missing commits, trees, blobs, and tags
/// from `backend` into `repo_root`.
pub fn fetch_git_refs(
    repo_root: &Path,
    backend: &dyn MemoriaStorageBackend,
    opts: &GitCloudFetchOptions,
) -> Result<GitCloudFetchReport> {
    if !is_git_repository(repo_root) {
        return Err(format!(
            "{} is not a Git repository",
            repo_root.display()
        ));
    }

    hydrate_snapshot(
        repo_root,
        backend,
        opts,
        list_remote_git_refs(backend)?,
        false,
    )
}

// For a fresh clone the caller already selected HEAD and the object format.
// Reuse exactly that snapshot even if a writer advances the ref mid-clone.
fn hydrate_snapshot(
    repo_root: &Path,
    backend: &dyn MemoriaStorageBackend,
    opts: &GitCloudFetchOptions,
    snap: RemoteGitRefsSnapshot,
    fresh: bool,
) -> Result<GitCloudFetchReport> {
    let selected_refs: Vec<RefState> = if opts.refs.is_empty() {
        snap.refs
    } else {
        let mut wanted = BTreeSet::new();
        for r in &opts.refs {
            wanted.insert(normalize_git_ref_name(r)?);
        }
        snap.refs
            .into_iter()
            .filter(|r| wanted.contains(&r.ref_name))
            .collect()
    };

    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut objects_already_local: usize = 0;

    for r in &selected_refs {
        validate_git_oid(&r.target_oid)?;
        if visited.insert(r.target_oid.clone()) {
            if !fresh && local_object_exists(repo_root, &r.target_oid) {
                objects_already_local += 1;
            } else {
                queue.push_back(r.target_oid.clone());
            }
        }
    }

    let mut fetched_objects: Vec<FetchedGitObject> = Vec::new();
    let mut chunks_reassembled: usize = 0;
    let mut bytes_fetched: u64 = 0;

    while !queue.is_empty() {
        let mut batch = Vec::with_capacity(MAX_GIT_READ_BATCH_OBJECTS);
        while batch.len() < MAX_GIT_READ_BATCH_OBJECTS {
            let Some(oid) = queue.pop_front() else {
                break;
            };
            batch.push(oid);
        }

        let objects = fetch_and_verify_git_object_batch(backend, &batch)?;
        for obj in objects {
            let algo = validate_git_oid(&obj.oid)?;
            let children = child_oids_of_git_object(obj.kind, &obj.body, algo)?;
            for child in children {
                if visited.insert(child.clone()) {
                    if !fresh && local_object_exists(repo_root, &child) {
                        objects_already_local += 1;
                    } else {
                        queue.push_back(child);
                    }
                }
            }
            chunks_reassembled += obj.chunks_reassembled;
            bytes_fetched = bytes_fetched.saturating_add(obj.framed_bytes as u64);
            fetched_objects.push(obj);
        }
    }

    // Write verified objects into the local Git ODB bottom-up: blob -> tree -> commit -> tag.
    fetched_objects.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.oid.cmp(&b.oid)));
    let first_non_blob = fetched_objects.partition_point(|o| o.kind == GitObjectType::Blob);
    write_verified_blobs(repo_root, &fetched_objects[..first_non_blob])?;
    for obj in &fetched_objects[first_non_blob..] {
        let written_raw = git_in_dir(
            repo_root,
            &["hash-object", "-w", "-t", obj.kind.as_str(), "--stdin"],
            &obj.body,
        )?;
        let written_oid = String::from_utf8(written_raw)
            .map_err(|_| "invalid UTF-8 from git hash-object")?
            .trim()
            .to_owned();
        if written_oid != obj.oid {
            return Err(format!(
                "GIT_OBJECT_OID_MISMATCH: local git hash-object wrote {written_oid}, expected {}",
                obj.oid
            ));
        }
    }

    // Update local refs atomically.
    let mut cas_ops: Vec<RefCasOp> = Vec::new();
    let mut outcomes: Vec<GitRefFetchOutcome> = Vec::new();

    for r in &selected_refs {
        let local_ref = map_remote_ref_to_local(&r.ref_name, opts.remote_tracking_name.as_deref())?;
        let cur_local = resolve_ref_opt(repo_root, &local_ref)?;
        let updated = cur_local.as_deref() != Some(r.target_oid.as_str());
        if updated {
            cas_ops.push(RefCasOp::Update {
                ref_name: local_ref.clone(),
                new_oid: r.target_oid.clone(),
                expected_old_oid: cur_local,
            });
        }
        outcomes.push(GitRefFetchOutcome {
            remote_ref: r.ref_name.clone(),
            local_ref,
            oid: r.target_oid.clone(),
            remote_generation: r.generation,
            updated,
        });
    }

    if !cas_ops.is_empty() {
        atomic_update_refs_local(repo_root, &cas_ops)?;
    }

    Ok(GitCloudFetchReport {
        schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
        backend: backend.backend_kind().as_str().to_owned(),
        objects_fetched: fetched_objects.len(),
        objects_already_local,
        chunks_reassembled,
        bytes_fetched,
        refs: outcomes,
        head: snap.head,
    })
}

// ============================================================================
// Clone / Hydrate: Fresh Local Git Repository Directly from Cloud Object Store
// ============================================================================

/// Hydrate a brand-new local Git repository at `target_dir` directly from `backend`,
/// preserving byte-for-byte identical Git commit/tree/blob OIDs and optionally proving
/// structural validity via `git fsck --strict`.
pub fn clone_from_cloud(
    backend: &dyn MemoriaStorageBackend,
    target_dir: &Path,
    opts: &GitCloudCloneOptions,
) -> Result<GitCloudCloneReport> {
    if target_dir.exists() {
        let mut entries = fs::read_dir(target_dir)
            .map_err(|e| format!("cannot inspect target_dir '{}': {e}", target_dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "GIT_CLOUD_CLONE_NONEMPTY: target directory '{}' already exists and is not empty",
                target_dir.display()
            ));
        }
    } else {
        fs::create_dir_all(target_dir)
            .map_err(|e| format!("failed creating target_dir '{}': {e}", target_dir.display()))?;
    }

    let snap = list_remote_git_refs(backend)?;
    let git_hash = if let Some(ref h) = snap.head {
        h.git_hash
    } else if let Some(first) = snap.refs.first() {
        validate_git_oid(&first.target_oid)?
    } else {
        GitHashAlgo::Sha1
    };

    let default_ref = if let Some(ref br) = opts.branch {
        normalize_git_ref_name(br)?
    } else if let Some(ref h) = snap.head {
        h.symbolic_ref.clone()
    } else if snap.refs.iter().any(|r| r.ref_name == "refs/heads/main") {
        "refs/heads/main".to_owned()
    } else if let Some(first_head) = snap.refs.iter().find(|r| r.ref_name.starts_with("refs/heads/")) {
        first_head.ref_name.clone()
    } else {
        "refs/heads/main".to_owned()
    };

    let default_branch = default_ref
        .strip_prefix("refs/heads/")
        .unwrap_or("main");

    let mut init_args: Vec<&str> = vec!["init"];
    if opts.bare {
        init_args.push("--bare");
    }
    init_args.push("-b");
    init_args.push(default_branch);
    if git_hash == GitHashAlgo::Sha256 {
        init_args.push("--object-format=sha256");
    }
    git_in_dir(target_dir, &init_args, &[])?;

    // Hydrate direct refs (`refs/heads/*`, `refs/tags/*`).
    let fetch_report = hydrate_snapshot(
        target_dir,
        backend,
        &GitCloudFetchOptions {
            refs: Vec::new(),
            remote_tracking_name: None,
        },
        snap,
        true,
    )?;

    // Also populate remote-tracking refs (`refs/remotes/<remote>/*`) on non-bare clones.
    if !opts.bare && !opts.remote_name.trim().is_empty() {
        let mut tracking_ops = Vec::new();
        for r in &fetch_report.refs {
            if let Some(branch) = r.remote_ref.strip_prefix("refs/heads/") {
                let tracking = format!("refs/remotes/{}/{branch}", opts.remote_name.trim());
                tracking_ops.push(RefCasOp::Update {
                    ref_name: tracking,
                    new_oid: r.oid.clone(),
                    expected_old_oid: None,
                });
            }
        }
        if !tracking_ops.is_empty() {
            atomic_update_refs_local(target_dir, &tracking_ops)?;
        }
    }

    let head_oid = resolve_ref_opt(target_dir, &default_ref)?;
    let checked_out_ref = if head_oid.is_some() {
        git_in_dir(target_dir, &["symbolic-ref", "HEAD", &default_ref], &[])?;
        if !opts.bare {
            git_in_dir_with_env(
                target_dir,
                &["reset", "--hard", "HEAD"],
                &[],
                &[("GIT_CONFIG_NOSYSTEM", "1")],
            )?;
        }
        Some(default_ref)
    } else {
        None
    };

    let mut fsck_verified = false;
    if opts.verify_fsck {
        git_in_dir(target_dir, &["fsck", "--strict"], &[])?;
        fsck_verified = true;
    }

    Ok(GitCloudCloneReport {
        schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
        backend: backend.backend_kind().as_str().to_owned(),
        target_dir: target_dir.display().to_string(),
        bare: opts.bare,
        git_hash,
        checked_out_ref,
        head_oid,
        objects_fetched: fetch_report.objects_fetched,
        chunks_reassembled: fetch_report.chunks_reassembled,
        bytes_fetched: fetch_report.bytes_fetched,
        refs_count: fetch_report.refs.len(),
        fsck_verified,
    })
}

// ============================================================================
// Pure-Remote Verification (Zero Local Checkout Required)
// ============================================================================

/// Independently walk every reachable Git object from all remote `refs/heads/*` and `refs/tags/*`
/// directly in `backend`, verifying every transport SHA-256, chunked manifest, and recomputed
/// canonical Git OID without needing a local Git checkout.
pub fn verify_remote_git_store(
    backend: &dyn MemoriaStorageBackend,
) -> Result<GitCloudVerifyReport> {
    let snap = list_remote_git_refs(backend)?;
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();

    for r in &snap.refs {
        validate_git_oid(&r.target_oid)?;
        if visited.insert(r.target_oid.clone()) {
            queue.push_back(r.target_oid.clone());
        }
    }

    let mut commits_verified = 0usize;
    let mut trees_verified = 0usize;
    let mut blobs_verified = 0usize;
    let mut tags_verified = 0usize;
    let mut chunked_objects_verified = 0usize;
    let mut total_verified_bytes = 0u64;

    while !queue.is_empty() {
        let mut batch = Vec::with_capacity(MAX_GIT_READ_BATCH_OBJECTS);
        while batch.len() < MAX_GIT_READ_BATCH_OBJECTS {
            let Some(oid) = queue.pop_front() else {
                break;
            };
            batch.push(oid);
        }
        let objects = fetch_and_verify_git_object_batch(backend, &batch)?;
        for obj in objects {
            let algo = validate_git_oid(&obj.oid)?;
            match obj.kind {
                GitObjectType::Commit => commits_verified += 1,
                GitObjectType::Tree => trees_verified += 1,
                GitObjectType::Blob => blobs_verified += 1,
                GitObjectType::Tag => tags_verified += 1,
            }
            if obj.chunks_reassembled > 0 {
                chunked_objects_verified += 1;
            }
            total_verified_bytes = total_verified_bytes.saturating_add(obj.framed_bytes as u64);
            for child in child_oids_of_git_object(obj.kind, &obj.body, algo)? {
                if visited.insert(child.clone()) {
                    queue.push_back(child);
                }
            }
        }
    }

    Ok(GitCloudVerifyReport {
        schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
        backend: backend.backend_kind().as_str().to_owned(),
        status: "verified".to_owned(),
        head: snap.head,
        refs_verified: snap.refs.len(),
        commits_verified,
        trees_verified,
        blobs_verified,
        tags_verified,
        chunked_objects_verified,
        total_verified_bytes,
    })
}

// ============================================================================
// Standard `gitremote-helpers(7)` Protocol Runner
// ============================================================================

/// Execute the standard Git remote helper stdio protocol (`capabilities`, `list`, `list for-push`,
/// `fetch`, `push`) against `backend` so standard Git tooling can treat Memoria's S3-style binary
/// object store directly as a Git remote.
pub fn run_git_remote_helper<R: BufRead, W: Write>(
    repo_root: &Path,
    remote_name: &str,
    backend: &dyn MemoriaStorageBackend,
    mut reader: R,
    writer: &mut W,
) -> Result<()> {
    let mut line = String::new();
    let mut pending_fetches: Vec<(String, String)> = Vec::new();
    let mut pending_pushes: Vec<(bool, String, String)> = Vec::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("git-remote-helper read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let cmd = line.trim_end_matches(['\r', '\n']);

        if cmd.is_empty() {
            if !pending_fetches.is_empty() {
                let refs: Vec<String> = pending_fetches
                    .drain(..)
                    .map(|(_, r)| r)
                    .collect();
                let _ = fetch_git_refs(
                    repo_root,
                    backend,
                    &GitCloudFetchOptions {
                        refs,
                        remote_tracking_name: Some(remote_name.to_owned()),
                    },
                )?;
                writeln!(writer).map_err(|e| format!("write failed: {e}"))?;
                writer.flush().map_err(|e| format!("flush failed: {e}"))?;
            } else if !pending_pushes.is_empty() {
                let batch = std::mem::take(&mut pending_pushes);
                for (force, src, dst) in batch {
                    let push_res = if src.is_empty() {
                        // Ref deletion spec `:<dst>`
                        delete_remote_git_ref(backend, &dst, "git-remote-helper")
                    } else if src == dst {
                        push_git_refs(
                            repo_root,
                            backend,
                            &GitCloudPushOptions {
                                refs: vec![dst.clone()],
                                all_refs: false,
                                force_with_lease: force,
                                update_head_symbolic_ref: None,
                                actor: "git-remote-helper".to_owned(),
                                record_audit_ledger: true,
                                inline_threshold_bytes: None,
                                chunk_size_bytes: None,
                            },
                        )
                        .map(|_| ())
                    } else {
                        push_mapped_git_ref(repo_root, backend, &src, &dst, force, "git-remote-helper")
                    };
                    match push_res {
                        Ok(()) => {
                            writeln!(writer, "ok {dst}")
                                .map_err(|e| format!("write failed: {e}"))?;
                        }
                        Err(err) => {
                            let safe_err = err.replace(['\r', '\n'], " ");
                            writeln!(writer, "error {dst} {safe_err}")
                                .map_err(|e| format!("write failed: {e}"))?;
                        }
                    }
                }
                writeln!(writer).map_err(|e| format!("write failed: {e}"))?;
                writer.flush().map_err(|e| format!("flush failed: {e}"))?;
            }
            continue;
        }

        if cmd == "capabilities" {
            writeln!(writer, "list").map_err(|e| format!("write failed: {e}"))?;
            writeln!(writer, "fetch").map_err(|e| format!("write failed: {e}"))?;
            writeln!(writer, "push").map_err(|e| format!("write failed: {e}"))?;
            writeln!(writer).map_err(|e| format!("write failed: {e}"))?;
            writer.flush().map_err(|e| format!("flush failed: {e}"))?;
        } else if cmd == "list" || cmd == "list for-push" {
            let snap = list_remote_git_refs(backend)?;
            for r in &snap.refs {
                writeln!(writer, "{} {}", r.target_oid, r.ref_name)
                    .map_err(|e| format!("write failed: {e}"))?;
            }
            if let Some(ref head) = snap.head {
                writeln!(writer, "@{} HEAD", head.symbolic_ref)
                    .map_err(|e| format!("write failed: {e}"))?;
            }
            writeln!(writer).map_err(|e| format!("write failed: {e}"))?;
            writer.flush().map_err(|e| format!("flush failed: {e}"))?;
        } else if let Some(rest) = cmd.strip_prefix("fetch ") {
            let mut parts = rest.split_whitespace();
            let oid = parts
                .next()
                .ok_or("git-remote-helper fetch missing oid")?
                .to_owned();
            let name = parts
                .next()
                .ok_or("git-remote-helper fetch missing ref name")?
                .to_owned();
            pending_fetches.push((oid, name));
        } else if let Some(rest) = cmd.strip_prefix("push ") {
            let (force, spec) = match rest.strip_prefix('+') {
                Some(stripped) => (true, stripped),
                None => (false, rest),
            };
            let (src, dst) = spec
                .split_once(':')
                .ok_or_else(|| format!("git-remote-helper invalid push refspec '{rest}'"))?;
            pending_pushes.push((force, src.to_owned(), dst.to_owned()));
        } else if cmd.starts_with("option ") {
            writeln!(writer, "unsupported").map_err(|e| format!("write failed: {e}"))?;
            writer.flush().map_err(|e| format!("flush failed: {e}"))?;
        } else {
            return Err(format!("git-remote-helper unsupported command '{cmd}'"));
        }
    }
    Ok(())
}

fn delete_remote_git_ref(
    backend: &dyn MemoriaStorageBackend,
    ref_name: &str,
    actor: &str,
) -> Result<()> {
    let ref_name = normalize_git_ref_name(ref_name)?;
    let Some(rem) = backend.get_ref(&ref_name)? else {
        return Ok(());
    };
    backend.commit_atomic(&AtomicCommitRequest {
        ref_ops: vec![StorageRefCasOp::Delete {
            ref_name,
            expected_oid: rem.target_oid,
            expected_generation: Some(rem.generation),
        }],
        actor: actor.to_owned(),
        message: "memoria git-remote-helper delete ref".to_owned(),
        ..Default::default()
    })?;
    Ok(())
}

fn push_mapped_git_ref(
    repo_root: &Path,
    backend: &dyn MemoriaStorageBackend,
    src_ref: &str,
    dst_ref: &str,
    force_with_lease: bool,
    actor: &str,
) -> Result<()> {
    let dst_ref = normalize_git_ref_name(dst_ref)?;
    let local_oid = resolve_ref_opt(repo_root, src_ref)?
        .ok_or_else(|| format!("local source ref '{src_ref}' not found"))?;
    // Push objects via temporary ref-name mapping: reuse push_git_refs by checking remote state directly.
    let remote_snap = list_remote_git_refs(backend)?;
    let remote_state = remote_snap.refs.iter().find(|r| r.ref_name == dst_ref);
    if let Some(rem) = remote_state {
        if rem.target_oid == local_oid {
            return Ok(());
        }
        let is_ff = local_object_exists(repo_root, &rem.target_oid)
            && is_local_ancestor(repo_root, &rem.target_oid, &local_oid);
        if !is_ff && !force_with_lease {
            return Err(format!(
                "GIT_CLOUD_NON_FAST_FORWARD: remote '{dst_ref}' is at {}, not ancestor of {local_oid}",
                rem.target_oid
            ));
        }
    }
    // Create/refresh local ref if absent? No — avoid mutating user refs; upload objects directly.
    let git_hash = detect_local_git_hash_algo(repo_root);
    let mut rev_list_args: Vec<String> = vec!["rev-list".into(), "--objects".into(), local_oid.clone()];
    let known_remote: BTreeSet<String> = remote_snap
        .refs
        .iter()
        .map(|r| r.target_oid.clone())
        .filter(|oid| local_object_exists(repo_root, oid))
        .collect();
    if !known_remote.is_empty() {
        rev_list_args.push("--not".into());
        for oid in known_remote {
            rev_list_args.push(oid);
        }
    }
    let arg_refs: Vec<&str> = rev_list_args.iter().map(String::as_str).collect();
    let raw = git_in_dir(repo_root, &arg_refs, &[])?;
    let text = String::from_utf8(raw).map_err(|_| "invalid UTF-8 from git rev-list")?;
    let mut reader = GitBatchReader::open(repo_root)?;
    let mut objs: Vec<(GitObjectType, String, Vec<u8>, usize)> = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        let oid = line.split_whitespace().next().unwrap_or("");
        if oid.is_empty() || !seen.insert(oid.to_owned()) {
            continue;
        }
        let (_, kind_str, body) = reader
            .read_object(oid)?
            .ok_or_else(|| format!("missing local Git object {oid}"))?;
        let kind = GitObjectType::parse(&kind_str)?;
        let framed = encode_git_object(kind, &body);
        objs.push((kind, oid.to_owned(), framed, body.len()));
    }
    objs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut upload_records = Vec::new();
    let commits: Vec<_> = objs
        .iter()
        .filter(|o| o.0 == GitObjectType::Commit)
        .map(|o| o.1.clone())
        .collect();
    for (kind, oid, framed, body_len) in objs {
        let key = git_object_key(&oid)?;
        if framed.len() <= MAX_GIT_INLINE_OBJECT_BYTES {
            upload_records.push(
                BinaryObjectRecord::new(key, StoredObjectKind::Raw, framed)?
                    .with_content_type(GIT_OBJECT_CONTENT_TYPE)
                    .with_metadata(json!({
                        "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                        "git_oid": oid,
                        "git_type": kind.as_str(),
                        "git_size": body_len as u64,
                        "git_hash": git_hash.as_str(),
                        "chunked": false,
                    })),
            );
        } else {
            let framed_sha256 = sha256_hex(&framed);
            let total_chunks = framed.len().div_ceil(GIT_CHUNK_SIZE_BYTES);
            let mut chunk_keys = Vec::with_capacity(total_chunks);
            let mut chunk_sha256s = Vec::with_capacity(total_chunks);
            for (idx, part) in framed.chunks(GIT_CHUNK_SIZE_BYTES).enumerate() {
                let ckey = git_object_chunk_key(&oid, idx)?;
                chunk_keys.push(ckey.clone());
                chunk_sha256s.push(sha256_hex(part));
                upload_records.push(
                    BinaryObjectRecord::new(ckey, StoredObjectKind::ArchiveChunk, part.to_vec())?
                        .with_content_type("application/octet-stream"),
                );
            }
            let manifest = ChunkedGitObjectManifest {
                schema_version: GIT_OBJECT_STORE_SCHEMA_VERSION.to_owned(),
                git_oid: oid.clone(),
                git_type: kind,
                git_hash,
                git_size: body_len as u64,
                framed_byte_len: framed.len() as u64,
                framed_sha256,
                chunk_keys,
                chunk_sha256s,
            };
            let mbytes = serde_json::to_vec(&manifest)
                .map_err(|e| format!("serialize manifest failed: {e}"))?;
            upload_records.push(
                BinaryObjectRecord::new(key, StoredObjectKind::Manifest, mbytes)?
                    .with_content_type(GIT_CHUNKED_MANIFEST_CONTENT_TYPE)
                    .with_metadata(json!({
                        "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
                        "git_oid": oid,
                        "git_type": kind.as_str(),
                        "chunked": true,
                    })),
            );
        }
    }
    let mut batch = Vec::new();
    projection::stage(repo_root, backend, &commits, &mut upload_records)?;
    let mut batch_bytes = 0usize;
    for rec in upload_records {
        if !batch.is_empty()
            && (batch.len() >= MAX_GIT_COMMIT_BATCH_OBJECTS
                || batch_bytes + rec.byte_len > MAX_GIT_COMMIT_BATCH_BYTES)
        {
            backend.commit_atomic(&AtomicCommitRequest {
                objects: std::mem::take(&mut batch),
                actor: actor.to_owned(),
                message: "memoria git-remote-helper upload".to_owned(),
                ..Default::default()
            })?;
            batch_bytes = 0;
        }
        batch_bytes += rec.byte_len;
        batch.push(rec);
    }
    if !batch.is_empty() {
        backend.commit_atomic(&AtomicCommitRequest {
            objects: batch,
            actor: actor.to_owned(),
            message: "memoria git-remote-helper upload".to_owned(),
            ..Default::default()
        })?;
    }
    backend.commit_atomic(&AtomicCommitRequest {
        ref_ops: vec![StorageRefCasOp::Update {
            ref_name: dst_ref,
            new_oid: local_oid,
            expected_oid: remote_state.map(|r| r.target_oid.clone()),
            expected_generation: remote_state.map(|r| r.generation),
        }],
        actor: actor.to_owned(),
        message: "memoria git-remote-helper ref update".to_owned(),
        ..Default::default()
    })?;
    Ok(())
}

// ============================================================================
// Ref Helpers
// ============================================================================

/// Normalize a branch or full ref name into a strict Git-managed ref (`refs/heads/*` or `refs/tags/*`).
pub fn normalize_git_ref_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Git ref name".to_owned());
    }
    let full = if trimmed.starts_with("refs/") {
        trimmed.to_owned()
    } else {
        format!("refs/heads/{trimmed}")
    };
    if !is_git_managed_ref(&full) {
        return Err(format!(
            "GIT_REF_INVALID: ref '{full}' must be under refs/heads/ or refs/tags/"
        ));
    }
    if full.contains("..")
        || full.contains("//")
        || full.contains('\\')
        || full.ends_with('/')
        || full.ends_with('.')
        || full.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(format!("GIT_REF_INVALID: unsafe Git ref '{full}'"));
    }
    Ok(full)
}

fn map_remote_ref_to_local(remote_ref: &str, tracking_remote: Option<&str>) -> Result<String> {
    if let Some(remote) = tracking_remote.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(branch) = remote_ref.strip_prefix("refs/heads/") {
            return Ok(format!("refs/remotes/{remote}/{branch}"));
        }
    }
    Ok(remote_ref.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_backend::InMemoryBackend;

    #[test]
    fn encode_decode_verify_roundtrip_and_tamper_rejection() {
        let body = b"hello memoria git object store\n";
        let framed = encode_git_object(GitObjectType::Blob, body);
        let oid = sha1_hex(&framed);
        assert_eq!(oid.len(), 40);
        let (kind, decoded) = decode_and_verify_git_object(&oid, &framed).unwrap();
        assert_eq!(kind, GitObjectType::Blob);
        assert_eq!(decoded, body);

        let mut tampered = framed.clone();
        tampered[framed.len() - 1] ^= 0x01;
        let err = decode_and_verify_git_object(&oid, &tampered).unwrap_err();
        assert!(err.contains("GIT_OBJECT_OID_MISMATCH"), "got: {err}");
    }

    #[test]
    fn binary_tree_parser_handles_sha1_and_skips_gitlinks() {
        let blob_hash = [0xabu8; 20];
        let sub_hash = [0xcdu8; 20];
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 note.txt\0");
        tree.extend_from_slice(&blob_hash);
        tree.extend_from_slice(b"160000 submod\0");
        tree.extend_from_slice(&sub_hash);
        let oids = parse_git_tree_child_oids(&tree, GitHashAlgo::Sha1).unwrap();
        assert_eq!(oids, vec!["ab".repeat(20)]);
    }

    #[test]
    fn git_managed_refs_isolate_operational_decapod_refs() {
        assert!(is_git_managed_ref("refs/heads/main"));
        assert!(is_git_managed_ref("refs/tags/v0.3.0"));
        assert!(!is_git_managed_ref("refs/decapod/frontier"));
        assert!(!is_git_managed_ref("refs/memoria/writers/a"));
        let backend = InMemoryBackend::new();
        let snap = list_remote_git_refs(&backend).unwrap();
        assert!(snap.refs.is_empty());
        assert!(snap.head.is_none());
    }
}
