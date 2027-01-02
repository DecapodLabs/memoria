//! Strictly additive age-based archival (#56), cross-worktree writer coordination,
//! and revision-bound partitioned selective search acceleration (#57).
//!
//! All derived artifacts live under `<git-common-dir>/memoria/` — completely outside
//! canonical `note-data/` — so existing v2 repositories work with zero migration,
//! `Snapshot::tree` never collides with derived files, and fresh clones require no
//! archive artifacts.

use crate::{
    codec::{gzip_compress, gzip_decompress, sha256_hex, TarBuilder},
    store::{
        cat_file_batch, git, oid, parse_note_tree, revision, words, Graph, QueryOptions, Request,
        Selector, Snapshot,
    },
    Datagram, Field, MaintenanceState, Metadata, Predicate, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

pub const ARCHIVE_SCHEMA_VERSION: u8 = 1;
pub const INDEX_SCHEMA_VERSION: u8 = 1;
pub const INDEX_PREPROCESSING_VERSION: &str = "memoria.preprocess.v2.cjk_stem_v1";
pub const INDEX_MODEL_REVISION: Option<&str> = None;
pub const INDEX_EMBEDDING_DIMS: Option<u32> = None;
pub const DEFAULT_PARTITION_WINDOW_SECS: u64 = 86_400 * 30; // 30-day time partitions

/// Explicit compatibility identity for derived search indexes (#99, #182, #244).
/// Any mismatch in preprocessing, schema version, model revision, or embedding dimensions
/// causes fail-closed rejection and deterministic reconstruction from canonical Git records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexCompatibilityIdentity {
    pub index_format_version: u8,
    pub preprocessing_version: String,
    pub schema_version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_dims: Option<u32>,
}

impl IndexCompatibilityIdentity {
    /// Expected runtime compatibility identity for the model-free canonical baseline.
    pub fn expected_runtime() -> Self {
        Self {
            index_format_version: INDEX_SCHEMA_VERSION,
            preprocessing_version: INDEX_PREPROCESSING_VERSION.to_owned(),
            schema_version: VERSION,
            model_revision: INDEX_MODEL_REVISION.map(str::to_owned),
            embedding_dims: INDEX_EMBEDDING_DIMS,
        }
    }

    /// Deterministic 32-byte digest embedded in `rank.bin` (`MEMR0002`) headers.
    pub fn identity_digest_bytes(&self) -> [u8; 32] {
        let model = self.model_revision.as_deref().unwrap_or("none");
        let dims = self
            .embedding_dims
            .map(|d| d.to_string())
            .unwrap_or_else(|| "none".to_owned());
        let canonical = format!(
            "memoria.index_identity.v1\n{}\n{}\n{}\n{}\n{}",
            self.index_format_version, self.preprocessing_version, self.schema_version, model, dims
        );
        let hex = sha256_hex(canonical.as_bytes());
        decode_hex_32(&hex).expect("sha256_hex always emits 64 hex chars")
    }

    /// Construct a typed compatibility identity for an optional embedding-assisted derived index
    /// while leaving `expected_runtime()` strictly model-free (`None`/`None`) (#356).
    pub fn for_embedding_model(
        model_revision: impl Into<String>,
        embedding_dims: u32,
    ) -> std::result::Result<Self, String> {
        let rev = model_revision.into();
        if rev.trim().is_empty() {
            return Err("INDEX_MODEL_REVISION_EMPTY: model_revision must be non-empty".into());
        }
        if embedding_dims == 0 {
            return Err("INDEX_EMBEDDING_DIMS_INVALID: embedding_dims must be > 0".into());
        }
        Ok(Self {
            index_format_version: INDEX_SCHEMA_VERSION,
            preprocessing_version: INDEX_PREPROCESSING_VERSION.to_owned(),
            schema_version: VERSION,
            model_revision: Some(rev),
            embedding_dims: Some(embedding_dims),
        })
    }

    /// Fail-closed compatibility check against an expected `(model_revision, embedding_dims)`
    /// contract (#356). Rejects mismatched format/preprocessing/schema versions, malformed
    /// half-specified embedding pairs, mismatched model revisions, mismatched embedding
    /// dimensions, and cross-mixing a model-free canonical index (`None`/`None`) with an
    /// embedding-assisted index.
    pub fn verify_embedding_contract(
        &self,
        expected_model_revision: Option<&str>,
        expected_embedding_dims: Option<u32>,
    ) -> std::result::Result<(), String> {
        let runtime = Self::expected_runtime();
        if self.index_format_version != runtime.index_format_version {
            return Err(format!(
                "INDEX_FORMAT_MISMATCH: index_format_version {} != expected {}",
                self.index_format_version, runtime.index_format_version
            ));
        }
        if self.preprocessing_version != runtime.preprocessing_version {
            return Err(format!(
                "INDEX_PREPROCESSING_MISMATCH: preprocessing_version '{}' != expected '{}'",
                self.preprocessing_version, runtime.preprocessing_version
            ));
        }
        if self.schema_version != runtime.schema_version {
            return Err(format!(
                "INDEX_SCHEMA_MISMATCH: schema_version {} != expected {}",
                self.schema_version, runtime.schema_version
            ));
        }
        match (&self.model_revision, self.embedding_dims) {
            (Some(rev), Some(dims)) if !rev.trim().is_empty() && dims > 0 => {}
            (None, None) => {}
            _ => {
                return Err(format!(
                    "INDEX_EMBEDDING_CONTRACT_MALFORMED: inconsistent model_revision={:?}, embedding_dims={:?}",
                    self.model_revision, self.embedding_dims
                ));
            }
        }
        if let Some(dims) = expected_embedding_dims {
            if dims == 0 {
                return Err(
                    "INDEX_EMBEDDING_DIMS_INVALID: expected_embedding_dims must be > 0".into(),
                );
            }
        }
        if self.model_revision.as_deref() != expected_model_revision {
            return Err(format!(
                "INDEX_MODEL_REVISION_MISMATCH: index model_revision={:?} != expected {:?}",
                self.model_revision, expected_model_revision
            ));
        }
        if self.embedding_dims != expected_embedding_dims {
            return Err(format!(
                "INDEX_EMBEDDING_DIMS_MISMATCH: index embedding_dims={:?} != expected {:?}",
                self.embedding_dims, expected_embedding_dims
            ));
        }
        Ok(())
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Instrumented read counters proving selective payload reads vs full scans (#57).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadStats {
    pub index_used: bool,
    pub fallback_used: bool,
    pub blobs_read: usize,
    pub bytes_read: usize,
    pub partitions_total: usize,
    pub partitions_read: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct MaintenanceStateFile {
    version: u8,
    last_checked_commit: Option<String>,
    last_checked_tree: Option<String>,
    last_cutoff_secs: Option<u64>,
    next_due_ts: Option<u64>,
    archive_seq: u64,
    #[serde(default)]
    archived_versions: Map<u32, Set<String>>,
    #[serde(default)]
    version_timestamps: Map<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveEntryMeta {
    pub id: u32,
    pub blob_oid: String,
    pub sha256: String,
    pub bytes: usize,
    pub introduced_at: u64,
    pub age_origin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveManifest {
    pub schema_version: u8,
    pub datagram_version: u8,
    pub commit: String,
    pub note_data_tree: String,
    pub archived_at_utc: String,
    pub archived_at_unix: u64,
    pub cutoff_secs: u64,
    pub graph_sha256: String,
    pub eligible_count: usize,
    pub entries: Vec<ArchiveEntryMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexManifest {
    pub version: u8,
    #[serde(default)]
    pub preprocessing_version: String,
    #[serde(default)]
    pub schema_version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_dims: Option<u32>,
    pub commit: String,
    pub note_data_tree: String,
    pub graph_sha256: String,
    pub partition_window_secs: u64,
    pub partitions: Vec<PartitionMeta>,
}

impl IndexManifest {
    /// Fail-closed compatibility check against the active runtime identity (#99, #182, #244).
    /// Legacy manifests missing `preprocessing_version` or `schema_version` deserialize safely
    /// via `#[serde(default)]` and are deterministically rejected here.
    pub fn check_compatibility(&self) -> std::result::Result<(), String> {
        let expected = IndexCompatibilityIdentity::expected_runtime();
        if self.version != expected.index_format_version {
            return Err(format!(
                "index format version {} != expected {}",
                self.version, expected.index_format_version
            ));
        }
        if self.preprocessing_version != expected.preprocessing_version {
            return Err(format!(
                "preprocessing_version '{}' != expected '{}'",
                self.preprocessing_version, expected.preprocessing_version
            ));
        }
        if self.schema_version != expected.schema_version {
            return Err(format!(
                "schema_version {} != expected {}",
                self.schema_version, expected.schema_version
            ));
        }
        if self.model_revision != expected.model_revision {
            return Err(format!(
                "model_revision {:?} != expected {:?}",
                self.model_revision, expected.model_revision
            ));
        }
        if self.embedding_dims != expected.embedding_dims {
            return Err(format!(
                "embedding_dims {:?} != expected {:?}",
                self.embedding_dims, expected.embedding_dims
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartitionMeta {
    pub bucket: u64,
    pub file: String,
    pub min_ts: u64,
    pub max_ts: u64,
    pub node_count: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IndexedNode {
    bits: u32,
    present: u16,
    source: u32,
    time: u32,
    blob_oid: String,
    bytes: usize,
    introduced_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct IndexPartition {
    terms: Map<String, Vec<u32>>,
    labels: Map<u32, Vec<u32>>,
    nodes: Map<u32, IndexedNode>,
}

/// Resolve `<git-common-dir>/memoria`, shared across all local worktrees of this repo.
pub fn memoria_derived_dir() -> Result<PathBuf> {
    let raw = git(&["rev-parse", "--git-common-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-common-dir")?
        .trim();
    let p = PathBuf::from(s);
    let abs = if p.is_absolute() {
        p
    } else {
        crate::store::current_repo_root()?.join(p)
    };
    Ok(abs.join("memoria"))
}

/// Exclusive advisory lock shared across local worktrees via OS `flock` (`File::lock`).
/// Automatically released by the OS kernel if a process crashes; never held during network sync.
pub struct ArchiveLock {
    _file: File,
}
impl ArchiveLock {
    pub fn acquire(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).map_err(|e| format!("create derived dir: {e}"))?;
        let lock_path = dir.join("archive.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open archive lock: {e}"))?;
        file.lock().map_err(|e| format!("lock archive: {e}"))?;
        Ok(Self { _file: file })
    }
}

/// Format Unix epoch seconds as compact UTC timestamp `YYYYMMDDTHHMMSSZ` (Howard Hinnant algorithm).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = File::create(&tmp).map_err(|e| format!("create temp file: {e}"))?;
    f.write_all(bytes)
        .map_err(|e| format!("write temp file: {e}"))?;
    f.sync_all().map_err(|e| format!("sync temp file: {e}"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename temp file: {e}"))?;
    Ok(())
}

fn load_state(dir: &Path) -> MaintenanceStateFile {
    let path = dir.join("state.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<MaintenanceStateFile>(&b).ok())
        .filter(|s| s.version == ARCHIVE_SCHEMA_VERSION)
        .unwrap_or(MaintenanceStateFile {
            version: ARCHIVE_SCHEMA_VERSION,
            ..Default::default()
        })
}

fn save_state(dir: &Path, state: &MaintenanceStateFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|_| "encode state")?;
    atomic_write(&dir.join("state.json"), &bytes)
}

fn clean_stale_temps(archives_dir: &Path) {
    if let Ok(entries) = fs::read_dir(archives_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.contains(".tmp.") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn note_tree_oid(commit: &str) -> Result<Option<String>> {
    match oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    ) {
        Ok(id) => Ok(Some(id)),
        Err(_) => Ok(None),
    }
}

/// Incrementally resolve Git commit timestamps for unseen `(node_id, blob_oid)` pairs.
/// Never reads filesystem `mtime`. Legacy/shallow records fall back to oldest visible commit time.
pub(crate) fn resolve_version_timestamps(
    commit: &str,
    node_blobs: &Map<u32, String>,
    cache: &mut Map<String, u64>,
) -> Result<()> {
    let mut missing: Map<String, (u32, String)> = Map::new();
    for (&id, blob) in node_blobs {
        let key = format!("{id}:{blob}");
        if !cache.contains_key(&key) {
            missing.insert(format!("note-data/{id}"), (id, blob.clone()));
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let raw = git(
        &[
            "log",
            "--format=COMMIT %ct",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            commit,
            "--",
            "note-data",
        ],
        &[],
    )?;
    let text = String::from_utf8_lossy(&raw);
    let mut cur_ts = 0u64;
    let mut oldest_ts = u64::MAX;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("COMMIT ") {
            cur_ts = rest.trim().parse().unwrap_or(0);
            if cur_ts > 0 && cur_ts < oldest_ts {
                oldest_ts = cur_ts;
            }
        } else if line.starts_with(':') {
            // Format: `:oldmode newmode oldoid newoid status\tpath`
            if let Some((meta, path)) = line.split_once('\t') {
                if let Some((id, wanted_blob)) = missing.get(path) {
                    let parts: Vec<&str> = meta.split_whitespace().collect();
                    if parts.len() >= 4 && parts[3] == wanted_blob.as_str() {
                        let key = format!("{id}:{wanted_blob}");
                        // Keep the earliest commit timestamp that introduced this exact blob.
                        cache
                            .entry(key)
                            .and_modify(|existing| {
                                if cur_ts < *existing {
                                    *existing = cur_ts;
                                }
                            })
                            .or_insert(cur_ts);
                    }
                }
            }
        }
    }
    let fallback_ts = if oldest_ts == u64::MAX {
        let ct = git(&["show", "-s", "--format=%ct", commit], &[])?;
        std::str::from_utf8(&ct)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    } else {
        oldest_ts
    };
    for (&id, blob) in node_blobs {
        let key = format!("{id}:{blob}");
        cache.entry(key).or_insert(fallback_ts);
    }
    Ok(())
}

/// Fast-path read-only eligibility check (uses cheap `next_due_ts` hint when commit & cutoff match).
pub fn archive_status(rev: &str, now: u64, cutoff_secs: u64) -> Result<Value> {
    let commit = revision(rev)?;
    let dir = memoria_derived_dir()?;
    let state = load_state(&dir);
    let Some(tree_oid) = note_tree_oid(&commit)? else {
        return Ok(json!({
            "status": "up_to_date",
            "commit": commit,
            "note_data_tree": null,
            "due": false,
            "fast_path": true,
            "next_due_ts": null,
            "eligible_count": 0
        }));
    };
    if state.last_checked_commit.as_deref() == Some(commit.as_str())
        && state.last_checked_tree.as_deref() == Some(tree_oid.as_str())
        && state.last_cutoff_secs == Some(cutoff_secs)
    {
        let due = state.next_due_ts.is_some_and(|t| now >= t);
        if !due {
            return Ok(json!({
                "status": "up_to_date",
                "commit": commit,
                "note_data_tree": tree_oid,
                "due": false,
                "fast_path": true,
                "next_due_ts": state.next_due_ts,
                "eligible_count": 0
            }));
        }
    }
    let (_, node_blobs) = parse_note_tree(&commit)?;
    let mut ts_cache = state.version_timestamps.clone();
    resolve_version_timestamps(&commit, &node_blobs, &mut ts_cache)?;
    let mut eligible = 0usize;
    let mut next_due: Option<u64> = None;
    for (&id, blob) in &node_blobs {
        if state
            .archived_versions
            .get(&id)
            .is_some_and(|s| s.contains(blob))
        {
            continue;
        }
        let introduced_at = ts_cache[&format!("{id}:{blob}")];
        let age = now.saturating_sub(introduced_at);
        if age >= cutoff_secs {
            eligible += 1;
        } else {
            let due_at = introduced_at.saturating_add(cutoff_secs);
            next_due = Some(next_due.map_or(due_at, |cur| cur.min(due_at)));
        }
    }
    Ok(json!({
        "status": if eligible > 0 { "due" } else { "up_to_date" },
        "commit": commit,
        "note_data_tree": tree_oid,
        "due": eligible > 0,
        "fast_path": false,
        "next_due_ts": next_due,
        "eligible_count": eligible
    }))
}

/// Run age-based archival for eligible unarchived `(node_id, blob_oid)` versions at `rev`.
/// Serializes across local worktrees via `ArchiveLock`, publishes `.tar.gz` atomically,
/// and never modifies `note-data/` or tracked repository files.
pub fn archive_at(rev: &str, now: u64, cutoff_secs: u64) -> Result<Value> {
    let commit = revision(rev)?;
    let dir = memoria_derived_dir()?;
    let Some(tree_oid) = note_tree_oid(&commit)? else {
        return Ok(json!({
            "status": "up_to_date",
            "commit": commit,
            "note_data_tree": null,
            "eligible_count": 0,
            "fast_path": true,
            "archive_path": null,
            "next_due_ts": null
        }));
    };

    // Lock-free fast-path check using the cheap next-due hint.
    {
        let state = load_state(&dir);
        if state.last_checked_commit.as_deref() == Some(commit.as_str())
            && state.last_checked_tree.as_deref() == Some(tree_oid.as_str())
            && state.last_cutoff_secs == Some(cutoff_secs)
            && state.next_due_ts.is_none_or(|t| now < t)
        {
            return Ok(json!({
                "status": "up_to_date",
                "commit": commit,
                "note_data_tree": tree_oid,
                "eligible_count": 0,
                "fast_path": true,
                "archive_path": null,
                "next_due_ts": state.next_due_ts
            }));
        }
    }

    // Acquire cross-worktree advisory lock; waiting writers block until active archival completes.
    let _lock = ArchiveLock::acquire(&dir)?;
    let archives_dir = dir.join("archives");
    clean_stale_temps(&archives_dir);

    let mut state = load_state(&dir);
    // Double-checked re-read inside the lock: another writer may have just completed archival.
    if state.last_checked_commit.as_deref() == Some(commit.as_str())
        && state.last_checked_tree.as_deref() == Some(tree_oid.as_str())
        && state.last_cutoff_secs == Some(cutoff_secs)
        && state.next_due_ts.is_none_or(|t| now < t)
    {
        return Ok(json!({
            "status": "up_to_date",
            "commit": commit,
            "note_data_tree": tree_oid,
            "eligible_count": 0,
            "fast_path": true,
            "archive_path": null,
            "next_due_ts": state.next_due_ts
        }));
    }

    let (graph_oid, node_blobs) = parse_note_tree(&commit)?;
    resolve_version_timestamps(&commit, &node_blobs, &mut state.version_timestamps)?;

    let mut eligible: Vec<(u32, String, u64)> = Vec::new();
    let mut next_due: Option<u64> = None;
    for (&id, blob) in &node_blobs {
        if state
            .archived_versions
            .get(&id)
            .is_some_and(|s| s.contains(blob))
        {
            continue;
        }
        let introduced_at = state.version_timestamps[&format!("{id}:{blob}")];
        let age = now.saturating_sub(introduced_at);
        if age >= cutoff_secs {
            eligible.push((id, blob.clone(), introduced_at));
        } else {
            let due_at = introduced_at.saturating_add(cutoff_secs);
            next_due = Some(next_due.map_or(due_at, |cur| cur.min(due_at)));
        }
    }

    state.last_checked_commit = Some(commit.clone());
    state.last_checked_tree = Some(tree_oid.clone());
    state.last_cutoff_secs = Some(cutoff_secs);
    state.next_due_ts = next_due;

    if eligible.is_empty() {
        save_state(&dir, &state)?;
        return Ok(json!({
            "status": "up_to_date",
            "commit": commit,
            "note_data_tree": tree_oid,
            "eligible_count": 0,
            "fast_path": false,
            "archive_path": null,
            "next_due_ts": next_due
        }));
    }

    // Read canonical graph + only the eligible datagram blobs in one `git cat-file --batch` call.
    let mut oids = Vec::with_capacity(1 + eligible.len());
    oids.push(graph_oid.clone());
    for (_, blob, _) in &eligible {
        oids.push(blob.clone());
    }
    let blobs = cat_file_batch(&oids)?;
    let graph_bytes = &blobs[0];
    let graph: Graph = serde_json::from_slice(graph_bytes).map_err(|_| "invalid graph")?;
    let graph_sha256 = sha256_hex(graph_bytes);

    let mut entries = Vec::with_capacity(eligible.len());
    let mut tar = TarBuilder::new();
    for ((id, blob_oid, introduced_at), bytes) in eligible.iter().zip(blobs.iter().skip(1)) {
        // Validate v2 datagram contract before sealing into the archive.
        Datagram::decode(bytes, &graph).map_err(|e| format!("invalid datagram {id}: {e:?}"))?;
        entries.push(ArchiveEntryMeta {
            id: *id,
            blob_oid: blob_oid.clone(),
            sha256: sha256_hex(bytes),
            bytes: bytes.len(),
            introduced_at: *introduced_at,
            age_origin: "git_commit".into(),
        });
    }

    let utc = format_utc_timestamp(now);
    let manifest = ArchiveManifest {
        schema_version: ARCHIVE_SCHEMA_VERSION,
        datagram_version: VERSION,
        commit: commit.clone(),
        note_data_tree: tree_oid.clone(),
        archived_at_utc: utc.clone(),
        archived_at_unix: now,
        cutoff_secs,
        graph_sha256,
        eligible_count: entries.len(),
        entries,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|_| "encode manifest")?;
    tar.add_file("manifest.json", &manifest_bytes, now)?;
    tar.add_file("graph.json", graph_bytes, now)?;
    for ((id, _, _), bytes) in eligible.iter().zip(blobs.iter().skip(1)) {
        tar.add_file(&format!("nodes/{id}"), bytes, now)?;
    }
    let gz = gzip_compress(&tar.finish());

    state.archive_seq += 1;
    let short_rev = &commit[..commit.len().min(12)];
    let filename = format!(
        "memoria-archive-{utc}-{short_rev}-{:04}.tar.gz",
        state.archive_seq
    );
    let archive_path = archives_dir.join(&filename);
    atomic_write(&archive_path, &gz)?;

    for (id, blob_oid, _) in &eligible {
        state
            .archived_versions
            .entry(*id)
            .or_default()
            .insert(blob_oid.clone());
    }
    save_state(&dir, &state)?;

    Ok(json!({
        "status": "archived",
        "commit": commit,
        "note_data_tree": tree_oid,
        "archived_at_utc": utc,
        "eligible_count": eligible.len(),
        "archive_bytes": gz.len(),
        "archive_path": archive_path.to_string_lossy(),
        "next_due_ts": next_due
    }))
}

/// Called from `capture` when optional archival maintenance is enabled (`archive_now` & `archive_age_secs`).
/// Cheap O(1) no-op when not due; blocks waiting writers via `ArchiveLock` when active archival is running.
pub fn maybe_archive_before_capture(
    base_commit: &str,
    now: u64,
    cutoff_secs: u64,
) -> Result<Value> {
    archive_at(base_commit, now, cutoff_secs)
}

/// Build or refresh the disposable, revision-bound partitioned search index under
/// `<git-common-dir>/memoria/index/<note_data_tree>/` (#57).
pub fn build_index(rev: &str, partition_window_secs: u64) -> Result<Value> {
    if partition_window_secs == 0 {
        return Err("partition_window_secs must be positive".into());
    }
    let commit = revision(rev)?;
    let dir = memoria_derived_dir()?;
    let Some(tree_oid) = note_tree_oid(&commit)? else {
        return Ok(json!({
            "status": "empty",
            "commit": commit,
            "note_data_tree": null,
            "partitions": 0,
            "nodes": 0
        }));
    };

    let (graph_oid, node_blobs) = parse_note_tree(&commit)?;
    let mut state = load_state(&dir);
    resolve_version_timestamps(&commit, &node_blobs, &mut state.version_timestamps)?;

    let mut oids = Vec::with_capacity(1 + node_blobs.len());
    oids.push(graph_oid);
    let ordered_ids: Vec<u32> = node_blobs.keys().copied().collect();
    for &id in &ordered_ids {
        oids.push(node_blobs[&id].clone());
    }
    let blobs = cat_file_batch(&oids)?;
    let graph_bytes = &blobs[0];
    let graph: Graph = serde_json::from_slice(graph_bytes).map_err(|_| "invalid graph")?;
    let graph_sha256 = sha256_hex(graph_bytes);

    let mut label_aliases: std::collections::HashMap<u32, Vec<&str>> =
        std::collections::HashMap::new();
    for (alias, &lid) in &graph.aliases {
        label_aliases.entry(lid).or_default().push(alias.as_str());
    }

    let mut buckets: Map<u64, (u64, u64, IndexPartition)> = Map::new();
    let mut rank_docs: Vec<(u32, u16, u16, i64, u8, [u8; 20])> =
        Vec::with_capacity(ordered_ids.len());
    let mut rank_stem_postings: Map<String, Vec<(u32, u16)>> = Map::new();
    let mut rank_lex_postings: Map<String, Vec<(u32, u16)>> = Map::new();
    let mut total_dl_lex: u64 = 0;
    let mut total_dl_stem: u64 = 0;
    let mut tf_lex: std::collections::HashMap<String, u16> = std::collections::HashMap::new();
    let mut tf_stem: std::collections::HashMap<String, u16> = std::collections::HashMap::new();

    for (&id, bytes) in ordered_ids.iter().zip(blobs.iter().skip(1)) {
        if crate::bitemporal::is_withdrawn_current(&graph, id) {
            continue;
        }
        let node = Datagram::decode(bytes, &graph).map_err(|e| format!("{e:?}"))?;
        let blob_oid = node_blobs[&id].clone();
        let introduced_at = state.version_timestamps[&format!("{id}:{blob_oid}")];
        let bucket = introduced_at / partition_window_secs;
        let entry = buckets
            .entry(bucket)
            .or_insert_with(|| (introduced_at, introduced_at, IndexPartition::default()));
        entry.0 = entry.0.min(introduced_at);
        entry.1 = entry.1.max(introduced_at);
        for term in words(&node.payload) {
            entry.2.terms.entry(term).or_default().push(id);
        }
        if let Some(ctx) = graph.nodes.get(&id) {
            for &lbl in &ctx.labels {
                entry.2.labels.entry(lbl).or_default().push(id);
            }
        }
        if let Some(raw_oid) = decode_hex_oid20(&blob_oid) {
            let doc_idx = rank_docs.len() as u32;
            let redacted = u8::from(node.payload == "[REDACTED]");
            let time_unix = graph
                .times
                .get(&node.time)
                .and_then(|s| crate::retrieval::parse_timestamp_str(s))
                .map(|t| t as i64)
                .unwrap_or(-1);
            let mut dl_lex = 0u32;
            let mut dl_stem = 0u32;
            if redacted == 0 {
                tf_lex.clear();
                tf_stem.clear();
                let mut feed_clean = |s: &str| {
                    for tok in crate::retrieval::tokenize(s) {
                        dl_lex += 1;
                        dl_stem += 1;
                        let stemmed = crate::retrieval::stem_token(&tok);
                        *tf_lex.entry(tok).or_insert(0) += 1;
                        *tf_stem.entry(stemmed).or_insert(0) += 1;
                    }
                };
                feed_clean(&node.payload);
                if let Some(src) = graph.sources.get(&node.source) {
                    feed_clean(src);
                }
                if let Some(ctx) = graph.nodes.get(&id) {
                    for lid in &ctx.labels {
                        if let Some(name) = graph.labels.get(lid) {
                            feed_clean(name);
                        }
                        if let Some(aliases) = label_aliases.get(lid) {
                            for alias in aliases {
                                feed_clean(alias);
                            }
                        }
                    }
                }
                for (t, c) in tf_lex.drain() {
                    rank_lex_postings.entry(t).or_default().push((doc_idx, c));
                }
                for (t, c) in tf_stem.drain() {
                    rank_stem_postings.entry(t).or_default().push((doc_idx, c));
                }
                total_dl_lex += dl_lex as u64;
                total_dl_stem += dl_stem as u64;
            }
            rank_docs.push((
                id,
                dl_lex.min(u16::MAX as u32) as u16,
                dl_stem.min(u16::MAX as u32) as u16,
                time_unix,
                redacted,
                raw_oid,
            ));
        }
        entry.2.nodes.insert(
            id,
            IndexedNode {
                bits: node.metadata.bits(),
                present: node.metadata.presence(),
                source: node.source,
                time: node.time,
                blob_oid,
                bytes: bytes.len(),
                introduced_at,
            },
        );
    }

    let idx_dir = dir.join("index").join(&tree_oid);
    fs::create_dir_all(&idx_dir).map_err(|e| format!("create index dir: {e}"))?;

    let mut part_metas = Vec::with_capacity(buckets.len());
    let mut total_index_bytes = 0usize;
    for (bucket, (min_ts, max_ts, part)) in buckets {
        let raw = serde_json::to_vec(&part).map_err(|_| "encode partition")?;
        let gz = gzip_compress(&raw);
        let file = format!("part-{bucket}.json.gz");
        atomic_write(&idx_dir.join(&file), &gz)?;
        total_index_bytes += gz.len();
        part_metas.push(PartitionMeta {
            bucket,
            file,
            min_ts,
            max_ts,
            node_count: part.nodes.len(),
            sha256: sha256_hex(&gz),
        });
    }

    // Write compact binary revision-bound rank inverted index (`rank.bin` + `rank.sha256`).
    let rank_bytes = encode_rank_bin(
        &rank_docs,
        total_dl_lex,
        total_dl_stem,
        &rank_stem_postings,
        &rank_lex_postings,
    );
    let rank_sha = sha256_hex(&rank_bytes);
    atomic_write(&idx_dir.join("rank.bin"), &rank_bytes)?;
    atomic_write(&idx_dir.join("rank.sha256"), rank_sha.as_bytes())?;
    total_index_bytes += rank_bytes.len() + rank_sha.len();

    let identity = IndexCompatibilityIdentity::expected_runtime();
    let manifest = IndexManifest {
        version: identity.index_format_version,
        preprocessing_version: identity.preprocessing_version.clone(),
        schema_version: identity.schema_version,
        model_revision: identity.model_revision.clone(),
        embedding_dims: identity.embedding_dims,
        commit: commit.clone(),
        note_data_tree: tree_oid.clone(),
        graph_sha256,
        partition_window_secs,
        partitions: part_metas,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|_| "encode index manifest")?;
    total_index_bytes += manifest_bytes.len();
    atomic_write(&idx_dir.join("manifest.json"), &manifest_bytes)?;

    Ok(json!({
        "status": "indexed",
        "commit": commit,
        "note_data_tree": tree_oid,
        "preprocessing_version": identity.preprocessing_version,
        "schema_version": identity.schema_version,
        "model_revision": identity.model_revision,
        "embedding_dims": identity.embedding_dims,
        "partitions": manifest.partitions.len(),
        "nodes": ordered_ids.len(),
        "index_bytes": total_index_bytes
    }))
}

/// Try selective indexed retrieval bound strictly to `commit`'s `note-data` tree OID.
/// Returns `Ok(Some((value, stats)))` when a verified index serves the query, or `Ok(None)`
/// when the index is missing, stale, incompatible, or corrupt (triggering canonical fallback).
pub(crate) fn try_indexed_retrieve(
    rev: &str,
    commit: &str,
    selector: &Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    request: &Request,
    backlinks: bool,
) -> Result<Option<(Value, ReadStats)>> {
    let Some(tree_oid) = note_tree_oid(commit)? else {
        return Ok(None);
    };
    let dir = memoria_derived_dir()?;
    let idx_dir = dir.join("index").join(&tree_oid);
    let manifest_bytes = match fs::read(idx_dir.join("manifest.json")) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let manifest: IndexManifest = match serde_json::from_slice::<IndexManifest>(&manifest_bytes) {
        Ok(m) if m.check_compatibility().is_ok() && m.note_data_tree == tree_oid => m,
        _ => return Ok(None),
    };

    let (graph_oid, _) = parse_note_tree(commit)?;
    let graph_blobs = cat_file_batch(&[graph_oid])?;
    let graph_bytes = &graph_blobs[0];
    if sha256_hex(graph_bytes) != manifest.graph_sha256 {
        return Ok(None);
    }
    let g: Graph = match serde_json::from_slice(graph_bytes) {
        Ok(g) => g,
        Err(_) => return Ok(None),
    };

    let mut stats = ReadStats {
        index_used: true,
        fallback_used: false,
        blobs_read: 1, // note-data/graph
        bytes_read: graph_bytes.len(),
        partitions_total: manifest.partitions.len(),
        partitions_read: 0,
    };

    // Load verified compressed partitions (never decompressing any datagram payloads yet).
    let mut node_meta: Map<u32, IndexedNode> = Map::new();
    let mut term_hits: Option<Set<u32>> = match selector {
        Selector::Text(_) => Some(Set::new()),
        _ => None,
    };
    let query_terms: Set<String> = match selector {
        Selector::Text(text) => {
            let t = words(text);
            if t.is_empty() {
                return Err("missing search terms".into());
            }
            t
        }
        _ => Set::new(),
    };

    for pm in &manifest.partitions {
        let gz = match fs::read(idx_dir.join(&pm.file)) {
            Ok(b) if sha256_hex(&b) == pm.sha256 => b,
            _ => return Ok(None),
        };
        let raw = match gzip_decompress(&gz) {
            Ok(r) => r,
            Err(_) => return Ok(None),
        };
        let part: IndexPartition = match serde_json::from_slice(&raw) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        stats.partitions_read += 1;
        stats.bytes_read += gz.len();

        if let Some(ref mut acc) = term_hits {
            let mut part_match: Option<Set<u32>> = None;
            for term in &query_terms {
                let ids: Set<u32> = part
                    .terms
                    .get(term)
                    .map(|v| v.iter().copied().collect())
                    .unwrap_or_default();
                part_match = Some(match part_match {
                    None => ids,
                    Some(prev) => prev.intersection(&ids).copied().collect(),
                });
            }
            if let Some(m) = part_match {
                acc.extend(m);
            }
        }
        node_meta.extend(part.nodes);
    }

    if node_meta.len() != g.nodes.len() {
        return Ok(None);
    }

    let by_id = |id| (Some(id), g.postings.get(&id).cloned().unwrap_or_default());
    let (label_id, direct) = match selector {
        Selector::Name(name) => by_id(g.label_id(name)?),
        Selector::Id(id) if g.labels.contains_key(id) => by_id(*id),
        Selector::Id(_) => return Err("unknown label ID".into()),
        Selector::Text(_) => (None, term_hits.unwrap_or_default()),
    };

    // Graph traversal (outgoing or backlinks) using graph adjacency — zero datagram reads!
    let mut ids = direct.clone();
    let mut frontier = direct.clone();
    for _ in 0..hops {
        let mut next = Set::new();
        if backlinks {
            for (&id, ctx) in &g.nodes {
                if ctx.edges.iter().any(|e| frontier.contains(&e.target)) {
                    next.insert(id);
                }
            }
        } else {
            for id in &frontier {
                next.extend(g.nodes[id].edges.iter().map(|e| e.target));
            }
        }
        next.retain(|id| ids.insert(*id));
        if next.is_empty() {
            break;
        }
        frontier = next;
    }

    // Filter by columnar metadata Predicate and time ID BEFORE reading any datagram payload!
    let mut decoded_meta: Map<u32, Metadata> = Map::new();
    let mut filtered = Set::new();
    for id in ids {
        let Some(im) = node_meta.get(&id) else {
            return Ok(None);
        };
        let mut raw_meta = [0u8; 6];
        raw_meta[..4].copy_from_slice(&im.bits.to_le_bytes());
        raw_meta[4..].copy_from_slice(&im.present.to_le_bytes());
        let meta = match Metadata::decode(raw_meta) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if filter.matches(meta) && time.is_none_or(|t| im.time == t) {
            decoded_meta.insert(id, meta);
            filtered.insert(id);
        }
    }
    let mut ids = filtered;

    let mut next_after = None;
    let now = match request {
        Request::All if ids.len() > crate::store::MAX_PAGE => {
            return Err("result limit exceeded, use paginated query".into())
        }
        Request::All => None,
        Request::Due(clock) => Some(*clock),
        Request::Page { limit, after } => {
            if let Some(cursor) = after {
                if rev != commit || !ids.contains(cursor) {
                    return Err("continuation requires a full commit ID and matching node".into());
                }
                ids.retain(|id| id > cursor);
            }
            if ids.len() > *limit {
                ids = ids.into_iter().take(*limit).collect();
                next_after = ids.last().copied();
            }
            None
        }
    };

    // Apply resurface attention filter BEFORE reading datagram payloads.
    let mut final_ids: Vec<(u32, Option<&'static str>)> = Vec::new();
    for id in ids {
        let attention = g.attention.get(&id).copied().unwrap_or_default();
        let reason = if let Some(clock) = now {
            let state = decoded_meta[&id].get(Field::MaintenanceState);
            if state == Some(MaintenanceState::Stale.into())
                || state == Some(MaintenanceState::Superseded.into())
            {
                continue;
            }
            match attention {
                crate::store::Attention::Dormant => Some("dormant_label_match"),
                crate::store::Attention::Deferred(due) if due <= clock => Some("due_label_match"),
                _ => continue,
            }
        } else {
            None
        };
        final_ids.push((id, reason));
        if now.is_some() && final_ids.len() == 10 {
            break;
        }
    }

    // Selective read: fetch ONLY the matched datagram blobs in one `git cat-file --batch` call!
    let mut nodes = Vec::with_capacity(final_ids.len());
    if !final_ids.is_empty() {
        let blob_oids: Vec<String> = final_ids
            .iter()
            .map(|(id, _)| node_meta[id].blob_oid.clone())
            .collect();
        let payload_blobs = cat_file_batch(&blob_oids)?;
        stats.blobs_read += payload_blobs.len();
        for ((id, reason), raw_blob) in final_ids.iter().zip(payload_blobs.iter()) {
            stats.bytes_read += raw_blob.len();
            let n = match Datagram::decode(raw_blob, &g) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            let ctx = &g.nodes[id];
            let attention = g.attention.get(id).copied().unwrap_or_default();
            let metadata: Map<_, _> = Field::ALL
                .into_iter()
                .filter_map(|f| n.metadata.get(f).map(|v| (f.name(), v.logical())))
                .collect();
            let labels: Map<_, _> = ctx
                .labels
                .iter()
                .map(|lid| (*lid, &g.labels[lid]))
                .collect();
            nodes.push(json!({
                "attention": attention, "resurface_reason": reason,
                "id": id, "direct": direct.contains(id), "payload": n.payload,
                "bytes": 16 + n.payload.len(), "metadata": metadata,
                "descriptor": n.metadata.bits(), "presence": n.metadata.presence(),
                "labels": labels, "edges": ctx.edges, "provenance": ctx.provenance,
                "source_id": n.source, "source": g.sources.get(&n.source),
                "time_id": n.time, "time": g.times.get(&n.time)
            }));
        }
    }

    let mut result = json!({"version":VERSION,"commit":commit,"label_id":label_id,"nodes":nodes});
    if matches!(request, Request::Page { .. }) {
        result["next_after"] = json!(next_after);
    }
    Ok(Some((result, stats)))
}

/// Instrumented search API returning both the canonical JSON result and exact read statistics.
pub fn search_with_stats(
    rev: &str,
    selector: Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    options: QueryOptions,
) -> Result<(Value, ReadStats)> {
    let page = match (options.limit, options.after) {
        (None, None) => Request::All,
        (Some(limit @ 1..=crate::store::MAX_PAGE), after) => Request::Page { limit, after },
        _ => return Err("pagination requires a limit of 1 to 256".into()),
    };
    if hops > 3 {
        return Err("hop limit".into());
    }
    let commit = revision(rev)?;
    if let Some(hit) = try_indexed_retrieve(
        rev,
        &commit,
        &selector,
        hops,
        filter,
        time,
        &page,
        options.backlinks,
    )? {
        return Ok(hit);
    }
    // Canonical fallback (identical to Snapshot::load).
    let (val, blobs_read, bytes_read) = crate::store::retrieve_canonical_with_counts(
        rev,
        selector,
        hops,
        filter,
        time,
        page,
        options.backlinks,
    )?;
    Ok((
        val,
        ReadStats {
            index_used: false,
            fallback_used: true,
            blobs_read,
            bytes_read,
            partitions_total: 0,
            partitions_read: 0,
        },
    ))
}

/// Canonical unindexed load helper used by tests to verify zero-diff parity.
pub fn verify_canonical_parity(commit: &str) -> Result<usize> {
    let snap = Snapshot::load(commit)?;
    Ok(snap.records.len())
}

pub const RANK_BIN_MAGIC: &[u8; 8] = b"MEMR0002";
const RANK_BIN_HEADER_BYTES: usize = 60; // 8 magic + 32 identity sha256 + 4 n_docs + 8 dl_lex + 8 dl_stem
const RANK_DOC_ROW_BYTES: usize = 37;
const RANK_DIR_ROW_BYTES: usize = 14;

fn decode_hex_oid20(hex: &str) -> Option<[u8; 20]> {
    if hex.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    let b = hex.as_bytes();
    for i in 0..20 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn encode_hex_oid20(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(40);
    for &byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn write_inverted_section(out: &mut Vec<u8>, postings: &Map<String, Vec<(u32, u16)>>) {
    let mut terms_blob = Vec::new();
    let mut post_blob = Vec::new();
    let mut dir = Vec::with_capacity(postings.len() * RANK_DIR_ROW_BYTES);
    for (term, list) in postings {
        let tbytes = term.as_bytes();
        if tbytes.len() > u16::MAX as usize {
            continue;
        }
        let term_off = terms_blob.len() as u32;
        terms_blob.extend_from_slice(tbytes);
        let post_off = post_blob.len() as u32;
        for &(doc_idx, tf) in list {
            post_blob.extend_from_slice(&doc_idx.to_le_bytes());
            post_blob.extend_from_slice(&tf.to_le_bytes());
        }
        dir.extend_from_slice(&term_off.to_le_bytes());
        dir.extend_from_slice(&(tbytes.len() as u16).to_le_bytes());
        dir.extend_from_slice(&post_off.to_le_bytes());
        dir.extend_from_slice(&(list.len() as u32).to_le_bytes());
    }
    let dir_count = (dir.len() / RANK_DIR_ROW_BYTES) as u32;
    out.extend_from_slice(&dir_count.to_le_bytes());
    out.extend_from_slice(&(terms_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&(post_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&dir);
    out.extend_from_slice(&terms_blob);
    out.extend_from_slice(&post_blob);
}

fn encode_rank_bin(
    docs: &[(u32, u16, u16, i64, u8, [u8; 20])],
    total_dl_lex: u64,
    total_dl_stem: u64,
    stem_postings: &Map<String, Vec<(u32, u16)>>,
    lex_postings: &Map<String, Vec<(u32, u16)>>,
) -> Vec<u8> {
    let identity_bytes = IndexCompatibilityIdentity::expected_runtime().identity_digest_bytes();
    let mut out =
        Vec::with_capacity(RANK_BIN_HEADER_BYTES + docs.len() * RANK_DOC_ROW_BYTES + 4096);
    out.extend_from_slice(RANK_BIN_MAGIC);
    out.extend_from_slice(&identity_bytes);
    out.extend_from_slice(&(docs.len() as u32).to_le_bytes());
    out.extend_from_slice(&total_dl_lex.to_le_bytes());
    out.extend_from_slice(&total_dl_stem.to_le_bytes());
    for &(id, dl_lex, dl_stem, time_unix, redacted, oid20) in docs {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&dl_lex.to_le_bytes());
        out.extend_from_slice(&dl_stem.to_le_bytes());
        out.extend_from_slice(&time_unix.to_le_bytes());
        out.push(redacted);
        out.extend_from_slice(&oid20);
    }
    write_inverted_section(&mut out, stem_postings);
    write_inverted_section(&mut out, lex_postings);
    out
}

fn parse_inverted_section(buf: &[u8], off: usize) -> Option<(&[u8], &[u8], &[u8], usize)> {
    if off + 12 > buf.len() {
        return None;
    }
    let dir_count = u32::from_le_bytes(buf[off..off + 4].try_into().ok()?) as usize;
    let terms_len = u32::from_le_bytes(buf[off + 4..off + 8].try_into().ok()?) as usize;
    let post_len = u32::from_le_bytes(buf[off + 8..off + 12].try_into().ok()?) as usize;
    let dir_start = off + 12;
    let dir_end = dir_start.checked_add(dir_count.checked_mul(RANK_DIR_ROW_BYTES)?)?;
    let terms_end = dir_end.checked_add(terms_len)?;
    let post_end = terms_end.checked_add(post_len)?;
    if post_end > buf.len() {
        return None;
    }
    Some((
        &buf[dir_start..dir_end],
        &buf[dir_end..terms_end],
        &buf[terms_end..post_end],
        post_end,
    ))
}

fn lookup_postings<'a>(
    dir: &[u8],
    terms: &[u8],
    postings: &'a [u8],
    needle: &[u8],
) -> Option<&'a [u8]> {
    let count = dir.len() / RANK_DIR_ROW_BYTES;
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let row = &dir[mid * RANK_DIR_ROW_BYTES..(mid + 1) * RANK_DIR_ROW_BYTES];
        let t_off = u32::from_le_bytes(row[0..4].try_into().ok()?) as usize;
        let t_len = u16::from_le_bytes(row[4..6].try_into().ok()?) as usize;
        let cand = terms.get(t_off..t_off + t_len)?;
        match cand.cmp(needle) {
            std::cmp::Ordering::Equal => {
                let p_off = u32::from_le_bytes(row[6..10].try_into().ok()?) as usize;
                let p_cnt = u32::from_le_bytes(row[10..14].try_into().ok()?) as usize;
                return postings.get(p_off..p_off + p_cnt * 6);
            }
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

pub struct IndexedRankResult {
    pub total_candidates: usize,
    pub candidates_fetched: usize,
    pub coverage: crate::retrieval::SearchCoverage,
    pub invalidated_or_withdrawn_excluded: bool,
    pub items: Vec<Value>,
}

/// Typed outcome of attempting indexed rank lookup so callers distinguish absent indexes,
/// incompatible index identity (requiring deterministic rebuild), and unavailable/corrupt
/// index fallback (#99, #182, #244).
pub enum IndexedRankOutcome {
    Hit(IndexedRankResult),
    Absent,
    BypassedForScopedScan,
    IncompatibleIdentity(String),
    Unavailable(String),
}

/// Selective indexed BM25 + bounded fuzzy candidate selection + hybrid trigram + bounded graph-hop
/// ranking using `rank.bin` (#99 + #133 + #182 + #244).
/// Fails closed (returns `Ok(None)`) whenever `rank.bin` or `manifest.json` is missing, stale,
/// corrupt, or fails runtime compatibility identity verification.
#[allow(clippy::too_many_arguments)]
pub fn try_indexed_rank(
    commit: &str,
    query: &str,
    use_semantic: bool,
    time_from: Option<u64>,
    time_to: Option<u64>,
    filter_labels: &[String],
    include_graph_hops: u8,
    limit: usize,
    min_score: f64,
    fuzzy_vocab_budget: usize,
    fuzzy_candidate_budget: usize,
    denied_sources: &[String],
) -> Result<Option<IndexedRankResult>> {
    match try_indexed_rank_checked(
        commit,
        query,
        use_semantic,
        time_from,
        time_to,
        filter_labels,
        include_graph_hops,
        limit,
        min_score,
        fuzzy_vocab_budget,
        fuzzy_candidate_budget,
        denied_sources,
    )? {
        IndexedRankOutcome::Hit(res) => Ok(Some(res)),
        _ => Ok(None),
    }
}

/// Detailed indexed rank lookup returning a typed outcome distinguishing absent,
/// incompatible identity, and corrupt/unavailable fallback.
#[allow(clippy::too_many_arguments)]
pub fn try_indexed_rank_checked(
    commit: &str,
    query: &str,
    use_semantic: bool,
    time_from: Option<u64>,
    time_to: Option<u64>,
    filter_labels: &[String],
    include_graph_hops: u8,
    limit: usize,
    min_score: f64,
    fuzzy_vocab_budget: usize,
    fuzzy_candidate_budget: usize,
    denied_sources: &[String],
) -> Result<IndexedRankOutcome> {
    // When intra-store denied_sources are specified, fall back to canonical permitted-only scan
    // so denied records never influence n_docs, avgdl, or DF/IDF statistics (#133).
    if !denied_sources.is_empty() {
        return Ok(IndexedRankOutcome::BypassedForScopedScan);
    }
    let Some(tree_oid) = note_tree_oid(commit)? else {
        return Ok(IndexedRankOutcome::Absent);
    };
    let dir = memoria_derived_dir()?;
    let idx_dir = dir.join("index").join(&tree_oid);
    if !idx_dir.exists() {
        return Ok(IndexedRankOutcome::Absent);
    }
    let manifest_bytes = match fs::read(idx_dir.join("manifest.json")) {
        Ok(b) => b,
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("missing_manifest".into())),
    };
    let manifest: IndexManifest = match serde_json::from_slice::<IndexManifest>(&manifest_bytes) {
        Ok(m) => m,
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("invalid_manifest".into())),
    };
    if let Err(reason) = manifest.check_compatibility() {
        return Ok(IndexedRankOutcome::IncompatibleIdentity(reason));
    }
    if manifest.note_data_tree != tree_oid {
        return Ok(IndexedRankOutcome::Unavailable("tree_mismatch".into()));
    }
    let rank_bytes = match fs::read(idx_dir.join("rank.bin")) {
        Ok(b) => b,
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("missing_rank_bin".into())),
    };
    let expected_sha = match fs::read_to_string(idx_dir.join("rank.sha256")) {
        Ok(s) => s.trim().to_owned(),
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("missing_rank_sha256".into())),
    };
    if sha256_hex(&rank_bytes) != expected_sha {
        return Ok(IndexedRankOutcome::Unavailable("rank_sha256_mismatch".into()));
    }
    if rank_bytes.len() < RANK_BIN_HEADER_BYTES || &rank_bytes[0..8] != RANK_BIN_MAGIC {
        return Ok(IndexedRankOutcome::IncompatibleIdentity(
            "rank_bin_magic_mismatch".into(),
        ));
    }
    let expected_identity_bytes = IndexCompatibilityIdentity::expected_runtime().identity_digest_bytes();
    if rank_bytes[8..40] != expected_identity_bytes {
        return Ok(IndexedRankOutcome::IncompatibleIdentity(
            "rank_bin_identity_digest_mismatch".into(),
        ));
    }

    // Load ONLY `note-data/graph` (1 Git object, skipping `ls-tree` on 50k+ entries!).
    let graph_bytes = match git(
        &["cat-file", "blob", &format!("{commit}:note-data/graph")],
        &[],
    ) {
        Ok(b) => b,
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("graph_blob_read_failed".into())),
    };
    if sha256_hex(&graph_bytes) != manifest.graph_sha256 {
        return Ok(IndexedRankOutcome::Unavailable("graph_sha256_mismatch".into()));
    }
    let graph: Graph = match serde_json::from_slice(&graph_bytes) {
        Ok(g) => g,
        Err(_) => return Ok(IndexedRankOutcome::Unavailable("invalid_graph_json".into())),
    };

    let n_docs = u32::from_le_bytes(rank_bytes[40..44].try_into().unwrap()) as usize;
    let total_dl_lex = u64::from_le_bytes(rank_bytes[44..52].try_into().unwrap());
    let total_dl_stem = u64::from_le_bytes(rank_bytes[52..60].try_into().unwrap());
    let doc_table_start = RANK_BIN_HEADER_BYTES;
    let Some(doc_table_end) =
        doc_table_start.checked_add(n_docs.checked_mul(RANK_DOC_ROW_BYTES).unwrap_or(usize::MAX))
    else {
        return Ok(IndexedRankOutcome::Unavailable("doc_table_overflow".into()));
    };
    if doc_table_end > rank_bytes.len() {
        return Ok(IndexedRankOutcome::Unavailable("doc_table_truncated".into()));
    }
    let doc_table = &rank_bytes[doc_table_start..doc_table_end];
    let Some((stem_dir, stem_terms, stem_post, lex_off)) =
        parse_inverted_section(&rank_bytes, doc_table_end)
    else {
        return Ok(IndexedRankOutcome::Unavailable("stem_section_corrupt".into()));
    };
    let Some((lex_dir, lex_terms, lex_post, _)) = parse_inverted_section(&rank_bytes, lex_off)
    else {
        return Ok(IndexedRankOutcome::Unavailable("lex_section_corrupt".into()));
    };

    let invalidated_or_withdrawn_excluded = graph.nodes.len() > n_docs
        || (0..n_docs).any(|idx| doc_table[idx * RANK_DOC_ROW_BYTES + 16] != 0);

    let mut filter_label_ids: Set<u32> = Set::new();
    for raw in filter_labels {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if let Some(&lid) = graph.aliases.get(&low) {
            filter_label_ids.insert(lid);
        }
        for (&lid, name) in &graph.labels {
            if name.to_ascii_lowercase() == low {
                filter_label_ids.insert(lid);
            }
        }
    }
    if !filter_labels.is_empty() && filter_label_ids.is_empty() {
        return Ok(IndexedRankOutcome::Hit(IndexedRankResult {
            total_candidates: 0,
            candidates_fetched: 0,
            coverage: crate::retrieval::SearchCoverage::Complete {
                scanned: n_docs,
                total: n_docs,
            },
            invalidated_or_withdrawn_excluded,
            items: Vec::new(),
        }));
    }

    let (q_terms, q_syns, content_query_str) =
        crate::retrieval::query_terms_and_synonyms(query, use_semantic);
    if q_terms.is_empty() && q_syns.is_empty() {
        return Ok(IndexedRankOutcome::Hit(IndexedRankResult {
            total_candidates: 0,
            candidates_fetched: 0,
            coverage: crate::retrieval::SearchCoverage::Complete {
                scanned: n_docs,
                total: n_docs,
            },
            invalidated_or_withdrawn_excluded,
            items: Vec::new(),
        }));
    }

    let (dir_sec, terms_sec, post_sec, total_dl) = if use_semantic {
        (stem_dir, stem_terms, stem_post, total_dl_stem)
    } else {
        (lex_dir, lex_terms, lex_post, total_dl_lex)
    };

    let doc_row = |idx: usize| -> (u32, u16, i64, u8, &[u8]) {
        let r = &doc_table[idx * RANK_DOC_ROW_BYTES..(idx + 1) * RANK_DOC_ROW_BYTES];
        let id = u32::from_le_bytes(r[0..4].try_into().unwrap());
        let dl = if use_semantic {
            u16::from_le_bytes(r[6..8].try_into().unwrap())
        } else {
            u16::from_le_bytes(r[4..6].try_into().unwrap())
        };
        let ts = i64::from_le_bytes(r[8..16].try_into().unwrap());
        let red = r[16];
        let oid = &r[17..37];
        (id, dl, ts, red, oid)
    };

    let doc_eligible = |idx: usize| -> bool {
        let (id, _, ts, red, _) = doc_row(idx);
        if red != 0 {
            return false;
        }
        if time_from.is_some() || time_to.is_some() {
            if ts < 0 {
                return false;
            }
            let t = ts as u64;
            if let Some(f) = time_from {
                if t < f {
                    return false;
                }
            }
            if let Some(to) = time_to {
                if t > to {
                    return false;
                }
            }
        }
        if !filter_label_ids.is_empty() {
            let Some(ctx) = graph.nodes.get(&id) else {
                return false;
            };
            if ctx.labels.is_disjoint(&filter_label_ids) {
                return false;
            }
        }
        true
    };

    // Accumulate exact BM25 across ONLY the postings of query terms + synonyms!
    let n_docs_f = (n_docs.max(1)) as f64;
    let avgdl = (total_dl as f64 / n_docs_f).max(1.0);
    let k1 = 1.2_f64;
    let b = 0.75_f64;

    let mut scores: std::collections::HashMap<usize, (f64, Vec<String>)> =
        std::collections::HashMap::new();
    let mut score_term = |term: &str, weight: f64, label: String| {
        let Some(post) = lookup_postings(dir_sec, terms_sec, post_sec, term.as_bytes()) else {
            return;
        };
        let raw_count = post.len() / 6;
        let df_t = raw_count as f64;
        let idf = ((n_docs_f - df_t + 0.5) / (df_t + 0.5) + 1.0).ln().max(0.0);
        for chunk in post.chunks_exact(6) {
            let doc_idx = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as usize;
            let tf = u16::from_le_bytes(chunk[4..6].try_into().unwrap()) as f64;
            if doc_idx >= n_docs || !doc_eligible(doc_idx) {
                continue;
            }
            let (_, dl_u16, _, _, _) = doc_row(doc_idx);
            let dl = (dl_u16.max(1)) as f64;
            let contrib =
                weight * idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgdl)));
            let entry = scores.entry(doc_idx).or_insert_with(|| (0.0, Vec::new()));
            entry.0 += contrib;
            entry.1.push(label.clone());
        }
    };

    for qt in &q_terms {
        score_term(qt, 1.0, qt.clone());
    }
    if use_semantic {
        for syn in &q_syns {
            score_term(syn, 0.65, format!("~{syn}"));
        }
    }

    let mut coverage = crate::retrieval::SearchCoverage::Complete {
        scanned: n_docs,
        total: n_docs,
    };
    let mut used_fuzzy_fallback = false;
    let mut fuzzy_doc_confidence: std::collections::HashMap<usize, f64> =
        std::collections::HashMap::new();

    if scores.is_empty() {
        if !use_semantic {
            return Ok(IndexedRankOutcome::Hit(IndexedRankResult {
                total_candidates: 0,
                candidates_fetched: 0,
                coverage,
                invalidated_or_withdrawn_excluded,
                items: Vec::new(),
            }));
        }

        // #133 Bounded fuzzy candidate selection over the inverted vocabulary (`lex_dir`) so
        // zero-token-overlap fuzzy queries (typos, abbreviations, renamed identifiers) work
        // consistently past 2,000 records with bounded latency, bounded memory, and explicit
        // coverage metadata whenever a hard budget is reached.
        let raw_q = crate::retrieval::content_query_tokens(query, true);
        if raw_q.is_empty() {
            return Ok(IndexedRankOutcome::Hit(IndexedRankResult {
                total_candidates: 0,
                candidates_fetched: 0,
                coverage,
                invalidated_or_withdrawn_excluded,
                items: Vec::new(),
            }));
        }

        let vocab_count = lex_dir.len() / RANK_DIR_ROW_BYTES;
        let vocab_scan_limit = vocab_count.min(fuzzy_vocab_budget.max(1));
        let vocab_truncated = vocab_count > vocab_scan_limit;

        // Per query token, collect matching vocabulary terms from `lex_dir` within budget.
        let mut per_qt_terms: Vec<Vec<(f64, String, usize, usize)>> =
            vec![Vec::new(); raw_q.len()];
        for row_idx in 0..vocab_scan_limit {
            let row = &lex_dir[row_idx * RANK_DIR_ROW_BYTES..(row_idx + 1) * RANK_DIR_ROW_BYTES];
            let t_off = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
            let t_len = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
            let Some(cand_bytes) = lex_terms.get(t_off..t_off + t_len) else {
                continue;
            };
            let Ok(cand_term) = std::str::from_utf8(cand_bytes) else {
                continue;
            };
            let p_off = u32::from_le_bytes(row[6..10].try_into().unwrap()) as usize;
            let p_cnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as usize;
            for (qi, qt) in raw_q.iter().enumerate() {
                let sim = crate::retrieval::fuzzy_token_similarity(qt, cand_term);
                if sim > 0.0 {
                    per_qt_terms[qi].push((sim, cand_term.to_owned(), p_off, p_cnt));
                }
            }
        }

        // Keep top-32 deterministic fuzzy vocab terms per query token.
        for list in &mut per_qt_terms {
            list.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            list.truncate(32);
        }

        // Accumulate bounded candidate docs from fuzzy vocab postings.
        let cand_budget = fuzzy_candidate_budget.max(1);
        let mut candidates_truncated = false;
        let mut doc_qt_best: std::collections::HashMap<usize, Vec<(f64, String)>> =
            std::collections::HashMap::new();

        for (qi, list) in per_qt_terms.iter().enumerate() {
            let qt = &raw_q[qi];
            for (sim, cand_term, p_off, p_cnt) in list {
                let Some(post) = lex_post.get(*p_off..*p_off + (*p_cnt) * 6) else {
                    continue;
                };
                for chunk in post.chunks_exact(6) {
                    let doc_idx = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as usize;
                    if doc_idx >= n_docs || !doc_eligible(doc_idx) {
                        continue;
                    }
                    if !doc_qt_best.contains_key(&doc_idx) {
                        if doc_qt_best.len() >= cand_budget {
                            candidates_truncated = true;
                            continue;
                        }
                        doc_qt_best.insert(doc_idx, vec![(0.0, String::new()); raw_q.len()]);
                    }
                    let slot = &mut doc_qt_best.get_mut(&doc_idx).unwrap()[qi];
                    if *sim > slot.0 {
                        *slot = (*sim, format!("fuzzy:{qt}~{cand_term}"));
                    }
                }
            }
        }

        for (doc_idx, slots) in doc_qt_best {
            let matched_slots: Vec<(f64, String)> =
                slots.into_iter().filter(|(s, _)| *s > 0.0).collect();
            if matched_slots.is_empty() {
                continue;
            }
            let best_single = matched_slots
                .iter()
                .map(|(s, _)| *s)
                .fold(0.0_f64, f64::max);
            if matched_slots.len() == 1 && best_single < 0.55 {
                continue;
            }
            let coverage_ratio = matched_slots.len() as f64 / raw_q.len() as f64;
            if raw_q.len() >= 2 && coverage_ratio < 0.50 {
                continue;
            }
            let avg_sim =
                matched_slots.iter().map(|(s, _)| *s).sum::<f64>() / matched_slots.len() as f64;
            let fuzzy_lex = (avg_sim * (0.55 + 0.45 * coverage_ratio)).clamp(0.0, 1.0);
            let labels: Vec<String> = matched_slots.into_iter().map(|(_, l)| l).collect();
            scores.insert(doc_idx, (fuzzy_lex, labels));
            fuzzy_doc_confidence.insert(doc_idx, fuzzy_lex);
        }

        if vocab_truncated {
            coverage = crate::retrieval::SearchCoverage::Bounded {
                scanned: vocab_scan_limit,
                total: vocab_count,
                budget: fuzzy_vocab_budget,
                reason: "fuzzy_vocab_budget_reached".to_owned(),
            };
        } else if candidates_truncated {
            coverage = crate::retrieval::SearchCoverage::Bounded {
                scanned: cand_budget,
                total: n_docs,
                budget: cand_budget,
                reason: "fuzzy_candidate_budget_reached".to_owned(),
            };
        }

        if scores.is_empty() {
            return Ok(IndexedRankOutcome::Hit(IndexedRankResult {
                total_candidates: 0,
                candidates_fetched: 0,
                coverage,
                invalidated_or_withdrawn_excluded,
                items: Vec::new(),
            }));
        }
        used_fuzzy_fallback = true;
    }

    let total_candidates = scores.len();
    let max_bm25 = scores.values().map(|(s, _)| *s).fold(0.0_f64, f64::max);

    // Take top candidate pool for selective blob fetch + trigram hybrid reranking + graph hops!
    let mut pool: Vec<(usize, u32, f64, Vec<String>)> = scores
        .into_iter()
        .map(|(doc_idx, (bm25, matched))| {
            let (id, _, _, _, _) = doc_row(doc_idx);
            (doc_idx, id, bm25, matched)
        })
        .collect();
    pool.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
    let rerank_cap = (limit * 8).max(64).min(fuzzy_candidate_budget.max(64));
    pool.truncate(rerank_cap);

    // Map node_id -> doc_idx ONLY if graph hops are requested (fast linear build for small hop sets).
    let mut id_to_idx: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let hops = include_graph_hops.min(2);
    let mut hop_hits: Map<u32, (f64, Vec<u32>)> = Map::new();
    if hops > 0 {
        for idx in 0..n_docs {
            let (id, _, _, _, _) = doc_row(idx);
            id_to_idx.insert(id, idx);
        }
        let mut adj: Map<u32, Set<u32>> = Map::new();
        for (&id, ctx) in &graph.nodes {
            for e in &ctx.edges {
                if id_to_idx.contains_key(&e.target) {
                    adj.entry(id).or_default().insert(e.target);
                    adj.entry(e.target).or_default().insert(id);
                }
            }
        }
        let mut frontier: Vec<(u32, f64, Vec<u32>)> = pool
            .iter()
            .take(limit.max(16))
            .map(|(_, id, bm25, _)| {
                let norm = if max_bm25 > 0.0 { bm25 / max_bm25 } else { 0.0 };
                (*id, norm, vec![*id])
            })
            .collect();
        for _ in 0..hops {
            let mut next = Vec::new();
            for (src_id, src_score, path) in frontier {
                let prop = src_score * 0.60;
                if prop < 0.12 {
                    continue;
                }
                if let Some(nbrs) = adj.get(&src_id) {
                    for &nbr in nbrs {
                        if path.contains(&nbr) {
                            continue;
                        }
                        if let Some(&n_idx) = id_to_idx.get(&nbr) {
                            if !doc_eligible(n_idx) {
                                continue;
                            }
                            let mut np = path.clone();
                            np.push(nbr);
                            let better = hop_hits.get(&nbr).is_none_or(|(old, _)| prop > *old);
                            if better {
                                hop_hits.insert(nbr, (prop, np.clone()));
                                next.push((nbr, prop, np));
                            }
                        }
                    }
                }
            }
            frontier = next;
        }
    }

    // Collect exact blob OIDs for ONLY the candidate pool + hop neighbors (typically <= 64 blobs!).
    let mut fetch_ids: Vec<(u32, usize)> = pool.iter().map(|&(idx, id, _, _)| (id, idx)).collect();
    let mut seen_ids: Set<u32> = fetch_ids.iter().map(|&(id, _)| id).collect();
    for &nbr in hop_hits.keys() {
        if seen_ids.insert(nbr) {
            if let Some(&idx) = id_to_idx.get(&nbr) {
                fetch_ids.push((nbr, idx));
            }
        }
    }
    let blob_oids: Vec<String> = fetch_ids
        .iter()
        .map(|&(_, idx)| {
            let (_, _, _, _, oid20) = doc_row(idx);
            encode_hex_oid20(oid20)
        })
        .collect();
    let candidates_fetched = blob_oids.len();
    let raw_blobs = cat_file_batch(&blob_oids)?;
    let mut decoded: std::collections::HashMap<u32, Datagram> =
        std::collections::HashMap::with_capacity(fetch_ids.len());
    for ((id, _), raw) in fetch_ids.iter().zip(raw_blobs.iter()) {
        let dg = match Datagram::decode(raw, &graph) {
            Ok(d) => d,
            Err(_) => {
                return Ok(IndexedRankOutcome::Unavailable(
                    "datagram_decode_failed".into(),
                ))
            }
        };
        decoded.insert(*id, dg);
    }

    let (q_tri, q_tri_norm) = if use_semantic {
        crate::retrieval::packed_trigrams(&content_query_str)
    } else {
        (std::collections::HashMap::new(), 0.0)
    };
    let mut tri_scratch: std::collections::HashMap<u32, u32> =
        std::collections::HashMap::with_capacity(256);

    struct FinalHit {
        id: u32,
        score: f64,
        lex: f64,
        sem: f64,
        matched: Vec<String>,
        path: Vec<u32>,
        via_graph: bool,
    }
    let mut final_map: Map<u32, FinalHit> = Map::new();
    for (doc_idx, id, bm25, matched) in pool {
        let Some(node) = decoded.get(&id) else {
            continue;
        };
        let lex_norm = if used_fuzzy_fallback {
            fuzzy_doc_confidence.get(&doc_idx).copied().unwrap_or(0.0)
        } else if max_bm25 > 0.0 {
            bm25 / max_bm25
        } else {
            0.0
        };
        let sem = if use_semantic {
            let mut parts: Vec<&str> = Vec::with_capacity(8);
            parts.push(node.payload.as_str());
            if let Some(src) = graph.sources.get(&node.source) {
                parts.push(src.as_str());
            }
            if let Some(ctx) = graph.nodes.get(&id) {
                for lid in &ctx.labels {
                    if let Some(name) = graph.labels.get(lid) {
                        parts.push(name.as_str());
                    }
                }
            }
            crate::retrieval::packed_trigram_cosine(&q_tri, q_tri_norm, &parts, &mut tri_scratch)
        } else {
            0.0
        };
        let base = if use_semantic {
            (0.70 * lex_norm + 0.30 * sem).clamp(0.0, 1.0)
        } else {
            lex_norm
        };
        let boost = crate::schema::contextual_ordinal_rank_boost(node.metadata);
        let score = (base * (1.0 + boost)).clamp(0.0, 1.0);
        final_map.insert(
            id,
            FinalHit {
                id,
                score,
                lex: bm25,
                sem,
                matched,
                path: vec![id],
                via_graph: false,
            },
        );
    }
    for (nbr, (prop, path)) in hop_hits {
        let improve = final_map.get(&nbr).is_none_or(|e| prop > e.score);
        if improve {
            final_map.insert(
                nbr,
                FinalHit {
                    id: nbr,
                    score: prop,
                    lex: 0.0,
                    sem: prop,
                    matched: Vec::new(),
                    path,
                    via_graph: true,
                },
            );
        }
    }

    let mut ranked: Vec<FinalHit> = final_map
        .into_values()
        .filter(|h| h.score >= min_score)
        .collect();
    ranked.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.lex.total_cmp(&a.lex))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_candidates = if min_score > 0.0 {
        ranked.len()
    } else {
        total_candidates
    };

    let items: Vec<Value> = ranked
        .into_iter()
        .take(limit)
        .filter_map(|h| {
            let node = decoded.get(&h.id)?;
            let ctx = graph.nodes.get(&h.id)?;
            let labels: Vec<&str> = ctx
                .labels
                .iter()
                .filter_map(|lid| graph.labels.get(lid).map(String::as_str))
                .collect();
            let edge_kind = if h.via_graph {
                crate::retrieval::edge_kind_for_path(&graph, &h.path)
            } else {
                None
            };
            let (match_kind, reason) = crate::retrieval::classify_match_attribution(
                h.via_graph,
                &h.path,
                edge_kind.as_deref(),
                &h.matched,
                h.sem,
            );
            Some(json!({
                "id": h.id,
                "revision": commit,
                "score": (h.score * 10000.0).round() / 10000.0,
                "lexical_score": (h.lex * 10000.0).round() / 10000.0,
                "semantic_score": (h.sem * 10000.0).round() / 10000.0,
                "match_kind": match_kind,
                "reason": reason,
                "functional_equivalence_inferred": false,
                "matched_terms": h.matched,
                "matched_via_graph": h.via_graph,
                "graph_path": h.path,
                "payload": node.payload,
                "source": graph.sources.get(&node.source),
                "time": graph.times.get(&node.time),
                "labels": labels,
            }))
        })
        .collect();

    Ok(IndexedRankOutcome::Hit(IndexedRankResult {
        total_candidates,
        candidates_fetched,
        coverage,
        invalidated_or_withdrawn_excluded,
        items,
    }))
}
/// Independently decompress, parse, and SHA-256-verify a sealed `.tar.gz` archive file
/// against its embedded `manifest.json`, `graph.json`, and every v2 datagram entry blob (#298, #244).
pub fn verify_sealed_tar_archive(archive_path: &Path) -> Result<ArchiveManifest> {
    let raw_gz = fs::read(archive_path).map_err(|e| format!("read archive failed: {e}"))?;
    let tar_bytes = gzip_decompress(&raw_gz).map_err(|e| format!("corrupt archive gzip: {e}"))?;
    let entries = crate::codec::tar_extract(&tar_bytes)
        .map_err(|e| format!("corrupt archive tar: {e}"))?;
    let files: Map<String, Vec<u8>> = entries.into_iter().collect();
    let manifest_raw = files
        .get("manifest.json")
        .ok_or("corrupt archive: missing manifest.json")?;
    let manifest: ArchiveManifest =
        serde_json::from_slice(manifest_raw).map_err(|e| format!("corrupt manifest.json: {e}"))?;
    let graph_raw = files
        .get("graph.json")
        .ok_or("corrupt archive: missing graph.json")?;
    if sha256_hex(graph_raw) != manifest.graph_sha256 {
        return Err("corrupt archive: graph.json sha256 mismatch".into());
    }
    let graph: Graph =
        serde_json::from_slice(graph_raw).map_err(|e| format!("corrupt graph.json: {e}"))?;
    for entry in &manifest.entries {
        let key = format!("nodes/{}", entry.id);
        let blob = files
            .get(&key)
            .ok_or_else(|| format!("corrupt archive: missing {key}"))?;
        if blob.len() != entry.bytes || sha256_hex(blob) != entry.sha256 {
            return Err(format!("corrupt archive: entry {} digest/size mismatch", entry.id));
        }
        Datagram::decode(blob, &graph)
            .map_err(|e| format!("corrupt archive: invalid datagram {}: {e:?}", entry.id))?;
    }
    Ok(manifest)
}

/// Inspect disposable search artifacts without rebuilding them or following a
/// manifest-supplied path. Expose neither storage paths nor excluded node IDs.
pub fn inspect_index(commit: &str, visible: &Set<u32>) -> Result<&'static str> {
    use std::io::Read;
    let Some(tree) = note_tree_oid(commit)? else {
        return Ok("empty");
    };
    let root = memoria_derived_dir()?;
    let index = root.join("index");
    let dir = index.join(&tree);
    for path in [&root, &index, &dir] {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok("absent"),
            Ok(meta) if meta.is_dir() => (),
            _ => return Ok("unavailable"),
        }
    }
    // Bound aggregate cache I/O, independent of the number of partitions.
    let mut remaining = 16 * 1024 * 1024u64;
    let mut read = |name: &str| -> Result<Vec<u8>> {
        let path = dir.join(name);
        let meta = fs::symlink_metadata(&path).map_err(|_| "missing_index_file")?;
        if !meta.is_file() {
            return Err("invalid_index_file".into());
        }
        if meta.len() > remaining {
            return Err("limit".into());
        }
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|_| "unavailable")?
            .take(remaining + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "unavailable")?;
        remaining = remaining.checked_sub(bytes.len() as u64).ok_or("limit")?;
        Ok(bytes)
    };
    let manifest: IndexManifest =
        serde_json::from_slice(&read("manifest.json")?).map_err(|_| "invalid_index_manifest")?;
    if manifest.check_compatibility().is_err() {
        return Ok("incompatible_index_identity");
    }
    if manifest.note_data_tree != tree
        || manifest.partition_window_secs == 0
        || manifest.graph_sha256
            != sha256_hex(&git(
                &["cat-file", "blob", &format!("{commit}:note-data/graph")],
                &[],
            )?)
    {
        return Ok("inconsistent");
    }
    if manifest.partitions.len() > 256 {
        return Ok("limit");
    }
    let mut buckets = Set::new();
    for part in manifest.partitions {
        if part.file != format!("part-{}.json.gz", part.bucket)
            || !buckets.insert(part.bucket)
            || sha256_hex(&read(&part.file)?) != part.sha256
        {
            return Ok("inconsistent");
        }
    }
    let rank = read("rank.bin")?;
    if sha256_hex(&rank).as_bytes() != read("rank.sha256")?.trim_ascii() {
        return Ok("inconsistent");
    }
    let expected_identity_bytes = IndexCompatibilityIdentity::expected_runtime().identity_digest_bytes();
    if rank.len() < RANK_BIN_HEADER_BYTES
        || &rank[..8] != RANK_BIN_MAGIC
        || rank[8..40] != expected_identity_bytes
    {
        return Ok("incompatible_index_identity");
    }
    let count = u32::from_le_bytes(rank[40..44].try_into().unwrap()) as usize;
    if count > (rank.len() - RANK_BIN_HEADER_BYTES) / RANK_DOC_ROW_BYTES {
        return Ok("inconsistent");
    }
    let end = RANK_BIN_HEADER_BYTES + count * RANK_DOC_ROW_BYTES;
    if parse_inverted_section(&rank, end)
        .and_then(|(_, _, _, off)| parse_inverted_section(&rank, off))
        .is_none_or(|(_, _, _, off)| off != rank.len())
    {
        return Ok("inconsistent");
    }
    let (_, blobs) = parse_note_tree(commit)?;
    let mut seen = Set::new();
    for entry in rank[RANK_BIN_HEADER_BYTES..end].chunks_exact(RANK_DOC_ROW_BYTES) {
        let id = u32::from_le_bytes(entry[..4].try_into().unwrap());
        if visible.contains(&id)
            && (!seen.insert(id)
                || blobs
                    .get(&id)
                    .and_then(|oid| decode_hex_oid20(oid))
                    .as_ref()
                    .map(|oid| oid.as_slice())
                    != Some(&entry[17..]))
        {
            return Ok("inconsistent");
        }
    }
    Ok(if &seen == visible {
        "verified"
    } else {
        "inconsistent"
    })
}
