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
pub const DEFAULT_PARTITION_WINDOW_SECS: u64 = 86_400 * 30; // 30-day time partitions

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
struct IndexManifest {
    version: u8,
    commit: String,
    note_data_tree: String,
    graph_sha256: String,
    partition_window_secs: u64,
    partitions: Vec<PartitionMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PartitionMeta {
    bucket: u64,
    file: String,
    min_ts: u64,
    max_ts: u64,
    node_count: usize,
    sha256: String,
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
        std::env::current_dir().map_err(|e| e.to_string())?.join(p)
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
fn resolve_version_timestamps(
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

    let mut buckets: Map<u64, (u64, u64, IndexPartition)> = Map::new();
    for (&id, bytes) in ordered_ids.iter().zip(blobs.iter().skip(1)) {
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

    let manifest = IndexManifest {
        version: INDEX_SCHEMA_VERSION,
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
        Ok(m) if m.version == INDEX_SCHEMA_VERSION && m.note_data_tree == tree_oid => m,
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
