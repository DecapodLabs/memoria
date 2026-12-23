//! Transparent Git-native Glacier CLI integration (`memoria.scale.v1`, #92/#93).
//!
//! Reads pinned Git revisions directly via `git cat-file blob {rev}:note-data/...`
//! (never requiring a checked-out working tree at `rev` and never loading unrelated
//! archives), and writes O(1) incremental commits via `git fast-import` on top of
//! `base`, preserving all untouched sealed archives in Git's tree.

use crate::{
    codec::{gzip_decompress, sha256_hex},
    retrieval::{
        packed_trigram_cosine, packed_trigrams, parse_timestamp_str, query_terms_and_synonyms,
    },
    scale_store::{
        adj_bucket, decode_adj_shard, decode_records, decode_routing_shard, encode_adj_shard,
        encode_record, encode_routing_shard, ledger_extract_term_counts, ledger_find_id_slot,
        ledger_header_and_ids, ledger_lookup_label_slots, ledger_lookup_word_slots,
        normalize_words, routing_bucket, routing_shard_binary_search, sha256_bytes32,
        DependencyClass, EdgeRecord, IdDirEntry, IoStats, ReverseDepHit, ReverseDepReport,
        RevisionOccurrence, ScaleRecord, ScaleStore, ARCHIVE_CAPACITY, BLOCK_DIR_ROW, BLOCK_SIZE,
        ID_DIR_ROW, MAX_DATAGRAM_PAYLOAD_BYTES, MBA_MAGIC, NS_LABEL, NS_WORD, SCALE_FORMAT_V2,
    },
    store::{git, oid, revision, Attention, Capture, Edge, Request, Selector, Snapshot},
    Datagram, DatagramPlane, Field, MaintenanceState, Predicate, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_stage_dir(prefix: &str) -> PathBuf {
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "{prefix}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GlacierDictionaries {
    #[serde(default)]
    pub sources: BTreeMap<u32, String>,
    #[serde(default)]
    pub times: BTreeMap<u32, String>,
    #[serde(default)]
    pub labels: BTreeMap<u32, String>,
    #[serde(default)]
    pub aliases: BTreeMap<String, u32>,
}

/// Returns true iff `commit` uses the Glacier (`memoria.scale.v1`) canonical layout under `note-data/`.
pub fn is_glacier_commit(commit: &str) -> bool {
    git(
        &[
            "cat-file",
            "-e",
            &format!("{commit}:note-data/active/segment.bin"),
        ],
        &[],
    )
    .is_ok()
        || git(
            &[
                "cat-file",
                "-e",
                &format!("{commit}:note-data/routing/id_directory.bin"),
            ],
            &[],
        )
        .is_ok()
}

fn read_git_blob_opt(commit: &str, rel: &str, stats: &mut IoStats) -> Option<Vec<u8>> {
    let bytes = git(
        &["cat-file", "blob", &format!("{commit}:note-data/{rel}")],
        &[],
    )
    .ok()?;
    stats.bytes_read += bytes.len() as u64;
    Some(bytes)
}

/// Batch-read multiple optional blobs under `note-data/` in a single `git cat-file --batch`
/// subprocess, eliminating per-shard process-spawn overhead during multi-hop graph traversal.
fn read_git_blobs_batch_opt(
    commit: &str,
    rels: &[String],
    stats: &mut IoStats,
) -> Result<Vec<Option<Vec<u8>>>> {
    if rels.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = Vec::with_capacity(rels.len() * 64);
    for rel in rels {
        let _ = writeln!(input, "{commit}:note-data/{rel}");
    }
    let out = git(&["cat-file", "--batch"], &input)?;
    let mut pos = 0usize;
    let mut results = Vec::with_capacity(rels.len());
    for _ in rels {
        let nl = out[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("truncated git cat-file --batch header")?;
        let header = std::str::from_utf8(&out[pos..pos + nl])
            .map_err(|_| "invalid git cat-file --batch header")?;
        pos += nl + 1;
        if header.ends_with(" missing") {
            results.push(None);
            continue;
        }
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            results.push(None);
            continue;
        }
        let size: usize = parts[2]
            .parse()
            .map_err(|_| "invalid git cat-file --batch size")?;
        if pos + size > out.len() {
            return Err("truncated git cat-file --batch blob".into());
        }
        let blob = out[pos..pos + size].to_vec();
        stats.bytes_read += blob.len() as u64;
        pos += size;
        if pos < out.len() && out[pos] == b'\n' {
            pos += 1;
        }
        results.push(Some(blob));
    }
    Ok(results)
}

fn load_dictionaries(commit: &str, stats: &mut IoStats) -> GlacierDictionaries {
    read_git_blob_opt(commit, "meta/dictionaries.json", stats)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn load_id_dir_git(commit: &str, stats: &mut IoStats) -> Result<Vec<IdDirEntry>> {
    let Some(bytes) = read_git_blob_opt(commit, "routing/id_directory.bin", stats) else {
        return Ok(Vec::new());
    };
    if bytes.len() % ID_DIR_ROW != 0 {
        return Err("corrupt id_directory.bin".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / ID_DIR_ROW);
    for chunk in bytes.chunks_exact(ID_DIR_ROW) {
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&chunk[16..48]);
        out.push(IdDirEntry {
            archive_id: u32::from_le_bytes(chunk[0..4].try_into().unwrap()),
            min_id: u32::from_le_bytes(chunk[4..8].try_into().unwrap()),
            max_id: u32::from_le_bytes(chunk[8..12].try_into().unwrap()),
            count: u32::from_le_bytes(chunk[12..16].try_into().unwrap()),
            mba_sha256: sha,
        });
    }
    Ok(out)
}

fn load_active_git(commit: &str, stats: &mut IoStats) -> Result<Vec<ScaleRecord>> {
    let Some(bytes) = read_git_blob_opt(commit, "active/segment.bin", stats) else {
        return Ok(Vec::new());
    };
    decode_records(&bytes)
}

fn read_mba_block_git(
    commit: &str,
    archive_id: u32,
    block_idx: usize,
    stats: &mut IoStats,
) -> Result<Vec<ScaleRecord>> {
    let rel = format!(
        "archives/{:02x}/{archive_id:08}.mba",
        (archive_id >> 8) & 0xff
    );
    let bytes =
        read_git_blob_opt(commit, &rel, stats).ok_or_else(|| format!("missing archive {rel}"))?;
    if bytes.len() < 20 || &bytes[0..8] != MBA_MAGIC {
        return Err("invalid mba magic".into());
    }
    let block_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    if block_idx >= block_count {
        return Err("block_idx out of bounds".into());
    }
    let row = &bytes[20 + block_idx * BLOCK_DIR_ROW..20 + (block_idx + 1) * BLOCK_DIR_ROW];
    let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
    let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
    let comp = bytes.get(off..off + clen).ok_or("truncated mba block")?;
    let raw = gzip_decompress(comp)?;
    let recs = decode_records(&raw)?;
    stats.blocks_inflated += 1;
    stats.payloads_decoded += recs.len();
    Ok(recs)
}

fn get_by_id_git(
    commit: &str,
    id: u32,
    stats: &mut IoStats,
) -> Result<Option<(ScaleRecord, &'static str)>> {
    let active = load_active_git(commit, stats)?;
    if let Some(r) = active.into_iter().find(|r| r.id == id) {
        return Ok(Some((r, "active")));
    }
    let dir = load_id_dir_git(commit, stats)?;
    let pos = dir.partition_point(|e| e.max_id < id);
    let mut checked = 0usize;
    for entry in &dir[pos..] {
        if entry.min_id > id {
            continue;
        }
        checked += 1;
        let led_rel = format!(
            "archives/{:02x}/{:08}.led",
            (entry.archive_id >> 8) & 0xff,
            entry.archive_id
        );
        let Some(led_bytes) = read_git_blob_opt(commit, &led_rel, stats) else {
            continue;
        };
        stats.ledgers_opened += 1;
        if let Some(slot) = ledger_find_id_slot(&led_bytes, id)? {
            stats.archives_skipped = dir.len().saturating_sub(checked);
            let recs = read_mba_block_git(commit, entry.archive_id, slot / BLOCK_SIZE, stats)?;
            return Ok(recs
                .into_iter()
                .find(|r| r.id == id)
                .map(|r| (r, "sealed_archive")));
        }
    }
    stats.archives_skipped = dir.len().saturating_sub(checked);
    Ok(None)
}

pub fn glacier_load_dictionaries(commit: &str, stats: &mut IoStats) -> GlacierDictionaries {
    load_dictionaries(commit, stats)
}

/// Exact-ID Glacier record lookup returning the decoded `ScaleRecord`, storage tier, and I/O stats.
pub fn glacier_get_record(
    commit: &str,
    id: u32,
) -> Result<Option<(ScaleRecord, &'static str, IoStats)>> {
    let mut stats = IoStats::default();
    let hit = get_by_id_git(commit, id, &mut stats)?;
    Ok(hit.map(|(rec, tier)| (rec, tier, stats)))
}

/// Load adjacency edges for a single node ID from its `.adj` shard (O(1) shard read).
pub fn glacier_load_edges_for_node(
    commit: &str,
    id: u32,
    stats: &mut IoStats,
) -> Result<Vec<EdgeRecord>> {
    let b = adj_bucket(id);
    let rel = format!("edges/{:02x}/{b:03x}.adj", b >> 8);
    match read_git_blob_opt(commit, &rel, stats) {
        Some(raw) => {
            stats.adjacency_shards_opened += 1;
            decode_adj_shard(&raw)
        }
        None => Ok(Vec::new()),
    }
}

/// Load all Glacier records (active shadowing sealed archives), dictionaries, and active edges.
pub fn glacier_load_all_records(
    commit: &str,
) -> Result<(
    GlacierDictionaries,
    BTreeMap<u32, ScaleRecord>,
    Vec<EdgeRecord>,
    IoStats,
)> {
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(commit, &mut stats);
    let dir = load_id_dir_git(commit, &mut stats)?;
    let mut records: BTreeMap<u32, ScaleRecord> = BTreeMap::new();
    for entry in &dir {
        let rel = format!(
            "archives/{:02x}/{:08}.mba",
            (entry.archive_id >> 8) & 0xff,
            entry.archive_id
        );
        let Some(bytes) = read_git_blob_opt(commit, &rel, &mut stats) else {
            continue;
        };
        if bytes.len() < 20 || &bytes[0..8] != MBA_MAGIC {
            return Err(format!("invalid mba magic in {rel}"));
        }
        let block_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        for bidx in 0..block_count {
            let row = &bytes[20 + bidx * BLOCK_DIR_ROW..20 + (bidx + 1) * BLOCK_DIR_ROW];
            let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
            let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
            let comp = bytes.get(off..off + clen).ok_or("truncated mba block")?;
            let raw = gzip_decompress(comp)?;
            let recs = decode_records(&raw)?;
            stats.blocks_inflated += 1;
            stats.payloads_decoded += recs.len();
            for r in recs {
                records.insert(r.id, r);
            }
        }
    }
    // Active segment shadows immutable sealed archives for the same ID.
    for r in load_active_git(commit, &mut stats)? {
        records.insert(r.id, r);
    }

    // Load all active edges from `note-data/edges/**/*.adj`
    let mut edges_map: BTreeMap<(u32, u32, String), EdgeRecord> = BTreeMap::new();
    let listing = git(
        &[
            "ls-tree",
            "--full-tree",
            "-rz",
            commit,
            "--",
            "note-data/edges",
        ],
        &[],
    )
    .unwrap_or_default();
    let mut adj_oids = Vec::new();
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        if let Ok(s) = std::str::from_utf8(entry) {
            if let Some((hdr, path)) = s.split_once('\t') {
                if path.ends_with(".adj") {
                    if let Some(oid_s) = hdr.strip_prefix("100644 blob ") {
                        adj_oids.push(oid_s.to_owned());
                    }
                }
            }
        }
    }
    if !adj_oids.is_empty() {
        let blobs = crate::store::cat_file_batch(&adj_oids)?;
        for raw in blobs {
            stats.adjacency_shards_opened += 1;
            stats.bytes_read += raw.len() as u64;
            for e in decode_adj_shard(&raw)? {
                if e.active {
                    edges_map.insert((e.src, e.dst, e.kind.clone()), e);
                }
            }
        }
    }
    let edges: Vec<EdgeRecord> = edges_map.into_values().collect();
    Ok((dicts, records, edges, stats))
}

/// Construct a full in-memory `Snapshot` natively from a Glacier v2 commit (zero v2 flat-tree fallback).
pub fn glacier_load_snapshot_view(commit: &str) -> Result<(Snapshot, IoStats)> {
    let (dicts, scale_recs, edges, stats) = glacier_load_all_records(commit)?;
    let mut graph = crate::store::Graph {
        sources: dicts.sources,
        times: dicts.times,
        labels: dicts.labels,
        postings: BTreeMap::new(),
        nodes: BTreeMap::new(),
        attention: BTreeMap::new(),
        aliases: dicts.aliases,
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        planes: BTreeMap::new(),
    };
    let mut edges_by_src: BTreeMap<u32, Vec<Edge>> = BTreeMap::new();
    for e in edges {
        edges_by_src.entry(e.src).or_default().push(Edge {
            kind: e.kind,
            target: e.dst,
            reason: None,
            asserted_by: (!e.asserted_by.is_empty()).then_some(e.asserted_by),
            evidence_ref: (!e.evidence_ref.is_empty()).then_some(e.evidence_ref),
            source_revision: (!e.source_revision.is_empty()).then_some(e.source_revision),
        });
    }
    let mut records = BTreeMap::new();
    for (id, r) in scale_recs {
        let meta = r.metadata()?;
        let time_id = if r.time_id != 0 {
            r.time_id
        } else {
            graph
                .times
                .iter()
                .find(|(_, ts)| parse_timestamp_str(ts) == Some(r.time_unix))
                .map(|(&tid, _)| tid)
                .unwrap_or(0)
        };
        let label_set: BTreeSet<u32> = r.labels.iter().copied().collect();
        for &lid in &label_set {
            graph.postings.entry(lid).or_default().insert(id);
        }
        if let Some(att) = r.attention {
            graph.attention.insert(id, att);
        }
        if let Some(bt) = r.bitemporal {
            graph.bitemporal.insert(id, bt);
        }
        if !r.attachments.is_empty() {
            graph.attachments.insert(id, r.attachments);
        }
        if r.plane != DatagramPlane::AdvisoryMemory {
            graph.planes.insert(id, r.plane);
        }
        let provenance = if r.provenance.is_empty() {
            "glacier:v1".to_owned()
        } else {
            r.provenance
        };
        graph.nodes.insert(
            id,
            crate::store::Context {
                provenance,
                labels: label_set,
                edges: edges_by_src.remove(&id).unwrap_or_default(),
            },
        );
        records.insert(
            id,
            Datagram {
                metadata: meta,
                source: r.source_id,
                time: time_id,
                payload: r.payload,
            },
        );
    }
    Ok((Snapshot { graph, records }, stats))
}

/// Check whether a record's `Sensitivity` passes `max_sensitivity`.
/// Unknown sensitivity is handled conservatively (treated as `Restricted` = 3).
pub(crate) fn sensitivity_permitted(meta: crate::Metadata, max_sensitivity: u8) -> bool {
    let sens = meta
        .get(Field::Sensitivity)
        .map(|v| v.code())
        .unwrap_or(3);
    sens <= max_sensitivity
}

/// O(archives) Glacier `memoria status REV` — inflates ZERO compressed archive blocks!
pub fn glacier_status(commit: &str) -> Result<Value> {
    let mut stats = IoStats::default();
    let dir = load_id_dir_git(commit, &mut stats)?;
    let active = load_active_git(commit, &mut stats)?;
    let dicts = load_dictionaries(commit, &mut stats);
    let sealed_nodes: u64 = dir.iter().map(|e| e.count as u64).sum();
    let total_nodes = sealed_nodes + active.len() as u64;
    Ok(json!({
        "version": VERSION,
        "storage_format": SCALE_FORMAT_V2,
        "commit": commit,
        "nodes": total_nodes,
        "sealed_archives": dir.len(),
        "active_nodes": active.len(),
        "labels": dicts.labels.len(),
        "empty": total_nodes == 0,
        "io_stats": stats
    }))
}

/// Exact-ID Glacier lookup (`memoria get REV ID`) inflating at most 1 block (0 on sparse miss).
pub fn glacier_get_by_id(rev: &str, id: u32) -> Result<Value> {
    let commit = revision(rev)?;
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(&commit, &mut stats);
    let found = get_by_id_git(&commit, id, &mut stats)?;
    match found {
        Some((rec, tier)) => {
            let labels: Vec<&str> = rec
                .labels
                .iter()
                .filter_map(|lid| dicts.labels.get(lid).map(String::as_str))
                .collect();
            let meta = rec.metadata()?;
            let meta_map: BTreeMap<&'static str, Value> = crate::Field::ALL
                .iter()
                .map(|&f| match meta.get(f) {
                    Some(v) => (
                        crate::schema::field_name(f),
                        json!(crate::schema::wire_to_logical(f, v.code())),
                    ),
                    None => (crate::schema::field_name(f), json!("unknown")),
                })
                .collect();
            Ok(json!({
                "version": VERSION,
                "storage_format": SCALE_FORMAT_V2,
                "commit": commit,
                "found": true,
                "storage_tier": tier,
                "node": {
                    "id": rec.id,
                    "payload": rec.payload,
                    "source_id": rec.source_id,
                    "source": dicts.sources.get(&rec.source_id),
                    "time_id": rec.time_id,
                    "time_unix": rec.time_unix,
                    "labels": labels,
                    "plane": rec.plane,
                    "provenance": rec.provenance,
                    "attention": rec.attention,
                    "bitemporal": rec.bitemporal,
                    "attachments": rec.attachments,
                    "aux_blob_oid": rec.aux_blob_oid,
                    "aux_sha256": rec.aux_sha256,
                    "metadata": meta_map,
                    "metadata_bits": rec.metadata_bits,
                    "metadata_present": rec.metadata_present
                },
                "io_stats": stats
            }))
        }
        None => Ok(json!({
            "version": VERSION,
            "storage_format": SCALE_FORMAT_V2,
            "commit": commit,
            "found": false,
            "id": id,
            "io_stats": stats
        })),
    }
}

/// Transparent Glacier `memoria lookup REV LABEL HOPS` using paged label routing.
pub fn glacier_lookup(commit: &str, label: &str, hops: u8) -> Result<Value> {
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(commit, &mut stats);
    let low = label.trim().to_ascii_lowercase();
    let lid = dicts
        .aliases
        .get(&low)
        .copied()
        .or_else(|| {
            dicts
                .labels
                .iter()
                .find(|(_, name)| name.to_ascii_lowercase() == low)
                .map(|(&id, _)| id)
        })
        .or_else(|| label.parse::<u32>().ok())
        .ok_or("unknown label")?;

    let mut matched: Vec<ScaleRecord> = Vec::new();
    for r in load_active_git(commit, &mut stats)? {
        if r.labels.contains(&lid) {
            matched.push(r);
        }
    }
    let key = lid.to_le_bytes();
    let bucket = routing_bucket(NS_LABEL, &key);
    let rtg_rel = format!("routing/terms/{bucket:02x}.rtg");
    if let Some(rtg_raw) = read_git_blob_opt(commit, &rtg_rel, &mut stats) {
        stats.routing_shards_opened += 1;
        let archives = routing_shard_binary_search(&rtg_raw, NS_LABEL, &key)?;
        let dir = load_id_dir_git(commit, &mut stats)?;
        stats.archives_skipped = dir.len().saturating_sub(archives.len());
        for (aid, _) in archives {
            if matched.len() >= crate::store::MAX_PAGE {
                break;
            }
            let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
            if let Some(led_raw) = read_git_blob_opt(commit, &led_rel, &mut stats) {
                stats.ledgers_opened += 1;
                let slots = ledger_lookup_label_slots(&led_raw, lid)?;
                let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
                for s in slots {
                    let su = s as usize;
                    by_block
                        .entry(su / BLOCK_SIZE)
                        .or_default()
                        .push(su % BLOCK_SIZE);
                }
                for (bidx, offs) in by_block {
                    if matched.len() >= crate::store::MAX_PAGE {
                        break;
                    }
                    let recs = read_mba_block_git(commit, aid, bidx, &mut stats)?;
                    for off in offs {
                        if matched.len() >= crate::store::MAX_PAGE {
                            break;
                        }
                        if let Some(r) = recs.get(off) {
                            matched.push(r.clone());
                        }
                    }
                }
            }
        }
    }

    // Optional bounded hop expansion via `.adj` shards
    if hops > 0 && !matched.is_empty() {
        let mut seen: BTreeSet<u32> = matched.iter().map(|r| r.id).collect();
        let mut extra_ids = Vec::new();
        for r in &matched {
            let b = adj_bucket(r.id);
            let adj_rel = format!("edges/{:02x}/{b:03x}.adj", b >> 8);
            if let Some(raw) = read_git_blob_opt(commit, &adj_rel, &mut stats) {
                stats.adjacency_shards_opened += 1;
                if let Ok(edges) = decode_adj_shard(&raw) {
                    for e in edges {
                        if e.active && e.src == r.id && seen.insert(e.dst) {
                            extra_ids.push(e.dst);
                        }
                    }
                }
            }
        }
        for nid in extra_ids {
            if matched.len() >= crate::store::MAX_PAGE {
                break;
            }
            if let Some((rec, _)) = get_by_id_git(commit, nid, &mut stats)? {
                matched.push(rec);
            }
        }
    }

    let nodes: Vec<Value> = matched
        .into_iter()
        .filter(|r| r.plane == DatagramPlane::AdvisoryMemory)
        .map(|r| {
            let labels: BTreeMap<u32, &str> = r
                .labels
                .iter()
                .filter_map(|l| dicts.labels.get(l).map(|s| (*l, s.as_str())))
                .collect();
            json!({
                "id": r.id,
                "payload": r.payload,
                "source_id": r.source_id,
                "source": dicts.sources.get(&r.source_id),
                "time_unix": r.time_unix,
                "plane": r.plane,
                "provenance": r.provenance,
                "metadata_bits": r.metadata_bits,
                "metadata_present": r.metadata_present,
                "labels": labels
            })
        })
        .collect();

    Ok(json!({
        "version": VERSION,
        "storage_format": SCALE_FORMAT_V2,
        "commit": commit,
        "label_id": lid,
        "nodes": nodes,
        "io_stats": stats
    }))
}

/// Transparent Glacier `store::search` / `store::query` / `store::resurface` execution
/// using paged term/label routing, `.led` slot intersection, selective `.mba` block reads,
/// `.adj` hop expansion (forward + backlinks), `Predicate` matching, `Sensitivity` fail-closed
/// filtering, and `DatagramPlane` separation (default `AdvisoryMemory` only).
#[allow(clippy::too_many_arguments)]
pub(crate) fn glacier_retrieve(
    rev: &str,
    commit: &str,
    selector: Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    request: Request,
    backlinks: bool,
    max_sensitivity: Option<u8>,
    allowed_plane: Option<DatagramPlane>,
) -> Result<Value> {
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(commit, &mut stats);
    let target_plane = allowed_plane.unwrap_or(DatagramPlane::AdvisoryMemory);

    let active = load_active_git(commit, &mut stats)?;
    let active_by_id: BTreeMap<u32, ScaleRecord> =
        active.into_iter().map(|r| (r.id, r)).collect();

    let mut direct_recs: BTreeMap<u32, ScaleRecord> = BTreeMap::new();
    let label_id = match selector {
        Selector::Name(name) => {
            let low = name.trim().to_ascii_lowercase();
            let lid = dicts
                .aliases
                .get(&low)
                .copied()
                .or_else(|| {
                    dicts
                        .labels
                        .iter()
                        .find(|(_, v)| v.to_ascii_lowercase() == low)
                        .map(|(&id, _)| id)
                })
                .ok_or("unknown label")?;
            collect_by_label_git(commit, lid, &active_by_id, &mut direct_recs, &mut stats)?;
            Some(lid)
        }
        Selector::Id(lid) => {
            if !dicts.labels.contains_key(&lid) {
                return Err("unknown label ID".into());
            }
            collect_by_label_git(commit, lid, &active_by_id, &mut direct_recs, &mut stats)?;
            Some(lid)
        }
        Selector::Text(text) => {
            let terms: Vec<String> = normalize_words(text);
            if terms.is_empty() {
                return Err("missing search terms".into());
            }
            collect_by_words_git(commit, &terms, &active_by_id, &mut direct_recs, &mut stats)?;
            None
        }
    };

    let direct_ids: BTreeSet<u32> = direct_recs.keys().copied().collect();
    let mut all_recs = direct_recs;

    // Optional bounded hop expansion via `.adj` shards (forward or backlinks).
    if hops > 0 && !direct_ids.is_empty() {
        let mut visited: BTreeSet<u32> = direct_ids.clone();
        let mut frontier: Vec<u32> = direct_ids.iter().copied().collect();
        for _ in 0..hops.min(3) {
            let mut next = Vec::new();
            for cur in frontier {
                let edges = glacier_load_edges_for_node(commit, cur, &mut stats)?;
                for e in edges {
                    if !e.active {
                        continue;
                    }
                    let neighbor = if backlinks && e.dst == cur {
                        Some(e.src)
                    } else if !backlinks && e.src == cur {
                        Some(e.dst)
                    } else {
                        None
                    };
                    if let Some(nid) = neighbor {
                        if visited.insert(nid) {
                            next.push(nid);
                        }
                    }
                }
            }
            for &nid in &next {
                if let Some(r) = active_by_id.get(&nid) {
                    all_recs.insert(nid, r.clone());
                } else if let Some((r, _)) = get_by_id_git(commit, nid, &mut stats)? {
                    all_recs.insert(nid, r);
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
    }

    // Filter by plane, sensitivity (fail-closed), Predicate, and time.
    let mut ids: BTreeSet<u32> = BTreeSet::new();
    for (&id, r) in &all_recs {
        if r.plane != target_plane {
            continue;
        }
        let meta = r.metadata()?;
        if let Some(max_s) = max_sensitivity {
            if !sensitivity_permitted(meta, max_s) {
                continue;
            }
        }
        if !filter.matches(meta) {
            continue;
        }
        if let Some(t) = time {
            if r.time_id != t {
                continue;
            }
        }
        ids.insert(id);
    }

    let mut next_after = None;
    let now = match request {
        Request::All if ids.len() > crate::store::MAX_PAGE => {
            return Err("result limit exceeded, use paginated query".into());
        }
        Request::All => None,
        Request::Due(clock) => Some(clock),
        Request::Page { limit, after } => {
            if let Some(cursor) = after {
                if rev != commit || !ids.contains(&cursor) {
                    return Err("continuation requires a full commit ID and matching node".into());
                }
                ids.retain(|id| *id > cursor);
            }
            if ids.len() > limit {
                ids = ids.into_iter().take(limit).collect();
                next_after = ids.last().copied();
            }
            None
        }
    };

    let mut nodes = Vec::new();
    for id in ids {
        let r = &all_recs[&id];
        let meta = r.metadata()?;
        let attention = r.attention.unwrap_or_default();
        let reason = if let Some(clock) = now {
            let state = meta.get(Field::MaintenanceState);
            if state == Some(MaintenanceState::Stale.into())
                || state == Some(MaintenanceState::Superseded.into())
            {
                continue;
            }
            match attention {
                Attention::Dormant => Some("dormant_label_match"),
                Attention::Deferred(due) if due <= clock => Some("due_label_match"),
                _ => continue,
            }
        } else {
            None
        };
        let metadata: BTreeMap<_, _> = Field::ALL
            .into_iter()
            .filter_map(|f| meta.get(f).map(|v| (f.name(), v.logical())))
            .collect();
        let labels: BTreeMap<u32, &str> = r
            .labels
            .iter()
            .filter_map(|l| dicts.labels.get(l).map(|s| (*l, s.as_str())))
            .collect();
        let node_edges: Vec<Edge> = glacier_load_edges_for_node(commit, id, &mut stats)?
            .into_iter()
            .filter(|e| e.active && e.src == id)
            .map(|e| Edge {
                kind: e.kind,
                target: e.dst,
                reason: None,
                asserted_by: (!e.asserted_by.is_empty()).then_some(e.asserted_by),
                evidence_ref: (!e.evidence_ref.is_empty()).then_some(e.evidence_ref),
                source_revision: (!e.source_revision.is_empty()).then_some(e.source_revision),
            })
            .collect();
        nodes.push(json!({
            "attention": attention,
            "resurface_reason": reason,
            "id": id,
            "direct": direct_ids.contains(&id),
            "payload": r.payload,
            "bytes": 16 + r.payload.len(),
            "metadata": metadata,
            "descriptor": meta.bits(),
            "presence": meta.presence(),
            "plane": r.plane,
            "labels": labels,
            "edges": node_edges,
            "provenance": r.provenance,
            "source_id": r.source_id,
            "source": dicts.sources.get(&r.source_id),
            "time_id": r.time_id,
            "time": dicts.times.get(&r.time_id),
            "bitemporal": r.bitemporal,
            "attachments": r.attachments,
            "aux_blob_oid": r.aux_blob_oid,
            "aux_sha256": r.aux_sha256
        }));
        if now.is_some() && nodes.len() == 10 {
            break;
        }
    }
    let mut result = json!({
        "version": VERSION,
        "storage_format": SCALE_FORMAT_V2,
        "commit": commit,
        "label_id": label_id,
        "nodes": nodes,
        "io_stats": stats
    });
    if matches!(request, Request::Page { .. }) {
        result["next_after"] = json!(next_after);
    }
    Ok(result)
}

fn collect_by_label_git(
    commit: &str,
    lid: u32,
    active_by_id: &BTreeMap<u32, ScaleRecord>,
    out: &mut BTreeMap<u32, ScaleRecord>,
    stats: &mut IoStats,
) -> Result<()> {
    let key = lid.to_le_bytes();
    let bucket = routing_bucket(NS_LABEL, &key);
    let rtg_rel = format!("routing/terms/{bucket:02x}.rtg");
    if let Some(rtg_raw) = read_git_blob_opt(commit, &rtg_rel, stats) {
        stats.routing_shards_opened += 1;
        let archives = routing_shard_binary_search(&rtg_raw, NS_LABEL, &key)?;
        for (aid, _) in archives {
            let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
            if let Some(led_raw) = read_git_blob_opt(commit, &led_rel, stats) {
                stats.ledgers_opened += 1;
                let slots = ledger_lookup_label_slots(&led_raw, lid)?;
                let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
                for s in slots {
                    let su = s as usize;
                    by_block
                        .entry(su / BLOCK_SIZE)
                        .or_default()
                        .push(su % BLOCK_SIZE);
                }
                for (bidx, offs) in by_block {
                    let recs = read_mba_block_git(commit, aid, bidx, stats)?;
                    for off in offs {
                        if let Some(r) = recs.get(off) {
                            if !active_by_id.contains_key(&r.id) {
                                out.insert(r.id, r.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    for r in active_by_id.values() {
        if r.labels.contains(&lid) {
            out.insert(r.id, r.clone());
        }
    }
    Ok(())
}

fn collect_by_words_git(
    commit: &str,
    terms: &[String],
    active_by_id: &BTreeMap<u32, ScaleRecord>,
    out: &mut BTreeMap<u32, ScaleRecord>,
    stats: &mut IoStats,
) -> Result<()> {
    let mut cand_archives: Option<BTreeSet<u32>> = None;
    for w in terms {
        let bucket = routing_bucket(NS_WORD, w.as_bytes());
        let rtg_rel = format!("routing/terms/{bucket:02x}.rtg");
        let set: BTreeSet<u32> = if let Some(rtg_raw) = read_git_blob_opt(commit, &rtg_rel, stats)
        {
            stats.routing_shards_opened += 1;
            routing_shard_binary_search(&rtg_raw, NS_WORD, w.as_bytes())?
                .into_iter()
                .map(|(aid, _)| aid)
                .collect()
        } else {
            BTreeSet::new()
        };
        cand_archives = Some(match cand_archives {
            None => set,
            Some(prev) => prev.intersection(&set).copied().collect(),
        });
        if cand_archives.as_ref().is_some_and(BTreeSet::is_empty) {
            break;
        }
    }
    for aid in cand_archives.unwrap_or_default() {
        let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
        let Some(led_raw) = read_git_blob_opt(commit, &led_rel, stats) else {
            continue;
        };
        stats.ledgers_opened += 1;
        let mut slot_set: Option<BTreeSet<u16>> = None;
        for w in terms {
            let s: BTreeSet<u16> = ledger_lookup_word_slots(&led_raw, w.as_bytes())?
                .into_iter()
                .collect();
            slot_set = Some(match slot_set {
                None => s,
                Some(prev) => prev.intersection(&s).copied().collect(),
            });
            if slot_set.as_ref().is_some_and(BTreeSet::is_empty) {
                break;
            }
        }
        let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for s in slot_set.unwrap_or_default() {
            let su = s as usize;
            by_block
                .entry(su / BLOCK_SIZE)
                .or_default()
                .push(su % BLOCK_SIZE);
        }
        for (bidx, offs) in by_block {
            let recs = read_mba_block_git(commit, aid, bidx, stats)?;
            for off in offs {
                if let Some(r) = recs.get(off) {
                    if !active_by_id.contains_key(&r.id) {
                        out.insert(r.id, r.clone());
                    }
                }
            }
        }
    }
    for r in active_by_id.values() {
        let rwords: HashSet<String> = normalize_words(&r.payload).into_iter().collect();
        if terms.iter().all(|w| rwords.contains(w)) {
            out.insert(r.id, r.clone());
        }
    }
    Ok(())
}

/// Transparent Glacier `memoria rank` using paged term routing + selective block inflation.
pub fn glacier_rank(commit: &str, req: &crate::retrieval::RankRequest) -> Result<Value> {
    let mut stats = IoStats::default();
    let predicate = req
        .filter
        .as_ref()
        .map(crate::schema::parse_predicate_json)
        .transpose()
        .map_err(|e| e.to_string())?;
    let use_semantic = req.mode != crate::retrieval::SemanticMode::Lexical;
    let dicts = load_dictionaries(commit, &mut stats);

    // Resolve denied source IDs and required label IDs BEFORE routing/scoring so denied sources
    // never leak into hits, candidate counts, or DF/IDF statistics (#194).
    let denied_source_ids: HashSet<u32> = dicts
        .sources
        .iter()
        .filter(|(_, name)| crate::retrieval::source_is_denied(Some(name.as_str()), &req.denied_sources))
        .map(|(&id, _)| id)
        .collect();
    let required_label_ids: HashSet<u32> = req
        .labels
        .iter()
        .filter_map(|raw| {
            let low = raw.trim().to_ascii_lowercase();
            if low.is_empty() {
                return None;
            }
            dicts
                .labels
                .iter()
                .find(|(_, name)| name.trim().to_ascii_lowercase() == low)
                .map(|(&id, _)| id)
                .or_else(|| {
                    dicts
                        .aliases
                        .iter()
                        .find(|(alias, _)| alias.trim().to_ascii_lowercase() == low)
                        .map(|(_, &id)| id)
                })
        })
        .collect();
    let has_label_filter = !req.labels.is_empty();
    if has_label_filter && required_label_ids.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "memoria.scale.v1",
            "revision": commit,
            "query": req.query,
            "mode": req.mode,
            "time_from": req.time_from,
            "time_to": req.time_to,
            "labels": req.labels,
            "total_candidates": 0,
            "no_credible_match": true,
            "hits": [],
            "io_stats": stats
        }));
    }

    let dir = load_id_dir_git(commit, &mut stats)?;
    let total_sealed: u64 = dir.iter().map(|e| e.count as u64).sum();
    let active = load_active_git(commit, &mut stats)?;
    let total_docs = (total_sealed + active.len() as u64).max(1) as f64;

    let (q_terms, q_syns, content_query_str) = query_terms_and_synonyms(&req.query, use_semantic);
    let raw_words: Vec<String> = normalize_words(&req.query);
    let mut search_words: Vec<(String, f64)> = Vec::new();
    let mut seen_w: HashSet<String> = HashSet::new();
    for w in raw_words {
        if seen_w.insert(w.clone()) {
            search_words.push((w, 1.0));
        }
    }
    for qt in &q_terms {
        if seen_w.insert(qt.clone()) {
            search_words.push((qt.clone(), 0.9));
        }
    }
    if use_semantic {
        for syn in &q_syns {
            if seen_w.insert(syn.clone()) {
                search_words.push((syn.clone(), 0.65));
            }
        }
    }

    // Score candidate archives using ONLY touched routing shards!
    let mut archive_scores: HashMap<u32, f64> = HashMap::new();
    let mut routing_cache: HashMap<usize, Vec<u8>> = HashMap::new();
    for (w, weight) in &search_words {
        let b = routing_bucket(NS_WORD, w.as_bytes());
        if !routing_cache.contains_key(&b) {
            let rel = format!("routing/terms/{b:02x}.rtg");
            if let Some(raw) = read_git_blob_opt(commit, &rel, &mut stats) {
                stats.routing_shards_opened += 1;
                routing_cache.insert(b, raw);
            }
        }
        if let Some(raw) = routing_cache.get(&b) {
            if let Ok(postings) = routing_shard_binary_search(raw, NS_WORD, w.as_bytes()) {
                let df: f64 = postings.iter().map(|(_, c)| *c as f64).sum();
                let idf = ((total_docs - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
                for (aid, cnt) in postings {
                    *archive_scores.entry(aid).or_insert(0.0) +=
                        weight * idf * (1.0 + (cnt as f64).ln());
                }
            }
        }
    }

    if has_label_filter && search_words.is_empty() {
        for &lid in &required_label_ids {
            let key = lid.to_le_bytes();
            let b = routing_bucket(NS_LABEL, &key);
            if !routing_cache.contains_key(&b) {
                let rel = format!("routing/terms/{b:02x}.rtg");
                if let Some(raw) = read_git_blob_opt(commit, &rel, &mut stats) {
                    stats.routing_shards_opened += 1;
                    routing_cache.insert(b, raw);
                }
            }
            if let Some(raw) = routing_cache.get(&b) {
                if let Ok(postings) = routing_shard_binary_search(raw, NS_LABEL, &key) {
                    for (aid, cnt) in postings {
                        *archive_scores.entry(aid).or_insert(0.0) += 1.0 + (cnt as f64).ln();
                    }
                }
            }
        }
    }

    let mut top_archives: Vec<(u32, f64)> = archive_scores.into_iter().collect();
    top_archives.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let max_archives = 16usize;
    top_archives.truncate(max_archives);
    stats.archives_skipped = dir.len().saturating_sub(top_archives.len());

    // Collect candidate records from active window + top matching archive blocks
    let mut cand_recs: Vec<ScaleRecord> = Vec::new();
    for r in active {
        if r.payload != "[REDACTED]" {
            cand_recs.push(r);
        }
    }
    for (aid, _) in top_archives {
        let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
        let Some(led_raw) = read_git_blob_opt(commit, &led_rel, &mut stats) else {
            continue;
        };
        stats.ledgers_opened += 1;
        let mut slot_hits: HashMap<u16, f64> = HashMap::new();
        for (w, weight) in &search_words {
            if let Ok(slots) = ledger_lookup_word_slots(&led_raw, w.as_bytes()) {
                for s in slots {
                    *slot_hits.entry(s).or_insert(0.0) += weight;
                }
            }
        }
        if has_label_filter {
            let mut label_slots: HashSet<u16> = HashSet::new();
            for &lid in &required_label_ids {
                if let Ok(slots) = ledger_lookup_label_slots(&led_raw, lid) {
                    label_slots.extend(slots);
                }
            }
            if search_words.is_empty() {
                for s in label_slots {
                    slot_hits.insert(s, 1.0);
                }
            } else {
                slot_hits.retain(|s, _| label_slots.contains(s));
            }
        }
        let mut best_slots: Vec<(u16, f64)> = slot_hits.into_iter().collect();
        best_slots.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let slot_cap = if denied_source_ids.is_empty() { 32 } else { 256 };
        best_slots.truncate(slot_cap);
        let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (s, _) in best_slots {
            let su = s as usize;
            by_block
                .entry(su / BLOCK_SIZE)
                .or_default()
                .push(su % BLOCK_SIZE);
        }
        for (bidx, offs) in by_block {
            if let Ok(recs) = read_mba_block_git(commit, aid, bidx, &mut stats) {
                for off in offs {
                    if let Some(r) = recs.get(off) {
                        if r.payload != "[REDACTED]" {
                            cand_recs.push(r.clone());
                        }
                    }
                }
            }
        }
    }

    // Filter out redacted, denied-source, plane-mismatched, withdrawn, label-mismatched,
    // time-mismatched, sensitivity-mismatched, and predicate-mismatched records BEFORE
    // computing document frequencies, IDF, or lexical/semantic scores (#194, #179).
    let target_plane = req.allowed_plane.unwrap_or(DatagramPlane::AdvisoryMemory);
    let mut permitted_recs: Vec<(ScaleRecord, crate::Metadata, HashSet<String>)> = Vec::new();
    let mut term_df: HashMap<String, usize> = HashMap::new();
    for r in cand_recs {
        if r.plane != target_plane {
            continue;
        }
        if matches!(
            r.bitemporal,
            Some(ref bt) if matches!(bt.status, crate::bitemporal::GuidanceStatus::Withdrawn { .. })
        ) {
            continue;
        }
        if r.payload == "[REDACTED]" || denied_source_ids.contains(&r.source_id) {
            continue;
        }
        if has_label_filter && !r.labels.iter().any(|lid| required_label_ids.contains(lid)) {
            continue;
        }
        if let Some(f) = req.time_from {
            if r.time_unix < f {
                continue;
            }
        }
        if let Some(t) = req.time_to {
            if r.time_unix > t {
                continue;
            }
        }
        let meta = r.metadata()?;
        if let Some(max_s) = req.max_sensitivity {
            if !sensitivity_permitted(meta, max_s) {
                continue;
            }
        }
        if let Some(ref pred) = predicate {
            if !pred.matches(meta) {
                continue;
            }
        }
        let rwords: HashSet<String> = normalize_words(&r.payload).into_iter().collect();
        for (w, _) in &search_words {
            if rwords.contains(w) {
                *term_df.entry(w.clone()).or_insert(0) += 1;
            }
        }
        permitted_recs.push((r, meta, rwords));
    }

    // Score strictly over the permitted set so denied sources cannot affect DF/IDF or scores.
    let permitted_n = permitted_recs.len().max(1) as f64;
    let use_permitted_idf = !req.denied_sources.is_empty();
    let (q_tri, q_tri_norm) = if use_semantic {
        packed_trigrams(&content_query_str)
    } else {
        (HashMap::new(), 0.0)
    };
    let mut tri_scratch: HashMap<u32, u32> = HashMap::with_capacity(256);
    let mut scored: Vec<(ScaleRecord, crate::Metadata, f64, f64, f64, Vec<String>)> = Vec::new();
    let mut max_lex = 0.0_f64;

    for (r, meta, rwords) in permitted_recs {
        let mut lex = 0.0_f64;
        let mut matched = Vec::new();
        for (w, weight) in &search_words {
            if rwords.contains(w) {
                let idf = if use_permitted_idf {
                    let df = *term_df.get(w).unwrap_or(&0) as f64;
                    ((permitted_n - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.01)
                } else {
                    1.0
                };
                lex += weight * idf;
                matched.push(w.clone());
            }
        }
        let sem = if use_semantic {
            packed_trigram_cosine(&q_tri, q_tri_norm, &[r.payload.as_str()], &mut tri_scratch)
        } else {
            0.0
        };
        if lex > 0.0
            || (use_semantic && sem >= 0.14)
            || (req.query.trim().is_empty() && (predicate.is_some() || has_label_filter))
        {
            if lex > max_lex {
                max_lex = lex;
            }
            scored.push((r, meta, 0.0, lex, sem, matched));
        }
    }

    for item in &mut scored {
        let ln = if max_lex > 0.0 {
            item.3 / max_lex
        } else if req.query.trim().is_empty() && (predicate.is_some() || has_label_filter) {
            1.0
        } else {
            0.0
        };
        let base = if use_semantic {
            (0.70 * ln + 0.30 * item.4).clamp(0.0, 1.0)
        } else {
            ln
        };
        let boost = crate::schema::contextual_ordinal_rank_boost(item.1);
        item.2 = (base * (1.0 + boost)).clamp(0.0, 1.0);
    }
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.id.cmp(&b.0.id)));
    let total_candidates = scored.len();
    let limit = req.limit.max(1);

    let hits: Vec<Value> = scored
        .into_iter()
        .take(limit)
        .map(|(r, meta, score, lex, sem, matched)| {
            let labels: Vec<&str> = r
                .labels
                .iter()
                .filter_map(|lid| dicts.labels.get(lid).map(String::as_str))
                .collect();
            let meta_map: BTreeMap<&'static str, Value> = crate::Field::ALL
                .iter()
                .map(|&f| match meta.get(f) {
                    Some(v) => (
                        crate::schema::field_name(f),
                        json!(crate::schema::wire_to_logical(f, v.code())),
                    ),
                    None => (crate::schema::field_name(f), json!("unknown")),
                })
                .collect();
            json!({
                "id": r.id,
                "score": (score * 10000.0).round() / 10000.0,
                "lexical_score": (lex * 10000.0).round() / 10000.0,
                "semantic_score": (sem * 10000.0).round() / 10000.0,
                "matched_terms": matched,
                "matched_via_graph": false,
                "graph_path": [r.id],
                "payload": r.payload,
                "source": dicts.sources.get(&r.source_id),
                "time_unix": r.time_unix,
                "plane": r.plane,
                "provenance": r.provenance,
                "aux_blob_oid": r.aux_blob_oid,
                "aux_sha256": r.aux_sha256,
                "labels": labels,
                "metadata": meta_map,
                "metadata_bits": r.metadata_bits,
                "metadata_present": r.metadata_present
            })
        })
        .collect();

    Ok(json!({
        "version": VERSION,
        "storage_format": SCALE_FORMAT_V2,
        "revision": commit,
        "query": req.query,
        "mode": req.mode,
        "vector_db_required": false,
        "total_candidates": total_candidates,
        "hits": hits,
        "io_stats": stats
    }))
}

/// CLI-accessible reverse-dependency reconsideration directly from pinned Git `.adj` shards
/// (0 `.mba` payload reads, advisory only, #102/#93).
pub fn glacier_reverse_deps(
    rev: &str,
    changed_note_id: u32,
    max_hops: u8,
    max_results: usize,
) -> Result<Value> {
    let commit = revision(rev)?;
    let mut stats = IoStats::default();
    let mut shard_cache: HashMap<usize, Vec<EdgeRecord>> = HashMap::new();
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    visited.insert(changed_note_id);
    let mut candidates: Vec<ReverseDepHit> = Vec::new();
    let mut partial_coverage = false;
    let hop_cap = max_hops.min(6);
    let mut frontier: Vec<(u32, Vec<u32>, Vec<String>)> =
        vec![(changed_note_id, vec![changed_note_id], Vec::new())];

    for depth in 1..=hop_cap {
        // Batch-fetch all uncached `.adj` shards for this hop in a single `git cat-file --batch`.
        let mut missing_buckets: Vec<usize> = Vec::new();
        let mut seen_missing: BTreeSet<usize> = BTreeSet::new();
        for (cur_dst, _, _) in &frontier {
            let b = adj_bucket(*cur_dst);
            if !shard_cache.contains_key(&b) && seen_missing.insert(b) {
                missing_buckets.push(b);
            }
        }
        if !missing_buckets.is_empty() {
            let rels: Vec<String> = missing_buckets
                .iter()
                .map(|b| format!("edges/{:02x}/{b:03x}.adj", b >> 8))
                .collect();
            let blobs = read_git_blobs_batch_opt(&commit, &rels, &mut stats)?;
            for (b, blob_opt) in missing_buckets.into_iter().zip(blobs) {
                let list = match blob_opt {
                    Some(raw) => {
                        stats.adjacency_shards_opened += 1;
                        decode_adj_shard(&raw)?
                    }
                    None => Vec::new(),
                };
                shard_cache.insert(b, list);
            }
        }

        let mut next = Vec::new();
        for (cur_dst, path, kinds) in frontier {
            let b = adj_bucket(cur_dst);
            if let Some(edges) = shard_cache.get(&b) {
                for e in edges {
                    if !e.active
                        || e.dst != cur_dst
                        || e.dependency_class() != DependencyClass::ExplicitDependency
                    {
                        continue;
                    }
                    if !visited.insert(e.src) {
                        continue;
                    }
                    if candidates.len() >= max_results {
                        partial_coverage = true;
                        continue;
                    }
                    let mut np = path.clone();
                    np.push(e.src);
                    let mut nk = kinds.clone();
                    nk.push(e.kind.clone());
                    candidates.push(ReverseDepHit {
                        decision_id: e.src,
                        dependency_path: np.clone(),
                        edge_kinds: nk.clone(),
                        depth,
                        asserted_by: e.asserted_by.clone(),
                        source_revision: e.source_revision.clone(),
                        evidence_ref: e.evidence_ref.clone(),
                    });
                    next.push((e.src, np, nk));
                }
            }
        }
        if next.is_empty() {
            break;
        }
        if depth == hop_cap {
            for (cur_dst, _, _) in &next {
                let b = adj_bucket(*cur_dst);
                if !shard_cache.contains_key(&b) {
                    let rel = format!("edges/{:02x}/{b:03x}.adj", b >> 8);
                    let list = match read_git_blob_opt(&commit, &rel, &mut stats) {
                        Some(raw) => {
                            stats.adjacency_shards_opened += 1;
                            decode_adj_shard(&raw)?
                        }
                        None => Vec::new(),
                    };
                    shard_cache.insert(b, list);
                }
                if let Some(edges) = shard_cache.get(&b) {
                    if edges.iter().any(|e| {
                        e.active
                            && e.dst == *cur_dst
                            && e.dependency_class() == DependencyClass::ExplicitDependency
                            && !visited.contains(&e.src)
                    }) {
                        partial_coverage = true;
                        break;
                    }
                }
            }
            break;
        }
        frontier = next;
    }

    candidates.sort_by_key(|c| (c.depth, c.decision_id));
    let report = ReverseDepReport {
        changed_note_id,
        candidates,
        partial_coverage,
        max_hops: hop_cap,
        max_results,
        auto_invalidated: false,
    };
    Ok(json!({
        "revision": commit,
        "storage_format": SCALE_FORMAT_V2,
        "report": report,
        "io_stats": stats
    }))
}

/// Trace a note across pinned Git revisions, transparently spanning BOTH historical v2 commits
/// and migrated Glacier commits (#100 + #92 backward compatibility!).
pub fn glacier_trace_history(note_id: u32, revs: &[&str]) -> Result<Value> {
    let mut occurrences: Vec<RevisionOccurrence> = Vec::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();
    let mut last_hash: Option<String> = None;

    for &rev in revs {
        let commit = revision(rev)?;
        let found: Option<(String, &'static str, u64, u32)> = if is_glacier_commit(&commit) {
            let mut stats = IoStats::default();
            get_by_id_git(&commit, note_id, &mut stats)?
                .map(|(r, tier)| (r.payload, tier, r.time_unix, r.source_id))
        } else {
            let snap = Snapshot::load(&commit)?;
            snap.records.get(&note_id).map(|dg| {
                let ts = snap
                    .graph
                    .times
                    .get(&dg.time)
                    .and_then(|s| parse_timestamp_str(s))
                    .unwrap_or(0);
                (dg.payload.clone(), "v2_flat", ts, dg.source)
            })
        };
        if let Some((payload, tier, time_unix, source_id)) = found {
            let hash = sha256_hex(payload.as_bytes());
            let reverted =
                last_hash.as_deref() != Some(hash.as_str()) && seen_hashes.contains(&hash);
            seen_hashes.insert(hash.clone());
            last_hash = Some(hash.clone());
            occurrences.push(RevisionOccurrence {
                revision: commit,
                note_id,
                content_sha256: hash,
                storage_tier: tier,
                time_unix,
                source_id,
                reverted_to_prior_bytes: reverted,
            });
        }
    }

    Ok(json!({
        "note_id": note_id,
        "occurrences": occurrences
    }))
}

/// O(1) incremental Glacier capture onto `refs/heads/memoria/<branch>` via `git fast-import`.
/// Enforces the 256-byte datagram payload limit, updates only active segment + touched edge shards
/// + auxiliary overflow blobs (and seals a 4,096-record archive on rollover), never rewriting
/// untouched sealed archives.
pub fn glacier_capture(base: &str, branch: &str, request: Capture) -> Result<Value> {
    glacier_capture_conditional(
        base,
        branch,
        request,
        crate::engine::WriteCondition::ExpectedBase(base.to_owned()),
    )
}

/// Conditional Glacier capture supporting `WriteCondition::ExpectedBase` and `ExpectedRef` CAS.
pub fn glacier_capture_conditional(
    base: &str,
    branch: &str,
    request: Capture,
    condition: crate::engine::WriteCondition,
) -> Result<Value> {
    let mut stats = IoStats::default();
    let mut active = load_active_git(base, &mut stats)?;
    let mut dicts = load_dictionaries(base, &mut stats);

    for (k, v) in request.sources {
        dicts.sources.entry(k).or_insert(v);
    }
    for (k, v) in request.times {
        dicts.times.entry(k).or_insert(v);
    }
    for (k, v) in request.labels {
        dicts.labels.entry(k).or_insert(v);
    }
    for (id, name) in request.rename_labels {
        if let Some(old) = dicts.labels.get_mut(&id) {
            let key = name.trim().to_ascii_lowercase();
            let old_key = old.trim().to_ascii_lowercase();
            if key != old_key {
                if dicts.aliases.get(&key) == Some(&id) {
                    dicts.aliases.remove(&key);
                }
                dicts.aliases.insert(old_key, id);
            }
            *old = name;
        }
    }

    // Validate and encode auxiliary overflow blobs (`note-data/aux/<id>.json`).
    let mut aux_blobs: BTreeMap<u32, (Vec<u8>, String, String, Option<String>)> = BTreeMap::new();
    for (id, aux) in &request.auxiliary {
        aux.verify_integrity(*id)?;
        let bytes = serde_json::to_vec(aux).map_err(|_| "auxiliary encoding")?;
        let blob_oid = oid(&["hash-object", "--stdin"], &bytes)?;
        let digest = aux
            .body_sha256
            .clone()
            .unwrap_or_else(|| sha256_hex(&bytes));
        aux_blobs.insert(*id, (bytes, blob_oid, digest, aux.external_id.clone()));
    }

    let mut touched_edges: BTreeMap<usize, Vec<EdgeRecord>> = BTreeMap::new();
    let mut bindings: Vec<crate::schema::AdmittedRecordBinding> =
        Vec::with_capacity(request.nodes.len());

    for n in &request.nodes {
        if n.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            return Err(format!(
                "datagram payload exceeds 256-byte contract (max {} payload bytes, got {})",
                MAX_DATAGRAM_PAYLOAD_BYTES,
                n.payload.len()
            ));
        }
        if n.id == 0 || n.context.provenance.trim().is_empty() {
            return Err("missing identity or provenance".into());
        }
        // Anti-resurrection check on existing active or sealed redacted records.
        if n.replaces && n.payload != "[REDACTED]" {
            let existing = active
                .iter()
                .find(|r| r.id == n.id)
                .cloned()
                .or_else(|| get_by_id_git(base, n.id, &mut stats).ok().flatten().map(|(r, _)| r));
            if let Some(old_rec) = existing {
                if let Ok(old_meta) = old_rec.metadata() {
                    let old_superseded = old_meta.get(Field::MaintenanceState)
                        == Some(MaintenanceState::Superseded.into());
                    let old_dismissed = old_rec.attention == Some(Attention::Dismissed);
                    if old_rec.payload == "[REDACTED]" && old_superseded && old_dismissed {
                        return Err(format!(
                            "cannot silently resurrect redacted node {}",
                            n.id
                        ));
                    }
                }
            }
        }
        let validated = crate::store::resolve_input_classification(n)?;
        let time_unix = dicts
            .times
            .get(&n.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        let mut attachments = request
            .attachments
            .get(&n.id)
            .cloned()
            .unwrap_or_default();
        let (aux_blob_oid, aux_sha256) = if let Some((_, blob_oid, digest, ext_id)) =
            aux_blobs.get(&n.id)
        {
            if request
                .auxiliary
                .get(&n.id)
                .is_some_and(|a| a.long_body.is_some())
            {
                let att = crate::store::Attachment {
                    kind: "long_body".into(),
                    content_ref: format!("note-data/aux/{}.json", n.id),
                    sha256: Some(digest.clone()),
                    label: ext_id.clone(),
                    asserted_by: None,
                    verified: true,
                };
                if !attachments.iter().any(|a| a.content_ref == att.content_ref) {
                    attachments.push(att);
                }
            }
            (Some(blob_oid.clone()), Some(digest.clone()))
        } else {
            (None, None)
        };
        if n.replaces && n.payload == "[REDACTED]" {
            attachments.clear();
        }
        let rec = ScaleRecord {
            id: n.id,
            time_unix,
            source_id: n.source,
            labels: n.context.labels.iter().copied().collect(),
            payload: n.payload.clone(),
            metadata_bits: validated.metadata.bits(),
            metadata_present: validated.metadata.presence(),
            plane: n.plane,
            time_id: n.time,
            provenance: n.context.provenance.clone(),
            attention: request.attention.get(&n.id).copied(),
            bitemporal: request.bitemporal.get(&n.id).cloned(),
            attachments,
            aux_blob_oid,
            aux_sha256,
        };
        bindings.push(crate::schema::AdmittedRecordBinding {
            id: n.id,
            metadata_bits: validated.metadata.bits(),
            metadata_present: validated.metadata.presence(),
            assessed_mask: validated.assessed_mask,
            form_sha256: validated.form_sha256,
            payload_sha256: crate::schema::payload_sha256_hex(n.payload.as_bytes()),
        });
        if let Some(pos) = active.iter().position(|r| r.id == n.id) {
            active[pos] = rec;
        } else {
            active.push(rec);
        }
        for e in &n.context.edges {
            let er = EdgeRecord {
                src: n.id,
                dst: e.target,
                kind: e.kind.clone(),
                version: 1,
                active: true,
                source_revision: e
                    .source_revision
                    .clone()
                    .unwrap_or_else(|| base.to_owned()),
                asserted_by: e
                    .asserted_by
                    .clone()
                    .unwrap_or_else(|| n.context.provenance.clone()),
                evidence_ref: e
                    .evidence_ref
                    .clone()
                    .unwrap_or_else(|| format!("note:{}", n.id)),
            };
            for b in [adj_bucket(er.src), adj_bucket(er.dst)] {
                touched_edges.entry(b).or_default().push(er.clone());
            }
        }
    }

    // Apply standalone attention / bitemporal / attachment / auxiliary updates to existing nodes
    // (pulling a shadow copy into active if the node lives in an immutable sealed archive).
    let captured_ids: BTreeSet<u32> = request.nodes.iter().map(|n| n.id).collect();
    let mut side_update_ids: BTreeSet<u32> = BTreeSet::new();
    side_update_ids.extend(request.attention.keys().copied());
    side_update_ids.extend(request.bitemporal.keys().copied());
    side_update_ids.extend(request.attachments.keys().copied());
    side_update_ids.extend(request.auxiliary.keys().copied());
    for uid in side_update_ids {
        if captured_ids.contains(&uid) {
            continue;
        }
        let mut rec = if let Some(pos) = active.iter().position(|r| r.id == uid) {
            active[pos].clone()
        } else if let Some((r, _)) = get_by_id_git(base, uid, &mut stats)? {
            r
        } else {
            return Err(format!("unknown update target node {uid}"));
        };
        if let Some(&att) = request.attention.get(&uid) {
            rec.attention = Some(att);
        }
        if let Some(bt) = request.bitemporal.get(&uid) {
            rec.bitemporal = Some(bt.clone());
        }
        if let Some(atts) = request.attachments.get(&uid) {
            rec.attachments.extend(atts.iter().cloned());
        }
        if let Some((_, blob_oid, digest, _)) = aux_blobs.get(&uid) {
            rec.aux_blob_oid = Some(blob_oid.clone());
            rec.aux_sha256 = Some(digest.clone());
        }
        if let Some(pos) = active.iter().position(|r| r.id == uid) {
            active[pos] = rec;
        } else {
            active.push(rec);
        }
    }

    // Prepare inline delta files for `git fast-import` on top of `base`
    let mut files_to_write: Vec<(String, Vec<u8>)> = Vec::new();
    let mut rolled_over = false;

    if active.len() >= ARCHIVE_CAPACITY {
        // Seal an immutable 4,096-record archive in a temp staging dir, then emit its `.mba`, `.led`,
        // updated `id_directory.bin`, and touched `.rtg` shards cleanly into `git fast-import`.
        let stage = unique_stage_dir("memoria-glacier-seal");
        let _ = std::fs::remove_dir_all(&stage);
        let store = ScaleStore::open(&stage)?;
        // Copy existing id_directory.bin into stage if present
        if let Some(raw_dir) = read_git_blob_opt(base, "routing/id_directory.bin", &mut stats) {
            std::fs::write(stage.join("routing/id_directory.bin"), raw_dir)
                .map_err(|e| e.to_string())?;
        }
        let dir = load_id_dir_git(base, &mut stats)?;
        let next_aid = dir.last().map(|e| e.archive_id + 1).unwrap_or(0);
        let (_, deltas) = store.seal_archive_collect_deltas(next_aid, &mut active, &mut stats)?;
        // Copy touched existing routing shards from Git before merging deltas
        for &b in deltas.keys() {
            let rel = format!("routing/terms/{b:02x}.rtg");
            if let Some(raw) = read_git_blob_opt(base, &rel, &mut stats) {
                std::fs::write(store.routing_shard_path(b), raw).map_err(|e| e.to_string())?;
            }
        }
        let touched_buckets: Vec<usize> = deltas.keys().copied().collect();
        store.apply_routing_deltas(deltas, &mut stats)?;

        let mba_rel = format!("archives/{:02x}/{next_aid:08}.mba", (next_aid >> 8) & 0xff);
        let led_rel = format!("archives/{:02x}/{next_aid:08}.led", (next_aid >> 8) & 0xff);
        files_to_write.push((
            mba_rel,
            std::fs::read(store.archive_mba_path(next_aid)).map_err(|e| e.to_string())?,
        ));
        files_to_write.push((
            led_rel,
            std::fs::read(store.archive_led_path(next_aid)).map_err(|e| e.to_string())?,
        ));
        files_to_write.push((
            "routing/id_directory.bin".into(),
            std::fs::read(stage.join("routing/id_directory.bin")).map_err(|e| e.to_string())?,
        ));
        for b in touched_buckets {
            let rel = format!("routing/terms/{b:02x}.rtg");
            files_to_write.push((
                rel,
                std::fs::read(store.routing_shard_path(b)).map_err(|e| e.to_string())?,
            ));
        }
        files_to_write.push(("active/segment.bin".into(), Vec::new()));
        let _ = std::fs::remove_dir_all(&stage);
        rolled_over = true;
    } else {
        let mut raw = Vec::with_capacity(active.len() * 128);
        for r in &active {
            encode_record(&mut raw, r);
        }
        files_to_write.push(("active/segment.bin".into(), raw));
    }

    for (id, (bytes, _, _, _)) in aux_blobs {
        files_to_write.push((format!("aux/{id}.json"), bytes));
    }

    let dict_bytes = serde_json::to_vec(&dicts).map_err(|_| "encode dicts")?;
    files_to_write.push(("meta/dictionaries.json".into(), dict_bytes));

    for (b, new_edges) in touched_edges {
        let rel = format!("edges/{:02x}/{b:03x}.adj", b >> 8);
        let mut existing = match read_git_blob_opt(base, &rel, &mut stats) {
            Some(raw) => decode_adj_shard(&raw)?,
            None => Vec::new(),
        };
        for er in new_edges {
            if let Some(pos) = existing
                .iter()
                .position(|e| e.src == er.src && e.dst == er.dst && e.kind == er.kind)
            {
                existing[pos] = er;
            } else {
                existing.push(er);
            }
        }
        files_to_write.push((rel, encode_adj_shard(&existing)));
    }

    let (commit, final_branch, receipt) = commit_glacier_files_conditional(
        base,
        branch,
        &files_to_write,
        "Capture Glacier datagrams",
        bindings,
        condition,
    )?;
    Ok(json!({
        "status": "pending",
        "storage_format": SCALE_FORMAT_V2,
        "commit": commit,
        "branch": final_branch,
        "base": base,
        "rolled_over": rolled_over,
        "admission_receipt": receipt
    }))
}

/// Native Glacier redaction (`lifecycle::redact_node`) with anti-resurrection semantics (#179).
/// Shadows any immutable sealed archive entry in `active/segment.bin` with `[REDACTED]`,
/// `MaintenanceState::Superseded`, and `Attention::Dismissed`.
pub fn glacier_redact_node(base: &str, node_id: u32, branch_slug: &str) -> Result<Value> {
    let commit = revision(base)?;
    if branch_slug.is_empty()
        || branch_slug.len() > 64
        || !branch_slug
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err("invalid pending branch".into());
    }
    let mut stats = IoStats::default();
    let Some((mut rec, _)) = get_by_id_git(&commit, node_id, &mut stats)? else {
        return Err(format!("unknown node {node_id}"));
    };
    let mut meta = rec.metadata()?;
    meta.set(MaintenanceState::Superseded);
    rec.set_metadata(meta);
    rec.payload = "[REDACTED]".to_owned();
    rec.attention = Some(Attention::Dismissed);
    rec.attachments.clear();
    rec.aux_blob_oid = None;
    rec.aux_sha256 = None;

    let mut active = load_active_git(&commit, &mut stats)?;
    if let Some(pos) = active.iter().position(|r| r.id == node_id) {
        active[pos] = rec;
    } else {
        active.push(rec);
    }
    let mut raw = Vec::with_capacity(active.len() * 128);
    for r in &active {
        encode_record(&mut raw, r);
    }
    let full_branch = format!("refs/heads/memoria/{branch_slug}");
    let (new_commit, final_branch, _) = commit_glacier_files_conditional(
        &commit,
        &full_branch,
        &[("active/segment.bin".into(), raw)],
        "Redact Glacier datagram",
        Vec::new(),
        crate::engine::WriteCondition::ExpectedBase(commit.clone()),
    )?;
    Ok(json!({
        "status": "pending",
        "storage_format": SCALE_FORMAT_V2,
        "commit": new_commit,
        "branch": final_branch,
        "base": commit,
        "redacted_node_id": node_id,
        "hard_delete_guidance": "Git preserves prior revisions. For irreversible erasure, export excluding restricted/redacted nodes (`memoria export HEAD json <out> 1`) into a fresh repository and destroy old clones, archives, backups, and remotes."
    }))
}

/// Reversible v2 -> Glacier (`memoria.scale.v2`) migration command (`memoria migrate-glacier`).
/// Reads canonical v2 `Snapshot::load(base)`, packs records into sealed 4,096-record archives +
/// bounded active window + `meta/dictionaries.json` + `.adj` edge shards + `aux/*.json`, and
/// commits onto `refs/heads/memoria/<branch>` (preserving complete v2 Git history!).
pub fn migrate_v2_to_glacier(base_rev: &str, branch_slug: &str) -> Result<Value> {
    let base = revision(base_rev)?;
    if is_glacier_commit(&base) {
        return Ok(json!({
            "status": "already_glacier",
            "storage_format": SCALE_FORMAT_V2,
            "base": base
        }));
    }
    let (files, count, edges_migrated) = migration_files(&base)?;
    let full_archives = count / ARCHIVE_CAPACITY;
    let full_branch = format!("refs/heads/memoria/{branch_slug}");
    let commit = commit_glacier_replace_note_data(
        &base,
        &full_branch,
        &files,
        "Migrate note-data to memoria.scale.v2 Glacier layout",
    )?;
    Ok(json!({
        "status": "migrated",
        "storage_format": SCALE_FORMAT_V2,
        "base": base,
        "commit": commit,
        "branch": full_branch,
        "records_migrated": count,
        "sealed_archives": full_archives,
        "active_records": count - full_archives * ARCHIVE_CAPACITY,
        "edges_migrated": edges_migrated,
        "reversible": true
    }))
}

// A migration deletes legacy paths, so it cannot use the append verifier.
// Rebuild from the accepted parent and compare every path, mode and blob.
pub fn verify_migration(base: &str, candidate: &str) -> Result<()> {
    if crate::admission::non_data_root_entries(base)?
        != crate::admission::non_data_root_entries(candidate)?
    {
        return Err("mixed migration".into());
    }
    let (files, _, _) = migration_files(base)?;
    let mut expected = BTreeMap::new();
    for (path, data) in files {
        expected.insert(
            format!("note-data/{path}"),
            oid(&["hash-object", "--stdin"], &data)?,
        );
    }
    let raw = git(&["ls-tree", "-rz", candidate, "--", "note-data"], &[])?;
    for entry in raw.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let (header, path) = std::str::from_utf8(entry)
            .map_err(|_| "invalid migration path")?
            .split_once('\t')
            .ok_or("invalid migration entry")?;
        let hash = header
            .strip_prefix("100644 blob ")
            .ok_or("invalid migration mode")?;
        if expected.remove(path).as_deref() != Some(hash) {
            return Err("unexpected migration data".into());
        }
    }
    if !expected.is_empty() {
        return Err("incomplete migration".into());
    }
    Ok(())
}

fn migration_files(base: &str) -> Result<(Vec<(String, Vec<u8>)>, usize, usize)> {
    let snap = Snapshot::load(&base)?;
    let stage = unique_stage_dir("memoria-migrate-glacier");
    let _ = std::fs::remove_dir_all(&stage);
    let store = ScaleStore::open(&stage)?;
    let mut stats = IoStats::default();

    let mut all_recs: Vec<ScaleRecord> = Vec::with_capacity(snap.records.len());
    let mut migrated_aux_files: Vec<(String, Vec<u8>)> = Vec::new();
    for (&id, dg) in &snap.records {
        let time_unix = snap
            .graph
            .times
            .get(&dg.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        let ctx = snap.graph.nodes.get(&id);
        let labels = ctx
            .map(|c| c.labels.iter().copied().collect())
            .unwrap_or_default();
        let provenance = ctx.map(|c| c.provenance.clone()).unwrap_or_default();
        let plane = snap.graph.planes.get(&id).copied().unwrap_or_default();
        let attention = snap.graph.attention.get(&id).copied();
        let bitemporal = snap.graph.bitemporal.get(&id).cloned();
        let attachments = snap.graph.attachments.get(&id).cloned().unwrap_or_default();

        // Preserve any >240B auxiliary overflow blob (`note-data/aux/<id>.json`) losslessly.
        let aux_rel = format!("aux/{id}.json");
        let (aux_blob_oid, aux_sha256) =
            if let Some(raw_aux) = read_git_blob_opt(base, &aux_rel, &mut stats) {
                let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(&raw_aux)
                    .map_err(|e| format!("corrupt auxiliary record {id} during migration: {e}"))?;
                aux.verify_integrity(id)?;
                let blob_oid = oid(&["hash-object", "--stdin"], &raw_aux)?;
                let digest = aux
                    .body_sha256
                    .clone()
                    .unwrap_or_else(|| sha256_hex(&raw_aux));
                migrated_aux_files.push((aux_rel, raw_aux));
                (Some(blob_oid), Some(digest))
            } else {
                (None, None)
            };

        all_recs.push(ScaleRecord {
            id,
            time_unix,
            source_id: dg.source,
            labels,
            payload: dg.payload.clone(),
            metadata_bits: dg.metadata.bits(),
            metadata_present: dg.metadata.presence(),
            plane,
            time_id: dg.time,
            provenance,
            attention,
            bitemporal,
            attachments,
            aux_blob_oid,
            aux_sha256,
        });
    }
    all_recs.sort_by_key(|r| r.id);

    let full_archives = all_recs.len() / ARCHIVE_CAPACITY;
    let mut all_deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
    for aid in 0..full_archives {
        let start = aid * ARCHIVE_CAPACITY;
        let end = start + ARCHIVE_CAPACITY;
        let mut batch = all_recs[start..end].to_vec();
        let (_, deltas) = store.seal_archive_collect_deltas(aid as u32, &mut batch, &mut stats)?;
        for (b, items) in deltas {
            all_deltas.entry(b).or_default().extend(items);
        }
    }
    if !all_deltas.is_empty() {
        store.apply_routing_deltas(all_deltas, &mut stats)?;
    }

    let mut active_raw = Vec::new();
    for r in &all_recs[full_archives * ARCHIVE_CAPACITY..] {
        encode_record(&mut active_raw, r);
    }
    std::fs::write(stage.join("active/segment.bin"), &active_raw).map_err(|e| e.to_string())?;

    // Migrate all directed edges into independent `.adj` shards
    let mut edges_migrated = 0usize;
    for (&src, ctx) in &snap.graph.nodes {
        for e in &ctx.edges {
            store.upsert_edge(EdgeRecord {
                src,
                dst: e.target,
                kind: e.kind.clone(),
                version: 1,
                active: true,
                source_revision: base.to_owned(),
                asserted_by: ctx.provenance.clone(),
                evidence_ref: format!("note:{src}"),
            })?;
            edges_migrated += 1;
        }
    }

    let dicts = GlacierDictionaries {
        sources: snap.graph.sources,
        times: snap.graph.times,
        labels: snap.graph.labels,
        aliases: snap.graph.aliases,
    };
    let dict_bytes = serde_json::to_vec(&dicts).map_err(|_| "encode dicts")?;
    std::fs::create_dir_all(stage.join("meta")).map_err(|e| e.to_string())?;
    std::fs::write(stage.join("meta/dictionaries.json"), &dict_bytes).map_err(|e| e.to_string())?;

    // Collect all generated files under `stage`
    let mut files = Vec::new();
    let mut stack = vec![stage.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|n| n.to_str()) != Some("archive.lock") {
                let rel = p
                    .strip_prefix(&stage)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((rel, std::fs::read(&p).map_err(|e| e.to_string())?));
            }
        }
    }
    files.extend(migrated_aux_files);
    let _ = std::fs::remove_dir_all(&stage);

    Ok((files, all_recs.len(), edges_migrated))
}

fn glacier_repo_lock() -> Result<crate::archive::ArchiveLock> {
    let raw = git(&["rev-parse", "--git-common-dir"], &[])?;
    let common = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-common-dir")?
        .trim();
    let p = PathBuf::from(common);
    let abs = if p.is_absolute() {
        p
    } else {
        crate::store::current_repo_root()?.join(p)
    };
    let dir = abs.join("memoria");
    crate::archive::ArchiveLock::acquire(&dir)
}

fn commit_glacier_files_conditional(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
    bindings: Vec<crate::schema::AdmittedRecordBinding>,
    condition: crate::engine::WriteCondition,
) -> Result<(String, String, Option<crate::schema::AdmissionReceipt>)> {
    let _lock = glacier_repo_lock()?;

    let tree = crate::store::prepare_tree(base, files, false)?;
    let receipt = (!bindings.is_empty())
        .then(|| crate::schema::AdmissionReceipt::new(base.to_owned(), tree.clone(), bindings));
    crate::admission::verify_tree_with_admission(base, &tree, receipt.as_ref())?;
    let (final_branch, expected) = match condition {
        crate::engine::WriteCondition::ExpectedRef {
            ref_name,
            expected_oid,
        } => (ref_name, expected_oid),
        crate::engine::WriteCondition::ExpectedBase(_) => {
            if let Ok(existing) = revision(branch) {
                if oid(
                    &["rev-parse", "--verify", &format!("{existing}^{{tree}}")],
                    &[],
                )? != tree
                {
                    return Err("pending branch contains a different capture".into());
                }
                crate::admission::verify_data_only(base, &existing)?;
                git(&["check-ref-format", branch], &[])?;
                let check = format!("verify HEAD {base}\nverify {branch} {existing}\n");
                git(&["update-ref", "--stdin"], check.as_bytes())?;
                return Ok((existing, branch.to_owned(), receipt));
            }
            (branch.to_owned(), None)
        }
    };
    let commit = crate::store::commit_prepared(base, &tree, msg)?;
    crate::store::publish_pending(base, &final_branch, &commit, expected.as_deref())?;
    Ok((commit, final_branch, receipt))
}

fn commit_glacier_replace_note_data(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
) -> Result<String> {
    let tree = crate::store::prepare_tree(base, files, true)?;
    verify_migration(base, &tree)?;
    let commit = crate::store::commit_prepared(base, &tree, msg)?;
    crate::store::publish_pending(base, branch, &commit, None)?;
    Ok(commit)
}

// ---------- Diverged 3-way Glacier Reconciliation (#92/#93) ----------

enum TreeUpdate {
    Inline(Vec<u8>),
    ExistingOid(String),
}

fn build_merged_glacier_tree(left_commit: &str, updates: &[(String, TreeUpdate)]) -> Result<String> {
    if updates.is_empty() {
        return oid(
            &["rev-parse", "--verify", &format!("{left_commit}^{{tree}}")],
            &[],
        );
    }
    let mut index_info = Vec::with_capacity(updates.len() * 80);
    for (rel, upd) in updates {
        let blob_oid = match upd {
            TreeUpdate::Inline(bytes) => oid(&["hash-object", "-w", "--stdin"], bytes)?,
            TreeUpdate::ExistingOid(s) => s.clone(),
        };
        let _ = write!(index_info, "100644 blob {blob_oid}\tnote-data/{rel}\0");
    }
    crate::store::indexed_tree(left_commit, &index_info, false)
}

fn diff_note_data_rel_oids(base: &str, commit: &str) -> Result<BTreeMap<String, String>> {
    let raw = git(
        &[
            "diff-tree",
            "--no-commit-id",
            "--no-renames",
            "--ignore-submodules=none",
            "-r",
            "--raw",
            "-z",
            base,
            commit,
        ],
        &[],
    )?;
    let mut out = BTreeMap::new();
    if raw.is_empty() {
        return Ok(out);
    }
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    if parts.len() % 2 != 0 {
        return Err("malformed diff-tree output during glacier reconcile".into());
    }
    for pair in parts.chunks_exact(2) {
        let meta = std::str::from_utf8(pair[0]).map_err(|_| "invalid diff metadata")?;
        let path = std::str::from_utf8(pair[1]).map_err(|_| "invalid diff path")?;
        if let Some(rest) = path.strip_prefix("note-data/") {
            let fields: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
            if fields.len() >= 5 && matches!(fields[4], "A" | "M") {
                out.insert(rest.to_owned(), fields[3].to_owned());
            }
        }
    }
    Ok(out)
}

fn encode_id_dir(entries: &[IdDirEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * ID_DIR_ROW);
    for e in entries {
        out.extend_from_slice(&e.archive_id.to_le_bytes());
        out.extend_from_slice(&e.min_id.to_le_bytes());
        out.extend_from_slice(&e.max_id.to_le_bytes());
        out.extend_from_slice(&e.count.to_le_bytes());
        out.extend_from_slice(&e.mba_sha256);
    }
    out
}

fn read_ledger_ids(raw: &[u8]) -> Result<Vec<u32>> {
    let (count, _) = ledger_header_and_ids(raw)?;
    let ids = &raw[56..56 + count * 4];
    let mut out = Vec::with_capacity(count);
    for chunk in ids.chunks_exact(4) {
        out.push(u32::from_le_bytes(chunk.try_into().unwrap()));
    }
    Ok(out)
}

/// Re-tag an archive's `archive_id` when two independent clones both rolled over the same numeric
/// archive ID, preserving all compressed `.mba` payload blocks byte-for-byte without decompression.
fn retag_archive_id(
    mba_orig: &[u8],
    led_orig: &[u8],
    new_aid: u32,
) -> Result<(Vec<u8>, Vec<u8>, [u8; 32])> {
    if mba_orig.len() < 20 || &mba_orig[0..8] != MBA_MAGIC {
        return Err("invalid mba header during glacier reconcile".into());
    }
    if led_orig.len() < 56 {
        return Err("invalid led header during glacier reconcile".into());
    }
    let mut mba = mba_orig.to_vec();
    mba[8..12].copy_from_slice(&new_aid.to_le_bytes());
    let new_sha = sha256_bytes32(&mba);
    let mut led = led_orig.to_vec();
    led[8..12].copy_from_slice(&new_aid.to_le_bytes());
    led[16..48].copy_from_slice(&new_sha);
    Ok((mba, led, new_sha))
}

fn merge_glacier_dict(
    base: &BTreeMap<u32, String>,
    left: &BTreeMap<u32, String>,
    right: &BTreeMap<u32, String>,
    kind: &str,
) -> Result<BTreeMap<u32, String>> {
    let mut out = left.clone();
    for (&id, r_val) in right {
        let b_val = base.get(&id);
        match out.get(&id) {
            None => {
                out.insert(id, r_val.clone());
            }
            Some(l_val) if l_val == r_val => {}
            Some(l_val) if b_val == Some(l_val) => {
                out.insert(id, r_val.clone());
            }
            Some(_) if b_val == Some(r_val) => {}
            Some(_) => {
                return Err(format!("conflict: merging {kind} dictionary entry {id}"));
            }
        }
    }
    Ok(out)
}

fn merge_glacier_aliases(
    base: &BTreeMap<String, u32>,
    left: &BTreeMap<String, u32>,
    right: &BTreeMap<String, u32>,
) -> Result<BTreeMap<String, u32>> {
    let mut out = left.clone();
    for (alias, &r_id) in right {
        match out.get(alias) {
            None => {
                out.insert(alias.clone(), r_id);
            }
            Some(&l_id) if l_id == r_id => {}
            Some(&l_id) if base.get(alias) == Some(&l_id) => {
                out.insert(alias.clone(), r_id);
            }
            Some(_) if base.get(alias) == Some(&r_id) => {}
            Some(_) => return Err(format!("conflict: merging alias '{alias}'")),
        }
    }
    Ok(out)
}

fn find_record_in_archive_list(
    commit: &str,
    entries: &[IdDirEntry],
    led_cache: &mut HashMap<u32, Vec<u8>>,
    id: u32,
    stats: &mut IoStats,
) -> Result<Option<ScaleRecord>> {
    for e in entries {
        if id < e.min_id || id > e.max_id {
            continue;
        }
        if !led_cache.contains_key(&e.archive_id) {
            let led_rel = format!(
                "archives/{:02x}/{:08}.led",
                (e.archive_id >> 8) & 0xff,
                e.archive_id
            );
            if let Some(raw) = read_git_blob_opt(commit, &led_rel, stats) {
                led_cache.insert(e.archive_id, raw);
            }
        }
        if let Some(led_bytes) = led_cache.get(&e.archive_id) {
            if let Some(slot) = ledger_find_id_slot(led_bytes, id)? {
                let recs = read_mba_block_git(commit, e.archive_id, slot / BLOCK_SIZE, stats)?;
                if let Some(r) = recs.into_iter().find(|r| r.id == id) {
                    return Ok(Some(r));
                }
            }
        }
    }
    Ok(None)
}

/// Semantic O(delta) 3-way reconciliation of two diverged Glacier (`memoria.scale.v1`) commits
/// sharing `base`. Preserves `left`'s non-data tree and all sealed `.mba` payloads immutably,
/// merges active notes, new sealed archives, dictionaries, routing shards, and `.adj` edge shards,
/// and fails closed on genuine ID/version/dictionary/edge/immutability conflicts.
pub fn reconcile_glacier_commits(
    base: &str,
    left: &str,
    right: &str,
) -> Result<String> {
    if git(&["merge-base", "--is-ancestor", base, left], &[]).is_err()
        || git(&["merge-base", "--is-ancestor", base, right], &[]).is_err()
    {
        return Err(
            "conflict: missing or invalid common ancestor for Glacier reconciliation".into(),
        );
    }
    let mut stats = IoStats::default();

    // 1. Load ID directories and verify immutability of all base sealed archives.
    let b_dir = load_id_dir_git(base, &mut stats)?;
    let l_dir = load_id_dir_git(left, &mut stats)?;
    let r_dir = load_id_dir_git(right, &mut stats)?;

    let l_by_aid: BTreeMap<u32, &IdDirEntry> = l_dir.iter().map(|e| (e.archive_id, e)).collect();
    let r_by_aid: BTreeMap<u32, &IdDirEntry> = r_dir.iter().map(|e| (e.archive_id, e)).collect();
    let b_aids: BTreeSet<u32> = b_dir.iter().map(|e| e.archive_id).collect();

    for be in &b_dir {
        if l_by_aid.get(&be.archive_id).copied() != Some(be) {
            return Err(format!(
                "conflict: immutable sealed archive {} was altered or removed on left",
                be.archive_id
            ));
        }
        if r_by_aid.get(&be.archive_id).copied() != Some(be) {
            return Err(format!(
                "conflict: immutable sealed archive {} was altered or removed on right",
                be.archive_id
            ));
        }
    }

    let l_new: Vec<IdDirEntry> = l_dir
        .iter()
        .filter(|e| !b_aids.contains(&e.archive_id))
        .cloned()
        .collect();
    let r_new: Vec<IdDirEntry> = r_dir
        .iter()
        .filter(|e| !b_aids.contains(&e.archive_id))
        .cloned()
        .collect();

    let mut updates: Vec<(String, TreeUpdate)> = Vec::new();
    let mut merged_dir: Vec<IdDirEntry> = l_dir.clone();
    let mut next_aid: u32 = merged_dir
        .iter()
        .map(|e| e.archive_id + 1)
        .max()
        .unwrap_or(0);
    let mut new_routing_deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
    let mut l_led_cache: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut r_led_cache: HashMap<u32, Vec<u8>> = HashMap::new();

    let b_active_map: BTreeMap<u32, ScaleRecord> = load_active_git(base, &mut stats)?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let mut cross_archive_shadows: BTreeMap<u32, ScaleRecord> = BTreeMap::new();

    // 2. Merge any new sealed archives added on `right` (preserving `left`'s archives immutably).
    if !r_new.is_empty() {
        let l_new_shas: HashSet<[u8; 32]> = l_new.iter().map(|e| e.mba_sha256).collect();
        let l_used_aids: BTreeSet<u32> = merged_dir.iter().map(|e| e.archive_id).collect();

        // Build exact ID set for `l_new` from ledgers (zero .mba reads unless an ID collides!).
        let mut l_new_ids: HashSet<u32> = HashSet::new();
        for le in &l_new {
            let led_rel = format!(
                "archives/{:02x}/{:08}.led",
                (le.archive_id >> 8) & 0xff,
                le.archive_id
            );
            let led_bytes = read_git_blob_opt(left, &led_rel, &mut stats)
                .ok_or_else(|| format!("missing left ledger {led_rel}"))?;
            for id in read_ledger_ids(&led_bytes)? {
                l_new_ids.insert(id);
            }
            l_led_cache.insert(le.archive_id, led_bytes);
        }

        let r_diff = diff_note_data_rel_oids(base, right)?;

        for re in &r_new {
            if l_new_shas.contains(&re.mba_sha256) {
                continue; // Identical archive already present on left.
            }
            let r_mba_rel = format!(
                "archives/{:02x}/{:08}.mba",
                (re.archive_id >> 8) & 0xff,
                re.archive_id
            );
            let r_led_rel = format!(
                "archives/{:02x}/{:08}.led",
                (re.archive_id >> 8) & 0xff,
                re.archive_id
            );
            let r_led_bytes = read_git_blob_opt(right, &r_led_rel, &mut stats)
                .ok_or_else(|| format!("missing right ledger {r_led_rel}"))?;

            // Verify no conflicting record IDs between `l_new` and `r_new`.
            let r_ids = read_ledger_ids(&r_led_bytes)?;
            for id in &r_ids {
                if l_new_ids.contains(id) {
                    let l_rec = find_record_in_archive_list(
                        left,
                        &l_new,
                        &mut l_led_cache,
                        *id,
                        &mut stats,
                    )?;
                    let r_rec = {
                        r_led_cache.insert(re.archive_id, r_led_bytes.clone());
                        find_record_in_archive_list(
                            right,
                            std::slice::from_ref(re),
                            &mut r_led_cache,
                            *id,
                            &mut stats,
                        )?
                    };
                    if l_rec != r_rec {
                        let b_rec = b_active_map.get(id);
                        if l_rec.as_ref() == b_rec {
                            if let Some(r) = r_rec {
                                cross_archive_shadows.insert(*id, r);
                            }
                        } else if r_rec.as_ref() == b_rec {
                            if let Some(l) = l_rec {
                                cross_archive_shadows.insert(*id, l);
                            }
                        } else {
                            return Err(format!(
                                "conflict: note {id} diverged across sealed archives"
                            ));
                        }
                    }
                }
            }

            let (final_aid, final_entry, final_led_bytes) = if !l_used_aids.contains(&re.archive_id)
                && !merged_dir.iter().any(|e| e.archive_id == re.archive_id)
            {
                // No archive_id collision: preserve right's .mba and .led blobs by OID!
                if let Some(mba_oid) = r_diff.get(&r_mba_rel) {
                    updates.push((r_mba_rel.clone(), TreeUpdate::ExistingOid(mba_oid.clone())));
                } else {
                    let mba_bytes = read_git_blob_opt(right, &r_mba_rel, &mut stats)
                        .ok_or_else(|| format!("missing right archive {r_mba_rel}"))?;
                    updates.push((r_mba_rel.clone(), TreeUpdate::Inline(mba_bytes)));
                }
                if let Some(led_oid) = r_diff.get(&r_led_rel) {
                    updates.push((r_led_rel.clone(), TreeUpdate::ExistingOid(led_oid.clone())));
                } else {
                    updates.push((r_led_rel.clone(), TreeUpdate::Inline(r_led_bytes.clone())));
                }
                (re.archive_id, re.clone(), r_led_bytes.clone())
            } else {
                // Both clones independently rolled over the same archive_id: keep left's archive
                // untouched and assign right's archive `next_aid` preserving compressed blocks.
                let assigned_aid = next_aid;
                next_aid += 1;
                let r_mba_bytes = read_git_blob_opt(right, &r_mba_rel, &mut stats)
                    .ok_or_else(|| format!("missing right archive {r_mba_rel}"))?;
                let (new_mba, new_led, new_sha) =
                    retag_archive_id(&r_mba_bytes, &r_led_bytes, assigned_aid)?;
                let new_mba_rel = format!(
                    "archives/{:02x}/{assigned_aid:08}.mba",
                    (assigned_aid >> 8) & 0xff
                );
                let new_led_rel = format!(
                    "archives/{:02x}/{assigned_aid:08}.led",
                    (assigned_aid >> 8) & 0xff
                );
                updates.push((new_mba_rel, TreeUpdate::Inline(new_mba)));
                updates.push((new_led_rel, TreeUpdate::Inline(new_led.clone())));
                let new_entry = IdDirEntry {
                    archive_id: assigned_aid,
                    min_id: re.min_id,
                    max_id: re.max_id,
                    count: re.count,
                    mba_sha256: new_sha,
                };
                (assigned_aid, new_entry, new_led)
            };

            // Extract term & label routing deltas from `.led` (zero `.mba` inflation!).
            let (w_counts, l_counts) = ledger_extract_term_counts(&final_led_bytes)?;
            for (w, cnt) in w_counts {
                let b = routing_bucket(NS_WORD, &w);
                new_routing_deltas
                    .entry(b)
                    .or_default()
                    .push((NS_WORD, w, final_aid, cnt));
            }
            for (lid, cnt) in l_counts {
                let kb = lid.to_le_bytes().to_vec();
                let b = routing_bucket(NS_LABEL, &kb);
                new_routing_deltas
                    .entry(b)
                    .or_default()
                    .push((NS_LABEL, kb, final_aid, cnt));
            }
            merged_dir.push(final_entry);
            r_led_cache.insert(re.archive_id, r_led_bytes);
        }
    }

    // 3. Three-way merge `active/segment.bin`, accounting for records sealed in `l_new`/`r_new`.
    let l_active_map: BTreeMap<u32, ScaleRecord> = load_active_git(left, &mut stats)?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    let r_active_map: BTreeMap<u32, ScaleRecord> = load_active_git(right, &mut stats)?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();

    let mut active_ids: BTreeSet<u32> = BTreeSet::new();
    active_ids.extend(b_active_map.keys().copied());
    active_ids.extend(l_active_map.keys().copied());
    active_ids.extend(r_active_map.keys().copied());

    let mut merged_active: Vec<ScaleRecord> = Vec::new();
    for (id, rec) in &cross_archive_shadows {
        if !active_ids.contains(id) {
            merged_active.push(rec.clone());
        }
    }
    for id in active_ids {
        let b_rec = b_active_map.get(&id);
        let (l_rec, l_in_new_arch) = match l_active_map.get(&id) {
            Some(r) => (Some(r.clone()), false),
            None => match find_record_in_archive_list(left, &l_new, &mut l_led_cache, id, &mut stats)? {
                Some(r) => (Some(r), true),
                None => (None, false),
            },
        };
        let (r_rec, r_in_new_arch) = match r_active_map.get(&id) {
            Some(r) => (Some(r.clone()), false),
            None => match find_record_in_archive_list(right, &r_new, &mut r_led_cache, id, &mut stats)? {
                Some(r) => (Some(r), true),
                None => (None, false),
            },
        };

        let chosen: Option<(ScaleRecord, bool)> = match (b_rec, l_rec, r_rec) {
            (_, Some(l), None) => Some((l, !l_in_new_arch)),
            (_, None, Some(r)) => Some((r, !r_in_new_arch)),
            (None, Some(l), Some(r)) => {
                if l == r {
                    Some((l, !l_in_new_arch && !r_in_new_arch))
                } else if (l.payload == "[REDACTED]") != (r.payload == "[REDACTED]") {
                    return Err(format!(
                        "conflict: cannot resurrect redacted node {id} from stale writer"
                    ));
                } else {
                    return Err(format!(
                        "conflict: note {id} added with different content on both sides"
                    ));
                }
            }
            (Some(b), Some(l), Some(r)) => {
                if l == r {
                    Some((l, !l_in_new_arch && !r_in_new_arch))
                } else if &l == b {
                    // Only right modified `id`: keep in active if not sealed on right, or if left
                    // sealed the stale `b` (active shadows immutable sealed archive).
                    Some((r, !r_in_new_arch || l_in_new_arch))
                } else if &r == b {
                    Some((l, !l_in_new_arch || r_in_new_arch))
                } else if (l.payload == "[REDACTED]") != (r.payload == "[REDACTED]") {
                    return Err(format!(
                        "conflict: cannot resurrect redacted node {id} from stale writer"
                    ));
                } else {
                    return Err(format!("conflict: contradictory edits to note {id}"));
                }
            }
            (Some(_), None, None) => {
                return Err(format!("conflict: note {id} missing from both sides"));
            }
            (None, None, None) => None,
        };

        if let Some((rec, keep_in_active)) = chosen {
            if rec.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
                return Err(format!(
                    "datagram payload exceeds 256-byte contract for note {}",
                    rec.id
                ));
            }
            if keep_in_active {
                merged_active.push(rec);
            }
        }
    }

    // If combining both writers' active segments crosses ARCHIVE_CAPACITY, seal overflow archives.
    let mut dir_changed = !r_new.is_empty();
    if merged_active.len() >= ARCHIVE_CAPACITY {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stage = std::env::temp_dir().join(format!(
            "memoria-reconcile-seal-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&stage);
        let store = ScaleStore::open(&stage)?;
        while merged_active.len() >= ARCHIVE_CAPACITY {
            let mut batch: Vec<ScaleRecord> = merged_active.drain(0..ARCHIVE_CAPACITY).collect();
            let aid = next_aid;
            next_aid += 1;
            let (entry, deltas) = store.seal_archive_collect_deltas(aid, &mut batch, &mut stats)?;
            let mba_rel = format!("archives/{:02x}/{aid:08}.mba", (aid >> 8) & 0xff);
            let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
            updates.push((
                mba_rel,
                TreeUpdate::Inline(
                    std::fs::read(store.archive_mba_path(aid)).map_err(|e| e.to_string())?,
                ),
            ));
            updates.push((
                led_rel,
                TreeUpdate::Inline(
                    std::fs::read(store.archive_led_path(aid)).map_err(|e| e.to_string())?,
                ),
            ));
            for (b, items) in deltas {
                new_routing_deltas.entry(b).or_default().extend(items);
            }
            merged_dir.push(entry);
            dir_changed = true;
        }
        let _ = std::fs::remove_dir_all(&stage);
    }

    // Emit updated active/segment.bin if it changed relative to left.
    let mut merged_active_raw = Vec::with_capacity(merged_active.len() * 128);
    for r in &merged_active {
        encode_record(&mut merged_active_raw, r);
    }
    let left_active_raw =
        read_git_blob_opt(left, "active/segment.bin", &mut stats).unwrap_or_default();
    if merged_active_raw != left_active_raw {
        updates.push((
            "active/segment.bin".into(),
            TreeUpdate::Inline(merged_active_raw),
        ));
    }

    // 4. Emit updated `routing/id_directory.bin` and incrementally merged `.rtg` shards if needed.
    if dir_changed {
        merged_dir.sort_by_key(|e| (e.max_id, e.min_id, e.archive_id));
        updates.push((
            "routing/id_directory.bin".into(),
            TreeUpdate::Inline(encode_id_dir(&merged_dir)),
        ));
    }
    for (bucket, items) in new_routing_deltas {
        let rel = format!("routing/terms/{bucket:02x}.rtg");
        let mut map = match read_git_blob_opt(left, &rel, &mut stats) {
            Some(raw) => decode_routing_shard(&raw)?,
            None => BTreeMap::new(),
        };
        for (ns, key, aid, df) in items {
            let list = map.entry((ns, key)).or_default();
            if !list.iter().any(|&(a, _)| a == aid) {
                list.push((aid, df));
                list.sort_by_key(|&(a, _)| a);
            }
        }
        updates.push((rel, TreeUpdate::Inline(encode_routing_shard(&map))));
    }

    // 5. Three-way merge `meta/dictionaries.json`.
    let b_dicts = load_dictionaries(base, &mut stats);
    let l_dicts = load_dictionaries(left, &mut stats);
    let r_dicts = load_dictionaries(right, &mut stats);
    let merged_dicts = GlacierDictionaries {
        sources: merge_glacier_dict(&b_dicts.sources, &l_dicts.sources, &r_dicts.sources, "sources")?,
        times: merge_glacier_dict(&b_dicts.times, &l_dicts.times, &r_dicts.times, "times")?,
        labels: merge_glacier_dict(&b_dicts.labels, &l_dicts.labels, &r_dicts.labels, "labels")?,
        aliases: merge_glacier_aliases(&b_dicts.aliases, &l_dicts.aliases, &r_dicts.aliases)?,
    };
    let merged_dict_bytes = serde_json::to_vec(&merged_dicts).map_err(|_| "encode dicts")?;
    let left_dict_bytes =
        read_git_blob_opt(left, "meta/dictionaries.json", &mut stats).unwrap_or_default();
    if merged_dict_bytes != left_dict_bytes {
        updates.push((
            "meta/dictionaries.json".into(),
            TreeUpdate::Inline(merged_dict_bytes),
        ));
    }

    // 6. O(delta) 3-way merge of touched `edges/**/*.adj` shards.
    let l_diff = diff_note_data_rel_oids(base, left)?;
    let r_diff = diff_note_data_rel_oids(base, right)?;
    for (rel, r_oid) in &r_diff {
        if !rel.starts_with("edges/") || !rel.ends_with(".adj") {
            continue;
        }
        if !l_diff.contains_key(rel) {
            // Only right touched this edge shard: adopt right's blob OID directly.
            updates.push((rel.clone(), TreeUpdate::ExistingOid(r_oid.clone())));
            continue;
        }
        // Both sides touched this edge shard: 3-way merge by (src, dst, kind).
        let load_edge_map = |commit: &str, stats: &mut IoStats| -> Result<BTreeMap<(u32, u32, String), EdgeRecord>> {
            let mut m = BTreeMap::new();
            if let Some(raw) = read_git_blob_opt(commit, rel, stats) {
                for e in decode_adj_shard(&raw)? {
                    m.insert((e.src, e.dst, e.kind.clone()), e);
                }
            }
            Ok(m)
        };
        let b_edges = load_edge_map(base, &mut stats)?;
        let l_edges = load_edge_map(left, &mut stats)?;
        let r_edges = load_edge_map(right, &mut stats)?;
        let mut keys: BTreeSet<(u32, u32, String)> = BTreeSet::new();
        keys.extend(b_edges.keys().cloned());
        keys.extend(l_edges.keys().cloned());
        keys.extend(r_edges.keys().cloned());

        let mut merged_edges: Vec<EdgeRecord> = Vec::with_capacity(keys.len());
        for k in keys {
            let b_e = b_edges.get(&k);
            let l_e = l_edges.get(&k);
            let r_e = r_edges.get(&k);
            match (b_e, l_e, r_e) {
                (_, Some(l), None) => merged_edges.push(l.clone()),
                (_, None, Some(r)) => merged_edges.push(r.clone()),
                (None, Some(l), Some(r)) => {
                    if l == r {
                        merged_edges.push(l.clone());
                    } else {
                        return Err(format!(
                            "conflict: edge ({} -> {}, {}) added differently on both sides",
                            k.0, k.1, k.2
                        ));
                    }
                }
                (Some(b), Some(l), Some(r)) => {
                    if l == r || r == b {
                        merged_edges.push(l.clone());
                    } else if l == b {
                        merged_edges.push(r.clone());
                    } else {
                        return Err(format!(
                            "conflict: contradictory edits to edge ({} -> {}, {})",
                            k.0, k.1, k.2
                        ));
                    }
                }
                (Some(_), None, None) | (None, None, None) => {}
            }
        }
        updates.push((rel.clone(), TreeUpdate::Inline(encode_adj_shard(&merged_edges))));
    }

    // 7. O(delta) 3-way merge of touched `aux/<id>.json` overflow blobs.
    for (rel, r_oid) in &r_diff {
        if crate::store::parse_aux_path(rel).is_none() {
            continue;
        }
        match l_diff.get(rel) {
            None => {
                updates.push((rel.clone(), TreeUpdate::ExistingOid(r_oid.clone())));
            }
            Some(l_oid) if l_oid == r_oid => {}
            Some(_) => {
                return Err(format!("conflict: contradictory edits to auxiliary blob '{rel}'"));
            }
        }
    }

    build_merged_glacier_tree(left, &updates)
}
