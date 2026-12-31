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
        ID_DIR_ROW, MAX_DATAGRAM_PAYLOAD_BYTES, MBA_MAGIC, NS_LABEL, NS_WORD,
    },
    store::{git, oid, revision, Attention, Capture, Context, Edge, Graph, Snapshot},
    Datagram, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, String>;

static GLACIER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_glacier_temp(prefix: &str) -> PathBuf {
    let seq = GLACIER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("{prefix}-{}-{seq}-{nanos}", std::process::id()))
}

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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_provenance: BTreeMap<u32, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bitemporal: BTreeMap<u32, crate::bitemporal::BitemporalRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attention: BTreeMap<u32, Attention>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub edge_reasons: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub time_ids: BTreeMap<u32, u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub redacted_ids: BTreeSet<u32>,
}

fn edge_reason_key(src: u32, dst: u32, kind: &str) -> String {
    format!("{src}:{dst}:{kind}")
}

fn resolve_time_id(
    rec: &ScaleRecord,
    dicts: &GlacierDictionaries,
    times: &mut BTreeMap<u32, String>,
) -> u32 {
    if let Some(&tid) = dicts.time_ids.get(&rec.id) {
        if times.contains_key(&tid) {
            return tid;
        }
    }
    if rec.time_unix == 0 {
        return 0;
    }
    for (&tid, label) in times.iter() {
        if parse_timestamp_str(label) == Some(rec.time_unix) {
            return tid;
        }
    }
    let next_tid = times.keys().next_back().copied().unwrap_or(0).saturating_add(1).max(1);
    times.insert(next_tid, rec.time_unix.to_string());
    next_tid
}

fn scale_records_to_snapshot(
    dicts: GlacierDictionaries,
    records_by_id: BTreeMap<u32, ScaleRecord>,
    edges_by_src: BTreeMap<u32, Vec<EdgeRecord>>,
) -> Result<Snapshot> {
    let mut graph = Graph {
        sources: dicts.sources.clone(),
        times: dicts.times.clone(),
        labels: dicts.labels.clone(),
        postings: BTreeMap::new(),
        nodes: BTreeMap::new(),
        attention: BTreeMap::new(),
        aliases: dicts.aliases.clone(),
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
    };
    let mut records = BTreeMap::new();
    let present_ids: BTreeSet<u32> = records_by_id.keys().copied().collect();

    for (id, rec) in records_by_id {
        let is_redacted = dicts.redacted_ids.contains(&id) || rec.payload == "[REDACTED]";
        if is_redacted {
            let mut meta = rec.metadata().unwrap_or_default();
            meta.set(MaintenanceState::Superseded);
            records.insert(
                id,
                Datagram {
                    metadata: meta,
                    source: 0,
                    time: 0,
                    payload: "[REDACTED]".to_owned(),
                },
            );
            graph.nodes.insert(
                id,
                Context {
                    provenance: "[REDACTED]".to_owned(),
                    labels: BTreeSet::new(),
                    edges: Vec::new(),
                },
            );
            graph.attention.insert(id, Attention::Dismissed);
            continue;
        }

        let time_id = resolve_time_id(&rec, &dicts, &mut graph.times);
        let source_id = if rec.source_id != 0 && !graph.sources.contains_key(&rec.source_id) {
            graph
                .sources
                .insert(rec.source_id, format!("source:{}", rec.source_id));
            rec.source_id
        } else {
            rec.source_id
        };
        let meta = rec.metadata()?;
        records.insert(
            id,
            Datagram {
                metadata: meta,
                source: source_id,
                time: time_id,
                payload: rec.payload,
            },
        );
        let labels: BTreeSet<u32> = rec
            .labels
            .into_iter()
            .filter(|lid| graph.labels.contains_key(lid))
            .collect();
        for &lid in &labels {
            graph.postings.entry(lid).or_default().insert(id);
        }
        let mut edges = Vec::new();
        let mut seen_edges: BTreeSet<(String, u32)> = BTreeSet::new();
        if let Some(raw_edges) = edges_by_src.get(&id) {
            for er in raw_edges {
                if !er.active
                    || !present_ids.contains(&er.dst)
                    || !seen_edges.insert((er.kind.clone(), er.dst))
                {
                    continue;
                }
                let reason = dicts
                    .edge_reasons
                    .get(&edge_reason_key(er.src, er.dst, &er.kind))
                    .cloned();
                let asserted_by = (!er.asserted_by.trim().is_empty()).then(|| er.asserted_by.clone());
                let default_ev = format!("note:{}", er.src);
                let evidence_ref = (!er.evidence_ref.trim().is_empty() && er.evidence_ref != default_ev)
                    .then(|| er.evidence_ref.clone());
                let source_revision =
                    (!er.source_revision.trim().is_empty()).then(|| er.source_revision.clone());
                edges.push(Edge {
                    kind: er.kind.clone(),
                    target: er.dst,
                    reason,
                    asserted_by,
                    evidence_ref,
                    source_revision,
                });
            }
        }
        let provenance = dicts
            .node_provenance
            .get(&id)
            .cloned()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| "glacier".to_owned());
        graph.nodes.insert(
            id,
            Context {
                provenance,
                labels,
                edges,
            },
        );
        if let Some(att) = dicts.attention.get(&id).copied() {
            graph.attention.insert(id, att);
        }
        if let Some(bt) = dicts.bitemporal.get(&id).cloned() {
            graph.bitemporal.insert(id, bt);
        }
    }

    Ok(Snapshot { graph, records })
}

/// Losslessly load a complete `Snapshot` from a Glacier (`memoria.scale.v1`) Git commit (#168).
/// Overlays active segment records and `redacted_ids` tombstones atop immutable sealed `.mba`
/// blocks without rewriting archives, restoring all 14D metadata, edges, Decapod receipts,
/// bitemporal envelopes, and attention state.
pub fn load_glacier_snapshot(commit: &str) -> Result<(Snapshot, IoStats)> {
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(commit, &mut stats);
    let dir = load_id_dir_git(commit, &mut stats)?;
    // Batch-read all sealed `.mba` archive files in a single `git cat-file --batch` call.
    let mba_rels: Vec<String> = dir
        .iter()
        .map(|e| {
            format!(
                "archives/{:02x}/{:08}.mba",
                (e.archive_id >> 8) & 0xff,
                e.archive_id
            )
        })
        .collect();
    let mba_blobs = read_git_blobs_batch_opt(commit, &mba_rels, &mut stats)?;
    // Batch-read all `note-data/edges/**/*.adj` shards in one `git cat-file --batch` call.
    let mut adj_rels = Vec::new();
    if let Ok(raw_tree) = git(&["ls-tree", "-rz", "--name-only", commit, "--", "note-data/edges"], &[]) {
        for entry in raw_tree.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            if let Ok(path) = std::str::from_utf8(entry) {
                if let Some(rel) = path.strip_prefix("note-data/") {
                    if rel.ends_with(".adj") {
                        adj_rels.push(rel.to_owned());
                    }
                }
            }
        }
    }
    let adj_blobs = read_git_blobs_batch_opt(commit, &adj_rels, &mut stats)?;
    let active = load_active_git(commit, &mut stats)?;
    decode_snapshot(dicts, &dir, mba_blobs, active, adj_blobs, stats)
}

/// Decode the same sealed segments, overlays and edges from a verified Git tree.
/// Missing or unreadable inputs cannot silently become an empty projection.
pub(crate) fn snapshot_from_blobs(mut blobs: BTreeMap<String, Vec<u8>>) -> Result<Snapshot> {
    let dicts = blobs
        .remove("meta/dictionaries.json")
        .map(|raw| serde_json::from_slice(&raw).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let dir = decode_id_directory(
        blobs
            .get("routing/id_directory.bin")
            .map_or(&[], Vec::as_slice),
    )?;
    let active = decode_records(blobs.get("active/segment.bin").map_or(&[], Vec::as_slice))?;
    let sealed = dir
        .iter()
        .map(|e| {
            blobs.remove(&format!(
                "archives/{:02x}/{:08}.mba",
                (e.archive_id >> 8) & 0xff,
                e.archive_id
            ))
        })
        .collect();
    let edges = blobs
        .into_iter()
        .filter(|(path, _)| path.starts_with("edges/") && path.ends_with(".adj"))
        .map(|(_, raw)| Some(raw))
        .collect();
    Ok(decode_snapshot(dicts, &dir, sealed, active, edges, IoStats::default())?.0)
}

fn decode_snapshot(
    dicts: GlacierDictionaries,
    dir: &[IdDirEntry],
    mba_blobs: Vec<Option<Vec<u8>>>,
    active: Vec<ScaleRecord>,
    adj_blobs: Vec<Option<Vec<u8>>>,
    mut stats: IoStats,
) -> Result<(Snapshot, IoStats)> {
    let mut records_by_id: BTreeMap<u32, ScaleRecord> = BTreeMap::new();

    for (entry, bytes) in dir.iter().zip(mba_blobs) {
        let bytes = bytes.ok_or("missing sealed Glacier archive")?;
        if sha256_bytes32(&bytes) != entry.mba_sha256 {
            return Err("Glacier archive digest mismatch".into());
        }
        if bytes.len() < 20 || &bytes[0..8] != MBA_MAGIC {
            return Err("invalid mba magic".into());
        }
        let block_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        for bidx in 0..block_count {
            let row = bytes
                .get(20 + bidx * BLOCK_DIR_ROW..20 + (bidx + 1) * BLOCK_DIR_ROW)
                .ok_or("truncated mba block directory")?;
            let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
            let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
            let comp = bytes.get(off..off + clen).ok_or("truncated mba block")?;
            let raw = gzip_decompress(comp)?;
            let recs = decode_records(&raw)?;
            stats.blocks_inflated += 1;
            stats.payloads_decoded += recs.len();
            for r in recs {
                records_by_id.insert(r.id, r);
            }
        }
    }

    // Overlay `active/segment.bin` atop sealed archive records (shadows updated/redacted nodes).
    for r in active {
        records_by_id.insert(r.id, r);
    }
    // Ensure every redaction tombstone is represented even if its archive was absent.
    for &rid in &dicts.redacted_ids {
        records_by_id.entry(rid).or_insert(ScaleRecord {
            id: rid,
            time_unix: 0,
            source_id: 0,
            labels: Vec::new(),
            payload: "[REDACTED]".to_owned(),
            metadata_bits: 0,
            metadata_present: 0,
        });
    }

    let mut edges_by_src: BTreeMap<u32, Vec<EdgeRecord>> = BTreeMap::new();
    for blob_opt in adj_blobs {
        let raw = blob_opt.ok_or("missing Glacier adjacency shard")?;
        stats.adjacency_shards_opened += 1;
        for er in decode_adj_shard(&raw)? {
            let list = edges_by_src.entry(er.src).or_default();
            if let Some(pos) = list
                .iter()
                .position(|x| x.src == er.src && x.dst == er.dst && x.kind == er.kind)
            {
                if er.version >= list[pos].version {
                    list[pos] = er;
                }
            } else {
                list.push(er);
            }
        }
    }

    let snap = scale_records_to_snapshot(dicts, records_by_id, edges_by_src)?;
    Ok((snap, stats))
}

/// Selectively load a bounded Glacier `Snapshot` for graph-backed PRISM (#138):
/// inflates ONLY archive blocks matching `query_words` (plus active window and 1-hop `.adj`
/// neighbors), returning `(partial_snapshot, io_stats, sealed_archive_node_ids)` with genuine
/// Glacier `bytes_read` and `blocks_inflated` accounting.
pub fn load_glacier_selective_snapshot(
    commit: &str,
    query_words: &[String],
    max_archive_reads: usize,
) -> Result<(Snapshot, IoStats, BTreeSet<u32>)> {
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(commit, &mut stats);
    let dir = load_id_dir_git(commit, &mut stats)?;
    let active = load_active_git(commit, &mut stats)?;

    let mut records_by_id: BTreeMap<u32, ScaleRecord> = BTreeMap::new();
    let mut active_ids: BTreeSet<u32> = BTreeSet::new();
    for r in active {
        active_ids.insert(r.id);
        records_by_id.insert(r.id, r);
    }

    let mut unique_words: Vec<String> = Vec::new();
    let mut seen_w: HashSet<String> = HashSet::new();
    for w in query_words {
        let low = w.trim().to_ascii_lowercase();
        if !low.is_empty() && seen_w.insert(low.clone()) {
            unique_words.push(low);
        }
    }

    // Score candidate archives via touched `.rtg` routing shards only.
    let mut archive_scores: HashMap<u32, f64> = HashMap::new();
    let mut routing_cache: HashMap<usize, Vec<u8>> = HashMap::new();
    for w in &unique_words {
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
                for (aid, cnt) in postings {
                    *archive_scores.entry(aid).or_insert(0.0) += 1.0 + (cnt as f64).ln();
                }
            }
        }
    }

    let mut top_archives: Vec<(u32, f64)> = archive_scores.into_iter().collect();
    top_archives.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_archives.truncate(16);
    stats.archives_skipped = dir.len().saturating_sub(top_archives.len());

    let mut archived_node_ids: BTreeSet<u32> = BTreeSet::new();
    let read_budget = max_archive_reads.max(1);
    let mut archive_items_loaded = 0usize;

    for (aid, _) in top_archives {
        if archive_items_loaded >= read_budget {
            break;
        }
        let led_rel = format!("archives/{:02x}/{aid:08}.led", (aid >> 8) & 0xff);
        let Some(led_raw) = read_git_blob_opt(commit, &led_rel, &mut stats) else {
            continue;
        };
        stats.ledgers_opened += 1;
        let mut slot_hits: HashMap<u16, usize> = HashMap::new();
        for w in &unique_words {
            if let Ok(slots) = ledger_lookup_word_slots(&led_raw, w.as_bytes()) {
                for s in slots {
                    *slot_hits.entry(s).or_insert(0) += 1;
                }
            }
        }
        let mut best_slots: Vec<(u16, usize)> = slot_hits.into_iter().collect();
        best_slots.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let remaining = read_budget.saturating_sub(archive_items_loaded);
        best_slots.truncate(remaining);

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
                        if !active_ids.contains(&r.id) && !records_by_id.contains_key(&r.id) {
                            archived_node_ids.insert(r.id);
                            records_by_id.insert(r.id, r.clone());
                            archive_items_loaded += 1;
                        }
                    }
                }
            }
        }
    }

    // Batch-read `.adj` shards for loaded candidate IDs and pull 1-hop sealed neighbors (e.g., supersession/dispute targets).
    let mut adj_buckets: BTreeSet<usize> = records_by_id.keys().map(|&id| adj_bucket(id)).collect();
    let adj_rels: Vec<String> = adj_buckets
        .iter()
        .map(|&b| format!("edges/{:02x}/{b:03x}.adj", b >> 8))
        .collect();
    let mut edges_by_src: BTreeMap<u32, Vec<EdgeRecord>> = BTreeMap::new();
    let mut neighbor_ids: BTreeSet<u32> = BTreeSet::new();
    for blob_opt in read_git_blobs_batch_opt(commit, &adj_rels, &mut stats)? {
        let Some(raw) = blob_opt else { continue };
        stats.adjacency_shards_opened += 1;
        for er in decode_adj_shard(&raw)? {
            if !er.active {
                continue;
            }
            if records_by_id.contains_key(&er.src) || records_by_id.contains_key(&er.dst) {
                if !records_by_id.contains_key(&er.src) {
                    neighbor_ids.insert(er.src);
                }
                if !records_by_id.contains_key(&er.dst) {
                    neighbor_ids.insert(er.dst);
                }
                let list = edges_by_src.entry(er.src).or_default();
                if let Some(pos) = list
                    .iter()
                    .position(|x| x.src == er.src && x.dst == er.dst && x.kind == er.kind)
                {
                    if er.version >= list[pos].version {
                        list[pos] = er;
                    }
                } else {
                    list.push(er);
                }
            }
        }
    }

    // Fetch missing 1-hop neighbors (bounded by remaining archive budget + 16 safety headroom for graph edges).
    let mut extra_loaded = 0usize;
    let mut new_adj_buckets: BTreeSet<usize> = BTreeSet::new();
    for nid in neighbor_ids {
        if extra_loaded >= 16 {
            break;
        }
        if let Ok(Some((rec, tier))) = get_by_id_git(commit, nid, &mut stats) {
            if tier == "sealed_archive" {
                archived_node_ids.insert(nid);
            }
            let b = adj_bucket(nid);
            if adj_buckets.insert(b) {
                new_adj_buckets.insert(b);
            }
            records_by_id.insert(nid, rec);
            extra_loaded += 1;
        }
    }
    if !new_adj_buckets.is_empty() {
        let extra_rels: Vec<String> = new_adj_buckets
            .iter()
            .map(|&b| format!("edges/{:02x}/{b:03x}.adj", b >> 8))
            .collect();
        for blob_opt in read_git_blobs_batch_opt(commit, &extra_rels, &mut stats)? {
            let Some(raw) = blob_opt else { continue };
            stats.adjacency_shards_opened += 1;
            for er in decode_adj_shard(&raw)? {
                if !er.active {
                    continue;
                }
                if records_by_id.contains_key(&er.src) && records_by_id.contains_key(&er.dst) {
                    let list = edges_by_src.entry(er.src).or_default();
                    if !list
                        .iter()
                        .any(|x| x.src == er.src && x.dst == er.dst && x.kind == er.kind)
                    {
                        list.push(er);
                    }
                }
            }
        }
    }

    let snap = scale_records_to_snapshot(dicts, records_by_id, edges_by_src)?;
    Ok((snap, stats, archived_node_ids))
}

/// Returns true iff `commit` uses the Glacier (`memoria.scale.v1`) canonical layout under `note-data/`.
pub fn is_glacier_commit(commit: &str) -> bool {
    git(
        &[
            "ls-tree",
            "--name-only",
            commit,
            "note-data/active/segment.bin",
            "note-data/routing/id_directory.bin",
        ],
        &[],
    )
    .map(|b| !b.is_empty())
    .unwrap_or(false)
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
    decode_id_directory(&bytes)
}

fn decode_id_directory(bytes: &[u8]) -> Result<Vec<IdDirEntry>> {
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
        "storage_format": "memoria.scale.v1",
        "commit": commit,
        "nodes": total_nodes,
        "sealed_archives": dir.len(),
        "active_nodes": active.len(),
        "labels": dicts.labels.len(),
        "empty": total_nodes == 0,
        "io_stats": stats
    }))
}

/// Format-aware exact-ID lookup (`memoria get REV ID`) supporting `v2_flat`,
/// `memoria.scale.v1`, and `memoria.scale.v2` Glacier revisions while failing closed
/// on unknown/corrupt formats or tampered archive/preservation artifacts (#219, #92, #179, #167).
pub fn get_node_by_id(rev: &str, id: u32) -> Result<Value> {
    let commit = revision(rev)?;
    if is_glacier_commit(&commit) {
        return glacier_get_by_id(&commit, id);
    }
    if is_glacier_v2_commit(&commit) {
        return get_node_by_id_v2(&commit, crate::RecordId::from_u32(id));
    }

    let mut stats = IoStats::default();
    let graph_bytes = read_git_blob_opt(&commit, "graph", &mut stats);
    let node_path = id.to_string();
    let node_bytes = read_git_blob_opt(&commit, &node_path, &mut stats);

    let Some(graph_raw) = graph_bytes else {
        if node_bytes.is_some() {
            return Err("CORRUPT_STORE: v2_flat datagram present without note-data/graph".into());
        }
        if let Ok(entries) = git(&["ls-tree", "--name-only", &format!("{commit}:note-data")], &[]) {
            let text = String::from_utf8_lossy(&entries);
            let names: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !names.is_empty() {
                return Err(format!(
                    "UNKNOWN_STORAGE_FORMAT: note-data tree at {commit} is neither v2_flat nor Glacier"
                ));
            }
        }
        return Ok(json!({
            "version": VERSION,
            "storage_format": "v2_flat",
            "commit": commit,
            "found": false,
            "id": id
        }));
    };

    let graph: Graph =
        serde_json::from_slice(&graph_raw).map_err(|_| "CORRUPT_STORE: invalid v2_flat note-data/graph JSON")?;
    let Some(raw) = node_bytes else {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "v2_flat",
            "commit": commit,
            "found": false,
            "id": id
        }));
    };

    let rec = Datagram::decode(&raw, &graph)
        .map_err(|e| format!("CORRUPT_DATAGRAM: invalid v2_flat datagram {id}: {e:?}"))?;
    if rec.payload == "[REDACTED]" {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "v2_flat",
            "commit": commit,
            "found": true,
            "redacted": true,
            "storage_tier": "redacted_tombstone",
            "node": {
                "id": id,
                "payload": "[REDACTED]",
                "source_id": 0,
                "source": Value::Null,
                "time_id": 0,
                "time": Value::Null,
                "labels": [],
                "provenance": "[REDACTED]",
                "edges": [],
                "metadata": {},
                "metadata_bits": 0,
                "metadata_present": 0
            }
        }));
    }

    let ctx = graph.nodes.get(&id);
    let labels: Vec<&str> = ctx
        .map(|c| {
            c.labels
                .iter()
                .filter_map(|lid| graph.labels.get(lid).map(String::as_str))
                .collect()
        })
        .unwrap_or_default();
    let provenance = ctx.map(|c| c.provenance.as_str()).unwrap_or("");
    let edges = ctx.map(|c| c.edges.clone()).unwrap_or_default();
    let meta_map: BTreeMap<&'static str, Value> = crate::Field::ALL
        .iter()
        .map(|&f| match rec.metadata.get(f) {
            Some(v) => (
                crate::schema::field_name(f),
                json!(crate::schema::wire_to_logical(f, v.code())),
            ),
            None => (crate::schema::field_name(f), json!("unknown")),
        })
        .collect();

    Ok(json!({
        "version": VERSION,
        "storage_format": "v2_flat",
        "commit": commit,
        "found": true,
        "redacted": false,
        "storage_tier": "v2_flat",
        "node": {
            "id": id,
            "payload": rec.payload,
            "source_id": rec.source,
            "source": graph.sources.get(&rec.source),
            "time_id": rec.time,
            "time": graph.times.get(&rec.time),
            "labels": labels,
            "provenance": provenance,
            "edges": edges,
            "metadata": meta_map,
            "metadata_bits": rec.metadata.bits(),
            "metadata_present": rec.metadata.presence()
        }
    }))
}

/// Exact-ID Glacier lookup (`memoria get REV ID`) inflating at most 1 block (0 on sparse miss).
pub fn glacier_get_by_id(rev: &str, id: u32) -> Result<Value> {
    let commit = revision(rev)?;
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(&commit, &mut stats);
    if dicts.redacted_ids.contains(&id) {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "memoria.scale.v1",
            "commit": commit,
            "found": true,
            "redacted": true,
            "storage_tier": "redacted_tombstone",
            "node": {
                "id": id,
                "payload": "[REDACTED]",
                "source_id": 0,
                "source": Value::Null,
                "time_unix": 0,
                "labels": [],
                "metadata": {},
                "metadata_bits": 0,
                "metadata_present": 0
            },
            "io_stats": stats
        }));
    }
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
                "storage_format": "memoria.scale.v1",
                "commit": commit,
                "found": true,
                "storage_tier": tier,
                "node": {
                    "id": rec.id,
                    "payload": rec.payload,
                    "source_id": rec.source_id,
                    "source": dicts.sources.get(&rec.source_id),
                    "time_unix": rec.time_unix,
                    "labels": labels,
                    "metadata": meta_map,
                    "metadata_bits": rec.metadata_bits,
                    "metadata_present": rec.metadata_present
                },
                "io_stats": stats
            }))
        }
        None => Ok(json!({
            "version": VERSION,
            "storage_format": "memoria.scale.v1",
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
                "labels": labels
            })
        })
        .collect();

    Ok(json!({
        "version": VERSION,
        "storage_format": "memoria.scale.v1",
        "commit": commit,
        "label_id": lid,
        "nodes": nodes,
        "io_stats": stats
    }))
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

    // Collect candidate records from active window + top matching archive blocks.
    // Active segment records shadow immutable sealed archive copies (e.g., redactions/updates).
    let is_withdrawn = |id: u32| -> bool {
        matches!(
            dicts.bitemporal.get(&id).map(|b| &b.status),
            Some(crate::bitemporal::GuidanceStatus::Withdrawn { .. })
        )
    };
    let has_withdrawn = dicts
        .bitemporal
        .values()
        .any(|b| matches!(b.status, crate::bitemporal::GuidanceStatus::Withdrawn { .. }));
    let mut seen_cand_ids: HashSet<u32> = HashSet::new();
    let mut cand_recs: Vec<ScaleRecord> = Vec::new();
    for r in active {
        seen_cand_ids.insert(r.id);
        if r.payload != "[REDACTED]"
            && !dicts.redacted_ids.contains(&r.id)
            && !is_withdrawn(r.id)
        {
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
        let slot_cap = if denied_source_ids.is_empty() && !has_withdrawn {
            32
        } else {
            256
        };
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
                        if seen_cand_ids.insert(r.id)
                            && r.payload != "[REDACTED]"
                            && !dicts.redacted_ids.contains(&r.id)
                            && !is_withdrawn(r.id)
                        {
                            cand_recs.push(r.clone());
                        }
                    }
                }
            }
        }
    }

    // Filter out redacted, denied-source, label-mismatched, time-mismatched, and predicate-mismatched
    // records BEFORE computing document frequencies, IDF, or lexical/semantic scores (#194).
    let mut permitted_recs: Vec<(ScaleRecord, crate::Metadata, HashSet<String>)> = Vec::new();
    let mut term_df: HashMap<String, usize> = HashMap::new();
    for r in cand_recs {
        if r.payload == "[REDACTED]"
            || dicts.redacted_ids.contains(&r.id)
            || is_withdrawn(r.id)
            || denied_source_ids.contains(&r.source_id)
        {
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
                "labels": labels,
                "metadata": meta_map,
                "metadata_bits": r.metadata_bits,
                "metadata_present": r.metadata_present
            })
        })
        .collect();

    Ok(json!({
        "version": VERSION,
        "storage_format": "memoria.scale.v1",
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
        "storage_format": "memoria.scale.v1",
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
/// Enforces the 256-byte datagram payload limit, batches all base blob reads (`active/segment.bin`,
/// `meta/dictionaries.json`, and touched `.adj` shards) into a single `git cat-file --batch`
/// call (#60), updates only active segment + touched shards (and seals a 4,096-record archive on
/// rollover), and never rewrites untouched sealed archives.
pub fn glacier_capture(base: &str, branch: &str, request: Capture) -> Result<Value> {
    let mut stats = IoStats::default();

    // Pre-collect all base blobs needed for this capture so we read them in ONE batch subprocess (#60).
    let mut pre_adj_buckets: BTreeSet<usize> = BTreeSet::new();
    for n in &request.nodes {
        if n.payload == "[REDACTED]" {
            pre_adj_buckets.insert(adj_bucket(n.id));
        }
        for e in &n.context.edges {
            pre_adj_buckets.insert(adj_bucket(n.id));
            pre_adj_buckets.insert(adj_bucket(e.target));
        }
    }
    let mut batch_rels: Vec<String> = Vec::with_capacity(2 + pre_adj_buckets.len());
    batch_rels.push("active/segment.bin".to_owned());
    batch_rels.push("meta/dictionaries.json".to_owned());
    let ordered_adj_buckets: Vec<usize> = pre_adj_buckets.iter().copied().collect();
    for &b in &ordered_adj_buckets {
        batch_rels.push(format!("edges/{:02x}/{b:03x}.adj", b >> 8));
    }
    let batch_blobs = read_git_blobs_batch_opt(base, &batch_rels, &mut stats)?;
    let mut active = match batch_blobs[0].as_deref() {
        Some(raw) if !raw.is_empty() => decode_records(raw)?,
        _ => Vec::new(),
    };
    let mut dicts: GlacierDictionaries = match batch_blobs[1].as_deref() {
        Some(raw) => serde_json::from_slice(raw).unwrap_or_default(),
        None => GlacierDictionaries::default(),
    };
    let mut preloaded_adj: BTreeMap<usize, Option<Vec<u8>>> = BTreeMap::new();
    for (idx, &b) in ordered_adj_buckets.iter().enumerate() {
        preloaded_adj.insert(b, batch_blobs[2 + idx].clone());
    }
    let mut dicts_dirty = batch_blobs[1].is_none();

    for (k, v) in request.sources {
        if let std::collections::btree_map::Entry::Vacant(e) = dicts.sources.entry(k) {
            e.insert(v);
            dicts_dirty = true;
        }
    }
    for (k, v) in request.times {
        if let std::collections::btree_map::Entry::Vacant(e) = dicts.times.entry(k) {
            e.insert(v);
            dicts_dirty = true;
        }
    }
    for (k, v) in request.labels {
        if let std::collections::btree_map::Entry::Vacant(e) = dicts.labels.entry(k) {
            e.insert(v);
            dicts_dirty = true;
        }
    }
    for (id, att) in request.attention {
        if dicts.attention.get(&id) != Some(&att) {
            dicts.attention.insert(id, att);
            dicts_dirty = true;
        }
    }
    for (id, bt) in request.bitemporal {
        dicts.bitemporal.insert(id, bt);
        dicts_dirty = true;
    }

    let mut touched_edges: BTreeMap<usize, Vec<EdgeRecord>> = BTreeMap::new();
    for n in &request.nodes {
        if n.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            return Err(format!(
                "datagram payload exceeds 256-byte contract (max {} payload bytes, got {})",
                MAX_DATAGRAM_PAYLOAD_BYTES,
                n.payload.len()
            ));
        }
        if n.payload != "[REDACTED]" && dicts.redacted_ids.contains(&n.id) {
            return Err(format!("cannot silently resurrect redacted node {}", n.id));
        }
        let validated = crate::store::resolve_input_classification(n)?;
        let time_unix = dicts
            .times
            .get(&n.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        let is_redact = n.payload == "[REDACTED]";
        if is_redact {
            dicts.redacted_ids.insert(n.id);
            dicts.node_provenance.insert(n.id, "[REDACTED]".to_owned());
            dicts.attention.insert(n.id, Attention::Dismissed);
            dicts.time_ids.remove(&n.id);
            dicts_dirty = true;
            // Deactivate any existing outgoing edges from this redacted node in its `.adj` shard + target shards.
            let sb = adj_bucket(n.id);
            let existing_raw = preloaded_adj
                .get(&sb)
                .and_then(|o| o.as_deref())
                .map(|b| b.to_vec())
                .or_else(|| {
                    let srel = format!("edges/{:02x}/{sb:03x}.adj", sb >> 8);
                    read_git_blob_opt(base, &srel, &mut stats)
                });
            if let Some(raw) = existing_raw {
                if let Ok(existing_edges) = decode_adj_shard(&raw) {
                    for mut er in existing_edges {
                        if er.src == n.id && er.active {
                            er.active = false;
                            er.version = er.version.saturating_add(1);
                            for b in [adj_bucket(er.src), adj_bucket(er.dst)] {
                                touched_edges.entry(b).or_default().push(er.clone());
                            }
                        }
                    }
                }
            }
        } else {
            if !n.context.provenance.trim().is_empty()
                && dicts.node_provenance.get(&n.id).map(String::as_str)
                    != Some(n.context.provenance.as_str())
            {
                dicts
                    .node_provenance
                    .insert(n.id, n.context.provenance.clone());
                dicts_dirty = true;
            }
            if n.time != 0 && dicts.time_ids.get(&n.id) != Some(&n.time) {
                dicts.time_ids.insert(n.id, n.time);
                dicts_dirty = true;
            }
        }
        let rec = ScaleRecord {
            id: n.id,
            time_unix: if is_redact { 0 } else { time_unix },
            source_id: if is_redact { 0 } else { n.source },
            labels: if is_redact {
                Vec::new()
            } else {
                n.context.labels.iter().copied().collect()
            },
            payload: n.payload.clone(),
            metadata_bits: validated.metadata.bits(),
            metadata_present: validated.metadata.presence(),
        };
        if let Some(pos) = active.iter().position(|r| r.id == n.id) {
            active[pos] = rec;
        } else {
            active.push(rec);
        }
        for e in &n.context.edges {
            if let Some(reason) = &e.reason {
                if !reason.trim().is_empty() {
                    let key = edge_reason_key(n.id, e.target, &e.kind);
                    if dicts.edge_reasons.get(&key) != Some(reason) {
                        dicts.edge_reasons.insert(key, reason.clone());
                        dicts_dirty = true;
                    }
                }
            }
            let er = EdgeRecord {
                src: n.id,
                dst: e.target,
                kind: e.kind.clone(),
                version: 1,
                active: true,
                source_revision: e.source_revision.clone().unwrap_or_else(|| base.to_owned()),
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

    // Prepare inline delta files for `git fast-import` on top of `base`
    let mut files_to_write: Vec<(String, Vec<u8>)> = Vec::new();
    let mut rolled_over = false;

    if active.len() >= ARCHIVE_CAPACITY {
        // Seal an immutable 4,096-record archive in a temp staging dir, then emit its `.mba`, `.led`,
        // updated `id_directory.bin`, and touched `.rtg` shards cleanly into `git fast-import`.
        let stage = unique_glacier_temp("memoria-glacier-seal");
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
        // Batch-read touched existing routing shards from Git before merging deltas
        let touched_buckets: Vec<usize> = deltas.keys().copied().collect();
        let rtg_rels: Vec<String> = touched_buckets
            .iter()
            .map(|&b| format!("routing/terms/{b:02x}.rtg"))
            .collect();
        let rtg_blobs = read_git_blobs_batch_opt(base, &rtg_rels, &mut stats)?;
        for (&b, raw_opt) in touched_buckets.iter().zip(rtg_blobs.into_iter()) {
            if let Some(raw) = raw_opt {
                std::fs::write(store.routing_shard_path(b), raw).map_err(|e| e.to_string())?;
            }
        }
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

    if dicts_dirty {
        let dict_bytes = serde_json::to_vec(&dicts).map_err(|_| "encode dicts")?;
        files_to_write.push(("meta/dictionaries.json".into(), dict_bytes));
    }

    // Batch-read any newly discovered edge buckets not in preloaded_adj (e.g., redaction targets).
    let missing_adj: Vec<usize> = touched_edges
        .keys()
        .copied()
        .filter(|b| !preloaded_adj.contains_key(b))
        .collect();
    if !missing_adj.is_empty() {
        let rels: Vec<String> = missing_adj
            .iter()
            .map(|&b| format!("edges/{:02x}/{b:03x}.adj", b >> 8))
            .collect();
        let blobs = read_git_blobs_batch_opt(base, &rels, &mut stats)?;
        for (b, blob) in missing_adj.into_iter().zip(blobs.into_iter()) {
            preloaded_adj.insert(b, blob);
        }
    }

    for (b, new_edges) in touched_edges {
        let rel = format!("edges/{:02x}/{b:03x}.adj", b >> 8);
        let mut existing = match preloaded_adj.get(&b).and_then(|o| o.as_deref()) {
            Some(raw) => decode_adj_shard(raw)?,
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

    let commit = commit_glacier_files(base, branch, &files_to_write, "Capture Glacier datagrams")?;
    Ok(json!({
        "status": "pending",
        "storage_format": "memoria.scale.v1",
        "commit": commit,
        "branch": branch,
        "base": base,
        "rolled_over": rolled_over
    }))
}

/// Reversible v2 -> Glacier (`memoria.scale.v1`) migration command (`memoria migrate-glacier`).
/// Reads canonical v2 `Snapshot::load(base)`, packs records into sealed 4,096-record archives +
/// bounded active window + `meta/dictionaries.json` + `.adj` edge shards, and commits onto
/// `refs/heads/memoria/<branch>` (removing legacy v2 flat `note-data/<id>` & `note-data/graph`
/// only in the new commit while preserving complete v2 Git history!).
pub fn migrate_v2_to_glacier(base_rev: &str, branch_slug: &str) -> Result<Value> {
    let base = revision(base_rev)?;
    if is_glacier_commit(&base) {
        return Ok(json!({
            "status": "already_glacier",
            "storage_format": "memoria.scale.v1",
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
        "Migrate note-data to memoria.scale.v1 Glacier layout",
    )?;
    Ok(json!({
        "status": "migrated",
        "storage_format": "memoria.scale.v1",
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
    let stage = unique_glacier_temp("memoria-migrate-glacier");
    let _ = std::fs::remove_dir_all(&stage);
    let store = ScaleStore::open(&stage)?;
    let mut stats = IoStats::default();

    let mut all_recs: Vec<ScaleRecord> = Vec::with_capacity(snap.records.len());
    for (&id, dg) in &snap.records {
        let time_unix = snap
            .graph
            .times
            .get(&dg.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        let labels = snap
            .graph
            .nodes
            .get(&id)
            .map(|c| c.labels.iter().copied().collect())
            .unwrap_or_default();
        all_recs.push(ScaleRecord {
            id,
            time_unix,
            source_id: dg.source,
            labels,
            payload: dg.payload.clone(),
            metadata_bits: dg.metadata.bits(),
            metadata_present: dg.metadata.presence(),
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

    // Migrate all directed edges into independent `.adj` shards, preserving Decapod receipts & edge metadata.
    let mut edges_migrated = 0usize;
    let mut edge_reasons: BTreeMap<String, String> = BTreeMap::new();
    let mut node_provenance: BTreeMap<u32, String> = BTreeMap::new();
    let mut time_ids: BTreeMap<u32, u32> = BTreeMap::new();
    let mut redacted_ids: BTreeSet<u32> = BTreeSet::new();

    for (&id, dg) in &snap.records {
        if dg.payload == "[REDACTED]" {
            redacted_ids.insert(id);
        }
        if dg.time != 0 {
            time_ids.insert(id, dg.time);
        }
    }
    for (&src, ctx) in &snap.graph.nodes {
        if !ctx.provenance.trim().is_empty() && ctx.provenance != "fixture" {
            node_provenance.insert(src, ctx.provenance.clone());
        }
        for e in &ctx.edges {
            if let Some(reason) = &e.reason {
                if !reason.trim().is_empty() {
                    edge_reasons.insert(edge_reason_key(src, e.target, &e.kind), reason.clone());
                }
            }
            store.upsert_edge(EdgeRecord {
                src,
                dst: e.target,
                kind: e.kind.clone(),
                version: 1,
                active: true,
                source_revision: e.source_revision.clone().unwrap_or_else(|| base.to_owned()),
                asserted_by: e
                    .asserted_by
                    .clone()
                    .unwrap_or_else(|| ctx.provenance.clone()),
                evidence_ref: e
                    .evidence_ref
                    .clone()
                    .unwrap_or_else(|| format!("note:{src}")),
            })?;
            edges_migrated += 1;
        }
    }

    let dicts = GlacierDictionaries {
        sources: snap.graph.sources,
        times: snap.graph.times,
        labels: snap.graph.labels,
        aliases: snap.graph.aliases,
        node_provenance,
        bitemporal: snap.graph.bitemporal,
        attention: snap.graph.attention,
        edge_reasons,
        time_ids,
        redacted_ids,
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
    let _ = std::fs::remove_dir_all(&stage);

    Ok((files, all_recs.len(), edges_migrated))
}

fn glacier_repo_lock() -> Result<crate::archive::ArchiveLock> {
    let dir = crate::archive::memoria_derived_dir()?;
    crate::archive::ArchiveLock::acquire(&dir)
}

fn commit_glacier_files(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
) -> Result<String> {
    let _lock = glacier_repo_lock()?;

    let tree = crate::store::prepare_tree(base, files, false)?;
    crate::admission::verify_tree(base, &tree)?;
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
        return Ok(existing);
    }
    let commit = crate::store::commit_prepared(base, &tree, msg)?;
    crate::store::publish_pending(base, branch, &commit, None)?;
    Ok(commit)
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
    let mut merged_redacted = l_dicts.redacted_ids.clone();
    merged_redacted.extend(r_dicts.redacted_ids.iter().copied());
    let mut merged_provenance = l_dicts.node_provenance.clone();
    for (k, v) in &r_dicts.node_provenance {
        if b_dicts.node_provenance.get(k) != Some(v) || !merged_provenance.contains_key(k) {
            merged_provenance.insert(*k, v.clone());
        }
    }
    // Reject stale offline edits against an authorized withdrawal symmetrically in both merge orders (#244).
    let bt_is_withdrawn = |dicts: &GlacierDictionaries, id: u32| -> bool {
        matches!(
            dicts.bitemporal.get(&id).map(|b| &b.status),
            Some(crate::bitemporal::GuidanceStatus::Withdrawn { .. })
        )
    };
    let mut check_withdrawn_ids: BTreeSet<u32> = BTreeSet::new();
    check_withdrawn_ids.extend(l_dicts.bitemporal.keys().copied());
    check_withdrawn_ids.extend(r_dicts.bitemporal.keys().copied());
    for id in check_withdrawn_ids {
        let bw = bt_is_withdrawn(&b_dicts, id);
        let lw = bt_is_withdrawn(&l_dicts, id);
        let rw = bt_is_withdrawn(&r_dicts, id);
        let l_changed = l_active_map.get(&id) != b_active_map.get(&id);
        let r_changed = r_active_map.get(&id) != b_active_map.get(&id);
        if (!bw && lw && !rw && r_changed) || (!bw && rw && !lw && l_changed) {
            return Err(format!(
                "conflict: cannot resurrect or modify withdrawn node {id} from stale writer"
            ));
        }
    }

    let mut merged_bitemporal = l_dicts.bitemporal.clone();
    for (k, v) in &r_dicts.bitemporal {
        let b_v = b_dicts.bitemporal.get(k);
        let l_v = merged_bitemporal.get(k);
        if l_v == Some(v) || b_v == Some(v) {
            continue;
        }
        if l_v.is_none() || l_v == b_v {
            merged_bitemporal.insert(*k, v.clone());
        } else {
            return Err(format!("conflict merging bitemporal metadata on node {k}"));
        }
    }
    let mut merged_attention = l_dicts.attention.clone();
    for (k, v) in &r_dicts.attention {
        if b_dicts.attention.get(k) != Some(v) || !merged_attention.contains_key(k) {
            merged_attention.insert(*k, *v);
        }
    }
    let mut merged_edge_reasons = l_dicts.edge_reasons.clone();
    for (k, v) in &r_dicts.edge_reasons {
        if b_dicts.edge_reasons.get(k) != Some(v) || !merged_edge_reasons.contains_key(k) {
            merged_edge_reasons.insert(k.clone(), v.clone());
        }
    }
    let mut merged_time_ids = l_dicts.time_ids.clone();
    for (k, v) in &r_dicts.time_ids {
        if b_dicts.time_ids.get(k) != Some(v) || !merged_time_ids.contains_key(k) {
            merged_time_ids.insert(*k, *v);
        }
    }
    for &rid in &merged_redacted {
        merged_provenance.insert(rid, "[REDACTED]".to_owned());
        merged_attention.insert(rid, Attention::Dismissed);
        merged_time_ids.remove(&rid);
    }
    let merged_dicts = GlacierDictionaries {
        sources: merge_glacier_dict(&b_dicts.sources, &l_dicts.sources, &r_dicts.sources, "sources")?,
        times: merge_glacier_dict(&b_dicts.times, &l_dicts.times, &r_dicts.times, "times")?,
        labels: merge_glacier_dict(&b_dicts.labels, &l_dicts.labels, &r_dicts.labels, "labels")?,
        aliases: merge_glacier_aliases(&b_dicts.aliases, &l_dicts.aliases, &r_dicts.aliases)?,
        node_provenance: merged_provenance,
        bitemporal: merged_bitemporal,
        attention: merged_attention,
        edge_reasons: merged_edge_reasons,
        time_ids: merged_time_ids,
        redacted_ids: merged_redacted,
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

    build_merged_glacier_tree(left, &updates)
}

// ============================================================================
// Git-Backed Glacier v2 (`memoria.scale.v2`): Atomic CAS Capture, Persistent
// Batch-Reader Query, Verified Overflow Blobs, and Lossless v2->Glacier v2
// Migration (#179, #180, #181)
// ============================================================================

fn committer_ident_line_in_root(root: &std::path::Path) -> Result<String> {
    crate::git_transport::committer_ident_in(root)
}

fn commit_glacier_v2_replace_note_data(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
) -> Result<String> {
    let root = crate::store::current_repo_root()?;
    let tree = crate::store::prepare_tree(base, files, true)?;
    if crate::admission::non_data_root_entries(base)?
        != crate::admission::non_data_root_entries(&tree)?
    {
        return Err("mixed glacier v2 migration".into());
    }
    let mut expected = BTreeMap::new();
    for (path, data) in files {
        expected.insert(
            format!("note-data/{path}"),
            oid(&["hash-object", "--stdin"], data)?,
        );
    }
    let raw = git(&["ls-tree", "-rz", &tree, "--", "note-data"], &[])?;
    for entry in raw.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let (header, path) = std::str::from_utf8(entry)
            .map_err(|_| "invalid glacier v2 migration path")?
            .split_once('\t')
            .ok_or("invalid glacier v2 migration entry")?;
        let hash = header
            .strip_prefix("100644 blob ")
            .ok_or("invalid glacier v2 migration mode")?;
        if expected.remove(path).as_deref() != Some(hash) {
            return Err("unexpected glacier v2 migration data".into());
        }
    }
    if !expected.is_empty() {
        return Err("incomplete glacier v2 migration".into());
    }
    let has_identity = git(&["config", "--get", "user.name"], &[]).is_ok()
        && git(&["config", "--get", "user.email"], &[]).is_ok();
    let mut args: Vec<&str> = Vec::new();
    if !has_identity {
        args.extend(["-c", "user.name=Memoria", "-c", "user.email=memoria@local"]);
    }
    args.extend(["commit-tree", &tree, "-p", base, "-m", msg]);
    if git(&["config", "--bool", "--get", "commit.gpgsign"], &[]).as_deref() == Ok(b"true\n") {
        args.push("-S");
    }
    let commit = oid(&args, &[])?;
    crate::git_transport::atomic_update_refs_local(
        &root,
        &[crate::git_transport::RefCasOp::Update {
            ref_name: branch.to_owned(),
            new_oid: commit.clone(),
            expected_old_oid: None,
        }],
    )?;
    Ok(commit)
}

/// Returns true iff `commit` contains Glacier v2 (`memoria.scale.v2`) state under `note-data/`.
pub fn is_glacier_v2_commit(commit: &str) -> bool {
    git(
        &[
            "cat-file",
            "-e",
            &format!("{commit}:note-data/routing/v2_directory.bin"),
        ],
        &[],
    )
    .is_ok()
        || git(
            &[
                "ls-tree",
                "-r",
                "--name-only",
                commit,
                "note-data/active/writers",
            ],
            &[],
        )
        .map(|b| !b.is_empty())
        .unwrap_or(false)
}

/// Atomic CAS Glacier v2 capture onto an explicit ref (e.g. `refs/memoria/writers/<agent>` or
/// `refs/heads/memoria/<slug>`). Preserves full 14-dimension `Metadata`, `DatagramPlane`,
/// provenance, bitemporal envelope, redaction tombstone, and content-addressed overflow blobs
/// (`note-data/aux/<xx>/<sha>.blob`) while working seamlessly on both bare repos and worktrees.
pub fn glacier_capture_v2_cas(
    base_rev: Option<&str>,
    target_ref: &str,
    expected_old_oid: Option<&str>,
    writer_id: &str,
    mut rec: crate::scale_store::GlacierV2Record,
    overflow_bytes: Option<&[u8]>,
) -> Result<Value> {
    let root = crate::store::current_repo_root()?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(blob) = overflow_bytes {
        let sha = sha256_hex(blob);
        rec.overflow_sha256 = Some(sha.clone());
        rec.overflow_len = blob.len() as u64;
        files.push((
            format!("note-data/aux/{}/{sha}.blob", &sha[..2]),
            blob.to_vec(),
        ));
    }
    rec.validate()?;
    let seg_bytes = crate::scale_store::encode_v2_records(&[rec.clone()]);
    let clean_writer = writer_id.trim();
    if clean_writer.is_empty()
        || clean_writer.contains("..")
        || !clean_writer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid writer_id '{writer_id}'"));
    }
    let seg_path = format!(
        "note-data/active/writers/{clean_writer}/{}.seg",
        rec.record_id.to_hex()
    );
    files.push((seg_path.clone(), seg_bytes));

    let base_commit = match base_rev {
        Some(r) => Some(revision(r)?),
        None => None,
    };
    let ident = committer_ident_line_in_root(&root)?;
    let staging_ref = format!(
        "refs/memoria-staging/gv2-{}-{}",
        std::process::id(),
        GLACIER_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let msg = "Capture Glacier v2 datagram";
    let mut stream = Vec::new();
    let _ = write!(
        stream,
        "commit {staging_ref}\nmark :1\ncommitter {ident}\ndata {}\n{msg}\n",
        msg.len()
    );
    if let Some(ref b) = base_commit {
        let _ = writeln!(stream, "from {b}");
    }
    for (path, bytes) in &files {
        let _ = write!(stream, "M 100644 inline {path}\ndata {}\n", bytes.len());
        stream.extend_from_slice(bytes);
        stream.push(b'\n');
    }
    stream.extend_from_slice(b"get-mark :1\ndone\n");

    let out = crate::git_transport::git_in_dir(
        &root,
        &[
            "-c",
            "pack.compression=1",
            "-c",
            "core.compression=1",
            "fast-import",
            "--quiet",
            "--done",
        ],
        &stream,
    )?;
    let commit = String::from_utf8_lossy(&out).trim().to_owned();
    let cas = crate::git_transport::atomic_update_refs_local(
        &root,
        &[crate::git_transport::RefCasOp::Update {
            ref_name: target_ref.to_owned(),
            new_oid: commit.clone(),
            expected_old_oid: expected_old_oid.map(str::to_owned),
        }],
    );
    let _ = crate::git_transport::git_in_dir(&root, &["update-ref", "-d", &staging_ref], &[]);
    cas?;

    Ok(json!({
        "status": "committed",
        "storage_format": "memoria.scale.v2",
        "commit": commit,
        "ref": target_ref,
        "record_id": rec.record_id,
        "plane": rec.plane,
        "segment_path": seg_path,
        "overflow_sha256": rec.overflow_sha256,
        "overflow_len": rec.overflow_len
    }))
}

/// Read and SHA-256-verify an overflow blob stored at `rev:note-data/aux/<xx>/<sha>.blob` (#179).
pub fn glacier_read_overflow_git(rev: &str, expected_sha256: &str) -> Result<Vec<u8>> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid overflow sha256 '{expected_sha256}'"));
    }
    let root = crate::store::current_repo_root()?;
    let commit = revision(rev)?;
    let mut reader = crate::git_transport::GitBatchReader::open(&root)?;
    let rel = format!(
        "note-data/aux/{}/{expected_sha256}.blob",
        &expected_sha256[..2]
    );
    let bytes = reader
        .read_blob(&commit, &rel)?
        .ok_or_else(|| format!("missing overflow blob {expected_sha256} at {commit}"))?;
    let actual = sha256_hex(&bytes);
    if actual != expected_sha256 {
        return Err(format!(
            "overflow blob sha256 mismatch at {commit}: expected {expected_sha256}, got {actual}"
        ));
    }
    Ok(bytes)
}

/// Load Glacier v2 records at `rev` using a single scoped persistent `GitBatchReader` session
/// (eliminating per-blob subprocess overhead) and apply fail-closed `GlacierV2Query` filtering
/// (`DatagramPlane`, `Sensitivity`, `Metadata` predicate, bitemporal validity, redaction) (#179, #181).
pub fn glacier_query_v2_git(
    rev: &str,
    query: &crate::scale_store::GlacierV2Query<'_>,
) -> Result<Vec<crate::scale_store::GlacierV2Record>> {
    let root = crate::store::current_repo_root()?;
    let commit = revision(rev)?;
    let mut reader = crate::git_transport::GitBatchReader::open(&root)?;
    let mut all_by_id: BTreeMap<crate::RecordId, crate::scale_store::GlacierV2Record> =
        BTreeMap::new();
    let mut redacted_ids: HashSet<crate::RecordId> = HashSet::new();

    // 1. Read all sharded writer segments via persistent batch reader.
    let raw_ls = crate::git_transport::git_in_dir(
        &root,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            &commit,
            "note-data/active/writers",
        ],
        &[],
    )
    .unwrap_or_default();
    let ls_text = String::from_utf8_lossy(&raw_ls);
    for path in ls_text.lines().filter(|p| p.ends_with(".seg")) {
        if let Some(bytes) = reader.read_blob(&commit, path)? {
            for rec in crate::scale_store::decode_v2_records(&bytes)? {
                if rec.redacted {
                    redacted_ids.insert(rec.record_id);
                }
                match all_by_id.get(&rec.record_id) {
                    Some(prev) if prev.redacted && !rec.redacted => {}
                    _ => {
                        all_by_id.insert(rec.record_id, rec);
                    }
                }
            }
        }
    }

    // 2. Also read any sealed MMBA0002 archives listed in routing/v2_directory.bin via batch reader.
    if let Some(dir_bytes) = reader.read_blob(&commit, "note-data/routing/v2_directory.bin")? {
        if dir_bytes.len() % crate::scale_store::V2_DIR_ROW != 0 {
            return Err("corrupt routing/v2_directory.bin".into());
        }
        for chunk in dir_bytes.chunks_exact(crate::scale_store::V2_DIR_ROW) {
            let aid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let mba_rel = format!(
                "note-data/archives_v2/{:02x}/{aid:08}.mba",
                (aid >> 8) & 0xff
            );
            if let Some(mba) = reader.read_blob(&commit, &mba_rel)? {
                if mba.len() < 20 || &mba[0..8] != crate::scale_store::MBA_V2_MAGIC {
                    return Err(format!("invalid MMBA0002 archive {mba_rel}"));
                }
                let block_count = u32::from_le_bytes(mba[16..20].try_into().unwrap()) as usize;
                for bidx in 0..block_count {
                    let row = &mba[20 + bidx * 12..20 + (bidx + 1) * 12];
                    let off = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
                    let clen = u32::from_le_bytes(row[4..8].try_into().unwrap()) as usize;
                    let comp = mba.get(off..off + clen).ok_or("truncated MMBA0002 block")?;
                    let raw = gzip_decompress(comp)?;
                    for rec in crate::scale_store::decode_v2_records(&raw)? {
                        if !all_by_id.contains_key(&rec.record_id) {
                            all_by_id.insert(rec.record_id, rec);
                        }
                    }
                }
            }
        }
    }

    // Filter with strict fail-closed semantics (reusing ScaleStore's matching rules).
    let limit = if query.limit == 0 { 64 } else { query.limit };
    let mut out = Vec::new();
    for rec in all_by_id.into_values() {
        if !query.include_redacted && (rec.redacted || redacted_ids.contains(&rec.record_id)) {
            continue;
        }
        if let Some(req_plane) = query.required_plane {
            if rec.plane != req_plane {
                continue;
            }
        }
        if let Some(max_sens) = query.max_sensitivity {
            match rec.sensitivity() {
                Ok(Some(s)) if (s as u8) <= (max_sens as u8) => {}
                _ => continue,
            }
        }
        if let Some(ref bt) = rec.bitemporal {
            if !query.include_withdrawn
                && bt.status != crate::scale_store::GlacierBitemporalStatus::Active
            {
                continue;
            }
            if let Some(as_of) = query.as_of_unix {
                if bt.valid_from_unix.is_some_and(|vf| as_of < vf)
                    || bt.valid_until_unix.is_some_and(|vu| as_of > vu)
                {
                    continue;
                }
            }
        }
        if let Some(pred) = query.metadata_filter {
            match rec.metadata() {
                Ok(meta) if pred.matches(meta) => {}
                _ => continue,
            }
        }
        if let Some(lid) = query.required_label {
            if !rec.labels.contains(&lid) {
                continue;
            }
        }
        if !query.words.is_empty() {
            let rwords: HashSet<String> = normalize_words(&rec.payload).into_iter().collect();
            let all_hit = query
                .words
                .iter()
                .flat_map(|w| normalize_words(w))
                .all(|nw| rwords.contains(&nw));
            if !all_hit {
                continue;
            }
        }
        out.push(rec);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Strictly lossless v2 -> Glacier v2 (`memoria.scale.v2`) migration preserving ALL 14
/// `Metadata` dimensions + descriptor/mask, full `AuxiliaryRecord.metadata`, rich
/// `BitemporalRecord` fields (valid/tx windows, scopes, dimensions, status, retention),
/// `Attention`, `attachments`, `provenance`, `edges` (including `reason`, `asserted_by`,
/// `evidence_ref`, `source_revision`), full `GlacierDictionaries`, redaction tombstones,
/// and `note-data/aux/<id>.json` long bodies as verified content-addressed overflow blobs,
/// sealed with a SHA-256-verifiable `note-data/meta/v2_preservation.json` artifact (#179).
pub fn migrate_v2_to_glacier_v2(base_rev: &str, branch_slug: &str) -> Result<Value> {
    let base = revision(base_rev)?;
    if is_glacier_v2_commit(&base) {
        return Ok(json!({
            "status": "already_glacier_v2",
            "storage_format": "memoria.scale.v2",
            "base": base
        }));
    }
    let snap = Snapshot::load(&base)?;
    let stage = unique_glacier_temp("memoria-migrate-glacier-v2");
    let _ = std::fs::remove_dir_all(&stage);
    let store = ScaleStore::open(&stage)?;

    let mut all_v2: Vec<crate::scale_store::GlacierV2Record> =
        Vec::with_capacity(snap.records.len());
    let mut preserved_nodes: BTreeMap<u32, crate::scale_store::GlacierV2NodePreservation> =
        BTreeMap::new();
    let mut node_provenance: BTreeMap<u32, String> = BTreeMap::new();
    let mut edge_reasons: BTreeMap<String, String> = BTreeMap::new();
    let mut time_ids: BTreeMap<u32, u32> = BTreeMap::new();
    let mut redacted_ids: BTreeSet<u32> = BTreeSet::new();

    let mut overflow_migrated = 0usize;
    let mut auxiliary_records_preserved = 0usize;
    let mut bitemporal_records_preserved = 0usize;
    let mut attachments_preserved = 0usize;

    // Batch-read all `note-data/aux/<id>.json` blobs in a single Git batch call.
    let all_ids: Vec<u32> = snap.records.keys().copied().collect();
    let aux_rels: Vec<String> = all_ids.iter().map(|id| format!("aux/{id}.json")).collect();
    let mut io_stats = IoStats::default();
    let aux_blobs = read_git_blobs_batch_opt(&base, &aux_rels, &mut io_stats)?;
    let mut aux_by_id: BTreeMap<u32, crate::engine::AuxiliaryRecord> = BTreeMap::new();
    for (&id, raw_opt) in all_ids.iter().zip(aux_blobs.into_iter()) {
        if let Some(raw_aux) = raw_opt {
            let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(&raw_aux)
                .map_err(|e| format!("CORRUPT_AUX_RECORD: node {id}: {e}"))?;
            aux.verify_integrity(id)?;
            aux_by_id.insert(id, aux);
        }
    }

    for (&id, dg) in &snap.records {
        let time_unix = snap
            .graph
            .times
            .get(&dg.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        if dg.time != 0 {
            time_ids.insert(id, dg.time);
        }
        let ctx = snap.graph.nodes.get(&id);
        let labels: Vec<u32> = ctx
            .map(|c| c.labels.iter().copied().collect())
            .unwrap_or_default();
        let provenance = ctx.map(|c| c.provenance.clone()).unwrap_or_default();
        if !provenance.trim().is_empty() {
            node_provenance.insert(id, provenance.clone());
        }
        let rich_bitemporal = snap.graph.bitemporal.get(&id).cloned();
        if rich_bitemporal.is_some() {
            bitemporal_records_preserved += 1;
        }
        let bitemporal = rich_bitemporal.as_ref().map(|bt| {
            let (status, superseded_by) = match &bt.status {
                crate::bitemporal::GuidanceStatus::Withdrawn { .. } => {
                    (crate::scale_store::GlacierBitemporalStatus::Withdrawn, None)
                }
                crate::bitemporal::GuidanceStatus::Superseded { by, .. } => (
                    crate::scale_store::GlacierBitemporalStatus::Superseded,
                    Some(crate::RecordId::from_u32(*by)),
                ),
                _ => (crate::scale_store::GlacierBitemporalStatus::Active, None),
            };
            let tp_u64 = |tp: &Option<crate::bitemporal::TemporalPoint>| -> Option<u64> {
                tp.as_ref().and_then(|p| {
                    p.timestamp
                        .and_then(|t| u64::try_from(t).ok())
                        .or_else(|| p.raw.as_deref().and_then(parse_timestamp_str))
                })
            };
            crate::scale_store::GlacierBitemporal {
                valid_from_unix: tp_u64(&bt.temporal.valid_from),
                valid_until_unix: tp_u64(&bt.temporal.valid_until),
                recorded_at_unix: tp_u64(&bt.temporal.known_at).unwrap_or(time_unix),
                status,
                superseded_by,
            }
        });
        let redacted = dg.payload == "[REDACTED]"
            && snap.graph.attention.get(&id) == Some(&crate::store::Attention::Dismissed);
        if redacted {
            redacted_ids.insert(id);
        }

        let mut overflow_sha256 = None;
        let mut overflow_len = 0u64;
        let aux_rec = aux_by_id.remove(&id);
        if let Some(ref aux) = aux_rec {
            auxiliary_records_preserved += 1;
            if let Some(ref body) = aux.long_body {
                let (sha, len) = store.put_overflow_blob(body.as_bytes())?;
                overflow_sha256 = Some(sha);
                overflow_len = len;
                overflow_migrated += 1;
            }
        }
        let attachments = snap.graph.attachments.get(&id).cloned().unwrap_or_default();
        attachments_preserved += attachments.len();
        let node_edges = ctx.map(|c| c.edges.clone()).unwrap_or_default();
        for e in &node_edges {
            if let Some(ref reason) = e.reason {
                if !reason.trim().is_empty() {
                    edge_reasons.insert(edge_reason_key(id, e.target, &e.kind), reason.clone());
                }
            }
        }
        let metadata_14d: BTreeMap<String, Value> = crate::schema::metadata_logical_map(dg.metadata)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();

        let record_id = crate::RecordId::from_u32(id);
        preserved_nodes.insert(
            id,
            crate::scale_store::GlacierV2NodePreservation {
                legacy_id: id,
                record_id,
                metadata_bits: dg.metadata.bits(),
                metadata_present: dg.metadata.presence(),
                metadata_14d,
                source_id: dg.source,
                time_id: dg.time,
                provenance: provenance.clone(),
                labels: labels.clone(),
                attention: snap.graph.attention.get(&id).copied(),
                bitemporal: rich_bitemporal,
                attachments,
                auxiliary: aux_rec,
                edges: node_edges,
                overflow_sha256: overflow_sha256.clone(),
                overflow_len,
                redacted,
            },
        );

        all_v2.push(crate::scale_store::GlacierV2Record {
            record_id,
            legacy_id: Some(id),
            plane: crate::DatagramPlane::AdvisoryMemory,
            metadata_bits: dg.metadata.bits(),
            metadata_present: dg.metadata.presence(),
            time_unix,
            source_id: dg.source,
            labels,
            payload: dg.payload.clone(),
            provenance,
            bitemporal,
            overflow_sha256,
            overflow_len,
            redacted,
        });
    }

    all_v2.sort_by_key(|r| r.record_id);
    let sealed_archives = if !all_v2.is_empty() {
        let mut count = 0usize;
        for chunk in all_v2.chunks(ARCHIVE_CAPACITY) {
            let mut batch = chunk.to_vec();
            store.seal_v2_archive_tiered(&mut batch)?;
            count += 1;
        }
        count
    } else {
        0
    };

    let mut edges_migrated = 0usize;
    for (&src, ctx) in &snap.graph.nodes {
        for e in &ctx.edges {
            store.upsert_edge_delta(EdgeRecord {
                src,
                dst: e.target,
                kind: e.kind.clone(),
                version: 1,
                active: true,
                source_revision: e.source_revision.clone().unwrap_or_else(|| base.clone()),
                asserted_by: e
                    .asserted_by
                    .clone()
                    .unwrap_or_else(|| ctx.provenance.clone()),
                evidence_ref: e
                    .evidence_ref
                    .clone()
                    .unwrap_or_else(|| format!("note:{src}")),
            })?;
            edges_migrated += 1;
        }
    }

    let dicts = GlacierDictionaries {
        sources: snap.graph.sources,
        times: snap.graph.times,
        labels: snap.graph.labels,
        aliases: snap.graph.aliases,
        node_provenance,
        bitemporal: snap.graph.bitemporal,
        attention: snap.graph.attention,
        edge_reasons,
        time_ids,
        redacted_ids,
    };
    let dict_bytes = serde_json::to_vec(&dicts).map_err(|_| "encode dicts")?;
    let dictionaries_sha256 = sha256_hex(&dict_bytes);

    let mut preservation = crate::scale_store::GlacierV2MetadataPreservation {
        schema_version: crate::scale_store::GLACIER_V2_META_PRESERVATION_SCHEMA.to_owned(),
        source_commit: base.clone(),
        dictionaries_sha256: dictionaries_sha256.clone(),
        nodes: preserved_nodes,
        preservation_sha256: String::new(),
    };
    preservation.preservation_sha256 = preservation.compute_digest()?;
    let preservation_bytes =
        serde_json::to_vec(&preservation).map_err(|e| format!("encode v2 preservation: {e}"))?;

    std::fs::create_dir_all(stage.join("meta")).map_err(|e| e.to_string())?;
    std::fs::write(stage.join("meta/dictionaries.json"), &dict_bytes).map_err(|e| e.to_string())?;
    std::fs::write(stage.join("meta/v2_preservation.json"), &preservation_bytes)
        .map_err(|e| e.to_string())?;

    let mut files = Vec::new();
    let mut stack = vec![stage.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let p = entry.map_err(|e| e.to_string())?.path();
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
    let _ = std::fs::remove_dir_all(&stage);

    let full_branch = format!("refs/heads/memoria/{branch_slug}");
    let commit = commit_glacier_v2_replace_note_data(
        &base,
        &full_branch,
        &files,
        "Migrate note-data to memoria.scale.v2 lossless Glacier layout",
    )?;
    Ok(json!({
        "status": "migrated",
        "storage_format": "memoria.scale.v2",
        "base": base,
        "commit": commit,
        "branch": full_branch,
        "records_migrated": all_v2.len(),
        "sealed_archives": sealed_archives,
        "overflow_blobs_migrated": overflow_migrated,
        "auxiliary_records_preserved": auxiliary_records_preserved,
        "bitemporal_records_preserved": bitemporal_records_preserved,
        "attachments_preserved": attachments_preserved,
        "edges_migrated": edges_migrated,
        "dictionaries_sha256": dictionaries_sha256,
        "preservation_sha256": preservation.preservation_sha256,
        "lossless_metadata": true,
        "reversible": true
    }))
}

/// Deterministically read back and SHA-256-verify the canonical `note-data/meta/v2_preservation.json`
/// artifact for a `memoria.scale.v2` revision (#179).
pub fn read_glacier_v2_preservation(
    rev: &str,
) -> Result<Option<crate::scale_store::GlacierV2MetadataPreservation>> {
    let commit = revision(rev)?;
    let mut stats = IoStats::default();
    let blobs = read_git_blobs_batch_opt(
        &commit,
        &[
            "meta/dictionaries.json".to_owned(),
            "meta/v2_preservation.json".to_owned(),
        ],
        &mut stats,
    )?;
    let Some(pres_raw) = blobs[1].as_deref() else {
        return Ok(None);
    };
    let dict_raw = blobs[0]
        .as_deref()
        .ok_or("MISSING_DICTIONARIES: meta/v2_preservation.json present without meta/dictionaries.json")?;
    let pres: crate::scale_store::GlacierV2MetadataPreservation = serde_json::from_slice(pres_raw)
        .map_err(|e| format!("CORRUPT_PRESERVATION_META: invalid JSON ({e})"))?;
    pres.verify_integrity(dict_raw)?;
    Ok(Some(pres))
}

fn load_v2_record_with_archive_verification(
    commit: &str,
    target: crate::RecordId,
    stats: &mut IoStats,
) -> Result<Option<(crate::scale_store::GlacierV2Record, &'static str, Option<u32>)>> {
    let root = crate::store::current_repo_root()?;
    let mut reader = crate::git_transport::GitBatchReader::open(&root)?;

    // 1. Check sharded active writer segments first (updates/redactions shadow sealed archives).
    let raw_ls = crate::git_transport::git_in_dir(
        &root,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            commit,
            "note-data/active/writers",
        ],
        &[],
    )
    .unwrap_or_default();
    let ls_text = String::from_utf8_lossy(&raw_ls);
    let mut seg_paths: Vec<&str> = ls_text.lines().filter(|p| p.ends_with(".seg")).collect();
    seg_paths.sort();
    let mut active_hit: Option<crate::scale_store::GlacierV2Record> = None;
    for path in seg_paths {
        if let Some(bytes) = reader.read_blob(commit, path)? {
            stats.bytes_read += bytes.len() as u64;
            for rec in crate::scale_store::decode_v2_records(&bytes)? {
                if rec.record_id == target {
                    match &active_hit {
                        Some(prev) if prev.redacted && !rec.redacted => {}
                        _ => active_hit = Some(rec),
                    }
                }
            }
        }
    }
    if let Some(rec) = active_hit {
        return Ok(Some((rec, "active_writer_segment", None)));
    }

    // 2. Consult sealed `note-data/routing/v2_directory.bin` with fail-closed SHA-256 verification.
    let Some(dir_bytes) = reader.read_blob(commit, "note-data/routing/v2_directory.bin")? else {
        return Ok(None);
    };
    stats.bytes_read += dir_bytes.len() as u64;
    if dir_bytes.len() % crate::scale_store::V2_DIR_ROW != 0 {
        return Err("CORRUPT_DIRECTORY: invalid routing/v2_directory.bin length".into());
    }
    for chunk in dir_bytes.chunks_exact(crate::scale_store::V2_DIR_ROW) {
        let aid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let min_rec = crate::RecordId::from_le_bytes(chunk[4..20].try_into().unwrap());
        let max_rec = crate::RecordId::from_le_bytes(chunk[20..36].try_into().unwrap());
        let mut expected_sha = [0u8; 32];
        expected_sha.copy_from_slice(&chunk[40..72]);
        if target < min_rec || target > max_rec {
            stats.archives_skipped += 1;
            continue;
        }
        let mba_rel = format!(
            "note-data/archives_v2/{:02x}/{aid:08}.mba",
            (aid >> 8) & 0xff
        );
        let led_rel = format!(
            "note-data/archives_v2/{:02x}/{aid:08}.led",
            (aid >> 8) & 0xff
        );
        let mba = reader
            .read_blob(commit, &mba_rel)?
            .ok_or_else(|| format!("MISSING_ARCHIVE_OBJECT: missing {mba_rel} at {commit}"))?;
        let led_opt = reader.read_blob(commit, &led_rel)?;
        stats.bytes_read += mba.len() as u64;
        if let Some(ref led) = led_opt {
            stats.ledgers_opened += 1;
            stats.bytes_read += led.len() as u64;
        }
        crate::scale_store::verify_v2_archive_integrity(&mba, &expected_sha, led_opt.as_deref())?;

        let block_count = u32::from_le_bytes(mba[16..20].try_into().unwrap()) as usize;
        for bidx in 0..block_count {
            let row = &mba[20 + bidx * 12..20 + (bidx + 1) * 12];
            let off = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
            let clen = u32::from_le_bytes(row[4..8].try_into().unwrap()) as usize;
            let comp = mba
                .get(off..off.saturating_add(clen))
                .ok_or("CORRUPT_ARCHIVE: truncated MMBA0002 block")?;
            let raw = gzip_decompress(comp)?;
            stats.blocks_inflated += 1;
            let recs = crate::scale_store::decode_v2_records(&raw)?;
            stats.payloads_decoded += recs.len();
            if let Some(found) = recs.into_iter().find(|r| r.record_id == target) {
                return Ok(Some((found, "sealed_archive_v2", Some(aid))));
            }
        }
    }
    Ok(None)
}

/// Exact 128-bit `RecordId` lookup on a `memoria.scale.v2` revision (`#179`, `#167`).
/// Verifies archive SHA-256 and `note-data/meta/v2_preservation.json` fail-closed,
/// returning full lossless 14D metadata, dictionaries, auxiliary metadata, rich bitemporal
/// record, attention, attachments, edges, and overflow digest.
pub fn get_node_by_id_v2(rev: &str, record_id: crate::RecordId) -> Result<Value> {
    let commit = revision(rev)?;
    if !is_glacier_v2_commit(&commit) {
        return Err(format!(
            "UNSUPPORTED_STORAGE_FORMAT: revision {commit} is not memoria.scale.v2"
        ));
    }
    let mut stats = IoStats::default();
    let dicts = load_dictionaries(&commit, &mut stats);
    let preservation = read_glacier_v2_preservation(&commit)?;
    let preservation_verified = preservation.is_some();

    let found = load_v2_record_with_archive_verification(&commit, record_id, &mut stats)?;
    let Some((rec, tier, _archive_id)) = found else {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "memoria.scale.v2",
            "commit": commit,
            "found": false,
            "record_id": record_id,
            "preservation_verified": preservation_verified,
            "io_stats": stats
        }));
    };

    if rec.redacted {
        return Ok(json!({
            "version": VERSION,
            "storage_format": "memoria.scale.v2",
            "commit": commit,
            "found": true,
            "redacted": true,
            "storage_tier": "redacted_tombstone",
            "preservation_verified": preservation_verified,
            "node": {
                "id": rec.legacy_id,
                "record_id": rec.record_id,
                "plane": rec.plane,
                "payload": "[REDACTED]",
                "source_id": 0,
                "source": Value::Null,
                "time_unix": 0,
                "labels": [],
                "provenance": "[REDACTED]",
                "metadata": {},
                "metadata_bits": 0,
                "metadata_present": 0
            },
            "io_stats": stats
        }));
    }

    let preserved_node = rec
        .legacy_id
        .and_then(|lid| preservation.as_ref().and_then(|p| p.nodes.get(&lid)));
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
    let labels: Vec<&str> = rec
        .labels
        .iter()
        .filter_map(|lid| dicts.labels.get(lid).map(String::as_str))
        .collect();
    let time_id = preserved_node
        .map(|p| p.time_id)
        .or_else(|| rec.legacy_id.and_then(|lid| dicts.time_ids.get(&lid).copied()))
        .unwrap_or(0);
    let time_str = dicts.times.get(&time_id);

    Ok(json!({
        "version": VERSION,
        "storage_format": "memoria.scale.v2",
        "commit": commit,
        "found": true,
        "redacted": false,
        "storage_tier": tier,
        "preservation_verified": preservation_verified,
        "preservation_sha256": preservation.as_ref().map(|p| p.preservation_sha256.as_str()),
        "node": {
            "id": rec.legacy_id,
            "record_id": rec.record_id,
            "plane": rec.plane,
            "payload": rec.payload,
            "source_id": rec.source_id,
            "source": dicts.sources.get(&rec.source_id),
            "time_id": time_id,
            "time": time_str,
            "time_unix": rec.time_unix,
            "labels": labels,
            "provenance": rec.provenance,
            "metadata": meta_map,
            "metadata_bits": rec.metadata_bits,
            "metadata_present": rec.metadata_present,
            "bitemporal": preserved_node
                .and_then(|p| p.bitemporal.as_ref())
                .map(|bt| json!(bt))
                .or_else(|| rec.bitemporal.as_ref().map(|bt| json!(bt)))
                .unwrap_or(Value::Null),
            "attention": preserved_node
                .and_then(|p| p.attention)
                .or_else(|| rec.legacy_id.and_then(|lid| dicts.attention.get(&lid).copied())),
            "attachments": preserved_node.map(|p| json!(p.attachments)).unwrap_or_else(|| json!([])),
            "auxiliary": preserved_node.and_then(|p| p.auxiliary.as_ref()),
            "edges": preserved_node.map(|p| json!(p.edges)).unwrap_or_else(|| json!([])),
            "overflow_sha256": rec.overflow_sha256,
            "overflow_len": rec.overflow_len
        },
        "io_stats": stats
    }))
}

/// Check optional local disposable derived index cache (`<git-common-dir>/memoria/index/<tree>`)
/// fail-closed so a corrupted local cache can NEVER pass provenance verification (#167).
fn check_local_derived_cache_for_provenance(commit: &str) -> Result<&'static str> {
    let Ok(derived_dir) = crate::archive::memoria_derived_dir() else {
        return Ok("absent");
    };
    let Ok(note_tree) = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    ) else {
        return Ok("absent");
    };
    let idx_dir = derived_dir.join("index").join(&note_tree);
    if !idx_dir.exists() {
        return Ok("absent");
    }
    let manifest_raw = std::fs::read(idx_dir.join("manifest.json"))
        .map_err(|_| "CORRUPT_DERIVED_CACHE: index directory present without manifest.json")?;
    let manifest: Value = serde_json::from_slice(&manifest_raw)
        .map_err(|_| "CORRUPT_DERIVED_CACHE: invalid index manifest.json")?;
    if manifest.get("note_data_tree").and_then(Value::as_str) != Some(note_tree.as_str()) {
        return Err("CORRUPT_DERIVED_CACHE: index manifest note_data_tree mismatch".into());
    }
    let rank_raw = std::fs::read(idx_dir.join("rank.bin"))
        .map_err(|_| "CORRUPT_DERIVED_CACHE: missing rank.bin in index cache")?;
    let rank_sha = std::fs::read_to_string(idx_dir.join("rank.sha256"))
        .map_err(|_| "CORRUPT_DERIVED_CACHE: missing rank.sha256 in index cache")?;
    if sha256_hex(&rank_raw) != rank_sha.trim() {
        return Err("CORRUPT_DERIVED_CACHE: rank.bin sha256 mismatch".into());
    }
    Ok("verified")
}

/// Fail-closed Glacier provenance verification supporting BOTH `memoria.scale.v1` and
/// `memoria.scale.v2` revisions (#167, #179).
///
/// Independently verifies:
/// - Commit & tree bindings (`revision`, `tree`, `note_data_tree`)
/// - Directory integrity & archive `mba_sha256` + ledger binding (`TAMPERED_ARCHIVE_BYTES` / `MISSING_ARCHIVE_OBJECT`)
/// - For `memoria.scale.v2`: canonical `meta/v2_preservation.json` digest + `meta/dictionaries.json` binding + overflow blob SHA-256
/// - Local disposable cache integrity when present (`CORRUPT_DERIVED_CACHE`)
/// - Deterministic `record_sha256` binding (and optional caller `expected_record_sha256` match)
pub fn verify_glacier_provenance(
    rev: &str,
    id: u32,
    expected_record_sha256: Option<&str>,
) -> Result<Value> {
    let commit = revision(rev)?;
    if is_glacier_v2_commit(&commit) {
        return verify_glacier_provenance_v2(
            &commit,
            crate::RecordId::from_u32(id),
            expected_record_sha256,
        );
    }
    if !is_glacier_commit(&commit) {
        return Err(format!(
            "UNSUPPORTED_STORAGE_FORMAT: revision {commit} is not a Glacier (scale.v1 or scale.v2) store"
        ));
    }

    let cache_status = check_local_derived_cache_for_provenance(&commit)?;
    let tree = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
    let note_data_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )?;

    let mut stats = IoStats::default();
    let dicts = load_dictionaries(&commit, &mut stats);
    let active = load_active_git(&commit, &mut stats)?;
    let mut found_rec: Option<(ScaleRecord, &'static str, Option<u32>, bool)> = active
        .into_iter()
        .find(|r| r.id == id)
        .map(|r| (r, "active_segment", None, false));

    if found_rec.is_none() {
        let dir = load_id_dir_git(&commit, &mut stats)?;
        for entry in &dir {
            if id < entry.min_id || id > entry.max_id {
                stats.archives_skipped += 1;
                continue;
            }
            let mba_rel = format!(
                "archives/{:02x}/{:08}.mba",
                (entry.archive_id >> 8) & 0xff,
                entry.archive_id
            );
            let led_rel = format!(
                "archives/{:02x}/{:08}.led",
                (entry.archive_id >> 8) & 0xff,
                entry.archive_id
            );
            let mba = read_git_blob_opt(&commit, &mba_rel, &mut stats)
                .ok_or_else(|| format!("MISSING_ARCHIVE_OBJECT: missing note-data/{mba_rel}"))?;
            let led = read_git_blob_opt(&commit, &led_rel, &mut stats)
                .ok_or_else(|| format!("MISSING_ARCHIVE_OBJECT: missing note-data/{led_rel}"))?;
            stats.ledgers_opened += 1;
            crate::scale_store::verify_v1_archive_integrity(&mba, &entry.mba_sha256, Some(&led))?;
            if let Some(slot) = ledger_find_id_slot(&led, id)? {
                let block_idx = slot / BLOCK_SIZE;
                let row = &mba[20 + block_idx * BLOCK_DIR_ROW..20 + (block_idx + 1) * BLOCK_DIR_ROW];
                let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
                let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
                let raw = gzip_decompress(&mba[off..off + clen])?;
                stats.blocks_inflated += 1;
                let recs = decode_records(&raw)?;
                stats.payloads_decoded += recs.len();
                if let Some(rec) = recs.into_iter().find(|r| r.id == id) {
                    found_rec = Some((rec, "sealed_archive", Some(entry.archive_id), true));
                    break;
                }
            }
        }
    }

    let Some((rec, tier, archive_id, archive_verified)) = found_rec else {
        return Err(format!("MISSING_RECORD_OBJECT: node {id} not found at {commit}"));
    };
    let meta = rec.metadata()?;
    let canonical = json!({
        "schema": "memoria.glacier_record_digest.v1",
        "storage_format": "memoria.scale.v1",
        "id": rec.id,
        "payload": rec.payload,
        "metadata_bits": rec.metadata_bits,
        "metadata_present": rec.metadata_present,
        "source_id": rec.source_id,
        "source": dicts.sources.get(&rec.source_id),
        "time_unix": rec.time_unix,
        "labels": rec.labels,
        "provenance": dicts.node_provenance.get(&rec.id),
    });
    let record_sha256 = sha256_hex(
        &serde_json::to_vec(&canonical).map_err(|_| "encode glacier record digest")?,
    );
    if let Some(expected) = expected_record_sha256 {
        if expected != record_sha256 {
            return Err(format!(
                "RECORD_DIGEST_MISMATCH: expected {expected}, computed {record_sha256}"
            ));
        }
    }

    Ok(json!({
        "schema": "memoria.glacier_provenance.v1",
        "verified": true,
        "storage_format": "memoria.scale.v1",
        "revision": commit,
        "tree": tree,
        "note_data_tree": note_data_tree,
        "node_id": rec.id,
        "storage_tier": tier,
        "archive_id": archive_id,
        "archive_verified": archive_verified,
        "preservation_verified": false,
        "overflow_verified": Value::Null,
        "cache_status": cache_status,
        "record_sha256": record_sha256,
        "classification": crate::schema::metadata_logical_map(meta),
        "io_stats": stats
    }))
}

/// Fail-closed Glacier v2 (`memoria.scale.v2`) provenance verification for any 128-bit
/// `RecordId` (#167, #179).
pub fn verify_glacier_provenance_v2(
    rev: &str,
    record_id: crate::RecordId,
    expected_record_sha256: Option<&str>,
) -> Result<Value> {
    let commit = revision(rev)?;
    if !is_glacier_v2_commit(&commit) {
        return Err(format!(
            "UNSUPPORTED_STORAGE_FORMAT: revision {commit} is not memoria.scale.v2"
        ));
    }
    let cache_status = check_local_derived_cache_for_provenance(&commit)?;
    let tree = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
    let note_data_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )?;

    let mut stats = IoStats::default();
    let dicts = load_dictionaries(&commit, &mut stats);
    let preservation = read_glacier_v2_preservation(&commit)?;

    let found = load_v2_record_with_archive_verification(&commit, record_id, &mut stats)?;
    let Some((rec, tier, archive_id)) = found else {
        return Err(format!(
            "MISSING_RECORD_OBJECT: record {record_id} not found at {commit}"
        ));
    };
    let meta = rec.metadata()?;

    // Verify overflow blob if attached (fail closed on missing or tampered bytes!).
    let overflow_verified = if let Some(ref osha) = rec.overflow_sha256 {
        let bytes = glacier_read_overflow_git(&commit, osha)?;
        if bytes.len() as u64 != rec.overflow_len {
            return Err(format!(
                "TAMPERED_OVERFLOW_BYTES: overflow len {} != declared {}",
                bytes.len(),
                rec.overflow_len
            ));
        }
        Some(true)
    } else {
        None
    };

    let preserved_node = rec
        .legacy_id
        .and_then(|lid| preservation.as_ref().and_then(|p| p.nodes.get(&lid)));
    let canonical = json!({
        "schema": "memoria.glacier_record_digest.v2",
        "storage_format": "memoria.scale.v2",
        "record_id": rec.record_id,
        "legacy_id": rec.legacy_id,
        "plane": rec.plane,
        "payload": rec.payload,
        "metadata_bits": rec.metadata_bits,
        "metadata_present": rec.metadata_present,
        "source_id": rec.source_id,
        "source": dicts.sources.get(&rec.source_id),
        "time_unix": rec.time_unix,
        "labels": rec.labels,
        "provenance": rec.provenance,
        "overflow_sha256": rec.overflow_sha256,
        "overflow_len": rec.overflow_len,
        "bitemporal": preserved_node.and_then(|p| p.bitemporal.as_ref()),
        "auxiliary": preserved_node.and_then(|p| p.auxiliary.as_ref()),
    });
    let record_sha256 = sha256_hex(
        &serde_json::to_vec(&canonical).map_err(|_| "encode glacier v2 record digest")?,
    );
    if let Some(expected) = expected_record_sha256 {
        if expected != record_sha256 {
            return Err(format!(
                "RECORD_DIGEST_MISMATCH: expected {expected}, computed {record_sha256}"
            ));
        }
    }

    Ok(json!({
        "schema": "memoria.glacier_provenance.v1",
        "verified": true,
        "storage_format": "memoria.scale.v2",
        "revision": commit,
        "tree": tree,
        "note_data_tree": note_data_tree,
        "record_id": rec.record_id,
        "node_id": rec.legacy_id,
        "plane": rec.plane,
        "storage_tier": tier,
        "archive_id": archive_id,
        "archive_verified": archive_id.is_some(),
        "preservation_verified": preservation.is_some(),
        "preservation_sha256": preservation.as_ref().map(|p| p.preservation_sha256.as_str()),
        "overflow_verified": overflow_verified,
        "cache_status": cache_status,
        "record_sha256": record_sha256,
        "classification": crate::schema::metadata_logical_map(meta),
        "io_stats": stats
    }))
}
