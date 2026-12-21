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
        adj_bucket, decode_adj_shard, decode_records, encode_adj_shard, encode_record,
        ledger_find_id_slot, ledger_lookup_label_slots, ledger_lookup_word_slots, normalize_words,
        routing_bucket, routing_shard_binary_search, DependencyClass, EdgeRecord, IdDirEntry,
        IoStats, ReverseDepHit, ReverseDepReport, RevisionOccurrence, ScaleRecord, ScaleStore,
        ARCHIVE_CAPACITY, BLOCK_DIR_ROW, BLOCK_SIZE, ID_DIR_ROW, MAX_DATAGRAM_PAYLOAD_BYTES,
        MBA_MAGIC, NS_LABEL, NS_WORD,
    },
    store::{git, revision, Capture, Snapshot},
    VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Write,
    path::PathBuf,
};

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
    if pos >= dir.len() || dir[pos].min_id > id {
        stats.archives_skipped = dir.len();
        return Ok(None);
    }
    let entry = &dir[pos];
    stats.archives_skipped = dir.len().saturating_sub(1);
    let led_rel = format!(
        "archives/{:02x}/{:08}.led",
        (entry.archive_id >> 8) & 0xff,
        entry.archive_id
    );
    let Some(led_bytes) = read_git_blob_opt(commit, &led_rel, stats) else {
        return Ok(None);
    };
    stats.ledgers_opened += 1;
    let Some(slot) = ledger_find_id_slot(&led_bytes, id)? else {
        return Ok(None);
    };
    let recs = read_mba_block_git(commit, entry.archive_id, slot / BLOCK_SIZE, stats)?;
    Ok(recs
        .into_iter()
        .find(|r| r.id == id)
        .map(|r| (r, "sealed_archive")))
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
                    "labels": labels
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
    let use_semantic = req.mode != crate::retrieval::SemanticMode::Lexical;
    let dicts = load_dictionaries(commit, &mut stats);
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
        let mut best_slots: Vec<(u16, f64)> = slot_hits.into_iter().collect();
        best_slots.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        best_slots.truncate(32);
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

    // Score candidates with BM25 + zero-alloc packed-u32 trigram cosine
    let (q_tri, q_tri_norm) = if use_semantic {
        packed_trigrams(&content_query_str)
    } else {
        (HashMap::new(), 0.0)
    };
    let mut tri_scratch: HashMap<u32, u32> = HashMap::with_capacity(256);
    let mut scored: Vec<(ScaleRecord, f64, f64, f64, Vec<String>)> = Vec::new();
    let mut max_lex = 0.0_f64;

    for r in cand_recs {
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
        let rwords: HashSet<String> = normalize_words(&r.payload).into_iter().collect();
        let mut lex = 0.0_f64;
        let mut matched = Vec::new();
        for (w, weight) in &search_words {
            if rwords.contains(w) {
                lex += weight;
                matched.push(w.clone());
            }
        }
        let sem = if use_semantic {
            packed_trigram_cosine(&q_tri, q_tri_norm, &[r.payload.as_str()], &mut tri_scratch)
        } else {
            0.0
        };
        if lex > 0.0 || (use_semantic && sem >= 0.14) {
            if lex > max_lex {
                max_lex = lex;
            }
            scored.push((r, 0.0, lex, sem, matched));
        }
    }

    for item in &mut scored {
        let ln = if max_lex > 0.0 { item.2 / max_lex } else { 0.0 };
        item.1 = if use_semantic {
            (0.70 * ln + 0.30 * item.3).clamp(0.0, 1.0)
        } else {
            ln
        };
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    let total_candidates = scored.len();
    let limit = req.limit.max(1);

    let hits: Vec<Value> = scored
        .into_iter()
        .take(limit)
        .map(|(r, score, lex, sem, matched)| {
            let labels: Vec<&str> = r
                .labels
                .iter()
                .filter_map(|lid| dicts.labels.get(lid).map(String::as_str))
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
                "labels": labels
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
/// Enforces the 256-byte datagram payload limit, updates only active segment + touched edge shards
/// (and seals a 4,096-record archive on rollover), never rewriting untouched sealed archives.
pub fn glacier_capture(base: &str, branch: &str, request: Capture) -> Result<Value> {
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

    let mut touched_edges: BTreeMap<usize, Vec<EdgeRecord>> = BTreeMap::new();
    for n in &request.nodes {
        if n.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            return Err(format!(
                "datagram payload exceeds 256-byte contract (max {} payload bytes, got {})",
                MAX_DATAGRAM_PAYLOAD_BYTES,
                n.payload.len()
            ));
        }
        let time_unix = dicts
            .times
            .get(&n.time)
            .and_then(|s| parse_timestamp_str(s))
            .unwrap_or(0);
        let rec = ScaleRecord {
            id: n.id,
            time_unix,
            source_id: n.source,
            labels: n.context.labels.iter().copied().collect(),
            payload: n.payload.clone(),
        };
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
                source_revision: base.to_owned(),
                asserted_by: n.context.provenance.clone(),
                evidence_ref: format!("note:{}", n.id),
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
        let stage =
            std::env::temp_dir().join(format!("memoria-glacier-seal-{}", std::process::id()));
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
    let snap = Snapshot::load(&base)?;
    let stage =
        std::env::temp_dir().join(format!("memoria-migrate-glacier-{}", std::process::id()));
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
                source_revision: base.clone(),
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
    let _ = std::fs::remove_dir_all(&stage);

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
        "records_migrated": all_recs.len(),
        "sealed_archives": full_archives,
        "active_records": all_recs.len() - full_archives * ARCHIVE_CAPACITY,
        "edges_migrated": edges_migrated,
        "reversible": true
    }))
}

fn committer_ident_line() -> Result<String> {
    let raw = git(&["var", "GIT_COMMITTER_IDENT"], &[])?;
    Ok(String::from_utf8_lossy(&raw).trim().to_owned())
}

fn commit_glacier_files(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
) -> Result<String> {
    let ident = committer_ident_line()?;
    let mut stream = Vec::new();
    let _ = write!(
        stream,
        "commit {branch}\nmark :1\ncommitter {ident}\ndata {}\n{msg}\nfrom {base}\n",
        msg.len()
    );
    for (rel, bytes) in files {
        let _ = write!(
            stream,
            "M 100644 inline note-data/{rel}\ndata {}\n",
            bytes.len()
        );
        stream.extend_from_slice(bytes);
        stream.push(b'\n');
    }
    stream.extend_from_slice(b"get-mark :1\ndone\n");
    let out = git(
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
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

fn commit_glacier_replace_note_data(
    base: &str,
    branch: &str,
    files: &[(String, Vec<u8>)],
    msg: &str,
) -> Result<String> {
    let ident = committer_ident_line()?;
    let mut stream = Vec::new();
    let _ = write!(
        stream,
        "commit {branch}\nmark :1\ncommitter {ident}\ndata {}\n{msg}\nfrom {base}\nD note-data\n",
        msg.len()
    );
    for (rel, bytes) in files {
        let _ = write!(
            stream,
            "M 100644 inline note-data/{rel}\ndata {}\n",
            bytes.len()
        );
        stream.extend_from_slice(bytes);
        stream.push(b'\n');
    }
    stream.extend_from_slice(b"get-mark :1\ndone\n");
    let out = git(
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
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

/// Ensure unused PathBuf warning never triggers.
#[allow(dead_code)]
fn _unused_path(_: PathBuf) {}
