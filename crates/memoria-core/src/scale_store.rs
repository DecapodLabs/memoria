//! Unified 50M-capable sharded/paged storage, immutable block archives, incremental
//! paged routing, and independently evolving relationship (adjacency) engine (#92, #93, #99).
//!
//! One implementation, one format (`memoria.scale.v1`), zero scale-specific shortcuts:
//! - Bounded active window (`active/segment.bin`, <= 4,096 records) -> O(1) ordinary capture
//! - Sharded immutable block archives (`archives/<00..ff>/<id:08>.mba`, 16 x 256-record gzip-1 blocks)
//! - Per-archive local ledgers (`archives/<00..ff>/<id:08>.led`, exact ID membership + separate
//!   word & label slot postings + SHA-256 binding to `.mba`)
//! - Paged global routing (`routing/id_directory.bin` + 256 hash-sharded `routing/terms/<00..ff>.rtg`)
//! - Independently evolving adjacency shards (`edges/<000..fff>.adj`, 4,096 shards, atomic
//!   forward + reverse backlinks, 0 payload reads for ID-only traversal, 0 archive rewrites).

use crate::{
    codec::{gzip_compress, gzip_decompress, sha256_hex},
    DatagramPlane, Field, Metadata, Predicate, RecordId, Sensitivity, Value as MetaValue,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    hash::Hash,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, String>;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

pub const BLOCK_SIZE: usize = 256;
pub const BLOCKS_PER_ARCHIVE: usize = 16;
pub const ARCHIVE_CAPACITY: usize = BLOCK_SIZE * BLOCKS_PER_ARCHIVE; // 4,096 records
pub const TERM_ROUTING_SHARDS: usize = 256;
pub const ADJ_SHARDS: usize = 4096;
/// Preserves Memoria's canonical 256-byte datagram contract (16-byte header + <=240-byte payload).
pub const MAX_DATAGRAM_PAYLOAD_BYTES: usize = 240;

pub(crate) const MBA_MAGIC: &[u8; 8] = b"MMBA0001";
pub(crate) const MBA_V2_MAGIC: &[u8; 8] = b"MMBA0002";
const LED_MAGIC: &[u8; 8] = b"MLED0001";
const LED_V2_MAGIC: &[u8; 8] = b"MLED0002";
const RTG_MAGIC: &[u8; 8] = b"MRTG0001";
const RDLT_MAGIC: &[u8; 8] = b"RDLT0001";
const ADJ_MAGIC: &[u8; 8] = b"MADJ0002";
const ADJ_MAGIC_V1: &[u8; 8] = b"MADJ0001";
const ADLT_MAGIC: &[u8; 8] = b"ADLT0001";
const MSV2_MAGIC: &[u8; 8] = b"MSV20001";
pub const BLOOM_BYTES: usize = 128; // 1,024 bits per archive/delta Bloom filter
pub(crate) const ID_DIR_ROW: usize = 48; // archive_id(4) + min_id(4) + max_id(4) + count(4) + sha256(32)
pub(crate) const V2_DIR_ROW: usize = 72; // archive_id(4) + min_rec(16) + max_rec(16) + count(4) + sha256(32)
pub(crate) const BLOCK_DIR_ROW: usize = 28; // min_id(4) + max_id(4) + off(4) + comp_len(4) + raw_len(4) + cnt(4) + crc(4)
const RTG_DIR_ROW: usize = 14; // key_off(4) + key_len(2) + post_off(4) + post_cnt(4)

pub const NS_WORD: u8 = 0;
pub const NS_LABEL: u8 = 1;

/// Semantic relationship class (#101): strictly distinguishes explicit dependencies from
/// truth-maintenance relations and informational citations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyClass {
    /// Required dependency whose change warrants revisiting the dependent decision
    /// (`depends_on`, `derived_from`, `supported_by`, `verified_by`).
    ExplicitDependency,
    /// Truth-maintenance relation (`supersedes`, `contradicts`).
    TruthRelation,
    /// Informational citation (`informed_by`, `cites`, or other non-dependency links).
    /// Never triggers reverse-dependency reconsideration on its own.
    InformationalCitation,
}

impl DependencyClass {
    pub fn classify_kind(kind: &str) -> Self {
        match kind.trim().to_ascii_lowercase().as_str() {
            "depends_on" | "derived_from" | "supported_by" | "verified_by" => {
                Self::ExplicitDependency
            }
            "supersedes" | "contradicts" => Self::TruthRelation,
            _ => Self::InformationalCitation,
        }
    }
}

/// Occurrence identity for historical revision tracing (#100) across active & sealed archives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionOccurrence {
    pub revision: String,
    pub note_id: u32,
    pub content_sha256: String,
    pub storage_tier: &'static str,
    pub time_unix: u64,
    pub source_id: u32,
    pub reverted_to_prior_bytes: bool,
}

/// One reverse-dependency reconsideration candidate (#102) with exact path and provenance.
/// Advisory only: never invalidates decisions or alters authority automatically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseDepHit {
    pub decision_id: u32,
    pub dependency_path: Vec<u32>,
    pub edge_kinds: Vec<String>,
    pub depth: u8,
    pub asserted_by: String,
    pub source_revision: String,
    pub evidence_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseDepReport {
    pub changed_note_id: u32,
    pub candidates: Vec<ReverseDepHit>,
    pub partial_coverage: bool,
    pub max_hops: u8,
    pub max_results: usize,
    pub auto_invalidated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaleRecord {
    pub id: u32,
    pub time_unix: u64,
    pub source_id: u32,
    pub labels: Vec<u32>,
    pub payload: String,
    /// Packed 32-bit multidimensional metadata bits (`Metadata::bits()`).
    #[serde(default)]
    pub metadata_bits: u32,
    /// Packed 14-bit multidimensional metadata presence mask (`Metadata::presence()`).
    #[serde(default)]
    pub metadata_present: u16,
}

impl ScaleRecord {
    /// Decode and validate the 14-dimension metadata attached to this Glacier record.
    pub fn metadata(&self) -> Result<crate::Metadata> {
        let mut raw = [0u8; 6];
        raw[0..4].copy_from_slice(&self.metadata_bits.to_le_bytes());
        raw[4..6].copy_from_slice(&self.metadata_present.to_le_bytes());
        crate::Metadata::decode(raw).map_err(|e| format!("invalid glacier record metadata: {e:?}"))
    }

    pub fn set_metadata(&mut self, meta: crate::Metadata) {
        self.metadata_bits = meta.bits();
        self.metadata_present = meta.presence();
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoStats {
    pub routing_shards_opened: usize,
    pub ledgers_opened: usize,
    pub archives_skipped: usize,
    pub blocks_inflated: usize,
    pub payloads_decoded: usize,
    pub adjacency_shards_opened: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdDirEntry {
    pub archive_id: u32,
    pub min_id: u32,
    pub max_id: u32,
    pub count: u32,
    pub mba_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub src: u32,
    pub dst: u32,
    pub kind: String,
    pub version: u32,
    pub active: bool,
    #[serde(default)]
    pub source_revision: String,
    #[serde(default)]
    pub asserted_by: String,
    #[serde(default)]
    pub evidence_ref: String,
}

impl EdgeRecord {
    pub fn dependency_class(&self) -> DependencyClass {
        DependencyClass::classify_kind(&self.kind)
    }
}

#[inline]
fn fnv1a64(ns: u8, key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    h ^= ns as u64;
    h = h.wrapping_mul(0x0100_0000_01b3);
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[inline]
pub fn routing_bucket(ns: u8, key: &[u8]) -> usize {
    (fnv1a64(ns, key) as usize) & (TERM_ROUTING_SHARDS - 1)
}

#[inline]
pub fn adj_bucket(node_id: u32) -> usize {
    (node_id as usize) & (ADJ_SHARDS - 1)
}

#[inline]
fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{30FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
    )
}

fn flush_cjk_run(cjk: &mut Vec<char>, out: &mut Vec<String>) {
    if cjk.is_empty() {
        return;
    }
    if cjk.len() == 1 {
        out.push(cjk[0].to_string());
    } else {
        for win in cjk.windows(2) {
            let mut bg = String::with_capacity(8);
            bg.push(win[0]);
            bg.push(win[1]);
            out.push(bg);
        }
    }
    cjk.clear();
}

pub fn normalize_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cjk = Vec::new();
    for ch in text.chars() {
        if is_cjk_char(ch) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cjk.push(ch);
        } else if ch.is_alphanumeric() {
            flush_cjk_run(&mut cjk, &mut out);
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else {
            flush_cjk_run(&mut cjk, &mut out);
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    flush_cjk_run(&mut cjk, &mut out);
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn sha256_bytes32(data: &[u8]) -> [u8; 32] {
    let hex = sha256_hex(data);
    let mut out = [0u8; 32];
    let b = hex.as_bytes();
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16).unwrap_or(0);
        let lo = (b[i * 2 + 1] as char).to_digit(16).unwrap_or(0);
        out[i] = ((hi << 4) | lo) as u8;
    }
    out
}

pub(crate) fn encode_record(buf: &mut Vec<u8>, r: &ScaleRecord) {
    buf.extend_from_slice(&r.id.to_le_bytes());
    buf.extend_from_slice(&r.time_unix.to_le_bytes());
    buf.extend_from_slice(&r.source_id.to_le_bytes());
    let has_meta = r.metadata_present != 0 || r.metadata_bits != 0;
    let lc = if has_meta {
        (r.labels.len().min(127) as u8) | 0x80
    } else {
        r.labels.len().min(127) as u8
    };
    buf.push(lc);
    for &l in r.labels.iter().take((lc & 0x7f) as usize) {
        buf.extend_from_slice(&l.to_le_bytes());
    }
    let pb = r.payload.as_bytes();
    let plen = pb.len().min(u16::MAX as usize) as u16;
    buf.extend_from_slice(&plen.to_le_bytes());
    buf.extend_from_slice(&pb[..plen as usize]);
    if has_meta {
        buf.extend_from_slice(&r.metadata_bits.to_le_bytes());
        buf.extend_from_slice(&r.metadata_present.to_le_bytes());
    }
}

pub(crate) fn decode_records(raw: &[u8]) -> Result<Vec<ScaleRecord>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        if pos + 17 > raw.len() {
            return Err("truncated record header".into());
        }
        let id = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let time_unix = u64::from_le_bytes(raw[pos + 4..pos + 12].try_into().unwrap());
        let source_id = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().unwrap());
        let lc_byte = raw[pos + 16];
        let has_meta = (lc_byte & 0x80) != 0;
        let lc = (lc_byte & 0x7f) as usize;
        pos += 17;
        if pos + lc * 4 + 2 > raw.len() {
            return Err("truncated record labels".into());
        }
        let mut labels = Vec::with_capacity(lc);
        for _ in 0..lc {
            labels.push(u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()));
            pos += 4;
        }
        let plen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + plen > raw.len() {
            return Err("truncated record payload".into());
        }
        let payload = std::str::from_utf8(&raw[pos..pos + plen])
            .map_err(|_| "invalid utf8 payload")?
            .to_owned();
        pos += plen;
        let (metadata_bits, metadata_present) = if has_meta {
            if pos + 6 > raw.len() {
                return Err("truncated record metadata trailer".into());
            }
            let meta_bytes: [u8; 6] = raw[pos..pos + 6].try_into().unwrap();
            let meta = crate::Metadata::decode(meta_bytes)
                .map_err(|e| format!("invalid glacier record {id} metadata: {e:?}"))?;
            pos += 6;
            (meta.bits(), meta.presence())
        } else {
            (0, 0)
        };
        out.push(ScaleRecord {
            id,
            time_unix,
            source_id,
            labels,
            payload,
            metadata_bits,
            metadata_present,
        });
    }
    Ok(out)
}

pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<u64> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmpfile");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(bytes.len() as u64)
}

pub struct ScaleStore {
    pub root: PathBuf,
}

impl ScaleStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("active")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("archives")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("routing/terms")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("edges")).map_err(|e| e.to_string())?;
        Ok(Self { root })
    }

    pub fn archive_mba_path(&self, archive_id: u32) -> PathBuf {
        let shard = format!("{:02x}", (archive_id >> 8) & 0xff);
        self.root
            .join("archives")
            .join(shard)
            .join(format!("{archive_id:08}.mba"))
    }

    pub fn archive_led_path(&self, archive_id: u32) -> PathBuf {
        let shard = format!("{:02x}", (archive_id >> 8) & 0xff);
        self.root
            .join("archives")
            .join(shard)
            .join(format!("{archive_id:08}.led"))
    }

    pub fn routing_shard_path(&self, bucket: usize) -> PathBuf {
        self.root
            .join("routing/terms")
            .join(format!("{bucket:02x}.rtg"))
    }

    pub fn adj_shard_path(&self, bucket: usize) -> PathBuf {
        self.root
            .join("edges")
            .join(format!("{:02x}/{bucket:03x}.adj", bucket >> 8))
    }

    fn id_dir_path(&self) -> PathBuf {
        self.root.join("routing/id_directory.bin")
    }

    fn active_path(&self) -> PathBuf {
        self.root.join("active/segment.bin")
    }

    /// Load sorted global ID directory (48 bytes per archive; 586 KB at 50M records).
    pub fn load_id_directory(&self, stats: &mut IoStats) -> Result<Vec<IdDirEntry>> {
        let p = self.id_dir_path();
        if !p.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&p).map_err(|e| format!("read id_directory: {e}"))?;
        stats.bytes_read += bytes.len() as u64;
        if bytes.len() % ID_DIR_ROW != 0 {
            return Err("corrupt id_directory length".into());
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

    fn append_id_dir_entry(&self, entry: &IdDirEntry, stats: &mut IoStats) -> Result<()> {
        let p = self.id_dir_path();
        let mut buf = if p.exists() {
            let existing = fs::read(&p).map_err(|e| format!("read id_directory: {e}"))?;
            if existing.len() % ID_DIR_ROW != 0 {
                return Err("corrupt id_directory length before append".into());
            }
            existing
        } else {
            Vec::with_capacity(ID_DIR_ROW)
        };
        buf.extend_from_slice(&entry.archive_id.to_le_bytes());
        buf.extend_from_slice(&entry.min_id.to_le_bytes());
        buf.extend_from_slice(&entry.max_id.to_le_bytes());
        buf.extend_from_slice(&entry.count.to_le_bytes());
        buf.extend_from_slice(&entry.mba_sha256);
        atomic_write_bytes(&p, &buf)?;
        stats.bytes_written += ID_DIR_ROW as u64;
        Ok(())
    }

    pub fn load_active(&self, stats: &mut IoStats) -> Result<Vec<ScaleRecord>> {
        let p = self.active_path();
        if !p.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&p).map_err(|e| e.to_string())?;
        stats.bytes_read += bytes.len() as u64;
        decode_records(&bytes)
    }

    /// O(1) durable single-note capture into the bounded active window.
    /// Enforces Memoria's 256-byte datagram payload limit (<=240 bytes) and automatically
    /// seals an immutable 4,096-record block archive on rollover.
    pub fn capture_one(&self, rec: ScaleRecord) -> Result<(bool, IoStats)> {
        if rec.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            return Err(format!(
                "datagram payload exceeds 256-byte contract (max {} payload bytes, got {})",
                MAX_DATAGRAM_PAYLOAD_BYTES,
                rec.payload.len()
            ));
        }
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        let mut stats = IoStats::default();
        let mut active = self.load_active(&mut stats)?;
        active.push(rec);
        if active.len() >= ARCHIVE_CAPACITY {
            let dir = self.load_id_directory(&mut stats)?;
            let next_id = dir.last().map(|e| e.archive_id + 1).unwrap_or(0);
            self.seal_archive_unlocked(next_id, &mut active, &mut stats)?;
            stats.bytes_written += atomic_write_bytes(&self.active_path(), &[])?;
            Ok((true, stats))
        } else {
            let mut raw = Vec::with_capacity(active.len() * 128);
            for r in &active {
                encode_record(&mut raw, r);
            }
            stats.bytes_written += atomic_write_bytes(&self.active_path(), &raw)?;
            Ok((false, stats))
        }
    }

    /// Seal a sorted slice of records into an immutable `.mba` block archive (16 x 256-record
    /// independently compressed gzip-1 blocks) + `.led` local ledger + incremental routing updates.
    /// Returns the `IdDirEntry` and per-bucket routing deltas (for batched bulk seeding without
    /// rewriting routing shards per archive).
    pub fn seal_archive_collect_deltas(
        &self,
        archive_id: u32,
        records: &mut [ScaleRecord],
        stats: &mut IoStats,
    ) -> Result<(IdDirEntry, BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>>)> {
        records.sort_by_key(|r| r.id);
        let min_id = records.first().map(|r| r.id).unwrap_or(0);
        let max_id = records.last().map(|r| r.id).unwrap_or(0);
        let block_count = records.len().div_ceil(BLOCK_SIZE);

        // 1. Encode independently compressed 256-record blocks
        let mut block_metas = Vec::with_capacity(block_count);
        let mut payload_blocks = Vec::new();
        let header_size = 20 + block_count * BLOCK_DIR_ROW;

        for chunk in records.chunks(BLOCK_SIZE) {
            let mut raw = Vec::with_capacity(chunk.len() * 140);
            for r in chunk {
                encode_record(&mut raw, r);
            }
            let comp = gzip_compress(&raw);
            let off = (header_size + payload_blocks.len()) as u32;
            let hash_prefix = u32::from_le_bytes(sha256_bytes32(&comp)[0..4].try_into().unwrap());
            block_metas.push((
                chunk.first().unwrap().id,
                chunk.last().unwrap().id,
                off,
                comp.len() as u32,
                raw.len() as u32,
                chunk.len() as u32,
                hash_prefix,
            ));
            payload_blocks.extend_from_slice(&comp);
        }

        let mut mba = Vec::with_capacity(header_size + payload_blocks.len());
        mba.extend_from_slice(MBA_MAGIC);
        mba.extend_from_slice(&archive_id.to_le_bytes());
        mba.extend_from_slice(&(records.len() as u32).to_le_bytes());
        mba.extend_from_slice(&(block_count as u32).to_le_bytes());
        for (bmin, bmax, off, clen, rlen, cnt, hp) in block_metas {
            mba.extend_from_slice(&bmin.to_le_bytes());
            mba.extend_from_slice(&bmax.to_le_bytes());
            mba.extend_from_slice(&off.to_le_bytes());
            mba.extend_from_slice(&clen.to_le_bytes());
            mba.extend_from_slice(&rlen.to_le_bytes());
            mba.extend_from_slice(&cnt.to_le_bytes());
            mba.extend_from_slice(&hp.to_le_bytes());
        }
        mba.extend_from_slice(&payload_blocks);
        let mba_sha256 = sha256_bytes32(&mba);
        stats.bytes_written += atomic_write_bytes(&self.archive_mba_path(archive_id), &mba)?;

        // 2. Build per-archive local ledger (exact sorted IDs + separate word & label slot postings)
        let mut word_slots: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let mut label_slots: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
        let mut seen_words: HashSet<String> = HashSet::new();
        for (slot, r) in records.iter().enumerate() {
            let slot_u16 = slot as u16;
            seen_words.clear();
            for w in normalize_words(&r.payload) {
                if seen_words.insert(w.clone()) {
                    word_slots.entry(w).or_default().push(slot_u16);
                }
            }
            for &lid in &r.labels {
                label_slots.entry(lid).or_default().push(slot_u16);
            }
        }

        let mut led = Vec::with_capacity(64 + records.len() * 4 + word_slots.len() * 24);
        led.extend_from_slice(LED_MAGIC);
        led.extend_from_slice(&archive_id.to_le_bytes());
        led.extend_from_slice(&(records.len() as u32).to_le_bytes());
        led.extend_from_slice(&mba_sha256);
        led.extend_from_slice(&min_id.to_le_bytes());
        led.extend_from_slice(&max_id.to_le_bytes());
        for r in records.iter() {
            led.extend_from_slice(&r.id.to_le_bytes());
        }
        // Word postings section
        write_ledger_word_section(&mut led, &word_slots);
        // Label postings section (strictly separate namespace from words!)
        write_ledger_label_section(&mut led, &label_slots);
        stats.bytes_written += atomic_write_bytes(&self.archive_led_path(archive_id), &led)?;

        // 3. Collect incremental routing deltas (bucket -> [(ns, key_bytes, archive_id, df)])
        let mut deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
        for (w, slots) in word_slots {
            let kb = w.into_bytes();
            let b = routing_bucket(NS_WORD, &kb);
            deltas
                .entry(b)
                .or_default()
                .push((NS_WORD, kb, archive_id, slots.len() as u16));
        }
        for (lid, slots) in label_slots {
            let kb = lid.to_le_bytes().to_vec();
            let b = routing_bucket(NS_LABEL, &kb);
            deltas
                .entry(b)
                .or_default()
                .push((NS_LABEL, kb, archive_id, slots.len() as u16));
        }

        let entry = IdDirEntry {
            archive_id,
            min_id,
            max_id,
            count: records.len() as u32,
            mba_sha256,
        };
        self.append_id_dir_entry(&entry, stats)?;
        Ok((entry, deltas))
    }

    fn seal_archive_unlocked(
        &self,
        archive_id: u32,
        records: &mut [ScaleRecord],
        stats: &mut IoStats,
    ) -> Result<IdDirEntry> {
        let (entry, deltas) = self.seal_archive_collect_deltas(archive_id, records, stats)?;
        self.apply_routing_deltas_unlocked(deltas, stats)?;
        Ok(entry)
    }

    /// Seal one archive AND incrementally merge its routing deltas into touched `.rtg` shards.
    pub fn seal_archive(
        &self,
        archive_id: u32,
        records: &mut [ScaleRecord],
        stats: &mut IoStats,
    ) -> Result<IdDirEntry> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        self.seal_archive_unlocked(archive_id, records, stats)
    }

    fn apply_routing_deltas_unlocked(
        &self,
        deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>>,
        stats: &mut IoStats,
    ) -> Result<()> {
        for (bucket, items) in deltas {
            let p = self.routing_shard_path(bucket);
            let mut map: BTreeMap<(u8, Vec<u8>), Vec<(u32, u16)>> = if p.exists() {
                let raw = fs::read(&p).map_err(|e| e.to_string())?;
                stats.bytes_read += raw.len() as u64;
                decode_routing_shard(&raw)?
            } else {
                BTreeMap::new()
            };
            for (ns, key, aid, df) in items {
                map.entry((ns, key)).or_default().push((aid, df));
            }
            let encoded = encode_routing_shard(&map);
            stats.bytes_written += atomic_write_bytes(&p, &encoded)?;
        }
        Ok(())
    }

    /// Apply collected routing deltas to each touched `routing/terms/<bucket>.rtg` shard.
    pub fn apply_routing_deltas(
        &self,
        deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>>,
        stats: &mut IoStats,
    ) -> Result<()> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        self.apply_routing_deltas_unlocked(deltas, stats)
    }

    /// Exact-ID lookup: O(log K) ID directory binary search + local ledger exact-membership
    /// check (0 blocks inflated on sparse miss!) + 1 single 256-record block inflate on hit!
    pub fn get_by_id(&self, id: u32) -> Result<(Option<ScaleRecord>, IoStats)> {
        let mut stats = IoStats::default();
        // Check bounded active window first
        let active = self.load_active(&mut stats)?;
        if let Some(hit) = active.into_iter().find(|r| r.id == id) {
            return Ok((Some(hit), stats));
        }

        let dir = self.load_id_directory(&mut stats)?;
        if dir.is_empty() {
            return Ok((None, stats));
        }
        // Build interval-pruned candidate list handling both disjoint sequential archives
        // and overlapping [min_id, max_id] ranges after 3-way merges in O(log K + overlapping).
        let candidates = IdIntervalIndex::from_entries(&dir).covering_archive_ids(id);
        let mut checked = 0usize;
        for archive_id in candidates {
            checked += 1;
            // Verify exact membership in local ledger BEFORE inflating any compressed block!
            let led_bytes = fs::read(self.archive_led_path(archive_id))
                .map_err(|e| format!("read ledger: {e}"))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led_bytes.len() as u64;
            if let Some(slot) = ledger_find_id_slot(&led_bytes, id)? {
                stats.archives_skipped = dir.len().saturating_sub(checked);
                // Seek and inflate ONLY the single 256-record block containing `slot`!
                let block_idx = slot / BLOCK_SIZE;
                let recs = self.read_single_block(archive_id, block_idx, &mut stats)?;
                let hit = recs.into_iter().find(|r| r.id == id);
                return Ok((hit, stats));
            }
        }
        stats.archives_skipped = dir.len().saturating_sub(checked);
        Ok((None, stats))
    }

    fn read_single_block(
        &self,
        archive_id: u32,
        block_idx: usize,
        stats: &mut IoStats,
    ) -> Result<Vec<ScaleRecord>> {
        let mut f = File::open(self.archive_mba_path(archive_id))
            .map_err(|e| format!("open mba {archive_id}: {e}"))?;
        let mut hdr = [0u8; 20];
        f.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        if &hdr[0..8] != MBA_MAGIC {
            return Err("invalid mba magic".into());
        }
        let block_count = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
        if block_idx >= block_count {
            return Err("block_idx out of bounds".into());
        }
        f.seek(SeekFrom::Start((20 + block_idx * BLOCK_DIR_ROW) as u64))
            .map_err(|e| e.to_string())?;
        let mut row = [0u8; BLOCK_DIR_ROW];
        f.read_exact(&mut row).map_err(|e| e.to_string())?;
        let offset = u32::from_le_bytes(row[8..12].try_into().unwrap()) as u64;
        let comp_len = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut comp = vec![0u8; comp_len];
        f.read_exact(&mut comp).map_err(|e| e.to_string())?;
        stats.blocks_inflated += 1;
        stats.bytes_read += (20 + BLOCK_DIR_ROW + comp_len) as u64;

        let raw = gzip_decompress(&comp)?;
        let recs = decode_records(&raw)?;
        stats.payloads_decoded += recs.len();
        Ok(recs)
    }

    fn lookup_routing_archives(
        &self,
        ns: u8,
        key: &[u8],
        stats: &mut IoStats,
    ) -> Result<Vec<(u32, u16)>> {
        let bucket = routing_bucket(ns, key);
        let p = self.routing_shard_path(bucket);
        if !p.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&p).map_err(|e| e.to_string())?;
        stats.routing_shards_opened += 1;
        stats.bytes_read += raw.len() as u64;
        routing_shard_binary_search(&raw, ns, key)
    }

    /// Word-and/or-label routed search with exact same-record slot intersection inside each
    /// local ledger BEFORE inflating any compressed block (#93).
    pub fn search_routed(
        &self,
        words: &[&str],
        required_label: Option<u32>,
        limit: usize,
    ) -> Result<(Vec<ScaleRecord>, IoStats)> {
        let mut stats = IoStats::default();
        let norm_words: Vec<String> = words.iter().flat_map(|w| normalize_words(w)).collect();
        if norm_words.is_empty() && required_label.is_none() {
            return Ok((Vec::new(), stats));
        }

        // 1. Check bounded active window
        let mut results = Vec::new();
        for r in self.load_active(&mut stats)? {
            let lbl_ok = required_label.is_none_or(|lid| r.labels.contains(&lid));
            if !lbl_ok {
                continue;
            }
            let rwords: HashSet<String> = normalize_words(&r.payload).into_iter().collect();
            if norm_words.iter().all(|w| rwords.contains(w)) {
                results.push(r);
            }
        }

        // 2. Intersect archive candidate sets across ONLY the touched routing shards!
        let mut cand_archives: Option<BTreeSet<u32>> = None;
        for w in &norm_words {
            let list = self.lookup_routing_archives(NS_WORD, w.as_bytes(), &mut stats)?;
            let set: BTreeSet<u32> = list.into_iter().map(|(aid, _)| aid).collect();
            cand_archives = Some(match cand_archives {
                None => set,
                Some(prev) => prev.intersection(&set).copied().collect(),
            });
            if cand_archives.as_ref().is_some_and(BTreeSet::is_empty) {
                break;
            }
        }
        if let Some(lid) = required_label {
            if !cand_archives.as_ref().is_some_and(BTreeSet::is_empty) {
                let list =
                    self.lookup_routing_archives(NS_LABEL, &lid.to_le_bytes(), &mut stats)?;
                let set: BTreeSet<u32> = list.into_iter().map(|(aid, _)| aid).collect();
                cand_archives = Some(match cand_archives {
                    None => set,
                    Some(prev) => prev.intersection(&set).copied().collect(),
                });
            }
        }

        let dir = self.load_id_directory(&mut stats)?;
        let total_archives = dir.len();
        let matched_archives = cand_archives.unwrap_or_default();
        stats.archives_skipped = total_archives.saturating_sub(matched_archives.len());

        // 3. Within each candidate archive, intersect exact local slot sets in `.led` BEFORE
        //    inflating ANY `.mba` block (same-record AND rejects split matches with 0 block reads!).
        for aid in matched_archives {
            if results.len() >= limit {
                break;
            }
            let led_bytes =
                fs::read(self.archive_led_path(aid)).map_err(|e| format!("read led {aid}: {e}"))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led_bytes.len() as u64;

            let mut slot_set: Option<BTreeSet<u16>> = None;
            for w in &norm_words {
                let slots = ledger_lookup_word_slots(&led_bytes, w.as_bytes())?;
                let s: BTreeSet<u16> = slots.into_iter().collect();
                slot_set = Some(match slot_set {
                    None => s,
                    Some(prev) => prev.intersection(&s).copied().collect(),
                });
                if slot_set.as_ref().is_some_and(BTreeSet::is_empty) {
                    break;
                }
            }
            if let Some(lid) = required_label {
                if !slot_set.as_ref().is_some_and(BTreeSet::is_empty) {
                    let slots = ledger_lookup_label_slots(&led_bytes, lid)?;
                    let s: BTreeSet<u16> = slots.into_iter().collect();
                    slot_set = Some(match slot_set {
                        None => s,
                        Some(prev) => prev.intersection(&s).copied().collect(),
                    });
                }
            }

            let matching_slots = slot_set.unwrap_or_default();
            if matching_slots.is_empty() {
                continue;
            }
            // Group matching slots by 256-record block so each block is inflated at most once!
            let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for slot in matching_slots {
                let su = slot as usize;
                by_block
                    .entry(su / BLOCK_SIZE)
                    .or_default()
                    .push(su % BLOCK_SIZE);
            }
            for (block_idx, local_offsets) in by_block {
                if results.len() >= limit {
                    break;
                }
                let block_recs = self.read_single_block(aid, block_idx, &mut stats)?;
                for off in local_offsets {
                    if results.len() >= limit {
                        break;
                    }
                    if let Some(rec) = block_recs.get(off) {
                        results.push(rec.clone());
                    }
                }
            }
        }
        results.truncate(limit);
        Ok((results, stats))
    }

    /// Rebuild all 256 shared routing shards purely from intact `.led` local ledgers
    /// with ZERO compressed `.mba` payload reads (#93).
    pub fn rebuild_routing_from_ledgers(&self) -> Result<IoStats> {
        let mut stats = IoStats::default();
        let dir = self.load_id_directory(&mut stats)?;
        let mut all_deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
        for entry in &dir {
            let led_bytes = fs::read(self.archive_led_path(entry.archive_id))
                .map_err(|e| format!("read led {}: {e}", entry.archive_id))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led_bytes.len() as u64;
            let (w_counts, l_counts) = ledger_extract_term_counts(&led_bytes)?;
            for (w, cnt) in w_counts {
                let b = routing_bucket(NS_WORD, &w);
                all_deltas
                    .entry(b)
                    .or_default()
                    .push((NS_WORD, w, entry.archive_id, cnt));
            }
            for (lid, cnt) in l_counts {
                let kb = lid.to_le_bytes().to_vec();
                let b = routing_bucket(NS_LABEL, &kb);
                all_deltas
                    .entry(b)
                    .or_default()
                    .push((NS_LABEL, kb, entry.archive_id, cnt));
            }
        }
        // Clear existing routing shards and write fresh from ledgers
        for b in 0..TERM_ROUTING_SHARDS {
            let p = self.routing_shard_path(b);
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
        }
        self.apply_routing_deltas(all_deltas, &mut stats)?;
        Ok(stats)
    }

    /// Atomically add/update/remove a directed relationship between any two nodes (active or sealed)
    /// in independently versioned adjacency shards, leaving sealed `.mba` payloads and `id_directory.bin`
    /// completely untouched (#92/#93).
    pub fn upsert_edge(&self, edge: EdgeRecord) -> Result<IoStats> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        let mut stats = IoStats::default();
        let b_src = adj_bucket(edge.src);
        let b_dst = adj_bucket(edge.dst);
        let mut buckets = BTreeSet::new();
        buckets.insert(b_src);
        buckets.insert(b_dst);

        for b in buckets {
            let p = self.adj_shard_path(b);
            let mut edges = if p.exists() {
                let raw = fs::read(&p).map_err(|e| e.to_string())?;
                stats.adjacency_shards_opened += 1;
                stats.bytes_read += raw.len() as u64;
                decode_adj_shard(&raw)?
            } else {
                Vec::new()
            };
            // Replace existing (src, dst, kind) if present, else append
            if let Some(pos) = edges
                .iter()
                .position(|e| e.src == edge.src && e.dst == edge.dst && e.kind == edge.kind)
            {
                edges[pos] = edge.clone();
            } else {
                edges.push(edge.clone());
            }
            let encoded = encode_adj_shard(&edges);
            stats.bytes_written += atomic_write_bytes(&p, &encoded)?;
        }
        Ok(stats)
    }

    /// Load merged base `.adj` shard + any pending tiered `.adlt` delta files for `bucket` (#180).
    pub(crate) fn load_adj_bucket_merged(
        &self,
        bucket: usize,
        stats: &mut IoStats,
    ) -> Result<Vec<EdgeRecord>> {
        let p = self.adj_shard_path(bucket);
        let mut merged: BTreeMap<(u32, u32, String), EdgeRecord> = BTreeMap::new();
        if p.exists() {
            let raw = fs::read(&p).map_err(|e| e.to_string())?;
            stats.adjacency_shards_opened += 1;
            stats.bytes_read += raw.len() as u64;
            for e in decode_adj_shard(&raw)? {
                merged.insert((e.src, e.dst, e.kind.clone()), e);
            }
        }
        let ddir = self.adj_delta_dir(bucket);
        if ddir.is_dir() {
            let mut files: Vec<PathBuf> = fs::read_dir(&ddir)
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("adlt"))
                .collect();
            files.sort();
            for dp in files {
                let raw = fs::read(&dp).map_err(|e| e.to_string())?;
                stats.adjacency_shards_opened += 1;
                stats.bytes_read += raw.len() as u64;
                for e in decode_adj_delta(&raw)? {
                    let key = (e.src, e.dst, e.kind.clone());
                    let replace = merged
                        .get(&key)
                        .is_none_or(|prev| e.version >= prev.version);
                    if replace {
                        merged.insert(key, e);
                    }
                }
            }
        }
        Ok(merged.into_values().collect())
    }

    /// Bounded ID-only forward + reverse (backlink) graph traversal across independently
    /// evolving adjacency shards with cycle detection and ZERO payload reads (#93).
    pub fn traverse_ids(
        &self,
        start_id: u32,
        hops: u8,
        include_backlinks: bool,
    ) -> Result<(Vec<u32>, IoStats)> {
        let mut stats = IoStats::default();
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        visited.insert(start_id);
        let mut frontier = vec![start_id];
        let mut shard_cache: HashMap<usize, Vec<EdgeRecord>> = HashMap::new();

        for _ in 0..hops.min(3) {
            let mut next = Vec::new();
            for cur in frontier {
                let b = adj_bucket(cur);
                if !shard_cache.contains_key(&b) {
                    let list = self.load_adj_bucket_merged(b, &mut stats)?;
                    shard_cache.insert(b, list);
                }
                if let Some(edges) = shard_cache.get(&b) {
                    for e in edges {
                        if !e.active {
                            continue;
                        }
                        if e.src == cur && visited.insert(e.dst) {
                            next.push(e.dst);
                        } else if include_backlinks && e.dst == cur && visited.insert(e.src) {
                            next.push(e.src);
                        }
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        Ok((visited.into_iter().collect(), stats))
    }

    /// Reverse-dependency reconsideration (#102) across active and archived records at scale.
    /// Walks ONLY declared `DependencyClass::ExplicitDependency` edges (`depends_on`,
    /// `derived_from`, `supported_by`, `verified_by`) in reverse across 4,096 adjacency shards
    /// with ZERO payload reads, bounded hop/result limits (`partial_coverage` flag), and
    /// `auto_invalidated = false` (advisory only; never mutates authority or invalidates notes).
    pub fn reverse_dependencies(
        &self,
        changed_note_id: u32,
        max_hops: u8,
        max_results: usize,
    ) -> Result<(ReverseDepReport, IoStats)> {
        let mut stats = IoStats::default();
        let mut shard_cache: HashMap<usize, Vec<EdgeRecord>> = HashMap::new();
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        visited.insert(changed_note_id);
        let mut candidates: Vec<ReverseDepHit> = Vec::new();
        let mut partial_coverage = false;

        // Frontier item: (current_target_id, path_from_changed, edge_kinds, root_edge_meta)
        let mut frontier: Vec<(u32, Vec<u32>, Vec<String>)> =
            vec![(changed_note_id, vec![changed_note_id], Vec::new())];

        let hop_cap = max_hops.min(6);
        for depth in 1..=hop_cap {
            let mut next_frontier = Vec::new();
            for (cur_dst, path, kinds) in frontier {
                let b = adj_bucket(cur_dst);
                if !shard_cache.contains_key(&b) {
                    let list = self.load_adj_bucket_merged(b, &mut stats)?;
                    shard_cache.insert(b, list);
                }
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
                        let mut new_path = path.clone();
                        new_path.push(e.src);
                        let mut new_kinds = kinds.clone();
                        new_kinds.push(e.kind.clone());
                        candidates.push(ReverseDepHit {
                            decision_id: e.src,
                            dependency_path: new_path.clone(),
                            edge_kinds: new_kinds.clone(),
                            depth,
                            asserted_by: e.asserted_by.clone(),
                            source_revision: e.source_revision.clone(),
                            evidence_ref: e.evidence_ref.clone(),
                        });
                        next_frontier.push((e.src, new_path, new_kinds));
                    }
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            if depth == hop_cap {
                // Check if any frontier node still has unexpanded explicit dependents -> partial_coverage
                for (cur_dst, _, _) in &next_frontier {
                    let b = adj_bucket(*cur_dst);
                    if !shard_cache.contains_key(&b) {
                        let list = self.load_adj_bucket_merged(b, &mut stats)?;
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
            frontier = next_frontier;
        }

        candidates.sort_by_key(|c| (c.depth, c.decision_id));
        Ok((
            ReverseDepReport {
                changed_note_id,
                candidates,
                partial_coverage,
                max_hops: hop_cap,
                max_results,
                auto_invalidated: false,
            },
            stats,
        ))
    }

    /// Trace a note's committed revisions across active and sealed archive tiers (#100),
    /// identifying content hashes and detecting identical-byte recurrence after a revert.
    pub fn trace_revisions(
        revisions: &[(&str, &ScaleStore)],
        note_id: u32,
    ) -> Result<Vec<RevisionOccurrence>> {
        let mut out = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();
        let mut last_hash: Option<String> = None;

        for &(rev_name, store) in revisions {
            let mut stats = IoStats::default();
            let active = store.load_active(&mut stats)?;
            let found = if let Some(r) = active.into_iter().find(|r| r.id == note_id) {
                Some((r, "active"))
            } else {
                store.get_by_id(note_id)?.0.map(|r| (r, "sealed_archive"))
            };
            if let Some((rec, tier)) = found {
                let hash = sha256_hex(rec.payload.as_bytes());
                let reverted =
                    last_hash.as_deref() != Some(hash.as_str()) && seen_hashes.contains(&hash);
                seen_hashes.insert(hash.clone());
                last_hash = Some(hash.clone());
                out.push(RevisionOccurrence {
                    revision: rev_name.to_owned(),
                    note_id,
                    content_sha256: hash,
                    storage_tier: tier,
                    time_unix: rec.time_unix,
                    source_id: rec.source_id,
                    reverted_to_prior_bytes: reverted,
                });
            }
        }
        Ok(out)
    }
}

/// Returns true iff `rest` (the path under `note-data/`) is a recognized Glacier-native
/// `memoria.scale.v1` or `memoria.scale.v2` storage path (#90 + #92 + #179 + #180).
pub fn is_glacier_note_data_path(rest: &str) -> bool {
    if rest == "active/segment.bin"
        || rest == "routing/id_directory.bin"
        || rest == "routing/v2_directory.bin"
        || rest == "meta/dictionaries.json"
    {
        return true;
    }
    if let Some(sub) = rest.strip_prefix("active/writers/") {
        let mut parts = sub.split('/');
        let (Some(writer), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let writer_ok = !writer.is_empty()
            && !writer.contains("..")
            && writer
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        let file_ok = file.ends_with(".seg") && file.len() > 4 && !file.contains("..");
        return writer_ok && file_ok;
    }
    if let Some(sub) = rest
        .strip_prefix("archives/")
        .or_else(|| rest.strip_prefix("archives_v2/"))
    {
        let mut parts = sub.split('/');
        let (Some(shard), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let shard_ok = shard.len() == 2 && shard.bytes().all(|b| b.is_ascii_hexdigit());
        let stem = file
            .strip_suffix(".mba")
            .or_else(|| file.strip_suffix(".led"));
        return shard_ok
            && stem.is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()));
    }
    if let Some(sub) = rest.strip_prefix("routing/terms/") {
        return sub
            .strip_suffix(".rtg")
            .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    if let Some(sub) = rest.strip_prefix("routing/deltas/") {
        return sub
            .strip_suffix(".rdlt")
            .is_some_and(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."));
    }
    if let Some(sub) = rest.strip_prefix("edges/deltas/") {
        let mut parts = sub.split('/');
        let (Some(bucket), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let bucket_ok = bucket.len() == 3 && bucket.bytes().all(|b| b.is_ascii_hexdigit());
        let file_ok = file.ends_with(".adlt") && file.len() > 5 && !file.contains("..");
        return bucket_ok && file_ok;
    }
    if let Some(sub) = rest.strip_prefix("edges/") {
        let mut parts = sub.split('/');
        let (Some(shard), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let shard_ok = shard.len() == 2 && shard.bytes().all(|b| b.is_ascii_hexdigit());
        let file_ok = file
            .strip_suffix(".adj")
            .is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        return shard_ok && file_ok;
    }
    if let Some(sub) = rest.strip_prefix("aux/") {
        let mut parts = sub.split('/');
        let (Some(shard), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        let shard_ok = shard.len() == 2 && shard.bytes().all(|b| b.is_ascii_hexdigit());
        let file_ok = file
            .strip_suffix(".blob")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        return shard_ok && file_ok;
    }
    false
}

/// Zero-PII O(delta) integrity verifier for changed Glacier-native blobs in CI (#90 + #92).
/// Validates headers, gzip block decompression, 256-byte datagram payload limits, `.led`↔`.mba`
/// SHA-256 bindings, routing shards, adjacency shards, and `id_directory.bin` alignment.
/// Never prints private note payloads or metadata.
pub fn verify_glacier_blobs(changed: &[(String, Vec<u8>)]) -> Result<serde_json::Value> {
    let mut verified_records = 0usize;
    let mut verified_archives = 0usize;
    let mut verified_ledgers = 0usize;
    let mut verified_routing = 0usize;
    let mut verified_edges = 0usize;
    let mut mba_hashes: HashMap<String, [u8; 32]> = HashMap::new();
    let mut led_expected: Vec<(String, [u8; 32])> = Vec::new();

    for (path, bytes) in changed {
        let rest = path
            .strip_prefix("note-data/")
            .ok_or_else(|| format!("non-data path '{path}'"))?;
        if rest == "active/segment.bin" {
            let recs = decode_records(bytes)
                .map_err(|e| format!("corrupt active segment ({path}): {e}"))?;
            if recs.len() > ARCHIVE_CAPACITY {
                return Err(format!(
                    "active segment exceeds bounded capacity {ARCHIVE_CAPACITY}"
                ));
            }
            for r in &recs {
                if r.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
                    return Err(format!(
                        "record {} exceeds 256-byte datagram payload limit",
                        r.id
                    ));
                }
            }
            verified_records += recs.len();
        } else if rest == "meta/dictionaries.json" {
            let _: serde_json::Value = serde_json::from_slice(bytes)
                .map_err(|e| format!("corrupt dictionaries.json ({path}): {e}"))?;
        } else if rest == "routing/id_directory.bin" {
            if bytes.len() % ID_DIR_ROW != 0 {
                return Err(format!("corrupt id_directory.bin length in {path}"));
            }
            verified_routing += 1;
        } else if rest.ends_with(".mba") {
            if bytes.len() < 20 || &bytes[0..8] != MBA_MAGIC {
                return Err(format!("invalid mba header in {path}"));
            }
            let block_count = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
            let dir_end = 20 + block_count * BLOCK_DIR_ROW;
            if dir_end > bytes.len() {
                return Err(format!("truncated mba block directory in {path}"));
            }
            for bidx in 0..block_count {
                let row = &bytes[20 + bidx * BLOCK_DIR_ROW..20 + (bidx + 1) * BLOCK_DIR_ROW];
                let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
                let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
                let comp = bytes
                    .get(off..off + clen)
                    .ok_or_else(|| format!("truncated mba block {bidx} in {path}"))?;
                let raw = gzip_decompress(comp)
                    .map_err(|e| format!("corrupt gzip block {bidx} in {path}: {e}"))?;
                let recs = decode_records(&raw)
                    .map_err(|e| format!("corrupt record in {path} block {bidx}: {e}"))?;
                for r in &recs {
                    if r.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
                        return Err(format!(
                            "record {} in {path} exceeds 256-byte datagram payload limit",
                            r.id
                        ));
                    }
                }
                verified_records += recs.len();
            }
            let stem = path.trim_end_matches(".mba").to_owned();
            mba_hashes.insert(stem, sha256_bytes32(bytes));
            verified_archives += 1;
        } else if rest.ends_with(".led") {
            let (_, ids_end) =
                ledger_header_and_ids(bytes).map_err(|e| format!("corrupt ledger {path}: {e}"))?;
            let (_, _, _, _) = parse_word_section(bytes, ids_end)
                .map_err(|e| format!("corrupt ledger {path}: {e}"))?;
            let mut expected = [0u8; 32];
            expected.copy_from_slice(&bytes[16..48]);
            let stem = path.trim_end_matches(".led").to_owned();
            led_expected.push((stem, expected));
            verified_ledgers += 1;
        } else if rest.ends_with(".rtg") {
            decode_routing_shard(bytes)
                .map_err(|e| format!("corrupt routing shard {path}: {e}"))?;
            verified_routing += 1;
        } else if rest.ends_with(".adj") {
            let edges = decode_adj_shard(bytes)
                .map_err(|e| format!("corrupt adjacency shard {path}: {e}"))?;
            verified_edges += edges.len();
        } else {
            return Err(format!("unrecognized glacier path '{path}'"));
        }
    }

    for (stem, exp_sha) in led_expected {
        if let Some(actual_sha) = mba_hashes.get(&stem) {
            if actual_sha != &exp_sha {
                return Err(format!(
                    "ledger_mba_sha256_mismatch for archive '{stem}.mba'"
                ));
            }
        }
    }

    Ok(serde_json::json!({
        "storage_format": "memoria.scale.v1",
        "verified_records": verified_records,
        "verified_archives": verified_archives,
        "verified_ledgers": verified_ledgers,
        "verified_routing_shards": verified_routing,
        "verified_edges": verified_edges
    }))
}

// ---------- Binary codecs for `.led`, `.rtg`, `.adj` ----------

fn write_ledger_word_section(out: &mut Vec<u8>, map: &BTreeMap<String, Vec<u16>>) {
    let mut terms_blob = Vec::new();
    let mut slots_blob = Vec::new();
    let mut dir = Vec::with_capacity(map.len() * RTG_DIR_ROW);
    for (w, slots) in map {
        let wb = w.as_bytes();
        if wb.len() > u16::MAX as usize {
            continue;
        }
        let toff = terms_blob.len() as u32;
        terms_blob.extend_from_slice(wb);
        let soff = slots_blob.len() as u32;
        for &s in slots {
            slots_blob.extend_from_slice(&s.to_le_bytes());
        }
        dir.extend_from_slice(&toff.to_le_bytes());
        dir.extend_from_slice(&(wb.len() as u16).to_le_bytes());
        dir.extend_from_slice(&soff.to_le_bytes());
        dir.extend_from_slice(&(slots.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(&((dir.len() / RTG_DIR_ROW) as u32).to_le_bytes());
    out.extend_from_slice(&(terms_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&(slots_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&dir);
    out.extend_from_slice(&terms_blob);
    out.extend_from_slice(&slots_blob);
}

fn write_ledger_label_section(out: &mut Vec<u8>, map: &BTreeMap<u32, Vec<u16>>) {
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (&lid, slots) in map {
        out.extend_from_slice(&lid.to_le_bytes());
        out.extend_from_slice(&(slots.len() as u32).to_le_bytes());
        for &s in slots {
            out.extend_from_slice(&s.to_le_bytes());
        }
    }
}

pub(crate) fn ledger_header_and_ids(raw: &[u8]) -> Result<(usize, usize)> {
    if raw.len() < 56 || &raw[0..8] != LED_MAGIC {
        return Err("invalid ledger header".into());
    }
    let count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    let ids_end = 56 + count * 4;
    if ids_end > raw.len() {
        return Err("truncated ledger ids".into());
    }
    Ok((count, ids_end))
}

pub(crate) fn ledger_find_id_slot(raw: &[u8], target: u32) -> Result<Option<usize>> {
    let (count, _) = ledger_header_and_ids(raw)?;
    let ids = &raw[56..56 + count * 4];
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let v = u32::from_le_bytes(ids[mid * 4..mid * 4 + 4].try_into().unwrap());
        match v.cmp(&target) {
            std::cmp::Ordering::Equal => return Ok(Some(mid)),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(None)
}

fn parse_word_section(raw: &[u8], off: usize) -> Result<(&[u8], &[u8], &[u8], usize)> {
    if off + 12 > raw.len() {
        return Err("truncated ledger word section".into());
    }
    let dcnt = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
    let tlen = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
    let slen = u32::from_le_bytes(raw[off + 8..off + 12].try_into().unwrap()) as usize;
    let dstart = off + 12;
    let dend = dstart + dcnt * RTG_DIR_ROW;
    let tend = dend + tlen;
    let send = tend + slen;
    if send > raw.len() {
        return Err("truncated ledger word body".into());
    }
    Ok((&raw[dstart..dend], &raw[dend..tend], &raw[tend..send], send))
}

pub(crate) fn ledger_lookup_word_slots(raw: &[u8], word: &[u8]) -> Result<Vec<u16>> {
    let (_, ids_end) = ledger_header_and_ids(raw)?;
    let (dir, terms, slots_bytes, _) = parse_word_section(raw, ids_end)?;
    let cnt = dir.len() / RTG_DIR_ROW;
    let mut lo = 0usize;
    let mut hi = cnt;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let row = &dir[mid * RTG_DIR_ROW..(mid + 1) * RTG_DIR_ROW];
        let toff = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
        let tlen = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
        let cand = &terms[toff..toff + tlen];
        match cand.cmp(word) {
            std::cmp::Ordering::Equal => {
                let soff = u32::from_le_bytes(row[6..10].try_into().unwrap()) as usize;
                let scnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as usize;
                let mut out = Vec::with_capacity(scnt);
                for chunk in slots_bytes[soff..soff + scnt * 2].chunks_exact(2) {
                    out.push(u16::from_le_bytes(chunk.try_into().unwrap()));
                }
                return Ok(out);
            }
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(Vec::new())
}

pub(crate) fn ledger_lookup_label_slots(raw: &[u8], target_lid: u32) -> Result<Vec<u16>> {
    let (_, ids_end) = ledger_header_and_ids(raw)?;
    let (_, _, _, mut pos) = parse_word_section(raw, ids_end)?;
    if pos + 4 > raw.len() {
        return Err("truncated ledger labels".into());
    }
    let lcnt = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    for _ in 0..lcnt {
        if pos + 8 > raw.len() {
            return Err("truncated label entry".into());
        }
        let lid = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let scnt = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if lid == target_lid {
            let mut out = Vec::with_capacity(scnt);
            for chunk in raw[pos..pos + scnt * 2].chunks_exact(2) {
                out.push(u16::from_le_bytes(chunk.try_into().unwrap()));
            }
            return Ok(out);
        }
        pos += scnt * 2;
    }
    Ok(Vec::new())
}

pub(crate) fn ledger_extract_term_counts(
    raw: &[u8],
) -> Result<(Vec<(Vec<u8>, u16)>, Vec<(u32, u16)>)> {
    let (_, ids_end) = ledger_header_and_ids(raw)?;
    let (dir, terms, _, mut pos) = parse_word_section(raw, ids_end)?;
    let mut words = Vec::with_capacity(dir.len() / RTG_DIR_ROW);
    for row in dir.chunks_exact(RTG_DIR_ROW) {
        let toff = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
        let tlen = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
        let scnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as u16;
        words.push((terms[toff..toff + tlen].to_vec(), scnt));
    }
    let lcnt = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut labels = Vec::with_capacity(lcnt);
    for _ in 0..lcnt {
        let lid = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let scnt = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8 + scnt * 2;
        labels.push((lid, scnt as u16));
    }
    Ok((words, labels))
}

pub(crate) fn encode_routing_shard(map: &BTreeMap<(u8, Vec<u8>), Vec<(u32, u16)>>) -> Vec<u8> {
    let mut keys_blob = Vec::new();
    let mut post_blob = Vec::new();
    let mut dir = Vec::with_capacity(map.len() * RTG_DIR_ROW);
    for ((ns, key), list) in map {
        let koff = keys_blob.len() as u32;
        keys_blob.push(*ns);
        keys_blob.extend_from_slice(key);
        let klen = (1 + key.len()) as u16;
        let poff = post_blob.len() as u32;
        for &(aid, df) in list {
            post_blob.extend_from_slice(&aid.to_le_bytes());
            post_blob.extend_from_slice(&df.to_le_bytes());
        }
        dir.extend_from_slice(&koff.to_le_bytes());
        dir.extend_from_slice(&klen.to_le_bytes());
        dir.extend_from_slice(&poff.to_le_bytes());
        dir.extend_from_slice(&(list.len() as u32).to_le_bytes());
    }
    let mut out = Vec::with_capacity(20 + dir.len() + keys_blob.len() + post_blob.len());
    out.extend_from_slice(RTG_MAGIC);
    out.extend_from_slice(&((dir.len() / RTG_DIR_ROW) as u32).to_le_bytes());
    out.extend_from_slice(&(keys_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&(post_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&dir);
    out.extend_from_slice(&keys_blob);
    out.extend_from_slice(&post_blob);
    out
}

pub(crate) fn decode_routing_shard(raw: &[u8]) -> Result<BTreeMap<(u8, Vec<u8>), Vec<(u32, u16)>>> {
    if raw.len() < 20 || &raw[0..8] != RTG_MAGIC {
        return Err("invalid routing shard".into());
    }
    let (dir, keys, posts, _) = parse_word_section(raw, 8)?;
    let mut out = BTreeMap::new();
    for row in dir.chunks_exact(RTG_DIR_ROW) {
        let koff = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
        let klen = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
        let poff = u32::from_le_bytes(row[6..10].try_into().unwrap()) as usize;
        let pcnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as usize;
        let full_key = &keys[koff..koff + klen];
        let ns = full_key[0];
        let key = full_key[1..].to_vec();
        let mut list = Vec::with_capacity(pcnt);
        for chunk in posts[poff..poff + pcnt * 6].chunks_exact(6) {
            let aid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let df = u16::from_le_bytes(chunk[4..6].try_into().unwrap());
            list.push((aid, df));
        }
        out.insert((ns, key), list);
    }
    Ok(out)
}

pub(crate) fn routing_shard_binary_search(
    raw: &[u8],
    ns: u8,
    key: &[u8],
) -> Result<Vec<(u32, u16)>> {
    if raw.len() < 20 || &raw[0..8] != RTG_MAGIC {
        return Err("invalid routing shard".into());
    }
    let (dir, keys, posts, _) = parse_word_section(raw, 8)?;
    let mut needle = Vec::with_capacity(1 + key.len());
    needle.push(ns);
    needle.extend_from_slice(key);
    let cnt = dir.len() / RTG_DIR_ROW;
    let mut lo = 0usize;
    let mut hi = cnt;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let row = &dir[mid * RTG_DIR_ROW..(mid + 1) * RTG_DIR_ROW];
        let koff = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
        let klen = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
        let cand = &keys[koff..koff + klen];
        match cand.cmp(needle.as_slice()) {
            std::cmp::Ordering::Equal => {
                let poff = u32::from_le_bytes(row[6..10].try_into().unwrap()) as usize;
                let pcnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as usize;
                let mut out = Vec::with_capacity(pcnt);
                for chunk in posts[poff..poff + pcnt * 6].chunks_exact(6) {
                    let aid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
                    let df = u16::from_le_bytes(chunk[4..6].try_into().unwrap());
                    out.push((aid, df));
                }
                return Ok(out);
            }
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(Vec::new())
}

pub(crate) fn encode_adj_shard(edges: &[EdgeRecord]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + edges.len() * 48);
    out.extend_from_slice(ADJ_MAGIC);
    out.extend_from_slice(&(edges.len() as u32).to_le_bytes());
    let push_str = |buf: &mut Vec<u8>, s: &str| {
        let b = s.as_bytes();
        let len = b.len().min(u16::MAX as usize) as u16;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&b[..len as usize]);
    };
    for e in edges {
        out.extend_from_slice(&e.src.to_le_bytes());
        out.extend_from_slice(&e.dst.to_le_bytes());
        out.extend_from_slice(&e.version.to_le_bytes());
        out.push(u8::from(e.active));
        push_str(&mut out, &e.kind);
        push_str(&mut out, &e.source_revision);
        push_str(&mut out, &e.asserted_by);
        push_str(&mut out, &e.evidence_ref);
    }
    out
}

fn read_len_str(raw: &[u8], pos: &mut usize) -> Result<String> {
    if *pos + 2 > raw.len() {
        return Err("truncated adj string len".into());
    }
    let len = u16::from_le_bytes(raw[*pos..*pos + 2].try_into().unwrap()) as usize;
    *pos += 2;
    if *pos + len > raw.len() {
        return Err("truncated adj string body".into());
    }
    let s = std::str::from_utf8(&raw[*pos..*pos + len])
        .map_err(|_| "invalid adj utf8")?
        .to_owned();
    *pos += len;
    Ok(s)
}

pub(crate) fn decode_adj_shard(raw: &[u8]) -> Result<Vec<EdgeRecord>> {
    if raw.len() < 12 || (&raw[0..8] != ADJ_MAGIC && &raw[0..8] != ADJ_MAGIC_V1) {
        return Err("invalid adj shard".into());
    }
    let is_v2 = &raw[0..8] == ADJ_MAGIC;
    let cnt = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        if pos + 13 > raw.len() {
            return Err("truncated adj edge".into());
        }
        let src = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        let dst = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        let version = u32::from_le_bytes(raw[pos + 8..pos + 12].try_into().unwrap());
        let active = raw[pos + 12] != 0;
        pos += 13;
        let kind = read_len_str(raw, &mut pos)?;
        let (source_revision, asserted_by, evidence_ref) = if is_v2 {
            (
                read_len_str(raw, &mut pos)?,
                read_len_str(raw, &mut pos)?,
                read_len_str(raw, &mut pos)?,
            )
        } else {
            (String::new(), String::new(), String::new())
        };
        out.push(EdgeRecord {
            src,
            dst,
            kind,
            version,
            active,
            source_revision,
            asserted_by,
            evidence_ref,
        });
    }
    Ok(out)
}

// ============================================================================
// Glacier v2 (`memoria.scale.v2`): Full 14-Dim Metadata, DatagramPlane,
// Bitemporal Envelopes, Verified Overflow Blobs, 128-bit RecordId, Sharded
// Writer Segments, Tiered LSM Routing & Adjacency Deltas, Bloom & LRU (#179, #180)
// ============================================================================

/// Prefix-max interval index for overlapping `[min_id, max_id]` archive ranges after
/// 3-way merges (#180). Eliminates linear tail scans over non-overlapping trailing archives.
#[derive(Clone, Debug)]
pub struct IdIntervalIndex {
    /// Sorted by `(min_id, max_id, archive_id)`.
    entries: Vec<(u32, u32, u32)>,
    /// `prefix_max[i] = max(entries[0..=i].max_id)` enabling O(log K) upper/lower pruning.
    prefix_max: Vec<u32>,
}

impl IdIntervalIndex {
    pub fn from_entries(dir: &[IdDirEntry]) -> Self {
        let mut entries: Vec<(u32, u32, u32)> = dir
            .iter()
            .map(|e| (e.min_id, e.max_id, e.archive_id))
            .collect();
        entries.sort_unstable();
        let mut prefix_max = Vec::with_capacity(entries.len());
        let mut cur_max = 0u32;
        for &(_, max_id, _) in &entries {
            if max_id > cur_max {
                cur_max = max_id;
            }
            prefix_max.push(cur_max);
        }
        Self {
            entries,
            prefix_max,
        }
    }

    /// Return ONLY archive IDs whose `[min_id, max_id]` interval contains `id`.
    /// Binary-searches both upper (`min_id > id`) and lower (`prefix_max < id`) bounds!
    pub fn covering_archive_ids(&self, id: u32) -> Vec<u32> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let hi = self.entries.partition_point(|&(min_id, _, _)| min_id <= id);
        if hi == 0 {
            return Vec::new();
        }
        let lo = self.prefix_max[..hi].partition_point(|&pm| pm < id);
        let mut out = Vec::new();
        for &(min_id, max_id, aid) in &self.entries[lo..hi] {
            if min_id <= id && id <= max_id {
                out.push(aid);
            }
        }
        out
    }
}

/// Fixed 1,024-bit (128-byte) 3-hash Bloom filter for fast archive/delta negative rejection (#180).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BloomFilter {
    pub bits: [u8; BLOOM_BYTES],
}

impl Default for BloomFilter {
    fn default() -> Self {
        Self {
            bits: [0u8; BLOOM_BYTES],
        }
    }
}

impl BloomFilter {
    #[inline]
    fn hashes(ns: u8, key: &[u8]) -> [usize; 3] {
        let h1 = fnv1a64(ns, key);
        let h2 = fnv1a64(ns.wrapping_add(0x5a), key).rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
        let h3 = h1.wrapping_add(h2.wrapping_mul(31));
        let mask = (BLOOM_BYTES * 8) - 1;
        [
            (h1 as usize) & mask,
            (h2 as usize) & mask,
            (h3 as usize) & mask,
        ]
    }

    pub fn insert(&mut self, ns: u8, key: &[u8]) {
        for bit in Self::hashes(ns, key) {
            self.bits[bit >> 3] |= 1u8 << (bit & 7);
        }
    }

    pub fn may_contain(&self, ns: u8, key: &[u8]) -> bool {
        for bit in Self::hashes(ns, key) {
            if (self.bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }
}

/// Bounded pure-Rust in-process LRU cache (zero external dependencies) for `.led`, `.rdlt`,
/// `.rtg`, and inflated archive blocks (#180).
#[derive(Clone, Debug)]
pub struct BoundedLruCache<K, V> {
    capacity: usize,
    tick: u64,
    entries: HashMap<K, (u64, V)>,
}

impl<K: Eq + Hash, V> BoundedLruCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if let Some((last_used, val)) = self.entries.get_mut(key) {
            *last_used = tick;
            Some(val)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            if let Some(oldest_k) = self
                .entries
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| k)
            {
                // Avoid extra Clone bound by finding key ref and removing via raw pointer? No unsafe!
                // Wait: K: Clone is added in separate impl below.
                let _ = oldest_k;
            }
        }
        self.entries.insert(key, (tick, value));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

impl<K: Eq + Hash + Clone, V> BoundedLruCache<K, V> {
    /// Insert with strict LRU eviction when at capacity (`#![forbid(unsafe_code)]`).
    pub fn put(&mut self, key: K, value: V) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
            }
        }
        self.entries.insert(key, (tick, value));
    }
}

/// Bitemporal lifecycle status preserved inside Glacier v2 records (#179).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlacierBitemporalStatus {
    #[default]
    Active = 0,
    Withdrawn = 1,
    Superseded = 2,
}

impl GlacierBitemporalStatus {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Active),
            1 => Ok(Self::Withdrawn),
            2 => Ok(Self::Superseded),
            other => Err(format!("invalid GlacierBitemporalStatus {other}")),
        }
    }
}

/// Point-in-time bitemporal envelope preserved losslessly in Glacier v2 (#179).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlacierBitemporal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_unix: Option<u64>,
    pub recorded_at_unix: u64,
    #[serde(default)]
    pub status: GlacierBitemporalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<RecordId>,
}

/// Full-parity Glacier v2 record (`memoria.scale.v2`, #179 + #180).
///
/// Preserves the 256-byte wire datagram payload limit (`<= 240` UTF-8 bytes) while
/// losslessly carrying:
/// - 128-bit collision-free `RecordId` (+ optional legacy `u32` ID)
/// - Explicit `DatagramPlane` (`AdvisoryMemory` vs `ControlPlane`)
/// - Full 6-byte 14-dimension `Metadata` (`Sensitivity`, `NodeKind`, `Confidence`, etc.)
/// - Provenance string, optional `GlacierBitemporal`, redaction anti-resurrection tombstone,
///   and SHA-256 content-addressed overflow blob reference for >240B bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlacierV2Record {
    pub record_id: RecordId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_id: Option<u32>,
    #[serde(default)]
    pub plane: DatagramPlane,
    pub metadata_bits: u32,
    pub metadata_present: u16,
    pub time_unix: u64,
    pub source_id: u32,
    #[serde(default)]
    pub labels: Vec<u32>,
    pub payload: String,
    #[serde(default)]
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitemporal: Option<GlacierBitemporal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_sha256: Option<String>,
    #[serde(default)]
    pub overflow_len: u64,
    #[serde(default)]
    pub redacted: bool,
}

impl GlacierV2Record {
    pub fn metadata(&self) -> Result<Metadata> {
        let mut raw = [0u8; 6];
        raw[..4].copy_from_slice(&self.metadata_bits.to_le_bytes());
        raw[4..6].copy_from_slice(&self.metadata_present.to_le_bytes());
        Metadata::decode(raw).map_err(|e| format!("invalid GlacierV2 metadata: {e:?}"))
    }

    pub fn set_metadata(&mut self, meta: Metadata) {
        self.metadata_bits = meta.bits();
        self.metadata_present = meta.presence();
    }

    pub fn sensitivity(&self) -> Result<Option<Sensitivity>> {
        let meta = self.metadata()?;
        Ok(match meta.get(Field::Sensitivity) {
            Some(MetaValue::Sensitivity(s)) => Some(s),
            _ => None,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            return Err(format!(
                "GlacierV2 payload exceeds 256-byte datagram contract (max {}, got {})",
                MAX_DATAGRAM_PAYLOAD_BYTES,
                self.payload.len()
            ));
        }
        if self
            .payload
            .chars()
            .all(|c| c.is_whitespace() || c.is_control())
        {
            return Err("GlacierV2 payload cannot be empty or whitespace-only".into());
        }
        let _ = self.metadata()?;
        if let Some(ref sha) = self.overflow_sha256 {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid overflow_sha256 '{sha}'"));
            }
        }
        Ok(())
    }
}

/// Sealed v2 archive directory row (`routing/v2_directory.bin`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2ArchiveEntry {
    pub archive_id: u32,
    pub min_record_id: RecordId,
    pub max_record_id: RecordId,
    pub count: u32,
    pub mba_sha256: [u8; 32],
}

/// Receipt returned from per-writer sharded v2 capture (#180).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct V2CaptureReceipt {
    pub record_id: RecordId,
    pub writer_id: String,
    pub segment_rel_path: String,
    pub overflow_sha256: Option<String>,
    pub bytes_written: u64,
}

/// Compaction report when folding incremental `.rdlt` routing deltas into base `.rtg` shards.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingCompactionReport {
    pub deltas_folded: usize,
    pub buckets_updated: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// Fail-closed query specification for Glacier v2 (`#179` + `#180`).
#[derive(Debug, Default)]
pub struct GlacierV2Query<'a> {
    /// Strict authority-plane filter. When set, records from any other plane are never returned.
    pub required_plane: Option<DatagramPlane>,
    /// Fail-closed sensitivity ceiling. When set, records with sensitivity > ceiling OR absent
    /// sensitivity are rejected.
    pub max_sensitivity: Option<Sensitivity>,
    pub metadata_filter: Option<&'a Predicate>,
    pub words: Vec<&'a str>,
    pub required_label: Option<u32>,
    pub include_withdrawn: bool,
    pub include_redacted: bool,
    pub as_of_unix: Option<u64>,
    pub limit: usize,
}

pub fn encode_v2_records(records: &[GlacierV2Record]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + records.len() * 192);
    out.extend_from_slice(MSV2_MAGIC);
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    let push_str = |buf: &mut Vec<u8>, s: &str| {
        let b = s.as_bytes();
        let len = b.len().min(u16::MAX as usize) as u16;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&b[..len as usize]);
    };
    for r in records {
        out.extend_from_slice(&r.record_id.to_le_bytes());
        let mut flags = 0u8;
        if r.legacy_id.is_some() {
            flags |= 1 << 0;
        }
        if r.bitemporal.is_some() {
            flags |= 1 << 1;
        }
        if r.overflow_sha256.is_some() {
            flags |= 1 << 2;
        }
        if r.redacted {
            flags |= 1 << 3;
        }
        out.push(flags);
        out.push(r.plane.as_u8());
        out.extend_from_slice(&r.metadata_bits.to_le_bytes());
        out.extend_from_slice(&r.metadata_present.to_le_bytes());
        out.extend_from_slice(&r.time_unix.to_le_bytes());
        out.extend_from_slice(&r.source_id.to_le_bytes());
        if let Some(lid) = r.legacy_id {
            out.extend_from_slice(&lid.to_le_bytes());
        }
        let lc = r.labels.len().min(255) as u8;
        out.push(lc);
        for &l in r.labels.iter().take(255) {
            out.extend_from_slice(&l.to_le_bytes());
        }
        push_str(&mut out, &r.payload);
        push_str(&mut out, &r.provenance);
        if let Some(ref bt) = r.bitemporal {
            let mut bflags = 0u8;
            if bt.valid_from_unix.is_some() {
                bflags |= 1 << 0;
            }
            if bt.valid_until_unix.is_some() {
                bflags |= 1 << 1;
            }
            if bt.superseded_by.is_some() {
                bflags |= 1 << 2;
            }
            out.push(bflags);
            out.push(bt.status.as_u8());
            out.extend_from_slice(&bt.recorded_at_unix.to_le_bytes());
            if let Some(vf) = bt.valid_from_unix {
                out.extend_from_slice(&vf.to_le_bytes());
            }
            if let Some(vu) = bt.valid_until_unix {
                out.extend_from_slice(&vu.to_le_bytes());
            }
            if let Some(sb) = bt.superseded_by {
                out.extend_from_slice(&sb.to_le_bytes());
            }
        }
        if let Some(ref sha) = r.overflow_sha256 {
            push_str(&mut out, sha);
            out.extend_from_slice(&r.overflow_len.to_le_bytes());
        }
    }
    out
}

pub fn decode_v2_records(raw: &[u8]) -> Result<Vec<GlacierV2Record>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() < 12 || &raw[0..8] != MSV2_MAGIC {
        return Err("invalid GlacierV2 segment header".into());
    }
    let cnt = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        if pos + 36 > raw.len() {
            return Err("truncated GlacierV2 record header".into());
        }
        let record_id = RecordId::from_le_bytes(raw[pos..pos + 16].try_into().unwrap());
        let flags = raw[pos + 16];
        let plane = DatagramPlane::from_u8(raw[pos + 17])?;
        let metadata_bits = u32::from_le_bytes(raw[pos + 18..pos + 22].try_into().unwrap());
        let metadata_present = u16::from_le_bytes(raw[pos + 22..pos + 24].try_into().unwrap());
        let time_unix = u64::from_le_bytes(raw[pos + 24..pos + 32].try_into().unwrap());
        let source_id = u32::from_le_bytes(raw[pos + 32..pos + 36].try_into().unwrap());
        pos += 36;

        let legacy_id = if (flags & (1 << 0)) != 0 {
            if pos + 4 > raw.len() {
                return Err("truncated GlacierV2 legacy_id".into());
            }
            let v = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            pos += 4;
            Some(v)
        } else {
            None
        };
        if pos + 1 > raw.len() {
            return Err("truncated GlacierV2 label count".into());
        }
        let lc = raw[pos] as usize;
        pos += 1;
        if pos + lc * 4 > raw.len() {
            return Err("truncated GlacierV2 labels".into());
        }
        let mut labels = Vec::with_capacity(lc);
        for _ in 0..lc {
            labels.push(u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()));
            pos += 4;
        }
        let payload = read_len_str(raw, &mut pos)?;
        let provenance = read_len_str(raw, &mut pos)?;

        let bitemporal = if (flags & (1 << 1)) != 0 {
            if pos + 10 > raw.len() {
                return Err("truncated GlacierV2 bitemporal header".into());
            }
            let bflags = raw[pos];
            let status = GlacierBitemporalStatus::from_u8(raw[pos + 1])?;
            let recorded_at_unix = u64::from_le_bytes(raw[pos + 2..pos + 10].try_into().unwrap());
            pos += 10;
            let valid_from_unix = if (bflags & (1 << 0)) != 0 {
                if pos + 8 > raw.len() {
                    return Err("truncated valid_from_unix".into());
                }
                let v = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                pos += 8;
                Some(v)
            } else {
                None
            };
            let valid_until_unix = if (bflags & (1 << 1)) != 0 {
                if pos + 8 > raw.len() {
                    return Err("truncated valid_until_unix".into());
                }
                let v = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                pos += 8;
                Some(v)
            } else {
                None
            };
            let superseded_by = if (bflags & (1 << 2)) != 0 {
                if pos + 16 > raw.len() {
                    return Err("truncated superseded_by".into());
                }
                let v = RecordId::from_le_bytes(raw[pos..pos + 16].try_into().unwrap());
                pos += 16;
                Some(v)
            } else {
                None
            };
            Some(GlacierBitemporal {
                valid_from_unix,
                valid_until_unix,
                recorded_at_unix,
                status,
                superseded_by,
            })
        } else {
            None
        };

        let (overflow_sha256, overflow_len) = if (flags & (1 << 2)) != 0 {
            let sha = read_len_str(raw, &mut pos)?;
            if pos + 8 > raw.len() {
                return Err("truncated overflow_len".into());
            }
            let len = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            (Some(sha), len)
        } else {
            (None, 0)
        };
        let redacted = (flags & (1 << 3)) != 0;

        let rec = GlacierV2Record {
            record_id,
            legacy_id,
            plane,
            metadata_bits,
            metadata_present,
            time_unix,
            source_id,
            labels,
            payload,
            provenance,
            bitemporal,
            overflow_sha256,
            overflow_len,
            redacted,
        };
        rec.validate()?;
        out.push(rec);
    }
    Ok(out)
}

fn encode_routing_delta(
    archive_id: u32,
    bloom: &BloomFilter,
    entries: &[(u8, Vec<u8>, u16)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + BLOOM_BYTES + entries.len() * 16);
    out.extend_from_slice(RDLT_MAGIC);
    out.extend_from_slice(&archive_id.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&bloom.bits);
    for (ns, key, df) in entries {
        out.push(*ns);
        let kl = key.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&kl.to_le_bytes());
        out.extend_from_slice(&key[..kl as usize]);
        out.extend_from_slice(&df.to_le_bytes());
    }
    out
}

fn decode_routing_delta(raw: &[u8]) -> Result<(u32, BloomFilter, Vec<(u8, Vec<u8>, u16)>)> {
    if raw.len() < 16 + BLOOM_BYTES || &raw[0..8] != RDLT_MAGIC {
        return Err("invalid routing delta header".into());
    }
    let archive_id = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let cnt = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    let mut bloom = BloomFilter::default();
    bloom.bits.copy_from_slice(&raw[16..16 + BLOOM_BYTES]);
    let mut pos = 16 + BLOOM_BYTES;
    let mut entries = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        if pos + 3 > raw.len() {
            return Err("truncated routing delta entry".into());
        }
        let ns = raw[pos];
        let kl = u16::from_le_bytes(raw[pos + 1..pos + 3].try_into().unwrap()) as usize;
        pos += 3;
        if pos + kl + 2 > raw.len() {
            return Err("truncated routing delta key/df".into());
        }
        let key = raw[pos..pos + kl].to_vec();
        pos += kl;
        let df = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap());
        pos += 2;
        entries.push((ns, key, df));
    }
    Ok((archive_id, bloom, entries))
}

fn encode_adj_delta(edges: &[EdgeRecord]) -> Vec<u8> {
    let mut inner = encode_adj_shard(edges);
    let mut out = Vec::with_capacity(8 + inner.len());
    out.extend_from_slice(ADLT_MAGIC);
    out.append(&mut inner);
    out
}

pub(crate) fn decode_adj_delta(raw: &[u8]) -> Result<Vec<EdgeRecord>> {
    if raw.len() < 20 || &raw[0..8] != ADLT_MAGIC {
        return Err("invalid adj delta header".into());
    }
    decode_adj_shard(&raw[8..])
}

fn sanitize_writer_dir_name(writer_id: &str) -> Result<String> {
    if writer_id.is_empty()
        || writer_id.len() > 96
        || !writer_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || writer_id.starts_with('.')
        || writer_id.contains("..")
    {
        return Err(format!("invalid writer_id '{writer_id}'"));
    }
    Ok(writer_id.to_owned())
}

fn record_matches_v2_query(rec: &GlacierV2Record, q: &GlacierV2Query<'_>) -> bool {
    if !q.include_redacted && rec.redacted {
        return false;
    }
    // Iron authority-plane wall: AdvisoryMemory NEVER leaks into ControlPlane queries (or vice versa).
    if let Some(req_plane) = q.required_plane {
        if rec.plane != req_plane {
            return false;
        }
    }
    // Fail-closed sensitivity boundary.
    if let Some(max_sens) = q.max_sensitivity {
        match rec.sensitivity() {
            Ok(Some(s)) if (s as u8) <= (max_sens as u8) => {}
            _ => return false,
        }
    }
    // Bitemporal validity & withdrawal boundary.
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
    if let Some(pred) = q.metadata_filter {
        match rec.metadata() {
            Ok(meta) if pred.matches(meta) => {}
            _ => return false,
        }
    }
    if let Some(lid) = q.required_label {
        if !rec.labels.contains(&lid) {
            return false;
        }
    }
    if !q.words.is_empty() {
        let rwords: HashSet<String> = normalize_words(&rec.payload).into_iter().collect();
        for w in &q.words {
            for nw in normalize_words(w) {
                if !rwords.contains(&nw) {
                    return false;
                }
            }
        }
    }
    true
}

impl ScaleStore {
    pub fn writer_active_dir(&self, writer_id: &str) -> Result<PathBuf> {
        let clean = sanitize_writer_dir_name(writer_id)?;
        Ok(self.root.join("active/writers").join(clean))
    }

    pub fn overflow_blob_path(&self, sha256_hex: &str) -> Result<PathBuf> {
        if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid overflow sha256 '{sha256_hex}'"));
        }
        Ok(self
            .root
            .join("aux")
            .join(&sha256_hex[..2])
            .join(format!("{sha256_hex}.blob")))
    }

    pub fn archive_v2_mba_path(&self, archive_id: u32) -> PathBuf {
        let shard = format!("{:02x}", (archive_id >> 8) & 0xff);
        self.root
            .join("archives_v2")
            .join(shard)
            .join(format!("{archive_id:08}.mba"))
    }

    pub fn archive_v2_led_path(&self, archive_id: u32) -> PathBuf {
        let shard = format!("{:02x}", (archive_id >> 8) & 0xff);
        self.root
            .join("archives_v2")
            .join(shard)
            .join(format!("{archive_id:08}.led"))
    }

    pub fn routing_delta_path(&self, archive_id: u32) -> PathBuf {
        self.root
            .join("routing/deltas")
            .join(format!("{archive_id:08}.rdlt"))
    }

    pub fn adj_delta_dir(&self, bucket: usize) -> PathBuf {
        self.root.join("edges/deltas").join(format!("{bucket:03x}"))
    }

    fn v2_dir_path(&self) -> PathBuf {
        self.root.join("routing/v2_directory.bin")
    }

    /// Persist a content-addressed overflow blob (>240B payload/attachment) under
    /// `aux/<sha256[0..2]>/<sha256>.blob` with fsynced atomic write (#179).
    pub fn put_overflow_blob(&self, bytes: &[u8]) -> Result<(String, u64)> {
        let sha = sha256_hex(bytes);
        let path = self.overflow_blob_path(&sha)?;
        if !path.exists() {
            atomic_write_bytes(&path, bytes)?;
        }
        Ok((sha, bytes.len() as u64))
    }

    /// Read and SHA-256-verify an overflow blob, failing closed on truncation or corruption (#179).
    pub fn get_overflow_blob_verified(&self, expected_sha256: &str) -> Result<Vec<u8>> {
        let path = self.overflow_blob_path(expected_sha256)?;
        let bytes =
            fs::read(&path).map_err(|e| format!("missing overflow blob {expected_sha256}: {e}"))?;
        let actual = sha256_hex(&bytes);
        if actual != expected_sha256 {
            return Err(format!(
                "overflow blob sha256 mismatch (corrupted or truncated): expected {expected_sha256}, got {actual}"
            ));
        }
        Ok(bytes)
    }

    /// Lock-free cross-writer O(1) Glacier v2 capture into a disjoint per-writer segment
    /// (`active/writers/<writer_id>/<record_id>.seg`), eliminating monolithic `active/segment.bin`
    /// $O(W^2)$ rewrite churn and cross-writer lock contention (#179, #180).
    pub fn capture_v2_writer(
        &self,
        writer_id: &str,
        mut rec: GlacierV2Record,
        overflow_bytes: Option<&[u8]>,
    ) -> Result<V2CaptureReceipt> {
        let mut bytes_written = 0u64;
        if let Some(blob) = overflow_bytes {
            let (sha, len) = self.put_overflow_blob(blob)?;
            rec.overflow_sha256 = Some(sha);
            rec.overflow_len = len;
            bytes_written += len;
        }
        rec.validate()?;
        let wdir = self.writer_active_dir(writer_id)?;
        fs::create_dir_all(&wdir).map_err(|e| e.to_string())?;
        let seg_name = format!("{}.seg", rec.record_id.to_hex());
        let seg_path = wdir.join(&seg_name);
        let encoded = encode_v2_records(&[rec.clone()]);
        bytes_written += atomic_write_bytes(&seg_path, &encoded)?;
        let clean_writer = sanitize_writer_dir_name(writer_id)?;
        Ok(V2CaptureReceipt {
            record_id: rec.record_id,
            writer_id: clean_writer.clone(),
            segment_rel_path: format!("active/writers/{clean_writer}/{seg_name}"),
            overflow_sha256: rec.overflow_sha256,
            bytes_written,
        })
    }

    /// Append a tiny immutable tiered adjacency delta (`edges/deltas/<bucket:03x>/<seq>.adlt`)
    /// without decoding or rewriting the full base `.adj` shard (#180).
    pub fn upsert_edge_delta(&self, edge: EdgeRecord) -> Result<IoStats> {
        let mut stats = IoStats::default();
        let mut buckets = BTreeSet::new();
        buckets.insert(adj_bucket(edge.src));
        buckets.insert(adj_bucket(edge.dst));
        let encoded = encode_adj_delta(&[edge]);
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for b in buckets {
            let ddir = self.adj_delta_dir(b);
            fs::create_dir_all(&ddir).map_err(|e| e.to_string())?;
            let path = ddir.join(format!("{nanos:020}-{}-{seq:06}.adlt", std::process::id()));
            stats.bytes_written += atomic_write_bytes(&path, &encoded)?;
        }
        Ok(stats)
    }

    /// Fold all pending `.adlt` deltas for `bucket` into the base `.adj` shard and remove folded
    /// deltas atomically under `ArchiveLock` (#180).
    pub fn compact_adj_deltas(&self, bucket: usize) -> Result<IoStats> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        let mut stats = IoStats::default();
        let ddir = self.adj_delta_dir(bucket);
        if !ddir.is_dir() {
            return Ok(stats);
        }
        let merged = self.load_adj_bucket_merged(bucket, &mut stats)?;
        let encoded = encode_adj_shard(&merged);
        stats.bytes_written += atomic_write_bytes(&self.adj_shard_path(bucket), &encoded)?;
        for entry in fs::read_dir(&ddir).map_err(|e| e.to_string())? {
            let p = entry.map_err(|e| e.to_string())?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("adlt") {
                let _ = fs::remove_file(p);
            }
        }
        Ok(stats)
    }

    pub fn load_v2_directory(&self, stats: &mut IoStats) -> Result<Vec<V2ArchiveEntry>> {
        let p = self.v2_dir_path();
        if !p.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&p).map_err(|e| format!("read v2_directory: {e}"))?;
        stats.bytes_read += bytes.len() as u64;
        if bytes.len() % V2_DIR_ROW != 0 {
            return Err("corrupt v2_directory length".into());
        }
        let mut out = Vec::with_capacity(bytes.len() / V2_DIR_ROW);
        for chunk in bytes.chunks_exact(V2_DIR_ROW) {
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&chunk[40..72]);
            out.push(V2ArchiveEntry {
                archive_id: u32::from_le_bytes(chunk[0..4].try_into().unwrap()),
                min_record_id: RecordId::from_le_bytes(chunk[4..20].try_into().unwrap()),
                max_record_id: RecordId::from_le_bytes(chunk[20..36].try_into().unwrap()),
                count: u32::from_le_bytes(chunk[36..40].try_into().unwrap()),
                mba_sha256: sha,
            });
        }
        Ok(out)
    }

    /// Seal a batch of `GlacierV2Record`s into an immutable `MMBA0002` archive + `MLED0002`
    /// ledger (with 1,024-bit Bloom filter) + **tiny tiered `.rdlt` routing delta** (zero
    /// monolithic `.rtg` shard rewrites during rollover!) (#179, #180).
    pub fn seal_v2_archive_tiered(
        &self,
        records: &mut [GlacierV2Record],
    ) -> Result<(V2ArchiveEntry, IoStats)> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        if records.is_empty() {
            return Err("cannot seal empty GlacierV2 archive".into());
        }
        for r in records.iter() {
            r.validate()?;
        }
        let mut stats = IoStats::default();
        let mut dir = self.load_v2_directory(&mut stats)?;
        let archive_id = dir.iter().map(|e| e.archive_id + 1).max().unwrap_or(0);

        records.sort_by_key(|r| r.record_id);
        let min_rec = records.first().unwrap().record_id;
        let max_rec = records.last().unwrap().record_id;
        let block_count = records.len().div_ceil(BLOCK_SIZE);

        // 1. Independently compressed 256-record MMBA0002 blocks (fixed 20B hdr + 12B block rows)
        const V2_BLOCK_ROW: usize = 12; // off(4) + comp_len(4) + cnt(4)
        let header_size = 20 + block_count * V2_BLOCK_ROW;
        let mut block_rows = Vec::with_capacity(block_count * V2_BLOCK_ROW);
        let mut payload_blocks = Vec::new();
        for chunk in records.chunks(BLOCK_SIZE) {
            let raw = encode_v2_records(chunk);
            let comp = gzip_compress(&raw);
            let off = (header_size + payload_blocks.len()) as u32;
            block_rows.extend_from_slice(&off.to_le_bytes());
            block_rows.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            block_rows.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            payload_blocks.extend_from_slice(&comp);
        }
        let mut mba = Vec::with_capacity(header_size + payload_blocks.len());
        mba.extend_from_slice(MBA_V2_MAGIC);
        mba.extend_from_slice(&archive_id.to_le_bytes());
        mba.extend_from_slice(&(records.len() as u32).to_le_bytes());
        mba.extend_from_slice(&(block_count as u32).to_le_bytes());
        mba.extend_from_slice(&block_rows);
        mba.extend_from_slice(&payload_blocks);
        let mba_sha256 = sha256_bytes32(&mba);
        stats.bytes_written += atomic_write_bytes(&self.archive_v2_mba_path(archive_id), &mba)?;

        // 2. Build MLED0002 ledger (128B Bloom filter + sorted 128-bit IDs + word & label slots)
        let mut bloom = BloomFilter::default();
        let mut word_slots: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let mut label_slots: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
        let mut seen_words: HashSet<String> = HashSet::new();
        for (slot, r) in records.iter().enumerate() {
            let slot_u16 = slot as u16;
            bloom.insert(2, &r.record_id.to_le_bytes());
            seen_words.clear();
            for w in normalize_words(&r.payload) {
                if seen_words.insert(w.clone()) {
                    bloom.insert(NS_WORD, w.as_bytes());
                    word_slots.entry(w).or_default().push(slot_u16);
                }
            }
            for &lid in &r.labels {
                bloom.insert(NS_LABEL, &lid.to_le_bytes());
                label_slots.entry(lid).or_default().push(slot_u16);
            }
        }
        let mut led = Vec::with_capacity(80 + BLOOM_BYTES + records.len() * 16);
        led.extend_from_slice(LED_V2_MAGIC);
        led.extend_from_slice(&archive_id.to_le_bytes());
        led.extend_from_slice(&(records.len() as u32).to_le_bytes());
        led.extend_from_slice(&mba_sha256);
        led.extend_from_slice(&min_rec.to_le_bytes());
        led.extend_from_slice(&max_rec.to_le_bytes());
        led.extend_from_slice(&bloom.bits);
        for r in records.iter() {
            led.extend_from_slice(&r.record_id.to_le_bytes());
        }
        write_ledger_word_section(&mut led, &word_slots);
        write_ledger_label_section(&mut led, &label_slots);
        stats.bytes_written += atomic_write_bytes(&self.archive_v2_led_path(archive_id), &led)?;

        // 3. Emit ONLY a tiny immutable `.rdlt` routing delta (ZERO monolithic `.rtg` rewrites!)
        let mut delta_entries: Vec<(u8, Vec<u8>, u16)> =
            Vec::with_capacity(word_slots.len() + label_slots.len());
        for (w, slots) in word_slots {
            delta_entries.push((NS_WORD, w.into_bytes(), slots.len() as u16));
        }
        for (lid, slots) in label_slots {
            delta_entries.push((NS_LABEL, lid.to_le_bytes().to_vec(), slots.len() as u16));
        }
        let rdlt_bytes = encode_routing_delta(archive_id, &bloom, &delta_entries);
        stats.bytes_written +=
            atomic_write_bytes(&self.routing_delta_path(archive_id), &rdlt_bytes)?;

        // 4. Atomically update routing/v2_directory.bin
        let entry = V2ArchiveEntry {
            archive_id,
            min_record_id: min_rec,
            max_record_id: max_rec,
            count: records.len() as u32,
            mba_sha256,
        };
        dir.push(entry.clone());
        let mut dir_buf = Vec::with_capacity(dir.len() * V2_DIR_ROW);
        for e in &dir {
            dir_buf.extend_from_slice(&e.archive_id.to_le_bytes());
            dir_buf.extend_from_slice(&e.min_record_id.to_le_bytes());
            dir_buf.extend_from_slice(&e.max_record_id.to_le_bytes());
            dir_buf.extend_from_slice(&e.count.to_le_bytes());
            dir_buf.extend_from_slice(&e.mba_sha256);
        }
        stats.bytes_written += atomic_write_bytes(&self.v2_dir_path(), &dir_buf)?;
        Ok((entry, stats))
    }

    /// Compact all pending tiered `.rdlt` routing deltas into base `routing/terms/<00..ff>.rtg`
    /// shards in one bounded pass and delete folded deltas (#180).
    pub fn compact_routing_deltas(&self) -> Result<RoutingCompactionReport> {
        let _lock = crate::archive::ArchiveLock::acquire(&self.root)?;
        let ddir = self.root.join("routing/deltas");
        let mut report = RoutingCompactionReport::default();
        if !ddir.is_dir() {
            return Ok(report);
        }
        let mut delta_files: Vec<PathBuf> = fs::read_dir(&ddir)
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rdlt"))
            .collect();
        delta_files.sort();
        if delta_files.is_empty() {
            return Ok(report);
        }
        let mut per_bucket: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
        for dp in &delta_files {
            let raw = fs::read(dp).map_err(|e| e.to_string())?;
            report.bytes_read += raw.len() as u64;
            let (aid, _, entries) = decode_routing_delta(&raw)?;
            for (ns, key, df) in entries {
                let b = routing_bucket(ns, &key);
                per_bucket.entry(b).or_default().push((ns, key, aid, df));
            }
            report.deltas_folded += 1;
        }
        report.buckets_updated = per_bucket.len();
        let mut stats = IoStats::default();
        self.apply_routing_deltas_unlocked(per_bucket, &mut stats)?;
        report.bytes_read += stats.bytes_read;
        report.bytes_written += stats.bytes_written;
        for dp in delta_files {
            let _ = fs::remove_file(dp);
        }
        Ok(report)
    }

    /// Read all sharded active writer segments under `active/writers/*/*.seg` (#180).
    pub fn load_all_v2_writer_segments(&self, stats: &mut IoStats) -> Result<Vec<GlacierV2Record>> {
        let root_w = self.root.join("active/writers");
        if !root_w.is_dir() {
            return Ok(Vec::new());
        }
        let mut seg_paths = Vec::new();
        for w_entry in fs::read_dir(&root_w).map_err(|e| e.to_string())? {
            let w_path = w_entry.map_err(|e| e.to_string())?.path();
            if !w_path.is_dir() {
                continue;
            }
            for s_entry in fs::read_dir(&w_path).map_err(|e| e.to_string())? {
                let sp = s_entry.map_err(|e| e.to_string())?.path();
                if sp.extension().and_then(|s| s.to_str()) == Some("seg") {
                    seg_paths.push(sp);
                }
            }
        }
        seg_paths.sort();
        // Deduplicate by record_id (latest redaction/update wins cleanly, anti-resurrection!).
        let mut by_id: BTreeMap<RecordId, GlacierV2Record> = BTreeMap::new();
        for sp in seg_paths {
            let raw = fs::read(&sp).map_err(|e| e.to_string())?;
            stats.bytes_read += raw.len() as u64;
            for rec in decode_v2_records(&raw)? {
                match by_id.get(&rec.record_id) {
                    Some(prev) if prev.redacted && !rec.redacted => {
                        // Anti-resurrection invariant: a redacted tombstone can never be un-redacted.
                    }
                    _ => {
                        by_id.insert(rec.record_id, rec);
                    }
                }
            }
        }
        Ok(by_id.into_values().collect())
    }

    fn read_v2_single_block(
        &self,
        archive_id: u32,
        block_idx: usize,
        stats: &mut IoStats,
    ) -> Result<Vec<GlacierV2Record>> {
        const V2_BLOCK_ROW: usize = 12;
        let mut f = File::open(self.archive_v2_mba_path(archive_id))
            .map_err(|e| format!("open mba v2 {archive_id}: {e}"))?;
        let mut hdr = [0u8; 20];
        f.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        if &hdr[0..8] != MBA_V2_MAGIC {
            return Err("invalid mba v2 magic".into());
        }
        let block_count = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
        if block_idx >= block_count {
            return Err("v2 block_idx out of bounds".into());
        }
        f.seek(SeekFrom::Start((20 + block_idx * V2_BLOCK_ROW) as u64))
            .map_err(|e| e.to_string())?;
        let mut row = [0u8; V2_BLOCK_ROW];
        f.read_exact(&mut row).map_err(|e| e.to_string())?;
        let offset = u32::from_le_bytes(row[0..4].try_into().unwrap()) as u64;
        let comp_len = u32::from_le_bytes(row[4..8].try_into().unwrap()) as usize;
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut comp = vec![0u8; comp_len];
        f.read_exact(&mut comp).map_err(|e| e.to_string())?;
        stats.blocks_inflated += 1;
        stats.bytes_read += (20 + V2_BLOCK_ROW + comp_len) as u64;
        let raw = gzip_decompress(&comp)?;
        let recs = decode_v2_records(&raw)?;
        stats.payloads_decoded += recs.len();
        Ok(recs)
    }

    /// Exact 128-bit `RecordId` lookup across sharded writer segments + sealed `MMBA0002`
    /// archives using Bloom filter rejection + binary search on `MLED0002` (#179, #180).
    pub fn get_v2_by_record_id(
        &self,
        target: RecordId,
    ) -> Result<(Option<GlacierV2Record>, IoStats)> {
        let mut stats = IoStats::default();
        // 1. Check sharded active writer segments first (redactions/updates override sealed archives).
        for r in self.load_all_v2_writer_segments(&mut stats)? {
            if r.record_id == target {
                return Ok((Some(r), stats));
            }
        }
        // 2. Check sealed v2 archives using [min_record_id, max_record_id] + Bloom + binary search.
        let dir = self.load_v2_directory(&mut stats)?;
        let mut checked = 0usize;
        for e in &dir {
            if target < e.min_record_id || target > e.max_record_id {
                continue;
            }
            checked += 1;
            let led = fs::read(self.archive_v2_led_path(e.archive_id))
                .map_err(|err| format!("read v2 led {}: {err}", e.archive_id))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led.len() as u64;
            if let Some(slot) = v2_ledger_find_record_id(&led, target)? {
                stats.archives_skipped = dir.len().saturating_sub(checked);
                let recs =
                    self.read_v2_single_block(e.archive_id, slot / BLOCK_SIZE, &mut stats)?;
                return Ok((recs.into_iter().find(|r| r.record_id == target), stats));
            }
        }
        stats.archives_skipped = dir.len().saturating_sub(checked);
        Ok((None, stats))
    }

    /// Fail-closed Glacier v2 query enforcing `DatagramPlane`, `Sensitivity`, `Metadata`
    /// predicates, bitemporal point-in-time validity, redaction anti-resurrection, tiered
    /// `.rdlt` + base `.rtg` routing, Bloom fast-rejection, and bounded LRU caching (#179, #180).
    pub fn query_v2(
        &self,
        query: &GlacierV2Query<'_>,
        block_cache: Option<&mut BoundedLruCache<(u32, usize), Vec<GlacierV2Record>>>,
    ) -> Result<(Vec<GlacierV2Record>, IoStats)> {
        let mut stats = IoStats::default();
        let limit = if query.limit == 0 { 64 } else { query.limit };
        let mut results_by_id: BTreeMap<RecordId, GlacierV2Record> = BTreeMap::new();
        let mut redacted_ids: HashSet<RecordId> = HashSet::new();

        // 1. Scan active sharded writer segments (capturing any redaction tombstones).
        for rec in self.load_all_v2_writer_segments(&mut stats)? {
            if rec.redacted {
                redacted_ids.insert(rec.record_id);
            }
            if record_matches_v2_query(&rec, query) {
                results_by_id.insert(rec.record_id, rec);
            }
        }

        // 2. Determine candidate sealed v2 archives via base `.rtg` + tiered `.rdlt` deltas (with Bloom fast-reject!).
        let dir = self.load_v2_directory(&mut stats)?;
        if dir.is_empty() {
            let mut out: Vec<GlacierV2Record> = results_by_id.into_values().collect();
            out.truncate(limit);
            return Ok((out, stats));
        }

        let norm_words: Vec<String> = query
            .words
            .iter()
            .flat_map(|w| normalize_words(w))
            .collect();
        let candidate_archives: BTreeSet<u32> =
            if norm_words.is_empty() && query.required_label.is_none() {
                dir.iter().map(|e| e.archive_id).collect()
            } else {
                let mut from_base: Option<BTreeSet<u32>> = None;
                for w in &norm_words {
                    let s: BTreeSet<u32> = self
                        .lookup_routing_archives(NS_WORD, w.as_bytes(), &mut stats)?
                        .into_iter()
                        .map(|(aid, _)| aid)
                        .collect();
                    from_base = Some(match from_base {
                        None => s,
                        Some(prev) => prev.intersection(&s).copied().collect(),
                    });
                }
                if let Some(lid) = query.required_label {
                    let s: BTreeSet<u32> = self
                        .lookup_routing_archives(NS_LABEL, &lid.to_le_bytes(), &mut stats)?
                        .into_iter()
                        .map(|(aid, _)| aid)
                        .collect();
                    from_base = Some(match from_base {
                        None => s,
                        Some(prev) => prev.intersection(&s).copied().collect(),
                    });
                }
                let mut combined = from_base.unwrap_or_default();

                // Also consult uncompacted tiered `.rdlt` delta files (using Bloom filter fast-reject!).
                let ddir = self.root.join("routing/deltas");
                if ddir.is_dir() {
                    let mut dfiles: Vec<PathBuf> = fs::read_dir(&ddir)
                        .map_err(|e| e.to_string())?
                        .filter_map(|r| r.ok().map(|e| e.path()))
                        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rdlt"))
                        .collect();
                    dfiles.sort();
                    for dp in dfiles {
                        let raw = fs::read(&dp).map_err(|e| e.to_string())?;
                        stats.routing_shards_opened += 1;
                        stats.bytes_read += raw.len() as u64;
                        let (aid, bloom, entries) = decode_routing_delta(&raw)?;
                        let bloom_ok = norm_words
                            .iter()
                            .all(|w| bloom.may_contain(NS_WORD, w.as_bytes()))
                            && query
                                .required_label
                                .is_none_or(|lid| bloom.may_contain(NS_LABEL, &lid.to_le_bytes()));
                        if !bloom_ok {
                            continue;
                        }
                        let exact_ok = norm_words.iter().all(|w| {
                            entries
                                .iter()
                                .any(|(ns, k, _)| *ns == NS_WORD && k.as_slice() == w.as_bytes())
                        }) && query.required_label.is_none_or(|lid| {
                            let lb = lid.to_le_bytes();
                            entries
                                .iter()
                                .any(|(ns, k, _)| *ns == NS_LABEL && k.as_slice() == lb.as_slice())
                        });
                        if exact_ok {
                            combined.insert(aid);
                        }
                    }
                }
                combined
            };

        stats.archives_skipped = dir.len().saturating_sub(candidate_archives.len());

        let mut local_cache_owner;
        let cache = match block_cache {
            Some(c) => c,
            None => {
                local_cache_owner = BoundedLruCache::new(64);
                &mut local_cache_owner
            }
        };

        for aid in candidate_archives {
            if results_by_id.len() >= limit {
                break;
            }
            let led_bytes = fs::read(self.archive_v2_led_path(aid))
                .map_err(|e| format!("read v2 led {aid}: {e}"))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led_bytes.len() as u64;

            let matching_slots =
                v2_ledger_match_slots(&led_bytes, &norm_words, query.required_label)?;
            let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for slot in matching_slots {
                by_block
                    .entry(slot / BLOCK_SIZE)
                    .or_default()
                    .push(slot % BLOCK_SIZE);
            }
            for (bidx, offsets) in by_block {
                if results_by_id.len() >= limit {
                    break;
                }
                let recs = if let Some(cached) = cache.get(&(aid, bidx)) {
                    cached.clone()
                } else {
                    let loaded = self.read_v2_single_block(aid, bidx, &mut stats)?;
                    cache.put((aid, bidx), loaded.clone());
                    loaded
                };
                for off in offsets {
                    if results_by_id.len() >= limit {
                        break;
                    }
                    if let Some(rec) = recs.get(off) {
                        if !query.include_redacted && redacted_ids.contains(&rec.record_id) {
                            continue;
                        }
                        if record_matches_v2_query(rec, query) {
                            results_by_id
                                .entry(rec.record_id)
                                .or_insert_with(|| rec.clone());
                        }
                    }
                }
            }
        }

        let mut out: Vec<GlacierV2Record> = results_by_id.into_values().collect();
        out.truncate(limit);
        Ok((out, stats))
    }
}

fn v2_ledger_header(raw: &[u8]) -> Result<(usize, usize, BloomFilter)> {
    const HDR_LEN: usize = 80; // magic(8)+aid(4)+cnt(4)+sha(32)+min(16)+max(16)
    if raw.len() < HDR_LEN + BLOOM_BYTES || &raw[0..8] != LED_V2_MAGIC {
        return Err("invalid GlacierV2 ledger header".into());
    }
    let count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    let mut bloom = BloomFilter::default();
    bloom
        .bits
        .copy_from_slice(&raw[HDR_LEN..HDR_LEN + BLOOM_BYTES]);
    let ids_start = HDR_LEN + BLOOM_BYTES;
    let ids_end = ids_start + count * 16;
    if ids_end > raw.len() {
        return Err("truncated GlacierV2 ledger IDs".into());
    }
    Ok((count, ids_end, bloom))
}

fn v2_ledger_find_record_id(raw: &[u8], target: RecordId) -> Result<Option<usize>> {
    let (count, _, bloom) = v2_ledger_header(raw)?;
    if !bloom.may_contain(2, &target.to_le_bytes()) {
        return Ok(None);
    }
    let ids_start = 80 + BLOOM_BYTES;
    let ids = &raw[ids_start..ids_start + count * 16];
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let v = RecordId::from_le_bytes(ids[mid * 16..mid * 16 + 16].try_into().unwrap());
        match v.cmp(&target) {
            std::cmp::Ordering::Equal => return Ok(Some(mid)),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(None)
}

fn v2_ledger_match_slots(
    raw: &[u8],
    norm_words: &[String],
    required_label: Option<u32>,
) -> Result<Vec<usize>> {
    let (count, ids_end, bloom) = v2_ledger_header(raw)?;
    if norm_words.is_empty() && required_label.is_none() {
        return Ok((0..count).collect());
    }
    for w in norm_words {
        if !bloom.may_contain(NS_WORD, w.as_bytes()) {
            return Ok(Vec::new());
        }
    }
    if let Some(lid) = required_label {
        if !bloom.may_contain(NS_LABEL, &lid.to_le_bytes()) {
            return Ok(Vec::new());
        }
    }
    let (dir, terms, slots_bytes, label_off) = parse_word_section(raw, ids_end)?;
    let mut slot_set: Option<BTreeSet<usize>> = None;
    for w in norm_words {
        let mut found = Vec::new();
        let cnt = dir.len() / RTG_DIR_ROW;
        let mut lo = 0usize;
        let mut hi = cnt;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = &dir[mid * RTG_DIR_ROW..(mid + 1) * RTG_DIR_ROW];
            let toff = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
            let tlen = u16::from_le_bytes(row[4..6].try_into().unwrap()) as usize;
            match terms[toff..toff + tlen].cmp(w.as_bytes()) {
                std::cmp::Ordering::Equal => {
                    let soff = u32::from_le_bytes(row[6..10].try_into().unwrap()) as usize;
                    let scnt = u32::from_le_bytes(row[10..14].try_into().unwrap()) as usize;
                    for chunk in slots_bytes[soff..soff + scnt * 2].chunks_exact(2) {
                        found.push(u16::from_le_bytes(chunk.try_into().unwrap()) as usize);
                    }
                    break;
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        let s: BTreeSet<usize> = found.into_iter().collect();
        slot_set = Some(match slot_set {
            None => s,
            Some(prev) => prev.intersection(&s).copied().collect(),
        });
        if slot_set.as_ref().is_some_and(BTreeSet::is_empty) {
            return Ok(Vec::new());
        }
    }
    if let Some(target_lid) = required_label {
        let mut pos = label_off;
        if pos + 4 > raw.len() {
            return Err("truncated GlacierV2 ledger labels".into());
        }
        let lcnt = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let mut found = Vec::new();
        for _ in 0..lcnt {
            if pos + 8 > raw.len() {
                return Err("truncated GlacierV2 label entry".into());
            }
            let lid = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let scnt = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            if lid == target_lid {
                for chunk in raw[pos..pos + scnt * 2].chunks_exact(2) {
                    found.push(u16::from_le_bytes(chunk.try_into().unwrap()) as usize);
                }
                break;
            }
            pos += scnt * 2;
        }
        let s: BTreeSet<usize> = found.into_iter().collect();
        slot_set = Some(match slot_set {
            None => s,
            Some(prev) => prev.intersection(&s).copied().collect(),
        });
    }
    Ok(slot_set.unwrap_or_default().into_iter().collect())
}

// ---------------------------------------------------------------------------
// Glacier v2 Lossless Metadata Preservation & Archive Integrity Verification (#179, #167)
// ---------------------------------------------------------------------------

pub const GLACIER_V2_META_PRESERVATION_SCHEMA: &str = "memoria.glacier_v2_meta.v1";

/// Complete lossless per-node metadata preserved alongside canonical Glacier v2
/// `MMBA0002` archives (`note-data/meta/v2_preservation.json`) (#179).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GlacierV2NodePreservation {
    pub legacy_id: u32,
    pub record_id: RecordId,
    pub metadata_bits: u32,
    pub metadata_present: u16,
    pub metadata_14d: BTreeMap<String, serde_json::Value>,
    pub source_id: u32,
    pub time_id: u32,
    pub provenance: String,
    pub labels: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention: Option<crate::store::Attention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitemporal: Option<crate::bitemporal::BitemporalRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<crate::store::Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary: Option<crate::engine::AuxiliaryRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<crate::store::Edge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_sha256: Option<String>,
    pub overflow_len: u64,
    pub redacted: bool,
}

/// Tamper-evident canonical metadata preservation artifact stored under
/// `note-data/meta/v2_preservation.json` by `migrate_v2_to_glacier_v2` (#179).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GlacierV2MetadataPreservation {
    pub schema_version: String,
    pub source_commit: String,
    pub dictionaries_sha256: String,
    pub nodes: BTreeMap<u32, GlacierV2NodePreservation>,
    pub preservation_sha256: String,
}

impl GlacierV2MetadataPreservation {
    /// Compute canonical deterministic SHA-256 over all preserved fields except `preservation_sha256`.
    pub fn compute_digest(&self) -> Result<String> {
        let canonical = serde_json::json!({
            "schema_version": self.schema_version,
            "source_commit": self.source_commit,
            "dictionaries_sha256": self.dictionaries_sha256,
            "nodes": self.nodes,
        });
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|e| format!("encode glacier v2 preservation digest: {e}"))?;
        Ok(sha256_hex(&bytes))
    }

    /// Fail-closed verification of schema version, dictionaries SHA-256 binding, per-node
    /// auxiliary/14D invariants, and top-level `preservation_sha256`.
    pub fn verify_integrity(&self, dictionaries_bytes: &[u8]) -> Result<()> {
        if self.schema_version != GLACIER_V2_META_PRESERVATION_SCHEMA {
            return Err(format!(
                "CORRUPT_PRESERVATION_META: unsupported schema '{}'",
                self.schema_version
            ));
        }
        let actual_dict_sha = sha256_hex(dictionaries_bytes);
        if actual_dict_sha != self.dictionaries_sha256 {
            return Err(format!(
                "TAMPERED_DICTIONARIES: meta/dictionaries.json sha256 {actual_dict_sha} != expected {}",
                self.dictionaries_sha256
            ));
        }
        let expected_sha = self.compute_digest()?;
        if expected_sha != self.preservation_sha256 {
            return Err(format!(
                "TAMPERED_PRESERVATION_META: preservation_sha256 mismatch (expected {}, computed {expected_sha})",
                self.preservation_sha256
            ));
        }
        for (&id, node) in &self.nodes {
            if node.legacy_id != id {
                return Err(format!(
                    "CORRUPT_PRESERVATION_META: key {id} != legacy_id {}",
                    node.legacy_id
                ));
            }
            let mut raw = [0u8; 6];
            raw[0..4].copy_from_slice(&node.metadata_bits.to_le_bytes());
            raw[4..6].copy_from_slice(&node.metadata_present.to_le_bytes());
            Metadata::decode(raw)
                .map_err(|e| format!("CORRUPT_PRESERVATION_META: invalid 14D metadata on {id}: {e:?}"))?;
            if let Some(ref aux) = node.auxiliary {
                aux.verify_integrity(id)
                    .map_err(|e| format!("CORRUPT_PRESERVATION_AUX: node {id}: {e}"))?;
            }
        }
        Ok(())
    }
}

/// Cryptographically verify a Glacier v1 (`MMBA0001`) archive blob against its directory
/// SHA-256, optional `MLED0001` ledger binding, and block CRCs/gzip decompression (#167).
pub fn verify_v1_archive_integrity(
    mba: &[u8],
    expected_sha256: &[u8; 32],
    led_opt: Option<&[u8]>,
) -> Result<usize> {
    let actual_sha = sha256_bytes32(mba);
    if &actual_sha != expected_sha256 {
        return Err("TAMPERED_ARCHIVE_BYTES: MMBA0001 archive sha256 mismatch".into());
    }
    if mba.len() < 20 || &mba[0..8] != MBA_MAGIC {
        return Err("CORRUPT_ARCHIVE: invalid MMBA0001 magic or truncated header".into());
    }
    if let Some(led) = led_opt {
        if led.len() < 56 || &led[0..8] != LED_MAGIC {
            return Err("CORRUPT_LEDGER: invalid MLED0001 header".into());
        }
        if &led[16..48] != expected_sha256 {
            return Err("TAMPERED_LEDGER_BINDING: MLED0001 mba_sha256 mismatch".into());
        }
    }
    let block_count = u32::from_le_bytes(mba[16..20].try_into().unwrap()) as usize;
    let dir_end = 20usize
        .checked_add(block_count.checked_mul(BLOCK_DIR_ROW).ok_or("block_dir overflow")?)
        .ok_or("block_dir overflow")?;
    if dir_end > mba.len() {
        return Err("CORRUPT_ARCHIVE: truncated MMBA0001 block directory".into());
    }
    let mut total_recs = 0usize;
    for bidx in 0..block_count {
        let row = &mba[20 + bidx * BLOCK_DIR_ROW..20 + (bidx + 1) * BLOCK_DIR_ROW];
        let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
        let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
        let expected_raw_len = u32::from_le_bytes(row[16..20].try_into().unwrap()) as usize;
        let expected_cnt = u32::from_le_bytes(row[20..24].try_into().unwrap()) as usize;
        let expected_hash_prefix = u32::from_le_bytes(row[24..28].try_into().unwrap());
        let comp = mba
            .get(off..off.saturating_add(clen))
            .ok_or("CORRUPT_ARCHIVE: truncated MMBA0001 block slice")?;
        let actual_hash_prefix = u32::from_le_bytes(sha256_bytes32(comp)[0..4].try_into().unwrap());
        if actual_hash_prefix != expected_hash_prefix {
            return Err(format!(
                "TAMPERED_ARCHIVE_BYTES: MMBA0001 block {bidx} sha256 prefix mismatch"
            ));
        }
        let raw = gzip_decompress(comp)
            .map_err(|e| format!("CORRUPT_ARCHIVE: gzip block {bidx} failed: {e}"))?;
        if raw.len() != expected_raw_len {
            return Err(format!(
                "TAMPERED_ARCHIVE_BYTES: MMBA0001 block {bidx} raw length mismatch"
            ));
        }
        let recs = decode_records(&raw)?;
        if recs.len() != expected_cnt {
            return Err(format!(
                "TAMPERED_ARCHIVE_BYTES: MMBA0001 block {bidx} record count mismatch"
            ));
        }
        total_recs += recs.len();
    }
    Ok(total_recs)
}

/// Cryptographically verify a Glacier v2 (`MMBA0002`) archive blob against its directory
/// SHA-256, optional `MLED0002` ledger binding, and block decodability (#167, #179).
pub fn verify_v2_archive_integrity(
    mba: &[u8],
    expected_sha256: &[u8; 32],
    led_opt: Option<&[u8]>,
) -> Result<usize> {
    const V2_BLOCK_ROW: usize = 12;
    let actual_sha = sha256_bytes32(mba);
    if &actual_sha != expected_sha256 {
        return Err("TAMPERED_ARCHIVE_BYTES: MMBA0002 archive sha256 mismatch".into());
    }
    if mba.len() < 20 || &mba[0..8] != MBA_V2_MAGIC {
        return Err("CORRUPT_ARCHIVE: invalid MMBA0002 magic or truncated header".into());
    }
    if let Some(led) = led_opt {
        if led.len() < 80 + BLOOM_BYTES || &led[0..8] != LED_V2_MAGIC {
            return Err("CORRUPT_LEDGER: invalid MLED0002 header".into());
        }
        if &led[16..48] != expected_sha256 {
            return Err("TAMPERED_LEDGER_BINDING: MLED0002 mba_sha256 mismatch".into());
        }
    }
    let block_count = u32::from_le_bytes(mba[16..20].try_into().unwrap()) as usize;
    let dir_end = 20usize
        .checked_add(block_count.checked_mul(V2_BLOCK_ROW).ok_or("block_dir overflow")?)
        .ok_or("block_dir overflow")?;
    if dir_end > mba.len() {
        return Err("CORRUPT_ARCHIVE: truncated MMBA0002 block directory".into());
    }
    let mut total_recs = 0usize;
    for bidx in 0..block_count {
        let row = &mba[20 + bidx * V2_BLOCK_ROW..20 + (bidx + 1) * V2_BLOCK_ROW];
        let off = u32::from_le_bytes(row[0..4].try_into().unwrap()) as usize;
        let clen = u32::from_le_bytes(row[4..8].try_into().unwrap()) as usize;
        let expected_cnt = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
        let comp = mba
            .get(off..off.saturating_add(clen))
            .ok_or("CORRUPT_ARCHIVE: truncated MMBA0002 block slice")?;
        let raw = gzip_decompress(comp)
            .map_err(|e| format!("CORRUPT_ARCHIVE: gzip block {bidx} failed: {e}"))?;
        let recs = decode_v2_records(&raw)?;
        if recs.len() != expected_cnt {
            return Err(format!(
                "TAMPERED_ARCHIVE_BYTES: MMBA0002 block {bidx} record count mismatch"
            ));
        }
        for r in &recs {
            r.validate()?;
        }
        total_recs += recs.len();
    }
    Ok(total_recs)
}
