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

use crate::codec::{gzip_compress, gzip_decompress, sha256_hex};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

pub const BLOCK_SIZE: usize = 256;
pub const BLOCKS_PER_ARCHIVE: usize = 16;
pub const ARCHIVE_CAPACITY: usize = BLOCK_SIZE * BLOCKS_PER_ARCHIVE; // 4,096 records
pub const TERM_ROUTING_SHARDS: usize = 256;
pub const ADJ_SHARDS: usize = 4096;
/// Preserves Memoria's canonical 256-byte datagram contract (16-byte header + <=240-byte payload).
pub const MAX_DATAGRAM_PAYLOAD_BYTES: usize = 240;

pub const SCALE_FORMAT_V1: &str = "memoria.scale.v1";
pub const SCALE_FORMAT_V2: &str = "memoria.scale.v2";

pub(crate) const MBA_MAGIC: &[u8; 8] = b"MMBA0001";
const RECORD_FLAG_HAS_META: u8 = 0x80;
const RECORD_FLAG_HAS_V2_EXT: u8 = 0x40;
const RECORD_LABEL_MASK: u8 = 0x3f;
const RECORD_V2_EXT_VERSION: u8 = 2;
const V2_EXT_FLAG_ATTENTION: u8 = 0x01;
const V2_EXT_FLAG_BITEMPORAL: u8 = 0x02;
const V2_EXT_FLAG_ATTACHMENTS: u8 = 0x04;
const V2_EXT_VALID_FLAGS: u8 =
    V2_EXT_FLAG_ATTENTION | V2_EXT_FLAG_BITEMPORAL | V2_EXT_FLAG_ATTACHMENTS;
const LED_MAGIC: &[u8; 8] = b"MLED0001";
const RTG_MAGIC: &[u8; 8] = b"MRTG0001";
const ADJ_MAGIC: &[u8; 8] = b"MADJ0002";
const ADJ_MAGIC_V1: &[u8; 8] = b"MADJ0001";
pub(crate) const ID_DIR_ROW: usize = 48; // archive_id(4) + min_id(4) + max_id(4) + count(4) + sha256(32)
pub const BLOCK_DIR_ROW: usize = 28; // min_id(4) + max_id(4) + off(4) + comp_len(4) + raw_len(4) + cnt(4) + crc(4)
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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
    /// Explicit authority-plane discriminator (`AdvisoryMemory` vs `ControlPlane`).
    #[serde(default)]
    pub plane: crate::DatagramPlane,
    /// Original v2 dictionary time ID (0 for legacy v1 records without a dictionary time ID).
    #[serde(default)]
    pub time_id: u32,
    /// Provenance reference (`Context::provenance`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provenance: String,
    /// Optional attention state (`Graph::attention`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention: Option<crate::store::Attention>,
    /// Optional bitemporal envelope (`Graph::bitemporal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitemporal: Option<crate::bitemporal::BitemporalRecord>,
    /// Optional attachments (`Graph::attachments`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<crate::store::Attachment>,
    /// Content-addressed Git blob OID for >240B overflow payload (`note-data/aux/<id>.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_blob_oid: Option<String>,
    /// SHA-256 hex digest for >240B overflow payload verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_sha256: Option<String>,
}

impl ScaleRecord {
    /// Raw 6-byte packed metadata wire trailer (`bits` LE u32 + `present` LE u16).
    pub fn metadata_raw_bytes(&self) -> [u8; 6] {
        let mut raw = [0u8; 6];
        raw[0..4].copy_from_slice(&self.metadata_bits.to_le_bytes());
        raw[4..6].copy_from_slice(&self.metadata_present.to_le_bytes());
        raw
    }

    /// Decode and validate the 14-dimension metadata attached to this Glacier record.
    pub fn metadata(&self) -> Result<crate::Metadata> {
        crate::Metadata::decode(self.metadata_raw_bytes())
            .map_err(|e| format!("invalid glacier record metadata: {e:?}"))
    }

    pub fn set_metadata(&mut self, meta: crate::Metadata) {
        self.metadata_bits = meta.bits();
        self.metadata_present = meta.presence();
    }

    /// Returns true if any `memoria.scale.v2` extension field is populated.
    pub fn has_v2_extension(&self) -> bool {
        self.plane != crate::DatagramPlane::AdvisoryMemory
            || self.time_id != 0
            || !self.provenance.is_empty()
            || self.attention.is_some()
            || self.bitemporal.is_some()
            || !self.attachments.is_empty()
            || self.aux_blob_oid.is_some()
            || self.aux_sha256.is_some()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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

pub fn normalize_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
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

fn push_u16_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(u16::MAX as usize) as u16;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&b[..len as usize]);
}

fn push_u32_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

fn read_u16_str(raw: &[u8], pos: &mut usize) -> Result<String> {
    if *pos + 2 > raw.len() {
        return Err("truncated v2 extension string length".into());
    }
    let len = u16::from_le_bytes(raw[*pos..*pos + 2].try_into().unwrap()) as usize;
    *pos += 2;
    if *pos + len > raw.len() {
        return Err("truncated v2 extension string body".into());
    }
    let s = std::str::from_utf8(&raw[*pos..*pos + len])
        .map_err(|_| "invalid utf8 in v2 extension")?
        .to_owned();
    *pos += len;
    Ok(s)
}

fn read_u32_slice<'a>(raw: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > raw.len() {
        return Err("truncated v2 extension blob length".into());
    }
    let len = u32::from_le_bytes(raw[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + len > raw.len() {
        return Err("truncated v2 extension blob body".into());
    }
    let slice = &raw[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

/// Encode a `ScaleRecord` in legacy `memoria.scale.v1` wire format (for backward-compat testing).
pub fn encode_record_v1(buf: &mut Vec<u8>, r: &ScaleRecord) {
    buf.extend_from_slice(&r.id.to_le_bytes());
    buf.extend_from_slice(&r.time_unix.to_le_bytes());
    buf.extend_from_slice(&r.source_id.to_le_bytes());
    let has_meta = r.metadata_present != 0 || r.metadata_bits != 0;
    let lc = (r.labels.len().min(RECORD_LABEL_MASK as usize) as u8)
        | if has_meta { RECORD_FLAG_HAS_META } else { 0 };
    buf.push(lc);
    for &l in r.labels.iter().take((lc & RECORD_LABEL_MASK) as usize) {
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

pub fn encode_record(buf: &mut Vec<u8>, r: &ScaleRecord) {
    buf.extend_from_slice(&r.id.to_le_bytes());
    buf.extend_from_slice(&r.time_unix.to_le_bytes());
    buf.extend_from_slice(&r.source_id.to_le_bytes());
    let has_meta = r.metadata_present != 0 || r.metadata_bits != 0;
    let has_v2 = r.has_v2_extension();
    let lc = (r.labels.len().min(RECORD_LABEL_MASK as usize) as u8)
        | if has_meta { RECORD_FLAG_HAS_META } else { 0 }
        | if has_v2 { RECORD_FLAG_HAS_V2_EXT } else { 0 };
    buf.push(lc);
    for &l in r.labels.iter().take((lc & RECORD_LABEL_MASK) as usize) {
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
    if has_v2 {
        let mut ext = Vec::with_capacity(64);
        ext.push(RECORD_V2_EXT_VERSION);
        ext.push(r.plane.as_u8());
        ext.extend_from_slice(&r.time_id.to_le_bytes());
        push_u16_str(&mut ext, &r.provenance);
        push_u16_str(&mut ext, r.aux_blob_oid.as_deref().unwrap_or(""));
        push_u16_str(&mut ext, r.aux_sha256.as_deref().unwrap_or(""));
        let mut flags = 0u8;
        if r.attention.is_some() {
            flags |= V2_EXT_FLAG_ATTENTION;
        }
        if r.bitemporal.is_some() {
            flags |= V2_EXT_FLAG_BITEMPORAL;
        }
        if !r.attachments.is_empty() {
            flags |= V2_EXT_FLAG_ATTACHMENTS;
        }
        ext.push(flags);
        if let Some(ref att) = r.attention {
            let jb = serde_json::to_vec(att).unwrap_or_default();
            push_u32_bytes(&mut ext, &jb);
        }
        if let Some(ref bt) = r.bitemporal {
            let jb = serde_json::to_vec(bt).unwrap_or_default();
            push_u32_bytes(&mut ext, &jb);
        }
        if !r.attachments.is_empty() {
            let jb = serde_json::to_vec(&r.attachments).unwrap_or_default();
            push_u32_bytes(&mut ext, &jb);
        }
        buf.extend_from_slice(&(ext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&ext);
    }
}

pub fn decode_records(raw: &[u8]) -> Result<Vec<ScaleRecord>> {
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
        let has_meta = (lc_byte & RECORD_FLAG_HAS_META) != 0;
        let has_v2 = (lc_byte & RECORD_FLAG_HAS_V2_EXT) != 0;
        let lc = (lc_byte & RECORD_LABEL_MASK) as usize;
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
        let (
            plane,
            time_id,
            provenance,
            attention,
            bitemporal,
            attachments,
            aux_blob_oid,
            aux_sha256,
        ) = if has_v2 {
            if pos + 4 > raw.len() {
                return Err("truncated v2 extension length".into());
            }
            let ext_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + ext_len > raw.len() {
                return Err("truncated v2 extension body".into());
            }
            let ext = &raw[pos..pos + ext_len];
            pos += ext_len;
            let mut ep = 0usize;
            if ext.len() < 7 {
                return Err("truncated v2 extension header".into());
            }
            let ver = ext[ep];
            ep += 1;
            if ver != RECORD_V2_EXT_VERSION {
                return Err(format!("unsupported glacier record v2 extension version {ver}"));
            }
            let plane = crate::DatagramPlane::from_u8(ext[ep])?;
            ep += 1;
            let time_id = u32::from_le_bytes(ext[ep..ep + 4].try_into().unwrap());
            ep += 4;
            let provenance = read_u16_str(ext, &mut ep)?;
            let aux_oid_s = read_u16_str(ext, &mut ep)?;
            let aux_sha_s = read_u16_str(ext, &mut ep)?;
            if ep >= ext.len() {
                return Err("truncated v2 extension flags".into());
            }
            let flags = ext[ep];
            ep += 1;
            if flags & !V2_EXT_VALID_FLAGS != 0 {
                return Err(format!("invalid reserved v2 extension flags 0x{flags:02x}"));
            }
            let attention = if (flags & V2_EXT_FLAG_ATTENTION) != 0 {
                let jb = read_u32_slice(ext, &mut ep)?;
                Some(
                    serde_json::from_slice(jb)
                        .map_err(|e| format!("invalid v2 attention json: {e}"))?,
                )
            } else {
                None
            };
            let bitemporal = if (flags & V2_EXT_FLAG_BITEMPORAL) != 0 {
                let jb = read_u32_slice(ext, &mut ep)?;
                Some(
                    serde_json::from_slice(jb)
                        .map_err(|e| format!("invalid v2 bitemporal json: {e}"))?,
                )
            } else {
                None
            };
            let attachments = if (flags & V2_EXT_FLAG_ATTACHMENTS) != 0 {
                let jb = read_u32_slice(ext, &mut ep)?;
                serde_json::from_slice(jb)
                    .map_err(|e| format!("invalid v2 attachments json: {e}"))?
            } else {
                Vec::new()
            };
            if ep != ext.len() {
                return Err("trailing bytes in v2 extension".into());
            }
            (
                plane,
                time_id,
                provenance,
                attention,
                bitemporal,
                attachments,
                (!aux_oid_s.is_empty()).then_some(aux_oid_s),
                (!aux_sha_s.is_empty()).then_some(aux_sha_s),
            )
        } else {
            (
                crate::DatagramPlane::AdvisoryMemory,
                0,
                String::new(),
                None,
                None,
                Vec::new(),
                None,
                None,
            )
        };
        out.push(ScaleRecord {
            id,
            time_unix,
            source_id,
            labels,
            payload,
            metadata_bits,
            metadata_present,
            plane,
            time_id,
            provenance,
            attention,
            bitemporal,
            attachments,
            aux_blob_oid,
            aux_sha256,
        });
    }
    Ok(out)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<u64> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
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
        let mut row = Vec::with_capacity(ID_DIR_ROW);
        row.extend_from_slice(&entry.archive_id.to_le_bytes());
        row.extend_from_slice(&entry.min_id.to_le_bytes());
        row.extend_from_slice(&entry.max_id.to_le_bytes());
        row.extend_from_slice(&entry.count.to_le_bytes());
        row.extend_from_slice(&entry.mba_sha256);
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.id_dir_path())
            .map_err(|e| format!("append id_directory: {e}"))?;
        f.write_all(&row).map_err(|e| e.to_string())?;
        stats.bytes_written += row.len() as u64;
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
            self.seal_archive(next_id, &mut active, &mut stats)?;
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

    /// Seal one archive AND incrementally merge its routing deltas into touched `.rtg` shards.
    pub fn seal_archive(
        &self,
        archive_id: u32,
        records: &mut [ScaleRecord],
        stats: &mut IoStats,
    ) -> Result<IdDirEntry> {
        let (entry, deltas) = self.seal_archive_collect_deltas(archive_id, records, stats)?;
        self.apply_routing_deltas(deltas, stats)?;
        Ok(entry)
    }

    /// Apply collected routing deltas to each touched `routing/terms/<bucket>.rtg` shard.
    pub fn apply_routing_deltas(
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
        // Binary search for candidate archive(s) whose [min_id, max_id] covers `id`
        // (handles both disjoint sequential archives and overlapping ranges after 3-way merges).
        let pos = dir.partition_point(|e| e.max_id < id);
        let mut checked = 0usize;
        for entry in &dir[pos..] {
            if entry.min_id > id {
                continue;
            }
            checked += 1;
            // Verify exact membership in local ledger BEFORE inflating any compressed block!
            let led_bytes = fs::read(self.archive_led_path(entry.archive_id))
                .map_err(|e| format!("read ledger: {e}"))?;
            stats.ledgers_opened += 1;
            stats.bytes_read += led_bytes.len() as u64;
            if let Some(slot) = ledger_find_id_slot(&led_bytes, id)? {
                stats.archives_skipped = dir.len().saturating_sub(checked);
                // Seek and inflate ONLY the single 256-record block containing `slot`!
                let block_idx = slot / BLOCK_SIZE;
                let recs = self.read_single_block(entry.archive_id, block_idx, &mut stats)?;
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
                    let p = self.adj_shard_path(b);
                    let list = if p.exists() {
                        let raw = fs::read(&p).map_err(|e| e.to_string())?;
                        stats.adjacency_shards_opened += 1;
                        stats.bytes_read += raw.len() as u64;
                        decode_adj_shard(&raw)?
                    } else {
                        Vec::new()
                    };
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
                    let p = self.adj_shard_path(b);
                    let list = if p.exists() {
                        let raw = fs::read(&p).map_err(|e| e.to_string())?;
                        stats.adjacency_shards_opened += 1;
                        stats.bytes_read += raw.len() as u64;
                        decode_adj_shard(&raw)?
                    } else {
                        Vec::new()
                    };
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
                        let p = self.adj_shard_path(b);
                        let list = if p.exists() {
                            let raw = fs::read(&p).map_err(|e| e.to_string())?;
                            stats.adjacency_shards_opened += 1;
                            stats.bytes_read += raw.len() as u64;
                            decode_adj_shard(&raw)?
                        } else {
                            Vec::new()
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
/// `memoria.scale.v2` (or legacy `v1`) storage path (#90 + #92 + #179 integration).
pub fn is_glacier_note_data_path(rest: &str) -> bool {
    if rest == "active/segment.bin"
        || rest == "routing/id_directory.bin"
        || rest == "meta/dictionaries.json"
        || crate::store::parse_aux_path(rest).is_some()
    {
        return true;
    }
    if let Some(sub) = rest.strip_prefix("archives/") {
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
    let mut verified_aux = 0usize;
    let mut mba_hashes: HashMap<String, [u8; 32]> = HashMap::new();
    let mut led_expected: Vec<(String, [u8; 32])> = Vec::new();
    let mut aux_digests: HashMap<u32, String> = HashMap::new();
    let mut rec_aux_expected: Vec<(u32, String)> = Vec::new();

    for (path, bytes) in changed {
        let rest = path
            .strip_prefix("note-data/")
            .ok_or_else(|| format!("non-data path '{path}'"))?;
        if let Some(aux_id) = crate::store::parse_aux_path(rest) {
            let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(bytes)
                .map_err(|e| format!("corrupt auxiliary record {path}: {e}"))?;
            aux.verify_integrity(aux_id)?;
            let digest = aux
                .body_sha256
                .clone()
                .unwrap_or_else(|| sha256_hex(bytes));
            aux_digests.insert(aux_id, digest);
            verified_aux += 1;
        } else if rest == "active/segment.bin" {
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
                if let Some(ref sha) = r.aux_sha256 {
                    rec_aux_expected.push((r.id, sha.clone()));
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
                    if let Some(ref sha) = r.aux_sha256 {
                        rec_aux_expected.push((r.id, sha.clone()));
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

    for (id, expected_sha) in rec_aux_expected {
        if let Some(actual_sha) = aux_digests.get(&id) {
            if actual_sha != &expected_sha {
                return Err(format!(
                    "glacier_aux_sha256_mismatch for record {id}: expected {expected_sha}, got {actual_sha}"
                ));
            }
        }
    }

    Ok(serde_json::json!({
        "storage_format": SCALE_FORMAT_V2,
        "verified_records": verified_records,
        "verified_archives": verified_archives,
        "verified_ledgers": verified_ledgers,
        "verified_routing_shards": verified_routing,
        "verified_edges": verified_edges,
        "verified_aux": verified_aux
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
