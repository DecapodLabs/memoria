//! Full-width Glacier data. Keep the u128 namespace separate from legacy snapshots.
use super::*;
use crate::{
    codec::gzip_decompress,
    scale_store::{
        decode_adj_delta, decode_adj_shard, decode_v2_records, verify_v2_archive_integrity,
        EdgeRecord, GlacierV2MetadataPreservation, GlacierV2Record, V2_DIR_ROW,
    },
    RecordId,
};

pub struct GlacierGraph {
    pub records: BTreeMap<RecordId, GlacierV2Record>,
    pub edges: Vec<EdgeRecord>,
    pub preservation: Option<GlacierV2MetadataPreservation>,
}

fn validate_overflow(files: &BTreeMap<String, Vec<u8>>, record: &GlacierV2Record) -> Result<()> {
    record.validate()?;
    if let Some(digest) = &record.overflow_sha256 {
        let blob = files
            .get(&format!("aux/{}/{digest}.blob", &digest[..2]))
            .ok_or("missing Glacier overflow")?;
        if blob.len() as u64 != record.overflow_len || sha256_hex(blob) != *digest {
            return Err("inconsistent Glacier overflow identity".into());
        }
    } else if record.overflow_len != 0 {
        return Err("missing Glacier overflow digest".into());
    }
    Ok(())
}

fn sealed(files: &BTreeMap<String, Vec<u8>>) -> Result<BTreeMap<RecordId, GlacierV2Record>> {
    let mut records = BTreeMap::new();
    let dir = files
        .get("routing/v2_directory.bin")
        .map_or(&[][..], Vec::as_slice);
    if dir.len() % V2_DIR_ROW != 0 {
        return Err("invalid Glacier v2 directory".into());
    }
    for row in dir.chunks_exact(V2_DIR_ROW) {
        let id = u32::from_le_bytes(row[..4].try_into().unwrap());
        let lo = RecordId::from_le_bytes(row[4..20].try_into().unwrap());
        let hi = RecordId::from_le_bytes(row[20..36].try_into().unwrap());
        let count = u32::from_le_bytes(row[36..40].try_into().unwrap()) as usize;
        let path = format!("archives_v2/{:02x}/{id:08}", (id >> 8) & 255);
        let archive = files
            .get(&format!("{path}.mba"))
            .ok_or("missing Glacier v2 archive")?;
        let ledger = files
            .get(&format!("{path}.led"))
            .ok_or("missing Glacier v2 ledger")?;
        let hash: &[u8; 32] = row[40..72].try_into().unwrap();
        let verified = verify_v2_archive_integrity(archive, hash, Some(ledger))?;
        if count != verified || count == 0 {
            return Err("inconsistent Glacier v2 archive count".into());
        }
        let blocks = u32::from_le_bytes(archive[16..20].try_into().unwrap()) as usize;
        let mut bounds = (RecordId(u128::MAX), RecordId(0));
        for block in archive[20..20 + blocks * 12].chunks_exact(12) {
            let off = u32::from_le_bytes(block[..4].try_into().unwrap()) as usize;
            let len = u32::from_le_bytes(block[4..8].try_into().unwrap()) as usize;
            let decoded = gzip_decompress(
                archive
                    .get(off..off.saturating_add(len))
                    .ok_or("truncated Glacier v2 block")?,
            )?;
            for record in decode_v2_records(&decoded)? {
                validate_overflow(files, &record)?;
                bounds.0 = bounds.0.min(record.record_id);
                bounds.1 = bounds.1.max(record.record_id);
                if records.insert(record.record_id, record).is_some() {
                    return Err("duplicate Glacier v2 archive record".into());
                }
            }
        }
        if bounds != (lo, hi) {
            return Err("inconsistent Glacier v2 archive range".into());
        }
    }
    Ok(records)
}

impl GlacierGraph {
    pub(super) fn decode(files: &BTreeMap<String, Vec<u8>>) -> Result<Self> {
        let mut records = sealed(files)?;
        let preservation = files
            .get("meta/v2_preservation.json")
            .map(|raw| -> Result<_> {
                let p: GlacierV2MetadataPreservation =
                    serde_json::from_slice(raw).map_err(|e| e.to_string())?;
                p.verify_integrity(
                    files
                        .get("meta/dictionaries.json")
                        .ok_or("missing Glacier dictionaries")?,
                )?;
                for (&id, node) in &p.nodes {
                    let record = records
                        .get(&node.record_id)
                        .ok_or("missing preserved Glacier record")?;
                    if record.legacy_id != Some(id)
                        || node.legacy_id != id
                        || record.metadata_bits != node.metadata_bits
                        || record.metadata_present != node.metadata_present
                        || record.overflow_sha256 != node.overflow_sha256
                        || record.overflow_len != node.overflow_len
                        || node.redacted != record.redacted
                    {
                        return Err("inconsistent Glacier preservation identity".into());
                    }
                }
                Ok(p)
            })
            .transpose()?;
        let mut updates = BTreeMap::<RecordId, GlacierV2Record>::new();
        let mut links = BTreeMap::<(u32, u32, String), EdgeRecord>::new();
        for (name, raw) in files {
            if name.starts_with("active/writers/") && name.ends_with(".seg") {
                for record in decode_v2_records(raw)? {
                    validate_overflow(files, &record)?;
                    if let Some(other) = updates.get(&record.record_id) {
                        if other.redacted && !record.redacted {
                            continue;
                        }
                        if other.redacted == record.redacted && other != &record {
                            return Err("unreconciled Glacier writer segments".into());
                        }
                    }
                    updates.insert(record.record_id, record);
                }
            } else if name.starts_with("edges/") {
                let delta = if name.ends_with(".adlt") {
                    decode_adj_delta(raw)?
                } else if name.ends_with(".adj") {
                    decode_adj_shard(raw)?
                } else {
                    continue;
                };
                for edge in delta {
                    let key = (edge.src, edge.dst, edge.kind.clone());
                    if let Some(old) = links.get(&key) {
                        if old.version > edge.version {
                            continue;
                        }
                        if old.version == edge.version && old != &edge {
                            return Err("unreconciled Glacier adjacency".into());
                        }
                    }
                    links.insert(key, edge);
                }
            }
        }
        for (id, record) in updates {
            if !record.redacted && records.get(&id).is_some_and(|r| r.redacted) {
                continue;
            }
            records.insert(id, record);
        }
        let mut edges = Vec::new();
        for edge in links.into_values().filter(|edge| edge.active) {
            let source = records
                .get(&RecordId::from_u32(edge.src))
                .ok_or("missing Glacier source")?;
            let target = records
                .get(&RecordId::from_u32(edge.dst))
                .ok_or("missing Glacier destination")?;
            if !source.redacted && !target.redacted {
                edges.push(edge);
            }
        }
        Ok(Self {
            records,
            edges,
            preservation,
        })
    }
    pub(super) fn rows(&self) -> Result<BTreeMap<u128, Vec<Value>>> {
        let mut buckets = BTreeMap::<u128, Vec<Value>>::new();
        for (id, node) in &self.records {
            let rows = buckets.entry(id.0 / 128).or_default();
            let serialized = serde_json::to_vec(node).map_err(|e| e.to_string())?;
            rows.push(
                json!({"id":id.0.to_string(),"datagram":sha256_hex(&serialized),
    "source":node.source_id,"time":node.time_unix,"plane":node.plane,
    "metadata":node.metadata()?.encode(),"labels":node.labels,"redacted":node.redacted,
    "bitemporal":node.bitemporal,"overflow":node.overflow_sha256}),
            );
        }
        for edge in &self.edges {
            let rows = buckets.entry(u128::from(edge.src) / 128).or_default();
            rows.push(json!({"src":edge.src,"dst":edge.dst,"kind":edge.kind,"evidence":sha256_hex(&encode(&json!(edge))?)}));
        }
        Ok(buckets)
    }
}
