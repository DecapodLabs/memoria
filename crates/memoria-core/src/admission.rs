//! Offline, immutable Git tree admission shared by CLI, library, and pre-commit writers (#127, #186).
use crate::schema::{payload_sha256_hex, AdmissionReceipt};
use crate::store::{git, oid, repo_path, revision};
use crate::{Datagram, Metadata};
use serde_json::{json, Value};
use std::collections::BTreeMap;
type Result<T> = std::result::Result<T, String>;

pub const STAGED_ADMISSION_RECEIPT_REL: &str = ".git/memoria-admission.json";

pub fn non_data_root_entries(commit: &str) -> Result<Vec<Vec<u8>>> {
    Ok(git(&["ls-tree", "--full-tree", "-z", commit], &[])?
        .split(|&b| b == 0)
        .filter(|e| {
            !e.is_empty() && e.splitn(2, |&b| b == b'\t').nth(1) != Some(b"note-data".as_slice())
        })
        .map(|e| e.to_vec())
        .collect())
}

/// Strictly classify `base..candidate` as a valid `note-data/`-only fast-path change (#50).
/// Rejects symlinks, submodules, executables, deletions, path traversal, or any non-data edit.
pub fn verify_data_only(base: &str, candidate: &str) -> Result<Value> {
    let base = revision(base)?;
    let commit = revision(candidate)?;

    let parents = git(&["rev-list", "--parents", "-n", "1", &commit], &[])?;
    if parents != format!("{commit} {base}\n").as_bytes() {
        return Err("expected one parent at accepted base".into());
    }
    verify_tree(&base, &commit)
}

/// Write an exact-candidate pre-commit admission receipt to `.git/memoria-admission.json`
/// (ephemeral Git metadata, never committed into `note-data/`).
pub fn write_staged_admission_receipt(receipt: &AdmissionReceipt) -> Result<()> {
    let path = repo_path(STAGED_ADMISSION_RECEIPT_REL);
    let bytes = serde_json::to_vec_pretty(receipt).map_err(|_| "admission receipt encoding")?;
    std::fs::write(&path, bytes).map_err(|_| "failed writing staged admission receipt")?;
    Ok(())
}

/// Pre-commit contract. No checkout files, hooks or candidate code are executed.
/// Enforces BOTH structural/graph invariants AND exact-candidate 14-field classification
/// admission binding (#186) so direct `git commit` bypasses fail before commit.
pub fn verify_staged() -> Result<Value> {
    let base = revision("HEAD")?;
    let tree = oid(&["write-tree"], &[])?;
    let receipt_path = repo_path(STAGED_ADMISSION_RECEIPT_REL);
    let receipt_bytes = std::fs::read(&receipt_path).map_err(|_| {
        "CLASSIFICATION_ADMISSION_MISSING: staged note write lacks exact-candidate 14-field classification admission receipt"
    })?;
    let receipt: AdmissionReceipt = serde_json::from_slice(&receipt_bytes)
        .map_err(|_| "CLASSIFICATION_ADMISSION_INVALID: malformed staged admission receipt")?;
    verify_tree_with_admission(&base, &tree, Some(&receipt))
        .map_err(|e| format!("staged note integrity check failed: {e}"))?;
    if revision("HEAD")? != base || oid(&["write-tree"], &[])? != tree {
        return Err("base or index changed during verification".into());
    }
    Ok(json!({
        "base": base,
        "tree": tree,
        "verified": true,
        "classification_admitted": true,
        "admitted_records": receipt.records.len()
    }))
}

/// Verify an exact candidate commit against its accepted base AND an explicit
/// 14-field classification admission receipt (for connector-only / GitHub-only writers).
pub fn verify_admission_with_receipt(
    base: &str,
    candidate: &str,
    receipt: &AdmissionReceipt,
) -> Result<Value> {
    let base = revision(base)?;
    let commit = revision(candidate)?;
    let tree = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
    let parents = git(&["rev-list", "--parents", "-n", "1", &commit], &[])?;
    if parents != format!("{commit} {base}\n").as_bytes() {
        return Err("expected one parent at accepted base".into());
    }
    verify_tree_with_admission(&base, &tree, Some(receipt))
}

pub(crate) fn verify_tree(base: &str, commit: &str) -> Result<Value> {
    verify_tree_with_admission(base, commit, None)
}

pub(crate) fn verify_tree_with_admission(
    base: &str,
    commit: &str,
    receipt: Option<&AdmissionReceipt>,
) -> Result<Value> {
    // 1. Non-data tree outside `note-data/` must be byte-for-byte identical.
    if non_data_root_entries(&base)? != non_data_root_entries(&commit)? {
        return Err("non-data paths changed; cannot use data-only fast path".into());
    }

    // 2. Inspect raw diff entries: only regular files (100644) under `note-data/graph` or `note-data/<u32>`.
    let raw = git(
        &[
            "diff-tree",
            "--no-commit-id",
            "--no-renames",
            "--ignore-submodules=none",
            "-r",
            "--raw",
            "-z",
            &base,
            &commit,
        ],
        &[],
    )?;
    if raw.is_empty() {
        return Err("empty data diff".into());
    }
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    if parts.len() % 2 != 0 {
        return Err("malformed diff-tree output".into());
    }
    let mut changed_paths = 0usize;
    let mut v2_paths = 0usize;
    let mut glacier_changed: Vec<(String, String)> = Vec::new();
    let mut aux_changed: Vec<(String, String)> = Vec::new();
    for pair in parts.chunks_exact(2) {
        let meta = std::str::from_utf8(pair[0]).map_err(|_| "invalid diff metadata")?;
        let path = std::str::from_utf8(pair[1]).map_err(|_| "invalid diff path")?;
        if path.contains("..") || !path.starts_with("note-data/") {
            return Err("unsafe or non-data path in diff".into());
        }
        let rest = &path["note-data/".len()..];
        let is_aux = crate::store::parse_aux_path(rest).is_some();
        let is_v2 = rest == "graph"
            || rest
                .parse::<u32>()
                .is_ok_and(|id| id > 0 && id.to_string() == rest);
        let is_glacier = !is_aux && crate::scale_store::is_glacier_note_data_path(rest);
        if !is_v2 && !is_glacier && !is_aux {
            return Err("unrecognized path under note-data/".into());
        }
        let fields: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if fields.len() < 5 {
            return Err("malformed diff-tree entry".into());
        }
        let new_mode = fields[1];
        let status = fields[4];
        if !matches!(fields[0], "000000" | "100644")
            || new_mode != "100644"
            || !matches!(status, "A" | "M")
        {
            return Err(
                "only regular file additions/modifications under note-data/ are allowed".into(),
            );
        }
        if is_aux {
            aux_changed.push((path.to_owned(), fields[3].to_owned()));
        } else if is_v2 {
            v2_paths += 1;
        } else {
            glacier_changed.push((path.to_owned(), fields[3].to_owned()));
        }
        changed_paths += 1;
    }

    let is_glacier_target = !glacier_changed.is_empty()
        || (v2_paths == 0 && !aux_changed.is_empty() && crate::glacier_cli::is_glacier_commit(base));

    if is_glacier_target {
        if v2_paths != 0 {
            return Err("mixed storage formats".into());
        }
        glacier_changed.extend(aux_changed);
        for (path, _) in &glacier_changed {
            if path.ends_with(".mba") || path.ends_with(".led") {
                let stem = &path[..path.len() - 4];
                let other = if path.ends_with(".mba") {
                    ".led"
                } else {
                    ".mba"
                };
                if !glacier_changed
                    .iter()
                    .any(|(p, _)| p == &format!("{stem}{other}"))
                {
                    return Err("archive and ledger must change together".into());
                }
            }
        }
        let oids: Vec<String> = glacier_changed.iter().map(|(_, oid)| oid.clone()).collect();
        let blobs = crate::store::cat_file_batch(&oids)?;
        let pairs: Vec<(String, Vec<u8>)> = glacier_changed
            .into_iter()
            .zip(blobs)
            .map(|((p, _), b)| (p, b))
            .collect();
        let gv = crate::scale_store::verify_glacier_blobs(&pairs)?;

        if let Some(rcpt) = receipt {
            let mut changed_records: BTreeMap<u32, (Metadata, String)> = BTreeMap::new();
            // Load base active segment to identify which records were added or modified in active.
            let base_active: BTreeMap<u32, crate::scale_store::ScaleRecord> = git(
                &["cat-file", "blob", &format!("{base}:note-data/active/segment.bin")],
                &[],
            )
            .ok()
            .and_then(|b| crate::scale_store::decode_records(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.id, r))
            .collect();
            for (path, bytes) in &pairs {
                if path == "note-data/active/segment.bin" {
                    for r in crate::scale_store::decode_records(bytes)? {
                        if base_active.get(&r.id) != Some(&r) {
                            let m = r.metadata()?;
                            changed_records
                                .insert(r.id, (m, payload_sha256_hex(r.payload.as_bytes())));
                        }
                    }
                } else if path.ends_with(".mba") {
                    let block_count =
                        u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
                    for bidx in 0..block_count {
                        let row = &bytes[20 + bidx * crate::scale_store::BLOCK_DIR_ROW
                            ..20 + (bidx + 1) * crate::scale_store::BLOCK_DIR_ROW];
                        let off = u32::from_le_bytes(row[8..12].try_into().unwrap()) as usize;
                        let clen = u32::from_le_bytes(row[12..16].try_into().unwrap()) as usize;
                        let raw = crate::codec::gzip_decompress(&bytes[off..off + clen])?;
                        for r in crate::scale_store::decode_records(&raw)? {
                            if base_active.get(&r.id) != Some(&r) {
                                let m = r.metadata()?;
                                changed_records
                                    .insert(r.id, (m, payload_sha256_hex(r.payload.as_bytes())));
                            }
                        }
                    }
                }
            }
            // Also verify any receipt-bound record whose id was not in the delta (e.g. identical replace).
            for br in &rcpt.records {
                if !changed_records.contains_key(&br.id) {
                    if let Some((rec, _, _)) =
                        crate::glacier_cli::glacier_get_record(commit, br.id)?
                    {
                        let m = rec.metadata()?;
                        changed_records
                            .insert(rec.id, (m, payload_sha256_hex(rec.payload.as_bytes())));
                    }
                }
            }
            let tree_oid = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
            rcpt.verify_against(base, &tree_oid, &changed_records)?;
        }

        return Ok(json!({
            "fast_path_eligible": true,
            "storage_format": crate::scale_store::SCALE_FORMAT_V2,
            "base": base,
            "commit": commit,
            "changed_paths": changed_paths,
            "classification_admitted": receipt.is_some(),
            "glacier": gv
        }));
    }

    // 3. Verify canonical Memoria graph & datagram invariants.
    let v = crate::store::verify_v2_tree(base, commit)?;

    // 4. When an exact-candidate classification admission receipt is supplied (mandatory
    //    on native capture, remember, revise, pre-commit hook, and connector admission),
    //    bind every changed/added datagram's packed metadata + payload SHA-256 to the receipt.
    if let Some(rcpt) = receipt {
        let mut changed_records: BTreeMap<u32, (Metadata, String)> = BTreeMap::new();
        let mut record_ids = Vec::new();
        let mut record_oids = Vec::new();
        for pair in parts.chunks_exact(2) {
            let meta = std::str::from_utf8(pair[0]).map_err(|_| "invalid diff metadata")?;
            let path = std::str::from_utf8(pair[1]).map_err(|_| "invalid diff path")?;
            if let Some(rest) = path.strip_prefix("note-data/") {
                if let Ok(id) = rest.parse::<u32>() {
                    if id > 0 && id.to_string() == rest {
                        let fields: Vec<&str> =
                            meta.trim_start_matches(':').split_whitespace().collect();
                        record_ids.push(id);
                        record_oids.push(fields[3].to_owned());
                    }
                }
            }
        }
        if !record_oids.is_empty() {
            let graph_raw = git(&["cat-file", "blob", &format!("{commit}:note-data/graph")], &[])?;
            let graph: crate::store::Graph =
                serde_json::from_slice(&graph_raw).map_err(|_| "invalid graph")?;
            let blobs = crate::store::cat_file_batch(&record_oids)?;
            for (id, blob) in record_ids.into_iter().zip(blobs) {
                let rec = Datagram::decode(&blob, &graph)
                    .map_err(|e| format!("invalid datagram {id}: {e:?}"))?;
                changed_records.insert(
                    id,
                    (rec.metadata, payload_sha256_hex(rec.payload.as_bytes())),
                );
            }
        }
        // Also verify any receipt-bound record whose `replaces: true` write produced byte-identical
        // `note-data/<id>` (so `diff-tree` omitted it) against `commit:note-data/<id>`.
        let extra_ids: Vec<u32> = rcpt
            .records
            .iter()
            .map(|r| r.id)
            .filter(|id| !changed_records.contains_key(id))
            .collect();
        if !extra_ids.is_empty() {
            let graph_raw = git(&["cat-file", "blob", &format!("{commit}:note-data/graph")], &[])?;
            let graph: crate::store::Graph =
                serde_json::from_slice(&graph_raw).map_err(|_| "invalid graph")?;
            for id in extra_ids {
                let blob = git(
                    &["cat-file", "blob", &format!("{commit}:note-data/{id}")],
                    &[],
                )?;
                let rec = Datagram::decode(&blob, &graph)
                    .map_err(|e| format!("invalid datagram {id}: {e:?}"))?;
                changed_records.insert(
                    id,
                    (rec.metadata, payload_sha256_hex(rec.payload.as_bytes())),
                );
            }
        }
        let tree_oid = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
        rcpt.verify_against(base, &tree_oid, &changed_records)?;
    }

    Ok(json!({
        "fast_path_eligible": true,
        "base": v["base"],
        "commit": v["commit"],
        "nodes": v["nodes"],
        "changed_paths": changed_paths,
        "classification_admitted": receipt.is_some()
    }))
}
