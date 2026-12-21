//! Offline, immutable Git tree admission shared by CLI and embedded writers.
use crate::store::{git, oid, revision};
use serde_json::{json, Value};
type Result<T> = std::result::Result<T, String>;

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

/// Pre-commit contract. No checkout files, hooks or candidate code are executed.
pub fn verify_staged() -> Result<Value> {
    let base = revision("HEAD")?;
    let tree = oid(&["write-tree"], &[])?;
    verify_tree(&base, &tree).map_err(|_| "staged note integrity check failed")?;
    if revision("HEAD")? != base || oid(&["write-tree"], &[])? != tree {
        return Err("base or index changed during verification".into());
    }
    Ok(json!({"base":base,"tree":tree,"verified":true}))
}

pub(crate) fn verify_tree(base: &str, commit: &str) -> Result<Value> {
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
    for pair in parts.chunks_exact(2) {
        let meta = std::str::from_utf8(pair[0]).map_err(|_| "invalid diff metadata")?;
        let path = std::str::from_utf8(pair[1]).map_err(|_| "invalid diff path")?;
        if path.contains("..") || !path.starts_with("note-data/") {
            return Err("unsafe or non-data path in diff".into());
        }
        let rest = &path["note-data/".len()..];
        let is_v2 = rest == "graph"
            || rest
                .parse::<u32>()
                .is_ok_and(|id| id > 0 && id.to_string() == rest)
            || crate::store::parse_aux_path(rest).is_some();
        let is_glacier = crate::scale_store::is_glacier_note_data_path(rest);
        if !is_v2 && !is_glacier {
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
        if is_v2 {
            v2_paths += 1;
        } else {
            glacier_changed.push((path.to_owned(), fields[3].to_owned()));
        }
        changed_paths += 1;
    }

    if !glacier_changed.is_empty() {
        if v2_paths != 0 {
            return Err("mixed storage formats".into());
        }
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
        return Ok(json!({
            "fast_path_eligible": true,
            "storage_format": "memoria.scale.v1",
            "base": base,
            "commit": commit,
            "changed_paths": changed_paths,
            "glacier": gv
        }));
    }

    // 3. Verify canonical Memoria graph & datagram invariants.
    let v = crate::store::verify_v2_tree(base, commit)?;
    Ok(json!({
        "fast_path_eligible": true,
        "base": v["base"],
        "commit": v["commit"],
        "nodes": v["nodes"],
        "changed_paths": changed_paths
    }))
}
