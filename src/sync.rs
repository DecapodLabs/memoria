//! Data-only fast-path diff gate (#50), semantic 3-way graph reconciliation (#51),
//! and automatic private-remote fetch/merge/push golden path (#52).

use crate::{
    config::{is_public_memoria_url, remote_url, resolve, ConfigOverrides},
    store::{git, oid, revision, verify, Graph, Snapshot},
    Datagram, Metadata,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

use memoria_core::admission::non_data_root_entries;
pub use memoria_core::admission::{verify_data_only, verify_staged};

/// Verify a single-note append (`base..candidate`) with bounded reads (#127).
///
/// - For a routine single-note v2 append (1 newly added `note-data/<u32>` + modified `note-data/graph`,
///   zero modified/deleted preexisting records): decodes ONLY the single new datagram blob, verifies
///   schema v2 framing and 256-byte / 240-byte payload contract, proves preexisting records unchanged,
///   verifies graph invariants, and returns `classification = "single_note_append"` with zero PII.
/// - Routes batches, corrections, deletions, rollover, migration, or Glacier diffs to
///   `broader_data_integrity`.
/// - Fails closed to `full_ci_required` on mixed changes, path tricks, symlinks, submodules, or CI edits.
pub fn verify_single_append(base_rev: &str, candidate_rev: &str) -> Result<Value> {
    let base_trimmed = base_rev.trim();
    if base_trimmed.is_empty() || base_trimmed.bytes().all(|b| b == b'0') {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "auto_merge_eligible": false,
            "reason": "missing_or_initial_history"
        }));
    }
    let Ok(base) = revision(base_trimmed) else {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "auto_merge_eligible": false,
            "reason": "missing_or_initial_history"
        }));
    };
    let commit = revision(candidate_rev)?;

    if non_data_root_entries(&base)? != non_data_root_entries(&commit)? {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "auto_merge_eligible": false,
            "base": base,
            "commit": commit,
            "reason": "mixed_or_non_data_change"
        }));
    }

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
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "auto_merge_eligible": false,
            "base": base,
            "commit": commit,
            "reason": "empty_diff"
        }));
    }
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    if parts.len() % 2 != 0 {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "auto_merge_eligible": false,
            "reason": "uncertain_diff_classification"
        }));
    }

    let mut added_v2_records: Vec<(u32, String)> = Vec::new();
    let mut modified_v2_records: Vec<u32> = Vec::new();
    let mut aux_paths = 0usize;
    let mut graph_changed = false;
    let mut glacier_paths = 0usize;

    for pair in parts.chunks_exact(2) {
        let meta = std::str::from_utf8(pair[0]).map_err(|_| "invalid diff metadata")?;
        let path = std::str::from_utf8(pair[1]).map_err(|_| "invalid diff path")?;
        if path.contains("..") || !path.starts_with("note-data/") {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "auto_merge_eligible": false,
                "base": base,
                "commit": commit,
                "reason": "unsafe_or_non_data_path"
            }));
        }
        let fields: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if fields.len() < 5 {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "auto_merge_eligible": false,
                "reason": "malformed_diff_entry"
            }));
        }
        let new_mode = fields[1];
        let new_oid = fields[3];
        let status = fields[4];
        if new_mode != "100644" || !matches!(status, "A" | "M") {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "auto_merge_eligible": false,
                "base": base,
                "commit": commit,
                "reason": "disallowed_mode_or_deletion"
            }));
        }
        let rest = &path["note-data/".len()..];
        if rest == "graph" {
            graph_changed = true;
        } else if let Ok(nid) = rest.parse::<u32>() {
            if status == "A" {
                added_v2_records.push((nid, new_oid.to_string()));
            } else {
                modified_v2_records.push(nid);
            }
        } else if crate::store::parse_aux_path(rest).is_some() {
            aux_paths += 1;
        } else if crate::scale_store::is_glacier_note_data_path(rest) {
            glacier_paths += 1;
        } else {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "auto_merge_eligible": false,
                "base": base,
                "commit": commit,
                "reason": "unrecognized_note_data_path"
            }));
        }
    }

    // Routine single-note v2 append fast path: exactly 1 newly added record, 0 modified existing records.
    if glacier_paths == 0
        && aux_paths == 0
        && graph_changed
        && added_v2_records.len() == 1
        && modified_v2_records.is_empty()
    {
        let (node_id, blob_oid) = &added_v2_records[0];
        let blobs = crate::store::cat_file_batch(&[blob_oid.clone()])?;
        let raw_blob = &blobs[0];
        let bytes_read = raw_blob.len();
        if bytes_read > 256 {
            return Err(format!(
                "single-note append rejected: record {node_id} exceeds 256-byte datagram limit ({bytes_read} bytes)"
            ));
        }
        struct AcceptAnyRef;
        impl crate::References for AcceptAnyRef {
            fn source(&self, _: u32) -> bool {
                true
            }
            fn time(&self, _: u32) -> bool {
                true
            }
        }
        let decoded = crate::Datagram::decode(raw_blob, &AcceptAnyRef).map_err(|e| {
            format!("single-note append rejected: invalid datagram {node_id}: {e:?}")
        })?;
        if decoded.payload.is_empty() || decoded.payload.len() > 240 {
            return Err(format!(
                "single-note append rejected: record {node_id} payload out of 1..=240 byte contract"
            ));
        }
        // Verify canonical graph & commit invariants against base without leaking note text.
        let v = verify(&base, &commit)?;
        return Ok(json!({
            "classification": "single_note_append",
            "data_only": true,
            "fast_path_eligible": true,
            "auto_merge_eligible": true,
            "storage_format": "v2_flat",
            "base": base,
            "commit": commit,
            "new_node_ids": [node_id],
            "preexisting_unchanged": true,
            "records_decoded": 1,
            "bytes_read": bytes_read,
            "total_nodes": v["nodes"],
            "pii_free": true
        }));
    }

    // Route batches, corrections, redactions, Glacier rollovers, or migrations to broader data integrity.
    let broader = verify_data_only(&base, &commit)?;
    Ok(json!({
        "classification": "broader_data_integrity",
        "data_only": true,
        "fast_path_eligible": true,
        "auto_merge_eligible": true,
        "base": base,
        "commit": commit,
        "added_v2_records": added_v2_records.len(),
        "modified_v2_records": modified_v2_records.len(),
        "glacier_paths": glacier_paths,
        "verification": broader,
        "pii_free": true
    }))
}

/// Classify `base..candidate` for CI routing (#90) and verify note-data integrity when data-only.
/// Fails closed to `full_ci_required` on missing/initial history, mixed changes, cross-boundary
/// renames (`--no-renames`), deletions, symlinks, submodules, or empty diffs.
/// Never prints private note payloads or metadata; reports only counts and failing record IDs.
pub fn check_ci_diff(base_rev: &str, candidate_rev: &str) -> Result<Value> {
    let base_trimmed = base_rev.trim();
    if base_trimmed.is_empty() || base_trimmed.bytes().all(|b| b == b'0') {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "reason": "missing_or_initial_history"
        }));
    }
    let Ok(base) = revision(base_trimmed) else {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "reason": "missing_or_initial_history"
        }));
    };
    let commit = revision(candidate_rev)?;

    if non_data_root_entries(&base)? != non_data_root_entries(&commit)? {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "base": base,
            "commit": commit,
            "reason": "mixed_or_non_data_change"
        }));
    }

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
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "base": base,
            "commit": commit,
            "reason": "empty_diff"
        }));
    }
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    if parts.len() % 2 != 0 {
        return Ok(json!({
            "classification": "full_ci_required",
            "data_only": false,
            "base": base,
            "commit": commit,
            "reason": "uncertain_diff_classification"
        }));
    }

    let mut changed_paths = 0usize;
    let mut v2_paths = 0usize;
    let mut glacier_changed: Vec<(String, String)> = Vec::new();
    for pair in parts.chunks_exact(2) {
        let Ok(meta) = std::str::from_utf8(pair[0]) else {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "reason": "uncertain_diff_classification"
            }));
        };
        let Ok(path) = std::str::from_utf8(pair[1]) else {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "reason": "uncertain_diff_classification"
            }));
        };
        if path.contains("..") || !path.starts_with("note-data/") {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "base": base,
                "commit": commit,
                "reason": "mixed_or_non_data_change"
            }));
        }
        let rest = &path["note-data/".len()..];
        let is_v2 = rest == "graph" || rest.parse::<u32>().is_ok();
        let is_glacier = crate::scale_store::is_glacier_note_data_path(rest);
        if !is_v2 && !is_glacier {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "base": base,
                "commit": commit,
                "reason": "unrecognized_note_data_path"
            }));
        }
        let fields: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if fields.len() < 5 || fields[1] != "100644" || !matches!(fields[4], "A" | "M") {
            return Ok(json!({
                "classification": "full_ci_required",
                "data_only": false,
                "base": base,
                "commit": commit,
                "reason": "non_regular_or_destructive_note_data_change"
            }));
        }
        if is_v2 {
            v2_paths += 1;
        } else {
            glacier_changed.push((path.to_owned(), fields[3].to_owned()));
        }
        changed_paths += 1;
    }

    // Glacier-native note-data-only fast path (#90 + #92): verify changed binary shards O(delta), zero PII.
    if !glacier_changed.is_empty() && v2_paths == 0 {
        let oids: Vec<String> = glacier_changed.iter().map(|(_, oid)| oid.clone()).collect();
        let blobs = crate::store::cat_file_batch(&oids)
            .map_err(|e| format!("note_integrity_failed: failed to read glacier blobs: {e}"))?;
        let pairs: Vec<(String, Vec<u8>)> = glacier_changed
            .into_iter()
            .zip(blobs)
            .map(|((p, _), b)| (p, b))
            .collect();
        return match crate::scale_store::verify_glacier_blobs(&pairs) {
            Ok(gv) => Ok(json!({
                "classification": "note_data_only",
                "data_only": true,
                "integrity": "ok",
                "storage_format": "memoria.scale.v1",
                "base": base,
                "commit": commit,
                "changed_paths": changed_paths,
                "glacier": gv,
                "summary": format!(
                    "Glacier note integrity OK: {changed_paths} note-data path(s) verified ({} record(s), {} archive(s), {} edge(s)); unrelated app tests and spec drift checks skipped.",
                    gv["verified_records"], gv["verified_archives"], gv["verified_edges"]
                )
            })),
            Err(e) => Err(format!(
                "note_integrity_failed: {e}. Recovery: repair or revert the invalid Glacier shard under note-data/ and re-run `memoria check-ci-diff {base} {commit}`."
            )),
        };
    }

    // Verified v2 note-data-only diff: validate records & canonical graph consistency (zero PII in output).
    match verify(&base, &commit) {
        Ok(v) => {
            let nodes = v["nodes"].as_u64().unwrap_or(0);
            Ok(json!({
                "classification": "note_data_only",
                "data_only": true,
                "integrity": "ok",
                "base": v["base"],
                "commit": v["commit"],
                "nodes": nodes,
                "changed_paths": changed_paths,
                "summary": format!(
                    "Note integrity OK: {changed_paths} note-data path(s) verified across {nodes} node(s); unrelated app tests and spec drift checks skipped."
                )
            }))
        }
        Err(e) => Err(format!(
            "note_integrity_failed: {e}. Recovery: repair or revert the invalid record under note-data/ and re-run `memoria verify-data {base} {commit}`."
        )),
    }
}

fn merge_dict(
    base: &Map<u32, String>,
    left: &Map<u32, String>,
    right: &Map<u32, String>,
    kind: &str,
) -> Result<Map<u32, String>> {
    let mut out = left.clone();
    for (&id, r_val) in right {
        let b_val = base.get(&id);
        match out.get(&id) {
            None => {
                out.insert(id, r_val.clone());
            }
            Some(l_val) if l_val == r_val => {}
            Some(l_val) if b_val == Some(l_val) => {
                // Only right changed (e.g., label rename on right).
                out.insert(id, r_val.clone());
            }
            Some(_) if b_val == Some(r_val) => {
                // Only left changed; keep left.
            }
            Some(_) => {
                return Err(format!("conflict merging {kind} dictionary entry {id}"));
            }
        }
    }
    Ok(out)
}

fn merge_aliases(
    base: &Map<String, u32>,
    left: &Map<String, u32>,
    right: &Map<String, u32>,
) -> Result<Map<String, u32>> {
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
            Some(_) => return Err(format!("conflict merging alias '{alias}'")),
        }
    }
    Ok(out)
}

/// Semantic 3-way reconciliation of two `note-data/` commits sharing `base`.
/// Preserves `left`'s non-data tree byte-for-byte. Fails closed on genuine contradictions.
pub fn reconcile_commits(base_rev: &str, left_rev: &str, right_rev: &str) -> Result<String> {
    let base = revision(base_rev)?;
    let left = revision(left_rev)?;
    let right = revision(right_rev)?;

    // Require a proven common ancestor before semantic 3-way reconciliation (#244).
    if !is_ancestor(&base, &left) || !is_ancestor(&base, &right) {
        return Err(
            "conflict: missing or invalid common ancestor for reconciliation".into(),
        );
    }

    let b_glacier = crate::glacier_cli::is_glacier_commit(&base);
    let l_glacier = crate::glacier_cli::is_glacier_commit(&left);
    let r_glacier = crate::glacier_cli::is_glacier_commit(&right);
    if b_glacier && l_glacier && r_glacier {
        return crate::glacier_cli::reconcile_glacier_commits(&base, &left, &right);
    }
    if b_glacier || l_glacier || r_glacier {
        return Err(
            "conflict: cannot 3-way reconcile mixed v2 and Glacier commits; migrate or fast-forward first"
                .into(),
        );
    }

    let b_snap = Snapshot::load(&base)?;
    let l_snap = Snapshot::load(&left)?;
    let r_snap = Snapshot::load(&right)?;

    let mut merged = Graph {
        sources: merge_dict(
            &b_snap.graph.sources,
            &l_snap.graph.sources,
            &r_snap.graph.sources,
            "sources",
        )?,
        times: merge_dict(
            &b_snap.graph.times,
            &l_snap.graph.times,
            &r_snap.graph.times,
            "times",
        )?,
        labels: merge_dict(
            &b_snap.graph.labels,
            &l_snap.graph.labels,
            &r_snap.graph.labels,
            "labels",
        )?,
        aliases: merge_aliases(
            &b_snap.graph.aliases,
            &l_snap.graph.aliases,
            &r_snap.graph.aliases,
        )?,
        postings: Map::new(),
        nodes: Map::new(),
        attention: l_snap.graph.attention.clone(),
        attachments: l_snap.graph.attachments.clone(),
        bitemporal: l_snap.graph.bitemporal.clone(),
    };

    for (&id, r_atts) in &r_snap.graph.attachments {
        let entry = merged.attachments.entry(id).or_default();
        for att in r_atts {
            if !entry.contains(att) {
                entry.push(att.clone());
            }
        }
    }

    for (&id, &r_att) in &r_snap.graph.attention {
        let b_att = b_snap.graph.attention.get(&id).copied();
        let l_att = merged.attention.get(&id).copied();
        if l_att == Some(r_att) || b_att == Some(r_att) {
            continue;
        }
        if l_att.is_none() || l_att == b_att {
            merged.attention.insert(id, r_att);
        } else {
            return Err(format!("conflict merging attention on node {id}"));
        }
    }

    for (&id, r_bt) in &r_snap.graph.bitemporal {
        let b_bt = b_snap.graph.bitemporal.get(&id);
        let l_bt = merged.bitemporal.get(&id);
        if l_bt == Some(r_bt) || b_bt == Some(r_bt) {
            continue;
        }
        if l_bt.is_none() || l_bt == b_bt {
            merged.bitemporal.insert(id, r_bt.clone());
        } else {
            return Err(format!("conflict merging bitemporal metadata on node {id}"));
        }
    }

    let mut all_ids: Set<u32> = Set::new();
    all_ids.extend(b_snap.records.keys().copied());
    all_ids.extend(l_snap.records.keys().copied());
    all_ids.extend(r_snap.records.keys().copied());

    let is_redacted = |rec: &Datagram, att: Option<crate::store::Attention>| -> bool {
        rec.payload == "[REDACTED]"
            && rec.metadata.get(crate::Field::MaintenanceState)
                == Some(crate::MaintenanceState::Superseded.into())
            && att == Some(crate::store::Attention::Dismissed)
    };
    let is_withdrawn_in = |snap: &Snapshot, id: u32| -> bool {
        if crate::bitemporal::is_withdrawn_current(&snap.graph, id) {
            return true;
        }
        let root = crate::bitemporal::logical_assertion_root(&snap.graph, id);
        snap.graph.nodes.iter().any(|(&src_id, ctx)| {
            snap.records
                .get(&src_id)
                .is_some_and(|r| r.payload != "[REDACTED]")
                && ctx.edges.iter().any(|e| {
                    (e.target == id || e.target == root)
                        && crate::edges::EdgeKind::classify(&e.kind)
                            == crate::edges::EdgeKind::Withdraws
                })
        })
    };

    let mut records: Map<u32, Datagram> = Map::new();
    for id in all_ids {
        let b_rec = b_snap.records.get(&id);
        let l_rec = l_snap.records.get(&id);
        let r_rec = r_snap.records.get(&id);
        let b_ctx = b_snap.graph.nodes.get(&id);
        let l_ctx = l_snap.graph.nodes.get(&id);
        let r_ctx = r_snap.graph.nodes.get(&id);
        let l_att = l_snap.graph.attention.get(&id).copied();
        let r_att = r_snap.graph.attention.get(&id).copied();
        let b_withdrawn = is_withdrawn_in(&b_snap, id);
        let l_withdrawn = is_withdrawn_in(&l_snap, id);
        let r_withdrawn = is_withdrawn_in(&r_snap, id);

        match (b_rec, l_rec, r_rec) {
            (_, Some(l), None) => {
                records.insert(id, l.clone());
                merged.nodes.insert(id, l_ctx.unwrap().clone());
            }
            (_, None, Some(r)) => {
                records.insert(id, r.clone());
                merged.nodes.insert(id, r_ctx.unwrap().clone());
            }
            (None, Some(l), Some(r)) => {
                if l == r && l_ctx == r_ctx {
                    // Identical duplicate capture on both sides: deduplicate cleanly.
                    records.insert(id, l.clone());
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else {
                    return Err(format!(
                        "conflict: node {id} added with different content on both sides"
                    ));
                }
            }
            (Some(b), Some(l), Some(r)) => {
                let l_redacted = is_redacted(l, l_att);
                let r_redacted = is_redacted(r, r_att);
                let l_changed_body = l != b || l_ctx != b_ctx;
                let r_changed_body = r != b || r_ctx != b_ctx;
                // Symmetrically refuse any stale offline edit targeting a withdrawn record
                // regardless of merge order or writer clock (#244).
                if (!b_withdrawn && l_withdrawn && !r_withdrawn && r_changed_body)
                    || (!b_withdrawn && r_withdrawn && !l_withdrawn && l_changed_body)
                {
                    return Err(format!(
                        "conflict: cannot resurrect or modify withdrawn node {id} from stale writer"
                    ));
                }
                if l == r && l_ctx == r_ctx {
                    records.insert(id, l.clone());
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else if l == b && l_ctx == b_ctx {
                    records.insert(id, r.clone());
                    merged.nodes.insert(id, r_ctx.unwrap().clone());
                } else if r == b && r_ctx == b_ctx {
                    records.insert(id, l.clone());
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else if (l_redacted && !r_redacted) || (r_redacted && !l_redacted) {
                    return Err(format!(
                        "conflict: cannot resurrect redacted node {id} from stale writer"
                    ));
                } else if l.payload == r.payload
                    && l.source == r.source
                    && l.time == r.time
                    && l_ctx == r_ctx
                {
                    let merged_meta =
                        Metadata::merge(b.metadata, l.metadata, r.metadata).map_err(|fields| {
                            format!("conflict merging metadata on node {id}: {fields:?}")
                        })?;
                    records.insert(
                        id,
                        Datagram {
                            metadata: merged_meta,
                            source: l.source,
                            time: l.time,
                            payload: l.payload.clone(),
                        },
                    );
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else {
                    return Err(format!("conflict: contradictory edits to node {id}"));
                }
            }
            (Some(_), None, None) => {
                return Err(format!("node {id} missing from both sides"));
            }
            (None, None, None) => {}
        }
    }

    merged.postings = merged.index()?;
    let list_aux_blobs = |rev: &str| -> Result<Map<u32, String>> {
        let mut out = Map::new();
        let raw = git(&["ls-tree", "-r", "-z", rev, "note-data/aux"], &[]).unwrap_or_default();
        for entry in raw.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let line = std::str::from_utf8(entry).map_err(|_| "invalid aux tree entry")?;
            let Some((meta, path)) = line.split_once('\t') else {
                continue;
            };
            let Some(rest) = path.strip_prefix("note-data/") else {
                continue;
            };
            let Some(id) = crate::store::parse_aux_path(rest) else {
                continue;
            };
            let cols: Vec<&str> = meta.split_whitespace().collect();
            if cols.len() >= 3 && cols[0] == "100644" && cols[1] == "blob" {
                out.insert(id, cols[2].to_owned());
            }
        }
        Ok(out)
    };
    let b_aux = list_aux_blobs(&base)?;
    let l_aux = list_aux_blobs(&left)?;
    let r_aux = list_aux_blobs(&right)?;
    let mut aux_ids: Set<u32> = Set::new();
    aux_ids.extend(l_aux.keys().copied());
    aux_ids.extend(r_aux.keys().copied());
    let mut merged_aux: Map<u32, String> = Map::new();
    for aid in aux_ids {
        if !records.contains_key(&aid) {
            continue;
        }
        match (b_aux.get(&aid), l_aux.get(&aid), r_aux.get(&aid)) {
            (_, Some(l), None) => {
                merged_aux.insert(aid, l.clone());
            }
            (_, None, Some(r)) => {
                merged_aux.insert(aid, r.clone());
            }
            (b, Some(l), Some(r)) => {
                if l == r || b == Some(r) {
                    merged_aux.insert(aid, l.clone());
                } else if b == Some(l) {
                    merged_aux.insert(aid, r.clone());
                } else {
                    return Err(format!(
                        "conflict: contradictory auxiliary overflow record for node {aid}"
                    ));
                }
            }
            (_, None, None) => {}
        }
    }
    let snap = Snapshot {
        graph: merged,
        records,
    };
    snap.tree_with_aux(&left, &merged_aux)
}

pub(crate) fn current_branch_name() -> Result<String> {
    let raw = git(&["symbolic-ref", "--quiet", "--short", "HEAD"], &[])
        .map_err(|_| "sync requires an active branch (not detached HEAD)")?;
    let name = std::str::from_utf8(&raw)
        .map_err(|_| "invalid branch name")?
        .trim()
        .to_owned();
    if name.is_empty() {
        return Err("sync requires an active branch".into());
    }
    Ok(name)
}

fn commit_tree_on(parent: &str, tree: &str, msg: &str) -> Result<String> {
    let mut args = vec!["commit-tree", tree, "-p", parent, "-m", msg];
    if git(&["config", "--bool", "--get", "commit.gpgsign"], &[]).as_deref() == Ok(b"true\n") {
        args.push("-S");
    }
    oid(&args, &[])
}

#[derive(Clone, Debug)]
pub(crate) struct AdvanceOutcome {
    pub accepted_revision: String,
    pub materialized_locally: bool,
    pub checkout_status: &'static str,
    pub checkout_error: Option<String>,
}

#[derive(Clone, Debug)]
struct CheckoutState {
    materialized_locally: bool,
    checkout_repaired: bool,
    checkout_status: &'static str,
    checkout_error: Option<String>,
    remaining_action: Option<String>,
}

fn is_bare_repo() -> bool {
    git(&["rev-parse", "--is-bare-repository"], &[])
        .map(|b| String::from_utf8_lossy(&b).trim() == "true")
        .unwrap_or(false)
}

fn index_lock_path() -> Result<std::path::PathBuf> {
    let raw = git(&["rev-parse", "--absolute-git-dir"], &[])?;
    let dir = std::str::from_utf8(&raw)
        .map_err(|_| "invalid Git directory")?
        .trim_end_matches(['\r', '\n']);
    Ok(std::path::Path::new(dir).join("index.lock"))
}

fn parse_nul_paths(raw: &[u8]) -> std::collections::BTreeSet<String> {
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn is_valid_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn preflight_checkout(old_head: &str, new_head: &str) -> Result<()> {
    if index_lock_path()?.exists() {
        return Err(
            "checkout preflight blocked: .git/index.lock is present; release or inspect lock before retrying sync"
                .into(),
        );
    }
    let changed = parse_nul_paths(&git(&["diff", "--name-only", "-z", old_head, new_head], &[])?);
    if changed.is_empty() {
        return Ok(());
    }
    let staged = parse_nul_paths(&git(&["diff", "--cached", "--name-only", "-z", old_head], &[])?);
    if let Some(conflict) = staged.intersection(&changed).next() {
        return Err(format!(
            "checkout preflight blocked: staged local change on '{conflict}' conflicts with incoming update; local edit preserved"
        ));
    }
    let unstaged = parse_nul_paths(&git(&["diff", "--name-only", "-z"], &[])?);
    if let Some(conflict) = unstaged.intersection(&changed).next() {
        return Err(format!(
            "checkout preflight blocked: unstaged local change on '{conflict}' conflicts with incoming update; local edit preserved"
        ));
    }
    let untracked = parse_nul_paths(&git(
        &["ls-files", "--others", "--exclude-standard", "-z"],
        &[],
    )?);
    if let Some(conflict) = untracked.intersection(&changed).next() {
        return Err(format!(
            "checkout preflight blocked: untracked file '{conflict}' conflicts with incoming update; local file preserved"
        ));
    }
    Ok(())
}

pub(crate) fn advance_branch_detailed(
    branch: &str,
    old_head: &str,
    new_head: &str,
) -> Result<AdvanceOutcome> {
    if !is_valid_oid(old_head) || !is_valid_oid(new_head) {
        return Err("invalid object ID for branch advancement".into());
    }
    let full_ref = format!("refs/heads/{branch}");
    let bare = is_bare_repo();
    if !bare {
        preflight_checkout(old_head, new_head)?;
    }
    let txn = format!("update {full_ref} {new_head} {old_head}\n");
    git(&["update-ref", "--stdin"], txn.as_bytes())?;
    if bare {
        return Ok(AdvanceOutcome {
            accepted_revision: new_head.to_owned(),
            materialized_locally: false,
            checkout_status: "bare_repository",
            checkout_error: None,
        });
    }
    match git(&["read-tree", "-m", "-u", old_head, new_head], &[]) {
        Ok(_) => Ok(AdvanceOutcome {
            accepted_revision: new_head.to_owned(),
            materialized_locally: true,
            checkout_status: "materialized",
            checkout_error: None,
        }),
        Err(err) => Ok(AdvanceOutcome {
            accepted_revision: new_head.to_owned(),
            materialized_locally: false,
            checkout_status: "incomplete",
            checkout_error: Some(err),
        }),
    }
}

pub(crate) fn advance_branch(branch: &str, old_head: &str, new_head: &str) -> Result<()> {
    let outcome = advance_branch_detailed(branch, old_head, new_head)?;
    if !outcome.materialized_locally && outcome.checkout_status != "bare_repository" {
        return Err(format!(
            "branch {branch} advanced to {} but checkout refresh failed: {}",
            outcome.accepted_revision,
            outcome
                .checkout_error
                .unwrap_or_else(|| "unknown checkout error".into())
        ));
    }
    Ok(())
}

fn ensure_checkout_materialized(head: &str) -> Result<CheckoutState> {
    if is_bare_repo() {
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "bare_repository",
            checkout_error: None,
            remaining_action: None,
        });
    }
    if index_lock_path()?.exists() {
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "locked",
            checkout_error: Some(".git/index.lock is present".into()),
            remaining_action: Some(
                "Remove stale .git/index.lock after confirming no other Git writer is active, then re-run `memoria sync` to materialize the accepted revision."
                    .into(),
            ),
        });
    }
    let head_nd_tree = oid(&["rev-parse", "--verify", &format!("{head}:note-data")], &[]).ok();
    let Some(head_nd) = head_nd_tree else {
        return Ok(CheckoutState {
            materialized_locally: true,
            checkout_repaired: false,
            checkout_status: "materialized",
            checkout_error: None,
            remaining_action: None,
        });
    };
    let index_nd = oid(&["write-tree", "--prefix=note-data/"], &[]).ok();
    if index_nd.as_deref() == Some(head_nd.as_str()) {
        let dirty_nd = parse_nul_paths(&git(&["diff", "--name-only", "-z", "--", "note-data"], &[])?);
        if dirty_nd.is_empty() {
            return Ok(CheckoutState {
                materialized_locally: true,
                checkout_repaired: false,
                checkout_status: "materialized",
                checkout_error: None,
                remaining_action: None,
            });
        }
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "dirty_worktree_preserved",
            checkout_error: Some("unstaged local edits exist under note-data/".into()),
            remaining_action: Some(
                "Inspect or resolve unstaged local edits under note-data/ before retrying `memoria sync`; local edits were preserved."
                    .into(),
            ),
        });
    }

    // Index `note-data/` differs from `HEAD:note-data`. Only repair automatically if the index
    // matches a recent first-parent ancestor's `note-data` tree AND the worktree has no
    // conflicting unstaged or untracked edits under `note-data/`.
    let log_raw = git(&["log", "--first-parent", "-n", "64", "--format=%H", head], &[])?;
    let mut matched_ancestor: Option<String> = None;
    for anc in String::from_utf8_lossy(&log_raw).lines().skip(1) {
        let anc = anc.trim();
        if anc.is_empty() {
            continue;
        }
        let anc_nd = oid(&["rev-parse", "--verify", &format!("{anc}:note-data")], &[]).ok();
        if anc_nd == index_nd {
            matched_ancestor = Some(anc.to_owned());
            break;
        }
    }
    let Some(anc) = matched_ancestor else {
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "dirty_worktree_preserved",
            checkout_error: Some(
                "staged local changes under note-data/ do not match a prior accepted ancestor"
                    .into(),
            ),
            remaining_action: Some(
                "Inspect staged local changes under note-data/ before retrying `memoria sync`; local edits were preserved."
                    .into(),
            ),
        });
    };

    let dirty_nd = parse_nul_paths(&git(&["diff", "--name-only", "-z", "--", "note-data"], &[])?);
    if !dirty_nd.is_empty() {
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "dirty_worktree_preserved",
            checkout_error: Some("unstaged local edits exist under note-data/".into()),
            remaining_action: Some(
                "Inspect or resolve unstaged local edits under note-data/ before retrying `memoria sync`; local edits were preserved."
                    .into(),
            ),
        });
    }
    let head_nd_paths = parse_nul_paths(&git(
        &["ls-tree", "-r", "-z", "--name-only", head, "--", "note-data"],
        &[],
    )?);
    let untracked_nd = parse_nul_paths(&git(
        &["ls-files", "--others", "--exclude-standard", "-z", "--", "note-data"],
        &[],
    )?);
    if untracked_nd.intersection(&head_nd_paths).next().is_some() {
        return Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "dirty_worktree_preserved",
            checkout_error: Some("untracked files under note-data/ collide with accepted tip".into()),
            remaining_action: Some(
                "Move or inspect colliding untracked files under note-data/ before retrying `memoria sync`; local files were preserved."
                    .into(),
            ),
        });
    }

    match git(&["read-tree", "-m", "-u", &anc, head], &[]) {
        Ok(_) => {
            let post_nd = oid(&["write-tree", "--prefix=note-data/"], &[]).ok();
            if post_nd.as_deref() == Some(head_nd.as_str()) {
                Ok(CheckoutState {
                    materialized_locally: true,
                    checkout_repaired: true,
                    checkout_status: "repaired",
                    checkout_error: None,
                    remaining_action: None,
                })
            } else {
                Ok(CheckoutState {
                    materialized_locally: false,
                    checkout_repaired: false,
                    checkout_status: "incomplete",
                    checkout_error: Some("index still differs from HEAD:note-data after read-tree".into()),
                    remaining_action: Some(
                        "Inspect Git index and worktree under note-data/, then re-run `memoria sync`."
                            .into(),
                    ),
                })
            }
        }
        Err(err) => Ok(CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: "incomplete",
            checkout_error: Some(err),
            remaining_action: Some(
                "Resolve checkout blocker and re-run `memoria sync` to materialize the accepted revision."
                    .into(),
            ),
        }),
    }
}

fn delete_pending_ref_verified(pending_ref: &str, expected_sha: &str) -> Result<()> {
    let live_sha = revision(pending_ref)
        .map_err(|_| format!("pending ref {pending_ref} not found during cleanup"))?;
    if live_sha != expected_sha {
        return Err(format!(
            "pending ref {pending_ref} moved from {expected_sha} to {live_sha}; refusing to delete"
        ));
    }
    git(&["update-ref", "-d", pending_ref, expected_sha], &[])?;
    Ok(())
}

fn list_pending_branches() -> Result<Vec<(String, String)>> {
    let raw = git(
        &[
            "for-each-ref",
            "--sort=committerdate",
            "--format=%(refname) %(objectname)",
            "refs/heads/memoria/",
        ],
        &[],
    )?;
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&raw).lines() {
        if let Some((refname, sha)) = line.split_once(' ') {
            if !refname.is_empty() && !sha.is_empty() {
                out.push((refname.to_owned(), sha.to_owned()));
            }
        }
    }
    Ok(out)
}

fn is_ancestor(ancestor: &str, descendant: &str) -> bool {
    git(&["merge-base", "--is-ancestor", ancestor, descendant], &[]).is_ok()
}

fn unique_merge_base(a: &str, b: &str) -> Result<String> {
    let raw = git(&["merge-base", "--all", a, b], &[])
        .map_err(|_| "conflict: missing common ancestor between diverged histories".to_string())?;
    let bases: Vec<&str> = std::str::from_utf8(&raw)
        .map_err(|_| "invalid merge-base output")?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    match bases.as_slice() {
        [only] => Ok((*only).to_owned()),
        [] => Err("conflict: missing common ancestor between diverged histories".into()),
        many => Err(format!(
            "conflict: ambiguous common ancestor ({} merge-bases found); resolve manually",
            many.len()
        )),
    }
}

fn reconcile_with_remote(
    branch: &str,
    remote: &str,
    pinned_target: Option<u32>,
) -> Result<Option<AdvanceOutcome>> {
    let remote_ref = format!("refs/remotes/{remote}/{branch}");
    let Ok(remote_tip) = revision(&remote_ref) else {
        return Ok(None);
    };
    let head = revision("HEAD")?;
    if head == remote_tip || is_ancestor(&remote_tip, &head) {
        return Ok(None);
    }
    if is_ancestor(&head, &remote_tip) {
        let outcome = advance_branch_detailed(branch, &head, &remote_tip)?;
        return Ok(Some(outcome));
    }
    // Diverged: semantic 3-way reconcile on top of remote_tip.
    let base = unique_merge_base(&head, &remote_tip)?;
    if let Some(tid) = pinned_target {
        if crate::scoped_edits::target_changed_between(&base, &remote_tip, tid) {
            return Err("conflict: pinned target changed on remote".into());
        }
    }
    let merged_tree = reconcile_commits(&base, &remote_tip, &head)?;
    let remote_tree = oid(
        &["rev-parse", "--verify", &format!("{remote_tip}^{{tree}}")],
        &[],
    )?;
    let new_head = if merged_tree == remote_tree {
        remote_tip
    } else {
        let c = commit_tree_on(
            &remote_tip,
            &merged_tree,
            "Reconcile Memoria notes with remote",
        )?;
        verify_data_only(&remote_tip, &c)?;
        c
    };
    let outcome = advance_branch_detailed(branch, &head, &new_head)?;
    Ok(Some(outcome))
}

/// Resolve only the configured remote's main ref. No mutable FETCH_HEAD is shared
/// between concurrent readers or publication checks.
pub(crate) fn pinned_main(remote: &str) -> Result<String> {
    const UNAVAILABLE: &str = "remote main unavailable";
    let advertised = git(
        &[
            "ls-remote",
            "--exit-code",
            "--refs",
            "--",
            remote,
            "refs/heads/main",
        ],
        &[],
    )
    .map_err(|_| UNAVAILABLE)?;
    let tip = std::str::from_utf8(&advertised)
        .ok()
        .and_then(|line| line.trim_end().strip_suffix("\trefs/heads/main"))
        .filter(|id| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(UNAVAILABLE)?;
    if revision(tip).as_deref() != Ok(tip) {
        git(
            &[
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--refmap=",
                "--",
                remote,
                tip,
            ],
            &[],
        )
        .map_err(|_| UNAVAILABLE)?;
        if revision(tip).as_deref() != Ok(tip) {
            return Err(UNAVAILABLE.into());
        }
    }
    Ok(tip.to_owned())
}

/// Optional auto-fetch helper for read commands (`status`/`lookup`/`query`) when enabled.
/// Never fails offline-only repositories.
pub fn maybe_auto_fetch(overrides: &ConfigOverrides) -> Result<String> {
    let cfg = resolve(overrides)?;
    if !cfg.auto_fetch {
        return Ok("disabled".into());
    }
    let Ok(branch) = current_branch_name() else {
        return Ok("detached".into());
    };
    let Some(_) = remote_url(&cfg.remote)? else {
        return Ok("no_remote".into());
    };
    match git(
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            &cfg.remote,
            &branch,
        ],
        &[],
    ) {
        Ok(_) => Ok("fetched".into()),
        Err(_) => Ok("offline".into()),
    }
}

// Check every commit reaching the remote, including intermediate history
// whose changes may have been reverted in the final tree.
pub(crate) fn admit_outgoing(tip: &str, head: &str) -> Result<()> {
    if !is_ancestor(tip, head) {
        return Err("remote main diverged".into());
    }
    let raw = git(
        &[
            "rev-list",
            "--reverse",
            "--parents",
            &format!("{tip}..{head}"),
        ],
        &[],
    )?;
    let mut parent = tip;
    for line in std::str::from_utf8(&raw)
        .map_err(|_| "invalid history")?
        .lines()
    {
        let (commit, previous) = line.split_once(' ').ok_or("missing parent")?;
        if previous != parent {
            return Err("nonlinear history requires full software governance".into());
        }
        if !crate::glacier_cli::is_glacier_commit(parent)
            && crate::glacier_cli::is_glacier_commit(commit)
        {
            crate::glacier_cli::verify_migration(parent, commit)?;
        } else {
            verify_data_only(parent, commit)?;
        }
        parent = commit;
    }
    if parent != head {
        return Err("incomplete publication history".into());
    }
    Ok(())
}

/// Golden-path private-instance sync (#50, #51, #52):
/// 1. Fetch verified remote (offline-tolerant)
/// 2. Reconcile remote advances
/// 3. Drain all compatible pending `refs/heads/memoria/*` branches via data-only fast path
/// 4. Fast-forward push to verified private remote (refusing public `DecapodLabs/memoria`)
///    with race-retry and `git ls-remote` verification.
pub fn sync_repo(overrides: &ConfigOverrides) -> Result<Value> {
    sync_with_policy(overrides, true)
}

pub(crate) fn sync_with_policy(overrides: &ConfigOverrides, allow_pr: bool) -> Result<Value> {
    sync_with_policy_pinned(overrides, allow_pr, None)
}

pub(crate) fn sync_with_policy_pinned(
    overrides: &ConfigOverrides,
    allow_pr: bool,
    pinned_target: Option<u32>,
) -> Result<Value> {
    if !is_bare_repo()
        && !git(&["rev-parse", "--show-prefix"], &[])?
            .iter()
            .all(u8::is_ascii_whitespace)
    {
        return Err("sync requires repository root".into());
    }
    let cfg = resolve(overrides)?;
    let branch = current_branch_name()?;
    let url = remote_url(&cfg.remote)?;

    if cfg.auto_push {
        if let Some(url) = &url {
            if is_public_memoria_url(url) {
                return Err("refusing to push personal data to public DecapodLabs/memoria".into());
            }
            if branch != "main" {
                return Err("shared note publication requires main".into());
            }
            let push_urls = git(
                &["remote", "get-url", "--push", "--all", "--", &cfg.remote],
                &[],
            )?;
            if String::from_utf8_lossy(&push_urls).trim() != url {
                return Err("push destination differs from readback destination".into());
            }
            if !std::path::Path::new(url).is_absolute() && !url.starts_with("file:///") {
                use crate::pr_publish::{check_visibility, parse_github_slug, Visibility};
                match check_visibility(url, parse_github_slug(url).as_deref()) {
                    Visibility::Public => {
                        return Err("refusing to push personal data to public repository".into())
                    }
                    Visibility::Unknown => {
                        return Ok(
                            json!({"sync_state":"privacy_unverified","remote_verified":false}),
                        )
                    }
                    Visibility::Private => {}
                }
            }
        }
    }
    let mut fetch_status = if !cfg.auto_fetch {
        "disabled".to_string()
    } else if url.is_none() {
        "no_remote".to_string()
    } else {
        match git(
            &[
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--",
                &cfg.remote,
                &format!("refs/heads/{branch}:refs/remotes/{}/{branch}", cfg.remote),
            ],
            &[],
        ) {
            Ok(_) => "fetched".to_string(),
            Err(_) => "offline".to_string(),
        }
    };

    let mut checkout_incomplete: Option<AdvanceOutcome> = None;

    if fetch_status == "fetched" {
        if let Some(outcome) = reconcile_with_remote(&branch, &cfg.remote, pinned_target)? {
            if !outcome.materialized_locally && outcome.checkout_status != "bare_repository" {
                checkout_incomplete = Some(outcome);
            }
        }
    }

    let mut drained: Vec<String> = Vec::new();
    let mut conflicts: Vec<Value> = Vec::new();
    let mut cleanup_failures: Vec<Value> = Vec::new();

    if cfg.auto_merge && checkout_incomplete.is_none() {
        for (pending_ref, pending_sha) in list_pending_branches()? {
            let head = revision("HEAD")?;
            if is_ancestor(&pending_sha, &head) {
                match delete_pending_ref_verified(&pending_ref, &pending_sha) {
                    Ok(()) => drained.push(pending_ref),
                    Err(e) => cleanup_failures.push(json!({
                        "branch": pending_ref,
                        "expected_oid": pending_sha,
                        "incorporated": true,
                        "error": e
                    })),
                }
                continue;
            }
            let Ok(pending_base) =
                oid(&["rev-parse", "--verify", &format!("{pending_sha}^1")], &[])
            else {
                conflicts.push(json!({"branch": pending_ref, "error": "missing parent commit"}));
                continue;
            };
            if pending_base == head {
                match verify_data_only(&head, &pending_sha) {
                    Ok(_) => {
                        let outcome = advance_branch_detailed(&branch, &head, &pending_sha)?;
                        if !outcome.materialized_locally
                            && outcome.checkout_status != "bare_repository"
                        {
                            checkout_incomplete = Some(outcome);
                        }
                        match delete_pending_ref_verified(&pending_ref, &pending_sha) {
                            Ok(()) => drained.push(pending_ref),
                            Err(e) => cleanup_failures.push(json!({
                                "branch": pending_ref,
                                "expected_oid": pending_sha,
                                "incorporated": true,
                                "error": e
                            })),
                        }
                        if checkout_incomplete.is_some() {
                            break;
                        }
                    }
                    Err(e) => {
                        conflicts.push(json!({"branch": pending_ref, "error": e}));
                    }
                }
            } else {
                // Pending branch was created against an older base (concurrent or offline).
                // First verify the pending branch itself is strictly data-only against its own base.
                if let Err(e) = verify_data_only(&pending_base, &pending_sha) {
                    conflicts.push(json!({"branch": pending_ref, "error": e}));
                    continue;
                }
                if let Some(tid) = pinned_target {
                    if crate::scoped_edits::target_changed_between(&pending_base, &head, tid) {
                        conflicts.push(json!({
                            "branch": pending_ref,
                            "error": "conflict: pinned target changed"
                        }));
                        continue;
                    }
                }
                match reconcile_commits(&pending_base, &head, &pending_sha) {
                    Ok(merged_tree) => {
                        let head_tree =
                            oid(&["rev-parse", "--verify", &format!("{head}^{{tree}}")], &[])?;
                        if merged_tree != head_tree {
                            let new_commit = commit_tree_on(
                                &head,
                                &merged_tree,
                                "Integrate pending Memoria datagrams",
                            )?;
                            verify_data_only(&head, &new_commit)?;
                            let outcome = advance_branch_detailed(&branch, &head, &new_commit)?;
                            if !outcome.materialized_locally
                                && outcome.checkout_status != "bare_repository"
                            {
                                checkout_incomplete = Some(outcome);
                            }
                        }
                        match delete_pending_ref_verified(&pending_ref, &pending_sha) {
                            Ok(()) => drained.push(pending_ref),
                            Err(e) => cleanup_failures.push(json!({
                                "branch": pending_ref,
                                "expected_oid": pending_sha,
                                "incorporated": true,
                                "error": e
                            })),
                        }
                        if checkout_incomplete.is_some() {
                            break;
                        }
                    }
                    Err(e) => {
                        conflicts.push(json!({"branch": pending_ref, "error": e}));
                    }
                }
            }
        }
    }

    // Verified private-remote fast-forward push with race-retry and protected-branch PR fallback (#61).
    let mut remote_verified = false;
    let mut accepted_revision = None;
    let mut merged_revision = None;
    let mut pr_branch = Value::Null;
    let mut pr_info: Value = Value::Null;
    let mut sync_state: String = if checkout_incomplete.is_some() {
        "partial_checkout_pending".into()
    } else if !cfg.auto_push || url.is_none() {
        "local_only".into()
    } else if is_public_memoria_url(url.as_deref().unwrap_or("")) {
        return Err("refusing to push personal data to public DecapodLabs/memoria".into());
    } else if !conflicts.is_empty() || fetch_status == "offline" {
        "awaiting_push".into()
    } else {
        let mut state = "awaiting_push".to_string();
        for attempt in 0..3 {
            let head = revision("HEAD")?;
            let tip = if fetch_status == "fetched" {
                revision(&format!("refs/remotes/{}/{branch}", cfg.remote))?
            } else {
                let remote = git(&["ls-remote", "--", &cfg.remote, "refs/heads/main"], &[])?;
                let raw = std::str::from_utf8(&remote).map_err(|_| "invalid main ref")?;
                revision(raw.split_whitespace().next().ok_or("missing main")?)?
            };
            admit_outgoing(&tip, &head)?;
            let refspec = format!("{head}:refs/heads/{branch}");
            let push = git(&["push", "--", &cfg.remote, &refspec], &[]);
            if push.is_ok() {
                // Verify remote ref matches local HEAD via `git ls-remote`.
                let ls = git(
                    &[
                        "ls-remote",
                        "--",
                        &cfg.remote,
                        &format!("refs/heads/{branch}"),
                    ],
                    &[],
                );
                if let Ok(bytes) = ls {
                    let text = String::from_utf8_lossy(&bytes);
                    if text.split_whitespace().next() == Some(head.as_str()) {
                        accepted_revision = Some(head.clone());
                        remote_verified = true;
                        state = "remotely_integrated".into();
                        break;
                    }
                }
                // A concurrent writer may already have advanced main.
            }
            // Push failed or acknowledgment was interrupted: check if remote raced ahead (re-fetch & reconcile) vs offline/protected.
            if attempt < 2
                && git(
                    &[
                        "fetch",
                        "--no-tags",
                        "--no-recurse-submodules",
                        "--",
                        &cfg.remote,
                        &format!("refs/heads/{branch}:refs/remotes/{}/{branch}", cfg.remote),
                    ],
                    &[],
                )
                .is_ok()
            {
                fetch_status = "fetched".to_string();
                if let Some(outcome) = reconcile_with_remote(&branch, &cfg.remote, pinned_target)? {
                    if !outcome.materialized_locally && outcome.checkout_status != "bare_repository"
                    {
                        checkout_incomplete = Some(outcome);
                        state = "partial_checkout_pending".into();
                        break;
                    }
                    continue;
                }
                // A transport error alone does not authorize a proposal.
                let remote_ref = format!("refs/remotes/{}/{branch}", cfg.remote);
                if let Ok(remote_tip) = revision(&remote_ref) {
                    if remote_tip != head {
                        if push.as_ref().err().map(String::as_str)
                            != Some("git push requires pull request")
                        {
                            state = "push_rejected".into();
                            break;
                        }
                        if !allow_pr {
                            state = "pr_disabled".into();
                            break;
                        }
                        let pr_res = crate::pr_publish::publish_protected_pr(
                            &cfg.remote,
                            &branch,
                            &remote_tip,
                            &head,
                        )?;
                        state = pr_res["sync_state"]
                            .as_str()
                            .unwrap_or("pr_required")
                            .to_owned();
                        remote_verified = pr_res["remote_verified"].as_bool().unwrap_or(false);
                        accepted_revision = pr_res["accepted_revision"].as_str().map(str::to_owned);
                        merged_revision = pr_res["merged_revision"].as_str().map(str::to_owned);
                        pr_branch = pr_res["pr_branch"].clone();
                        pr_info = pr_res["pr"].clone();
                        break;
                    }
                }
                if revision(&remote_ref).ok().as_ref() == Some(&head) {
                    accepted_revision = Some(head);
                    remote_verified = true;
                    state = "remotely_integrated".into();
                    break;
                }
                state = "pr_required".into();
                break;
            } else {
                // Remote unreachable / offline.
                fetch_status = "offline".to_string();
                state = "awaiting_push".into();
                break;
            }
        }
        state
    };

    // Post-sync auto-update flywheel: when the user explicitly enables `[updates] auto_apply = true`
    // in root `config.toml`, check and apply verified upstream app updates automatically on the fly
    // after note durability is guaranteed (never blocking note capture if offline, never pushing to public).
    let mut app_update = Value::Null;
    let is_public_remote = url.as_deref().is_some_and(is_public_memoria_url);
    let flywheel_eligible = if cfg.updates.mode == "branch_only" {
        matches!(
            sync_state.as_str(),
            "remotely_integrated" | "local_only" | "pr_required" | "pr_opened" | "pr_branch_pushed"
        )
    } else {
        matches!(sync_state.as_str(), "remotely_integrated" | "local_only")
    };
    if cfg.updates.auto_apply
        && cfg.updates.check_on_session_start
        && flywheel_eligible
        && !is_public_remote
    {
        match crate::upgrade::auto_update() {
            Ok(mut upd_val) => {
                match upd_val["status"].as_str() {
                    Some("updated") if cfg.auto_push && sync_state == "remotely_integrated" => {
                        let post_head = revision("HEAD")?;
                        let refspec = format!("{post_head}:refs/heads/{branch}");
                        match git(&["push", "--", &cfg.remote, &refspec], &[]) {
                            Ok(_) => {
                                let verified = git(
                                    &[
                                        "ls-remote",
                                        "--",
                                        &cfg.remote,
                                        &format!("refs/heads/{branch}"),
                                    ],
                                    &[],
                                )
                                .ok()
                                .and_then(|bytes| {
                                    let text = String::from_utf8_lossy(&bytes).into_owned();
                                    text.split_whitespace().next().map(str::to_owned)
                                })
                                .as_deref()
                                    == Some(post_head.as_str());
                                if verified {
                                    accepted_revision = Some(post_head);
                                    upd_val["push_status"] = json!("pushed");
                                } else {
                                    sync_state = "awaiting_push".into();
                                    remote_verified = false;
                                    upd_val["push_status"] = json!("push_unverified");
                                }
                            }
                            Err(push_err) => {
                                sync_state = "awaiting_push".into();
                                remote_verified = false;
                                upd_val["push_status"] = json!("push_failed");
                                upd_val["push_error"] = json!(push_err);
                            }
                        }
                    }
                    Some("branch_ready") => {
                        if cfg.auto_push && url.is_some() {
                            if let Some(upgrade_branch) = upd_val["branch"].as_str() {
                                let refspec = format!("{upgrade_branch}:{upgrade_branch}");
                                match git(&["push", "--", &cfg.remote, &refspec], &[]) {
                                    Ok(_) => {
                                        upd_val["push_status"] = json!("branch_pushed");
                                    }
                                    Err(push_err) => {
                                        upd_val["push_status"] = json!("branch_push_failed");
                                        upd_val["push_error"] = json!(push_err);
                                    }
                                }
                            }
                        } else {
                            upd_val["push_status"] = json!("local_only");
                        }
                    }
                    _ => {}
                }
                app_update = upd_val;
            }
            Err(err) => {
                app_update = json!({"status": "skipped_error", "error": err});
            }
        }
    }

    let final_head = revision("HEAD")?;
    let checkout_state = if let Some(outcome) = checkout_incomplete {
        CheckoutState {
            materialized_locally: false,
            checkout_repaired: false,
            checkout_status: outcome.checkout_status,
            checkout_error: outcome.checkout_error,
            remaining_action: Some(
                "Resolve the checkout blocker (for example, remove a stale .git/index.lock after confirming no other Git writer is active) and re-run `memoria sync` to materialize the accepted revision."
                    .into(),
            ),
        }
    } else {
        ensure_checkout_materialized(&final_head)?
    };
    if !checkout_state.materialized_locally && checkout_state.checkout_status != "bare_repository" {
        sync_state = "partial_checkout_pending".into();
    }
    let cleanup_complete = cleanup_failures.is_empty();
    let remaining_action = checkout_state.remaining_action.clone().or_else(|| {
        if !cleanup_complete {
            Some("One or more incorporated pending refs could not be deleted; inspect ref locks and re-run `memoria sync` to finish cleanup.".into())
        } else {
            None
        }
    });
    let (nodes, labels, storage_format) = if crate::glacier_cli::is_glacier_commit(&final_head) {
        let st = crate::glacier_cli::glacier_status(&final_head)?;
        (
            st["nodes"].as_u64().unwrap_or(0) as usize,
            st["labels"].as_u64().unwrap_or(0) as usize,
            "memoria.scale.v1",
        )
    } else {
        let snap = Snapshot::load(&final_head)?;
        (snap.records.len(), snap.graph.labels.len(), "v2")
    };
    Ok(json!({
        "commit": final_head,
        "accepted_revision": accepted_revision.filter(|_| remote_verified),
        "merged_revision": merged_revision,
        "branch": branch,
        "storage_format": storage_format,
        "nodes": nodes,
        "labels": labels,
        "sync_state": sync_state,
        "fetch_status": fetch_status,
        "drained": drained,
        "conflicts": conflicts,
        "remote_verified": remote_verified,
        "accepted_locally": true,
        "materialized_locally": checkout_state.materialized_locally,
        "published_remotely": remote_verified,
        "cleanup_complete": cleanup_complete,
        "cleanup_failures": cleanup_failures,
        "checkout_status": checkout_state.checkout_status,
        "checkout_repaired": checkout_state.checkout_repaired,
        "checkout_error": checkout_state.checkout_error,
        "remaining_action": remaining_action,
        "pr": pr_info,
        "pr_branch": pr_branch,
        "app_update": app_update,
        "config": {
            "auto_fetch": cfg.auto_fetch,
            "auto_merge": cfg.auto_merge,
            "auto_push": cfg.auto_push,
            "remote": cfg.remote
        }
    }))
}

// A worktree-local intent survives interruption between read-tree and ref
// commit. It never supplies an object to install. A retry must independently
// select the same branch, predecessor and tree from the current sync inputs.
fn checkout_intent(root: &std::path::Path) -> Result<std::path::PathBuf> {
    let raw =
        memoria_core::git_transport::git_in_dir(root, &["rev-parse", "--absolute-git-dir"], &[])?;
    let dir = std::str::from_utf8(&raw).map_err(|_| "invalid Git directory")?;
    Ok(std::path::Path::new(dir.trim_end_matches('\n')).join("memoria-cloud-checkout"))
}

fn reject_hidden_changes(root: &std::path::Path) -> Result<()> {
    let git = |args: &[&str]| memoria_core::git_transport::git_in_dir(root, args, &[]);
    // Never let a hidden tracked modification masquerade as a clean tree.
    if git(&["ls-files", "-v", "-z"])?
        .split(|b| *b == 0)
        .any(|entry| {
            entry
                .first()
                .is_some_and(|flag| *flag == b'S' || flag.is_ascii_lowercase())
        })
    {
        return Err("cloud-git sync: checkout has hidden or sparse entries".into());
    }
    Ok(())
}

fn verify_checkout(root: &std::path::Path, branch: &str, new: &str) -> Result<()> {
    let git = |args: &[&str]| memoria_core::git_transport::git_in_dir(root, args, &[]);
    if git(&["symbolic-ref", "-q", "HEAD"])? != format!("{branch}\n").as_bytes() {
        return Err("cloud-git sync: active branch changed".into());
    }
    git(&["diff-index", "--quiet", "--cached", new, "--"])?;
    git(&["diff-files", "--quiet", "--ignore-submodules=none", "--"])?;
    Ok(())
}

struct CheckoutIntent {
    branch: String,
    old: Option<String>,
    tree: Vec<u8>,
}

fn pending_checkout(root: &std::path::Path) -> Result<Option<CheckoutIntent>> {
    let data = match std::fs::read(checkout_intent(root)?) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(data) => data,
    };
    let (branch, old, tree) = serde_json::from_slice(&data)
        .map_err(|_| "cloud-git sync: unreadable pending checkout, inspect local changes")?;
    Ok(Some(CheckoutIntent { branch, old, tree }))
}

fn confirm_cloud_checkout(root: &std::path::Path, branch: &str, new: &str) -> Result<()> {
    use memoria_core::git_transport::{git_in_dir, resolve_ref_opt};
    let intent = pending_checkout(root)?.ok_or("cloud-git sync: missing checkout intent")?;
    if intent.branch != branch
        || intent.tree != git_in_dir(root, &["rev-parse", &format!("{new}^{{tree}}")], &[])?
        || resolve_ref_opt(root, branch)?.as_deref() != Some(new)
    {
        return Err(
            "cloud-git sync: pending checkout differs from HEAD, inspect local changes".into(),
        );
    }
    reject_hidden_changes(root)?;
    verify_checkout(root, branch, new)?;
    std::fs::remove_file(checkout_intent(root)?).map_err(|e| e.to_string())
}

/// Keep the expected HEAD locked through checkout. Dropping the transaction input
/// before commit aborts the ref update. Never reset a user's files on failure.
fn integrate_cloud_tip(
    root: &std::path::Path,
    branch: &str,
    old: Option<&str>,
    new: &str,
    current: bool,
) -> Result<()> {
    use memoria_core::git_transport::{atomic_update_refs_local, git_binary, git_in_dir, RefCasOp};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let git = |args: &[&str]| git_in_dir(root, args, &[]);
    let checkout = current && git(&["rev-parse", "--is-bare-repository"])? == b"false\n";
    let marker = format!("branch {branch}");
    let holders = git(&["worktree", "list", "--porcelain", "-z"])?
        .split(|b| *b == 0)
        .filter(|line| *line == marker.as_bytes())
        .count();
    if holders > usize::from(checkout) {
        return Err(format!(
            "cloud-git sync: {branch} is checked out in another worktree"
        ));
    }
    if !checkout {
        return atomic_update_refs_local(
            root,
            &[RefCasOp::Update {
                ref_name: branch.to_owned(),
                new_oid: new.to_owned(),
                expected_old_oid: old.map(str::to_owned),
            }],
        );
    }
    // Only literal object IDs may enter the line-oriented update-ref protocol.
    for oid in [Some(new), old].into_iter().flatten() {
        if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("cloud-git sync: invalid object ID".into());
        }
    }
    let mut child = Command::new(git_binary())
        .current_dir(root)
        .args(["--no-replace-objects", "update-ref", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Keep protocol failures in the CLI's structured error response.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut input = child.stdin.take().expect("piped update-ref stdin");
    let mut output = BufReader::new(child.stdout.take().expect("piped update-ref stdout"));
    let outcome = (|| -> Result<()> {
        let op = match old {
            Some(prev) => format!("update HEAD {new} {prev}"),
            None => format!("create HEAD {new}"),
        };
        writeln!(input, "start\n{op}\nprepare").map_err(|e| e.to_string())?;
        for expected in ["start: ok\n", "prepare: ok\n"] {
            let mut line = String::new();
            output.read_line(&mut line).map_err(|e| e.to_string())?;
            if line != expected {
                return Err("cloud-git sync: could not lock expected HEAD".into());
            }
        }
        checkout_cloud_tip(root, branch, old, new)?;
        writeln!(input, "commit").map_err(|e| e.to_string())?;
        let mut ack = String::new();
        output.read_line(&mut ack).map_err(|e| e.to_string())?;
        if ack != "commit: ok\n" {
            return Err(
                "cloud-git sync: missing HEAD commit acknowledgement, inspect local changes".into(),
            );
        }
        Ok(())
    })();
    drop(input);
    let status = child.wait().map_err(|e| e.to_string())?;
    outcome?;
    if !status.success() {
        return Err(
            "cloud-git sync: HEAD commit failed after checkout, inspect local changes".into(),
        );
    }
    verify_checkout(root, branch, new)?;
    if memoria_core::git_transport::resolve_ref_opt(root, branch)?.as_deref() != Some(new) {
        return Err("cloud-git sync: committed branch changed, inspect local changes".into());
    }
    confirm_cloud_checkout(root, branch, new)
}

fn checkout_cloud_tip(
    root: &std::path::Path,
    branch: &str,
    old: Option<&str>,
    new: &str,
) -> Result<()> {
    let git = |args: &[&str]| memoria_core::git_transport::git_in_dir(root, args, &[]);
    if git(&["symbolic-ref", "-q", "HEAD"])? != format!("{branch}\n").as_bytes() {
        return Err("cloud-git sync: active branch changed".into());
    }
    let path = checkout_intent(root)?;
    let tree = git(&["rev-parse", &format!("{new}^{{tree}}")])?;
    let intent = serde_json::to_vec(&(branch, old, tree)).map_err(|e| e.to_string())?;
    let pending = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
        Ok(data) if data == intent => true,
        Ok(_) => {
            return Err("cloud-git sync: another checkout is pending, inspect local changes".into())
        }
    };
    reject_hidden_changes(root)?;
    if pending && verify_checkout(root, branch, new).is_ok() {
        return Ok(());
    }
    if !git(&[
        "--no-optional-locks",
        "status",
        "--porcelain=v1",
        "--untracked-files=no",
        "--ignore-submodules=none",
    ])?
    .is_empty()
    {
        return Err("cloud-git sync: preserve local changes before updating the checkout".into());
    }
    let base = match old {
        Some(prev) => prev.to_owned(),
        None => String::from_utf8_lossy(&git(&["mktree"])?)
            .trim()
            .to_owned(),
    };
    // Git permits a two-tree checkout to overwrite ignored files. Check
    // actual incoming additions (including rename targets) without treating
    // unrelated untracked backend metadata as user edits.
    let added = git(&[
        "diff-tree",
        "-r",
        "-z",
        "--no-renames",
        "--name-only",
        "--diff-filter=A",
        &base,
        new,
        "--",
    ])?;
    for entry in added.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let name = std::str::from_utf8(entry).map_err(|_| "invalid checkout path")?;
        let mut path = root.to_path_buf();
        let mut components = std::path::Path::new(name).components().peekable();
        while let Some(part) = components.next() {
            let std::path::Component::Normal(part) = part else {
                return Err("invalid checkout path".into());
            };
            path.push(part);
            match path.symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(e.to_string()),
                Ok(meta) if meta.is_dir() && components.peek().is_some() => {}
                Ok(_) => {
                    return Err("cloud-git sync: incoming path collides with a local entry".into())
                }
            }
        }
    }
    if !pending {
        use std::io::Write;
        let mut file = std::fs::File::create_new(&path).map_err(|e| e.to_string())?;
        file.write_all(&intent)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
    }
    git(&["read-tree", "-u", "-m", &base, new]).map_err(|e| {
        // A locked index may have prevented all changes. A partial change
        // remains journaled for a checked retry, never an automatic reset.
        if verify_checkout(root, branch, &base).is_ok() {
            let _ = std::fs::remove_file(&path);
        }
        format!("cloud-git sync: {e}. Check local files and retry sync with the same inputs")
    })?;
    verify_checkout(root, branch, new)
}

/// Bidirectional Git-structured cloud synchronization against any [`memoria_core::storage_backend::MemoriaStorageBackend`]
/// (e.g., DPoP-authenticated PostgreSQL/Supabase S3-style object store via `dactyl-db`).
///
/// Preserves exact Git commit/tree/blob structure, fast-forwards when behind, delta-pushes when
/// ahead, and runs Memoria's semantic 3-way graph merge (`reconcile_commits`) when local and
/// cloud branches diverge, before atomically CAS-advancing the remote ref.
pub fn sync_git_with_cloud(
    repo_root: &std::path::Path,
    backend: &dyn memoria_core::storage_backend::MemoriaStorageBackend,
    remote_name: &str,
    branch_override: Option<&str>,
    auto_push: bool,
    actor: &str,
) -> Result<Value> {
    use memoria_core::git_object_store::{
        fetch_git_refs, normalize_git_ref_name, push_git_refs, GitCloudFetchOptions,
        GitCloudPushOptions, GIT_OBJECT_STORE_SCHEMA_VERSION,
    };
    use memoria_core::git_transport::{git_in_dir, resolve_ref_opt};

    let remote_name = if remote_name.trim().is_empty() {
        "cloud"
    } else {
        remote_name.trim()
    };
    let head_sym = git_in_dir(repo_root, &["symbolic-ref", "-q", "HEAD"], &[])
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .filter(|s| s.starts_with("refs/heads/"));

    let full_ref = match branch_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => normalize_git_ref_name(b)?,
        None => head_sym
            .clone()
            .unwrap_or_else(|| "refs/heads/main".to_owned()),
    };
    let branch_short = full_ref
        .strip_prefix("refs/heads/")
        .unwrap_or(full_ref.as_str())
        .to_owned();
    let is_current_branch = head_sym.as_deref() == Some(full_ref.as_str());

    // 1. Fetch remote ref and all reachable objects into tracking ref.
    let fetch_report = fetch_git_refs(
        repo_root,
        backend,
        &GitCloudFetchOptions {
            refs: vec![full_ref.clone()],
            remote_tracking_name: Some(remote_name.to_owned()),
        },
    )?;

    let remote_oid = fetch_report
        .refs
        .iter()
        .find(|r| r.remote_ref == full_ref)
        .map(|r| r.oid.clone());
    let local_oid = resolve_ref_opt(repo_root, &full_ref)?;

    if is_current_branch {
        if let Some(intent) = pending_checkout(repo_root)? {
            if intent.old != local_oid {
                // A lost acknowledgement may leave the new HEAD already installed.
                let loc = local_oid
                    .as_deref()
                    .ok_or("cloud-git sync: missing previously checked out HEAD")?;
                confirm_cloud_checkout(repo_root, &full_ref, loc)?;
            } else if remote_oid.as_deref().is_none_or(|rem| {
                local_oid.as_deref().is_some_and(|loc| {
                    loc == rem
                        || git_in_dir(repo_root, &["merge-base", "--is-ancestor", rem, loc], &[])
                            .is_ok()
                })
            }) {
                // Otherwise require an actual integration (and recheck under lock).
                return Err("cloud-git sync: pending checkout has no incoming update, inspect local changes".into());
            }
        }
    }
    let sync_state: String;
    let mut final_oid = local_oid.clone();
    let mut push_report: Option<Value> = None;
    let mut merged_revision: Option<String> = None;

    match (local_oid.as_deref(), remote_oid.as_deref()) {
        (None, None) => {
            sync_state = "empty".to_owned();
        }
        (Some(loc), None) => {
            if auto_push {
                let pr = push_git_refs(
                    repo_root,
                    backend,
                    &GitCloudPushOptions {
                        refs: vec![full_ref.clone()],
                        all_refs: false,
                        force_with_lease: false,
                        update_head_symbolic_ref: Some(full_ref.clone()),
                        actor: actor.to_owned(),
                        record_audit_ledger: true,
                        inline_threshold_bytes: None,
                        chunk_size_bytes: None,
                    },
                )?;
                push_report = Some(serde_json::to_value(&pr).map_err(|e| e.to_string())?);
                sync_state = "pushed_initial".to_owned();
            } else {
                sync_state = "local_only".to_owned();
            }
            final_oid = Some(loc.to_owned());
        }
        (None, Some(rem)) => {
            integrate_cloud_tip(repo_root, &full_ref, None, rem, is_current_branch)?;
            sync_state = "hydrated_local".to_owned();
            final_oid = Some(rem.to_owned());
        }
        (Some(loc), Some(rem)) if loc == rem => {
            sync_state = "up_to_date".to_owned();
            final_oid = Some(loc.to_owned());
        }
        (Some(loc), Some(rem)) => {
            let local_is_ancestor =
                git_in_dir(repo_root, &["merge-base", "--is-ancestor", loc, rem], &[]).is_ok();
            let remote_is_ancestor =
                git_in_dir(repo_root, &["merge-base", "--is-ancestor", rem, loc], &[]).is_ok();

            if local_is_ancestor {
                integrate_cloud_tip(repo_root, &full_ref, Some(loc), rem, is_current_branch)?;
                sync_state = "fast_forwarded_local".to_owned();
                final_oid = Some(rem.to_owned());
            } else if remote_is_ancestor {
                if auto_push {
                    let pr = push_git_refs(
                        repo_root,
                        backend,
                        &GitCloudPushOptions {
                            refs: vec![full_ref.clone()],
                            all_refs: false,
                            force_with_lease: false,
                            update_head_symbolic_ref: None,
                            actor: actor.to_owned(),
                            record_audit_ledger: true,
                            inline_threshold_bytes: None,
                            chunk_size_bytes: None,
                        },
                    )?;
                    push_report = Some(serde_json::to_value(&pr).map_err(|e| e.to_string())?);
                    sync_state = "pushed_fast_forward".to_owned();
                } else {
                    sync_state = "ahead_local_only".to_owned();
                }
                final_oid = Some(loc.to_owned());
            } else {
                // Diverged: run Memoria semantic 3-way graph reconciliation (with automatic
                // ID-remapping fallback for concurrent offline v2 note additions) and record
                // a real two-parent Git merge commit preserving full lineage of both devices.
                let mb_raw = git_in_dir(repo_root, &["merge-base", loc, rem], &[])?;
                let merge_base = String::from_utf8(mb_raw)
                    .map_err(|_| "invalid UTF-8 from git merge-base")?
                    .trim()
                    .to_owned();
                let prev_cwd = std::env::current_dir().ok();
                let need_chdir = prev_cwd.as_deref().and_then(|c| c.canonicalize().ok())
                    != repo_root.canonicalize().ok();
                if need_chdir {
                    std::env::set_current_dir(repo_root)
                        .map_err(|e| format!("chdir to repo_root failed: {e}"))?;
                }
                let reconcile_tree_res = match reconcile_commits(&merge_base, rem, loc) {
                    Ok(tree_oid) => Ok(tree_oid),
                    Err(err)
                        if err.contains("conflict merging ")
                            && verify_data_only(&merge_base, loc).is_ok()
                            && verify_data_only(&merge_base, rem).is_ok() =>
                    {
                        reconcile_v2_concurrent_additions(&merge_base, rem, loc).map_err(
                            |fallback_err| format!("{err}; fallback failed: {fallback_err}"),
                        )
                    }
                    Err(err) => Err(err),
                };
                if need_chdir {
                    if let Some(prev) = prev_cwd {
                        let _ = std::env::set_current_dir(prev);
                    }
                }
                let merged_tree = reconcile_tree_res?;
                let commit_raw = git_in_dir(
                    repo_root,
                    &[
                        "commit-tree",
                        &merged_tree,
                        "-p",
                        loc,
                        "-p",
                        rem,
                        "-m",
                        "Reconcile Memoria cloud Git divergence",
                    ],
                    &[],
                )?;
                let merged_oid = String::from_utf8(commit_raw)
                    .map_err(|_| "invalid UTF-8 from git commit-tree")?
                    .trim()
                    .to_owned();
                integrate_cloud_tip(
                    repo_root,
                    &full_ref,
                    Some(loc),
                    &merged_oid,
                    is_current_branch,
                )?;
                merged_revision = Some(merged_oid.clone());
                final_oid = Some(merged_oid);
                if auto_push {
                    let pr = push_git_refs(
                        repo_root,
                        backend,
                        &GitCloudPushOptions {
                            refs: vec![full_ref.clone()],
                            all_refs: false,
                            force_with_lease: false,
                            update_head_symbolic_ref: None,
                            actor: actor.to_owned(),
                            record_audit_ledger: true,
                            inline_threshold_bytes: None,
                            chunk_size_bytes: None,
                        },
                    )?;
                    push_report = Some(serde_json::to_value(&pr).map_err(|e| e.to_string())?);
                    sync_state = "reconciled_and_pushed".to_owned();
                } else {
                    sync_state = "reconciled_local_only".to_owned();
                }
            }
        }
    }

    Ok(json!({
        "status": "ok",
        "schema_version": GIT_OBJECT_STORE_SCHEMA_VERSION,
        "backend": backend.backend_kind().as_str(),
        "remote": remote_name,
        "ref_name": full_ref,
        "branch": branch_short,
        "sync_state": sync_state,
        "local_oid_before": local_oid,
        "remote_oid_before": remote_oid,
        "merged_revision": merged_revision,
        "commit": final_oid,
        "fetch": fetch_report,
        "push": push_report,
    }))
}

/// Lossless ID-remapping reconciliation for concurrent offline v2 note additions that
/// independently allocated overlapping sequential dictionary (`sources`/`times`/`labels`)
/// or node IDs on top of `base_rev`. Fails closed if any pre-existing base node was
/// modified differently on both branches.
fn reconcile_v2_concurrent_additions(
    base_rev: &str,
    remote_rev: &str,
    local_rev: &str,
) -> Result<String> {
    let base = revision(base_rev)?;
    let remote = revision(remote_rev)?;
    let local = revision(local_rev)?;
    if crate::glacier_cli::is_glacier_commit(&base)
        || crate::glacier_cli::is_glacier_commit(&remote)
        || crate::glacier_cli::is_glacier_commit(&local)
    {
        return Err("glacier commits do not use v2 sequential ID remapping".into());
    }

    let b_snap = Snapshot::load(&base)?;
    let r_snap = Snapshot::load(&remote)?;
    let l_snap = Snapshot::load(&local)?;

    // Ensure no pre-existing base node was divergently mutated on both sides.
    for (&id, b_rec) in &b_snap.records {
        let r_rec = r_snap.records.get(&id);
        let l_rec = l_snap.records.get(&id);
        if r_rec != Some(b_rec) && l_rec != Some(b_rec) && r_rec != l_rec {
            return Err(format!("genuine conflict on preexisting node {id}"));
        }
    }

    let mut merged = Graph {
        sources: r_snap.graph.sources.clone(),
        times: r_snap.graph.times.clone(),
        labels: r_snap.graph.labels.clone(),
        aliases: r_snap.graph.aliases.clone(),
        postings: Map::new(),
        nodes: r_snap.graph.nodes.clone(),
        attention: r_snap.graph.attention.clone(),
        attachments: r_snap.graph.attachments.clone(),
        bitemporal: r_snap.graph.bitemporal.clone(),
    };
    let mut records = r_snap.records.clone();

    let alloc_dict = |dict: &mut Map<u32, String>, value: &str| -> u32 {
        if let Some((&existing_id, _)) = dict.iter().find(|(_, v)| v.as_str() == value) {
            return existing_id;
        }
        let next_id = dict.keys().next_back().copied().unwrap_or(0).saturating_add(1);
        dict.insert(next_id, value.to_owned());
        next_id
    };

    // Map local-only newly added records onto fresh non-colliding IDs in `merged`.
    let mut node_remap: Map<u32, u32> = Map::new();
    let mut next_node_id = records
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);

    let mut local_new_ids: Vec<u32> = l_snap
        .records
        .keys()
        .copied()
        .filter(|id| !b_snap.records.contains_key(id))
        .collect();
    local_new_ids.sort_unstable();

    for old_id in &local_new_ids {
        node_remap.insert(*old_id, next_node_id);
        next_node_id = next_node_id.saturating_add(1);
    }

    for &old_id in &local_new_ids {
        let new_id = node_remap[&old_id];
        let old_rec = &l_snap.records[&old_id];
        let src_str = l_snap
            .graph
            .sources
            .get(&old_rec.source)
            .ok_or_else(|| format!("missing source {} for local node {old_id}", old_rec.source))?;
        let time_str = l_snap
            .graph
            .times
            .get(&old_rec.time)
            .ok_or_else(|| format!("missing time {} for local node {old_id}", old_rec.time))?;
        let new_source = alloc_dict(&mut merged.sources, src_str);
        let new_time = alloc_dict(&mut merged.times, time_str);

        let new_rec = Datagram {
            metadata: old_rec.metadata,
            source: new_source,
            time: new_time,
            payload: old_rec.payload.clone(),
        };
        records.insert(new_id, new_rec);

        if let Some(old_node) = l_snap.graph.nodes.get(&old_id) {
            let mut remapped_node = old_node.clone();
            remapped_node.labels = old_node
                .labels
                .iter()
                .filter_map(|&lid| l_snap.graph.labels.get(&lid))
                .map(|lbl| alloc_dict(&mut merged.labels, lbl))
                .collect();
            for edge in &mut remapped_node.edges {
                if let Some(&mapped_target) = node_remap.get(&edge.target) {
                    edge.target = mapped_target;
                }
            }
            merged.nodes.insert(new_id, remapped_node);
        }
        if let Some(att) = l_snap.graph.attention.get(&old_id) {
            merged.attention.insert(new_id, *att);
        }
        if let Some(atts) = l_snap.graph.attachments.get(&old_id) {
            merged.attachments.insert(new_id, atts.clone());
        }
        if let Some(bt) = l_snap.graph.bitemporal.get(&old_id) {
            merged.bitemporal.insert(new_id, bt.clone());
        }
    }

    // Preserve auxiliary overflow blobs for remote records + remapped local additions.
    let list_aux_blobs = |rev: &str| -> Result<Map<u32, String>> {
        let mut out = Map::new();
        let raw = git(&["ls-tree", "-r", "-z", rev, "note-data/aux"], &[]).unwrap_or_default();
        for entry in raw.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let line = std::str::from_utf8(entry).map_err(|_| "invalid aux tree entry")?;
            let Some((meta, path)) = line.split_once('\t') else {
                continue;
            };
            let Some(rest) = path.strip_prefix("note-data/") else {
                continue;
            };
            let Some(id) = crate::store::parse_aux_path(rest) else {
                continue;
            };
            let cols: Vec<&str> = meta.split_whitespace().collect();
            if cols.len() >= 3 && cols[0] == "100644" && cols[1] == "blob" {
                out.insert(id, cols[2].to_owned());
            }
        }
        Ok(out)
    };
    let mut merged_aux = list_aux_blobs(&remote)?;
    let l_aux = list_aux_blobs(&local)?;
    for &old_id in &local_new_ids {
        if let Some(blob_oid) = l_aux.get(&old_id) {
            merged_aux.insert(node_remap[&old_id], blob_oid.clone());
        }
    }

    merged.postings = merged.index()?;
    let snap = Snapshot {
        graph: merged,
        records,
    };
    snap.tree_with_aux(&remote, &merged_aux)
}
