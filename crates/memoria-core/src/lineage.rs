//! Offline Git-native note lineage and occurrence history (#100).
//!
//! Reconstructs which version of a note existed at a pinned Git commit, what changed,
//! and which source was cited — strictly from existing Git parents and committed
//! `note-data/` objects. No second ledger, no compulsory signing, no daemon, no network.

use crate::{
    codec::sha256_hex,
    edges::EdgeKind,
    store::{cat_file_batch, git, revision, Context, Graph},
    Datagram, Field, VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set, VecDeque},
    fs,
    path::PathBuf,
};

type Result<T> = std::result::Result<T, String>;

const DEFAULT_MAX_COMMITS: usize = 512;
const DEFAULT_MAX_BLOBS: usize = 256;
const MAX_SENSITIVITY_CODE: u8 = 3;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageRequest {
    pub revision: String,
    pub node_id: u32,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub trusted_checkpoint: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub max_commits: Option<usize>,
    #[serde(default)]
    pub max_blobs: Option<usize>,
    /// Optional extra branch/commit tips to inspect alongside `revision` for unresolved forks.
    #[serde(default)]
    pub additional_heads: Vec<String>,
    /// When true (or automatically on shared/read-only stores), redact omitted sensitivity counts
    /// to `null` to prevent existence/count oracles (#194).
    #[serde(default)]
    pub redact_omitted_counts: bool,
}

#[derive(Clone, Debug)]
struct RawCommit {
    oid: String,
    parents: Vec<String>,
    author_name: String,
    author_email: String,
    author_ts: i64,
    committer_name: String,
    committer_email: String,
    committer_ts: i64,
    sig_code: String,
    node_blob_oid: Option<String>,
    node_deleted: bool,
    graph_blob_oid: Option<String>,
    touched_note_data: bool,
}

#[derive(Clone, Debug)]
struct DecodedVersion {
    blob_oid: Option<String>,
    blob_sha256: Option<String>,
    datagram: Option<Datagram>,
    context: Option<Context>,
    source_text: Option<String>,
    time_text: Option<String>,
    label_names: Vec<String>,
    attachments: Vec<crate::store::Attachment>,
    permitted: bool,
}

fn default_repo_id() -> Result<String> {
    let raw = git(&["rev-parse", "--git-common-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-common-dir")?
        .trim();
    let p = PathBuf::from(s);
    let abs = if p.is_absolute() {
        p
    } else {
        crate::store::current_repo_root()?.join(p)
    };
    let canon = fs::canonicalize(&abs).unwrap_or(abs);
    Ok(format!(
        "repo:{}",
        &sha256_hex(canon.to_string_lossy().as_bytes())[..16]
    ))
}

fn is_shallow_repo() -> bool {
    git(&["rev-parse", "--is-shallow-repository"], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .is_some_and(|s| s.trim() == "true")
}

fn shallow_boundary_commits() -> Set<String> {
    let mut out = Set::new();
    let Ok(raw) = git(&["rev-parse", "--git-common-dir"], &[]) else {
        return out;
    };
    let s = String::from_utf8_lossy(&raw).trim().to_owned();
    let shallow_path = PathBuf::from(s).join("shallow");
    if let Ok(content) = fs::read_to_string(shallow_path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if matches!(trimmed.len(), 40 | 64) {
                out.insert(trimmed.to_owned());
            }
        }
    }
    out
}

fn signature_label(code: &str) -> &'static str {
    match code.trim() {
        "G" => "valid_signature",
        "B" => "bad_signature",
        "U" => "good_signature_unknown_validity",
        "X" => "good_signature_expired",
        "Y" => "good_signature_expired_key",
        "R" => "good_signature_revoked_key",
        "E" => "cannot_verify_signature",
        _ => "unsigned",
    }
}

fn check_trusted_checkpoint(rev_oid: &str, checkpoint: Option<&str>) -> Value {
    let Some(cp_raw) = checkpoint else {
        return json!({
            "supplied": false,
            "status": "no_trusted_reference_supplied",
            "omitted_history_claim": "none",
            "explanation": "No trusted checkpoint supplied; Memoria makes no claim about history omitted or rewritten outside the local commit graph."
        });
    };
    let Ok(cp_oid) = revision(cp_raw) else {
        return json!({
            "supplied": true,
            "checkpoint": cp_raw,
            "status": "missing_checkpoint",
            "omitted_history_claim": "checkpoint_missing_locally",
            "explanation": "Supplied trusted checkpoint commit is not present in the local Git object store."
        });
    };
    if cp_oid == rev_oid {
        return json!({
            "supplied": true,
            "checkpoint": cp_oid,
            "status": "equal",
            "merge_base": cp_oid,
            "explanation": "Pinned revision matches the supplied trusted checkpoint exactly."
        });
    }
    let cp_is_anc = git(&["merge-base", "--is-ancestor", &cp_oid, rev_oid], &[]).is_ok();
    if cp_is_anc {
        return json!({
            "supplied": true,
            "checkpoint": cp_oid,
            "status": "ancestor",
            "merge_base": cp_oid,
            "explanation": "Pinned revision descends from the supplied trusted checkpoint."
        });
    }
    let rev_is_anc = git(&["merge-base", "--is-ancestor", rev_oid, &cp_oid], &[]).is_ok();
    if rev_is_anc {
        return json!({
            "supplied": true,
            "checkpoint": cp_oid,
            "status": "descendant_behind",
            "merge_base": rev_oid,
            "explanation": "Pinned revision is behind the supplied trusted checkpoint."
        });
    }
    let merge_base = git(&["merge-base", &cp_oid, rev_oid], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    json!({
        "supplied": true,
        "checkpoint": cp_oid,
        "status": "divergent",
        "merge_base": merge_base,
        "explanation": "Pinned revision has diverged from the supplied trusted checkpoint; neither is an ancestor of the other."
    })
}

fn check_archive_rollover_state(node_id: u32, permitted_blobs: &Set<String>) -> Value {
    let Ok(dir) = crate::archive::memoria_derived_dir() else {
        return json!({ "derived_state_present": false, "archived_blob_count": 0 });
    };
    let state_path = dir.join("state.json");
    let Ok(raw) = fs::read(&state_path) else {
        return json!({ "derived_state_present": false, "archived_blob_count": 0 });
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return json!({ "derived_state_present": false, "archived_blob_count": 0 });
    };
    let archived: Vec<String> = val
        .get("archived_versions")
        .and_then(|v| v.get(&node_id.to_string()))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .filter(|b| permitted_blobs.contains(b))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "derived_state_present": true,
        "archived_blob_count": archived.len(),
        "archived_content_refs": archived,
        "disposable_derived_index": true
    })
}

/// Walk the Git commit DAG from one or more heads, collecting commit headers and
/// `--raw` path diffs for `note-data/<node_id>` and `note-data/graph`.
fn walk_git_dag(
    heads: &[String],
    node_id: u32,
    max_commits: usize,
) -> Result<(Vec<RawCommit>, bool)> {
    let node_path = format!("note-data/{node_id}");
    // Use ASCII record/unit separators so author names/emails cannot spoof formatting.
    let fmt = "MEMORIA_COMMIT%x1f%H%x1f%P%x1f%an%x1f%ae%x1f%at%x1f%cn%x1f%ce%x1f%ct%x1f%G?";
    let fmt_arg = format!("--format={fmt}");
    let max_plus_one = (max_commits + 1).to_string();
    let mut args = vec![
        "log",
        "--topo-order",
        "--raw",
        "-m",
        "--no-abbrev",
        "--no-renames",
        "-n",
        &max_plus_one,
        &fmt_arg,
    ];
    for h in heads {
        args.push(h.as_str());
    }
    let raw = git(&args, &[])?;
    let text = String::from_utf8_lossy(&raw);

    let mut commits_by_oid: Map<String, RawCommit> = Map::new();
    let mut order: Vec<String> = Vec::new();
    let mut current_oid: Option<String> = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MEMORIA_COMMIT\x1f") {
            let parts: Vec<&str> = rest.split('\x1f').collect();
            if parts.len() >= 9 {
                let oid = parts[0].to_owned();
                let parents: Vec<String> = parts[1]
                    .split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                current_oid = Some(oid.clone());
                if !commits_by_oid.contains_key(&oid) {
                    order.push(oid.clone());
                    commits_by_oid.insert(
                        oid.clone(),
                        RawCommit {
                            oid,
                            parents,
                            author_name: parts[2].to_owned(),
                            author_email: parts[3].to_owned(),
                            author_ts: parts[4].parse().unwrap_or(0),
                            committer_name: parts[5].to_owned(),
                            committer_email: parts[6].to_owned(),
                            committer_ts: parts[7].parse().unwrap_or(0),
                            sig_code: parts[8].to_owned(),
                            node_blob_oid: None,
                            node_deleted: false,
                            graph_blob_oid: None,
                            touched_note_data: false,
                        },
                    );
                }
            }
        } else if line.starts_with(':') {
            if let (Some(ref oid), Some((meta, path))) = (&current_oid, line.split_once('\t')) {
                if let Some(c) = commits_by_oid.get_mut(oid) {
                    let parts: Vec<&str> = meta.split_whitespace().collect();
                    if parts.len() >= 5 {
                        let new_oid = parts[3];
                        let status = parts[4];
                        if path.starts_with("note-data/") {
                            c.touched_note_data = true;
                        }
                        if path == node_path {
                            if status.starts_with('D') {
                                c.node_deleted = true;
                            } else if !new_oid.chars().all(|ch| ch == '0') {
                                c.node_blob_oid = Some(new_oid.to_owned());
                            }
                        } else if path == "note-data/graph" && !status.starts_with('D') {
                            if !new_oid.chars().all(|ch| ch == '0') {
                                c.graph_blob_oid = Some(new_oid.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    let truncated = order.len() > max_commits;
    if truncated {
        order.truncate(max_commits);
    }
    let commits = order
        .into_iter()
        .filter_map(|oid| commits_by_oid.remove(&oid))
        .collect();
    Ok((commits, truncated))
}

fn node_is_permitted(datagram: &Datagram, max_sensitivity: Option<u8>) -> bool {
    match max_sensitivity {
        None => true,
        Some(max_s) => {
            datagram.payload != "[REDACTED]"
                && datagram
                    .metadata
                    .get(Field::Sensitivity)
                    .is_some_and(|v| v.code() <= max_s)
        }
    }
}

fn fetch_commit_node_state(
    commit: &str,
    node_id: u32,
    max_sensitivity: Option<u8>,
    blobs_read: &mut usize,
    bytes_read: &mut usize,
) -> Result<DecodedVersion> {
    let graph_spec = format!("{commit}:note-data/graph");
    let node_spec = format!("{commit}:note-data/{node_id}");
    if crate::glacier_cli::is_glacier_commit(commit) {
        let mut stats = crate::scale_store::IoStats::default();
        let dicts = crate::glacier_cli::glacier_load_dictionaries(commit, &mut stats);
        let Some((rec, _tier, gstats)) = crate::glacier_cli::glacier_get_record(commit, node_id)?
        else {
            return Ok(DecodedVersion {
                blob_oid: None,
                blob_sha256: None,
                datagram: None,
                context: None,
                source_text: None,
                time_text: None,
                label_names: Vec::new(),
                attachments: Vec::new(),
                permitted: true,
            });
        };
        *blobs_read += 1 + gstats.blocks_inflated + gstats.ledgers_opened;
        *bytes_read += (stats.bytes_read + gstats.bytes_read) as usize;
        let meta = rec.metadata()?;
        let datagram = Datagram {
            metadata: meta,
            source: rec.source_id,
            time: rec.time_id,
            payload: rec.payload.clone(),
        };
        let permitted = rec.plane == crate::DatagramPlane::AdvisoryMemory
            && node_is_permitted(&datagram, max_sensitivity);
        if !permitted {
            return Ok(DecodedVersion {
                blob_oid: None,
                blob_sha256: None,
                datagram: None,
                context: None,
                source_text: None,
                time_text: None,
                label_names: Vec::new(),
                attachments: Vec::new(),
                permitted: false,
            });
        }
        let edges: Vec<crate::store::Edge> =
            crate::glacier_cli::glacier_load_edges_for_node(commit, node_id, &mut stats)?
                .into_iter()
                .filter(|e| e.active && e.src == node_id)
                .map(|e| crate::store::Edge {
                    kind: e.kind,
                    target: e.dst,
                    reason: None,
                    asserted_by: (!e.asserted_by.is_empty()).then_some(e.asserted_by),
                    evidence_ref: (!e.evidence_ref.is_empty()).then_some(e.evidence_ref),
                    source_revision: (!e.source_revision.is_empty()).then_some(e.source_revision),
                })
                .collect();
        let label_set: Set<u32> = rec.labels.iter().copied().collect();
        let label_names: Vec<String> = rec
            .labels
            .iter()
            .filter_map(|lid| dicts.labels.get(lid).cloned())
            .collect();
        let source_text = dicts.sources.get(&rec.source_id).cloned();
        let time_text = dicts.times.get(&rec.time_id).cloned();
        let mut raw_rec = Vec::new();
        crate::scale_store::encode_record(&mut raw_rec, &rec);
        let blob_sha256 = sha256_hex(&raw_rec);
        let context = Context {
            provenance: rec.provenance,
            labels: label_set,
            edges,
        };
        return Ok(DecodedVersion {
            blob_oid: Some(format!("glacier:{}:{}", commit, node_id)),
            blob_sha256: Some(blob_sha256),
            datagram: Some(datagram),
            context: Some(context),
            source_text,
            time_text,
            label_names,
            attachments: rec.attachments,
            permitted: true,
        });
    }

    let req = format!("{graph_spec}\n{node_spec}\n");
    let out = git(&["cat-file", "--batch"], req.as_bytes())?;
    let mut pos = 0usize;
    let next = |pos: &mut usize| -> Result<Option<(String, Vec<u8>)>> {
        if *pos >= out.len() {
            return Ok(None);
        }
        let nl = out[*pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("truncated cat-file header")?;
        let hdr =
            std::str::from_utf8(&out[*pos..*pos + nl]).map_err(|_| "invalid cat-file header")?;
        *pos += nl + 1;
        let parts: Vec<&str> = hdr.split_whitespace().collect();
        if parts.last() == Some(&"missing") {
            return Ok(None);
        }
        if parts.len() != 3 || parts[1] != "blob" {
            return Ok(None);
        }
        let size: usize = parts[2].parse().map_err(|_| "invalid blob size")?;
        if *pos + size + 1 > out.len() {
            return Err("truncated cat-file body".into());
        }
        let body = out[*pos..*pos + size].to_vec();
        *pos += size + 1;
        Ok(Some((parts[0].to_owned(), body)))
    };

    let graph_opt = next(&mut pos)?;
    let node_opt = next(&mut pos)?;

    let graph: Option<Graph> = match graph_opt {
        Some((_, raw)) => {
            *blobs_read += 1;
            *bytes_read += raw.len();
            serde_json::from_slice(&raw).ok()
        }
        None => None,
    };

    let Some((blob_oid, raw_node)) = node_opt else {
        return Ok(DecodedVersion {
            blob_oid: None,
            blob_sha256: None,
            datagram: None,
            context: None,
            source_text: None,
            time_text: None,
            label_names: Vec::new(),
            attachments: Vec::new(),
            permitted: true,
        });
    };

    *blobs_read += 1;
    *bytes_read += raw_node.len();
    let blob_sha256 = sha256_hex(&raw_node);

    let Some(ref g) = graph else {
        return Ok(DecodedVersion {
            blob_oid: Some(blob_oid),
            blob_sha256: Some(blob_sha256),
            datagram: None,
            context: None,
            source_text: None,
            time_text: None,
            label_names: Vec::new(),
            attachments: Vec::new(),
            permitted: max_sensitivity.is_none(),
        });
    };

    let datagram = Datagram::decode(&raw_node, g).map_err(|e| format!("{e:?}"))?;
    let permitted = node_is_permitted(&datagram, max_sensitivity);
    if !permitted {
        // Fail closed: drop all content and identifying metadata immediately.
        return Ok(DecodedVersion {
            blob_oid: None,
            blob_sha256: None,
            datagram: None,
            context: None,
            source_text: None,
            time_text: None,
            label_names: Vec::new(),
            attachments: Vec::new(),
            permitted: false,
        });
    }

    let context = g.nodes.get(&node_id).cloned();
    let source_text = g.sources.get(&datagram.source).cloned();
    let time_text = g.times.get(&datagram.time).cloned();
    let label_names = context
        .as_ref()
        .map(|ctx| {
            ctx.labels
                .iter()
                .filter_map(|lid| g.labels.get(lid).cloned())
                .collect()
        })
        .unwrap_or_default();
    let attachments = g.attachments.get(&node_id).cloned().unwrap_or_default();

    Ok(DecodedVersion {
        blob_oid: Some(blob_oid),
        blob_sha256: Some(blob_sha256),
        datagram: Some(datagram),
        context,
        source_text,
        time_text,
        label_names,
        attachments,
        permitted: true,
    })
}

/// Filter outgoing edges of a node so no restricted target node ID leaks when `max_sensitivity` is set.
fn filter_permitted_edges(
    commit: &str,
    edges: &[crate::store::Edge],
    max_sensitivity: Option<u8>,
    blobs_read: &mut usize,
    bytes_read: &mut usize,
) -> Vec<Value> {
    if edges.is_empty() {
        return Vec::new();
    }
    let Some(max_s) = max_sensitivity else {
        return edges
            .iter()
            .map(|e| {
                let kind = EdgeKind::classify(&e.kind);
                json!({
                    "kind": e.kind,
                    "canonical_kind": kind.canonical_name(),
                    "target": e.target,
                    "propagates_dependency": kind.propagates_dependency(),
                    "reason": e.reason,
                    "asserted_by": e.asserted_by,
                    "evidence_ref": e.evidence_ref,
                    "source_revision": e.source_revision,
                    "verification_status": "unverified_claim"
                })
            })
            .collect();
    };

    // Verify each target node's sensitivity before emitting the edge.
    let mut specs = Vec::with_capacity(edges.len());
    for e in edges {
        specs.push(format!("{commit}:note-data/{}", e.target));
    }
    let target_ok: Set<u32> = match cat_file_batch(&specs) {
        Ok(blobs) => {
            *blobs_read += blobs.len();
            let mut ok = Set::new();
            for (e, raw) in edges.iter().zip(blobs.iter()) {
                *bytes_read += raw.len();
                if raw.len() >= 16 {
                    if let Ok(meta) = crate::Metadata::decode(raw[..6].try_into().unwrap()) {
                        let payload_ok = &raw[16..] != b"[REDACTED]";
                        if payload_ok
                            && meta
                                .get(Field::Sensitivity)
                                .is_some_and(|v| v.code() <= max_s)
                        {
                            ok.insert(e.target);
                        }
                    }
                }
            }
            ok
        }
        Err(_) => Set::new(),
    };

    edges
        .iter()
        .filter(|e| target_ok.contains(&e.target))
        .map(|e| {
            let kind = EdgeKind::classify(&e.kind);
            json!({
                "kind": e.kind,
                "canonical_kind": kind.canonical_name(),
                "target": e.target,
                "propagates_dependency": kind.propagates_dependency(),
                "reason": e.reason,
                "asserted_by": e.asserted_by,
                "evidence_ref": e.evidence_ref,
                "source_revision": e.source_revision,
                "verification_status": "unverified_claim"
            })
        })
        .collect()
}

/// Find the nearest relevant ancestor commits in the Git DAG for `commit_oid`, skipping
/// unrelated commits without losing ancestry or collapsing concurrent merge parents.
fn nearest_relevant_parents(
    commit_oid: &str,
    commits_map: &Map<String, RawCommit>,
    relevant_set: &Set<String>,
) -> Vec<String> {
    let Some(c) = commits_map.get(commit_oid) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut seen_found = Set::new();
    let mut visited = Set::new();
    let mut queue = VecDeque::new();
    for p in &c.parents {
        queue.push_back(p.clone());
    }
    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if relevant_set.contains(&cur) {
            if seen_found.insert(cur.clone()) {
                found.push(cur);
            }
            continue;
        }
        if let Some(parent_commit) = commits_map.get(&cur) {
            for gp in &parent_commit.parents {
                queue.push_back(gp.clone());
            }
        }
    }
    found
}

/// Trace a note through committed Git revisions, branches, merges, deletions, and corrections offline (#100).
pub fn note_lineage(req: &LineageRequest) -> Result<Value> {
    if req.node_id == 0 {
        return Err("invalid node_id 0".into());
    }
    if let Some(max_s) = req.max_sensitivity {
        if max_s > MAX_SENSITIVITY_CODE {
            return Err(format!(
                "invalid max_sensitivity {max_s} (expected 0..={MAX_SENSITIVITY_CODE})"
            ));
        }
    }
    let rev_oid = revision(&req.revision)?;
    let mut head_oids = vec![rev_oid.clone()];
    for extra in &req.additional_heads {
        let h = revision(extra)?;
        if !head_oids.contains(&h) {
            head_oids.push(h);
        }
    }

    let repo_id = match &req.repo_id {
        Some(r) if !r.trim().is_empty() => r.clone(),
        _ => default_repo_id()?,
    };
    let max_commits = req.max_commits.unwrap_or(DEFAULT_MAX_COMMITS).max(1);
    let max_blobs = req.max_blobs.unwrap_or(DEFAULT_MAX_BLOBS).max(1);

    let shallow = is_shallow_repo();
    let shallow_boundaries = shallow_boundary_commits();
    let checkpoint_info = check_trusted_checkpoint(&rev_oid, req.trusted_checkpoint.as_deref());

    let (raw_commits, commit_bound_hit) = walk_git_dag(&head_oids, req.node_id, max_commits)?;
    let commits_scanned = raw_commits.len();
    let commits_map: Map<String, RawCommit> = raw_commits
        .iter()
        .map(|c| (c.oid.clone(), c.clone()))
        .collect();

    // Identify candidate commits that touched this note, deleted it, or are merge/head commits touching note-data.
    let mut candidate_oids: Vec<String> = Vec::new();
    for c in &raw_commits {
        let is_head = head_oids.contains(&c.oid);
        let touches_node = c.node_blob_oid.is_some() || c.node_deleted;
        let touches_graph = c.graph_blob_oid.is_some();
        let touches_glacier = c.touched_note_data && crate::glacier_cli::is_glacier_commit(&c.oid);
        if is_head || touches_node || touches_graph || touches_glacier {
            candidate_oids.push(c.oid.clone());
        }
    }

    // Decode state for each candidate commit (bounded by max_blobs), oldest-first for chronological recurrence tracking.
    let mut blobs_read = 0usize;
    let mut bytes_read = 0usize;
    let mut blob_bound_hit = false;
    let mut decoded: Map<String, DecodedVersion> = Map::new();

    for oid in &candidate_oids {
        if blobs_read >= max_blobs {
            blob_bound_hit = true;
            break;
        }
        let ver = fetch_commit_node_state(
            oid,
            req.node_id,
            req.max_sensitivity,
            &mut blobs_read,
            &mut bytes_read,
        )?;
        decoded.insert(oid.clone(), ver);
    }

    // Filter to semantically relevant commits (where node appeared, changed blob, changed context, was deleted,
    // or is a merge commit reconciling >=2 parents that differ). Skip pure unrelated graph commits.
    let mut relevant_set: Set<String> = Set::new();
    let mut restricted_omitted = 0usize;
    let mut storage_rollover_skipped = 0usize;

    // First pass: mark all commits where the node was directly modified/deleted or is a head with the node.
    for oid in &candidate_oids {
        let Some(ver) = decoded.get(oid) else {
            continue;
        };
        if !ver.permitted {
            restricted_omitted += 1;
            continue;
        }
        let c = &commits_map[oid];
        if c.node_blob_oid.is_some() || c.node_deleted {
            relevant_set.insert(oid.clone());
        } else if ver.blob_oid.is_some()
            && (c.graph_blob_oid.is_some()
                || (c.touched_note_data && crate::glacier_cli::is_glacier_commit(oid)))
        {
            // Check if this commit actually changed the node's own payload/metadata/context or was merely unrelated churn / rollover.
            let mut context_changed = c.parents.is_empty();
            for p in &c.parents {
                if let Some(pver) = decoded.get(p) {
                    if pver.datagram != ver.datagram
                        || pver.context != ver.context
                        || pver.attachments != ver.attachments
                    {
                        context_changed = true;
                    }
                } else {
                    // Parent wasn't decoded yet; decode only if within budget.
                    if blobs_read < max_blobs {
                        if let Ok(pver) = fetch_commit_node_state(
                            p,
                            req.node_id,
                            req.max_sensitivity,
                            &mut blobs_read,
                            &mut bytes_read,
                        ) {
                            if pver.context != ver.context || pver.attachments != ver.attachments {
                                context_changed = true;
                            }
                        }
                    }
                }
            }
            if context_changed {
                relevant_set.insert(oid.clone());
            } else {
                storage_rollover_skipped += 1;
            }
        }
    }

    // Process relevant commits in reverse topo order (oldest to newest) to track recurrence, deletions, and ID collisions.
    let mut relevant_oldest_first: Vec<String> = raw_commits
        .iter()
        .rev()
        .filter(|c| relevant_set.contains(&c.oid))
        .map(|c| c.oid.clone())
        .collect();
    relevant_oldest_first.dedup();

    let mut first_seen_blob: Map<String, String> = Map::new();
    let mut seen_deleted = false;
    let mut occurrences: Vec<Value> = Vec::new();
    let mut permitted_blobs: Set<String> = Set::new();
    let mut id_collisions: Vec<Value> = Vec::new();
    let mut missing_predecessor = false;

    // Detect concurrent branch ID collisions (two commits with no ancestor relationship introducing different blobs).
    let mut occurrence_parents_map: Map<String, Vec<String>> = Map::new();
    for oid in &relevant_oldest_first {
        let parents = nearest_relevant_parents(oid, &commits_map, &relevant_set);
        occurrence_parents_map.insert(oid.clone(), parents);
    }

    for oid in &relevant_oldest_first {
        let c = &commits_map[oid];
        let ver = &decoded[oid];
        let rel_parents = &occurrence_parents_map[oid];

        if shallow_boundaries.contains(oid) {
            missing_predecessor = true;
        }
        for p in &c.parents {
            if !commits_map.contains_key(p) {
                missing_predecessor = true;
            }
        }

        let parent_blobs: Vec<Option<String>> = rel_parents
            .iter()
            .map(|p| decoded.get(p).and_then(|v| v.blob_oid.clone()))
            .collect();

        let (event_kind, recurs_prior, prior_commit) = if ver.blob_oid.is_none() {
            seen_deleted = true;
            ("deleted", false, None)
        } else if ver
            .datagram
            .as_ref()
            .is_some_and(|d| d.payload == "[REDACTED]")
        {
            ("redacted", false, None)
        } else if rel_parents.len() >= 2 {
            let distinct_parent_blobs: Set<_> = parent_blobs.iter().flatten().collect();
            if distinct_parent_blobs.len() >= 2 {
                ("reconciled_merge", false, None)
            } else {
                ("merge_preserved", false, None)
            }
        } else if rel_parents.is_empty() {
            if seen_deleted {
                id_collisions.push(json!({
                    "kind": "recreated_after_deletion",
                    "commit": oid,
                    "logical_id": req.node_id,
                    "content_ref": ver.blob_oid
                }));
            }
            ("created", false, None)
        } else {
            let cur_blob = ver.blob_oid.as_ref().unwrap();
            let same_as_parent = parent_blobs
                .iter()
                .any(|pb| pb.as_deref() == Some(cur_blob.as_str()));
            if same_as_parent {
                ("context_edit", false, None)
            } else if let Some(prior) = first_seen_blob.get(cur_blob) {
                ("reverted_to_prior_content", true, Some(prior.clone()))
            } else if parent_blobs.iter().all(|pb| pb.is_none()) {
                id_collisions.push(json!({
                    "kind": "recreated_after_deletion",
                    "commit": oid,
                    "logical_id": req.node_id,
                    "content_ref": cur_blob
                }));
                ("recreated", false, None)
            } else {
                ("semantic_edit", false, None)
            }
        };

        if let Some(ref b) = ver.blob_oid {
            permitted_blobs.insert(b.clone());
            first_seen_blob
                .entry(b.clone())
                .or_insert_with(|| oid.clone());
        }

        // Check concurrent creation collision: two root occurrences (no relevant parents) with different content.
        if rel_parents.is_empty() && occurrences.iter().any(|o| {
            o["parent_occurrences"]
                .as_array()
                .is_some_and(|a| a.is_empty())
                && o["occurrence"]["content_ref"] != json!(ver.blob_oid)
        }) {
            id_collisions.push(json!({
                "kind": "concurrent_branch_id_collision",
                "commit": oid,
                "logical_id": req.node_id,
                "content_ref": ver.blob_oid
            }));
        }

        let edges_json = ver
            .context
            .as_ref()
            .map(|ctx| {
                filter_permitted_edges(
                    oid,
                    &ctx.edges,
                    req.max_sensitivity,
                    &mut blobs_read,
                    &mut bytes_read,
                )
            })
            .unwrap_or_default();

        let asserted_by_edges: Vec<String> = ver
            .context
            .as_ref()
            .map(|ctx| {
                ctx.edges
                    .iter()
                    .filter_map(|e| e.asserted_by.clone())
                    .collect()
            })
            .unwrap_or_default();

        let verified_by_refs: Vec<Value> = ver
            .context
            .as_ref()
            .map(|ctx| {
                ctx.edges
                    .iter()
                    .filter(|e| EdgeKind::classify(&e.kind) == EdgeKind::VerifiedBy)
                    .map(|e| {
                        json!({
                            "target": e.target,
                            "asserted_by": e.asserted_by,
                            "evidence_ref": e.evidence_ref,
                            "status": "unverified_claim"
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let metadata_map: Map<&'static str, u8> = ver
            .datagram
            .as_ref()
            .map(|d| {
                Field::ALL
                    .into_iter()
                    .filter_map(|f| d.metadata.get(f).map(|v| (f.name(), v.logical())))
                    .collect()
            })
            .unwrap_or_default();

        occurrences.push(json!({
            "occurrence": {
                "repo": repo_id,
                "commit": oid,
                "logical_id": req.node_id,
                "content_ref": ver.blob_oid,
            },
            "event_kind": event_kind,
            "recurs_prior_content": recurs_prior,
            "prior_occurrence_commit": prior_commit,
            "git_parents": c.parents,
            "parent_occurrences": rel_parents,
            "reconciled_parents": if event_kind == "reconciled_merge" { json!(rel_parents) } else { json!([]) },
            "payload": ver.datagram.as_ref().map(|d| d.payload.as_str()),
            "bytes": ver.datagram.as_ref().map(|d| 16 + d.payload.len()),
            "metadata": metadata_map,
            "source": ver.source_text,
            "time": ver.time_text,
            "labels": ver.label_names,
            "edges": edges_json,
            "attachments": ver.attachments,
            "attribution": {
                "claimed_attribution": {
                    "provenance": ver.context.as_ref().map(|ctx| ctx.provenance.as_str()),
                    "asserted_by_edges": asserted_by_edges,
                    "trust_level": "unverified_claim"
                },
                "commit_authorship": {
                    "author_name": c.author_name,
                    "author_email": c.author_email,
                    "author_timestamp": c.author_ts,
                    "committer_name": c.committer_name,
                    "committer_email": c.committer_email,
                    "committer_timestamp": c.committer_ts,
                    "trust_level": "git_metadata_no_truth_guarantee"
                },
                "verified_evidence": {
                    "signature_status": signature_label(&c.sig_code),
                    "blob_sha256": ver.blob_sha256,
                    "verified_by_claims": verified_by_refs,
                    "git_ancestry_confers_no_trust": true
                }
            }
        }));
    }

    // Identify tips of the note-level lineage DAG (occurrences that are not a parent_occurrence of any other occurrence).
    let mut has_child: Set<String> = Set::new();
    for parents in occurrence_parents_map.values() {
        for p in parents {
            has_child.insert(p.clone());
        }
    }
    let tips: Vec<String> = relevant_oldest_first
        .iter()
        .filter(|oid| !has_child.contains(*oid))
        .cloned()
        .collect();

    let fork_state = if tips.len() > 1 {
        "unresolved_fork"
    } else if occurrences
        .iter()
        .any(|o| o["event_kind"] == "reconciled_merge")
    {
        "reconciled"
    } else if occurrences.is_empty() {
        "absent_or_restricted"
    } else {
        "linear"
    };

    let partial = commit_bound_hit || blob_bound_hit || shallow || missing_predecessor;
    let mut partial_reasons = Vec::new();
    if commit_bound_hit {
        partial_reasons.push("max_commits_bound_reached");
    }
    if blob_bound_hit {
        partial_reasons.push("max_blobs_bound_reached");
    }
    if shallow {
        partial_reasons.push("shallow_clone");
    }
    if missing_predecessor {
        partial_reasons.push("missing_predecessor_commit");
    }

    let bounded_explanation = if shallow {
        Some("Repository is a shallow clone; predecessors before the shallow boundary are unavailable locally.")
    } else if missing_predecessor {
        Some("One or more parent commits are missing from the local object store; ancestry before the gap is unknown.")
    } else if commit_bound_hit || blob_bound_hit {
        Some("Traversal stopped at the configured lookup bound; earlier history was not scanned.")
    } else {
        None
    };

    let head_permitted = decoded
        .get(&rev_oid)
        .is_some_and(|v| v.permitted && v.blob_oid.is_some());

    let archive_rollover = check_archive_rollover_state(req.node_id, &permitted_blobs);

    let redact_counts =
        req.redact_omitted_counts || crate::shared_domain::is_shared_or_restricted_store();
    let restricted_omitted_json = if redact_counts && req.max_sensitivity.is_some() {
        Value::Null
    } else {
        json!(restricted_omitted)
    };

    Ok(json!({
        "version": VERSION,
        "repo": repo_id,
        "revision": rev_oid,
        "heads": head_oids,
        "logical_id": req.node_id,
        "authorized_at_revision": head_permitted || (req.max_sensitivity.is_none() && decoded.get(&rev_oid).is_some_and(|v| v.blob_oid.is_some())),
        "max_sensitivity": req.max_sensitivity,
        "restricted_versions_omitted": restricted_omitted_json,
        "restricted_versions_omitted_redacted": redact_counts && req.max_sensitivity.is_some(),
        "fork_state": fork_state,
        "active_tips": tips,
        "timestamp_winner_used": false,
        "id_collisions": id_collisions,
        "storage_rollover_commits_skipped": storage_rollover_skipped,
        "archive_rollover": archive_rollover,
        "shallow_clone": shallow,
        "trusted_checkpoint": checkpoint_info,
        "partial": partial,
        "partial_reasons": partial_reasons,
        "bounded_explanation": bounded_explanation,
        "work": {
            "commits_scanned": commits_scanned,
            "commits_matched": occurrences.len(),
            "blobs_read": blobs_read,
            "bytes_read": bytes_read,
            "max_commits": max_commits,
            "max_blobs": max_blobs,
        },
        "occurrences": occurrences,
    }))
}
