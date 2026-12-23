//! Knowledge lifecycle operations:
//! - #30 Portable export and exit (`export_json`, `export_markdown`, `export_bundle`)
//! - #28 Privacy, retention and actual deletion (`privacy_audit`, `redact_node`)
//! - #15 Deduplication and identity reconciliation (`find_duplicates`)
//! - #24 Contradictions, corrections and supersession (`find_contradictions`)

use crate::{
    codec::{gzip_compress, sha256_hex, TarBuilder},
    store::{capture_local as capture, oid, revision, words, Attention, Capture, Input, Snapshot},
    Field, MaintenanceState, VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    path::Path,
};

type Result<T> = std::result::Result<T, String>;

fn node_sensitivity(n: &crate::Datagram) -> Option<u8> {
    n.metadata.get(Field::Sensitivity).map(|v| v.code())
}

const MAX_SENSITIVITY_CODE: u8 = 3;

struct PermittedExportNode {
    id: u32,
    payload: String,
    source_id: u32,
    source: Option<String>,
    time_id: u32,
    time: Option<String>,
    metadata: Map<&'static str, u8>,
    labels: Map<u32, String>,
    edges: Vec<crate::store::Edge>,
    provenance: String,
    attention: Attention,
}

struct PermittedExportView {
    commit: String,
    note_data_tree: Option<String>,
    max_sensitivity: Option<u8>,
    excluded_by_sensitivity: usize,
    redact_omitted_counts: bool,
    sources: Map<u32, String>,
    times: Map<u32, String>,
    labels: Map<u32, String>,
    aliases: Map<String, u32>,
    nodes: Vec<PermittedExportNode>,
}

impl PermittedExportView {
    fn build(
        commit: String,
        note_data_tree: Option<String>,
        snap: &Snapshot,
        max_sensitivity: Option<u8>,
        redact_omitted_counts: bool,
    ) -> Result<Self> {
        if let Some(max_s) = max_sensitivity {
            if max_s > MAX_SENSITIVITY_CODE {
                return Err(format!(
                    "invalid max_sensitivity {max_s} (expected 0..={MAX_SENSITIVITY_CODE})"
                ));
            }
        }

        let mut permitted_ids = Set::new();
        let has_any_redacted = snap.records.values().any(|n| n.payload == "[REDACTED]");
        for (&id, n) in &snap.records {
            if crate::bitemporal::is_withdrawn_current(&snap.graph, id) {
                continue;
            }
            let allowed = match max_sensitivity {
                None => true,
                // Fail closed when sensitivity filter is active: unset sensitivity and redacted records are excluded.
                Some(max_s) => {
                    n.payload != "[REDACTED]" && node_sensitivity(n).is_some_and(|s| s <= max_s)
                }
            };
            if allowed {
                permitted_ids.insert(id);
            }
        }
        let excluded_by_sensitivity = snap.records.len().saturating_sub(permitted_ids.len());

        let (sources, times, labels, aliases) = if max_sensitivity.is_some() || has_any_redacted {
            let mut used_sources = Set::new();
            let mut used_times = Set::new();
            let mut used_labels = Set::new();
            for &id in &permitted_ids {
                let n = &snap.records[&id];
                if n.payload == "[REDACTED]" {
                    continue;
                }
                if snap.graph.sources.contains_key(&n.source) {
                    used_sources.insert(n.source);
                }
                if snap.graph.times.contains_key(&n.time) {
                    used_times.insert(n.time);
                }
                if let Some(ctx) = snap.graph.nodes.get(&id) {
                    for &lid in &ctx.labels {
                        if snap.graph.labels.contains_key(&lid) {
                            used_labels.insert(lid);
                        }
                    }
                }
            }
            let sources = snap
                .graph
                .sources
                .iter()
                .filter(|(k, _)| used_sources.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect();
            let times = snap
                .graph
                .times
                .iter()
                .filter(|(k, _)| used_times.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect();
            let labels = snap
                .graph
                .labels
                .iter()
                .filter(|(k, _)| used_labels.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect();
            let aliases = snap
                .graph
                .aliases
                .iter()
                .filter(|(_, lid)| used_labels.contains(lid))
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            (sources, times, labels, aliases)
        } else {
            (
                snap.graph.sources.clone(),
                snap.graph.times.clone(),
                snap.graph.labels.clone(),
                snap.graph.aliases.clone(),
            )
        };

        let mut nodes = Vec::with_capacity(permitted_ids.len());
        for &id in &permitted_ids {
            let n = &snap.records[&id];
            let ctx = &snap.graph.nodes[&id];
            let metadata: Map<_, _> = Field::ALL
                .into_iter()
                .filter_map(|f| n.metadata.get(f).map(|v| (f.name(), v.logical())))
                .collect();
            let node_labels: Map<_, _> = ctx
                .labels
                .iter()
                .filter_map(|lid| labels.get(lid).map(|name| (*lid, name.clone())))
                .collect();
            let edges: Vec<_> = ctx
                .edges
                .iter()
                .filter(|e| max_sensitivity.is_none() || permitted_ids.contains(&e.target))
                .cloned()
                .collect();
            nodes.push(PermittedExportNode {
                id,
                payload: n.payload.clone(),
                source_id: n.source,
                source: sources.get(&n.source).cloned(),
                time_id: n.time,
                time: times.get(&n.time).cloned(),
                metadata,
                labels: node_labels,
                edges,
                provenance: ctx.provenance.clone(),
                attention: snap.graph.attention.get(&id).copied().unwrap_or_default(),
            });
        }

        Ok(Self {
            commit,
            note_data_tree,
            max_sensitivity,
            excluded_by_sensitivity,
            redact_omitted_counts,
            sources,
            times,
            labels,
            aliases,
            nodes,
        })
    }

    fn to_json(&self) -> Value {
        let nodes_json: Vec<Value> = self
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id,
                    "payload": n.payload,
                    "source_id": n.source_id,
                    "source": n.source,
                    "time_id": n.time_id,
                    "time": n.time,
                    "metadata": n.metadata,
                    "labels": n.labels,
                    "edges": n.edges,
                    "provenance": n.provenance,
                    "attention": n.attention
                })
            })
            .collect();
        let excluded_json = if self.redact_omitted_counts && self.max_sensitivity.is_some() {
            Value::Null
        } else {
            json!(self.excluded_by_sensitivity)
        };
        json!({
            "schema_version": 1,
            "datagram_version": VERSION,
            "commit": self.commit,
            "note_data_tree": self.note_data_tree,
            "filtered": self.max_sensitivity.is_some(),
            "max_sensitivity": self.max_sensitivity,
            "exported_nodes": self.nodes.len(),
            "excluded_by_sensitivity": excluded_json,
            "excluded_by_sensitivity_redacted": self.redact_omitted_counts && self.max_sensitivity.is_some(),
            "sources": self.sources,
            "times": self.times,
            "labels": self.labels,
            "aliases": self.aliases,
            "nodes": nodes_json
        })
    }

    fn to_markdown(&self) -> String {
        let mut out = format!("# Memoria Export\n\n- Revision: `{}`\n\n", self.commit);
        for n in &self.nodes {
            let label_names: Vec<&str> = n.labels.values().map(String::as_str).collect();
            out.push_str(&format!("## Node {}\n\n{}\n\n", n.id, n.payload));
            out.push_str(&format!("- Provenance: {}\n", n.provenance));
            if let Some(src) = &n.source {
                out.push_str(&format!("- Source ({}): {src}\n", n.source_id));
            }
            if let Some(t) = &n.time {
                out.push_str(&format!("- Time ({}): {t}\n", n.time_id));
            }
            if !label_names.is_empty() {
                out.push_str(&format!("- Labels: {}\n", label_names.join(", ")));
            }
            if !n.edges.is_empty() {
                let links: Vec<String> = n
                    .edges
                    .iter()
                    .map(|e| format!("{} -> {}", e.kind, e.target))
                    .collect();
                out.push_str(&format!("- Edges: {}\n", links.join(", ")));
            }
            out.push('\n');
        }
        out
    }
}

/// Export canonical graph at `rev` as lossless JSON, human-readable Markdown, or portable `.tar.gz` (#30, #83).
pub fn export_rev(
    rev: &str,
    format: &str,
    out_path: Option<&str>,
    max_sensitivity: Option<u8>,
) -> Result<Value> {
    export_rev_with_options(
        rev,
        format,
        out_path,
        max_sensitivity,
        crate::shared_domain::is_shared_or_restricted_store(),
    )
}

/// Portable export with explicit zero-leakage count redaction toggle (`redact_omitted_counts`).
/// When `redact_omitted_counts` is true and `max_sensitivity` is active, `excluded_by_sensitivity`
/// is emitted as `null` across CLI responses, export JSON, and `.tar.gz` manifests (#194).
pub fn export_rev_with_options(
    rev: &str,
    format: &str,
    out_path: Option<&str>,
    max_sensitivity: Option<u8>,
    redact_omitted_counts: bool,
) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = if crate::glacier_cli::is_glacier_commit(&commit) {
        crate::glacier_cli::glacier_load_snapshot_view(&commit)?.0
    } else {
        Snapshot::load(&commit)?
    };
    let note_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )
    .ok();

    let view = PermittedExportView::build(
        commit.clone(),
        note_tree.clone(),
        &snap,
        max_sensitivity,
        redact_omitted_counts,
    )?;
    let export_doc = view.to_json();
    let exported_nodes = view.nodes.len();
    let counts_redacted = redact_omitted_counts && max_sensitivity.is_some();
    let excluded_by_sensitivity = if counts_redacted {
        Value::Null
    } else {
        json!(view.excluded_by_sensitivity)
    };

    match format {
        "json" => {
            let bytes = serde_json::to_vec_pretty(&export_doc).map_err(|_| "encode export")?;
            let digest = sha256_hex(&bytes);
            if let Some(p) = out_path {
                fs::write(p, &bytes).map_err(|e| format!("write export: {e}"))?;
                return Ok(json!({
                    "format": "json",
                    "commit": commit,
                    "path": p,
                    "bytes": bytes.len(),
                    "sha256": digest,
                    "filtered": max_sensitivity.is_some(),
                    "max_sensitivity": max_sensitivity,
                    "exported_nodes": exported_nodes,
                    "excluded_by_sensitivity": excluded_by_sensitivity
                }));
            }
            Ok(json!({
                "format": "json",
                "sha256": digest,
                "filtered": max_sensitivity.is_some(),
                "max_sensitivity": max_sensitivity,
                "export": export_doc
            }))
        }
        "markdown" => {
            let md = view.to_markdown();
            let digest = sha256_hex(md.as_bytes());
            if let Some(p) = out_path {
                fs::write(p, md.as_bytes()).map_err(|e| format!("write markdown: {e}"))?;
                return Ok(json!({
                    "format": "markdown",
                    "commit": commit,
                    "path": p,
                    "bytes": md.len(),
                    "sha256": digest,
                    "filtered": max_sensitivity.is_some(),
                    "max_sensitivity": max_sensitivity,
                    "exported_nodes": exported_nodes,
                    "excluded_by_sensitivity": excluded_by_sensitivity
                }));
            }
            Ok(json!({
                "format": "markdown",
                "commit": commit,
                "sha256": digest,
                "filtered": max_sensitivity.is_some(),
                "max_sensitivity": max_sensitivity,
                "exported_nodes": exported_nodes,
                "excluded_by_sensitivity": excluded_by_sensitivity,
                "markdown": md
            }))
        }
        "tar.gz" => {
            let p = out_path.ok_or("tar.gz export requires an output path")?;
            let json_bytes = serde_json::to_vec_pretty(&export_doc).map_err(|_| "encode json")?;
            let md_bytes = view.to_markdown().into_bytes();
            let manifest = json!({
                "schema_version": 1,
                "commit": commit,
                "note_data_tree": note_tree,
                "filtered": max_sensitivity.is_some(),
                "max_sensitivity": max_sensitivity,
                "exported_nodes": exported_nodes,
                "excluded_by_sensitivity": excluded_by_sensitivity,
                "files": {
                    "export.json": sha256_hex(&json_bytes),
                    "export.md": sha256_hex(&md_bytes)
                }
            });
            let manifest_bytes =
                serde_json::to_vec_pretty(&manifest).map_err(|_| "encode manifest")?;
            let mut tar = TarBuilder::new();
            tar.add_file("manifest.json", &manifest_bytes, 0)?;
            tar.add_file("export.json", &json_bytes, 0)?;
            tar.add_file("export.md", &md_bytes, 0)?;
            let gz = gzip_compress(&tar.finish());
            if let Some(parent) = Path::new(p).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
                }
            }
            fs::write(p, &gz).map_err(|e| format!("write tar.gz: {e}"))?;
            Ok(json!({
                "format": "tar.gz",
                "commit": commit,
                "path": p,
                "bytes": gz.len(),
                "sha256": sha256_hex(&gz),
                "filtered": max_sensitivity.is_some(),
                "max_sensitivity": max_sensitivity,
                "exported_nodes": exported_nodes,
                "excluded_by_sensitivity": excluded_by_sensitivity
            }))
        }
        _ => Err("unsupported export format (expected json, markdown, or tar.gz)".into()),
    }
}

/// Classify nodes by sensitivity and durability without exposing restricted payloads (#28).
pub fn privacy_audit(rev: &str) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
    let mut by_sensitivity: Map<&'static str, Vec<u32>> = Map::new();
    let mut by_durability: Map<&'static str, Vec<u32>> = Map::new();
    let mut redacted_ids = Vec::new();
    for (&id, n) in &snap.records {
        let s_label = match node_sensitivity(n) {
            Some(0) => "public_safe",
            Some(1) => "internal",
            Some(2) => "confidential",
            Some(3) => "restricted",
            _ => "unset",
        };
        by_sensitivity.entry(s_label).or_default().push(id);
        let d_label = match n.metadata.get(Field::Durability).map(|v| v.logical()) {
            Some(1) => "fleeting",
            Some(2) => "short_term",
            Some(3) => "long_term",
            Some(4) => "enduring",
            _ => "unset",
        };
        by_durability.entry(d_label).or_default().push(id);
        if n.payload == "[REDACTED]" {
            redacted_ids.push(id);
        }
    }
    Ok(json!({
        "commit": commit,
        "total_nodes": snap.records.len(),
        "by_sensitivity": by_sensitivity,
        "by_durability": by_durability,
        "redacted_nodes": redacted_ids
    }))
}

/// Redact a node's payload, provenance, and exclusive references in a new pending commit (#28, #84).
/// Explicitly distinguishes hiding/suppression from permanent deletion, reports unresolved dependent
/// linked copies without printing their contents, and honestly documents Git history retention.
pub fn redact_node(base: &str, node_id: u32, branch: &str) -> Result<Value> {
    let commit = revision(base)?;
    if crate::glacier_cli::is_glacier_commit(&commit) {
        return crate::glacier_cli::glacier_redact_node(&commit, node_id, branch);
    }
    let snap = Snapshot::load(&commit)?;
    let existing = snap.records.get(&node_id).ok_or("unknown node ID")?;
    let existing_ctx = snap.graph.nodes[&node_id].clone();

    // Distinguish exclusive metadata from references shared with other non-redacted records (#84).
    let mut other_sources: Set<u32> = Set::new();
    let mut other_times: Set<u32> = Set::new();
    let mut other_labels: Set<u32> = Set::new();
    let mut unresolved_dependent_copies: Vec<Value> = Vec::new();
    let mut seen_deps: Set<(u32, String, String)> = Set::new();

    for (&other_id, other_rec) in &snap.records {
        if other_id == node_id || other_rec.payload == "[REDACTED]" {
            continue;
        }
        other_sources.insert(other_rec.source);
        other_times.insert(other_rec.time);
        if let Some(other_ctx) = snap.graph.nodes.get(&other_id) {
            other_labels.extend(other_ctx.labels.iter().copied());
            for edge in &other_ctx.edges {
                if edge.target == node_id
                    && seen_deps.insert((other_id, "incoming_edge".into(), edge.kind.clone()))
                {
                    unresolved_dependent_copies.push(json!({
                        "node_id": other_id,
                        "relation": "incoming_edge",
                        "edge_kind": edge.kind
                    }));
                }
            }
        }
    }
    for edge in &existing_ctx.edges {
        if edge.target != node_id
            && snap
                .records
                .get(&edge.target)
                .is_some_and(|r| r.payload != "[REDACTED]")
            && seen_deps.insert((edge.target, "outgoing_edge".into(), edge.kind.clone()))
        {
            unresolved_dependent_copies.push(json!({
                "node_id": edge.target,
                "relation": "outgoing_edge",
                "edge_kind": edge.kind
            }));
        }
    }

    let exclusive_source_id = (existing.source != 0 && !other_sources.contains(&existing.source))
        .then_some(existing.source);
    let shared_source_id = (existing.source != 0 && other_sources.contains(&existing.source))
        .then_some(existing.source);
    let exclusive_time_id =
        (existing.time != 0 && !other_times.contains(&existing.time)).then_some(existing.time);
    let shared_time_id =
        (existing.time != 0 && other_times.contains(&existing.time)).then_some(existing.time);
    let exclusive_label_ids: Vec<u32> = existing_ctx
        .labels
        .iter()
        .copied()
        .filter(|lid| !other_labels.contains(lid))
        .collect();
    let shared_label_ids: Vec<u32> = existing_ctx
        .labels
        .iter()
        .copied()
        .filter(|lid| other_labels.contains(lid))
        .collect();

    let mut metadata: Map<String, u8> = Field::ALL
        .into_iter()
        .filter_map(|f| {
            existing
                .metadata
                .get(f)
                .map(|v| (f.name().to_owned(), v.logical()))
        })
        .collect();
    metadata.insert(
        "maintenance_state".into(),
        MaintenanceState::Superseded as u8,
    );

    let mut attention = Map::new();
    attention.insert(node_id, Attention::Dismissed);

    // Detach payload, provenance, source, time, labels, and outgoing edges on the redacted record.
    let redacted_ctx = crate::store::Context {
        provenance: "[REDACTED]".into(),
        labels: Set::new(),
        edges: Vec::new(),
    };

    let req = Capture {
        version: VERSION,
        base: commit,
        branch: branch.to_owned(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention,
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: Map::new(),
        nodes: vec![Input {
            id: node_id,
            payload: "[REDACTED]".into(),
            source: 0,
            time: 0,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            plane: crate::DatagramPlane::AdvisoryMemory,
            context: redacted_ctx,
            replaces: true,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    };
    let mut res = capture(req)?;
    res["redacted_node_id"] = json!(node_id);
    res["history_retained_in_git"] = json!(true);
    res["unresolved_dependent_copies"] = json!(unresolved_dependent_copies);
    res["redaction_boundary"] = json!({
        "hides_payload": true,
        "suppresses_from_current_use": true,
        "detaches_provenance_source_labels_edges": true,
        "permanent_deletion": false,
        "history_retained_in_git": true,
        "pinned_historical_revision_access": "Queries pinned to commits prior to redaction can still read the pre-redaction payload and metadata from Git history; older clones, derived archives, and backups retain prior commits.",
        "exclusive_metadata_ids": {
            "source_id": exclusive_source_id,
            "time_id": exclusive_time_id,
            "label_ids": exclusive_label_ids
        },
        "shared_metadata_ids": {
            "source_id": shared_source_id,
            "time_id": shared_time_id,
            "label_ids": shared_label_ids
        }
    });
    res["hard_delete_guidance"] = json!(
        "Git preserves prior revisions. For irreversible erasure, export excluding restricted/redacted nodes (`memoria export HEAD json <out> 1`) into a fresh repository and destroy old clones, archives, backups, and remotes."
    );
    Ok(res)
}

/// Detect exact and near-duplicate nodes (>= 80% token Jaccard similarity) without mutating state (#15).
pub fn find_duplicates(rev: &str) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = if crate::glacier_cli::is_glacier_commit(&commit) {
        crate::glacier_cli::glacier_load_snapshot_view(&commit)?.0
    } else {
        Snapshot::load(&commit)?
    };
    let mut exact_groups: Map<String, Vec<u32>> = Map::new();
    let mut token_sets: Vec<(u32, Set<String>)> = Vec::with_capacity(snap.records.len());

    for (&id, n) in &snap.records {
        if n.payload == "[REDACTED]" {
            continue;
        }
        let toks = words(&n.payload);
        let canonical = toks.iter().cloned().collect::<Vec<_>>().join(" ");
        exact_groups.entry(canonical).or_default().push(id);
        token_sets.push((id, toks));
    }

    let mut exact = Vec::new();
    let mut exact_pairs: Set<(u32, u32)> = Set::new();
    for (_, ids) in exact_groups {
        if ids.len() > 1 {
            for i in 0..ids.len() {
                for j in (i + 1)..ids.len() {
                    exact_pairs.insert((ids[i], ids[j]));
                }
            }
            exact.push(json!({
                "canonical_keeper": ids[0],
                "duplicates": &ids[1..],
                "all_ids": ids
            }));
        }
    }

    let mut near = Vec::new();
    for i in 0..token_sets.len() {
        for j in (i + 1)..token_sets.len() {
            let (a, ref sa) = token_sets[i];
            let (b, ref sb) = token_sets[j];
            if exact_pairs.contains(&(a, b)) || sa.is_empty() || sb.is_empty() {
                continue;
            }
            let inter = sa.intersection(sb).count();
            let union = sa.union(sb).count();
            if union > 0 && inter * 5 >= union * 4 {
                near.push(json!({
                    "left": a,
                    "right": b,
                    "jaccard": (inter as f64) / (union as f64)
                }));
            }
        }
    }

    Ok(json!({
        "commit": commit,
        "exact_groups": exact,
        "near_pairs": near
    }))
}

/// Detect active unresolved contradictions and supersession anomalies (#24).
pub fn find_contradictions(rev: &str) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = if crate::glacier_cli::is_glacier_commit(&commit) {
        crate::glacier_cli::glacier_load_snapshot_view(&commit)?.0
    } else {
        Snapshot::load(&commit)?
    };
    let mut active_contradictions = Vec::new();
    let mut supersession_anomalies = Vec::new();
    let mut supersession_chains = Vec::new();

    let is_active = |id: u32| -> bool {
        let state = snap.records[&id].metadata.get(Field::MaintenanceState);
        !matches!(
            state,
            Some(v) if v == MaintenanceState::Stale.into() || v == MaintenanceState::Superseded.into()
        )
    };

    for (&id, ctx) in &snap.graph.nodes {
        for edge in &ctx.edges {
            let classified = crate::edges::EdgeKind::classify(&edge.kind);
            if classified.is_contradiction() {
                let both_active = is_active(id) && is_active(edge.target);
                if both_active {
                    active_contradictions.push(json!({
                        "source": id,
                        "target": edge.target,
                        "kind": edge.kind,
                        "canonical_kind": classified.canonical_name(),
                        "reason": edge.reason,
                        "asserted_by": edge.asserted_by,
                        "evidence_ref": edge.evidence_ref,
                    }));
                }
            } else if classified.is_supersession() {
                supersession_chains.push(json!({
                    "newer": id,
                    "older": edge.target,
                    "kind": edge.kind,
                    "canonical_kind": classified.canonical_name(),
                    "reason": edge.reason,
                    "asserted_by": edge.asserted_by,
                    "evidence_ref": edge.evidence_ref,
                }));
                if is_active(edge.target) {
                    supersession_anomalies.push(json!({
                        "newer": id,
                        "older_still_active": edge.target,
                        "reason": "superseded target is not marked Stale or Superseded"
                    }));
                }
            }
        }
    }

    Ok(json!({
        "commit": commit,
        "active_contradictions": active_contradictions,
        "supersession_anomalies": supersession_anomalies,
        "supersession_chains": supersession_chains
    }))
}
