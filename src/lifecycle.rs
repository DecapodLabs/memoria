//! Knowledge lifecycle operations:
//! - #30 Portable export and exit (`export_json`, `export_markdown`, `export_bundle`)
//! - #28 Privacy, retention and actual deletion (`privacy_audit`, `redact_node`)
//! - #15 Deduplication and identity reconciliation (`find_duplicates`)
//! - #24 Contradictions, corrections and supersession (`find_contradictions`)

use crate::{
    codec::{gzip_compress, sha256_hex, TarBuilder},
    store::{capture, oid, revision, words, Attention, Capture, Input, Snapshot},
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

fn render_export_markdown(commit: &str, snap: &Snapshot, max_sensitivity: Option<u8>) -> String {
    let mut out = format!("# Memoria Export\n\n- Revision: `{commit}`\n\n");
    for (&id, n) in &snap.records {
        if let (Some(max_s), Some(s)) = (max_sensitivity, node_sensitivity(n)) {
            if s > max_s {
                continue;
            }
        }
        let ctx = &snap.graph.nodes[&id];
        let labels: Vec<&str> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid).map(String::as_str))
            .collect();
        out.push_str(&format!("## Node {id}\n\n{}\n\n", n.payload));
        out.push_str(&format!("- Provenance: {}\n", ctx.provenance));
        if let Some(src) = snap.graph.sources.get(&n.source) {
            out.push_str(&format!("- Source ({}): {src}\n", n.source));
        }
        if let Some(t) = snap.graph.times.get(&n.time) {
            out.push_str(&format!("- Time ({}): {t}\n", n.time));
        }
        if !labels.is_empty() {
            out.push_str(&format!("- Labels: {}\n", labels.join(", ")));
        }
        if !ctx.edges.is_empty() {
            let links: Vec<String> = ctx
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

/// Export canonical graph at `rev` as lossless JSON, human-readable Markdown, or portable `.tar.gz` (#30).
pub fn export_rev(
    rev: &str,
    format: &str,
    out_path: Option<&str>,
    max_sensitivity: Option<u8>,
) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
    let note_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )
    .ok();

    let mut nodes = Vec::new();
    let mut excluded_by_sensitivity = 0usize;
    for (&id, n) in &snap.records {
        if let (Some(max_s), Some(s)) = (max_sensitivity, node_sensitivity(n)) {
            if s > max_s {
                excluded_by_sensitivity += 1;
                continue;
            }
        }
        let ctx = &snap.graph.nodes[&id];
        let metadata: Map<_, _> = Field::ALL
            .into_iter()
            .filter_map(|f| n.metadata.get(f).map(|v| (f.name(), v.logical())))
            .collect();
        let labels: Map<_, _> = ctx
            .labels
            .iter()
            .map(|lid| (*lid, &snap.graph.labels[lid]))
            .collect();
        nodes.push(json!({
            "id": id,
            "payload": n.payload,
            "source_id": n.source,
            "source": snap.graph.sources.get(&n.source),
            "time_id": n.time,
            "time": snap.graph.times.get(&n.time),
            "metadata": metadata,
            "labels": labels,
            "edges": ctx.edges,
            "provenance": ctx.provenance,
            "attention": snap.graph.attention.get(&id).copied().unwrap_or_default()
        }));
    }

    let export_doc = json!({
        "schema_version": 1,
        "datagram_version": VERSION,
        "commit": commit,
        "note_data_tree": note_tree,
        "exported_nodes": nodes.len(),
        "excluded_by_sensitivity": excluded_by_sensitivity,
        "sources": snap.graph.sources,
        "times": snap.graph.times,
        "labels": snap.graph.labels,
        "aliases": snap.graph.aliases,
        "nodes": nodes
    });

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
                    "exported_nodes": nodes.len(),
                    "excluded_by_sensitivity": excluded_by_sensitivity
                }));
            }
            Ok(json!({
                "format": "json",
                "sha256": digest,
                "export": export_doc
            }))
        }
        "markdown" => {
            let md = render_export_markdown(&commit, &snap, max_sensitivity);
            let digest = sha256_hex(md.as_bytes());
            if let Some(p) = out_path {
                fs::write(p, md.as_bytes()).map_err(|e| format!("write markdown: {e}"))?;
                return Ok(json!({
                    "format": "markdown",
                    "commit": commit,
                    "path": p,
                    "bytes": md.len(),
                    "sha256": digest,
                    "exported_nodes": nodes.len(),
                    "excluded_by_sensitivity": excluded_by_sensitivity
                }));
            }
            Ok(json!({
                "format": "markdown",
                "commit": commit,
                "sha256": digest,
                "exported_nodes": nodes.len(),
                "excluded_by_sensitivity": excluded_by_sensitivity,
                "markdown": md
            }))
        }
        "tar.gz" => {
            let p = out_path.ok_or("tar.gz export requires an output path")?;
            let json_bytes = serde_json::to_vec_pretty(&export_doc).map_err(|_| "encode json")?;
            let md_bytes = render_export_markdown(&commit, &snap, max_sensitivity).into_bytes();
            let manifest = json!({
                "schema_version": 1,
                "commit": commit,
                "note_data_tree": note_tree,
                "exported_nodes": nodes.len(),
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
                "exported_nodes": nodes.len(),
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

/// Redact a node's payload in a new pending commit while honestly reporting that Git history
/// retains prior commits unless the user performs a clean export-and-reinit (#28).
pub fn redact_node(base: &str, node_id: u32, branch: &str) -> Result<Value> {
    let commit = revision(base)?;
    let snap = Snapshot::load(&commit)?;
    let existing = snap.records.get(&node_id).ok_or("unknown node ID")?;
    let ctx = snap.graph.nodes[&node_id].clone();
    let mut metadata: Map<String, u8> = Field::ALL
        .into_iter()
        .filter_map(|f| existing.metadata.get(f).map(|v| (f.name().to_owned(), v.logical())))
        .collect();
    metadata.insert("maintenance_state".into(), MaintenanceState::Superseded as u8);

    let mut attention = Map::new();
    attention.insert(node_id, Attention::Dismissed);

    let req = Capture {
        version: VERSION,
        base: commit,
        branch: branch.to_owned(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention,
        nodes: vec![Input {
            id: node_id,
            payload: "[REDACTED]".into(),
            source: existing.source,
            time: existing.time,
            metadata,
            context: ctx,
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
    res["hard_delete_guidance"] = json!(
        "Git preserves prior revisions. For irreversible erasure, export excluding restricted/redacted nodes (`memoria export HEAD json --max-sensitivity 1`) into a fresh repository and destroy old clones/remotes."
    );
    Ok(res)
}

/// Detect exact and near-duplicate nodes (>= 80% token Jaccard similarity) without mutating state (#15).
pub fn find_duplicates(rev: &str) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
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
    let snap = Snapshot::load(&commit)?;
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
            let kind = edge.kind.to_ascii_lowercase();
            if kind == "contradicts" {
                let both_active = is_active(id) && is_active(edge.target);
                if both_active {
                    active_contradictions.push(json!({
                        "source": id,
                        "target": edge.target,
                        "kind": edge.kind
                    }));
                }
            } else if kind == "supersedes" {
                supersession_chains.push(json!({
                    "newer": id,
                    "older": edge.target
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
