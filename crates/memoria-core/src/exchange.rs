//! Lossless canonical exchange envelope, explicitly lossy read-only projections,
//! and schema-admitted safe import (#226).
//!
//! Preserves 256-byte v2 datagrams, all 14 classification dimensions, versioned
//! typed edges, dictionaries, aliases, bitemporal envelopes, attention,
//! attachments, auxiliary records, and permitted disputes while keeping lossy
//! exports explicitly marked non-backup and rejecting lossy or tampered imports
//! before mutating any canonical ref.
#![forbid(unsafe_code)]

use crate::{
    bitemporal::BitemporalRecord,
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    epistemic::{list_disputes_in_snapshot, DisputeQuery},
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    lifecycle::PermittedExportView,
    provenance::load_all_auxiliary,
    retrieval::inspect_untrusted_text,
    schema::{
        metadata_logical_map, reject_duplicate_json_keys, validate_classification_value,
        CLASSIFICATION_SCHEMA_VERSION,
    },
    share_intake::redact_sensitive_text,
    store::{
        capture_local, git, oid, revision, Attention, Attachment, Capture, Context, Edge, Input,
        Snapshot,
    },
    Confidence, Datagram, Field, Metadata, References, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

pub const EXCHANGE_SCHEMA_VERSION: &str = "memoria.exchange.v1";
pub const LOSSY_PROJECTION_SCHEMA_VERSION: &str = "memoria.lossy_projection.v1";
pub const AUX_IMPORT_PROVENANCE_KEY: &str = "exchange_import_provenance";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryMode {
    #[default]
    SnapshotOnly,
    SnapshotPlusLineage,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportScopeKind {
    #[default]
    FullStore,
    FilteredSensitivity,
    GrantScoped,
    SubsetNodes,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionPolicy {
    #[default]
    RemapIds,
    SkipExisting,
    RejectOnCollision,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportTrustMode {
    /// Default safe mode: strips unverified external authority/verification claims and applies #84 redaction.
    #[default]
    ExternalUntrusted,
    /// Same-owner disaster recovery / migration restore preserving exact wire bytes bit-for-bit.
    OwnerRestore,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeExportRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub redact_omitted_counts: bool,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub include_node_ids: Option<Set<u32>>,
    #[serde(default)]
    pub history_mode: HistoryMode,
    #[serde(default)]
    pub lineage_limit: Option<usize>,
    #[serde(default)]
    pub provenance_trust: Option<String>,
}

fn default_head() -> String {
    "HEAD".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeNodeRecord {
    pub id: u32,
    pub wire_hex: String,
    pub wire_sha256: String,
    pub datagram_version: u8,
    pub metadata_bits: u32,
    pub metadata_present: u16,
    pub metadata_logical: Map<String, JsonValue>,
    pub payload: String,
    pub source_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub time_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub provenance: String,
    pub labels: Map<u32, String>,
    pub edges: Vec<Edge>,
    pub attention: Attention,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitemporal: Option<BitemporalRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary: Option<AuxiliaryRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeManifest {
    pub schema_version: String,
    pub item_count: usize,
    pub node_wire_digests: Map<u32, String>,
    pub aux_digests: Map<u32, String>,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingOrWithheldSummary {
    pub any_withheld: bool,
    pub counts_redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_node_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<String>,
}

/// Lossless canonical exchange envelope (`memoria.exchange.v1`) (#226).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeEnvelope {
    pub schema_version: String,
    pub datagram_version: u8,
    pub is_lossless_backup: bool,
    pub lossy: bool,
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_data_tree: Option<String>,
    pub export_scope: ExportScopeKind,
    pub history_mode: HistoryMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_commits: Vec<String>,
    pub provenance_trust: String,
    pub missing_or_withheld: MissingOrWithheldSummary,
    pub sources: Map<u32, String>,
    pub times: Map<u32, String>,
    pub labels: Map<u32, String>,
    pub aliases: Map<String, u32>,
    pub nodes: Vec<ExchangeNodeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disputes: Vec<JsonValue>,
    pub manifest: ExchangeManifest,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err("WIRE_HEX_INVALID: odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = hex_nibble(b[i]).ok_or("WIRE_HEX_INVALID: invalid hex character")?;
        let lo = hex_nibble(b[i + 1]).ok_or("WIRE_HEX_INVALID: invalid hex character")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn node_access_boundary_fail_closed(snap: &Snapshot, id: u32) -> SourceAccessBoundary {
    let labels: Set<String> = snap
        .graph
        .nodes
        .get(&id)
        .map(|ctx| {
            ctx.labels
                .iter()
                .filter_map(|k| snap.graph.labels.get(k))
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let project = labels
        .iter()
        .find_map(|l| l.strip_prefix("project:").map(str::to_owned));
    let allowed_audiences: Vec<String> = labels
        .iter()
        .filter_map(|l| {
            l.strip_prefix("audience:")
                .or_else(|| l.strip_prefix("to:"))
                .map(str::to_owned)
        })
        .collect();
    let is_personal = labels.contains("personal") || labels.contains("scope:personal");
    // Fail closed: unset sensitivity is treated as Restricted (3) against grant evaluation!
    let sensitivity = snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::Sensitivity))
        .map(|v| v.code())
        .unwrap_or(3);
    SourceAccessBoundary {
        store_id: None,
        root_id: Some(format!("node:{id}")),
        project,
        is_personal,
        allowed_audiences,
        sensitivity,
        ..Default::default()
    }
}

struct BundleRefs<'a> {
    sources: &'a Map<u32, String>,
    times: &'a Map<u32, String>,
}
impl References for BundleRefs<'_> {
    fn source(&self, id: u32) -> bool {
        self.sources.contains_key(&id)
    }
    fn time(&self, id: u32) -> bool {
        self.times.contains_key(&id)
    }
}

fn compute_exchange_payload_sha256(
    sources: &Map<u32, String>,
    times: &Map<u32, String>,
    labels: &Map<u32, String>,
    aliases: &Map<String, u32>,
    nodes: &[ExchangeNodeRecord],
    disputes: &[JsonValue],
) -> Result<String> {
    let canonical = json!({
        "sources": sources,
        "times": times,
        "labels": labels,
        "aliases": aliases,
        "nodes": nodes,
        "disputes": disputes,
    });
    let bytes = serde_json::to_vec(&canonical).map_err(|e| format!("hash exchange payload: {e}"))?;
    Ok(sha256_hex(&bytes))
}

/// Export a lossless canonical `memoria.exchange.v1` envelope with SHA-256 manifest (#226).
pub fn export_exchange(req: &ExchangeExportRequest) -> Result<ExchangeEnvelope> {
    let commit = revision(&req.revision)?;
    let note_data_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )
    .ok();
    let snap = Snapshot::load(&commit)?;
    let base_view = PermittedExportView::build(
        commit.clone(),
        note_data_tree.clone(),
        &snap,
        req.max_sensitivity,
        req.redact_omitted_counts,
    )?;
    let all_aux = load_all_auxiliary(&commit)?;

    let now = req.now_unix.unwrap_or(0);
    let mut allowed_ids: Set<u32> = base_view.permitted_ids.clone();
    if let Some(ref grant) = req.grant {
        allowed_ids.retain(|&id| {
            let boundary = node_access_boundary_fail_closed(&snap, id);
            grant.permits_source(&boundary, now, LibrarianAction::Disclose)
        });
    }
    if let Some(ref subset) = req.include_node_ids {
        allowed_ids.retain(|id| subset.contains(id));
    }

    let restricted = req.max_sensitivity.is_some()
        || req.grant.is_some()
        || req.include_node_ids.is_some();
    let withheld_count = snap.records.len().saturating_sub(allowed_ids.len());
    let export_scope = if req.grant.is_some() {
        ExportScopeKind::GrantScoped
    } else if req.max_sensitivity.is_some() {
        ExportScopeKind::FilteredSensitivity
    } else if req.include_node_ids.is_some() {
        ExportScopeKind::SubsetNodes
    } else {
        ExportScopeKind::FullStore
    };

    // Prune dictionaries strictly to permitted nodes whenever restricted, redacted, or withdrawn omissions exist (#302).
    let has_redacted = snap.records.values().any(|n| n.payload == "[REDACTED]");
    let (sources, times, labels, aliases) = if restricted || has_redacted || withheld_count > 0 {
        let mut used_src = Set::new();
        let mut used_time = Set::new();
        let mut used_lbl = Set::new();
        for &id in &allowed_ids {
            let rec = &snap.records[&id];
            if rec.payload == "[REDACTED]" {
                continue;
            }
            if snap.graph.sources.contains_key(&rec.source) {
                used_src.insert(rec.source);
            }
            if snap.graph.times.contains_key(&rec.time) {
                used_time.insert(rec.time);
            }
            if let Some(ctx) = snap.graph.nodes.get(&id) {
                for &lid in &ctx.labels {
                    if snap.graph.labels.contains_key(&lid) {
                        used_lbl.insert(lid);
                    }
                }
            }
        }
        (
            snap.graph
                .sources
                .iter()
                .filter(|(k, _)| used_src.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
            snap.graph
                .times
                .iter()
                .filter(|(k, _)| used_time.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
            snap.graph
                .labels
                .iter()
                .filter(|(k, _)| used_lbl.contains(k))
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
            snap.graph
                .aliases
                .iter()
                .filter(|(_, lid)| used_lbl.contains(lid))
                .map(|(k, &v)| (k.clone(), v))
                .collect(),
        )
    } else {
        (
            snap.graph.sources.clone(),
            snap.graph.times.clone(),
            snap.graph.labels.clone(),
            snap.graph.aliases.clone(),
        )
    };

    let mut nodes = Vec::with_capacity(allowed_ids.len());
    let mut node_wire_digests = Map::new();
    let mut aux_digests = Map::new();

    for &id in &allowed_ids {
        let rec = &snap.records[&id];
        let ctx = &snap.graph.nodes[&id];
        let wire = rec
            .encode(&snap.graph)
            .map_err(|e| format!("encode datagram {id}: {e:?}"))?;
        let wire_hex = hex_encode(&wire);
        let wire_sha256 = sha256_hex(&wire);
        node_wire_digests.insert(id, wire_sha256.clone());

        let metadata_logical: Map<String, JsonValue> = metadata_logical_map(rec.metadata)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        let node_labels: Map<u32, String> = ctx
            .labels
            .iter()
            .filter_map(|lid| labels.get(lid).map(|name| (*lid, name.clone())))
            .collect();
        let edges: Vec<Edge> = ctx
            .edges
            .iter()
            .filter(|e| allowed_ids.contains(&e.target))
            .cloned()
            .collect();
        let auxiliary = all_aux.get(&id).cloned();
        if let Some(ref a) = auxiliary {
            let ab = serde_json::to_vec(a).map_err(|e| format!("hash aux {id}: {e}"))?;
            aux_digests.insert(id, sha256_hex(&ab));
        }
        nodes.push(ExchangeNodeRecord {
            id,
            wire_hex,
            wire_sha256,
            datagram_version: VERSION,
            metadata_bits: rec.metadata.bits(),
            metadata_present: rec.metadata.presence(),
            metadata_logical,
            payload: rec.payload.clone(),
            source_id: rec.source,
            source: sources.get(&rec.source).cloned(),
            time_id: rec.time,
            time: times.get(&rec.time).cloned(),
            provenance: ctx.provenance.clone(),
            labels: node_labels,
            edges,
            attention: snap.graph.attention.get(&id).copied().unwrap_or_default(),
            bitemporal: snap.graph.bitemporal.get(&id).cloned(),
            attachments: snap.graph.attachments.get(&id).cloned().unwrap_or_default(),
            auxiliary,
        });
    }

    // Include disputes strictly filtered to permitted nodes (zero leakage of denied nodes!).
    let disputes: Vec<JsonValue> = if let Ok(dl) = list_disputes_in_snapshot(
        &snap,
        &DisputeQuery {
            revision: commit.clone(),
            accepted_tip: None,
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: None,
            state: None,
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: req.max_sensitivity,
            grant: req.grant.clone(),
            include_unlinked_semantic: true,
            limit: None,
        },
        &commit,
        false,
    ) {
        dl.disputes
            .into_iter()
            .filter(|d| d.sides.iter().all(|s| allowed_ids.contains(&s.node_id)))
            .filter_map(|d| serde_json::to_value(d).ok())
            .collect()
    } else {
        Vec::new()
    };

    let history_commits = match req.history_mode {
        HistoryMode::SnapshotOnly => vec![commit.clone()],
        HistoryMode::SnapshotPlusLineage => {
            let max_n = req.lineage_limit.unwrap_or(64).clamp(1, 512).to_string();
            let out = git(&["rev-list", "--max-count", &max_n, &commit], &[])
                .unwrap_or_default();
            String::from_utf8_lossy(&out)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        }
    };

    let payload_sha256 =
        compute_exchange_payload_sha256(&sources, &times, &labels, &aliases, &nodes, &disputes)?;
    let manifest = ExchangeManifest {
        schema_version: EXCHANGE_SCHEMA_VERSION.into(),
        item_count: nodes.len(),
        node_wire_digests,
        aux_digests,
        payload_sha256,
    };

    let counts_redacted = req.redact_omitted_counts && (restricted || withheld_count > 0);
    let missing_or_withheld = MissingOrWithheldSummary {
        any_withheld: withheld_count > 0,
        counts_redacted,
        withheld_node_count: if counts_redacted {
            None
        } else {
            Some(withheld_count)
        },
        withheld_reason: if withheld_count > 0 {
            Some(match export_scope {
                ExportScopeKind::GrantScoped => "grant_and_sensitivity_boundary".into(),
                ExportScopeKind::FilteredSensitivity => "sensitivity_or_withdrawal_boundary".into(),
                ExportScopeKind::SubsetNodes => "explicit_node_subset".into(),
                ExportScopeKind::FullStore => "withdrawn_records_omitted".into(),
            })
        } else {
            None
        },
    };

    Ok(ExchangeEnvelope {
        schema_version: EXCHANGE_SCHEMA_VERSION.into(),
        datagram_version: VERSION,
        is_lossless_backup: export_scope == ExportScopeKind::FullStore && withheld_count == 0,
        lossy: false,
        commit,
        note_data_tree,
        export_scope,
        history_mode: req.history_mode,
        history_commits,
        provenance_trust: req
            .provenance_trust
            .clone()
            .unwrap_or_else(|| "owner_verified".into()),
        missing_or_withheld,
        sources,
        times,
        labels,
        aliases,
        nodes,
        disputes,
        manifest,
    })
}

/// Explicitly lossy read-only projection (`graph_json`, `csv`, or `text`) (#226).
/// ALWAYS declares `is_backup: false`, `lossy: true`, `cannot_reimport_as_lossless: true`,
/// `lost_fields`, and `limitations`.
pub fn export_lossy_projection(req: &ExchangeExportRequest, format: &str) -> Result<JsonValue> {
    let env = export_exchange(req)?;
    let fmt = format.trim().to_ascii_lowercase();
    let lost_fields = vec![
        "wire_hex",
        "metadata_bits",
        "metadata_present",
        "bitemporal",
        "auxiliary",
        "attachments",
        "aliases",
        "disputes",
        "manifest",
    ];
    let limitations = vec![
        "Read-only human or interchange projection; NOT a lossless backup.",
        "Rejected by `exchange-import` if presented as a lossless canonical exchange bundle.",
    ];

    match fmt.as_str() {
        "graph_json" => {
            let gnodes: Vec<JsonValue> = env
                .nodes
                .iter()
                .map(|n| {
                    json!({
                        "id": n.id,
                        "payload": n.payload,
                        "labels": n.labels.values().collect::<Vec<_>>(),
                        "source": n.source,
                        "time": n.time,
                        "node_kind": n.metadata_logical.get("node_kind"),
                        "sensitivity": n.metadata_logical.get("sensitivity"),
                    })
                })
                .collect();
            let mut gedges = Vec::new();
            for n in &env.nodes {
                for e in &n.edges {
                    gedges.push(json!({
                        "source": n.id,
                        "target": e.target,
                        "kind": e.kind,
                        "reason": e.reason,
                    }));
                }
            }
            Ok(json!({
                "schema_version": LOSSY_PROJECTION_SCHEMA_VERSION,
                "format": "graph_json",
                "is_backup": false,
                "lossy": true,
                "cannot_reimport_as_lossless": true,
                "commit": env.commit,
                "export_scope": env.export_scope,
                "missing_or_withheld": env.missing_or_withheld,
                "lost_fields": lost_fields,
                "limitations": limitations,
                "graph": {"nodes": gnodes, "edges": gedges},
            }))
        }
        "csv" => {
            let mut csv = String::from("id,time,source,sensitivity,node_kind,labels,payload\n");
            let esc = |s: &str| {
                if s.contains([',', '"', '\n', '\r']) {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    s.to_owned()
                }
            };
            for n in &env.nodes {
                let sens = n
                    .metadata_logical
                    .get("sensitivity")
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                    .unwrap_or_else(|| "unknown".into());
                let nk = n
                    .metadata_logical
                    .get("node_kind")
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                    .unwrap_or_else(|| "unknown".into());
                let lbls = n.labels.values().cloned().collect::<Vec<_>>().join(";");
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{}\n",
                    n.id,
                    esc(n.time.as_deref().unwrap_or("")),
                    esc(n.source.as_deref().unwrap_or("")),
                    esc(&sens),
                    esc(&nk),
                    esc(&lbls),
                    esc(&n.payload)
                ));
            }
            Ok(json!({
                "schema_version": LOSSY_PROJECTION_SCHEMA_VERSION,
                "format": "csv",
                "is_backup": false,
                "lossy": true,
                "cannot_reimport_as_lossless": true,
                "commit": env.commit,
                "export_scope": env.export_scope,
                "missing_or_withheld": env.missing_or_withheld,
                "lost_fields": lost_fields,
                "limitations": limitations,
                "content": csv,
            }))
        }
        "text" => {
            let mut txt = format!(
                "# Memoria Read-Only Text Projection (NOT A BACKUP)\nRevision: {}\n\n",
                env.commit
            );
            for n in &env.nodes {
                txt.push_str(&format!(
                    "[#{}] ({} | {}) {}\n",
                    n.id,
                    n.time.as_deref().unwrap_or("undated"),
                    n.source.as_deref().unwrap_or("unknown"),
                    n.payload
                ));
            }
            Ok(json!({
                "schema_version": LOSSY_PROJECTION_SCHEMA_VERSION,
                "format": "text",
                "is_backup": false,
                "lossy": true,
                "cannot_reimport_as_lossless": true,
                "commit": env.commit,
                "export_scope": env.export_scope,
                "missing_or_withheld": env.missing_or_withheld,
                "lost_fields": lost_fields,
                "limitations": limitations,
                "content": txt,
            }))
        }
        other => Err(format!(
            "UNSUPPORTED_LOSSY_FORMAT: '{other}' (expected graph_json, csv, or text)"
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeImportRequest {
    #[serde(default = "default_head")]
    pub base: String,
    #[serde(default)]
    pub expected_base_oid: Option<String>,
    #[serde(default = "default_import_branch")]
    pub branch: String,
    pub imported_at: String,
    #[serde(default)]
    pub collision_policy: CollisionPolicy,
    #[serde(default)]
    pub trust_mode: ImportTrustMode,
    #[serde(default)]
    pub dry_run: bool,
    /// Raw JSON string of the canonical `memoria.exchange.v1` bundle.
    pub bundle_json: String,
}

fn default_import_branch() -> String {
    "exchange-import".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeFidelityReport {
    pub schema_version: String,
    pub dry_run: bool,
    pub manifest_verified: bool,
    pub trust_mode: ImportTrustMode,
    pub collision_policy: CollisionPolicy,
    pub source_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit: Option<String>,
    pub imported_nodes: usize,
    pub skipped_duplicates: usize,
    pub remapped_ids: Map<u32, u32>,
    pub quarantined_nodes: Vec<u32>,
    pub redacted_nodes: Vec<u32>,
    pub authority_stripped_nodes: Vec<u32>,
    pub preserved_fields: Vec<String>,
    pub degraded_or_dropped_fields: Vec<String>,
}

/// Strictly parse and cryptographically verify a canonical `memoria.exchange.v1` envelope,
/// rejecting lossy projections, duplicate keys, bad wire bytes, and tampered manifests.
pub fn verify_exchange_bundle_json(raw_json: &str) -> Result<ExchangeEnvelope> {
    reject_duplicate_json_keys(raw_json).map_err(|e| format!("{}: {e}", e.code()))?;
    let val: JsonValue =
        serde_json::from_str(raw_json).map_err(|e| format!("EXCHANGE_INVALID_JSON: {e}"))?;

    if val.get("lossy").and_then(JsonValue::as_bool) == Some(true)
        || val.get("schema_version").and_then(JsonValue::as_str)
            == Some(LOSSY_PROJECTION_SCHEMA_VERSION)
        || val.get("cannot_reimport_as_lossless").and_then(JsonValue::as_bool) == Some(true)
    {
        return Err(
            "LOSSY_PROJECTION_NOT_LOSSLESS_IMPORT: lossy read-only projections cannot be imported as lossless canonical backups"
                .into(),
        );
    }

    let env: ExchangeEnvelope =
        serde_json::from_value(val).map_err(|e| format!("EXCHANGE_SCHEMA_INVALID: {e}"))?;
    if env.schema_version != EXCHANGE_SCHEMA_VERSION {
        return Err(format!(
            "EXCHANGE_UNSUPPORTED_VERSION: expected '{EXCHANGE_SCHEMA_VERSION}', got '{}'",
            env.schema_version
        ));
    }
    if env.datagram_version != VERSION {
        return Err(format!(
            "EXCHANGE_UNSUPPORTED_DATAGRAM_VERSION: expected {VERSION}, got {}",
            env.datagram_version
        ));
    }
    if env.manifest.item_count != env.nodes.len() {
        return Err(format!(
            "MANIFEST_COUNT_MISMATCH: manifest item_count={} != nodes.len()={}",
            env.manifest.item_count,
            env.nodes.len()
        ));
    }

    let expected_payload_sha = compute_exchange_payload_sha256(
        &env.sources,
        &env.times,
        &env.labels,
        &env.aliases,
        &env.nodes,
        &env.disputes,
    )?;
    if expected_payload_sha != env.manifest.payload_sha256 {
        return Err("MANIFEST_SHA256_MISMATCH: envelope payload digest does not match manifest".into());
    }

    let bundle_refs = BundleRefs {
        sources: &env.sources,
        times: &env.times,
    };
    let mut seen_ids = Set::new();
    for node in &env.nodes {
        if node.id == 0 || !seen_ids.insert(node.id) {
            return Err(format!("EXCHANGE_DUPLICATE_OR_ZERO_NODE_ID: {}", node.id));
        }
        let wire_bytes = hex_decode(&node.wire_hex)?;
        let actual_wire_sha = sha256_hex(&wire_bytes);
        if actual_wire_sha != node.wire_sha256
            || env.manifest.node_wire_digests.get(&node.id) != Some(&actual_wire_sha)
        {
            return Err(format!(
                "WIRE_DATAGRAM_MISMATCH: node {} wire digest mismatch",
                node.id
            ));
        }
        let decoded = Datagram::decode(&wire_bytes, &bundle_refs)
            .map_err(|e| format!("WIRE_DATAGRAM_DECODE_FAILED: node {}: {e:?}", node.id))?;
        if decoded.payload != node.payload
            || decoded.metadata.bits() != node.metadata_bits
            || decoded.metadata.presence() != node.metadata_present
            || decoded.source != node.source_id
            || decoded.time != node.time_id
        {
            return Err(format!(
                "WIRE_DATAGRAM_FIELD_MISMATCH: node {} JSON fields diverge from raw wire datagram",
                node.id
            ));
        }
        let form = json!({
            "schema_version": CLASSIFICATION_SCHEMA_VERSION,
            "fields": node.metadata_logical,
        });
        validate_classification_value(&form)
            .map_err(|e| format!("INVALID_14D_CLASSIFICATION: node {}: {e}", node.id))?;

        if let Some(ref aux) = node.auxiliary {
            aux.verify_integrity(node.id)
                .map_err(|e| format!("AUX_INTEGRITY_FAILED: node {}: {e}", node.id))?;
            let ab = serde_json::to_vec(aux).map_err(|e| e.to_string())?;
            if env.manifest.aux_digests.get(&node.id) != Some(&sha256_hex(&ab)) {
                return Err(format!(
                    "AUX_DIGEST_MISMATCH: node {} auxiliary digest mismatch",
                    node.id
                ));
            }
        }
    }

    // Referential consistency check (#302): no dangling edges, orphan node labels, or dangling aliases.
    for node in &env.nodes {
        for edge in &node.edges {
            if !seen_ids.contains(&edge.target) {
                return Err(format!(
                    "EXCHANGE_DANGLING_EDGE_TARGET: node {} edge '{}' targets omitted node {}",
                    node.id, edge.kind, edge.target
                ));
            }
        }
        for lid in node.labels.keys() {
            if !env.labels.contains_key(lid) {
                return Err(format!(
                    "EXCHANGE_DANGLING_LABEL_REF: node {} references missing label {}",
                    node.id, lid
                ));
            }
        }
    }
    for (alias, lid) in &env.aliases {
        if !env.labels.contains_key(lid) {
            return Err(format!(
                "EXCHANGE_DANGLING_ALIAS_TARGET: alias '{}' targets missing label {}",
                alias, lid
            ));
        }
    }

    Ok(env)
}

/// Safe schema-admitted importer (dry-run preview OR committed transaction via `capture_local`) (#226).
pub fn import_exchange(req: &ExchangeImportRequest) -> Result<ExchangeFidelityReport> {
    if req.imported_at.trim().is_empty() {
        return Err("IMPORT_MISSING_TIMESTAMP: imported_at is required".into());
    }
    let env = verify_exchange_bundle_json(&req.bundle_json)?;
    let base_commit = revision(&req.base)?;
    if let Some(ref expected) = req.expected_base_oid {
        if expected != &base_commit {
            return Err(format!(
                "CAS_BASE_MISMATCH: expected base {expected}, actual {base_commit}"
            ));
        }
    }
    let snap = Snapshot::load(&base_commit)?;

    // Build existing wire digest set for idempotent duplicate detection.
    let mut existing_wire_shas: Map<String, u32> = Map::new();
    for (&id, rec) in &snap.records {
        if let Ok(w) = rec.encode(&snap.graph) {
            existing_wire_shas.insert(sha256_hex(&w), id);
        }
    }

    let mut next_node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_source_id = snap.graph.sources.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_time_id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_label_id = snap.graph.labels.keys().next_back().copied().unwrap_or(0) + 1;

    let mut id_map: Map<u32, u32> = Map::new();
    let mut remapped_ids: Map<u32, u32> = Map::new();
    let mut skipped_duplicates = 0usize;
    let mut to_import: Vec<&ExchangeNodeRecord> = Vec::new();

    for node in &env.nodes {
        if req.collision_policy == CollisionPolicy::SkipExisting
            && existing_wire_shas.contains_key(&node.wire_sha256)
        {
            skipped_duplicates += 1;
            let existing_id = existing_wire_shas[&node.wire_sha256];
            id_map.insert(node.id, existing_id);
            continue;
        }
        let target_id = if snap.records.contains_key(&node.id) {
            match req.collision_policy {
                CollisionPolicy::RejectOnCollision => {
                    return Err(format!(
                        "IMPORT_NODE_COLLISION: node {} already exists in target store",
                        node.id
                    ));
                }
                CollisionPolicy::SkipExisting => {
                    skipped_duplicates += 1;
                    id_map.insert(node.id, node.id);
                    continue;
                }
                CollisionPolicy::RemapIds => {
                    let nid = next_node_id;
                    next_node_id += 1;
                    remapped_ids.insert(node.id, nid);
                    nid
                }
            }
        } else {
            if node.id >= next_node_id {
                next_node_id = node.id + 1;
            }
            node.id
        };
        id_map.insert(node.id, target_id);
        to_import.push(node);
    }

    let mut source_by_val: Map<String, u32> = snap
        .graph
        .sources
        .iter()
        .map(|(&k, v)| (v.clone(), k))
        .collect();
    let mut time_by_val: Map<String, u32> = snap
        .graph
        .times
        .iter()
        .map(|(&k, v)| (v.clone(), k))
        .collect();
    let mut label_by_val: Map<String, u32> = snap
        .graph
        .labels
        .iter()
        .map(|(&k, v)| (v.to_ascii_lowercase(), k))
        .collect();

    let mut new_sources = Map::new();
    let mut new_times = Map::new();
    let mut new_labels = Map::new();
    let mut new_attention = Map::new();
    let mut new_attachments = Map::new();
    let mut new_bitemporal = Map::new();
    let mut new_auxiliary = Map::new();
    let mut inputs = Vec::new();

    let mut quarantined_nodes = Vec::new();
    let mut redacted_nodes = Vec::new();
    let mut authority_stripped_nodes = Vec::new();

    for node in &to_import {
        let target_id = id_map[&node.id];
        let src_val = node
            .source
            .clone()
            .or_else(|| env.sources.get(&node.source_id).cloned())
            .unwrap_or_else(|| format!("imported:source:{}", node.source_id));
        let source_id = if let Some(&id) = source_by_val.get(&src_val) {
            id
        } else {
            let id = next_source_id;
            next_source_id += 1;
            source_by_val.insert(src_val.clone(), id);
            new_sources.insert(id, src_val.clone());
            id
        };

        let time_val = node
            .time
            .clone()
            .or_else(|| env.times.get(&node.time_id).cloned())
            .unwrap_or_else(|| req.imported_at.clone());
        let time_id = if let Some(&id) = time_by_val.get(&time_val) {
            id
        } else {
            let id = next_time_id;
            next_time_id += 1;
            time_by_val.insert(time_val.clone(), id);
            new_times.insert(id, time_val.clone());
            id
        };

        let mut target_labels = Set::new();
        for lname in node.labels.values() {
            let low = lname.to_ascii_lowercase();
            let lid = if let Some(&id) = label_by_val.get(&low) {
                id
            } else {
                let id = next_label_id;
                next_label_id += 1;
                label_by_val.insert(low, id);
                new_labels.insert(id, lname.clone());
                id
            };
            target_labels.insert(lid);
        }

        // Handle trust mode: ExternalUntrusted strips unverified verification/authority & scrubs secrets.
        let mut payload = node.payload.clone();
        let mut metadata = Metadata::decode([
            (node.metadata_bits & 0xff) as u8,
            ((node.metadata_bits >> 8) & 0xff) as u8,
            ((node.metadata_bits >> 16) & 0xff) as u8,
            ((node.metadata_bits >> 24) & 0xff) as u8,
            (node.metadata_present & 0xff) as u8,
            ((node.metadata_present >> 8) & 0xff) as u8,
        ])
        .map_err(|e| format!("decode node {} metadata: {e:?}", node.id))?;

        let mut authority_stripped = false;
        let mut node_redacted = false;
        if req.trust_mode == ImportTrustMode::ExternalUntrusted {
            let (clean_p, red) = redact_sensitive_text(&payload);
            if red {
                payload = clean_p;
                node_redacted = true;
                redacted_nodes.push(target_id);
            }
            if metadata.get(Field::Confidence) == Some(Confidence::Verified.into()) {
                metadata.set(Confidence::Plausible);
                authority_stripped = true;
                authority_stripped_nodes.push(target_id);
            }
        }

        let scan = inspect_untrusted_text(&payload, None, Some(&src_val), Some(&node.provenance));
        let quarantined = scan["quarantined"].as_bool().unwrap_or(false);
        if quarantined {
            quarantined_nodes.push(target_id);
        }

        // Remap edges to target IDs (drop edges whose targets are absent in both bundle and target store).
        let mut remapped_edges = Vec::new();
        for e in &node.edges {
            if let Some(&mapped_target) = id_map.get(&e.target) {
                let mut edge = e.clone();
                edge.target = mapped_target;
                remapped_edges.push(edge);
            } else if snap.records.contains_key(&e.target) {
                remapped_edges.push(e.clone());
            }
        }

        if node.attention != Attention::default() {
            new_attention.insert(target_id, node.attention);
        }
        if !node.attachments.is_empty() {
            let mut atts = node.attachments.clone();
            if req.trust_mode == ImportTrustMode::ExternalUntrusted {
                for a in &mut atts {
                    if a.verified {
                        a.verified = false;
                        if !authority_stripped {
                            authority_stripped = true;
                            authority_stripped_nodes.push(target_id);
                        }
                    }
                }
            }
            new_attachments.insert(target_id, atts);
        }
        if let Some(ref bt) = node.bitemporal {
            new_bitemporal.insert(target_id, bt.clone());
        }

        // Preserve original AuxiliaryRecord while adding separate import provenance without erasing source_captured_at.
        let mut aux = node.auxiliary.clone().unwrap_or(AuxiliaryRecord {
            node_id: target_id,
            ..Default::default()
        });
        aux.node_id = target_id;
        if req.trust_mode == ImportTrustMode::ExternalUntrusted || node.auxiliary.is_some() {
            aux.metadata.insert(
                AUX_IMPORT_PROVENANCE_KEY.into(),
                json!({
                    "source_commit": env.commit,
                    "source_node_id": node.id,
                    "source_captured_at": time_val,
                    "imported_at": req.imported_at,
                    "provenance_trust": match req.trust_mode {
                        ImportTrustMode::ExternalUntrusted => "imported_external",
                        ImportTrustMode::OwnerRestore => "owner_restored",
                    },
                    "untrusted_import": req.trust_mode == ImportTrustMode::ExternalUntrusted,
                    "authority_stripped": authority_stripped,
                    "redaction_applied": node_redacted,
                    "quarantined": quarantined,
                }),
            );
            new_auxiliary.insert(target_id, aux);
        }

        let mut fields_obj = JsonMap::new();
        for (k, v) in metadata_logical_map(metadata) {
            fields_obj.insert(k.to_owned(), v);
        }
        let classification_form = json!({
            "schema_version": CLASSIFICATION_SCHEMA_VERSION,
            "fields": fields_obj,
        });

        inputs.push(Input {
            id: target_id,
            payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(classification_form),
            context: Context {
                provenance: node.provenance.clone(),
                labels: target_labels,
                edges: remapped_edges,
            },
            replaces: false,
        });
    }

    let preserved_fields = vec![
        "datagram_payload".into(),
        "metadata_14d".into(),
        "sources_times_labels".into(),
        "typed_edges".into(),
        "attention".into(),
        "bitemporal".into(),
        "attachments".into(),
        "auxiliary".into(),
        "source_captured_at_separate_from_imported_at".into(),
    ];
    let mut degraded_or_dropped_fields = Vec::new();
    if req.trust_mode == ImportTrustMode::ExternalUntrusted {
        degraded_or_dropped_fields.push("external_verified_confidence_stripped".into());
        degraded_or_dropped_fields.push("external_attachment_verified_flags_stripped".into());
    }
    if env.missing_or_withheld.any_withheld {
        degraded_or_dropped_fields.push("source_bundle_had_withheld_records".into());
    }

    if req.dry_run || inputs.is_empty() {
        return Ok(ExchangeFidelityReport {
            schema_version: EXCHANGE_SCHEMA_VERSION.into(),
            dry_run: req.dry_run,
            manifest_verified: true,
            trust_mode: req.trust_mode,
            collision_policy: req.collision_policy,
            source_commit: env.commit,
            target_commit: None,
            imported_nodes: inputs.len(),
            skipped_duplicates,
            remapped_ids,
            quarantined_nodes,
            redacted_nodes,
            authority_stripped_nodes,
            preserved_fields,
            degraded_or_dropped_fields,
        });
    }

    let committed = capture_local(Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention: new_attention,
        attachments: new_attachments,
        bitemporal: new_bitemporal,
        auxiliary: new_auxiliary,
        nodes: inputs,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    })?;

    Ok(ExchangeFidelityReport {
        schema_version: EXCHANGE_SCHEMA_VERSION.into(),
        dry_run: false,
        manifest_verified: true,
        trust_mode: req.trust_mode,
        collision_policy: req.collision_policy,
        source_commit: env.commit,
        target_commit: committed["commit"].as_str().map(str::to_owned),
        imported_nodes: to_import.len(),
        skipped_duplicates,
        remapped_ids,
        quarantined_nodes,
        redacted_nodes,
        authority_stripped_nodes,
        preserved_fields,
        degraded_or_dropped_fields,
    })
}

/// Independently verify lossless round-trip fidelity between an exported envelope and a target commit.
pub fn verify_exchange_roundtrip(
    envelope: &ExchangeEnvelope,
    target_rev: &str,
    remapped_ids: &Map<u32, u32>,
) -> Result<JsonValue> {
    let commit = revision(target_rev)?;
    let snap = Snapshot::load(&commit)?;
    let mut mismatched = Vec::new();
    let mut verified_nodes = 0usize;

    for src_node in &envelope.nodes {
        let tid = remapped_ids.get(&src_node.id).copied().unwrap_or(src_node.id);
        let Some(rec) = snap.records.get(&tid) else {
            mismatched.push(format!("missing node {tid} (from source {})", src_node.id));
            continue;
        };
        if rec.payload != src_node.payload {
            mismatched.push(format!("payload mismatch on node {tid}"));
            continue;
        }
        if rec.metadata.bits() != src_node.metadata_bits
            || rec.metadata.presence() != src_node.metadata_present
        {
            mismatched.push(format!("metadata bits/presence mismatch on node {tid}"));
            continue;
        }
        let dst_labels: Set<String> = snap
            .graph
            .nodes
            .get(&tid)
            .map(|c| {
                c.labels
                    .iter()
                    .filter_map(|l| snap.graph.labels.get(l).cloned())
                    .collect()
            })
            .unwrap_or_default();
        let src_labels: Set<String> = src_node.labels.values().cloned().collect();
        if dst_labels != src_labels {
            mismatched.push(format!("labels mismatch on node {tid}"));
            continue;
        }
        if snap.graph.bitemporal.get(&tid) != src_node.bitemporal.as_ref() {
            mismatched.push(format!("bitemporal mismatch on node {tid}"));
            continue;
        }
        verified_nodes += 1;
    }

    Ok(json!({
        "schema_version": EXCHANGE_SCHEMA_VERSION,
        "lossless_verified": mismatched.is_empty(),
        "verified_nodes": verified_nodes,
        "expected_nodes": envelope.nodes.len(),
        "mismatches": mismatched,
        "target_commit": commit,
    }))
}

// ---------------------------------------------------------------------------
// #169: Opt-In Non-Mutating Per-Reader IBC Cursor & Adversarial Multi-Client Controls
// ---------------------------------------------------------------------------

pub const READER_CURSOR_SCHEMA_VERSION: &str = "memoria.ibc_reader_cursor.v1";

/// Stable reader identity separating cryptographic/canonical `principal_id` from mutable
/// informational `display_name` (#169).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderPrincipal {
    pub principal_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
}

/// Optional trust registry verifying principal key fingerprints, revocation state, and
/// rejecting forged display-name impersonation across multi-client IBC readers (#169).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalTrustRegistry {
    /// Expected `principal_id -> key_fingerprint` bindings.
    #[serde(default)]
    pub bound_fingerprints: Map<String, String>,
    /// Canonical `display_name (lowercased) -> owning principal_id` bindings to catch impersonation.
    #[serde(default)]
    pub display_name_owners: Map<String, String>,
    /// Revoked principal IDs denied fail-closed BEFORE any Git snapshot dereference.
    #[serde(default)]
    pub revoked_principals: Set<String>,
}

impl PrincipalTrustRegistry {
    pub fn bind_principal(
        &mut self,
        principal_id: impl Into<String>,
        display_name: impl Into<String>,
        key_fingerprint: impl Into<String>,
    ) {
        let pid = principal_id.into();
        let dn = display_name.into().trim().to_ascii_lowercase();
        self.bound_fingerprints
            .insert(pid.clone(), key_fingerprint.into());
        if !dn.is_empty() {
            self.display_name_owners.insert(dn, pid);
        }
    }

    /// Reassign a mutable display-name alias from one principal to another without
    /// transferring immutable `principal_id` bindings or directed message access.
    pub fn reassign_display_name(
        &mut self,
        display_name: impl Into<String>,
        new_owner_principal_id: impl Into<String>,
    ) {
        let dn = display_name.into().trim().to_ascii_lowercase();
        if !dn.is_empty() {
            self.display_name_owners
                .insert(dn, new_owner_principal_id.into());
        }
    }

    /// Immediately revoke a principal so subsequent cursor reads/advances fail closed
    /// BEFORE dereferencing canonical store objects.
    pub fn revoke_principal(&mut self, principal_id: impl Into<String>) {
        self.revoked_principals.insert(principal_id.into());
    }

    pub fn verify_principal(&self, principal: &ReaderPrincipal) -> Result<()> {
        if principal.principal_id.trim().is_empty() {
            return Err("INVALID_PRINCIPAL_ID: principal_id must be non-empty".into());
        }
        if self.revoked_principals.contains(&principal.principal_id) {
            return Err(format!(
                "PRINCIPAL_ACCESS_REVOKED: principal '{}' access has been revoked prior to dereference",
                principal.principal_id
            ));
        }
        if let Some(expected_fp) = self.bound_fingerprints.get(&principal.principal_id) {
            if principal.key_fingerprint.as_deref() != Some(expected_fp.as_str()) {
                return Err(format!(
                    "FORGED_PRINCIPAL_KEY_MISMATCH: principal '{}' key fingerprint mismatch",
                    principal.principal_id
                ));
            }
        }
        let dn_low = principal.display_name.trim().to_ascii_lowercase();
        if let Some(owner_pid) = self.display_name_owners.get(&dn_low) {
            if owner_pid != &principal.principal_id {
                return Err(format!(
                    "FORGED_DISPLAY_NAME_IMPERSONATION: display_name '{}' is bound to '{}', not '{}'",
                    principal.display_name, owner_pid, principal.principal_id
                ));
            }
        }
        Ok(())
    }
}

fn extract_directed_recipient_principal(provenance: &str) -> Option<&str> {
    for prefix in ["recipient_principal:", "to_principal:"] {
        if let Some(idx) = provenance.find(prefix) {
            let rest = &provenance[idx + prefix.len()..];
            let pid = rest
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
                .next()
                .unwrap_or("")
                .trim();
            if !pid.is_empty() {
                return Some(pid);
            }
        }
    }
    None
}

/// Per-reader local cursor persisted strictly outside shared `note-data/` (#169).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderCursor {
    pub schema_version: String,
    pub principal_id: String,
    pub display_name: String,
    pub accepted_branch_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_acked_commit: Option<String>,
    pub last_acked_node_id: u32,
    pub cursor_generation: u64,
    pub updated_at_unix: u64,
    pub cursor_sha256: String,
}

impl ReaderCursor {
    pub fn compute_digest(&self) -> Result<String> {
        let canonical = json!({
            "schema_version": self.schema_version,
            "principal_id": self.principal_id,
            "display_name": self.display_name,
            "accepted_branch_ref": self.accepted_branch_ref,
            "last_acked_commit": self.last_acked_commit,
            "last_acked_node_id": self.last_acked_node_id,
            "cursor_generation": self.cursor_generation,
            "updated_at_unix": self.updated_at_unix,
        });
        let bytes =
            serde_json::to_vec(&canonical).map_err(|e| format!("encode cursor digest: {e}"))?;
        Ok(sha256_hex(&bytes))
    }

    pub fn verify_integrity(&self) -> Result<()> {
        if self.schema_version != READER_CURSOR_SCHEMA_VERSION {
            return Err(format!(
                "CORRUPT_CURSOR: unsupported schema '{}'",
                self.schema_version
            ));
        }
        let expected = self.compute_digest()?;
        if expected != self.cursor_sha256 {
            return Err("CORRUPT_CURSOR: cursor_sha256 mismatch".into());
        }
        Ok(())
    }
}

/// Non-mutating read receipt returned by `ReaderCursorStore::read_since_cursor` (#169).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CursorReadResult {
    pub schema_version: String,
    pub principal_id: String,
    pub display_name: String,
    pub accepted_branch_ref: String,
    pub target_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_acked_commit: Option<String>,
    pub previous_acked_node_id: u32,
    pub cursor_generation: u64,
    pub unread_node_ids: Vec<u32>,
    pub unread_records: Vec<JsonValue>,
    pub duplicate_or_stale_delivery: bool,
    pub shared_store_mutated: bool,
    pub cursor_mutated: bool,
}

/// Local per-reader cursor store strictly isolated from shared `note-data/` (#169).
///
/// Guarantees:
/// - Refuses any storage path under `note-data/`.
/// - `read_since_cursor` NEVER mutates shared `note-data/`, Git refs, or local cursor state
///   (safe for read-only third readers).
/// - `advance_cursor` requires explicit `opt_in == true`, verifies accepted-branch ancestry
///   (rejecting decoy/pending branches), rejects stale generations or regressive acks, and
///   preserves cursor continuity across display-name renames via stable `principal_id`.
#[derive(Clone, Debug)]
pub struct ReaderCursorStore {
    local_dir: std::path::PathBuf,
}

impl ReaderCursorStore {
    pub fn open(local_cursor_dir: impl AsRef<std::path::Path>) -> Result<Self> {
        let dir = local_cursor_dir.as_ref().to_path_buf();
        if dir
            .components()
            .any(|c| c.as_os_str().to_string_lossy() == "note-data")
        {
            return Err(
                "CURSOR_PATH_INSIDE_SHARED_NOTE_DATA: per-reader cursors must never live under shared note-data/"
                    .into(),
            );
        }
        Ok(Self { local_dir: dir })
    }

    fn cursor_file_path(&self, principal_id: &str) -> Result<std::path::PathBuf> {
        let trimmed = principal_id.trim();
        if trimmed.is_empty() {
            return Err("INVALID_PRINCIPAL_ID: principal_id must be non-empty".into());
        }
        let key = sha256_hex(trimmed.as_bytes());
        Ok(self.local_dir.join(format!("cursor-{}.json", &key[..24])))
    }

    pub fn load_cursor(&self, principal_id: &str) -> Result<Option<ReaderCursor>> {
        let path = self.cursor_file_path(principal_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("read cursor '{}': {e}", path.display()))?;
        let cursor: ReaderCursor = serde_json::from_slice(&bytes)
            .map_err(|e| format!("CORRUPT_CURSOR: invalid JSON ({e})"))?;
        cursor.verify_integrity()?;
        if cursor.principal_id != principal_id.trim() {
            return Err("CORRUPT_CURSOR: cursor principal_id mismatch".into());
        }
        Ok(Some(cursor))
    }

    fn verify_accepted_branch_ancestry(
        repo_dir: &std::path::Path,
        target_rev: &str,
        accepted_branch_ref: &str,
    ) -> Result<(String, String)> {
        crate::store::with_repo_root(repo_dir, || {
            let target_commit = revision(target_rev)?;
            let accepted_tip = revision(accepted_branch_ref).map_err(|_| {
                format!(
                    "DECOY_OR_UNACCEPTED_BRANCH: accepted branch '{accepted_branch_ref}' not found"
                )
            })?;
            if git(
                &["merge-base", "--is-ancestor", &target_commit, &accepted_tip],
                &[],
            )
            .is_err()
            {
                return Err(format!(
                    "DECOY_OR_UNACCEPTED_BRANCH: commit {target_commit} is not an ancestor of accepted branch '{accepted_branch_ref}' ({accepted_tip})"
                ));
            }
            Ok((target_commit, accepted_tip))
        })
    }

    /// Pure, non-mutating read of all accepted records after `principal`'s local cursor (#169).
    /// NEVER mutates shared `note-data/`, Git refs, or local cursor files.
    pub fn read_since_cursor(
        &self,
        repo_dir: &std::path::Path,
        principal: &ReaderPrincipal,
        target_rev: &str,
        accepted_branch_ref: &str,
        trust: Option<&PrincipalTrustRegistry>,
    ) -> Result<CursorReadResult> {
        if principal.principal_id.trim().is_empty() {
            return Err("INVALID_PRINCIPAL_ID: principal_id must be non-empty".into());
        }
        if let Some(reg) = trust {
            reg.verify_principal(principal)?;
        }
        let (target_commit, _) =
            Self::verify_accepted_branch_ancestry(repo_dir, target_rev, accepted_branch_ref)?;
        let existing = self.load_cursor(&principal.principal_id)?;
        let (prev_commit, prev_node_id, gen) = match existing {
            Some(c) => (c.last_acked_commit, c.last_acked_node_id, c.cursor_generation),
            None => (None, 0, 0),
        };

        // Detect out-of-order older delivery BEFORE scanning: if target_commit is strictly older
        // than last_acked_commit, return an empty idempotent read (never re-delivering old state).
        if let Some(ref pc) = prev_commit {
            if pc != &target_commit {
                let is_older = crate::store::with_repo_root(repo_dir, || {
                    git(&["merge-base", "--is-ancestor", &target_commit, pc], &[]).is_ok()
                });
                if is_older {
                    return Ok(CursorReadResult {
                        schema_version: READER_CURSOR_SCHEMA_VERSION.to_owned(),
                        principal_id: principal.principal_id.clone(),
                        display_name: principal.display_name.clone(),
                        accepted_branch_ref: accepted_branch_ref.to_owned(),
                        target_commit,
                        previous_acked_commit: prev_commit,
                        previous_acked_node_id: prev_node_id,
                        cursor_generation: gen,
                        unread_node_ids: Vec::new(),
                        unread_records: Vec::new(),
                        duplicate_or_stale_delivery: true,
                        shared_store_mutated: false,
                        cursor_mutated: false,
                    });
                }
            }
        }

        let (unread_node_ids, unread_records) = crate::store::with_repo_root(repo_dir, || {
            let target_snap = Snapshot::load(&target_commit)?;
            let prev_snap = match prev_commit.as_deref() {
                Some(pc) => Some(Snapshot::load(pc)?),
                None => None,
            };
            let mut ids = Vec::new();
            let mut recs = Vec::new();
            for (&id, dg) in &target_snap.records {
                if dg.payload == "[REDACTED]" {
                    continue;
                }
                let prov_str = target_snap
                    .graph
                    .nodes
                    .get(&id)
                    .map(|c| c.provenance.as_str())
                    .unwrap_or("");
                if let Some(directed_pid) = extract_directed_recipient_principal(prov_str) {
                    if directed_pid != principal.principal_id {
                        continue;
                    }
                }
                let is_unread = match &prev_snap {
                    Some(ps) => match ps.records.get(&id) {
                        None => true,
                        Some(old_dg) => {
                            id > prev_node_id
                                || old_dg.payload != dg.payload
                                || old_dg.metadata != dg.metadata
                        }
                    },
                    None => id > prev_node_id,
                };
                if is_unread {
                    ids.push(id);
                    recs.push(json!({
                        "node_id": id,
                        "payload": dg.payload,
                        "source": target_snap.graph.sources.get(&dg.source),
                        "time": target_snap.graph.times.get(&dg.time),
                        "provenance": target_snap.graph.nodes.get(&id).map(|c| c.provenance.as_str()),
                    }));
                }
            }
            Ok::<(Vec<u32>, Vec<JsonValue>), String>((ids, recs))
        })?;

        let duplicate_or_stale_delivery =
            prev_commit.as_deref() == Some(target_commit.as_str()) && unread_node_ids.is_empty();

        Ok(CursorReadResult {
            schema_version: READER_CURSOR_SCHEMA_VERSION.to_owned(),
            principal_id: principal.principal_id.clone(),
            display_name: principal.display_name.clone(),
            accepted_branch_ref: accepted_branch_ref.to_owned(),
            target_commit,
            previous_acked_commit: prev_commit,
            previous_acked_node_id: prev_node_id,
            cursor_generation: gen,
            unread_node_ids,
            unread_records,
            duplicate_or_stale_delivery,
            shared_store_mutated: false,
            cursor_mutated: false,
        })
    }

    /// Explicitly advance a reader's local per-reader cursor (`opt_in == true` required) (#169).
    /// Enforces accepted-branch ancestry, trust registry anti-impersonation, CAS generation
    /// fencing, and monotonic ack progression (rejecting stale/regressive acks) while writing
    /// strictly to the reader's local cursor directory.
    #[allow(clippy::too_many_arguments)]
    pub fn advance_cursor(
        &self,
        repo_dir: &std::path::Path,
        principal: &ReaderPrincipal,
        opt_in: bool,
        expected_generation: u64,
        ack_rev: &str,
        ack_node_id: u32,
        accepted_branch_ref: &str,
        trust: Option<&PrincipalTrustRegistry>,
        now_unix: u64,
    ) -> Result<ReaderCursor> {
        if !opt_in {
            return Err(
                "CURSOR_ADVANCE_OPT_IN_REQUIRED: advancing a per-reader cursor requires explicit opt_in=true"
                    .into(),
            );
        }
        if principal.principal_id.trim().is_empty() {
            return Err("INVALID_PRINCIPAL_ID: principal_id must be non-empty".into());
        }
        if let Some(reg) = trust {
            reg.verify_principal(principal)?;
        }
        let (ack_commit, _) =
            Self::verify_accepted_branch_ancestry(repo_dir, ack_rev, accepted_branch_ref)?;

        let existing = self.load_cursor(&principal.principal_id)?;
        let current_gen = existing.as_ref().map_or(0, |c| c.cursor_generation);
        if expected_generation != current_gen {
            return Err(format!(
                "STALE_CURSOR_GENERATION: expected generation {expected_generation}, current is {current_gen}"
            ));
        }

        if let Some(ref prev) = existing {
            if let Some(ref prev_commit) = prev.last_acked_commit {
                if prev_commit == &ack_commit {
                    if ack_node_id < prev.last_acked_node_id {
                        return Err(format!(
                            "STALE_ACK_NODE_REGRESSION: ack_node_id {ack_node_id} < last_acked_node_id {}",
                            prev.last_acked_node_id
                        ));
                    }
                } else {
                    // Ensure monotonic commit progression: previous ack MUST be an ancestor of new ack!
                    let monotonic = crate::store::with_repo_root(repo_dir, || {
                        git(&["merge-base", "--is-ancestor", prev_commit, &ack_commit], &[]).is_ok()
                    });
                    if !monotonic {
                        return Err(format!(
                            "STALE_ACK_COMMIT_REGRESSION: previous ack {prev_commit} is not an ancestor of {ack_commit}"
                        ));
                    }
                }
            }
        }

        let mut next_cursor = ReaderCursor {
            schema_version: READER_CURSOR_SCHEMA_VERSION.to_owned(),
            principal_id: principal.principal_id.clone(),
            display_name: principal.display_name.clone(),
            accepted_branch_ref: accepted_branch_ref.to_owned(),
            last_acked_commit: Some(ack_commit),
            last_acked_node_id: ack_node_id,
            cursor_generation: current_gen + 1,
            updated_at_unix: now_unix,
            cursor_sha256: String::new(),
        };
        next_cursor.cursor_sha256 = next_cursor.compute_digest()?;

        let path = self.cursor_file_path(&principal.principal_id)?;
        let bytes = serde_json::to_vec_pretty(&next_cursor)
            .map_err(|e| format!("encode reader cursor: {e}"))?;
        crate::scale_store::atomic_write_bytes(&path, &bytes)?;
        Ok(next_cursor)
    }
}
