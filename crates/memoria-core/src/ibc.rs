//! Inter-Bot Communications (IBC) over Memoria's Git-native graph and recall path (#169).
//!
//! Pure offline Rust (`#![forbid(unsafe_code)]`, zero external messaging services,
//! zero gateways, zero mandatory embeddings, zero extra Cargo dependencies):
//! - Directed messages (`to:<recipient>`, optional `recipient-ref:<stable_entity>`,
//!   `thread:<thread_id>`) are strictly distinguished from durable knowledge
//!   (`record_class: "directed_message"`, `durable_knowledge: false`).
//! - Directed messages, replies, acknowledgments, and branch-only proposals NEVER
//!   mutate owner preferences, NEVER grant execution authority (`grants_authority: false`),
//!   and NEVER establish exclusive ownership (`establishes_ownership: false`; execution
//!   and exclusive claims remain strictly with the external governing system).
//! - Recipient labels are routing hints, NEVER access controls. Authorized store
//!   binding (`expected_store_id`), authorized project boundaries (`authorized_projects`),
//!   sensitivity ceilings (`max_sensitivity`), and revocation (`host_authority_revoked`)
//!   are enforced fail-closed BEFORE loading or surfacing any records or aliases.
//! - Temporal scoped alias resolution preserves threads across agent renames while
//!   NEVER silently redirecting historical messages to a new holder of a reassigned handle
//!   and failing closed on ambiguous aliases.
//! - Inbox and thread queries are strictly read-only: reading NEVER acknowledges
//!   messages, NEVER claims work, NEVER mutates Git state, and NEVER modifies another
//!   reader's cursor. Per-reader local read cursors live strictly under
//!   `<git-dir>/memoria-ibc/cursors/<sha256(reader_id)>.json` with atomic commits so
//!   interrupted reads/updates recover cleanly on retry.

use crate::{
    bitemporal::{is_withdrawn_current, logical_assertion_root, GuidanceStatus},
    codec::sha256_hex,
    edges::EdgeKind,
    engine::AuxiliaryRecord,
    retrieval::{
        build_inclusion_evidence, inspect_untrusted_text, parse_timestamp_str, record_digest,
    },
    scoped_edits::store_binding_matches,
    shared_domain::{read_local_store_binding_context, store_boundaries_json},
    store::{current_repo_root, git, revision, Edge, Snapshot},
    Datagram, Field,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, String>;

pub const IBC_SCHEMA_VERSION: &str = "memoria.ibc.v1";
pub const IBC_CURSOR_SCHEMA_VERSION: &str = "memoria.ibc.cursor.v1";
pub const IBC_CURSORS_REL: &str = "memoria-ibc/cursors";
const MAX_LINK_CHECKS: usize = 256;

fn default_true() -> bool {
    true
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Optional delivery envelope passed by callers to verify idempotent duplicate collapse
/// and out-of-order replay safety against accepted revisions (#169).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IbcDeliveryEnvelope {
    pub message_node_id: u32,
    pub revision: String,
    #[serde(default)]
    pub record_sha256: Option<String>,
    pub arrival_seq: u64,
}

/// Strictly read-only inbox query: "Did anyone leave me something?" (#169).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IbcInboxRequest {
    pub project: String,
    pub recipient: String,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub reader_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub as_of: Option<u64>,
    #[serde(default)]
    pub online: bool,
    #[serde(default = "default_true_opt")]
    pub include_text: Option<bool>,
    #[serde(default)]
    pub include_superseded: bool,
    #[serde(default)]
    pub include_withdrawn: bool,
    #[serde(default = "default_true")]
    pub include_advisories: bool,
    #[serde(default)]
    pub outstanding_only: bool,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub authorized_projects: Option<Vec<String>>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub host_authority_revoked: bool,
    #[serde(default)]
    pub delivered_events: Vec<IbcDeliveryEnvelope>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub after: Option<u32>,
}

fn default_true_opt() -> Option<bool> {
    Some(true)
}

/// Strictly read-only thread inspection query (#169).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IbcThreadRequest {
    pub project: String,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub reader_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<u32>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub as_of: Option<u64>,
    #[serde(default)]
    pub online: bool,
    #[serde(default = "default_true_opt")]
    pub include_text: Option<bool>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub authorized_projects: Option<Vec<String>>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub host_authority_revoked: bool,
}

/// Strictly read-only per-reader cursor lookup (#169).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IbcCursorGetRequest {
    pub reader_id: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
}

/// Explicit local per-reader cursor advance (#169).
///
/// Updates ONLY this reader's private local cursor file under `<git-dir>/memoria-ibc/cursors/`.
/// NEVER mutates Git refs/commits/objects, NEVER acknowledges messages, NEVER claims work,
/// and NEVER modifies another reader's cursor.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IbcCursorSetRequest {
    pub reader_id: String,
    pub project: String,
    #[serde(default)]
    pub recipient: Option<String>,
    pub last_read_revision: String,
    #[serde(default)]
    pub read_node_ids: Vec<u32>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub authorized_projects: Option<Vec<String>>,
    #[serde(default)]
    pub host_authority_revoked: bool,
    #[serde(default)]
    pub now: Option<u64>,
    /// Deterministic test hook simulating crash/interruption after writing `.tmp` before atomic commit.
    #[serde(default)]
    pub simulate_interrupted_commit: bool,
}

/// Optional in-progress multi-page read checkpoint so interrupted pagination never skips
/// eligible changes on restart or concurrent updates (#308 Contract 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbcPageCheckpoint {
    pub pinned_revision: String,
    pub after_node_id: u32,
    #[serde(default)]
    pub delivered_node_ids: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReaderCursor {
    pub schema_version: String,
    pub reader_id: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    pub last_read_revision: String,
    #[serde(default)]
    pub read_node_ids: Vec<u32>,
    #[serde(default)]
    pub read_record_digests: Map<String, String>,
    pub updated_at: u64,
    pub read_only_cursor: bool,
    pub acknowledges_messages: bool,
    pub claims_work: bool,
    pub mutates_git_store: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_binding_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_scope_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_semantics_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_as_of: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_progress_page: Option<IbcPageCheckpoint>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub applied_receipts: Map<String, String>,
}

fn compute_reader_scope_digest(
    reader_id: Option<&str>,
    project: &str,
    recipient: &str,
    recipient_ref: Option<&str>,
    role: Option<&str>,
    max_sensitivity: Option<u8>,
    authorized_projects: Option<&[String]>,
) -> String {
    let mut projs: Vec<String> = authorized_projects
        .map(|ps| ps.iter().map(|p| p.trim().to_ascii_lowercase()).collect())
        .unwrap_or_default();
    projs.sort();
    projs.dedup();
    let canonical = json!({
        "reader_id": reader_id.unwrap_or(""),
        "project": project,
        "recipient": recipient.trim().to_ascii_lowercase(),
        "recipient_ref": recipient_ref.unwrap_or("").trim().to_ascii_lowercase(),
        "role": role.unwrap_or("").trim().to_ascii_lowercase(),
        "max_sensitivity": max_sensitivity,
        "authorized_projects": projs,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

fn compute_query_semantics_digest(
    include_superseded: bool,
    include_withdrawn: bool,
    include_advisories: bool,
    outstanding_only: bool,
    as_of: Option<u64>,
) -> String {
    let canonical = json!({
        "include_superseded": include_superseded,
        "include_withdrawn": include_withdrawn,
        "include_advisories": include_advisories,
        "outstanding_only": outstanding_only,
        "as_of": as_of,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

#[derive(Clone, Debug)]
struct NoteInfo {
    labels: Set<String>,
    time: u64,
    is_chunk: bool,
}

impl NoteInfo {
    fn field(&self, prefix: &str) -> Option<&str> {
        let mut matches = self.labels.iter().filter_map(|s| s.strip_prefix(prefix));
        let first = matches.next()?;
        (matches.next().is_none() && !first.is_empty()).then_some(first)
    }

    fn has(&self, label: &str) -> bool {
        self.labels.contains(label)
    }

    fn number(&self, prefix: &str) -> Option<u64> {
        self.field(prefix)?.parse().ok()
    }

    fn has_claim_proposal(&self) -> bool {
        self.labels.iter().any(|l| {
            l.starts_with("claim:")
                || matches!(
                    l.as_str(),
                    "branch-claim"
                        | "claim-proposal"
                        | "proposed-claim"
                        | "proposes-claim"
                        | "ibc:claim-proposal"
                )
        })
    }
}

#[derive(Clone, Debug)]
struct AliasBinding {
    node_id: u32,
    alias: String,
    entity: String,
    from: u64,
    until: Option<u64>,
    support_ids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedIdentity {
    Entity(String),
    LiteralHandle(String),
    Ambiguous(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntendedRecipient {
    Entity(String),
    Literal(String),
    LiteralPreAssignment(String),
    AmbiguousAtSendTime(Vec<String>),
}

/// Scoped temporal alias directory for one authorized project within one accepted snapshot.
#[derive(Clone, Debug, Default)]
pub struct AliasDirectory {
    bindings: Vec<AliasBinding>,
    known_entities: Set<String>,
}

impl AliasDirectory {
    fn resolve_alias_at(&self, alias: &str, t: u64) -> ResolvedIdentity {
        let norm = alias.trim().to_ascii_lowercase();
        let mut entities = Set::new();
        for b in &self.bindings {
            if b.alias == norm && b.from <= t && b.until.is_none_or(|u| t < u) {
                entities.insert(b.entity.clone());
            }
        }
        match entities.len() {
            0 => ResolvedIdentity::LiteralHandle(norm),
            1 => ResolvedIdentity::Entity(entities.into_iter().next().unwrap()),
            _ => ResolvedIdentity::Ambiguous(entities.into_iter().collect()),
        }
    }

    fn has_any_binding_for_alias_after(&self, alias: &str, t: u64) -> bool {
        let norm = alias.trim().to_ascii_lowercase();
        self.bindings.iter().any(|b| b.alias == norm && b.from > t)
    }

    pub fn resolve_reader_identity(
        &self,
        recipient: &str,
        recipient_ref: Option<&str>,
        as_of: u64,
    ) -> ResolvedIdentity {
        if let Some(explicit_ref) = recipient_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let norm_ref = explicit_ref
                .strip_prefix("entity:")
                .unwrap_or(explicit_ref)
                .trim()
                .to_ascii_lowercase();
            return ResolvedIdentity::Entity(norm_ref);
        }
        let norm = recipient.trim().to_ascii_lowercase();
        if let Some(stripped) = norm.strip_prefix("entity:") {
            let clean = stripped.trim();
            if !clean.is_empty() {
                return ResolvedIdentity::Entity(clean.to_owned());
            }
        }
        match self.resolve_alias_at(&norm, as_of) {
            ResolvedIdentity::Entity(e) => ResolvedIdentity::Entity(e),
            ResolvedIdentity::Ambiguous(cands) => ResolvedIdentity::Ambiguous(cands),
            ResolvedIdentity::LiteralHandle(_) => {
                if self.known_entities.contains(&norm) {
                    ResolvedIdentity::Entity(norm)
                } else {
                    ResolvedIdentity::LiteralHandle(norm)
                }
            }
        }
    }

    fn resolve_message_intended(&self, note: &NoteInfo) -> Option<IntendedRecipient> {
        if let Some(explicit_ref) = note.field("recipient-ref:") {
            let clean = explicit_ref
                .strip_prefix("entity:")
                .unwrap_or(explicit_ref)
                .trim()
                .to_ascii_lowercase();
            if !clean.is_empty() {
                return Some(IntendedRecipient::Entity(clean));
            }
        }
        let raw_to = note.field("to:")?.trim().to_ascii_lowercase();
        if let Some(stripped) = raw_to.strip_prefix("entity:") {
            let clean = stripped.trim();
            if !clean.is_empty() {
                return Some(IntendedRecipient::Entity(clean.to_owned()));
            }
        }
        match self.resolve_alias_at(&raw_to, note.time) {
            ResolvedIdentity::Entity(e) => Some(IntendedRecipient::Entity(e)),
            ResolvedIdentity::Ambiguous(cands) => {
                Some(IntendedRecipient::AmbiguousAtSendTime(cands))
            }
            ResolvedIdentity::LiteralHandle(_) => {
                if self.known_entities.contains(&raw_to) {
                    Some(IntendedRecipient::Entity(raw_to))
                } else if self.has_any_binding_for_alias_after(&raw_to, note.time) {
                    Some(IntendedRecipient::LiteralPreAssignment(raw_to))
                } else {
                    Some(IntendedRecipient::Literal(raw_to))
                }
            }
        }
    }

    pub fn matches_reader(&self, intended: &IntendedRecipient, reader: &ResolvedIdentity) -> bool {
        match (reader, intended) {
            (ResolvedIdentity::Ambiguous(_), _) => false,
            (_, IntendedRecipient::AmbiguousAtSendTime(_)) => false,
            (ResolvedIdentity::Entity(e_r), IntendedRecipient::Entity(e_m)) => e_r == e_m,
            (ResolvedIdentity::Entity(e_r), IntendedRecipient::Literal(h_m)) => e_r == h_m,
            (ResolvedIdentity::Entity(_), IntendedRecipient::LiteralPreAssignment(_)) => false,
            (ResolvedIdentity::LiteralHandle(h_r), IntendedRecipient::Literal(h_m)) => h_r == h_m,
            (ResolvedIdentity::LiteralHandle(h_r), IntendedRecipient::LiteralPreAssignment(h_m)) => {
                h_r == h_m
            }
            (ResolvedIdentity::LiteralHandle(_), IntendedRecipient::Entity(_)) => false,
        }
    }

    fn candidates_json(&self, alias: &str, as_of: u64) -> Vec<Value> {
        let norm = alias.trim().to_ascii_lowercase();
        self.bindings
            .iter()
            .filter(|b| b.alias == norm && b.from <= as_of && b.until.is_none_or(|u| as_of < u))
            .map(|b| {
                json!({
                    "node_id": b.node_id,
                    "alias": b.alias,
                    "entity": b.entity,
                    "from": b.from,
                    "until": b.until,
                    "support": b.support_ids,
                    "confirmed": true
                })
            })
            .collect()
    }
}

fn validate_reader_id(reader_id: &str) -> Result<String> {
    let trimmed = reader_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(char::is_control)
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(
            "INVALID_READER_ID: reader_id must be 1..=128 non-control characters without path separators"
                .into(),
        );
    }
    Ok(trimmed.to_owned())
}

fn git_dir_abs() -> Result<PathBuf> {
    let raw = git(&["rev-parse", "--git-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-dir")?
        .trim();
    let p = PathBuf::from(s);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(current_repo_root()?.join(p))
    }
}

fn cursor_path_for(reader_id: &str, project: &str) -> Result<PathBuf> {
    let key = sha256_hex(
        format!(
            "{}::{}",
            reader_id.trim(),
            project.trim().to_ascii_lowercase()
        )
        .as_bytes(),
    );
    Ok(git_dir_abs()?
        .join(IBC_CURSORS_REL)
        .join(format!("{key}.json")))
}

fn load_cursor_readonly(reader_id: &str, project: &str) -> Result<Option<ReaderCursor>> {
    let path = cursor_path_for(reader_id, project)?;
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(&path).map_err(|e| format!("failed reading local reader cursor: {e}"))?;
    let parsed: ReaderCursor =
        serde_json::from_slice(&raw).map_err(|e| format!("corrupt local reader cursor: {e}"))?;
    Ok(Some(parsed))
}

fn is_permitted(d: &Datagram, max_sensitivity: Option<u8>) -> bool {
    if d.payload == "[REDACTED]" {
        return false;
    }
    match max_sensitivity {
        None => true,
        Some(max_s) => d
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() <= max_s),
    }
}

fn is_hex_commit(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_ancestor(ancestor: &str, descendant: &str) -> bool {
    ancestor == descendant
        || git(&["merge-base", "--is-ancestor", ancestor, descendant], &[]).is_ok()
}

fn resolve_full_text(snap: &Snapshot, commit: &str, id: u32) -> String {
    if let Some(atts) = snap.graph.attachments.get(&id) {
        if let Some(att) = atts.iter().find(|a| a.kind == "long_body") {
            let content_ref = att.content_ref.trim();
            if content_ref.starts_with("note-data/") && !content_ref.contains("..") {
                let spec = format!("{commit}:{content_ref}");
                if let Ok(raw) = git(&["cat-file", "blob", &spec], &[]) {
                    if let Ok(aux) = serde_json::from_slice::<AuxiliaryRecord>(&raw) {
                        if aux.verify_integrity(id).is_ok() {
                            if let Some(body) = aux.long_body {
                                return body;
                            }
                        }
                    }
                }
            }
        }
    }
    snap.records
        .get(&id)
        .map(|r| r.payload.clone())
        .unwrap_or_default()
}

fn parse_ack_digest_from_evidence_ref(evidence_ref: Option<&str>, target_id: u32) -> Option<String> {
    let raw = evidence_ref?.trim();
    let prefix = format!("ibc-ack:node:{target_id}:sha256:");
    let digest = raw.strip_prefix(&prefix)?;
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(digest.to_ascii_lowercase())
    } else {
        None
    }
}

fn verify_exact_edge_link(
    snap: &Snapshot,
    commit: &str,
    edge: &Edge,
    checked: &mut Map<(String, u32), bool>,
    incomplete: &mut bool,
) -> Option<String> {
    let pin = edge.source_revision.as_ref()?;
    let key = (pin.clone(), edge.target);
    if checked.len() >= MAX_LINK_CHECKS && !checked.contains_key(&key) {
        *incomplete = true;
        return None;
    }
    let current_digest = record_digest(snap, edge.target).ok()?;
    let valid = *checked.entry(key).or_insert_with(|| {
        is_hex_commit(pin, commit.len())
            && is_ancestor(pin, commit)
            && Snapshot::load(pin)
                .and_then(|old| record_digest(&old, edge.target))
                .ok()
                .as_deref()
                == Some(current_digest.as_str())
    });
    if !valid {
        *incomplete = true;
        return None;
    }
    if edge.kind == "acknowledges" {
        if let Some(declared_sha) =
            parse_ack_digest_from_evidence_ref(edge.evidence_ref.as_deref(), edge.target)
        {
            if declared_sha != current_digest {
                *incomplete = true;
                return None;
            }
        }
    }
    Some(current_digest)
}

/// Fail-closed authorization boundary gate: enforces store binding, authorized project list,
/// sensitivity bounds, and host revocation BEFORE touching notes or aliases (#169).
fn enforce_ibc_access_boundaries(
    project: &str,
    max_sensitivity: Option<u8>,
    expected_store_id: Option<&str>,
    authorized_projects: Option<&[String]>,
    store_binding_hash: Option<&str>,
) -> Result<String> {
    let norm_project = project.trim().to_ascii_lowercase();
    if norm_project.is_empty() || norm_project.chars().any(char::is_control) {
        return Err("INVALID_IBC_SCOPE: project must be a non-empty string".into());
    }
    if max_sensitivity.is_some_and(|s| s > 3) {
        return Err("INVALID_IBC_SCOPE: max_sensitivity must be in 0..=3".into());
    }
    let ctx = read_local_store_binding_context(store_binding_hash.map(str::to_owned));
    if let Some(exp) = expected_store_id {
        if !store_binding_matches(
            exp,
            ctx.configured_store_binding_hash.as_deref(),
            ctx.configured_store_id_raw.as_deref(),
        ) {
            return Err(
                "WRONG_STORE_ID: expected_store_id does not match authorized store binding".into(),
            );
        }
    }
    if let Some(allowed) = authorized_projects {
        let permitted = allowed
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(&norm_project));
        if !permitted {
            return Err(
                "UNAUTHORIZED_PROJECT_SCOPE: requested project is outside reader's authorized project boundary"
                    .into(),
            );
        }
    }
    Ok(norm_project)
}

struct ProjectIndex {
    notes: Map<u32, NoteInfo>,
    incoming: Map<u32, Vec<(u32, Edge, String)>>,
    superseded_by: Map<u32, Vec<u32>>,
    supersedes_of: Map<u32, Vec<u32>>,
    withdrawn: Set<u32>,
    aliases: AliasDirectory,
    incomplete: bool,
}

fn build_project_index(
    snap: &Snapshot,
    commit: &str,
    project: &str,
    as_of: u64,
    role_filter: Option<&str>,
    max_sensitivity: Option<u8>,
) -> ProjectIndex {
    let mut notes = Map::new();
    let mut known_entities = Set::new();

    for (&id, d) in &snap.records {
        if !is_permitted(d, max_sensitivity) {
            continue;
        }
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            continue;
        };
        let Some(time) = snap
            .graph
            .times
            .get(&d.time)
            .and_then(|s| parse_timestamp_str(s))
        else {
            continue;
        };
        if time > as_of {
            continue;
        }
        let labels: Set<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let is_chunk = ctx.edges.iter().any(|e| {
            EdgeKind::classify(&e.kind) == EdgeKind::DerivedFrom && e.source_revision.is_none()
        });
        let info = NoteInfo {
            labels,
            time,
            is_chunk,
        };
        if info.field("project:") != Some(project) {
            continue;
        }
        if info.labels.iter().any(|l| l.starts_with("role:"))
            && (role_filter.is_none()
                || info.field("role:") != role_filter.map(|r| r.trim()).filter(|r| !r.is_empty()))
        {
            continue;
        }
        if let Some(bt) = snap.graph.bitemporal.get(&id) {
            let now_i = i64::try_from(as_of).unwrap_or(i64::MAX);
            if bt.retention_until.is_some_and(|end| now_i >= end)
                || bt
                    .temporal
                    .valid_until
                    .as_ref()
                    .and_then(|p| p.timestamp)
                    .is_some_and(|end| now_i >= end)
                || [&bt.temporal.valid_from, &bt.temporal.known_at]
                    .into_iter()
                    .flatten()
                    .any(|p| p.timestamp.is_some_and(|t| t > now_i))
                || bt.scopes.iter().any(|s| {
                    s.negative
                        || s.condition.is_some()
                        || s.expires_at.is_some_and(|end| now_i >= end)
                        || !s.matches_context(Some(project), Some(project), None)
                })
            {
                continue;
            }
        }
        if let Some(ent) = info.field("entity:") {
            known_entities.insert(ent.to_owned());
        }
        if let Some(rref) = info.field("recipient-ref:") {
            let clean = rref.strip_prefix("entity:").unwrap_or(rref).trim();
            if !clean.is_empty() {
                known_entities.insert(clean.to_owned());
            }
        }
        notes.insert(id, info);
    }

    let mut incoming: Map<u32, Vec<(u32, Edge, String)>> = Map::new();
    let mut superseded_by: Map<u32, Vec<u32>> = Map::new();
    let mut supersedes_of: Map<u32, Vec<u32>> = Map::new();
    let mut withdrawn: Set<u32> = Set::new();
    let mut disputes: Map<u32, Set<u32>> = Map::new();
    let mut checked: Map<(String, u32), bool> = Map::new();
    let mut incomplete = false;

    for (&id, info) in &notes {
        if info.is_chunk {
            continue;
        }
        if is_withdrawn_current(&snap.graph, id) {
            withdrawn.insert(id);
        }
        if let Some(bt) = snap.graph.bitemporal.get(&id) {
            if matches!(bt.status, GuidanceStatus::Withdrawn { .. }) {
                withdrawn.insert(id);
            }
        }
    }

    for (&id, info) in &notes {
        if info.is_chunk {
            continue;
        }
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            continue;
        };
        for link in &ctx.edges {
            let Some(target_info) = notes.get(&link.target) else {
                continue;
            };
            if info.time < target_info.time || id == link.target || target_info.is_chunk {
                continue;
            }
            let kind = EdgeKind::classify(&link.kind);
            let needs_exact_pin = kind.is_supersession()
                || matches!(
                    link.kind.as_str(),
                    "withdraws"
                        | "fulfills"
                        | "answers"
                        | "acknowledges"
                        | "cancels"
                        | "reschedules"
                        | "replies"
                        | "resolves"
                        | "reopens"
                        | "supported_by"
                );
            let target_digest = if needs_exact_pin {
                match verify_exact_edge_link(snap, commit, link, &mut checked, &mut incomplete) {
                    Some(d) => d,
                    None => continue,
                }
            } else {
                record_digest(snap, link.target).unwrap_or_default()
            };

            if kind.is_supersession() && !withdrawn.contains(&id) {
                superseded_by.entry(link.target).or_default().push(id);
                supersedes_of.entry(id).or_default().push(link.target);
            }
            if link.kind == "withdraws" && !withdrawn.contains(&id) {
                withdrawn.insert(link.target);
            }
            if kind.is_contradiction() && !withdrawn.contains(&id) {
                disputes
                    .entry(link.target)
                    .or_default()
                    .extend([link.target, id]);
            }
            incoming
                .entry(link.target)
                .or_default()
                .push((id, link.clone(), target_digest));
        }
    }

    // Withdrawn objections no longer keep a target disputed.
    disputes.retain(|id, sides| {
        sides.retain(|side| side == id || !withdrawn.contains(side));
        sides.len() > 1
    });

    let is_actively_disputed = |nid: u32| -> bool {
        disputes.contains_key(&nid)
            && incoming.get(&nid).is_some_and(|ev| {
                ev.iter()
                    .filter(|(child, link, _)| {
                        !withdrawn.contains(child)
                            && !superseded_by.contains_key(child)
                            && (EdgeKind::classify(&link.kind).is_contradiction()
                                || matches!(link.kind.as_str(), "resolves" | "reopens"))
                    })
                    .max_by_key(|(child, _, _)| (notes[child].time, *child))
                    .is_some_and(|(_, link, _)| link.kind != "resolves")
            })
    };

    // Build confirmed, supported, non-disputed, non-withdrawn temporal alias bindings for this project.
    let mut bindings = Vec::new();
    for (&id, info) in &notes {
        if info.is_chunk || withdrawn.contains(&id) || superseded_by.contains_key(&id) {
            continue;
        }
        let (Some(alias), Some(entity)) = (info.field("alias:"), info.field("entity:")) else {
            continue;
        };
        if !info.has("confirmed") {
            continue;
        }
        if ["from:", "until:"].iter().any(|k| {
            info.labels.iter().any(|l| l.starts_with(k)) && info.number(k).is_none()
        }) {
            continue;
        }
        let from = info.number("from:").unwrap_or(info.time);
        let until = info.number("until:");
        if is_actively_disputed(id) {
            continue;
        }
        let ctx = &snap.graph.nodes[&id];
        let support_ids: Vec<u32> = ctx
            .edges
            .iter()
            .filter(|e| {
                e.kind == "supported_by"
                    && incoming.get(&e.target).is_some_and(|evs| {
                        evs.iter().any(|(child, edge, _)| *child == id && edge == *e)
                    })
                    && notes.contains_key(&e.target)
                    && !withdrawn.contains(&e.target)
                    && !superseded_by.contains_key(&e.target)
                    && !is_actively_disputed(e.target)
                    && e.target != id
            })
            .map(|e| e.target)
            .collect();
        if support_ids.is_empty() {
            continue;
        }
        bindings.push(AliasBinding {
            node_id: id,
            alias: alias.to_owned(),
            entity: entity.to_owned(),
            from,
            until,
            support_ids,
        });
    }

    ProjectIndex {
        notes,
        incoming,
        superseded_by,
        supersedes_of,
        withdrawn,
        aliases: AliasDirectory {
            bindings,
            known_entities,
        },
        incomplete,
    }
}

/// Public helper allowing write operations (`ibc reply`, `ibc ack`) to verify that
/// a renamed alias still resolves to the exact same stable entity as the target message.
pub fn resolve_project_aliases(
    snap: &Snapshot,
    commit: &str,
    project: &str,
    as_of: u64,
) -> AliasDirectory {
    let norm_project = project.trim().to_ascii_lowercase();
    build_project_index(snap, commit, &norm_project, as_of, None, None).aliases
}

/// Resolve the intended recipient of `target_id` inside `snap` at `target_id`'s own timestamp.
pub fn intended_recipient_of_node(
    snap: &Snapshot,
    commit: &str,
    project: &str,
    target_id: u32,
    as_of: u64,
) -> Option<IntendedRecipient> {
    let norm_project = project.trim().to_ascii_lowercase();
    let idx = build_project_index(snap, commit, &norm_project, as_of, None, None);
    let note = idx.notes.get(&target_id)?;
    idx.aliases.resolve_message_intended(note)
}

fn find_thread_root(idx: &ProjectIndex, snap: &Snapshot, id: u32) -> (u32, String) {
    if let Some(info) = idx.notes.get(&id) {
        if let Some(explicit) = info.field("thread:") {
            return (id, explicit.to_owned());
        }
    }
    let mut cur = id;
    let mut visited = Set::new();
    visited.insert(cur);
    while let Some(ctx) = snap.graph.nodes.get(&cur) {
        let next = ctx
            .edges
            .iter()
            .find(|e| {
                (matches!(e.kind.as_str(), "replies" | "answers" | "acknowledges")
                    || EdgeKind::classify(&e.kind).is_supersession())
                    && idx.notes.contains_key(&e.target)
                    && !visited.contains(&e.target)
            })
            .map(|e| e.target);
        match next {
            Some(parent) => {
                visited.insert(parent);
                cur = parent;
            }
            None => break,
        }
    }
    let label_thread = idx
        .notes
        .get(&cur)
        .and_then(|n| n.field("thread:"))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("thread:node:{cur}"));
    (cur, label_thread)
}

fn is_response_only_message(snap: &Snapshot, idx: &ProjectIndex, id: u32) -> bool {
    let Some(ctx) = snap.graph.nodes.get(&id) else {
        return false;
    };
    let has_response_edge = ctx.edges.iter().any(|e| {
        matches!(e.kind.as_str(), "replies" | "answers" | "acknowledges")
            && idx.notes.contains_key(&e.target)
    });
    let is_correction = ctx
        .edges
        .iter()
        .any(|e| EdgeKind::classify(&e.kind).is_supersession() && idx.notes.contains_key(&e.target));
    has_response_edge && !is_correction
}

fn collect_supersession_ancestors(idx: &ProjectIndex, id: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut stack: Vec<u32> = idx.supersedes_of.get(&id).cloned().unwrap_or_default();
    let mut seen = Set::new();
    seen.insert(id);
    while let Some(prev) = stack.pop() {
        if seen.insert(prev) {
            out.push(prev);
            if let Some(older) = idx.supersedes_of.get(&prev) {
                stack.extend(older.iter().copied());
            }
        }
    }
    out.sort_unstable();
    out
}

fn collect_current_successors(idx: &ProjectIndex, id: u32) -> Vec<u32> {
    let mut cur_leaves = Vec::new();
    let mut stack: Vec<u32> = idx.superseded_by.get(&id).cloned().unwrap_or_default();
    let mut seen = Set::new();
    seen.insert(id);
    while let Some(next) = stack.pop() {
        if !seen.insert(next) {
            continue;
        }
        if let Some(newer) = idx.superseded_by.get(&next) {
            if !newer.is_empty() {
                stack.extend(newer.iter().copied());
                continue;
            }
        }
        if !idx.withdrawn.contains(&next) {
            cur_leaves.push(next);
        }
    }
    cur_leaves.sort_unstable();
    cur_leaves
}

fn sanitize_payload_for_read(
    snap: &Snapshot,
    commit: &str,
    id: u32,
    include_text: bool,
) -> (Option<String>, bool, Vec<String>) {
    let full = resolve_full_text(snap, commit, id);
    let src = snap
        .records
        .get(&id)
        .and_then(|r| snap.graph.sources.get(&r.source))
        .map(String::as_str);
    let prov = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
    let env = inspect_untrusted_text(&full, None, src, prov);
    let quarantined = env["quarantined"].as_bool().unwrap_or(false);
    let findings: Vec<String> = env["findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !include_text || quarantined {
        (None, quarantined, findings)
    } else {
        (Some(full), false, findings)
    }
}

fn attach_ibc_read_invariants(obj: &mut serde_json::Map<String, Value>) {
    obj.insert("read_only".into(), json!(true));
    obj.insert("mutates_cursor".into(), json!(false));
    obj.insert("mutates_git_store".into(), json!(false));
    obj.insert("acknowledges_messages".into(), json!(false));
    obj.insert("claims_work".into(), json!(false));
    obj.insert("grants_authority".into(), json!(false));
    obj.insert("establishes_ownership".into(), json!(false));
    obj.insert("branch_only_responses_excluded".into(), json!(true));
    obj.insert("recipient_label_is_routing_hint_only".into(), json!(true));
    obj.insert("recipient_label_is_access_control".into(), json!(false));
    obj.insert("offline_pull_sufficient".into(), json!(true));
    obj.insert("requires_gateway_or_service".into(), json!(false));
    obj.insert("store_boundaries".into(), store_boundaries_json());
}

fn collapse_delivered_envelopes(
    commit: &str,
    envelopes: &[IbcDeliveryEnvelope],
    permitted_notes: &Map<u32, NoteInfo>,
    aliases: &AliasDirectory,
    reader_identity: &ResolvedIdentity,
) -> (usize, bool, usize, usize, usize) {
    if envelopes.is_empty() {
        return (0, false, 0, 0, 0);
    }
    let mut seen: Set<(u32, String, Option<String>)> = Set::new();
    let mut duplicates = 0usize;
    let mut rejected_foreign = 0usize;
    let mut ignored_out_of_scope = 0usize;
    let mut accepted_seqs: Vec<(u64, u32)> = Vec::new();
    for env in envelopes {
        if !is_hex_commit(&env.revision, commit.len()) || !is_ancestor(&env.revision, commit) {
            rejected_foreign += 1;
            continue;
        }
        let in_scope = permitted_notes.get(&env.message_node_id).is_some_and(|note| {
            aliases
                .resolve_message_intended(note)
                .is_some_and(|intended| aliases.matches_reader(&intended, reader_identity))
        });
        if !in_scope {
            ignored_out_of_scope += 1;
            continue;
        }
        let key = (
            env.message_node_id,
            env.revision.clone(),
            env.record_sha256.clone(),
        );
        if !seen.insert(key) {
            duplicates += 1;
        } else {
            accepted_seqs.push((env.arrival_seq, env.message_node_id));
        }
    }
    let mut out_of_order = false;
    for w in accepted_seqs.windows(2) {
        if w[1].0 < w[0].0 {
            out_of_order = true;
            break;
        }
    }
    (
        duplicates,
        out_of_order,
        seen.len(),
        rejected_foreign,
        ignored_out_of_scope,
    )
}

/// Strictly read-only IBC inbox query (#169).
///
/// Discovers addressed messages, replies, exact-revision acknowledgments, stale acks/replies,
/// and `#168` dependent correction advisories for a recipient + authorized project since a
/// checkpoint or per-reader local cursor — WITHOUT mutating Git, acknowledging messages,
/// claiming work, or touching any reader's cursor.
pub fn ibc_inbox(
    req: &IbcInboxRequest,
    tip: &str,
    snapshot_source: &str,
    store_binding_hash: Option<String>,
) -> Result<Value> {
    // 1. Fail-closed host revocation BEFORE dereferencing any Git object, alias, or cursor!
    if req.host_authority_revoked {
        return Ok(json!({
            "schema_version": IBC_SCHEMA_VERSION,
            "status": "denied_recipient_revoked",
            "access_denied": true,
            "items": [],
            "outstanding": [],
            "dependency_advisories": [],
            "non_propagating_citations": [],
            "superseded_or_withdrawn": [],
            "identity": { "status": "denied", "entity": Value::Null, "candidates": [] },
            "read_only": true,
            "mutates_cursor": false,
            "mutates_git_store": false,
            "acknowledges_messages": false,
            "claims_work": false,
            "grants_authority": false,
            "establishes_ownership": false,
            "recipient_label_is_routing_hint_only": true,
            "recipient_label_is_access_control": false,
            "offline_pull_sufficient": true,
            "requires_gateway_or_service": false,
            "store_boundaries": store_boundaries_json()
        }));
    }

    // 2. Enforce authorized store & project boundaries BEFORE loading snapshot or aliases!
    let project = enforce_ibc_access_boundaries(
        &req.project,
        req.max_sensitivity,
        req.expected_store_id.as_deref(),
        req.authorized_projects.as_deref(),
        store_binding_hash.as_deref(),
    )?;
    if req.recipient.trim().is_empty() && req.recipient_ref.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err("INVALID_IBC_SCOPE: recipient or recipient_ref is required".into());
    }

    let tip_oid = revision(tip)?;
    let commit = match &req.revision {
        None => tip_oid.clone(),
        Some(pin) => {
            if !is_hex_commit(pin, tip_oid.len()) || !is_ancestor(pin, &tip_oid) {
                return Err(
                    "REVISION_OUTSIDE_ACCEPTED_HISTORY: requested revision is not on accepted main lineage"
                        .into(),
                );
            }
            pin.clone()
        }
    };

    // 3. Optional read-only local cursor lookup (NEVER mutates disk!).
    let reader_cursor = match req.reader_id.as_deref() {
        Some(rid) => {
            let clean = validate_reader_id(rid)?;
            load_cursor_readonly(&clean, &project)?
        }
        None => None,
    };

    let snap = Snapshot::load(&commit)?;
    let as_of = req.as_of.unwrap_or_else(|| {
        let max_note_t = snap
            .graph
            .times
            .values()
            .filter_map(|s| parse_timestamp_str(s))
            .max()
            .unwrap_or(0);
        now_unix().max(max_note_t)
    });

    let idx = build_project_index(
        &snap,
        &commit,
        &project,
        as_of,
        req.role.as_deref(),
        req.max_sensitivity,
    );

    let reader_identity = idx.aliases.resolve_reader_identity(
        &req.recipient,
        req.recipient_ref.as_deref(),
        as_of,
    );
    let alias_candidates = idx.aliases.candidates_json(&req.recipient, as_of);

    let (identity_status, resolved_entity_json) = match &reader_identity {
        ResolvedIdentity::Ambiguous(_) => ("ambiguous", Value::Null),
        ResolvedIdentity::Entity(e) => ("confirmed", json!(e)),
        ResolvedIdentity::LiteralHandle(_) => ("literal_handle", Value::Null),
    };

    let (
        dup_collapsed,
        ooo_reordered,
        unique_envelopes,
        foreign_envelopes_rejected,
        out_of_scope_envelopes_ignored,
    ) = collapse_delivered_envelopes(
        &commit,
        &req.delivered_events,
        &idx.notes,
        &idx.aliases,
        &reader_identity,
    );

    // If recipient alias is ambiguous at `as_of`, FAIL CLOSED with 0 surfaced items!
    if matches!(reader_identity, ResolvedIdentity::Ambiguous(_)) {
        let mut resp = json!({
            "schema_version": IBC_SCHEMA_VERSION,
            "status": "abstained_ambiguous_recipient",
            "revision": commit,
            "snapshot": snapshot_source,
            "store": store_binding_hash,
            "project": project,
            "as_of": as_of,
            "items": [],
            "outstanding": [],
            "dependency_advisories": [],
            "non_propagating_citations": [],
            "superseded_or_withdrawn": [],
            "identity": {
                "status": "ambiguous",
                "queried_recipient": req.recipient,
                "entity": Value::Null,
                "candidates": alias_candidates
            },
            "cursor": reader_cursor,
            "checkpoint": "none",
            "delivery_envelopes": {
                "duplicate_deliveries_collapsed": dup_collapsed,
                "out_of_order_reordered": ooo_reordered,
                "unique_accepted_envelopes": unique_envelopes,
                "foreign_envelopes_rejected": foreign_envelopes_rejected,
                "out_of_scope_envelopes_ignored": out_of_scope_envelopes_ignored
            }
        });
        attach_ibc_read_invariants(resp.as_object_mut().unwrap());
        return Ok(resp);
    }

    // Bind cursor validation to store, reader scope, query semantics, and accepted history (#308 Contract 3).
    let current_scope_digest = compute_reader_scope_digest(
        req.reader_id.as_deref(),
        &project,
        &req.recipient,
        req.recipient_ref.as_deref(),
        req.role.as_deref(),
        req.max_sensitivity,
        req.authorized_projects.as_deref(),
    );
    let current_query_digest = compute_query_semantics_digest(
        req.include_superseded,
        req.include_withdrawn,
        req.include_advisories,
        req.outstanding_only,
        Some(as_of),
    );
    let cursor_mismatch_reason: Option<&'static str> = if req.since.is_none() {
        reader_cursor.as_ref().and_then(|c| {
            if let (Some(cs), Some(cur_s)) =
                (c.store_binding_hash.as_deref(), store_binding_hash.as_deref())
            {
                if cs != cur_s {
                    return Some("store_binding_changed");
                }
            }
            if let Some(ref csd) = c.reader_scope_digest {
                if csd != &current_scope_digest {
                    return Some("reader_scope_changed");
                }
            }
            if let Some(ref cqd) = c.query_semantics_digest {
                if cqd != &current_query_digest {
                    return Some("query_semantics_changed");
                }
            }
            None
        })
    } else {
        None
    };

    // Effective checkpoint: explicit `since` takes precedence; otherwise read-only local cursor.
    // Never suppress changes using a cursor from a different store, narrower scope, or incomplete page!
    let effective_since = req.since.clone().or_else(|| {
        reader_cursor.as_ref().and_then(|c| {
            if cursor_mismatch_reason.is_some() {
                None
            } else {
                c.completed_revision
                    .clone()
                    .or_else(|| Some(c.last_read_revision.clone()))
            }
        })
    });
    let checkpoint_source = if req.since.is_some() {
        "explicit_since"
    } else if reader_cursor.is_some() {
        "reader_local_cursor"
    } else {
        "none"
    };

    let prior_as_of_for_diff = if req.since.is_none() {
        reader_cursor
            .as_ref()
            .and_then(|c| c.prior_as_of)
            .unwrap_or(as_of)
    } else {
        as_of
    };

    let mut history_discontinuity = json!({
        "detected": false,
        "previous_revision": effective_since,
        "merge_base": Value::Null,
        "relation": "none",
    });

    let (checkpoint_status, prior_snap_opt, prior_idx_opt) = if cursor_mismatch_reason.is_some() {
        ("scope_or_query_changed", None, None)
    } else {
        match effective_since.as_deref() {
            None => ("none", None, None),
            Some(since) => {
                if is_hex_commit(since, commit.len()) && is_ancestor(since, &commit) {
                    history_discontinuity = json!({
                        "detected": false,
                        "previous_revision": since,
                        "merge_base": since,
                        "relation": "ancestor",
                    });
                    match Snapshot::load(since) {
                        Ok(ps) => {
                            let pidx = build_project_index(
                                &ps,
                                since,
                                &project,
                                prior_as_of_for_diff,
                                req.role.as_deref(),
                                req.max_sensitivity,
                            );
                            ("accepted", Some(ps), Some(pidx))
                        }
                        Err(_) => ("rebuilt", None, None),
                    }
                } else {
                    let mb = git(&["merge-base", since, &commit], &[])
                        .ok()
                        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                        .filter(|s| !s.is_empty());
                    history_discontinuity = json!({
                        "detected": true,
                        "previous_revision": since,
                        "merge_base": mb,
                        "relation": "discontinuous_or_rewritten",
                    });
                    ("rebuilt", None, None)
                }
            }
        }
    };

    // Build per-item delivered envelope map (orthogonal `delivered` state, #308 Contract 3).
    // Ignore stale cached envelopes whose target node is no longer permitted under current scope!
    let delivered_node_ids: Set<u32> = req
        .delivered_events
        .iter()
        .filter(|env| {
            is_hex_commit(&env.revision, commit.len())
                && is_ancestor(&env.revision, &commit)
                && idx.notes.get(&env.message_node_id).is_some_and(|note| {
                    idx.aliases
                        .resolve_message_intended(note)
                        .is_some_and(|intended| {
                            idx.aliases.matches_reader(&intended, &reader_identity)
                        })
                })
        })
        .map(|env| env.message_node_id)
        .collect();

    let include_text = req.include_text.unwrap_or(true);
    let mut rows: Map<u32, Value> = Map::new();
    let mut superseded_or_withdrawn: Vec<u32> = Vec::new();

    for (&id, note) in &idx.notes {
        if note.is_chunk {
            continue;
        }
        // Only surface directed messages matching this reader's resolved identity.
        let Some(intended) = idx.aliases.resolve_message_intended(note) else {
            continue;
        };
        if !idx.aliases.matches_reader(&intended, &reader_identity) {
            continue;
        }
        // Replies and acks are surfaced attached to their parent/thread rather than duplicating as root items.
        if is_response_only_message(&snap, &idx, id) {
            continue;
        }

        let is_superseded = idx.superseded_by.contains_key(&id);
        let is_withdrawn = idx.withdrawn.contains(&id);

        if let Some(ref pidx) = prior_idx_opt {
            if pidx.notes.contains_key(&id)
                && ((is_superseded && !pidx.superseded_by.contains_key(&id))
                    || (is_withdrawn && !pidx.withdrawn.contains(&id)))
            {
                superseded_or_withdrawn.push(id);
            }
        }

        if is_superseded && !req.include_superseded {
            continue;
        }
        if is_withdrawn && !req.include_withdrawn {
            continue;
        }

        let digest = record_digest(&snap, id)?;
        let (thread_root_id, thread_id) = find_thread_root(&idx, &snap, id);
        let prior_ancestors = collect_supersession_ancestors(&idx, id);
        let current_successors = collect_current_successors(&idx, id);

        // Collect live exact-revision acknowledgments and replies on THIS node.
        let mut live_acks = Vec::new();
        let mut live_replies = Vec::new();
        let mut answered_exact = false;
        let mut acknowledged_exact = false;

        let mut events: Vec<(u32, Edge, String)> = idx
            .incoming
            .get(&id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|(child, _, _)| {
                !idx.withdrawn.contains(child) && !idx.superseded_by.contains_key(child)
            })
            .collect();
        events.sort_by_key(|(child, _, _)| (idx.notes[child].time, *child));

        for (child, edge, target_sha) in &events {
            let child_src = snap
                .records
                .get(child)
                .and_then(|r| snap.graph.sources.get(&r.source))
                .cloned();
            let child_time = idx.notes[child].time;
            let (child_text, child_quarantined, child_findings) =
                sanitize_payload_for_read(&snap, &commit, *child, include_text);
            match edge.kind.as_str() {
                "acknowledges" => {
                    acknowledged_exact = true;
                    live_acks.push(json!({
                        "ack_node_id": child,
                        "asserted_source": child_src,
                        "asserted_source_proves_writer": false,
                        "time": child_time,
                        "target_node_id": id,
                        "target_revision": edge.source_revision,
                        "target_record_sha256": target_sha,
                        "exact_revision_match": target_sha == &digest,
                        "means_receipt_only": true,
                        "implies_agreement": false,
                        "implies_action": false,
                        "grants_authority": false,
                        "establishes_ownership": false,
                        "untrusted_data": true,
                        "quarantined": child_quarantined,
                        "injection_findings": child_findings,
                        "text": child_text
                    }));
                }
                "answers" | "replies" => {
                    if edge.kind == "answers" {
                        answered_exact = true;
                    }
                    live_replies.push(json!({
                        "node_id": child,
                        "kind": edge.kind,
                        "asserted_source": child_src,
                        "asserted_source_proves_writer": false,
                        "time": child_time,
                        "reply_to_node_id": id,
                        "reply_to_revision": edge.source_revision,
                        "reply_to_record_sha256": target_sha,
                        "stale_target": is_superseded,
                        "settles_current_revision": !is_superseded && edge.kind == "answers",
                        "grants_authority": false,
                        "establishes_ownership": false,
                        "untrusted_data": true,
                        "executes_instructions": false,
                        "quarantined": child_quarantined,
                        "injection_findings": child_findings,
                        "text": child_text
                    }));
                }
                _ => {}
            }
        }

        // Collect stale acknowledgments and stale replies tied to superseded ancestors in this thread!
        let mut stale_acks = Vec::new();
        let mut stale_replies = Vec::new();
        for anc_id in &prior_ancestors {
            let mut anc_events: Vec<(u32, Edge, String)> = idx
                .incoming
                .get(anc_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|(child, _, _)| {
                    !idx.withdrawn.contains(child) && !idx.superseded_by.contains_key(child)
                })
                .collect();
            anc_events.sort_by_key(|(child, _, _)| (idx.notes[child].time, *child));
            for (child, edge, target_sha) in anc_events {
                let child_src = snap
                    .records
                    .get(&child)
                    .and_then(|r| snap.graph.sources.get(&r.source))
                    .cloned();
                let child_time = idx.notes[&child].time;
                let (child_text, child_quarantined, child_findings) =
                    sanitize_payload_for_read(&snap, &commit, child, include_text);
                match edge.kind.as_str() {
                    "acknowledges" => {
                        stale_acks.push(json!({
                            "ack_node_id": child,
                            "asserted_source": child_src,
                            "time": child_time,
                            "acknowledged_node_id": anc_id,
                            "acknowledged_revision": edge.source_revision,
                            "acknowledged_record_sha256": target_sha,
                            "current_node_id": id,
                            "settles_current_revision": false,
                            "reason": "acknowledged_prior_superseded_revision",
                            "means_receipt_only": true,
                            "grants_authority": false
                        }));
                    }
                    "answers" | "replies" => {
                        stale_replies.push(json!({
                            "node_id": child,
                            "kind": edge.kind,
                            "asserted_source": child_src,
                            "asserted_source_proves_writer": false,
                            "time": child_time,
                            "reply_to_node_id": anc_id,
                            "reply_to_revision": edge.source_revision,
                            "reply_to_record_sha256": target_sha,
                            "current_revision_node_id": id,
                            "stale_target": true,
                            "settles_current_revision": false,
                            "grants_authority": false,
                            "establishes_ownership": false,
                            "untrusted_data": true,
                            "executes_instructions": false,
                            "quarantined": child_quarantined,
                            "injection_findings": child_findings,
                            "text": child_text
                        }));
                    }
                    _ => {}
                }
            }
        }

        // Local per-reader read cursor check (strictly read-only; NEVER implies acknowledgment!).
        let read_by_reader = reader_cursor.as_ref().is_some_and(|c| {
            let id_key = id.to_string();
            c.read_record_digests
                .get(&id_key)
                .is_some_and(|d| d == &digest)
                || (c.read_record_digests.is_empty() && c.read_node_ids.contains(&id))
        });

        let ack_requested = note.has("ack-requested");
        let reply_requested = note.has("reply-requested");
        let awaiting_ack = !is_withdrawn && !is_superseded && ack_requested && !acknowledged_exact;
        let awaiting_reply = !is_withdrawn && !is_superseded && reply_requested && !answered_exact;
        let outstanding = awaiting_ack || awaiting_reply;

        if req.outstanding_only && !outstanding {
            continue;
        }

        let delivered_to_reader = delivered_node_ids.contains(&id);
        let applied_receipt = reader_cursor
            .as_ref()
            .and_then(|c| c.applied_receipts.get(&id.to_string()).cloned());
        let applied_by_reader = applied_receipt.is_some();

        let delivery_state = if is_withdrawn {
            "withdrawn"
        } else if applied_by_reader {
            "applied"
        } else if answered_exact {
            "answered"
        } else if acknowledged_exact {
            "acknowledged"
        } else if read_by_reader {
            "read"
        } else {
            "unread"
        };

        let change_since_checkpoint = match (&prior_snap_opt, &prior_idx_opt) {
            (Some(ps), Some(pidx)) => {
                if !pidx.notes.contains_key(&id) {
                    "added"
                } else if idx.incoming.get(&id).is_some_and(|evs| {
                    evs.iter()
                        .any(|(child, _, _)| !pidx.notes.contains_key(child))
                }) || record_digest(ps, id).ok().as_deref() != Some(digest.as_str())
                {
                    "updated"
                } else {
                    "unchanged"
                }
            }
            _ => "unfiltered",
        };

        // When a valid `since` checkpoint was given, include added/updated items AND any
        // outstanding items so nothing awaiting action is silently dropped on retry.
        if checkpoint_status == "accepted"
            && change_since_checkpoint == "unchanged"
            && !outstanding
        {
            continue;
        }

        let (text_opt, quarantined, injection_findings) =
            sanitize_payload_for_read(&snap, &commit, id, include_text && !is_withdrawn);

        let asserted_source = snap
            .records
            .get(&id)
            .and_then(|r| snap.graph.sources.get(&r.source))
            .cloned();
        let evidence =
            build_inclusion_evidence(&snap, &commit, id, store_binding_hash.clone()).ok();

        let proposed_claim = note.has_claim_proposal();
        let awaiting_revision = if outstanding {
            json!({
                "node_id": id,
                "revision": commit,
                "record_sha256": digest
            })
        } else {
            Value::Null
        };

        let mut all_thread_replies = stale_replies;
        all_thread_replies.extend(live_replies);

        let mut item = json!({
            "node_id": id,
            "thread_id": thread_id,
            "thread_root_node_id": thread_root_id,
            "record_class": "directed_message",
            "delivery_class": "addressed",
            "durable_knowledge": false,
            "mutates_owner_preferences": false,
            "grants_authority": false,
            "establishes_ownership": false,
            "ownership_authority": "external_governing_system",
            "proposed_claim_non_authoritative": proposed_claim,
            "recipient_label_is_routing_hint_only": true,
            "recipient_label_is_access_control": false,
            "receipt_lifecycle": {
                "delivered": delivered_to_reader,
                "read": read_by_reader,
                "acknowledged": acknowledged_exact,
                "answered": answered_exact,
                "applied": applied_by_reader,
                "applied_receipt_ref": applied_receipt,
                "explicit_ack_only_changes_receipt": true,
                "receipt_grants_authority": false
            },
            "recipient": note.field("to:"),
            "recipient_ref": match &intended {
                IntendedRecipient::Entity(e) => json!(e),
                _ => Value::Null,
            },
            "time": note.time,
            "asserted_source": asserted_source,
            "asserted_source_proves_writer": false,
            "writer_verified": false,
            "record_sha256": digest,
            "exact_revision": {
                "commit": commit,
                "node_id": id,
                "record_sha256": digest
            }
        });
        let obj = item.as_object_mut().unwrap();
        obj.insert("delivery_state".into(), json!(delivery_state));
        obj.insert("read_by_reader".into(), json!(read_by_reader));
        obj.insert("acknowledged_exact_revision".into(), json!(acknowledged_exact));
        obj.insert("answered_exact_revision".into(), json!(answered_exact));
        obj.insert("withdrawn".into(), json!(is_withdrawn));
        obj.insert("superseded".into(), json!(is_superseded));
        obj.insert("supersedes".into(), json!(prior_ancestors));
        obj.insert("superseded_by".into(), json!(current_successors));
        obj.insert("ack_requested".into(), json!(ack_requested));
        obj.insert("reply_requested".into(), json!(reply_requested));
        obj.insert("awaiting_ack".into(), json!(awaiting_ack));
        obj.insert("awaiting_reply".into(), json!(awaiting_reply));
        obj.insert("outstanding".into(), json!(outstanding));
        obj.insert("awaiting_revision".into(), awaiting_revision);
        obj.insert("acknowledgments".into(), json!(live_acks));
        obj.insert("stale_acknowledgments".into(), json!(stale_acks));
        obj.insert("replies".into(), json!(all_thread_replies));
        obj.insert("change".into(), json!(change_since_checkpoint));
        obj.insert("untrusted_data".into(), json!(true));
        obj.insert("executes_instructions".into(), json!(false));
        obj.insert("quarantined".into(), json!(quarantined));
        obj.insert("quarantined_text_suppressed".into(), json!(quarantined));
        obj.insert("injection_findings".into(), json!(injection_findings));
        obj.insert("text".into(), json!(text_opt));
        obj.insert("evidence".into(), json!(evidence));
        rows.insert(id, item);
    }

    // Surface bounded #168 dependency-change advisories within the SAME authorized project & reader scope!
    let mut dependency_advisories = Vec::new();
    let mut non_propagating_citations = Vec::new();
    if req.include_advisories {
        for (&id, note) in &idx.notes {
            if note.is_chunk || idx.withdrawn.contains(&id) || idx.superseded_by.contains_key(&id) {
                continue;
            }
            // Only inspect notes visible to this reader (either durable knowledge in this authorized
            // project without `to:`, or directed to this exact reader).
            if let Some(intended) = idx.aliases.resolve_message_intended(note) {
                if !idx.aliases.matches_reader(&intended, &reader_identity) {
                    continue;
                }
            }
            let ctx = &snap.graph.nodes[&id];
            let mut changed_deps = Vec::new();
            let mut changed_cites = Vec::new();
            for e in &ctx.edges {
                if !idx.notes.contains_key(&e.target) {
                    continue;
                }
                let target_changed =
                    idx.superseded_by.contains_key(&e.target) || idx.withdrawn.contains(&e.target);
                if !target_changed {
                    continue;
                }
                let kind = EdgeKind::classify(&e.kind);
                if kind.propagates_dependency() {
                    changed_deps.push(json!({
                        "upstream_node_id": e.target,
                        "edge_kind": e.kind,
                        "superseded_by": collect_current_successors(&idx, e.target),
                        "withdrawn": idx.withdrawn.contains(&e.target)
                    }));
                } else if kind == EdgeKind::InformedBy {
                    changed_cites.push(json!({
                        "citing_node_id": id,
                        "cited_node_id": e.target,
                        "edge_kind": e.kind,
                        "delivery_class": "advisory_citation"
                    }));
                }
            }
            if !changed_deps.is_empty() {
                dependency_advisories.push(json!({
                    "dependent_node_id": id,
                    "record_class": if note.field("to:").is_some() { "directed_message" } else { "durable_knowledge" },
                    "delivery_class": "explicit_dependency",
                    "changed_upstreams": changed_deps,
                    "auto_invalidates_dependent": false,
                    "grants_authority": false,
                    "establishes_ownership": false
                }));
            }
            non_propagating_citations.extend(changed_cites);
        }
    }

    let limit = req.limit.unwrap_or(20).clamp(1, 100);
    let mut page = rows
        .into_iter()
        .filter(|(id, _)| *id > req.after.unwrap_or_default());
    let items: Vec<Value> = page.by_ref().take(limit).map(|(_, v)| v).collect();
    let more = page.next().is_some();
    let outstanding: Vec<Value> = items
        .iter()
        .filter(|v| v["outstanding"] == true)
        .map(|v| {
            json!({
                "node_id": v["node_id"],
                "thread_id": v["thread_id"],
                "awaiting_ack": v["awaiting_ack"],
                "awaiting_reply": v["awaiting_reply"],
                "awaiting_revision": v["awaiting_revision"]
            })
        })
        .collect();

    let next_after_id = if more {
        items.last().and_then(|v| v["node_id"].as_u64()).map(|n| n as u32)
    } else {
        None
    };
    let next_page_cursor = next_after_id.map(|after_id| {
        let payload = json!({
            "schema": "memoria.ibc.page-cursor.v1",
            "store": store_binding_hash,
            "pinned_revision": commit,
            "reader_scope_digest": current_scope_digest,
            "query_semantics_digest": current_query_digest,
            "after_node_id": after_id,
        });
        let sig = sha256_hex(payload.to_string().as_bytes());
        json!({
            "pinned_revision": commit,
            "after_node_id": after_id,
            "store": store_binding_hash,
            "reader_scope_digest": current_scope_digest,
            "query_semantics_digest": current_query_digest,
            "cursor_digest": sig,
        })
    });

    let mut resp = json!({
        "schema_version": IBC_SCHEMA_VERSION,
        "status": if idx.incomplete { "partial" } else { "ok" },
        "revision": commit,
        "snapshot": snapshot_source,
        "store": store_binding_hash,
        "project": project,
        "as_of": as_of,
        "identity": {
            "status": identity_status,
            "queried_recipient": req.recipient,
            "entity": resolved_entity_json,
            "candidates": alias_candidates
        },
        "checkpoint": checkpoint_status,
        "checkpoint_source": checkpoint_source,
        "effective_since": effective_since,
        "cursor_rebound": cursor_mismatch_reason.is_some(),
        "cursor_mismatch_reason": cursor_mismatch_reason,
        "reader_scope_digest": current_scope_digest,
        "query_semantics_digest": current_query_digest,
        "history_discontinuity": history_discontinuity,
        "cursor": reader_cursor,
        "items": items,
        "outstanding": outstanding,
        "superseded_or_withdrawn": superseded_or_withdrawn,
        "dependency_advisories": dependency_advisories.into_iter().take(limit).collect::<Vec<_>>(),
        "non_propagating_citations": non_propagating_citations.into_iter().take(limit).collect::<Vec<_>>(),
        "delivery_envelopes": {
            "duplicate_deliveries_collapsed": dup_collapsed,
            "out_of_order_reordered": ooo_reordered,
            "unique_accepted_envelopes": unique_envelopes,
            "foreign_envelopes_rejected": foreign_envelopes_rejected,
            "out_of_scope_envelopes_ignored": out_of_scope_envelopes_ignored
        },
        "truncated": more,
        "next_after": next_after_id,
        "next_page_cursor": next_page_cursor
    });
    attach_ibc_read_invariants(resp.as_object_mut().unwrap());
    Ok(resp)
}

/// Strictly read-only full thread inspection (#169).
pub fn ibc_thread(
    req: &IbcThreadRequest,
    tip: &str,
    snapshot_source: &str,
    store_binding_hash: Option<String>,
) -> Result<Value> {
    if req.host_authority_revoked {
        return Ok(json!({
            "schema_version": IBC_SCHEMA_VERSION,
            "status": "denied_recipient_revoked",
            "access_denied": true,
            "thread_id": Value::Null,
            "revisions": [],
            "replies": [],
            "acknowledgments": [],
            "stale_acknowledgments": [],
            "read_only": true,
            "mutates_git_store": false,
            "grants_authority": false,
            "establishes_ownership": false,
            "store_boundaries": store_boundaries_json()
        }));
    }

    let project = enforce_ibc_access_boundaries(
        &req.project,
        req.max_sensitivity,
        req.expected_store_id.as_deref(),
        req.authorized_projects.as_deref(),
        store_binding_hash.as_deref(),
    )?;

    if req.node_id.is_none()
        && req
            .thread_id
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err("INVALID_IBC_SCOPE: ibc thread requires either node_id or thread_id".into());
    }

    let tip_oid = revision(tip)?;
    let commit = match &req.revision {
        None => tip_oid.clone(),
        Some(pin) => {
            if !is_hex_commit(pin, tip_oid.len()) || !is_ancestor(pin, &tip_oid) {
                return Err(
                    "REVISION_OUTSIDE_ACCEPTED_HISTORY: requested revision is not on accepted main lineage"
                        .into(),
                );
            }
            pin.clone()
        }
    };

    let snap = Snapshot::load(&commit)?;
    let as_of = req.as_of.unwrap_or_else(|| {
        let max_note_t = snap
            .graph
            .times
            .values()
            .filter_map(|s| parse_timestamp_str(s))
            .max()
            .unwrap_or(0);
        now_unix().max(max_note_t)
    });

    let idx = build_project_index(&snap, &commit, &project, as_of, None, req.max_sensitivity);
    let reader_identity = req
        .recipient
        .as_deref()
        .or(req.recipient_ref.as_deref())
        .map(|r| {
            idx.aliases
                .resolve_reader_identity(r, req.recipient_ref.as_deref(), as_of)
        });
    if matches!(reader_identity, Some(ResolvedIdentity::Ambiguous(_))) {
        return Ok(json!({
            "schema_version": IBC_SCHEMA_VERSION,
            "status": "abstained_ambiguous_recipient",
            "revision": commit,
            "snapshot": snapshot_source,
            "revisions": [],
            "replies": [],
            "acknowledgments": [],
            "stale_acknowledgments": [],
            "read_only": true,
            "grants_authority": false,
            "establishes_ownership": false,
            "store_boundaries": store_boundaries_json()
        }));
    }

    let target_thread_id = if let Some(nid) = req.node_id {
        let root = logical_assertion_root(&snap.graph, nid);
        if !idx.notes.contains_key(&root) {
            return Ok(json!({
                "schema_version": IBC_SCHEMA_VERSION,
                "status": "not_found_in_scope",
                "revision": commit,
                "snapshot": snapshot_source,
                "revisions": [],
                "replies": [],
                "acknowledgments": [],
                "stale_acknowledgments": [],
                "read_only": true,
                "grants_authority": false,
                "establishes_ownership": false,
                "store_boundaries": store_boundaries_json()
            }));
        }
        find_thread_root(&idx, &snap, root).1
    } else {
        req.thread_id.as_deref().unwrap().trim().to_owned()
    };

    let include_text = req.include_text.unwrap_or(true);
    let mut member_ids = Vec::new();
    for (&id, note) in &idx.notes {
        if note.is_chunk {
            continue;
        }
        let (_, tid) = find_thread_root(&idx, &snap, id);
        if tid != target_thread_id {
            continue;
        }
        if let Some(ref r_id) = reader_identity {
            let Some(intended) = idx.aliases.resolve_message_intended(note) else {
                continue;
            };
            if !idx.aliases.matches_reader(&intended, r_id) {
                continue;
            }
        }
        member_ids.push(id);
    }
    member_ids.sort_by_key(|id| (idx.notes[id].time, *id));

    if member_ids.is_empty() {
        return Ok(json!({
            "schema_version": IBC_SCHEMA_VERSION,
            "status": "not_found_in_scope",
            "revision": commit,
            "snapshot": snapshot_source,
            "thread_id": target_thread_id,
            "revisions": [],
            "replies": [],
            "acknowledgments": [],
            "stale_acknowledgments": [],
            "read_only": true,
            "grants_authority": false,
            "establishes_ownership": false,
            "store_boundaries": store_boundaries_json()
        }));
    }

    let reader_cursor = match req.reader_id.as_deref() {
        Some(rid) => {
            let clean = validate_reader_id(rid)?;
            load_cursor_readonly(&clean, &project)?
        }
        None => None,
    };

    let mut message_revisions = Vec::new();
    let mut replies = Vec::new();
    let mut acknowledgments = Vec::new();
    let mut stale_acknowledgments = Vec::new();

    for &id in &member_ids {
        let note = &idx.notes[&id];
        let digest = record_digest(&snap, id)?;
        let is_superseded = idx.superseded_by.contains_key(&id);
        let is_withdrawn = idx.withdrawn.contains(&id);
        let ctx = &snap.graph.nodes[&id];
        let src = snap
            .records
            .get(&id)
            .and_then(|r| snap.graph.sources.get(&r.source))
            .cloned();
        let (text_opt, quarantined, injection_findings) =
            sanitize_payload_for_read(&snap, &commit, id, include_text && !is_withdrawn);
        let evidence =
            build_inclusion_evidence(&snap, &commit, id, store_binding_hash.clone()).ok();

        let ack_edge = ctx.edges.iter().find(|e| e.kind == "acknowledges");
        let reply_edge = ctx
            .edges
            .iter()
            .find(|e| matches!(e.kind.as_str(), "replies" | "answers"));
        let is_correction = ctx
            .edges
            .iter()
            .any(|e| EdgeKind::classify(&e.kind).is_supersession());

        if let Some(ae) = ack_edge {
            if !is_correction {
                let target_superseded = idx.superseded_by.contains_key(&ae.target);
                let target_digest = record_digest(&snap, ae.target).unwrap_or_default();
                let entry = json!({
                    "ack_node_id": id,
                    "asserted_source": src,
                    "asserted_source_proves_writer": false,
                    "time": note.time,
                    "target_node_id": ae.target,
                    "target_revision": ae.source_revision,
                    "target_record_sha256": target_digest,
                    "stale_acknowledgment": target_superseded,
                    "settles_current_revision": !target_superseded && !is_withdrawn,
                    "means_receipt_only": true,
                    "grants_authority": false,
                    "establishes_ownership": false,
                    "untrusted_data": true,
                    "quarantined": quarantined,
                    "text": text_opt,
                    "evidence": evidence
                });
                if target_superseded {
                    stale_acknowledgments.push(entry);
                } else {
                    acknowledgments.push(entry);
                }
                if reply_edge.is_none() {
                    continue;
                }
            }
        }

        if let Some(re) = reply_edge {
            if !is_correction {
                let target_superseded = idx.superseded_by.contains_key(&re.target);
                let target_digest = record_digest(&snap, re.target).unwrap_or_default();
                replies.push(json!({
                    "node_id": id,
                    "kind": re.kind,
                    "asserted_source": src,
                    "asserted_source_proves_writer": false,
                    "time": note.time,
                    "reply_to_node_id": re.target,
                    "reply_to_revision": re.source_revision,
                    "reply_to_record_sha256": target_digest,
                    "stale_target": target_superseded,
                    "current_revision_node_ids": collect_current_successors(&idx, re.target),
                    "settles_current_revision": !target_superseded && !is_withdrawn && re.kind == "answers",
                    "grants_authority": false,
                    "establishes_ownership": false,
                    "proposed_claim_non_authoritative": note.has_claim_proposal(),
                    "untrusted_data": true,
                    "executes_instructions": false,
                    "quarantined": quarantined,
                    "injection_findings": injection_findings,
                    "text": text_opt,
                    "evidence": evidence
                }));
                continue;
            }
        }

        let read_by_reader = reader_cursor.as_ref().is_some_and(|c| {
            c.read_record_digests
                .get(&id.to_string())
                .is_some_and(|d| d == &digest)
                || (c.read_record_digests.is_empty() && c.read_node_ids.contains(&id))
        });

        message_revisions.push(json!({
            "node_id": id,
            "time": note.time,
            "asserted_source": src,
            "asserted_source_proves_writer": false,
            "record_sha256": digest,
            "current": !is_superseded && !is_withdrawn,
            "superseded": is_superseded,
            "withdrawn": is_withdrawn,
            "supersedes": collect_supersession_ancestors(&idx, id),
            "superseded_by": collect_current_successors(&idx, id),
            "read_by_reader": read_by_reader,
            "proposed_claim_non_authoritative": note.has_claim_proposal(),
            "grants_authority": false,
            "establishes_ownership": false,
            "durable_knowledge": false,
            "record_class": "directed_message",
            "untrusted_data": true,
            "executes_instructions": false,
            "quarantined": quarantined,
            "injection_findings": injection_findings,
            "text": text_opt,
            "evidence": evidence
        }));
    }

    let current_node_ids: Vec<Value> = message_revisions
        .iter()
        .filter(|r| r["current"] == true)
        .map(|r| r["node_id"].clone())
        .collect();

    Ok(json!({
        "schema_version": IBC_SCHEMA_VERSION,
        "status": if idx.incomplete { "partial" } else { "ok" },
        "revision": commit,
        "snapshot": snapshot_source,
        "store": store_binding_hash,
        "project": project,
        "thread_id": target_thread_id,
        "current_revision_node_ids": current_node_ids,
        "revisions": message_revisions,
        "replies": replies,
        "acknowledgments": acknowledgments,
        "stale_acknowledgments": stale_acknowledgments,
        "read_only": true,
        "mutates_cursor": false,
        "mutates_git_store": false,
        "acknowledges_messages": false,
        "claims_work": false,
        "grants_authority": false,
        "establishes_ownership": false,
        "branch_only_responses_excluded": true,
        "recipient_label_is_routing_hint_only": true,
        "recipient_label_is_access_control": false,
        "offline_pull_sufficient": true,
        "requires_gateway_or_service": false,
        "store_boundaries": store_boundaries_json()
    }))
}

/// Strictly read-only inspection of one reader's local cursor (#169).
pub fn ibc_cursor_get(
    req: &IbcCursorGetRequest,
    store_binding_hash: Option<String>,
) -> Result<Value> {
    let reader_id = validate_reader_id(&req.reader_id)?;
    let ctx = read_local_store_binding_context(store_binding_hash.clone());
    if let Some(exp) = req.expected_store_id.as_deref() {
        if !store_binding_matches(
            exp,
            ctx.configured_store_binding_hash.as_deref(),
            ctx.configured_store_id_raw.as_deref(),
        ) {
            return Err(
                "WRONG_STORE_ID: expected_store_id does not match authorized store binding".into(),
            );
        }
    }
    let project = req
        .project
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "INVALID_IBC_SCOPE: project is required to inspect a reader cursor".to_string())?;
    let cursor = load_cursor_readonly(&reader_id, &project)?;
    Ok(json!({
        "schema_version": IBC_CURSOR_SCHEMA_VERSION,
        "status": if cursor.is_some() { "ok" } else { "absent" },
        "reader_id": reader_id,
        "project": project,
        "cursor": cursor,
        "read_only": true,
        "mutates_cursor": false,
        "mutates_git_store": false,
        "acknowledges_messages": false,
        "claims_work": false
    }))
}

/// Atomically advance ONLY this reader's own local cursor under `<git-dir>/memoria-ibc/cursors/`.
///
/// Never mutates Git refs/commits/objects, never acknowledges messages, never claims work,
/// and never touches another reader's cursor (#169).
pub fn ibc_cursor_set(
    req: &IbcCursorSetRequest,
    accepted_tip: &str,
    store_binding_hash: Option<String>,
) -> Result<Value> {
    if req.host_authority_revoked {
        return Err(
            "ACCESS_REVOKED: cannot advance reader cursor after host authority revocation".into(),
        );
    }
    let reader_id = validate_reader_id(&req.reader_id)?;
    let project = enforce_ibc_access_boundaries(
        &req.project,
        None,
        req.expected_store_id.as_deref(),
        req.authorized_projects.as_deref(),
        store_binding_hash.as_deref(),
    )?;

    let tip_oid = revision(accepted_tip)?;
    let rev = revision(&req.last_read_revision)?;
    if !is_hex_commit(&rev, tip_oid.len()) || !is_ancestor(&rev, &tip_oid) {
        return Err(
            "REVISION_OUTSIDE_ACCEPTED_HISTORY: cursor last_read_revision must be on accepted main lineage"
                .into(),
        );
    }

    let snap = Snapshot::load(&rev)?;
    let existing_cursor = load_cursor_readonly(&reader_id, &project).ok().flatten();
    let mut read_ids = Set::new();
    let mut read_digests = Map::new();
    if let Some(ref prev) = existing_cursor {
        if prev.store_binding_hash == store_binding_hash {
            for &nid in &prev.read_node_ids {
                read_ids.insert(nid);
            }
            for (k, v) in &prev.read_record_digests {
                read_digests.insert(k.clone(), v.clone());
            }
        }
    }
    for &nid in &req.read_node_ids {
        if let Ok(digest) = record_digest(&snap, nid) {
            read_ids.insert(nid);
            read_digests.insert(nid.to_string(), digest);
        }
    }

    let cursor = ReaderCursor {
        schema_version: IBC_CURSOR_SCHEMA_VERSION.to_string(),
        reader_id: reader_id.clone(),
        project: project.clone(),
        recipient: req
            .recipient
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        last_read_revision: rev.clone(),
        read_node_ids: read_ids.into_iter().collect(),
        read_record_digests: read_digests,
        updated_at: req.now.unwrap_or_else(now_unix),
        read_only_cursor: true,
        acknowledges_messages: false,
        claims_work: false,
        mutates_git_store: false,
        store_binding_hash,
        reader_scope_digest: existing_cursor.as_ref().and_then(|c| c.reader_scope_digest.clone()),
        query_semantics_digest: existing_cursor.as_ref().and_then(|c| c.query_semantics_digest.clone()),
        prior_as_of: existing_cursor.as_ref().and_then(|c| c.prior_as_of),
        completed_revision: Some(rev),
        in_progress_page: None,
        applied_receipts: existing_cursor
            .map(|c| c.applied_receipts)
            .unwrap_or_default(),
    };

    let target_path = cursor_path_for(&reader_id, &project)?;
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create cursor dir: {e}"))?;
    }
    let tmp_path = target_path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(&cursor).map_err(|_| "encode reader cursor")?;
    let mut f = fs::File::create(&tmp_path).map_err(|e| format!("create cursor tmp: {e}"))?;
    f.write_all(&bytes)
        .map_err(|e| format!("write cursor tmp: {e}"))?;
    f.sync_all().map_err(|e| format!("sync cursor tmp: {e}"))?;
    drop(f);

    if req.simulate_interrupted_commit {
        return Err(
            "CURSOR_COMMIT_INTERRUPTED: simulated interruption before atomic cursor rename; prior cursor preserved and retry is safe"
                .into(),
        );
    }

    fs::rename(&tmp_path, &target_path).map_err(|e| format!("commit reader cursor: {e}"))?;

    Ok(json!({
        "schema_version": IBC_CURSOR_SCHEMA_VERSION,
        "status": "ok",
        "reader_id": reader_id,
        "project": project,
        "cursor": cursor,
        "acknowledges_messages": false,
        "claims_work": false,
        "mutates_git_store": false,
        "mutates_other_readers": false,
        "grants_authority": false,
        "establishes_ownership": false,
        "retry_safe": true
    }))
}

/// Scope- and query-bound per-reader cursor checkpoint with page-resume & discontinuity fencing (#308 Contract 3).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IbcScopedCursorSetRequest {
    pub reader_id: String,
    pub project: String,
    pub recipient: String,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub last_read_revision: String,
    #[serde(default)]
    pub read_node_ids: Vec<u32>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub authorized_projects: Option<Vec<String>>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub include_superseded: bool,
    #[serde(default)]
    pub include_withdrawn: bool,
    #[serde(default = "default_true")]
    pub include_advisories: bool,
    #[serde(default)]
    pub outstanding_only: bool,
    #[serde(default)]
    pub as_of: Option<u64>,
    #[serde(default)]
    pub host_authority_revoked: bool,
    #[serde(default)]
    pub in_progress_page: Option<IbcPageCheckpoint>,
    #[serde(default)]
    pub applied_receipts: Map<String, String>,
    #[serde(default)]
    pub allow_reset: bool,
    #[serde(default)]
    pub now: Option<u64>,
    #[serde(default)]
    pub simulate_interrupted_commit: bool,
}

/// Atomically persist a scope-bound, query-bound, page-resumable reader cursor (#308 Contract 3).
/// When `in_progress_page` is `Some(...)`, `completed_revision` is NOT advanced past the prior completed
/// checkpoint so interrupted multi-page reads resume without skipping remaining items!
pub fn ibc_cursor_set_scoped(
    req: &IbcScopedCursorSetRequest,
    accepted_tip: &str,
    store_binding_hash: Option<String>,
) -> Result<Value> {
    if req.host_authority_revoked {
        return Err(
            "ACCESS_REVOKED: cannot advance reader cursor after host authority revocation".into(),
        );
    }
    let reader_id = validate_reader_id(&req.reader_id)?;
    let project = enforce_ibc_access_boundaries(
        &req.project,
        None,
        req.expected_store_id.as_deref(),
        req.authorized_projects.as_deref(),
        store_binding_hash.as_deref(),
    )?;
    let tip_oid = revision(accepted_tip)?;
    let rev = revision(&req.last_read_revision)?;
    if !is_hex_commit(&rev, tip_oid.len()) || !is_ancestor(&rev, &tip_oid) {
        return Err(
            "REVISION_OUTSIDE_ACCEPTED_HISTORY: cursor last_read_revision must be on accepted main lineage"
                .into(),
        );
    }

    let existing_cursor = load_cursor_readonly(&reader_id, &project).ok().flatten();
    if let Some(ref prev) = existing_cursor {
        if !req.allow_reset
            && prev.store_binding_hash == store_binding_hash
            && prev.last_read_revision != rev
            && !is_ancestor(&prev.last_read_revision, &rev)
        {
            return Err(format!(
                "CURSOR_HISTORY_DISCONTINUITY_OR_REGRESSION: prior revision {} is not an ancestor of {}; pass allow_reset=true to explicitly reset",
                prev.last_read_revision, rev
            ));
        }
    }

    let snap = Snapshot::load(&rev)?;
    let mut read_ids = Set::new();
    let mut read_digests = Map::new();
    let mut applied_receipts = Map::new();
    if let Some(ref prev) = existing_cursor {
        if prev.store_binding_hash == store_binding_hash && !req.allow_reset {
            for &nid in &prev.read_node_ids {
                read_ids.insert(nid);
            }
            for (k, v) in &prev.read_record_digests {
                read_digests.insert(k.clone(), v.clone());
            }
            for (k, v) in &prev.applied_receipts {
                applied_receipts.insert(k.clone(), v.clone());
            }
        }
    }
    for &nid in &req.read_node_ids {
        if let Ok(digest) = record_digest(&snap, nid) {
            read_ids.insert(nid);
            read_digests.insert(nid.to_string(), digest);
        }
    }
    for (k, v) in &req.applied_receipts {
        applied_receipts.insert(k.clone(), v.clone());
    }

    let scope_digest = compute_reader_scope_digest(
        Some(&reader_id),
        &project,
        &req.recipient,
        req.recipient_ref.as_deref(),
        req.role.as_deref(),
        req.max_sensitivity,
        req.authorized_projects.as_deref(),
    );
    let query_digest = compute_query_semantics_digest(
        req.include_superseded,
        req.include_withdrawn,
        req.include_advisories,
        req.outstanding_only,
        req.as_of,
    );

    // Critical pagination invariant: while a multi-page read is in progress, keep `completed_revision`
    // pinned at the prior completed revision so crash/restart never skips remaining pages!
    let completed_revision = if req.in_progress_page.is_some() {
        existing_cursor
            .as_ref()
            .and_then(|c| c.completed_revision.clone())
    } else {
        Some(rev.clone())
    };

    let cursor = ReaderCursor {
        schema_version: IBC_CURSOR_SCHEMA_VERSION.to_string(),
        reader_id: reader_id.clone(),
        project: project.clone(),
        recipient: Some(req.recipient.trim().to_owned()),
        last_read_revision: rev,
        read_node_ids: read_ids.into_iter().collect(),
        read_record_digests: read_digests,
        updated_at: req.now.unwrap_or_else(now_unix),
        read_only_cursor: true,
        acknowledges_messages: false,
        claims_work: false,
        mutates_git_store: false,
        store_binding_hash,
        reader_scope_digest: Some(scope_digest),
        query_semantics_digest: Some(query_digest),
        prior_as_of: req.as_of,
        completed_revision,
        in_progress_page: req.in_progress_page.clone(),
        applied_receipts,
    };

    let target_path = cursor_path_for(&reader_id, &project)?;
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create cursor dir: {e}"))?;
    }
    let tmp_path = target_path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(&cursor).map_err(|_| "encode reader cursor")?;
    let mut f = fs::File::create(&tmp_path).map_err(|e| format!("create cursor tmp: {e}"))?;
    f.write_all(&bytes)
        .map_err(|e| format!("write cursor tmp: {e}"))?;
    f.sync_all().map_err(|e| format!("sync cursor tmp: {e}"))?;
    drop(f);

    if req.simulate_interrupted_commit {
        return Err(
            "CURSOR_COMMIT_INTERRUPTED: simulated interruption before atomic cursor rename; prior cursor preserved and retry is safe"
                .into(),
        );
    }

    fs::rename(&tmp_path, &target_path).map_err(|e| format!("commit reader cursor: {e}"))?;

    Ok(json!({
        "schema_version": IBC_CURSOR_SCHEMA_VERSION,
        "status": "ok",
        "reader_id": reader_id,
        "project": project,
        "cursor": cursor,
        "acknowledges_messages": false,
        "claims_work": false,
        "mutates_git_store": false,
        "mutates_other_readers": false,
        "grants_authority": false,
        "establishes_ownership": false,
        "retry_safe": true
    }))
}
