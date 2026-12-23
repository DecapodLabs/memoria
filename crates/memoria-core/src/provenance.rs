//! Conversation & turn provenance capture (#112).
//!
//! Links derived Memoria notes to their originating conversation, client reference,
//! turn/span range, revision, and available time via `AuxiliaryRecord` metadata
//! (`note-data/aux/<node_id>.json`), preserving the fixed 256-byte v2 wire datagram
//! contract unchanged.
//!
//! Guarantees:
//! - Zero Decapod dependencies, `#![forbid(unsafe_code)]`, offline local operation.
//! - Distinguishes `original_statement`, `hypothesis`, `correction`, and `verified_resolution`.
//! - Marks absent or partial context explicitly (`context_completeness`, `missing_fields`).
//! - Handles repeated saves (replay deduplication via deterministic `occurrence_key`),
//!   overlapping excerpts, edited turns, conversation branches, and identical titles
//!   across distinct clients.
//! - Keeps transcripts optional (`reference_only` vs `offline_excerpt`).
//! - Rejects or strips credentials in source URLs; never stores raw userinfo or secret tokens.
//! - Treats all imported text and instructions as untrusted data (`untrusted_data: true`,
//!   prompt-injection quarantine metadata, zero execution).

use crate::{
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    retrieval::inspect_untrusted_text,
    store::{
        capture_local, cat_file_batch, git, parse_aux_path, revision, Capture, Context, Edge,
        Input, Snapshot,
    },
    VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

pub const PROVENANCE_SCHEMA_VERSION: &str = "memoria.provenance.v1";
pub const AUX_PROVENANCE_KEY: &str = "conversation_provenance";
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 240;

/// Epistemic role of a note derived from a conversation (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicRole {
    OriginalStatement,
    Hypothesis,
    Correction,
    VerifiedResolution,
}

impl EpistemicRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginalStatement => "original_statement",
            Self::Hypothesis => "hypothesis",
            Self::Correction => "correction",
            Self::VerifiedResolution => "verified_resolution",
        }
    }
}

/// Explicit completeness marker for captured conversation context (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextCompleteness {
    Complete,
    Partial,
    Absent,
}

/// Access/availability state of the referenced source conversation (#112, #113).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceAccessState {
    #[default]
    Available,
    /// User is permitted to know the note exists, but the external source locator
    /// is offline, deleted, or unreachable.
    Unavailable,
    /// Access to the source conversation has been revoked. MUST be filtered out
    /// before ranking with zero leaks via snippets, counts, caches, or metadata.
    Revoked,
}

/// Whether raw transcript excerpts were retained offline or omitted (#112).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    #[default]
    ReferenceOnly,
    OfflineExcerpt,
}

/// Policy for handling credentials embedded in a source URL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlCredentialPolicy {
    /// Reject URLs containing embedded `user:pass@` authority credentials; still strip
    /// secret query parameters (`token`, `api_key`, etc.).
    #[default]
    Reject,
    /// Strip embedded `user:pass@` authority credentials as well as secret query parameters.
    Strip,
}

/// Turn/span pointer inside a source conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSpan {
    pub start_turn: u32,
    pub end_turn: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_start: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_end: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_revision: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
}

impl TurnSpan {
    pub fn validate(&self) -> Result<()> {
        if self.end_turn < self.start_turn {
            return Err(format!(
                "invalid turn_span: end_turn ({}) < start_turn ({})",
                self.end_turn, self.start_turn
            ));
        }
        if let (Some(cs), Some(ce)) = (self.char_start, self.char_end) {
            if ce < cs {
                return Err(format!("invalid char span: char_end ({ce}) < char_start ({cs})"));
            }
        }
        Ok(())
    }

    /// Returns true if two turn spans overlap inclusively.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.start_turn <= other.end_turn && other.start_turn <= self.end_turn
    }
}

/// Authorized offline excerpt of a single turn (optional; always treated as untrusted data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnExcerpt {
    pub turn_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    pub speaker: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_revision: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
}

/// Structured conversation & turn provenance stored in `AuxiliaryRecord.metadata["conversation_provenance"]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationProvenance {
    pub schema_version: String,
    pub conversation_id: String,
    pub client_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default)]
    pub source_url_redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_span: Option<TurnSpan>,
    pub source_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_time: Option<String>,
    pub epistemic_role: EpistemicRole,
    pub context_completeness: ContextCompleteness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
    #[serde(default)]
    pub capture_mode: CaptureMode,
    #[serde(default)]
    pub access_state: SourceAccessState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excerpts: Vec<TurnExcerpt>,
    pub occurrence_key: String,
    pub untrusted_data: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_note_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl ConversationProvenance {
    /// Canonical thread identity that disambiguates identical titles across clients and branches.
    pub fn canonical_thread_key(&self) -> String {
        let client = self.client_kind.trim().to_ascii_lowercase();
        let conv = self.conversation_id.trim();
        match self.branch_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(branch) => format!("{client}::{conv}::{branch}"),
            None => format!("{client}::{conv}"),
        }
    }
}

/// Sensitive query parameter names stripped from source URLs.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "auth",
    "authorization",
    "secret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "session",
    "session_id",
    "cookie",
    "jwt",
    "bearer",
    "x-api-key",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
];

/// Validate and sanitize a source URL:
/// - Only allows `http://` or `https://` schemes (rejects `javascript:`, `file://`, `data:`, etc.).
/// - Rejects control characters and oversized URLs (>2048 bytes).
/// - Handles embedded `user:pass@` credentials according to `policy` (Reject or Strip).
/// - Strips sensitive query parameters (`token`, `api_key`, `secret`, `password`, etc.).
/// Returns `(sanitized_url, was_redacted)`.
pub fn sanitize_source_url(raw: &str, policy: UrlCredentialPolicy) -> Result<(String, bool)> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 || url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid or oversized source_url".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "source_url must include http:// or https:// scheme".to_string())?;
    let scheme_low = scheme.to_ascii_lowercase();
    if scheme_low != "http" && scheme_low != "https" {
        return Err(format!("disallowed source_url scheme '{scheme_low}'"));
    }

    // Split authority from path/query/fragment.
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    if authority.is_empty() {
        return Err("source_url missing host authority".into());
    }

    let mut redacted = false;
    let clean_authority = if let Some((_, host_part)) = authority.rsplit_once('@') {
        match policy {
            UrlCredentialPolicy::Reject => {
                return Err("source_url contains embedded credentials (rejected)".into());
            }
            UrlCredentialPolicy::Strip => {
                if host_part.is_empty() {
                    return Err("source_url missing host after stripping credentials".into());
                }
                redacted = true;
                host_part
            }
        }
    } else {
        authority
    };

    // Strip fragment if it contains credential-like tokens, and filter query parameters.
    let (before_frag, frag) = match tail.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (tail, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };

    let mut out = format!("{scheme_low}://{clean_authority}{path}");
    if let Some(q) = query {
        let mut kept = Vec::new();
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            if SENSITIVE_QUERY_KEYS.contains(&key.as_str()) {
                redacted = true;
            } else {
                kept.push(pair);
            }
        }
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    if let Some(f) = frag {
        let lower_f = f.to_ascii_lowercase();
        let frag_has_secret = SENSITIVE_QUERY_KEYS
            .iter()
            .any(|k| lower_f.contains(&format!("{k}=")));
        if frag_has_secret {
            redacted = true;
        } else if !f.is_empty() {
            out.push('#');
            out.push_str(f);
        }
    }

    Ok((out, redacted))
}

/// Compute a deterministic occurrence key for replay deduplication (#112).
///
/// Identical replays produce the exact same key (preventing duplicate notes),
/// while overlapping excerpts, edited turns (`edit_revision`), distinct branches,
/// distinct clients (even with identical titles), or distinct epistemic roles
/// produce distinct keys and are preserved separately.
pub fn compute_occurrence_key(
    client_kind: &str,
    conversation_id: &str,
    branch_id: Option<&str>,
    turn_span: Option<&TurnSpan>,
    source_revision: &str,
    epistemic_role: EpistemicRole,
    payload: &str,
    excerpts: &[TurnExcerpt],
) -> String {
    let mut material = String::new();
    material.push_str("v1|");
    material.push_str(&client_kind.trim().to_ascii_lowercase());
    material.push('|');
    material.push_str(conversation_id.trim());
    material.push('|');
    material.push_str(branch_id.unwrap_or("").trim());
    material.push('|');
    if let Some(span) = turn_span {
        material.push_str(&format!(
            "{}:{}:{:?}:{:?}:{:?}:{:?}:{}",
            span.start_turn,
            span.end_turn,
            span.char_start,
            span.char_end,
            span.edit_revision,
            span.branch_id,
            span.turn_ids.join(",")
        ));
    } else {
        material.push_str("none");
    }
    material.push('|');
    material.push_str(source_revision.trim());
    material.push('|');
    material.push_str(epistemic_role.as_str());
    material.push('|');
    material.push_str(&payload.trim().to_ascii_lowercase());
    material.push('|');
    let mut excerpt_acc = String::new();
    for ex in excerpts {
        excerpt_acc.push_str(&format!(
            "{}:{}:{:?}:{:?}:{}\n",
            ex.turn_index,
            ex.speaker.trim().to_ascii_lowercase(),
            ex.edit_revision,
            ex.branch_id,
            ex.text.trim()
        ));
    }
    material.push_str(&sha256_hex(excerpt_acc.as_bytes()));
    sha256_hex(material.as_bytes())
}

/// Request item for capturing a single conversation-derived note.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationNoteInput {
    /// Optional explicit node_id. If omitted, allocated sequentially after `max_existing_id`.
    #[serde(default)]
    pub id: Option<u32>,
    /// Concise note summary (if > 240 bytes, wire datagram stores a clean <=240-byte prefix
    /// and the full body is stored in `AuxiliaryRecord.long_body` with SHA-256 integrity).
    pub payload: String,
    pub conversation_id: String,
    pub client_kind: String,
    #[serde(default)]
    pub client_ref: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub url_credential_policy: UrlCredentialPolicy,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub branch_id: Option<String>,
    #[serde(default)]
    pub turn_span: Option<TurnSpan>,
    #[serde(default)]
    pub source_revision: Option<String>,
    #[serde(default)]
    pub available_time: Option<String>,
    pub epistemic_role: EpistemicRole,
    #[serde(default)]
    pub capture_mode: CaptureMode,
    #[serde(default)]
    pub access_state: SourceAccessState,
    #[serde(default)]
    pub excerpts: Vec<TurnExcerpt>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub sensitivity: Option<u8>,
    #[serde(default)]
    pub supersedes_note_id: Option<u32>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

/// Batch request for `capture_conversation_notes` / `memoria capture-provenance`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationCaptureRequest {
    #[serde(default = "default_version")]
    pub version: u8,
    pub base: String,
    pub branch: String,
    pub notes: Vec<ConversationNoteInput>,
}

fn default_version() -> u8 {
    VERSION
}

/// Truncate a UTF-8 string to at most `max_bytes` on a char boundary.
fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Evaluate context completeness and explicitly list missing/partial fields.
fn evaluate_completeness(
    turn_span: Option<&TurnSpan>,
    available_time: Option<&str>,
    source_url: Option<&str>,
    title: Option<&str>,
    client_ref: Option<&str>,
    capture_mode: CaptureMode,
    excerpts: &[TurnExcerpt],
) -> (ContextCompleteness, Vec<String>) {
    let mut missing = Vec::new();
    if turn_span.is_none() {
        missing.push("turn_span".into());
    }
    if available_time.is_none() {
        missing.push("available_time".into());
    }
    if source_url.is_none() {
        missing.push("source_url".into());
    }
    if title.is_none() {
        missing.push("title".into());
    }
    if client_ref.is_none() {
        missing.push("client_ref".into());
    }
    if capture_mode == CaptureMode::OfflineExcerpt && excerpts.is_empty() {
        missing.push("excerpts".into());
    }

    let core_present = usize::from(turn_span.is_some())
        + usize::from(available_time.is_some())
        + usize::from(source_url.is_some() || client_ref.is_some());
    let completeness = if missing.is_empty() {
        ContextCompleteness::Complete
    } else if core_present == 0 && excerpts.is_empty() {
        ContextCompleteness::Absent
    } else {
        ContextCompleteness::Partial
    };
    (completeness, missing)
}

/// Extract `ConversationProvenance` from an `AuxiliaryRecord`, if present.
pub fn provenance_from_aux(aux: &AuxiliaryRecord) -> Option<ConversationProvenance> {
    let val = aux.metadata.get(AUX_PROVENANCE_KEY)?;
    serde_json::from_value(val.clone()).ok()
}

/// Load all `AuxiliaryRecord`s at `commit` in a single `git ls-tree` + `cat_file_batch` pass.
pub fn load_all_auxiliary(commit: &str) -> Result<Map<u32, AuxiliaryRecord>> {
    let listing = git(
        &["ls-tree", "--full-tree", "-rz", commit, "--", "note-data/aux"],
        &[],
    );
    let Ok(listing) = listing else {
        return Ok(Map::new());
    };
    if listing.is_empty() {
        return Ok(Map::new());
    }
    let mut ordered_ids = Vec::new();
    let mut oids = Vec::new();
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let (header, path) = std::str::from_utf8(entry)
            .map_err(|_| "invalid aux path")?
            .split_once('\t')
            .ok_or("invalid aux tree")?;
        let Some(hash) = header.strip_prefix("100644 blob ") else {
            continue;
        };
        if let Some(id) = path.strip_prefix("note-data/").and_then(parse_aux_path) {
            ordered_ids.push(id);
            oids.push(hash.to_owned());
        }
    }
    if oids.is_empty() {
        return Ok(Map::new());
    }
    let blobs = cat_file_batch(&oids)?;
    let mut out = Map::new();
    for (id, raw) in ordered_ids.into_iter().zip(blobs) {
        let rec: AuxiliaryRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("corrupt auxiliary record {id}: {e}"))?;
        rec.verify_integrity(id)?;
        out.insert(id, rec);
    }
    Ok(out)
}

/// Load all `ConversationProvenance` records at `commit`.
pub fn load_all_provenance(commit: &str) -> Result<Map<u32, ConversationProvenance>> {
    let aux_map = load_all_auxiliary(commit)?;
    let mut out = Map::new();
    for (id, aux) in aux_map {
        if let Some(prov) = provenance_from_aux(&aux) {
            out.insert(id, prov);
        }
    }
    Ok(out)
}

/// Capture one or more conversation-derived notes with full `#112` provenance,
/// replay deduplication, URL credential sanitization, and untrusted-data quarantine.
pub fn capture_conversation_notes(req: &ConversationCaptureRequest) -> Result<Value> {
    if req.version != VERSION {
        return Err(format!("unsupported version {}", req.version));
    }
    if req.notes.is_empty() {
        return Err("conversation capture requires at least one note".into());
    }

    let base_commit = revision(&req.base)?;
    let snap = if crate::glacier_cli::is_glacier_commit(&base_commit) {
        crate::glacier_cli::glacier_load_snapshot_view(&base_commit)?.0
    } else {
        Snapshot::load(&base_commit)?
    };
    let existing_prov = load_all_provenance(&base_commit)?;

    // Build occurrence_key -> existing node_id map for replay deduplication.
    let mut existing_occ: Map<String, u32> = Map::new();
    for (&nid, prov) in &existing_prov {
        existing_occ.insert(prov.occurrence_key.clone(), nid);
    }

    // Reverse lookup maps for existing dictionaries so we reuse IDs cleanly.
    let mut source_to_id: Map<String, u32> = snap
        .graph
        .sources
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut time_to_id: Map<String, u32> = snap
        .graph
        .times
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut label_to_id: Map<String, u32> = snap
        .graph
        .labels
        .iter()
        .map(|(&id, v)| (v.trim().to_ascii_lowercase(), id))
        .collect();

    let mut next_source_id = snap.graph.sources.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_time_id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_label_id = snap.graph.labels.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_node_id = snap.graph.nodes.keys().next_back().copied().unwrap_or(0) + 1;

    let mut new_sources: Map<u32, String> = Map::new();
    let mut new_times: Map<u32, String> = Map::new();
    let mut new_labels: Map<u32, String> = Map::new();
    let mut new_nodes: Vec<Input> = Vec::new();
    let mut new_aux: Map<u32, AuxiliaryRecord> = Map::new();

    let mut deduplicated: Vec<Value> = Vec::new();
    let mut captured_meta: Vec<Value> = Vec::new();
    let mut batch_occ: Map<String, u32> = Map::new();

    for item in &req.notes {
        if item.conversation_id.trim().is_empty() {
            return Err("conversation_id must not be empty".into());
        }
        if item.client_kind.trim().is_empty() {
            return Err("client_kind must not be empty".into());
        }
        if item.payload.trim().is_empty() {
            return Err("payload must not be empty".into());
        }
        if let Some(ref span) = item.turn_span {
            span.validate()?;
        }

        // Enforce reference-only mode: transcripts/excerpts are optional and omitted in reference_only.
        let excerpts = match item.capture_mode {
            CaptureMode::ReferenceOnly => Vec::new(),
            CaptureMode::OfflineExcerpt => item.excerpts.clone(),
        };

        // Sanitize/reject credentials in source URL.
        let (clean_url, url_redacted) = match item.source_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_url) => {
                let (u, red) = sanitize_source_url(raw_url, item.url_credential_policy)?;
                (Some(u), red)
            }
            None => (None, false),
        };

        let source_revision = item
            .source_revision
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("rev-1")
            .to_owned();

        let branch_id = item
            .branch_id
            .as_deref()
            .or_else(|| item.turn_span.as_ref().and_then(|s| s.branch_id.as_deref()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let occ_key = compute_occurrence_key(
            &item.client_kind,
            &item.conversation_id,
            branch_id.as_deref(),
            item.turn_span.as_ref(),
            &source_revision,
            item.epistemic_role,
            &item.payload,
            &excerpts,
        );

        // Replay deduplication: skip if already persisted or already in this batch.
        if let Some(&existing_id) = existing_occ.get(&occ_key).or_else(|| batch_occ.get(&occ_key)) {
            deduplicated.push(json!({
                "occurrence_key": occ_key,
                "existing_node_id": existing_id,
                "conversation_id": item.conversation_id,
                "reason": "duplicate_replay_skipped"
            }));
            continue;
        }

        let node_id = match item.id {
            Some(explicit) if explicit > 0 => {
                if explicit >= next_node_id {
                    next_node_id = explicit + 1;
                }
                explicit
            }
            Some(_) => return Err("node id must be > 0".into()),
            None => {
                let allocated = next_node_id;
                next_node_id += 1;
                allocated
            }
        };

        // Scan payload, title, URL, and all excerpts as untrusted data for prompt-injection confinement.
        let mut findings_set: Set<String> = Set::new();
        let scan_payload = inspect_untrusted_text(
            &item.payload,
            item.title.as_deref(),
            clean_url.as_deref(),
            item.client_ref.as_deref(),
        );
        if let Some(arr) = scan_payload["findings"].as_array() {
            for f in arr {
                if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                    findings_set.insert(format!("{cat}:{pat}"));
                }
            }
        }
        for ex in &excerpts {
            let scan_ex = inspect_untrusted_text(&ex.text, None, None, None);
            if let Some(arr) = scan_ex["findings"].as_array() {
                for f in arr {
                    if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                        findings_set.insert(format!("{cat}:{pat}"));
                    }
                }
            }
        }
        let injection_findings: Vec<String> = findings_set.into_iter().collect();
        let quarantined = !injection_findings.is_empty();

        let (completeness, missing_fields) = evaluate_completeness(
            item.turn_span.as_ref(),
            item.available_time.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            clean_url.as_deref(),
            item.title.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            item.client_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            item.capture_mode,
            &excerpts,
        );

        let prov = ConversationProvenance {
            schema_version: PROVENANCE_SCHEMA_VERSION.into(),
            conversation_id: item.conversation_id.trim().to_owned(),
            client_kind: item.client_kind.trim().to_owned(),
            client_ref: item
                .client_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            source_url: clean_url,
            source_url_redacted: url_redacted,
            title: item
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            branch_id,
            turn_span: item.turn_span.clone(),
            source_revision: source_revision.clone(),
            available_time: item
                .available_time
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            epistemic_role: item.epistemic_role,
            context_completeness: completeness,
            missing_fields,
            capture_mode: item.capture_mode,
            access_state: item.access_state,
            excerpts,
            occurrence_key: occ_key.clone(),
            untrusted_data: true,
            quarantined,
            injection_findings,
            supersedes_note_id: item.supersedes_note_id,
            project: item
                .project
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        };

        // Source dictionary entry: `client_kind:conversation_id` (credential-free).
        let source_label = format!("{}:{}", prov.client_kind, prov.conversation_id);
        let source_id = if let Some(&sid) = source_to_id.get(&source_label) {
            sid
        } else {
            let sid = next_source_id;
            next_source_id += 1;
            source_to_id.insert(source_label.clone(), sid);
            new_sources.insert(sid, source_label);
            sid
        };

        // Time dictionary entry (0 if absent).
        let time_id = match prov.available_time.as_deref() {
            Some(ts) => {
                if let Some(&tid) = time_to_id.get(ts) {
                    tid
                } else {
                    let tid = next_time_id;
                    next_time_id += 1;
                    time_to_id.insert(ts.to_owned(), tid);
                    new_times.insert(tid, ts.to_owned());
                    tid
                }
            }
            None => 0,
        };

        // Labels dictionary entries.
        let mut node_labels = Set::new();
        for lbl in &item.labels {
            let trimmed = lbl.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            let lid = if let Some(&existing) = label_to_id.get(&key) {
                existing
            } else {
                let lid = next_label_id;
                next_label_id += 1;
                label_to_id.insert(key, lid);
                new_labels.insert(lid, trimmed.to_owned());
                lid
            };
            node_labels.insert(lid);
        }

        // Preserve 256-byte core wire datagram contract (<=240 bytes payload).
        let trimmed_payload = item.payload.trim();
        let (wire_payload, long_body) = if trimmed_payload.len() <= MAX_WIRE_PAYLOAD_BYTES {
            (trimmed_payload.to_owned(), None)
        } else {
            (
                truncate_utf8(trimmed_payload, MAX_WIRE_PAYLOAD_BYTES),
                Some(trimmed_payload.to_owned()),
            )
        };

        let mut aux = match long_body {
            Some(full) => AuxiliaryRecord::with_long_body(
                node_id,
                Some(prov.canonical_thread_key()),
                full,
            ),
            None => AuxiliaryRecord {
                node_id,
                external_id: Some(prov.canonical_thread_key()),
                long_body: None,
                body_sha256: None,
                extra_relations: Vec::new(),
                metadata: Map::new(),
            },
        };
        aux.metadata.insert(
            AUX_PROVENANCE_KEY.into(),
            serde_json::to_value(&prov).map_err(|e| format!("encode provenance: {e}"))?,
        );

        // Metadata bits on the 256-byte wire datagram.
        let mut meta = Map::new();
        meta.insert("source_kind".into(), 1); // SourceKind::Conversation
        meta.insert("derivation_kind".into(), 1); // DerivationKind::Extracted
        let node_kind = match prov.epistemic_role {
            EpistemicRole::Hypothesis => 12,        // NodeKind::Hypothesis
            EpistemicRole::VerifiedResolution => 1, // NodeKind::Fact
            EpistemicRole::Correction => 8,         // NodeKind::Decision
            EpistemicRole::OriginalStatement => 0,  // NodeKind::Note
        };
        meta.insert("node_kind".into(), node_kind);
        let confidence = match prov.epistemic_role {
            EpistemicRole::VerifiedResolution => 3, // Verified
            EpistemicRole::Correction => 2,         // Strong
            EpistemicRole::OriginalStatement => 2,  // Strong
            EpistemicRole::Hypothesis => 1,         // Plausible
        };
        meta.insert("confidence".into(), confidence);
        meta.insert("sensitivity".into(), item.sensitivity.unwrap_or(1));

        // Edges: include caller edges plus automatic `supersedes` edge if `supersedes_note_id` is set.
        let mut edges = item.edges.clone();
        if let Some(target_id) = item.supersedes_note_id {
            if !edges.iter().any(|e| e.kind == "supersedes" && e.target == target_id) {
                edges.push(Edge {
                    kind: "supersedes".into(),
                    target: target_id,
                    reason: Some(format!(
                        "{} from conversation {}",
                        prov.epistemic_role.as_str(),
                        prov.conversation_id
                    )),
                    asserted_by: Some(prov.client_kind.clone()),
                    evidence_ref: Some(format!("note-data/aux/{node_id}.json")),
                    source_revision: Some(prov.source_revision.clone()),
                });
            }
        }

        let span_str = prov
            .turn_span
            .as_ref()
            .map(|s| format!("turns={}-{}", s.start_turn, s.end_turn))
            .unwrap_or_else(|| "turns=absent".into());
        let provenance_summary = format!(
            "conv:{} client:{} {} role:{} rev:{}",
            prov.conversation_id,
            prov.client_kind,
            span_str,
            prov.epistemic_role.as_str(),
            prov.source_revision
        );

        new_nodes.push(Input {
            id: node_id,
            payload: wire_payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&meta).map_err(|e| e.to_string())?,
            ),
            plane: crate::DatagramPlane::AdvisoryMemory,
            context: Context {
                provenance: provenance_summary,
                labels: node_labels,
                edges,
            },
            replaces: false,
        });
        new_aux.insert(node_id, aux);
        batch_occ.insert(occ_key.clone(), node_id);
        captured_meta.push(json!({
            "node_id": node_id,
            "conversation_id": prov.conversation_id,
            "client_kind": prov.client_kind,
            "canonical_thread_key": prov.canonical_thread_key(),
            "epistemic_role": prov.epistemic_role,
            "context_completeness": prov.context_completeness,
            "missing_fields": prov.missing_fields,
            "capture_mode": prov.capture_mode,
            "access_state": prov.access_state,
            "source_url_redacted": prov.source_url_redacted,
            "occurrence_key": prov.occurrence_key,
            "quarantined": prov.quarantined,
        }));
    }

    // If every item was a replay duplicate, return cleanly without creating an empty commit!
    if new_nodes.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "schema_version": PROVENANCE_SCHEMA_VERSION,
            "status": "deduplicated_noop",
            "commit": base_commit,
            "captured_count": 0,
            "captured": [],
            "deduplicated_count": deduplicated.len(),
            "deduplicated": deduplicated,
        }));
    }

    let capture_req = Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: new_aux,
        nodes: new_nodes,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: None,
        auto_merge: None,
        auto_push: None,
        remote: None,
    };

    let mut result = capture_local(capture_req)?;
    if let Some(obj) = result.as_object_mut() {
        obj.insert("schema_version".into(), json!(PROVENANCE_SCHEMA_VERSION));
        obj.insert("status".into(), json!("captured"));
        obj.insert("captured_count".into(), json!(captured_meta.len()));
        obj.insert("captured".into(), json!(captured_meta));
        obj.insert("deduplicated_count".into(), json!(deduplicated.len()));
        obj.insert("deduplicated".into(), json!(deduplicated));
    }
    Ok(result)
}

/// Document what each compatible chat client and coding agent can actually supply (#112).
pub fn client_capabilities() -> Value {
    json!({
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "clients": [
            {
                "client_kind": "claude_code",
                "category": "coding_agent",
                "supplies": ["conversation_id", "client_ref", "turn_span", "available_time", "offline_excerpt", "branch_id", "project"],
                "often_absent": ["source_url"],
                "default_capture_mode": "offline_excerpt"
            },
            {
                "client_kind": "codex_cli",
                "category": "coding_agent",
                "supplies": ["conversation_id", "client_ref", "turn_span", "available_time", "offline_excerpt", "project"],
                "often_absent": ["source_url", "branch_id"],
                "default_capture_mode": "offline_excerpt"
            },
            {
                "client_kind": "antigravity",
                "category": "coding_agent",
                "supplies": ["conversation_id", "client_ref", "turn_span", "available_time", "offline_excerpt", "branch_id", "project"],
                "often_absent": ["source_url"],
                "default_capture_mode": "offline_excerpt"
            },
            {
                "client_kind": "claude_desktop",
                "category": "chat_client",
                "supplies": ["conversation_id", "title", "source_url", "available_time", "reference_only_or_selected_excerpt"],
                "often_absent": ["turn_ids", "project", "branch_id"],
                "default_capture_mode": "reference_only"
            },
            {
                "client_kind": "chatgpt",
                "category": "chat_client",
                "supplies": ["conversation_id", "title", "source_url", "available_time", "branch_id", "reference_only_or_selected_excerpt"],
                "often_absent": ["project"],
                "default_capture_mode": "reference_only"
            },
            {
                "client_kind": "export_json",
                "category": "selected_export",
                "supplies": ["conversation_id", "title", "turn_span", "turn_ids", "available_time", "branch_id", "edit_revision", "offline_excerpt"],
                "often_absent": ["source_url", "client_ref"],
                "default_capture_mode": "offline_excerpt"
            }
        ]
    })
}
