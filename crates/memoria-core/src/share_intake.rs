//! Portable native share sheet intake & durable local capture queue (#120).
//!
//! Defines the platform-independent capture envelope (`ShareEnvelope`) and crash-safe
//! local queue under `<git-common-dir>/memoria/share-queue/` while keeping all OS-specific
//! share-sheet / quick-action glue strictly outside `crates/memoria-core` (#109).
//!
//! Guarantees:
//! - Accepts URL, selected text, and document inputs; rejects unsupported/executable types.
//! - Shows destination explicitly, defaults to private storage, remembers an authorized choice,
//!   and NEVER silently switches destinations.
//! - Acknowledges ONLY after durable local enqueue (write temp + `sync_all` + atomic rename).
//! - Distinguishes `pending`, `saved`, and `retryable_failure` states cleanly.
//! - Applies #84 redaction BEFORE persistence (credentials, bearer/API tokens, private keys,
//!   URL userinfo, sensitive query parameters) and keeps credentials, private URLs, and raw
//!   content out of diagnostics.
//! - Rechecks destination authorization before syncing/committing into Git.
//! - Preserves the original capture time and provenance across retries and restarts.
//! - Commits into the existing 256-byte v2 datagram format + `AuxiliaryRecord` metadata.
//! - Zero automatic disclosure or execution of shared content (`untrusted_data: true`).

use crate::{
    archive::memoria_derived_dir,
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    provenance::{sanitize_source_url, UrlCredentialPolicy, MAX_WIRE_PAYLOAD_BYTES},
    retrieval::inspect_untrusted_text,
    store::{capture_local, revision, Capture, Context, Input, Snapshot},
    VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

pub const SHARE_ENVELOPE_SCHEMA_VERSION: &str = "memoria.share.envelope.v1";
pub const AUX_SHARE_KEY: &str = "share_envelope";
pub const MAX_SHARE_DOCUMENT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB intake cap
pub const MAX_SHARE_TEXT_BYTES: usize = 256 * 1024; // 256 KiB selection cap

/// Allowed non-executable document MIME types for share-sheet intake.
const ALLOWED_DOCUMENT_MIMES: &[&str] = &[
    "text/plain",
    "text/markdown",
    "text/x-markdown",
    "text/html",
    "application/pdf",
    "application/json",
    "text/csv",
];

/// Supported share input kinds (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShareInput {
    Url {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    SelectedText {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    Document {
        filename: String,
        mime_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_text: Option<String>,
        byte_len: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_url: Option<String>,
    },
    /// Explicit representation of an unsupported shared payload so callers get a typed error.
    Unsupported {
        mime_or_type: String,
    },
}

/// Explicit distinction between link-only, selection-only, full authorized source, and explicit attachment (#120).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareCaptureVariant {
    LinkOnly,
    SelectionOnly,
    FullAuthorizedSource,
    ExplicitAttachment,
}

impl ShareCaptureVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinkOnly => "link_only",
            Self::SelectionOnly => "selection_only",
            Self::FullAuthorizedSource => "full_authorized_source",
            Self::ExplicitAttachment => "explicit_attachment",
        }
    }
}

/// Durable anchor metadata for selected-text captures (#120, #136).
/// Records exact UTF-8 character offsets, surrounding context, section, and source digest
/// without forcing a background full-page fetch (`no_full_page_fetch = true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionAnchor {
    pub char_start: usize,
    pub char_end: usize,
    pub selected_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// Deterministic re-resolution outcome when checking a selection anchor against a revised source (#120, #136).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnchorResolution {
    /// Exact text remains at the original character span.
    Resolved { char_start: usize, char_end: usize },
    /// Exact text moved to a unique relocated character span (disambiguated by context when present).
    Moved { char_start: usize, char_end: usize },
    /// Multiple plausible candidate spans match; never silently guesses or drifts.
    Ambiguous { candidate_offsets: Vec<usize> },
    /// Source is unavailable or no longer contains the anchored text.
    SourceUnavailable { reason: String },
}

/// Deterministically re-resolve a saved `SelectionAnchor` against an optional revised source text.
/// Never silently drifts when multiple spans match (`Ambiguous`) or when the text disappears (`SourceUnavailable`).
pub fn reresolve_selection_anchor(
    anchor: &SelectionAnchor,
    revised_source: Option<&str>,
) -> AnchorResolution {
    let Some(src) = revised_source else {
        return AnchorResolution::SourceUnavailable {
            reason: "revised source content unavailable".into(),
        };
    };
    let needle = anchor.selected_text.as_str();
    if needle.is_empty() {
        return AnchorResolution::SourceUnavailable {
            reason: "empty selection text".into(),
        };
    }

    // Build char-index to byte-index table for exact UTF-8 char offset arithmetic.
    let char_to_byte: Vec<usize> = src
        .char_indices()
        .map(|(b, _)| b)
        .chain(std::iter::once(src.len()))
        .collect();
    let total_chars = char_to_byte.len().saturating_sub(1);
    let needle_chars = needle.chars().count();

    // 1. Check exact original offset first.
    if anchor.char_start <= anchor.char_end && anchor.char_end <= total_chars {
        let bs = char_to_byte[anchor.char_start];
        let be = char_to_byte[anchor.char_end];
        if &src[bs..be] == needle {
            return AnchorResolution::Resolved {
                char_start: anchor.char_start,
                char_end: anchor.char_end,
            };
        }
    }

    // 2. Scan all exact occurrences in the revised source.
    let mut all_matches: Vec<usize> = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = src[search_from..].find(needle) {
        let byte_pos = search_from + rel;
        let char_pos = src[..byte_pos].chars().count();
        all_matches.push(char_pos);
        let step = src[byte_pos..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        search_from = byte_pos + step;
    }

    if all_matches.is_empty() {
        return AnchorResolution::SourceUnavailable {
            reason: "anchored passage not found in revised source".into(),
        };
    }
    if all_matches.len() == 1 {
        let cs = all_matches[0];
        return AnchorResolution::Moved {
            char_start: cs,
            char_end: cs + needle_chars,
        };
    }

    // 3. Multiple matches: attempt strict prefix/suffix context disambiguation.
    let prefix = anchor.prefix_context.as_deref().unwrap_or("");
    let suffix = anchor.suffix_context.as_deref().unwrap_or("");
    if !prefix.is_empty() || !suffix.is_empty() {
        let ctx_matches: Vec<usize> = all_matches
            .iter()
            .copied()
            .filter(|&cs| {
                let bs = char_to_byte[cs];
                let be = char_to_byte[(cs + needle_chars).min(total_chars)];
                let pre_ok = prefix.is_empty() || src[..bs].ends_with(prefix);
                let suf_ok = suffix.is_empty() || src[be..].starts_with(suffix);
                pre_ok && suf_ok
            })
            .collect();
        if ctx_matches.len() == 1 {
            let cs = ctx_matches[0];
            return AnchorResolution::Moved {
                char_start: cs,
                char_end: cs + needle_chars,
            };
        }
        if ctx_matches.len() > 1 {
            return AnchorResolution::Ambiguous {
                candidate_offsets: ctx_matches,
            };
        }
    }

    AnchorResolution::Ambiguous {
        candidate_offsets: all_matches,
    }
}

impl ShareInput {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Url { .. } => "url",
            Self::SelectedText { .. } => "selected_text",
            Self::Document { .. } => "document",
            Self::Unsupported { .. } => "unsupported",
        }
    }

    pub fn capture_variant(&self) -> ShareCaptureVariant {
        match self {
            Self::Url { .. } => ShareCaptureVariant::LinkOnly,
            Self::SelectedText { .. } => ShareCaptureVariant::SelectionOnly,
            Self::Document { content_text, .. } => {
                if content_text.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    ShareCaptureVariant::FullAuthorizedSource
                } else {
                    ShareCaptureVariant::ExplicitAttachment
                }
            }
            Self::Unsupported { .. } => ShareCaptureVariant::ExplicitAttachment,
        }
    }
}

/// Explicit capture destination shown to the user (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareDestination {
    pub id: String,
    pub label: String,
    #[serde(default = "default_true")]
    pub is_private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_ref: Option<String>,
    #[serde(default = "default_true")]
    pub authorized: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ShareDestination {
    fn default() -> Self {
        Self::default_private()
    }
}

impl ShareDestination {
    pub fn default_private() -> Self {
        Self {
            id: "private-local".to_owned(),
            label: "Private Memoria (Local)".to_owned(),
            is_private: true,
            repo_ref: None,
            authorized: true,
        }
    }
}

/// Persisted remembered destination preference (never silently switched).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationPreference {
    pub destination: ShareDestination,
    pub updated_at_unix: i64,
}

/// Original capture time and provenance preserved across retries and restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareProvenance {
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_app: Option<String>,
    pub client_id: String,
    pub captured_at: String,
    pub captured_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

/// Portable capture envelope persisted after #84 pre-persistence redaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareEnvelope {
    pub schema_version: String,
    pub envelope_id: String,
    pub idempotency_key: String,
    pub input: ShareInput,
    pub destination: ShareDestination,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub read_later: bool,
    pub provenance: ShareProvenance,
    pub untrusted_data: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
    #[serde(default)]
    pub redaction_applied: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_variant: Option<ShareCaptureVariant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_anchor: Option<SelectionAnchor>,
    #[serde(default = "default_true")]
    pub no_full_page_fetch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_version: Option<String>,
}

/// Distinct durable queue states (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QueueEntryState {
    /// Durably persisted in the local queue, awaiting commit/sync.
    Pending,
    /// Committed into the Git-native 256-byte datagram store.
    Saved {
        commit_oid: String,
        branch: String,
        node_id: u32,
        saved_at_unix: i64,
    },
    /// Failed transiently or due to lost authorization; safe to retry without losing data.
    RetryableFailure {
        code: String,
        sanitized_reason: String,
        attempts: u32,
        last_attempt_unix: i64,
        requires_reauth: bool,
    },
}

impl QueueEntryState {
    pub fn state_name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Saved { .. } => "saved",
            Self::RetryableFailure { .. } => "retryable_failure",
        }
    }
}

/// Durable local queue entry stored at `<git-common-dir>/memoria/share-queue/<id>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareQueueEntry {
    pub envelope: ShareEnvelope,
    pub state: QueueEntryState,
    pub enqueued_at_unix: i64,
}

/// Sanitized diagnostic view — strictly excludes credentials, private URLs, notes, and raw content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedShareDiagnostic {
    pub envelope_id: String,
    pub state: String,
    pub input_kind: String,
    pub destination_id: String,
    pub destination_label: String,
    pub destination_is_private: bool,
    pub read_later: bool,
    pub captured_at: String,
    pub redaction_applied: bool,
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_reason: Option<String>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub requires_reauth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_oid: Option<String>,
}

impl ShareQueueEntry {
    pub fn to_sanitized_diagnostic(&self) -> SanitizedShareDiagnostic {
        let (error_code, sanitized_reason, attempts, requires_reauth, node_id, commit_oid) =
            match &self.state {
                QueueEntryState::Pending => (None, None, 0, false, None, None),
                QueueEntryState::Saved {
                    commit_oid,
                    node_id,
                    ..
                } => (
                    None,
                    None,
                    0,
                    false,
                    Some(*node_id),
                    Some(commit_oid.clone()),
                ),
                QueueEntryState::RetryableFailure {
                    code,
                    sanitized_reason,
                    attempts,
                    requires_reauth,
                    ..
                } => (
                    Some(code.clone()),
                    Some(sanitized_reason.clone()),
                    *attempts,
                    *requires_reauth,
                    None,
                    None,
                ),
            };
        SanitizedShareDiagnostic {
            envelope_id: self.envelope.envelope_id.clone(),
            state: self.state.state_name().to_owned(),
            input_kind: self.envelope.input.kind_str().to_owned(),
            destination_id: self.envelope.destination.id.clone(),
            destination_label: self.envelope.destination.label.clone(),
            destination_is_private: self.envelope.destination.is_private,
            read_later: self.envelope.read_later,
            captured_at: self.envelope.provenance.captured_at.clone(),
            redaction_applied: self.envelope.redaction_applied,
            quarantined: self.envelope.quarantined,
            error_code,
            sanitized_reason,
            attempts,
            requires_reauth,
            node_id,
            commit_oid,
        }
    }
}

/// Request to enqueue a native share-sheet capture locally.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareEnqueueRequest {
    pub input: ShareInput,
    /// Explicit destination; if omitted, uses remembered authorized choice or private default.
    #[serde(default)]
    pub destination: Option<ShareDestination>,
    /// If true and destination is authorized, remember this destination for future shares.
    #[serde(default)]
    pub remember_destination: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub read_later: bool,
    pub provenance: ShareProvenance,
    /// Optional client-supplied tap/dedup nonce; if omitted, derived deterministically from input+destination+note.
    #[serde(default)]
    pub client_nonce: Option<String>,
}

/// Extended share enqueue request supporting explicit selection anchors, no-full-page-fetch,
/// and optional intake profile provenance (#120, #225).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchoredShareRequest {
    pub base: ShareEnqueueRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_anchor: Option<SelectionAnchor>,
    #[serde(default = "default_true")]
    pub no_full_page_fetch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_version: Option<String>,
}

/// Request to drain locally queued shares into the Git-native 256-byte datagram store.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareDrainRequest {
    #[serde(default = "default_head")]
    pub base: String,
    pub branch: String,
    #[serde(default = "default_true")]
    pub online: bool,
    /// Authorized destination IDs at sync time. If `Some(set)`, destination MUST be in `set`.
    /// If `None`, uses each entry's `destination.authorized` flag.
    #[serde(default)]
    pub authorized_destinations: Option<Set<String>>,
    #[serde(default)]
    pub now_unix: i64,
    #[serde(default)]
    pub scope: Option<String>,
}

fn default_head() -> String {
    "HEAD".to_owned()
}

/// #84 pre-persistence inline secret scrubber.
/// Strips bearer tokens, GitHub/API keys, AWS access keys, PEM private keys, and
/// `password=`/`token=`/`secret=`/`api_key=` assignments BEFORE writing to queue or Git.
pub fn redact_sensitive_text(raw: &str) -> (String, bool) {
    let mut out = raw.to_owned();
    let mut changed = false;

    // 1. PEM private key blocks.
    while let Some(start) = out.find("-----BEGIN ") {
        if let Some(end_marker_rel) = out[start..].find("PRIVATE KEY-----") {
            let after_begin = start + end_marker_rel + "PRIVATE KEY-----".len();
            if let Some(end_rel) = out[after_begin..].find("-----END ") {
                let end_line_start = after_begin + end_rel;
                let end_pos = out[end_line_start..]
                    .find("-----")
                    .and_then(|first| {
                        let rest = end_line_start + first + 5;
                        out[rest..].find("-----").map(|second| rest + second + 5)
                    })
                    .unwrap_or(out.len());
                out.replace_range(start..end_pos, "[REDACTED_SECRET]");
                changed = true;
                continue;
            }
        }
        break;
    }

    // 2. Token-by-token scrubbing for prefixes and key=value secrets.
    let mut result = String::with_capacity(out.len());
    let mut idx = 0usize;
    let bytes = out.as_bytes();
    while idx < bytes.len() {
        // Preserve whitespace verbatim.
        if bytes[idx].is_ascii_whitespace() {
            result.push(bytes[idx] as char);
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let token = &out[start..idx];
        let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let lower = trimmed.to_ascii_lowercase();

        // Handle "Bearer <next_token>"
        if lower == "bearer" {
            result.push_str(token);
            let ws_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let next_start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if next_start < idx {
                result.push_str(&out[ws_start..next_start]);
                result.push_str("[REDACTED_SECRET]");
                changed = true;
            } else {
                result.push_str(&out[ws_start..idx]);
            }
            continue;
        }

        if is_secret_token(trimmed) {
            result.push_str("[REDACTED_SECRET]");
            changed = true;
        } else if let Some((k, v)) = split_kv_secret(token) {
            result.push_str(k);
            result.push_str("[REDACTED_SECRET]");
            let _ = v;
            changed = true;
        } else {
            result.push_str(token);
        }
    }

    (result, changed)
}

fn is_secret_token(tok: &str) -> bool {
    if tok.len() >= 12
        && (tok.starts_with("ghp_")
            || tok.starts_with("gho_")
            || tok.starts_with("ghu_")
            || tok.starts_with("ghs_")
            || tok.starts_with("github_pat_")
            || tok.starts_with("sk-")
            || tok.starts_with("xoxb-")
            || tok.starts_with("xoxp-")
            || tok.starts_with("AKIA"))
    {
        return true;
    }
    // JWT-like 3-part base64url token
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|p| p.len() >= 8 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    {
        return true;
    }
    false
}

fn split_kv_secret(tok: &str) -> Option<(&str, &str)> {
    let sep_pos = tok.find('=').or_else(|| tok.find(':'))?;
    let key = &tok[..sep_pos];
    let val = &tok[sep_pos + 1..];
    if val.is_empty() || val == "[REDACTED_SECRET]" {
        return None;
    }
    let key_low = key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    let sensitive_key = matches!(
        key_low.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "api_key"
            | "apikey"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "token"
            | "private_key"
            | "client_secret"
    );
    if sensitive_key {
        Some((&tok[..=sep_pos], val))
    } else {
        None
    }
}

fn share_queue_dir() -> Result<PathBuf> {
    let dir = memoria_derived_dir()?.join("share-queue");
    fs::create_dir_all(&dir).map_err(|e| format!("create share-queue dir: {e}"))?;
    Ok(dir)
}

fn destination_pref_path() -> Result<PathBuf> {
    Ok(share_queue_dir()?.join("destination-pref.json"))
}

/// Atomic durable write: temp file -> write_all -> sync_all -> rename.
fn atomic_write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| "invalid target path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    {
        let mut f = fs::File::create(&tmp_path).map_err(|e| format!("create temp file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp file: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync temp file: {e}"))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename queue file: {e}")
    })?;
    Ok(())
}

/// Read the remembered share destination preference, if any.
pub fn get_destination_preference() -> Result<Option<DestinationPreference>> {
    let path = destination_pref_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path).map_err(|e| format!("read destination preference: {e}"))?;
    let pref: DestinationPreference =
        serde_json::from_slice(&raw).map_err(|e| format!("parse destination preference: {e}"))?;
    Ok(Some(pref))
}

/// Persist an explicitly authorized destination preference.
pub fn set_destination_preference(
    destination: ShareDestination,
    updated_at_unix: i64,
) -> Result<DestinationPreference> {
    if destination.id.trim().is_empty() || destination.label.trim().is_empty() {
        return Err("destination requires non-empty id and label".into());
    }
    if !destination.authorized {
        return Err("cannot remember an unauthorized destination".into());
    }
    let pref = DestinationPreference {
        destination,
        updated_at_unix,
    };
    let encoded =
        serde_json::to_vec_pretty(&pref).map_err(|e| format!("encode destination pref: {e}"))?;
    atomic_write_durable(&destination_pref_path()?, &encoded)?;
    Ok(pref)
}

/// Resolve effective destination without ever silently switching destinations.
fn resolve_destination(
    explicit: Option<ShareDestination>,
    remember: bool,
    now_unix: i64,
) -> Result<ShareDestination> {
    let dest = match explicit {
        Some(d) => d,
        None => match get_destination_preference()? {
            Some(pref) => pref.destination,
            None => ShareDestination::default_private(),
        },
    };
    if dest.id.trim().is_empty() || dest.label.trim().is_empty() {
        return Err("destination_invalid: destination id and label are required".into());
    }
    if !dest.authorized {
        return Err(format!(
            "destination_unauthorized: destination '{}' is not authorized; refusing to silently switch destinations",
            dest.id
        ));
    }
    if remember {
        set_destination_preference(dest.clone(), now_unix)?;
    }
    Ok(dest)
}

/// Validate and apply #84 pre-persistence redaction to a `ShareInput`.
fn sanitize_share_input(
    input: &ShareInput,
) -> Result<(ShareInput, bool, Vec<String>, Vec<String>)> {
    let mut redacted = false;
    let mut redacted_fields = Vec::new();
    let mut findings = Set::new();

    let mut scan_and_collect = |text: &str, filename: Option<&str>, url: Option<&str>| {
        let env = inspect_untrusted_text(text, filename, url, None);
        if let Some(arr) = env["findings"].as_array() {
            for f in arr {
                if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                    findings.insert(format!("{cat}:{pat}"));
                }
            }
        }
    };

    let clean = match input {
        ShareInput::Unsupported { mime_or_type } => {
            return Err(format!(
                "unsupported_input_type: '{mime_or_type}' is not a supported share input (supported: url, selected_text, document)"
            ));
        }
        ShareInput::Url { url, title } => {
            let (clean_url, url_red) = sanitize_source_url(url, UrlCredentialPolicy::Strip)
                .map_err(|e| format!("invalid_share_url: {e}"))?;
            if url_red {
                redacted = true;
                redacted_fields.push("url".into());
            }
            let clean_title = match title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(t) => {
                    let (rt, tr) = redact_sensitive_text(t);
                    if tr {
                        redacted = true;
                        redacted_fields.push("title".into());
                    }
                    Some(rt)
                }
                None => None,
            };
            scan_and_collect(
                clean_title.as_deref().unwrap_or(""),
                None,
                Some(&clean_url),
            );
            ShareInput::Url {
                url: clean_url,
                title: clean_title,
            }
        }
        ShareInput::SelectedText {
            text,
            source_url,
            title,
        } => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err("invalid_selected_text: selected text cannot be empty".into());
            }
            if trimmed.len() > MAX_SHARE_TEXT_BYTES {
                return Err(format!(
                    "oversized_selected_text: {} bytes exceeds limit of {} bytes",
                    trimmed.len(),
                    MAX_SHARE_TEXT_BYTES
                ));
            }
            let (clean_text, text_red) = redact_sensitive_text(trimmed);
            if text_red {
                redacted = true;
                redacted_fields.push("text".into());
            }
            let clean_url = match source_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => {
                    let (cu, ur) = sanitize_source_url(u, UrlCredentialPolicy::Strip)
                        .map_err(|e| format!("invalid_share_url: {e}"))?;
                    if ur {
                        redacted = true;
                        redacted_fields.push("source_url".into());
                    }
                    Some(cu)
                }
                None => None,
            };
            let clean_title = match title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(t) => {
                    let (rt, tr) = redact_sensitive_text(t);
                    if tr {
                        redacted = true;
                        redacted_fields.push("title".into());
                    }
                    Some(rt)
                }
                None => None,
            };
            scan_and_collect(&clean_text, clean_title.as_deref(), clean_url.as_deref());
            ShareInput::SelectedText {
                text: clean_text,
                source_url: clean_url,
                title: clean_title,
            }
        }
        ShareInput::Document {
            filename,
            mime_type,
            content_text,
            byte_len,
            content_sha256,
            source_url,
        } => {
            let fname = filename.trim();
            if fname.is_empty() || fname.contains("..") || fname.contains('/') || fname.contains('\\')
            {
                return Err("invalid_document_filename: filename must be a safe basename".into());
            }
            let mime_low = mime_type.trim().to_ascii_lowercase();
            let base_mime = mime_low.split(';').next().unwrap_or("").trim();
            if !ALLOWED_DOCUMENT_MIMES.contains(&base_mime) {
                return Err(format!(
                    "unsupported_document_type: MIME type '{base_mime}' is not permitted for share intake"
                ));
            }
            if *byte_len == 0 || *byte_len > MAX_SHARE_DOCUMENT_BYTES {
                return Err(format!(
                    "invalid_document_size: {} bytes must be within 1..={}",
                    byte_len, MAX_SHARE_DOCUMENT_BYTES
                ));
            }
            let clean_content = match content_text.as_deref() {
                Some(c) => {
                    let (rc, cr) = redact_sensitive_text(c);
                    if cr {
                        redacted = true;
                        redacted_fields.push("content_text".into());
                    }
                    Some(rc)
                }
                None => None,
            };
            let clean_url = match source_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => {
                    let (cu, ur) = sanitize_source_url(u, UrlCredentialPolicy::Strip)
                        .map_err(|e| format!("invalid_share_url: {e}"))?;
                    if ur {
                        redacted = true;
                        redacted_fields.push("source_url".into());
                    }
                    Some(cu)
                }
                None => None,
            };
            let computed_sha = content_sha256
                .clone()
                .or_else(|| clean_content.as_deref().map(|s| sha256_hex(s.as_bytes())));
            scan_and_collect(
                clean_content.as_deref().unwrap_or(""),
                Some(fname),
                clean_url.as_deref(),
            );
            ShareInput::Document {
                filename: fname.to_owned(),
                mime_type: base_mime.to_owned(),
                content_text: clean_content,
                byte_len: *byte_len,
                content_sha256: computed_sha,
                source_url: clean_url,
            }
        }
    };

    Ok((clean, redacted, redacted_fields, findings.into_iter().collect()))
}

fn load_all_queue_entries() -> Result<Vec<ShareQueueEntry>> {
    let dir = share_queue_dir()?;
    let mut entries = Vec::new();
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| format!("read share-queue dir: {e}"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("json")
                && p.file_name().and_then(|n| n.to_str()) != Some("destination-pref.json")
        })
        .collect();
    paths.sort();
    for p in paths {
        let raw = fs::read(&p).map_err(|e| format!("read queue file {}: {e}", p.display()))?;
        let entry: ShareQueueEntry = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse queue file {}: {e}", p.display()))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn queue_entry_path(envelope_id: &str) -> Result<PathBuf> {
    Ok(share_queue_dir()?.join(format!("{envelope_id}.json")))
}

/// Durably enqueue a native share-sheet capture into `<git-common-dir>/memoria/share-queue/`.
///
/// Acknowledges ONLY after atomic fsync+rename succeeds. Deduplicates duplicate taps via
/// deterministic `idempotency_key` and returns a sanitized diagnostic response free of
/// credentials, private URLs, and raw content.
pub fn enqueue_share(req: &ShareEnqueueRequest) -> Result<Value> {
    if req.provenance.platform.trim().is_empty()
        || req.provenance.client_id.trim().is_empty()
        || req.provenance.captured_at.trim().is_empty()
    {
        return Err("share provenance requires non-empty platform, client_id, and captured_at".into());
    }

    let destination = resolve_destination(
        req.destination.clone(),
        req.remember_destination,
        req.provenance.captured_at_unix,
    )?;

    let (clean_input, mut redacted, mut redacted_fields, mut findings) =
        sanitize_share_input(&req.input)?;

    let clean_note = match req.note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => {
            let (rn, nr) = redact_sensitive_text(n);
            if nr {
                redacted = true;
                redacted_fields.push("note".into());
            }
            let scan_note = inspect_untrusted_text(&rn, None, None, None);
            if let Some(arr) = scan_note["findings"].as_array() {
                for f in arr {
                    if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                        let tag = format!("{cat}:{pat}");
                        if !findings.contains(&tag) {
                            findings.push(tag);
                        }
                    }
                }
            }
            Some(rn)
        }
        None => None,
    };

    let input_canon =
        serde_json::to_string(&clean_input).map_err(|e| format!("serialize clean input: {e}"))?;
    let idempotency_seed = format!(
        "{}|{}|{}|{}|{}",
        destination.id,
        input_canon,
        clean_note.as_deref().unwrap_or(""),
        req.read_later,
        req.client_nonce.as_deref().unwrap_or("")
    );
    let idempotency_key = sha256_hex(idempotency_seed.as_bytes());
    let envelope_id = format!("sh_{}", &idempotency_key[..20]);

    // Deduplicate duplicate taps cleanly.
    let existing = load_all_queue_entries()?;
    if let Some(found) = existing
        .into_iter()
        .find(|e| e.envelope.idempotency_key == idempotency_key)
    {
        let diag = found.to_sanitized_diagnostic();
        return Ok(json!({
            "acknowledged": true,
            "durable": true,
            "duplicate_tap": true,
            "diagnostic": diag,
        }));
    }

    let capture_variant = Some(clean_input.capture_variant());
    let envelope = ShareEnvelope {
        schema_version: SHARE_ENVELOPE_SCHEMA_VERSION.to_owned(),
        envelope_id: envelope_id.clone(),
        idempotency_key,
        input: clean_input,
        destination,
        note: clean_note,
        read_later: req.read_later,
        provenance: req.provenance.clone(),
        untrusted_data: true,
        quarantined: !findings.is_empty(),
        injection_findings: findings,
        redaction_applied: redacted,
        redacted_fields,
        capture_variant,
        selection_anchor: None,
        no_full_page_fetch: true,
        profile_id: None,
        profile_version: None,
    };

    let entry = ShareQueueEntry {
        envelope,
        state: QueueEntryState::Pending,
        enqueued_at_unix: req.provenance.captured_at_unix,
    };

    let encoded =
        serde_json::to_vec_pretty(&entry).map_err(|e| format!("encode queue entry: {e}"))?;
    let path = queue_entry_path(&envelope_id)?;
    atomic_write_durable(&path, &encoded)?;

    let diag = entry.to_sanitized_diagnostic();
    Ok(json!({
        "acknowledged": true,
        "durable": true,
        "duplicate_tap": false,
        "diagnostic": diag,
    }))
}

/// Durably enqueue an anchored/profile-bound share capture without forcing full-page fetch (#120, #225).
pub fn enqueue_anchored_share(req: &AnchoredShareRequest) -> Result<Value> {
    let mut base_res = enqueue_share(&req.base)?;
    let envelope_id = base_res["diagnostic"]["envelope_id"]
        .as_str()
        .ok_or("enqueue_share missing envelope_id")?
        .to_owned();
    let mut entry = load_share_queue_entry(&envelope_id)?
        .ok_or_else(|| format!("missing queued share entry '{envelope_id}'"))?;
    let anchor = match &req.selection_anchor {
        Some(a) => {
            let (clean_sel, _) = redact_sensitive_text(&a.selected_text);
            let clean_pre = a.prefix_context.as_deref().map(|s| redact_sensitive_text(s).0);
            let clean_suf = a.suffix_context.as_deref().map(|s| redact_sensitive_text(s).0);
            let clean_url = match a.source_url.as_deref() {
                Some(u) => Some(sanitize_source_url(u, UrlCredentialPolicy::Strip)?.0),
                None => None,
            };
            Some(SelectionAnchor {
                char_start: a.char_start,
                char_end: a.char_end,
                selected_text: clean_sel,
                prefix_context: clean_pre,
                suffix_context: clean_suf,
                section: a.section.clone(),
                source_url: clean_url,
                source_sha256: a.source_sha256.clone(),
            })
        }
        None => None,
    };
    entry.envelope.selection_anchor = anchor;
    entry.envelope.no_full_page_fetch = req.no_full_page_fetch;
    entry.envelope.profile_id = req.profile_id.clone();
    entry.envelope.profile_version = req.profile_version.clone();
    let encoded =
        serde_json::to_vec_pretty(&entry).map_err(|e| format!("encode anchored queue entry: {e}"))?;
    atomic_write_durable(&queue_entry_path(&envelope_id)?, &encoded)?;
    base_res["capture_variant"] = json!(entry.envelope.input.capture_variant().as_str());
    base_res["no_full_page_fetch"] = json!(entry.envelope.no_full_page_fetch);
    base_res["has_selection_anchor"] = json!(entry.envelope.selection_anchor.is_some());
    base_res["profile_id"] = json!(entry.envelope.profile_id);
    base_res["profile_version"] = json!(entry.envelope.profile_version);
    Ok(base_res)
}

/// List all local share queue entries using strictly sanitized diagnostics.
pub fn list_share_queue() -> Result<Value> {
    let entries = load_all_queue_entries()?;
    let mut pending = 0usize;
    let mut saved = 0usize;
    let mut retryable_failure = 0usize;
    let mut items = Vec::with_capacity(entries.len());

    for entry in &entries {
        match entry.state {
            QueueEntryState::Pending => pending += 1,
            QueueEntryState::Saved { .. } => saved += 1,
            QueueEntryState::RetryableFailure { .. } => retryable_failure += 1,
        }
        items.push(entry.to_sanitized_diagnostic());
    }

    Ok(json!({
        "total": entries.len(),
        "counts": {
            "pending": pending,
            "saved": saved,
            "retryable_failure": retryable_failure,
        },
        "items": items,
    }))
}

/// Read the raw stored `ShareQueueEntry` for internal inspection/testing.
pub fn load_share_queue_entry(envelope_id: &str) -> Result<Option<ShareQueueEntry>> {
    let path = queue_entry_path(envelope_id)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path).map_err(|e| format!("read queue entry: {e}"))?;
    let entry: ShareQueueEntry =
        serde_json::from_slice(&raw).map_err(|e| format!("parse queue entry: {e}"))?;
    Ok(Some(entry))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn summarize_envelope_for_datagram(env: &ShareEnvelope) -> (String, Option<String>) {
    let raw = match &env.input {
        ShareInput::Url { url, title } => {
            let head = title.as_deref().unwrap_or(url.as_str());
            match env.note.as_deref() {
                Some(note) => format!("{head} — {note}"),
                None => format!("Saved link: {head}"),
            }
        }
        ShareInput::SelectedText { text, title, .. } => match (title.as_deref(), env.note.as_deref())
        {
            (Some(t), Some(n)) => format!("{t}: {n} | {text}"),
            (None, Some(n)) => format!("{n} | {text}"),
            (Some(t), None) => format!("{t}: {text}"),
            (None, None) => text.clone(),
        },
        ShareInput::Document {
            filename,
            content_text,
            ..
        } => match (env.note.as_deref(), content_text.as_deref()) {
            (Some(n), Some(c)) => format!("{filename}: {n} | {c}"),
            (Some(n), None) => format!("Document {filename}: {n}"),
            (None, Some(c)) => format!("{filename}: {c}"),
            (None, None) => format!("Document {filename}"),
        },
        ShareInput::Unsupported { mime_or_type } => format!("Unsupported {mime_or_type}"),
    };
    let single_line = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let non_empty = if single_line.trim().is_empty() {
        format!("Share {}", env.envelope_id)
    } else {
        single_line
    };
    if non_empty.len() <= MAX_WIRE_PAYLOAD_BYTES {
        (non_empty, None)
    } else {
        (
            truncate_utf8_bytes(&non_empty, MAX_WIRE_PAYLOAD_BYTES),
            Some(raw),
        )
    }
}

/// Drain pending and retryable share-queue entries into the Git-native 256-byte datagram store.
///
/// - Rechecks destination authorization BEFORE syncing. If unauthorized, marks entry
///   `retryable_failure` with `requires_reauth: true` without switching destinations.
/// - If `req.online == false` (airplane mode), marks eligible entries as `retryable_failure`
///   with `code: "offline"` (preserving original capture time and provenance) and makes zero
///   Git mutations.
/// - On reconnection and valid authorization, commits all eligible entries in a single
///   batched Git transaction using the existing 256-byte v2 datagram format + `AuxiliaryRecord`.
pub fn drain_share_queue(req: &ShareDrainRequest) -> Result<Value> {
    let mut entries = load_all_queue_entries()?;
    let eligible_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !matches!(e.state, QueueEntryState::Saved { .. }))
        .map(|(i, _)| i)
        .collect();

    if eligible_indices.is_empty() {
        return Ok(json!({
            "drained": 0,
            "failed": 0,
            "commit": null,
            "diagnostics": [],
        }));
    }

    let mut ready_indices = Vec::new();
    let mut failed_diags = Vec::new();

    for idx in eligible_indices {
        let entry = &mut entries[idx];
        let prev_attempts = match &entry.state {
            QueueEntryState::RetryableFailure { attempts, .. } => *attempts,
            _ => 0,
        };

        // 1. Recheck destination authorization before sync (never silently switch destinations).
        let is_authorized = match &req.authorized_destinations {
            Some(allowed) => allowed.contains(&entry.envelope.destination.id),
            None => entry.envelope.destination.authorized,
        };
        if !is_authorized {
            entry.state = QueueEntryState::RetryableFailure {
                code: "destination_unauthorized".to_owned(),
                sanitized_reason: "destination authorization lost; reauthorization required"
                    .to_owned(),
                attempts: prev_attempts + 1,
                last_attempt_unix: req.now_unix,
                requires_reauth: true,
            };
            let encoded =
                serde_json::to_vec_pretty(entry).map_err(|e| format!("encode entry: {e}"))?;
            atomic_write_durable(&queue_entry_path(&entry.envelope.envelope_id)?, &encoded)?;
            failed_diags.push(entry.to_sanitized_diagnostic());
            continue;
        }

        // 2. Airplane mode / offline check: retain durable local queue item safely.
        if !req.online {
            entry.state = QueueEntryState::RetryableFailure {
                code: "offline".to_owned(),
                sanitized_reason: "offline or airplane mode; queued for retry on reconnect"
                    .to_owned(),
                attempts: prev_attempts + 1,
                last_attempt_unix: req.now_unix,
                requires_reauth: false,
            };
            let encoded =
                serde_json::to_vec_pretty(entry).map_err(|e| format!("encode entry: {e}"))?;
            atomic_write_durable(&queue_entry_path(&entry.envelope.envelope_id)?, &encoded)?;
            failed_diags.push(entry.to_sanitized_diagnostic());
            continue;
        }

        ready_indices.push(idx);
    }

    if ready_indices.is_empty() {
        return Ok(json!({
            "drained": 0,
            "failed": failed_diags.len(),
            "commit": null,
            "diagnostics": failed_diags,
        }));
    }

    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    // Crash-recovery idempotence (#308 Contract 2): reconcile any queued envelope already committed
    // in `base_commit` (e.g., crash after `capture_local` before rewriting queue file) with zero duplicate nodes.
    let existing_aux = crate::provenance::load_all_auxiliary(&base_commit).unwrap_or_default();
    let committed_by_envelope: Map<String, u32> = existing_aux
        .iter()
        .filter_map(|(&nid, aux)| aux.external_id.as_ref().map(|eid| (eid.clone(), nid)))
        .collect();

    let mut reconciled_diags = Vec::new();
    let mut pending_to_commit = Vec::new();
    for &idx in &ready_indices {
        let env_id = entries[idx].envelope.envelope_id.clone();
        if let Some(&existing_nid) = committed_by_envelope.get(&env_id) {
            let entry = &mut entries[idx];
            entry.state = QueueEntryState::Saved {
                commit_oid: base_commit.clone(),
                branch: req.branch.clone(),
                node_id: existing_nid,
                saved_at_unix: req.now_unix,
            };
            let encoded = serde_json::to_vec_pretty(entry)
                .map_err(|e| format!("encode reconciled saved entry: {e}"))?;
            atomic_write_durable(&queue_entry_path(&env_id)?, &encoded)?;
            reconciled_diags.push(entry.to_sanitized_diagnostic());
        } else {
            pending_to_commit.push(idx);
        }
    }

    if pending_to_commit.is_empty() {
        let mut all_diags = reconciled_diags.clone();
        all_diags.extend(failed_diags.clone());
        let work_status = if !failed_diags.is_empty() {
            "incomplete"
        } else if reconciled_diags.is_empty() {
            "empty"
        } else {
            "complete"
        };
        return Ok(json!({
            "drained": 0,
            "reconciled_after_crash": reconciled_diags.len(),
            "failed": failed_diags.len(),
            "commit": base_commit,
            "branch": req.branch,
            "work_status": work_status,
            "diagnostics": all_diags,
        }));
    }

    let mut next_node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_source_id = snap.graph.sources.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_time_id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;

    let mut source_by_val: Map<String, u32> = snap
        .graph
        .sources
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut time_by_val: Map<String, u32> = snap
        .graph
        .times
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();

    let mut new_sources = Map::new();
    let mut new_times = Map::new();
    let mut nodes = Vec::new();
    let mut auxiliary = Map::new();
    let mut assigned: Vec<(usize, u32)> = Vec::new();

    for &idx in &pending_to_commit {
        let env = &entries[idx].envelope;
        let node_id = next_node_id;
        next_node_id += 1;

        let source_label = format!(
            "share:{}:{}",
            env.provenance.platform, env.provenance.client_id
        );
        let source_id = if let Some(&id) = source_by_val.get(&source_label) {
            id
        } else {
            let id = next_source_id;
            next_source_id += 1;
            source_by_val.insert(source_label.clone(), id);
            new_sources.insert(id, source_label);
            id
        };

        let time_label = env.provenance.captured_at.clone();
        let time_id = if let Some(&id) = time_by_val.get(&time_label) {
            id
        } else {
            let id = next_time_id;
            next_time_id += 1;
            time_by_val.insert(time_label.clone(), id);
            new_times.insert(id, time_label);
            id
        };

        let (payload, long_body) = summarize_envelope_for_datagram(env);

        let mut metadata = Map::new();
        // Default to private/confidential storage (zero automatic disclosure).
        metadata.insert(
            "sensitivity".into(),
            if env.destination.is_private { 2 } else { 1 },
        );
        metadata.insert(
            "node_kind".into(),
            match env.input {
                ShareInput::Url { .. } => 6,      // Reference
                ShareInput::Document { .. } => 6, // Reference
                ShareInput::SelectedText { .. } => 0, // Note
                ShareInput::Unsupported { .. } => 0,
            },
        );
        metadata.insert(
            "source_kind".into(),
            match env.input {
                ShareInput::Document { .. } => 2, // Document
                ShareInput::Url { .. } => 3,      // Publication
                _ => 0,                           // Personal
            },
        );

        let mut aux = match long_body {
            Some(lb) => AuxiliaryRecord::with_long_body(node_id, Some(env.envelope_id.clone()), lb),
            None => AuxiliaryRecord {
                node_id,
                external_id: Some(env.envelope_id.clone()),
                ..Default::default()
            },
        };
        aux.metadata.insert(
            AUX_SHARE_KEY.into(),
            serde_json::to_value(env).map_err(|e| format!("serialize share aux: {e}"))?,
        );

        // If this share carries a URL (or read_later flag), also populate a reading_list_entry
        // so #120 share sheet and #121 conversational capture are equivalent entry points!
        if let Some(url_str) = match &env.input {
            ShareInput::Url { url, .. } => Some(url.as_str()),
            ShareInput::SelectedText { source_url, .. } => source_url.as_deref(),
            ShareInput::Document { source_url, .. } => source_url.as_deref(),
            ShareInput::Unsupported { .. } => None,
        } {
            let title = match &env.input {
                ShareInput::Url { title, .. } => title.clone(),
                ShareInput::SelectedText { title, .. } => title.clone(),
                ShareInput::Document { filename, .. } => Some(filename.clone()),
                ShareInput::Unsupported { .. } => None,
            };
            if let Ok(rl_val) = crate::reading_list::build_reading_entry_value(
                url_str,
                title,
                env.note.clone(),
                &env.provenance.captured_at,
                env.provenance.captured_at_unix,
                &env.provenance.client_id,
                "share_sheet",
                req.scope.clone(),
                env.destination.is_private,
                None,
                &env.idempotency_key,
            ) {
                aux.metadata
                    .insert(crate::reading_list::AUX_READING_LIST_KEY.into(), rl_val);
            }
        }

        auxiliary.insert(node_id, aux);
        nodes.push(Input {
            id: node_id,
            payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: Context {
                provenance: format!(
                    "share_sheet:{}:{}:{}",
                    env.provenance.platform, env.provenance.client_id, env.envelope_id
                ),
                labels: Set::new(),
                edges: Vec::new(),
            },
            replaces: false,
        });
        assigned.push((idx, node_id));
    }

    let capture_req = Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary,
        nodes,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };

    let committed = capture_local(capture_req)?;
    let commit_oid = committed["commit"]
        .as_str()
        .ok_or("capture_local missing commit oid")?
        .to_owned();

    let mut saved_diags = Vec::with_capacity(assigned.len());
    for (idx, node_id) in assigned {
        let entry = &mut entries[idx];
        entry.state = QueueEntryState::Saved {
            commit_oid: commit_oid.clone(),
            branch: req.branch.clone(),
            node_id,
            saved_at_unix: req.now_unix,
        };
        let encoded =
            serde_json::to_vec_pretty(entry).map_err(|e| format!("encode saved entry: {e}"))?;
        atomic_write_durable(&queue_entry_path(&entry.envelope.envelope_id)?, &encoded)?;
        saved_diags.push(entry.to_sanitized_diagnostic());
    }

    let mut all_diags = reconciled_diags.clone();
    all_diags.extend(saved_diags);
    all_diags.extend(failed_diags.clone());
    let work_status = if !failed_diags.is_empty() {
        "incomplete"
    } else {
        "complete"
    };

    Ok(json!({
        "drained": pending_to_commit.len(),
        "reconciled_after_crash": reconciled_diags.len(),
        "failed": failed_diags.len(),
        "commit": commit_oid,
        "branch": req.branch,
        "work_status": work_status,
        "diagnostics": all_diags,
    }))
}
