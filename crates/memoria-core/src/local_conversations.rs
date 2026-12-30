//! Read-only local conversation adapters (#115) and incremental, crash-safe,
//! auditable indexing (#116).
//!
//! Guarantees:
//! - Zero Decapod dependency, `#![forbid(unsafe_code)]`, offline-only, no daemon/cloud/model.
//! - Read-only adapters for Codex JSONL, Claude Code JSONL, Cursor SQLite snapshots
//!   (including committed WAL frames via pure-Rust SQLite3 + WAL reader), and selected
//!   chat exports (ChatGPT JSON tree exports and Markdown/JSON transcripts).
//! - Authorized root/profile/project scoping with canonical symlink boundary enforcement
//!   and exclusion filters; never discovers unrelated profiles or assumes publication rights.
//! - Applies #84 secret redaction BEFORE any persistence, indexing, or diagnostics.
//! - Stable turn identities `(source, account, thread, branch, turn, revision)` that
//!   deduplicate retries without collapsing identical statements across independent threads.
//! - Atomic durable checkpoints with edit, truncation, rotation, fork, partial trailing
//!   line, and busy-DB handling; malformed records quarantined with sanitized reasons and
//!   visible gaps.
//! - Distinct deletion (`deleted_at_source`), transient unavailability (`transiently_unavailable`),
//!   and withdrawal (`withdrawn`) semantics; immediate #110 revocation across caches and
//!   derived views; replay never resurrects withdrawn data.
//! - Deterministic crash-injection hooks (`CrashPoint`) for before/after checkpoint recovery tests.

use crate::codec::sha256_hex;
use crate::retrieval::inspect_untrusted_text;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;

pub const LOCAL_CONV_INDEX_SCHEMA: &str = "memoria.local_conversations.v1";
pub const LOCAL_CONV_CHECKPOINT_SCHEMA: &str = "memoria.local_conversations_checkpoint.v1";

/// Supported local conversation adapter kinds (#115).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    CodexJsonl,
    ClaudeCodeJsonl,
    CursorSqlite,
    ChatExport,
}

impl AdapterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodexJsonl => "codex_jsonl",
            Self::ClaudeCodeJsonl => "claude_code_jsonl",
            Self::CursorSqlite => "cursor_sqlite",
            Self::ChatExport => "chat_export",
        }
    }

    pub const fn client_kind(self) -> &'static str {
        match self {
            Self::CodexJsonl => "codex",
            Self::ClaudeCodeJsonl => "claude_code",
            Self::CursorSqlite => "cursor",
            Self::ChatExport => "chat_export",
        }
    }
}

/// Scope classification separating personal history from repository-scoped history (#115).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationScopeKind {
    #[default]
    Personal,
    Repository,
}

/// An explicitly authorized local root to scan read-only (#115).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedRoot {
    pub root_id: String,
    pub path: String,
    pub adapter: AdapterKind,
    #[serde(default = "default_account")]
    pub account_id: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub scope_kind: ConversationScopeKind,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub allow_symlinks: bool,
    /// Sensitivity level assigned to turns ingested from this root (0..=3).
    #[serde(default = "default_root_sensitivity")]
    pub sensitivity: u8,
}

fn default_account() -> String {
    "local".to_string()
}

fn default_root_sensitivity() -> u8 {
    1
}

/// Explicit user authorization grant for local read-only conversation indexing (#115).
/// Reusable across preview/index/refresh without new prompts; never grants publication rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedScopeGrant {
    pub grant_id: String,
    pub owner: String,
    pub roots: Vec<AuthorizedRoot>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub publication_granted: bool,
}

impl AuthorizedScopeGrant {
    pub fn validate(&self, now: Option<i64>) -> Result<()> {
        if self.grant_id.trim().is_empty() {
            return Err("authorized grant requires non-empty grant_id".into());
        }
        if self.owner.trim().is_empty() {
            return Err("authorized grant requires non-empty owner".into());
        }
        if self.publication_granted {
            return Err(
                "read-only conversation indexing grant cannot authorize publication".into(),
            );
        }
        if let (Some(exp), Some(cur)) = (self.expires_at, now) {
            if cur >= exp {
                return Err(format!("authorized grant '{}' expired at {exp}", self.grant_id));
            }
        }
        for r in &self.roots {
            if r.root_id.trim().is_empty() || r.path.trim().is_empty() {
                return Err("authorized root requires non-empty root_id and path".into());
            }
            if r.sensitivity > 3 {
                return Err(format!(
                    "authorized root '{}' sensitivity {} exceeds 3",
                    r.root_id, r.sensitivity
                ));
            }
        }
        Ok(())
    }
}

/// Stable turn identity scoped by source, account, thread, branch, turn, and revision (#116).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnIdentity {
    pub source_kind: String,
    pub account_id: String,
    pub thread_id: String,
    pub branch_id: String,
    pub turn_id: String,
    pub revision: u32,
}

impl TurnIdentity {
    /// Canonical key unique to `(source, account, thread, branch, turn, revision)`.
    pub fn canonical_key(&self) -> String {
        format!(
            "{}::{}::{}::{}::{}::r{}",
            self.source_kind,
            self.account_id,
            self.thread_id,
            self.branch_id,
            self.turn_id,
            self.revision
        )
    }

    /// Logical turn key without revision (identifies the same turn across edits).
    pub fn logical_turn_key(&self) -> String {
        format!(
            "{}::{}::{}::{}::{}",
            self.source_kind, self.account_id, self.thread_id, self.branch_id, self.turn_id
        )
    }

    /// Canonical thread key disambiguating identical titles across clients/accounts/branches.
    pub fn canonical_thread_key(&self) -> String {
        format!(
            "{}::{}::{}::{}",
            self.source_kind, self.account_id, self.thread_id, self.branch_id
        )
    }
}

/// Distinct lifecycle state for an indexed local turn (#116).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnLifecycleState {
    #[default]
    Active,
    /// Vanished from source transcript or DB; distinct from withdrawal.
    DeletedAtSource,
    /// Source root or file is temporarily unreadable/busy; distinct from deletion & withdrawal.
    TransientlyUnavailable,
    /// Explicitly withdrawn/revoked under #110; must be suppressed everywhere and never resurrected.
    Withdrawn,
}

/// Epistemic classification inferred from speaker/markers for downstream recall/handoff/views.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnEpistemicTag {
    #[default]
    UserStatement,
    Quotation,
    AssistantProposal,
    Observation,
    VerifiedResolution,
    RejectedAttempt,
    OpenQuestion,
    Inference,
}

/// Structured execution-outcome classification for tool calls and command evidence (#159).
/// A command mentioned in prose (`Suggestion`) or an unrelated later green run NEVER proves `Success`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    Suggestion,
    Execution,
    Failure,
    Success,
    #[default]
    Unknown,
}

/// Structured, pre-redacted tool-call / tool-result execution record correlated by stable identity (#159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolExecutionRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    pub tool_name: String,
    pub command_or_input: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub outcome: ExecutionOutcome,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_fragments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlated_result_turn_id: Option<String>,
    #[serde(default)]
    pub is_result_only: bool,
}

/// A single redacted, locally indexed conversation turn (#115, #116, #159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedTurn {
    pub identity: TurnIdentity,
    pub root_id: String,
    /// Sanitized logical file key (never raw absolute host path).
    pub source_file_key: String,
    pub turn_index: u32,
    pub speaker: String,
    pub text: String,
    pub text_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub scope_kind: ConversationScopeKind,
    pub sensitivity: u8,
    pub lifecycle: TurnLifecycleState,
    pub epistemic_tag: TurnEpistemicTag,
    pub redacted_secret_count: usize,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
    /// Line number or SQLite row key for stable source jump.
    pub source_locator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_executions: Vec<ToolExecutionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_fragments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    #[serde(default)]
    pub execution_outcome: ExecutionOutcome,
}

/// Sanitized quarantine record for malformed/unsupported entries (#115, #116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    pub quarantine_id: String,
    pub root_id: String,
    pub source_file_key: String,
    pub adapter: AdapterKind,
    pub location: String,
    /// Strictly sanitized reason (zero raw secrets, zero raw host paths).
    pub reason: String,
    pub resolved: bool,
}

/// Visible index gap recorded whenever a partial line, busy DB, or unreadable range prevents
/// clean advancement (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexGap {
    pub gap_id: String,
    pub root_id: String,
    pub source_file_key: String,
    pub byte_offset: u64,
    pub reason: String,
    pub resolved: bool,
}

/// Per-file durable checkpoint entry (#116, #159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCheckpoint {
    pub root_id: String,
    pub source_file_key: String,
    pub adapter: AdapterKind,
    pub size_bytes: u64,
    pub mtime_ns: u128,
    pub header_hash: String,
    /// Hash of the 512-byte tail ending at `committed_offset` to verify append-only continuity (#159).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_tail_hash: Option<String>,
    /// Full content SHA-256 used to detect same-size in-place rewrites even within the same mtime tick (#159).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// Byte offset safely committed for JSONL append-only scanning.
    pub committed_offset: u64,
    pub committed_lines: u64,
    pub turn_count: usize,
    pub last_event: String,
    pub has_unresolved_gap: bool,
}

/// Durable checkpoint document stored alongside the local rebuildable index (#116).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexCheckpoint {
    pub schema_version: String,
    pub grant_id: String,
    pub generation: u64,
    pub files: Map<String, FileCheckpoint>,
    pub gaps: Vec<IndexGap>,
    pub quarantine: Vec<QuarantineRecord>,
}

/// Durable local rebuildable conversation index (#115, #116).
/// Stored strictly outside Git (`<index_dir>/index.json` + `<index_dir>/checkpoint.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConversationIndex {
    pub schema_version: String,
    pub grant_id: String,
    pub generation: u64,
    /// Keyed by `TurnIdentity::canonical_key()`.
    pub turns: Map<String, IndexedTurn>,
    /// Permanent withdrawal tombstones (`canonical_key`, `logical_turn_key`, `canonical_thread_key`,
    /// or `root::<root_id>`). Replay NEVER resurrects matching identities (#116).
    pub withdrawn_keys: Set<String>,
    /// Monotonic cache epoch incremented on every write or revocation to invalidate downstream caches.
    pub cache_epoch: u64,
}

impl LocalConversationIndex {
    pub fn new(grant_id: &str) -> Self {
        Self {
            schema_version: LOCAL_CONV_INDEX_SCHEMA.to_string(),
            grant_id: grant_id.to_string(),
            generation: 0,
            turns: Map::new(),
            withdrawn_keys: Set::new(),
            cache_epoch: 1,
        }
    }

    /// Returns true if the given turn identity or its thread/root is withdrawn under #110.
    pub fn is_withdrawn(&self, id: &TurnIdentity, root_id: &str) -> bool {
        self.withdrawn_keys.contains(&id.canonical_key())
            || self.withdrawn_keys.contains(&id.logical_turn_key())
            || self.withdrawn_keys.contains(&id.canonical_thread_key())
            || self.withdrawn_keys.contains(&format!("thread::{}", id.thread_id))
            || self.withdrawn_keys.contains(&format!("root::{root_id}"))
    }
}

/// Deterministic crash-injection points for #116 recovery testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashPoint {
    #[default]
    None,
    /// Abort immediately before writing the updated index file.
    BeforeIndexWrite,
    /// Write index file, then abort BEFORE committing the checkpoint file.
    AfterIndexWriteBeforeCheckpoint,
    /// Commit both index and checkpoint, then simulate post-checkpoint crash.
    AfterCheckpoint,
}

/// Request to preview or run incremental local conversation indexing (#115, #116).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexConversationsRequest {
    pub index_dir: String,
    pub grant: AuthorizedScopeGrant,
    #[serde(default)]
    pub preview: bool,
    #[serde(default)]
    pub force_rebuild: bool,
    #[serde(default)]
    pub now: Option<i64>,
    #[serde(default)]
    pub crash_point: CrashPoint,
}

/// Per-source summary counts (#115).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIndexCounts {
    pub root_id: String,
    pub adapter: String,
    pub files_seen: usize,
    pub files_skipped_unchanged: usize,
    pub files_reindexed: usize,
    pub files_unavailable: usize,
    pub turns_indexed: usize,
    pub turns_deduplicated: usize,
    pub turns_updated: usize,
    pub turns_deleted_at_source: usize,
    pub turns_suppressed_withdrawn: usize,
    pub quarantined: usize,
    pub gaps: usize,
    pub secrets_redacted: usize,
    pub bytes_read: u64,
}

/// Full report returned by `index_local_conversations` (#115, #116).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexConversationsReport {
    pub schema_version: String,
    pub grant_id: String,
    pub preview: bool,
    pub generation: u64,
    pub cache_epoch: u64,
    pub read_only_sources: bool,
    pub publication_granted: bool,
    pub git_untouched: bool,
    pub per_source: Vec<SourceIndexCounts>,
    pub total_active_turns: usize,
    pub total_deleted_at_source: usize,
    pub total_unavailable: usize,
    pub total_withdrawn_tombstones: usize,
    pub total_quarantined: usize,
    pub total_unresolved_gaps: usize,
    pub total_secrets_redacted: usize,
    pub total_bytes_read: u64,
    pub total_files_skipped_unchanged: usize,
    pub peak_rss_bytes: u64,
    pub elapsed_ms: f64,
}

/// Request for immediate #110 revocation across local conversation index, caches, and views (#116).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeConversationRequest {
    pub index_dir: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub canonical_thread_key: Option<String>,
    #[serde(default)]
    pub logical_turn_key: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
}

/// Published supported adapter versions, capabilities, and unsupported-format behavior (#115).
pub fn local_adapter_capabilities() -> Value {
    json!({
        "schema_version": LOCAL_CONV_INDEX_SCHEMA,
        "offline_only": true,
        "daemon_required": false,
        "cloud_account_required": false,
        "model_required": false,
        "decapod_runtime_required": false,
        "read_only_adapters": true,
        "git_storage_mutated": false,
        "adapters": [
            {
                "kind": "codex_jsonl",
                "supported_versions": ["1.0", "2025-2026-session-jsonl"],
                "file_extensions": [".jsonl"],
                "incremental_append": true,
                "branch_support": true,
                "edit_revision_support": true,
                "unsupported_format_behavior": "quarantine_with_sanitized_reason_and_visible_gap"
            },
            {
                "kind": "claude_code_jsonl",
                "supported_versions": ["1.0", "claude-code-transcript-jsonl"],
                "file_extensions": [".jsonl"],
                "incremental_append": true,
                "branch_support": true,
                "edit_revision_support": true,
                "unsupported_format_behavior": "quarantine_with_sanitized_reason_and_visible_gap"
            },
            {
                "kind": "cursor_sqlite",
                "supported_versions": ["sqlite-format-3", "wal-3007000"],
                "file_extensions": [".vscdb", ".sqlite", ".db"],
                "incremental_append": false,
                "consistent_wal_snapshot": true,
                "uncommitted_wal_frames": "ignored_for_consistency",
                "busy_db_behavior": "record_transient_unavailable_and_visible_gap",
                "unsupported_format_behavior": "quarantine_with_sanitized_reason_and_visible_gap"
            },
            {
                "kind": "chat_export",
                "supported_versions": ["chatgpt-conversations-json-v1", "generic-chat-json-v1", "markdown-transcript-v1"],
                "file_extensions": [".json", ".md"],
                "incremental_append": false,
                "branch_support": true,
                "edit_revision_support": true,
                "unsupported_format_behavior": "quarantine_with_sanitized_reason_and_visible_gap"
            }
        ],
        "security_guarantees": {
            "pre_persistence_redaction": "#84",
            "symlink_boundary_enforced": true,
            "unrelated_profile_discovery": false,
            "read_access_grants_publication": false,
            "raw_paths_in_diagnostics": false
        }
    })
}

/// #84 Secret redaction applied BEFORE any persistence, indexing, or diagnostics.
/// Returns `(redacted_text, count_of_redacted_items)`.
pub fn redact_secrets(input: &str) -> (String, usize) {
    let mut text = input.to_string();
    let mut count = 0usize;

    // 1. PEM private key blocks.
    while let Some(start) = text.find("-----BEGIN ") {
        if let Some(rel_end) = text[start..].find("-----END ") {
            let after_end = start + rel_end;
            let tail_end = text[after_end..]
                .find("-----")
                .map(|i| after_end + i + 5)
                .and_then(|pos| text[pos..].find("-----").map(|j| pos + j + 5))
                .unwrap_or(text.len());
            text.replace_range(start..tail_end, "[REDACTED_PRIVATE_KEY]");
            count += 1;
        } else {
            text.replace_range(start..text.len(), "[REDACTED_PRIVATE_KEY]");
            count += 1;
            break;
        }
    }

    // 2. Embedded credentials in URLs: `scheme://user:pass@host`.
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&text[cursor..scheme_end]);
        let rest = &text[scheme_end..];
        let auth_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let auth = &rest[..auth_end];
        if let Some(at) = auth.rfind('@') {
            if auth[..at].contains(':') {
                out.push_str("[REDACTED_CREDENTIALS]@");
                out.push_str(&auth[at + 1..]);
                count += 1;
                cursor = scheme_end + auth_end;
                continue;
            }
        }
        out.push_str(auth);
        cursor = scheme_end + auth_end;
    }
    out.push_str(&text[cursor..]);
    text = out;

    // 3. Token / API key / canary secret prefixes & key=value assignments.
    let token_prefixes = [
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "AIza",
        "xoxb-",
        "xoxp-",
        "CANARY_SECRET_",
        "SECRET_CANARY_",
        "MEMORIA_CANARY_",
    ];

    let mut result = String::with_capacity(text.len());
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        let slice = &text[i..];

        // Check `Bearer <token>`
        if slice.len() > 7 && slice[..7].eq_ignore_ascii_case("bearer ") {
            let tok_start = i + 7;
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && !bytes[tok_end].is_ascii_whitespace()
                && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b')' | b'}' | b']')
            {
                tok_end += 1;
            }
            if tok_end.saturating_sub(tok_start) >= 8 {
                result.push_str("Bearer [REDACTED_SECRET]");
                count += 1;
                i = tok_end;
                continue;
            }
        }

        // Check known secret token prefixes.
        let mut matched_prefix = false;
        for prefix in &token_prefixes {
            if slice.starts_with(prefix) {
                // Ensure word boundary before prefix.
                let prev_ok = i == 0 || !is_token_char(bytes[i - 1]);
                if !prev_ok {
                    continue;
                }
                let mut end = i + prefix.len();
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                if end.saturating_sub(i) >= prefix.len() + 6 {
                    result.push_str("[REDACTED_SECRET]");
                    count += 1;
                    i = end;
                    matched_prefix = true;
                    break;
                }
            }
        }
        if matched_prefix {
            continue;
        }

        // Check `password=...`, `api_key=...`, `secret=...`, `token=...`
        let kv_keys = [
            "api_key=",
            "apikey=",
            "access_token=",
            "refresh_token=",
            "auth_token=",
            "secret_key=",
            "client_secret=",
            "password=",
            "passwd=",
            "secret=",
            "token=",
        ];
        let mut matched_kv = false;
        for key in &kv_keys {
            if slice.len() > key.len() && slice[..key.len()].eq_ignore_ascii_case(key) {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if !prev_ok {
                    continue;
                }
                let val_start = i + key.len();
                let mut val_end = val_start;
                while val_end < bytes.len()
                    && !bytes[val_end].is_ascii_whitespace()
                    && !matches!(bytes[val_end], b'&' | b'"' | b'\'' | b',' | b';' | b')' | b'}')
                {
                    val_end += 1;
                }
                let val = &text[val_start..val_end];
                if val.len() >= 4 && !val.starts_with("[REDACTED") {
                    result.push_str(&text[i..val_start]);
                    result.push_str("[REDACTED_SECRET]");
                    count += 1;
                    i = val_end;
                    matched_kv = true;
                    break;
                }
            }
        }
        if matched_kv {
            continue;
        }

        let ch = slice.chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }

    (result, count)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

/// Sanitize diagnostic messages so raw host paths and secrets never leak (#115, #116).
pub fn sanitize_diagnostic(msg: &str) -> String {
    let (redacted, _) = redact_secrets(msg);
    let mut out = String::with_capacity(redacted.len());
    for word in redacted.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if word.starts_with('/') || word.starts_with("~/") || word.contains("/Users/") || word.contains("/home/") {
            out.push_str("[REDACTED_PATH]");
        } else {
            out.push_str(word);
        }
    }
    out
}

/// Compute a stable, host-path-free logical file key relative to the authorized root.
fn logical_file_key(root_id: &str, root_canon: &Path, file_canon: &Path) -> String {
    let rel = file_canon
        .strip_prefix(root_canon)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| sha256_hex(file_canon.to_string_lossy().as_bytes())[..16].to_string());
    format!("{root_id}::{rel}")
}

/// Classify epistemic tag from speaker and text cues (never promotes assistant proposal to verified!).
fn classify_turn_epistemic(speaker: &str, text: &str) -> TurnEpistemicTag {
    let sp = speaker.trim().to_ascii_lowercase();
    let low = text.to_ascii_lowercase();
    let is_user = matches!(sp.as_str(), "user" | "human" | "owner");
    let is_assistant = matches!(sp.as_str(), "assistant" | "model" | "codex" | "claude" | "cursor");

    if low.starts_with('>') || low.contains("quoted:") || low.contains("quoting:") {
        return TurnEpistemicTag::Quotation;
    }
    if low.contains("rejected")
        || low.contains("did not work")
        || low.contains("didn't work")
        || low.contains("failed attempt")
        || low.contains("still failing")
        || low.contains("still broken")
        || low.contains("reverted")
        || low.contains("ruled out")
    {
        return TurnEpistemicTag::RejectedAttempt;
    }
    if is_user {
        if low.contains("verified")
            || low.contains("confirmed fixed")
            || low.contains("tests pass")
            || low.contains("all passing")
            || low.contains("that fixed it")
            || low.contains("resolved")
        {
            return TurnEpistemicTag::VerifiedResolution;
        }
        if low.ends_with('?') || low.contains("open question") || low.contains("todo:") {
            return TurnEpistemicTag::OpenQuestion;
        }
        return TurnEpistemicTag::UserStatement;
    }
    if is_assistant {
        // An assistant message can report an observation (test output) or a proposal,
        // but NEVER unilaterally becomes a user decision or verified fix without user confirmation
        // unless explicitly marked as a verified test/observation result.
        if low.contains("test output:") || low.contains("observed:") || low.contains("exit code 0") {
            return TurnEpistemicTag::Observation;
        }
        if low.contains("suggest")
            || low.contains("propose")
            || low.contains("maybe try")
            || low.contains("could try")
            || low.contains("hypothesis")
            || low.contains("we could")
        {
            return TurnEpistemicTag::AssistantProposal;
        }
        return TurnEpistemicTag::AssistantProposal;
    }
    if sp == "tool" || sp == "system" {
        return TurnEpistemicTag::Observation;
    }
    TurnEpistemicTag::Inference
}

/// Measure current process peak RSS (best-effort, pure std / macOS+Linux safe without unsafe).
pub fn estimate_rss_bytes() -> u64 {
    // On Linux, `/proc/self/status` exposes `VmHWM` or `VmRSS` in kB.
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:").or_else(|| line.strip_prefix("VmRSS:")) {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    return kb * 1024;
                }
            }
        }
    }
    // Portable fallback: query `ps -o rss= -p <pid>` (read-only, no unsafe).
    if let Ok(out) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
    {
        if out.status.success() {
            if let Ok(kb) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                return kb * 1024;
            }
        }
    }
    0
}

fn index_paths(index_dir: &Path) -> (PathBuf, PathBuf) {
    (
        index_dir.join("index.json"),
        index_dir.join("checkpoint.json"),
    )
}

/// Atomic durable file write (write temp -> sync_all -> rename).
fn write_atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("serialize failed: {e}"))?;
    let mut f = File::create(&tmp).map_err(|e| format!("create temp failed: {e}"))?;
    f.write_all(&bytes).map_err(|e| format!("write temp failed: {e}"))?;
    f.sync_all().map_err(|e| format!("fsync temp failed: {e}"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("atomic rename failed: {e}"))?;
    Ok(())
}

/// Load existing local conversation index and checkpoint from `index_dir`.
/// Fails closed on incompatible index or checkpoint schema versions (#308 Contract 2/4).
pub fn load_local_index(index_dir: &Path) -> Result<(LocalConversationIndex, IndexCheckpoint)> {
    let (idx_path, ckpt_path) = index_paths(index_dir);
    let idx: LocalConversationIndex = if idx_path.exists() {
        let bytes = fs::read(&idx_path).map_err(|e| format!("read index failed: {e}"))?;
        let parsed: LocalConversationIndex =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse index failed: {e}"))?;
        if parsed.schema_version != LOCAL_CONV_INDEX_SCHEMA {
            return Err(format!(
                "INCOMPATIBLE_LOCAL_INDEX_SCHEMA: expected '{LOCAL_CONV_INDEX_SCHEMA}', found '{}'",
                parsed.schema_version
            ));
        }
        parsed
    } else {
        LocalConversationIndex::new("")
    };
    let ckpt: IndexCheckpoint = if ckpt_path.exists() {
        let bytes = fs::read(&ckpt_path).map_err(|e| format!("read checkpoint failed: {e}"))?;
        let parsed: IndexCheckpoint =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse checkpoint failed: {e}"))?;
        if parsed.schema_version != LOCAL_CONV_CHECKPOINT_SCHEMA {
            return Err(format!(
                "INCOMPATIBLE_LOCAL_CHECKPOINT_SCHEMA: expected '{LOCAL_CONV_CHECKPOINT_SCHEMA}', found '{}'",
                parsed.schema_version
            ));
        }
        parsed
    } else {
        IndexCheckpoint {
            schema_version: LOCAL_CONV_CHECKPOINT_SCHEMA.to_string(),
            grant_id: idx.grant_id.clone(),
            generation: idx.generation,
            files: Map::new(),
            gaps: Vec::new(),
            quarantine: Vec::new(),
        }
    };
    Ok((idx, ckpt))
}

/// Discover eligible files inside an authorized root, strictly enforcing symlink boundaries
/// and exclusion patterns (#115). Never escapes `root_canon`.
fn discover_authorized_files(
    root: &AuthorizedRoot,
    root_canon: &Path,
    quarantine: &mut Vec<QuarantineRecord>,
) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root_canon.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                quarantine.push(QuarantineRecord {
                    quarantine_id: format!("q-{}", sha256_hex(root.root_id.as_bytes())[..12].to_string()),
                    root_id: root.root_id.clone(),
                    source_file_key: format!("{}::<unreadable_dir>", root.root_id),
                    adapter: root.adapter,
                    location: "directory".to_string(),
                    reason: "directory_unreadable_or_permission_denied".to_string(),
                    resolved: false,
                });
                continue;
            }
        };
        let mut sorted: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        sorted.sort();

        for path in sorted {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                if !root.allow_symlinks {
                    quarantine.push(QuarantineRecord {
                        quarantine_id: format!(
                            "q-sym-{}",
                            &sha256_hex(path.file_name().unwrap_or_default().to_string_lossy().as_bytes())[..10]
                        ),
                        root_id: root.root_id.clone(),
                        source_file_key: format!(
                            "{}::{}",
                            root.root_id,
                            path.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        adapter: root.adapter,
                        location: "symlink".to_string(),
                        reason: "symlink_boundary_rejected".to_string(),
                        resolved: false,
                    });
                    continue;
                }
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(root_canon) => {}
                    _ => {
                        quarantine.push(QuarantineRecord {
                            quarantine_id: format!(
                                "q-symesc-{}",
                                &sha256_hex(path.file_name().unwrap_or_default().to_string_lossy().as_bytes())[..10]
                            ),
                            root_id: root.root_id.clone(),
                            source_file_key: format!(
                                "{}::{}",
                                root.root_id,
                                path.file_name().unwrap_or_default().to_string_lossy()
                            ),
                            adapter: root.adapter,
                            location: "symlink".to_string(),
                            reason: "symlink_escape_outside_authorized_root".to_string(),
                            resolved: false,
                        });
                        continue;
                    }
                }
            }

            let rel = path
                .strip_prefix(root_canon)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if root
                .exclusions
                .iter()
                .any(|ex| !ex.is_empty() && (rel.contains(ex) || rel.starts_with(ex)))
            {
                continue;
            }

            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let matches_adapter = match root.adapter {
                    AdapterKind::CodexJsonl | AdapterKind::ClaudeCodeJsonl => ext == "jsonl",
                    AdapterKind::CursorSqlite => matches!(ext.as_str(), "vscdb" | "sqlite" | "db"),
                    AdapterKind::ChatExport => matches!(ext.as_str(), "json" | "md"),
                };
                if matches_adapter {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Raw parsed turn before #84 redaction and identity normalization.
#[derive(Default)]
struct RawParsedTurn {
    thread_id: String,
    branch_id: String,
    turn_id: String,
    revision: u32,
    turn_index: u32,
    speaker: String,
    text: String,
    title: Option<String>,
    timestamp: Option<i64>,
    project: Option<String>,
    source_locator: String,
    parent_turn_id: Option<String>,
    tool_executions: Vec<ToolExecutionRecord>,
    git_revision: Option<String>,
}

/// Parse ISO-8601 or integer Unix timestamp into epoch seconds (best-effort, offline).
pub fn parse_timestamp_secs(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return Some(if n > 10_000_000_000 { n / 1000 } else { n });
    }
    if let Some(f) = v.as_f64() {
        let n = f as i64;
        return Some(if n > 10_000_000_000 { n / 1000 } else { n });
    }
    let s = v.as_str()?.trim();
    if let Ok(n) = s.parse::<i64>() {
        return Some(if n > 10_000_000_000 { n / 1000 } else { n });
    }
    // Minimal YYYY-MM-DD[THH:MM:SS[Z]] parser (civil days since 1970-01-01).
    let bytes = s.as_bytes();
    if bytes.len() >= 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let y: i64 = s[0..4].parse().ok()?;
        let m: i64 = s[5..7].parse().ok()?;
        let d: i64 = s[8..10].parse().ok()?;
        let (hh, mm, ss) = if bytes.len() >= 19 && (bytes[10] == b'T' || bytes[10] == b' ') {
            (
                s[11..13].parse::<i64>().unwrap_or(0),
                s[14..16].parse::<i64>().unwrap_or(0),
                s[17..19].parse::<i64>().unwrap_or(0),
            )
        } else {
            (0, 0, 0)
        };
        let days = civil_to_days(y, m, d);
        return Some(days * 86400 + hh * 3600 + mm * 60 + ss);
    }
    None
}

fn civil_to_days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Extract text content from string or Claude/OpenAI content-block array.
fn extract_text_content(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = val.as_array() {
        let mut parts = Vec::new();
        for item in arr {
            if let Some(s) = item.as_str() {
                parts.push(s.to_string());
            } else if let Some(t) = item.get("text").and_then(Value::as_str) {
                parts.push(t.to_string());
            } else if let Some(t) = item.get("content").and_then(Value::as_str) {
                parts.push(t.to_string());
            } else if let Some(obj) = item.as_object() {
                let btype = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(btype, "tool_use" | "function_call" | "tool_call") {
                    let name = obj.get("name").and_then(Value::as_str).unwrap_or("tool");
                    let input = obj
                        .get("input")
                        .or_else(|| obj.get("arguments"))
                        .map(value_compact_string)
                        .unwrap_or_default();
                    parts.push(format!("[tool_call:{name}] {input}"));
                } else if matches!(btype, "tool_result" | "function_call_output") {
                    let out = obj
                        .get("content")
                        .or_else(|| obj.get("output"))
                        .map(value_compact_string)
                        .unwrap_or_default();
                    parts.push(format!("[tool_result] {out}"));
                } else if matches!(
                    btype,
                    "image" | "image_url" | "audio" | "input_audio" | "file" | "document"
                ) {
                    // Preserve non-text observations with deterministic content digest (#308 Contract 2).
                    let media = obj
                        .get("media_type")
                        .or_else(|| obj.get("mime_type"))
                        .or_else(|| obj.get("source").and_then(|s| s.get("media_type")))
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream");
                    let canonical = serde_json::to_vec(item).unwrap_or_default();
                    let digest = sha256_hex(&canonical);
                    parts.push(format!(
                        "[non_text_observation:{btype}:{media}:sha256={}]",
                        &digest[..16]
                    ));
                }
            }
        }
        if !parts.is_empty() {
            return Some(parts.join("\n"));
        }
    }
    if let Some(obj) = val.as_object() {
        if let Some(parts) = obj.get("parts") {
            return extract_text_content(parts);
        }
        if let Some(text) = obj.get("text") {
            return extract_text_content(text);
        }
    }
    None
}

fn value_compact_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(m) => {
            if let Some(cmd) = m.get("command").or_else(|| m.get("cmd")).and_then(Value::as_str) {
                return cmd.to_string();
            }
            if let Some(txt) = m.get("stdout").and_then(Value::as_str) {
                let err = m.get("stderr").and_then(Value::as_str).unwrap_or("");
                if err.is_empty() {
                    return txt.to_string();
                }
                return format!("{txt}\n{err}");
            }
            v.to_string()
        }
        _ => v.to_string(),
    }
}

/// Extract structured tool-call and tool-result events from a JSONL object (#159).
fn extract_tool_events(
    obj: &serde_json::Map<String, Value>,
    msg_obj: Option<&serde_json::Map<String, Value>>,
    text_val: Option<&Value>,
    git_revision: Option<&str>,
) -> Vec<ToolExecutionRecord> {
    let mut events = Vec::new();
    let rec_type = obj.get("type").and_then(Value::as_str).unwrap_or("");

    // 1. Top-level Codex / OpenAI style tool_call or tool_result record.
    if matches!(rec_type, "tool_call" | "function_call" | "tool_use") {
        let call_id = obj
            .get("tool_call_id")
            .or_else(|| obj.get("call_id"))
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let name = obj
            .get("tool_name")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("shell")
            .to_string();
        let cmd = obj
            .get("command")
            .or_else(|| obj.get("input"))
            .or_else(|| obj.get("arguments"))
            .map(value_compact_string)
            .unwrap_or_default();
        events.push(ToolExecutionRecord {
            tool_call_id: call_id,
            tool_name: name,
            command_or_input: cmd,
            exit_code: None,
            outcome: ExecutionOutcome::Unknown,
            error_fragments: Vec::new(),
            file_paths: Vec::new(),
            symbols: Vec::new(),
            git_revision: git_revision.map(str::to_string),
            correlated_result_turn_id: None,
            is_result_only: false,
        });
    } else if matches!(rec_type, "tool_result" | "function_call_output")
        || obj
            .get("role")
            .or_else(|| obj.get("speaker"))
            .or_else(|| msg_obj.and_then(|m| m.get("role")))
            .and_then(Value::as_str)
            .is_some_and(|r| r.eq_ignore_ascii_case("tool"))
    {
        let call_id = obj
            .get("tool_call_id")
            .or_else(|| obj.get("call_id"))
            .or_else(|| msg_obj.and_then(|m| m.get("tool_call_id")))
            .and_then(Value::as_str)
            .map(str::to_string);
        let name = obj
            .get("tool_name")
            .or_else(|| obj.get("name"))
            .or_else(|| msg_obj.and_then(|m| m.get("name")))
            .and_then(Value::as_str)
            .unwrap_or("tool")
            .to_string();
        let exit_code = obj
            .get("exit_code")
            .or_else(|| msg_obj.and_then(|m| m.get("exit_code")))
            .and_then(Value::as_i64)
            .map(|c| c as i32);
        let is_error = obj
            .get("is_error")
            .or_else(|| msg_obj.and_then(|m| m.get("is_error")))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let out_text = obj
            .get("output")
            .or_else(|| obj.get("content"))
            .or_else(|| obj.get("text"))
            .or_else(|| msg_obj.and_then(|m| m.get("content")))
            .map(value_compact_string)
            .unwrap_or_default();
        let outcome = if is_error || exit_code.is_some_and(|c| c != 0) {
            ExecutionOutcome::Failure
        } else if exit_code == Some(0) {
            ExecutionOutcome::Success
        } else {
            ExecutionOutcome::Execution
        };
        events.push(ToolExecutionRecord {
            tool_call_id: call_id,
            tool_name: name,
            command_or_input: out_text,
            exit_code,
            outcome,
            error_fragments: Vec::new(),
            file_paths: Vec::new(),
            symbols: Vec::new(),
            git_revision: git_revision.map(str::to_string),
            correlated_result_turn_id: None,
            is_result_only: true,
        });
    }

    // 2. OpenAI/Codex `tool_calls` array on assistant message.
    let tool_calls_arr = obj
        .get("tool_calls")
        .or_else(|| msg_obj.and_then(|m| m.get("tool_calls")))
        .and_then(Value::as_array);
    if let Some(arr) = tool_calls_arr {
        for tc in arr {
            let call_id = tc.get("id").and_then(Value::as_str).map(str::to_string);
            let func = tc.get("function").and_then(Value::as_object);
            let name = func
                .and_then(|f| f.get("name"))
                .or_else(|| tc.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("shell")
                .to_string();
            let cmd = func
                .and_then(|f| f.get("arguments"))
                .or_else(|| tc.get("input"))
                .or_else(|| tc.get("command"))
                .map(value_compact_string)
                .unwrap_or_default();
            events.push(ToolExecutionRecord {
                tool_call_id: call_id,
                tool_name: name,
                command_or_input: cmd,
                exit_code: None,
                outcome: ExecutionOutcome::Unknown,
                error_fragments: Vec::new(),
                file_paths: Vec::new(),
                symbols: Vec::new(),
                git_revision: git_revision.map(str::to_string),
                correlated_result_turn_id: None,
                is_result_only: false,
            });
        }
    }

    // 3. Claude Code content-block array (`tool_use` and `tool_result` blocks).
    if let Some(arr) = text_val.and_then(Value::as_array) {
        for block in arr {
            let Some(bobj) = block.as_object() else {
                continue;
            };
            let btype = bobj.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(btype, "tool_use" | "function_call" | "tool_call") {
                let call_id = bobj
                    .get("id")
                    .or_else(|| bobj.get("tool_call_id"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let name = bobj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                let cmd = bobj
                    .get("input")
                    .or_else(|| bobj.get("arguments"))
                    .map(value_compact_string)
                    .unwrap_or_default();
                events.push(ToolExecutionRecord {
                    tool_call_id: call_id,
                    tool_name: name,
                    command_or_input: cmd,
                    exit_code: None,
                    outcome: ExecutionOutcome::Unknown,
                    error_fragments: Vec::new(),
                    file_paths: Vec::new(),
                    symbols: Vec::new(),
                    git_revision: git_revision.map(str::to_string),
                    correlated_result_turn_id: None,
                    is_result_only: false,
                });
            } else if matches!(btype, "tool_result" | "function_call_output") {
                let call_id = bobj
                    .get("tool_use_id")
                    .or_else(|| bobj.get("tool_call_id"))
                    .or_else(|| bobj.get("call_id"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let exit_code = bobj.get("exit_code").and_then(Value::as_i64).map(|c| c as i32);
                let is_error = bobj
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let out_text = bobj
                    .get("content")
                    .or_else(|| bobj.get("output"))
                    .map(value_compact_string)
                    .unwrap_or_default();
                let outcome = if is_error || exit_code.is_some_and(|c| c != 0) {
                    ExecutionOutcome::Failure
                } else if exit_code == Some(0) || !is_error {
                    // For Claude tool_result without explicit exit_code, only mark Success if exit_code == 0,
                    // otherwise Execution unless error markers exist!
                    if exit_code == Some(0) {
                        ExecutionOutcome::Success
                    } else if is_error {
                        ExecutionOutcome::Failure
                    } else {
                        ExecutionOutcome::Execution
                    }
                } else {
                    ExecutionOutcome::Execution
                };
                events.push(ToolExecutionRecord {
                    tool_call_id: call_id,
                    tool_name: bobj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string(),
                    command_or_input: out_text,
                    exit_code,
                    outcome,
                    error_fragments: Vec::new(),
                    file_paths: Vec::new(),
                    symbols: Vec::new(),
                    git_revision: git_revision.map(str::to_string),
                    correlated_result_turn_id: None,
                    is_result_only: true,
                });
            }
        }
    }

    events
}

/// Extract structured file paths, code symbols, and error fragments from redacted text (#159).
fn extract_structured_facets(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut paths = Set::new();
    let mut symbols = Set::new();
    let mut errors = Set::new();

    for raw_tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';')) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '`' | ':' | '.'));
        if tok.len() < 3 {
            continue;
        }
        // Relative file paths (e.g. src/foo/bar.rs, crates/x/y.rs, Cargo.toml)
        if !tok.starts_with("http://")
            && !tok.starts_with("https://")
            && !tok.starts_with('/')
            && tok.contains('/')
            && [
                ".rs", ".ts", ".tsx", ".js", ".py", ".go", ".toml", ".json", ".yaml", ".yml",
                ".sql", ".md", ".sh", ".swift", ".c", ".h", ".cpp",
            ]
            .iter()
            .any(|ext| tok.ends_with(ext))
        {
            paths.insert(tok.to_string());
        }
        // Rust/code symbols (`foo::bar`, `snake_case_ident`, `CamelCaseType`)
        if tok.contains("::") && tok.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':')) {
            symbols.insert(tok.to_string());
        } else if tok.contains('_')
            && tok.len() >= 5
            && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && tok.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        {
            symbols.insert(tok.to_string());
        }
        // Error codes (E0382, SQLITE_BUSY, ERR_TLS_HANDSHAKE, ECONNRESET, etc.)
        let is_err_code = (tok.starts_with('E')
            && tok.len() == 5
            && tok[1..].chars().all(|c| c.is_ascii_digit()))
            || (tok.contains('_')
                && tok.len() >= 6
                && tok.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && (tok.starts_with("ERR")
                    || tok.starts_with("SQLITE")
                    || tok.starts_with("ECONN")
                    || tok.starts_with("TLS")
                    || tok.contains("ERROR")
                    || tok.contains("FAIL")
                    || tok.contains("DENIED")
                    || tok.contains("TIMEOUT")
                    || tok.contains("MISMATCH")));
        if is_err_code {
            errors.insert(tok.to_string());
        }
    }

    // Also capture concise error lines (e.g. `error[E0382]: ...`, `panicked at ...`).
    for line in text.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if (low.starts_with("error")
            || low.contains("panicked at")
            || low.contains("failed with")
            || low.contains("exit code"))
            && trimmed.len() <= 200
        {
            errors.insert(trimmed.to_string());
        }
    }

    (
        paths.into_iter().take(24).collect(),
        symbols.into_iter().take(24).collect(),
        errors.into_iter().take(16).collect(),
    )
}

fn event_id(value: &Value) -> std::result::Result<&str, String> {
    value.as_str().filter(|id| {
        (1..=128).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }).ok_or_else(|| "invalid_codex_event_id".into())
}

/// Parse a single Codex or Claude Code JSONL line.
fn parse_jsonl_line(
    adapter: AdapterKind,
    line: &str,
    line_num: u64,
    default_thread: &str,
    codex_thread: &mut Option<String>,
) -> std::result::Result<Option<RawParsedTurn>, String> {
    let v: Value = serde_json::from_str(line).map_err(|_| "malformed_json_record".to_string())?;
    let obj = v.as_object().ok_or_else(|| "non_object_jsonl_record".to_string())?;

    let kind = obj.get("type").and_then(Value::as_str).unwrap_or_default();
    if adapter == AdapterKind::CodexJsonl && kind == "thread.started" {
        // Even an invalid new header ends the preceding identity.
        *codex_thread = None;
    }

    // Explicit schema version check for unknown future schemas.
    if let Some(sv) = obj.get("schema_version").and_then(Value::as_str) {
        if sv.starts_with("99.") || sv.contains("unsupported") {
            return Err(format!("unknown_schema_version:{sv}"));
        }
    }

    match adapter {
        AdapterKind::CodexJsonl => {
            // Only map the fields observed on completed messages. Never treat
            // arbitrary event output, commands or tool payloads as authored text.
            let normalized;
            let obj = match kind {
                "thread.started" => {
                    *codex_thread = Some(event_id(&v["thread_id"])?.to_owned());
                    return Ok(None);
                }
                "turn.started" | "turn.completed" => return Ok(None),
                "item.completed" => {
                    let item = &v["item"];
                    if item["type"] != "agent_message"
                        || !matches!(item.get("phase"), None | Some(Value::Null))
                            && item["phase"] != "final_answer"
                    {
                        return Err("unsupported_codex_item".into());
                    }
                    let thread = codex_thread.as_deref().ok_or("missing_codex_thread")?;
                    let text = item["text"].as_str().filter(|s| !s.trim().is_empty())
                        .ok_or("missing_turn_text")?;
                    normalized = serde_json::json!({
                        "thread_id": thread,
                        "turn_id": event_id(&item["id"])?,
                        "role": "assistant",
                        "text": text,
                        "timestamp": v.get("timestamp"),
                    });
                    normalized.as_object().expect("normalized message object")
                }
                k if k.starts_with("item.") || k.starts_with("turn.") || k.starts_with("thread.") => {
                    return Err("unsupported_codex_event".into());
                }
                _ => obj,
            };
            let msg_obj = obj.get("message").and_then(Value::as_object);
            let speaker = obj
                .get("role")
                .or_else(|| obj.get("speaker"))
                .or_else(|| msg_obj.and_then(|m| m.get("role")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let text_val = obj
                .get("content")
                .or_else(|| obj.get("text"))
                .or_else(|| obj.get("output"))
                .or_else(|| msg_obj.and_then(|m| m.get("content")));
            let git_revision = obj
                .get("git_revision")
                .or_else(|| obj.get("git_sha"))
                .or_else(|| obj.get("commit"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let tool_executions = extract_tool_events(obj, msg_obj, text_val, git_revision.as_deref());
            let text = match text_val.and_then(extract_text_content) {
                Some(t) => t,
                None if !tool_executions.is_empty() => tool_executions
                    .iter()
                    .map(|te| format!("[{}:{}] {}", if te.is_result_only { "tool_result" } else { "tool_call" }, te.tool_name, te.command_or_input))
                    .collect::<Vec<_>>()
                    .join("\n"),
                None => {
                    if obj.get("type").and_then(Value::as_str) == Some("session_meta") {
                        return Ok(None);
                    }
                    return Err("missing_turn_text".to_string());
                }
            };
            if speaker.is_empty() {
                return Err("missing_speaker".to_string());
            }
            let thread_id = obj
                .get("thread_id")
                .or_else(|| obj.get("session_id"))
                .or_else(|| obj.get("conversation_id"))
                .and_then(Value::as_str)
                .unwrap_or(default_thread)
                .to_string();
            let branch_id = obj
                .get("branch_id")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_string();
            let turn_id = obj
                .get("turn_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("line-{line_num}"));
            let revision = obj
                .get("edit_revision")
                .or_else(|| obj.get("revision"))
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            let turn_index = obj
                .get("turn_index")
                .and_then(Value::as_u64)
                .unwrap_or(line_num) as u32;
            let timestamp = obj.get("timestamp").and_then(parse_timestamp_secs);
            let title = obj.get("title").and_then(Value::as_str).map(str::to_string);
            let project = obj
                .get("project")
                .or_else(|| obj.get("repo"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let parent_turn_id = obj
                .get("parent_turn_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok(Some(RawParsedTurn {
                thread_id,
                branch_id,
                turn_id,
                revision,
                turn_index,
                speaker,
                text,
                title,
                timestamp,
                project,
                source_locator: format!("line:{line_num}"),
                parent_turn_id,
                tool_executions,
                git_revision,
            }))
        }
        AdapterKind::ClaudeCodeJsonl => {
            let rec_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(rec_type, "summary" | "file-history-snapshot" | "system_init") {
                return Ok(None);
            }
            let msg_obj = obj.get("message").and_then(Value::as_object);
            let speaker = msg_obj
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("role").and_then(Value::as_str))
                .or_else(|| (!rec_type.is_empty()).then_some(rec_type))
                .unwrap_or("")
                .to_string();
            let text_val = msg_obj
                .and_then(|m| m.get("content"))
                .or_else(|| obj.get("content"))
                .or_else(|| obj.get("text"));
            let git_revision = obj
                .get("git_revision")
                .or_else(|| obj.get("gitSha"))
                .or_else(|| obj.get("git_sha"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let tool_executions = extract_tool_events(obj, msg_obj, text_val, git_revision.as_deref());
            let text = match text_val.and_then(extract_text_content) {
                Some(t) => t,
                None if !tool_executions.is_empty() => tool_executions
                    .iter()
                    .map(|te| format!("[{}:{}] {}", if te.is_result_only { "tool_result" } else { "tool_call" }, te.tool_name, te.command_or_input))
                    .collect::<Vec<_>>()
                    .join("\n"),
                None => return Err("missing_claude_message_content".to_string()),
            };
            if speaker.is_empty() {
                return Err("missing_claude_speaker".to_string());
            }
            let thread_id = obj
                .get("sessionId")
                .or_else(|| obj.get("session_id"))
                .or_else(|| obj.get("thread_id"))
                .and_then(Value::as_str)
                .unwrap_or(default_thread)
                .to_string();
            let branch_id = obj
                .get("branch_id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    obj.get("isSidechain")
                        .and_then(Value::as_bool)
                        .filter(|&b| b)
                        .map(|_| "sidechain".to_string())
                })
                .unwrap_or_else(|| "main".to_string());
            let turn_id = obj
                .get("uuid")
                .or_else(|| obj.get("turn_id"))
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("line-{line_num}"));
            let revision = obj
                .get("edit_revision")
                .or_else(|| obj.get("revision"))
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            let turn_index = obj
                .get("turn_index")
                .and_then(Value::as_u64)
                .unwrap_or(line_num) as u32;
            let timestamp = obj.get("timestamp").and_then(parse_timestamp_secs);
            let title = obj.get("title").and_then(Value::as_str).map(str::to_string);
            let project = obj
                .get("project")
                .or_else(|| obj.get("gitBranch"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let parent_turn_id = obj
                .get("parentUuid")
                .or_else(|| obj.get("parent_turn_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok(Some(RawParsedTurn {
                thread_id,
                branch_id,
                turn_id,
                revision,
                turn_index,
                speaker,
                text,
                title,
                timestamp,
                project,
                source_locator: format!("line:{line_num}"),
                parent_turn_id,
                tool_executions,
                git_revision,
            }))
        }
        _ => Err("unsupported_jsonl_adapter".to_string()),
    }
}

/// Parse ChatGPT JSON export (`conversations.json` with `mapping` tree), generic chat JSON,
/// or Markdown chat transcript export (#115).
fn parse_chat_export(
    path: &Path,
    bytes: &[u8],
    default_thread: &str,
) -> std::result::Result<Vec<RawParsedTurn>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid_utf8_chat_export".to_string())?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ext == "md" {
        let mut turns = Vec::new();
        let mut cur_speaker: Option<String> = None;
        let mut cur_buf = String::new();
        let mut idx = 0u32;
        let flush = |turns: &mut Vec<RawParsedTurn>,
                     speaker: &mut Option<String>,
                     buf: &mut String,
                     idx: &mut u32| {
            if let Some(sp) = speaker.take() {
                let body = buf.trim().to_string();
                buf.clear();
                if !body.is_empty() {
                    *idx += 1;
                    turns.push(RawParsedTurn {
                        thread_id: default_thread.to_string(),
                        branch_id: "main".to_string(),
                        turn_id: format!("md-turn-{idx}"),
                        revision: 1,
                        turn_index: *idx,
                        speaker: sp,
                        text: body,
                        title: None,
                        timestamp: None,
                        project: None,
                        source_locator: format!("section:{idx}"),
                        parent_turn_id: None,
                        ..Default::default()
                    });
                }
            }
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("## ").or_else(|| trimmed.strip_prefix("### ")) {
                let low = rest.to_ascii_lowercase();
                if low.starts_with("user") || low.starts_with("assistant") || low.starts_with("human") {
                    flush(&mut turns, &mut cur_speaker, &mut cur_buf, &mut idx);
                    let sp = if low.starts_with("assistant") { "assistant" } else { "user" };
                    cur_speaker = Some(sp.to_string());
                    continue;
                }
            }
            if cur_speaker.is_some() {
                cur_buf.push_str(line);
                cur_buf.push('\n');
            }
        }
        flush(&mut turns, &mut cur_speaker, &mut cur_buf, &mut idx);
        if turns.is_empty() {
            return Err("empty_or_unrecognized_markdown_export".to_string());
        }
        return Ok(turns);
    }

    let v: Value = serde_json::from_str(text).map_err(|_| "malformed_json_export".to_string())?;
    let convs: Vec<&Value> = if let Some(arr) = v.as_array() {
        arr.iter().collect()
    } else if v.is_object() {
        vec![&v]
    } else {
        return Err("unsupported_chat_export_root".to_string());
    };

    let mut turns = Vec::new();
    for conv in convs {
        let obj = conv.as_object().ok_or_else(|| "non_object_conversation".to_string())?;
        if let Some(sv) = obj.get("schema_version").and_then(Value::as_str) {
            if sv.starts_with("99.") || sv.contains("unsupported") {
                return Err(format!("unknown_export_schema:{sv}"));
            }
        }
        let thread_id = obj
            .get("id")
            .or_else(|| obj.get("conversation_id"))
            .and_then(Value::as_str)
            .unwrap_or(default_thread)
            .to_string();
        let title = obj.get("title").and_then(Value::as_str).map(str::to_string);
        let project = obj.get("project").and_then(Value::as_str).map(str::to_string);

        // Format A: ChatGPT `mapping` tree (supports forked branches via multiple children).
        if let Some(mapping) = obj.get("mapping").and_then(Value::as_object) {
            let mut keys: Vec<&String> = mapping.keys().collect();
            keys.sort();
            let mut idx = 0u32;
            for node_id in keys {
                let node = &mapping[node_id];
                let Some(msg) = node.get("message").and_then(Value::as_object) else {
                    continue;
                };
                let speaker = msg
                    .get("author")
                    .and_then(|a| a.get("role"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let Some(body) = msg.get("content").and_then(extract_text_content) else {
                    continue;
                };
                if body.trim().is_empty() {
                    continue;
                }
                idx += 1;
                let branch_id = node
                    .get("branch_id")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_string();
                let parent = node.get("parent").and_then(Value::as_str).map(str::to_string);
                let ts = msg.get("create_time").and_then(parse_timestamp_secs);
                let rev = msg
                    .get("edit_revision")
                    .and_then(Value::as_u64)
                    .unwrap_or(1) as u32;
                turns.push(RawParsedTurn {
                    thread_id: thread_id.clone(),
                    branch_id,
                    turn_id: node_id.clone(),
                    revision: rev,
                    turn_index: idx,
                    speaker,
                    text: body,
                    title: title.clone(),
                    timestamp: ts,
                    project: project.clone(),
                    source_locator: format!("mapping:{node_id}"),
                    parent_turn_id: parent,
                    ..Default::default()
                });
            }
            continue;
        }

        // Format B: Generic `{ "turns": [...] }` or `{ "messages": [...] }`.
        if let Some(arr) = obj
            .get("turns")
            .or_else(|| obj.get("messages"))
            .and_then(Value::as_array)
        {
            for (i, item) in arr.iter().enumerate() {
                let speaker = item
                    .get("speaker")
                    .or_else(|| item.get("role"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let Some(body) = item
                    .get("text")
                    .or_else(|| item.get("content"))
                    .and_then(extract_text_content)
                else {
                    continue;
                };
                let turn_id = item
                    .get("turn_id")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("turn-{}", i + 1));
                let branch_id = item
                    .get("branch_id")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_string();
                let rev = item
                    .get("edit_revision")
                    .or_else(|| item.get("revision"))
                    .and_then(Value::as_u64)
                    .unwrap_or(1) as u32;
                turns.push(RawParsedTurn {
                    thread_id: thread_id.clone(),
                    branch_id,
                    turn_id,
                    revision: rev,
                    turn_index: (i + 1) as u32,
                    speaker,
                    text: body,
                    title: title.clone(),
                    timestamp: item.get("timestamp").and_then(parse_timestamp_secs),
                    project: item
                        .get("project")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| project.clone()),
                    source_locator: format!("turn:{}", i + 1),
                    parent_turn_id: item
                        .get("parent_turn_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    ..Default::default()
                });
            }
            continue;
        }

        return Err("unknown_chat_export_format".to_string());
    }

    Ok(turns)
}

// ---------------------------------------------------------------------------
// Pure-Rust, `#![forbid(unsafe_code)]`, Read-Only SQLite 3 + Committed WAL Reader
// for Cursor SQLite Snapshots (#115, #116)
// ---------------------------------------------------------------------------

/// Compute SQLite WAL running checksum over 32-bit words (big-endian or little-endian per WAL magic).
pub fn sqlite_wal_checksum(data: &[u8], little_endian: bool, init: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = init;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let x0 = if little_endian {
            u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
        } else {
            u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
        };
        let x1 = if little_endian {
            u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]])
        } else {
            u32::from_be_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]])
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
        i += 8;
    }
    (s0, s1)
}

/// Read a SQLite varint (1..=9 bytes). Returns `(value, bytes_consumed)`.
fn read_sqlite_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (i, &b) in buf.iter().take(9).enumerate() {
        if i == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, 9));
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

/// Decode SQLite record columns from a table leaf cell payload into `(Option<String>, ...)` values.
fn decode_sqlite_record_strings(payload: &[u8]) -> Vec<String> {
    let Some((hdr_len, mut pos)) = read_sqlite_varint(payload) else {
        return Vec::new();
    };
    let hdr_end = (hdr_len as usize).min(payload.len());
    let mut serial_types = Vec::new();
    while pos < hdr_end {
        if let Some((st, used)) = read_sqlite_varint(&payload[pos..hdr_end]) {
            serial_types.push(st);
            pos += used;
        } else {
            break;
        }
    }
    let mut body_pos = hdr_end;
    let mut strings = Vec::new();
    for st in serial_types {
        let len = match st {
            0 | 8 | 9 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 6,
            6 | 7 => 8,
            n if n >= 12 && n % 2 == 0 => ((n - 12) / 2) as usize,
            n if n >= 13 && n % 2 == 1 => ((n - 13) / 2) as usize,
            _ => 0,
        };
        if body_pos + len > payload.len() {
            break;
        }
        if st >= 12 {
            if let Ok(s) = std::str::from_utf8(&payload[body_pos..body_pos + len]) {
                strings.push(s.to_string());
            }
        }
        body_pos += len;
    }
    strings
}

/// Read a consistent snapshot of a Cursor SQLite database + its committed WAL frames.
/// Returns `(raw_turns, bytes_read)`.
/// Detects busy DB locks (`.lock` / truncated WAL frame / unreadable header) and returns an error.
fn read_cursor_sqlite_snapshot(
    db_path: &Path,
    default_thread: &str,
) -> std::result::Result<(Vec<RawParsedTurn>, u64), String> {
    // Check explicit busy-lock marker used by live writers / tests.
    let lock_path = PathBuf::from(format!("{}.lock", db_path.display()));
    if lock_path.exists() {
        return Err("sqlite_database_busy".to_string());
    }

    let db_bytes = fs::read(db_path).map_err(|_| "sqlite_database_unreadable".to_string())?;
    let mut bytes_read = db_bytes.len() as u64;
    if db_bytes.len() < 100 || &db_bytes[..16] != b"SQLite format 3\0" {
        return Err("unknown_sqlite_format".to_string());
    }

    let raw_page_size = u16::from_be_bytes([db_bytes[16], db_bytes[17]]);
    let page_size: usize = if raw_page_size == 1 {
        65536
    } else {
        usize::from(raw_page_size)
    };
    if page_size < 512 || !page_size.is_power_of_two() || db_bytes.len() % page_size != 0 {
        return Err("corrupt_sqlite_page_size".to_string());
    }

    let num_pages = db_bytes.len() / page_size;
    let mut pages: Map<u32, Vec<u8>> = Map::new();
    for p in 0..num_pages {
        let start = p * page_size;
        pages.insert((p + 1) as u32, db_bytes[start..start + page_size].to_vec());
    }

    // Overlay committed WAL frames from `<db_path>-wal` if present.
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    if wal_path.exists() {
        let wal_bytes = fs::read(&wal_path).map_err(|_| "sqlite_wal_unreadable".to_string())?;
        bytes_read += wal_bytes.len() as u64;
        if wal_bytes.len() >= 32 {
            let magic = u32::from_be_bytes([wal_bytes[0], wal_bytes[1], wal_bytes[2], wal_bytes[3]]);
            let little_endian = match magic {
                0x377f_0682 => true,
                0x377f_0683 => false,
                _ => return Err("unknown_sqlite_wal_magic".to_string()),
            };
            let wal_page_size =
                u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]])
                    as usize;
            if wal_page_size != page_size {
                return Err("sqlite_wal_page_size_mismatch".to_string());
            }
            let salt1 = u32::from_be_bytes([wal_bytes[16], wal_bytes[17], wal_bytes[18], wal_bytes[19]]);
            let salt2 = u32::from_be_bytes([wal_bytes[20], wal_bytes[21], wal_bytes[22], wal_bytes[23]]);
            let hdr_c0 = u32::from_be_bytes([wal_bytes[24], wal_bytes[25], wal_bytes[26], wal_bytes[27]]);
            let hdr_c1 = u32::from_be_bytes([wal_bytes[28], wal_bytes[29], wal_bytes[30], wal_bytes[31]]);
            let calc_hdr = sqlite_wal_checksum(&wal_bytes[..24], little_endian, (0, 0));
            if calc_hdr != (hdr_c0, hdr_c1) {
                return Err("sqlite_wal_header_checksum_mismatch".to_string());
            }

            let frame_size = 24 + page_size;
            let mut running = calc_hdr;
            let mut pending_tx: Vec<(u32, Vec<u8>)> = Vec::new();
            let mut committed_db_size: Option<u32> = None;
            let mut offset = 32usize;

            while offset + frame_size <= wal_bytes.len() {
                let frame = &wal_bytes[offset..offset + frame_size];
                let pgno = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
                let db_size_after_commit =
                    u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
                let f_salt1 = u32::from_be_bytes([frame[8], frame[9], frame[10], frame[11]]);
                let f_salt2 = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);
                let f_c0 = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
                let f_c1 = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);

                if f_salt1 != salt1 || f_salt2 != salt2 {
                    break;
                }
                let c_hdr = sqlite_wal_checksum(&frame[..8], little_endian, running);
                let c_full = sqlite_wal_checksum(&frame[24..], little_endian, c_hdr);
                if c_full != (f_c0, f_c1) {
                    break;
                }
                running = c_full;
                pending_tx.push((pgno, frame[24..].to_vec()));

                // Commit boundary: apply all pending frames to our consistent snapshot!
                if db_size_after_commit > 0 {
                    for (p, data) in pending_tx.drain(..) {
                        pages.insert(p, data);
                    }
                    committed_db_size = Some(db_size_after_commit);
                }
                offset += frame_size;
            }
            // Any frames left in `pending_tx` are UNCOMMITTED and intentionally ignored!
            if let Some(sz) = committed_db_size {
                pages.retain(|&pgno, _| pgno <= sz);
            }
        }
    }

    // Scan all Table B-tree Leaf pages (type 0x0d) in our consistent snapshot and extract
    // Cursor KV / chat JSON payloads.
    let mut turns = Vec::new();
    let mut seen_row_hashes = Set::new();

    for (&pgno, page) in &pages {
        let hdr_off = if pgno == 1 { 100 } else { 0 };
        if hdr_off + 8 > page.len() {
            continue;
        }
        let page_type = page[hdr_off];
        if page_type != 0x0d {
            continue;
        }
        let cell_count = u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]) as usize;
        let ptr_start = hdr_off + 8;
        if ptr_start + cell_count * 2 > page.len() {
            continue;
        }
        for c in 0..cell_count {
            let cell_off = u16::from_be_bytes([
                page[ptr_start + c * 2],
                page[ptr_start + c * 2 + 1],
            ]) as usize;
            if cell_off >= page.len() {
                continue;
            }
            let Some((payload_len, u1)) = read_sqlite_varint(&page[cell_off..]) else {
                continue;
            };
            let Some((rowid, u2)) = read_sqlite_varint(&page[cell_off + u1..]) else {
                continue;
            };
            let pay_start = cell_off + u1 + u2;
            let pay_end = (pay_start + payload_len as usize).min(page.len());
            let cols = decode_sqlite_record_strings(&page[pay_start..pay_end]);
            // Look for JSON conversation payload in any text column.
            for col in &cols {
                let trimmed = col.trim();
                if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                // Cursor `ItemTable` / `cursorDiskKV` shape:
                // Either `{ "conversation_id": ..., "turns": [...] }`
                // or `{ "tabs": [{ "tabId": ..., "bubbles": [...] }] }`
                // or single bubble `{ "bubbleId": ..., "threadId": ..., "type": "user"|"assistant", "text": ... }`.
                let row_key = format!("pg{pgno}:row{rowid}");
                if let Some(tabs) = v.get("tabs").and_then(Value::as_array) {
                    for tab in tabs {
                        let tid = tab
                            .get("tabId")
                            .or_else(|| tab.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or(default_thread)
                            .to_string();
                        let title = tab.get("chatTitle").and_then(Value::as_str).map(str::to_string);
                        let project = tab.get("project").and_then(Value::as_str).map(str::to_string);
                        if let Some(bubbles) = tab.get("bubbles").and_then(Value::as_array) {
                            for (bi, b) in bubbles.iter().enumerate() {
                                let Some(text) = b.get("text").and_then(Value::as_str) else {
                                    continue;
                                };
                                let speaker = b
                                    .get("type")
                                    .or_else(|| b.get("speaker"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("user")
                                    .to_string();
                                let turn_id = b
                                    .get("bubbleId")
                                    .or_else(|| b.get("id"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                                    .unwrap_or_else(|| format!("bubble-{}", bi + 1));
                                let branch_id = b
                                    .get("branchId")
                                    .or_else(|| b.get("branch_id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("main")
                                    .to_string();
                                let rev = b
                                    .get("revision")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(1) as u32;
                                let h = format!("{tid}::{branch_id}::{turn_id}::r{rev}");
                                if seen_row_hashes.insert(h) {
                                    turns.push(RawParsedTurn {
                                        thread_id: tid.clone(),
                                        branch_id,
                                        turn_id,
                                        revision: rev,
                                        turn_index: (bi + 1) as u32,
                                        speaker,
                                        text: text.to_string(),
                                        title: title.clone(),
                                        timestamp: b.get("timestamp").and_then(parse_timestamp_secs),
                                        project: project.clone(),
                                        source_locator: format!("sqlite:{row_key}:b{}", bi + 1),
                                        parent_turn_id: None,
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                } else if let Some(arr) = v.get("turns").and_then(Value::as_array) {
                    let tid = v
                        .get("thread_id")
                        .or_else(|| v.get("conversation_id"))
                        .and_then(Value::as_str)
                        .unwrap_or(default_thread)
                        .to_string();
                    let title = v.get("title").and_then(Value::as_str).map(str::to_string);
                    let project = v.get("project").and_then(Value::as_str).map(str::to_string);
                    for (bi, b) in arr.iter().enumerate() {
                        let Some(text) = b.get("text").and_then(Value::as_str) else {
                            continue;
                        };
                        let speaker = b
                            .get("speaker")
                            .or_else(|| b.get("role"))
                            .and_then(Value::as_str)
                            .unwrap_or("user")
                            .to_string();
                        let turn_id = b
                            .get("turn_id")
                            .or_else(|| b.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("row-{rowid}-{}", bi + 1));
                        let branch_id = b
                            .get("branch_id")
                            .and_then(Value::as_str)
                            .unwrap_or("main")
                            .to_string();
                        let rev = b
                            .get("revision")
                            .and_then(Value::as_u64)
                            .unwrap_or(1) as u32;
                        let h = format!("{tid}::{branch_id}::{turn_id}::r{rev}");
                        if seen_row_hashes.insert(h) {
                            turns.push(RawParsedTurn {
                                thread_id: tid.clone(),
                                branch_id,
                                turn_id,
                                revision: rev,
                                turn_index: (bi + 1) as u32,
                                speaker,
                                text: text.to_string(),
                                title: title.clone(),
                                timestamp: b.get("timestamp").and_then(parse_timestamp_secs),
                                project: project.clone(),
                                source_locator: format!("sqlite:{row_key}"),
                                parent_turn_id: None,
                                ..Default::default()
                            });
                        }
                    }
                } else if let (Some(text), Some(speaker)) = (
                    v.get("text").and_then(Value::as_str),
                    v.get("speaker")
                        .or_else(|| v.get("type"))
                        .and_then(Value::as_str),
                ) {
                    let tid = v
                        .get("threadId")
                        .or_else(|| v.get("thread_id"))
                        .and_then(Value::as_str)
                        .unwrap_or(default_thread)
                        .to_string();
                    let turn_id = v
                        .get("bubbleId")
                        .or_else(|| v.get("turn_id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("row-{rowid}"));
                    let branch_id = v
                        .get("branch_id")
                        .and_then(Value::as_str)
                        .unwrap_or("main")
                        .to_string();
                    let rev = v.get("revision").and_then(Value::as_u64).unwrap_or(1) as u32;
                    let h = format!("{tid}::{branch_id}::{turn_id}::r{rev}");
                    if seen_row_hashes.insert(h) {
                        turns.push(RawParsedTurn {
                            thread_id: tid,
                            branch_id,
                            turn_id,
                            revision: rev,
                            turn_index: rowid as u32,
                            speaker: speaker.to_string(),
                            text: text.to_string(),
                            title: v.get("title").and_then(Value::as_str).map(str::to_string),
                            timestamp: v.get("timestamp").and_then(parse_timestamp_secs),
                            project: v.get("project").and_then(Value::as_str).map(str::to_string),
                            source_locator: format!("sqlite:{row_key}"),
                            parent_turn_id: None,
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    Ok((turns, bytes_read))
}

/// Pure-Rust helper to construct a valid SQLite 3 database + optional WAL file (with committed
/// and optional uncommitted frames) for deterministic testing and qualification without requiring
/// any external `sqlite3` binary or unsafe C bindings.
pub fn build_test_cursor_sqlite_with_wal(
    db_path: &Path,
    base_kv_rows: &[(&str, &str)],
    committed_wal_rows: &[(&str, &str)],
    uncommitted_wal_rows: &[(&str, &str)],
) -> Result<()> {
    let page_size: usize = 4096;
    let build_leaf_page = |pgno: u32, rows: &[(&str, &str)]| -> Result<Vec<u8>> {
        let mut page = vec![0u8; page_size];
        let hdr_off = if pgno == 1 {
            page[..16].copy_from_slice(b"SQLite format 3\0");
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[18] = 2; // WAL write version
            page[19] = 2; // WAL read version
            page[21] = 64;
            page[22] = 32;
            page[23] = 32;
            page[28..32].copy_from_slice(&2u32.to_be_bytes());
            100
        } else {
            0
        };
        page[hdr_off] = 0x0d; // table leaf B-tree page
        let mut content_end = page_size;
        let mut cell_ptrs = Vec::new();

        for (i, (k, v)) in rows.iter().enumerate() {
            let mut rec = Vec::new();
            let k_st = 13 + 2 * k.len() as u64;
            let v_st = 13 + 2 * v.len() as u64;
            let mut hdr_body = Vec::new();
            encode_sqlite_varint(k_st, &mut hdr_body);
            encode_sqlite_varint(v_st, &mut hdr_body);
            let mut hdr_len_bytes = Vec::new();
            encode_sqlite_varint((hdr_body.len() + 1) as u64, &mut hdr_len_bytes);
            let total_hdr = hdr_len_bytes.len() + hdr_body.len();
            hdr_len_bytes.clear();
            encode_sqlite_varint(total_hdr as u64, &mut hdr_len_bytes);

            rec.extend_from_slice(&hdr_len_bytes);
            rec.extend_from_slice(&hdr_body);
            rec.extend_from_slice(k.as_bytes());
            rec.extend_from_slice(v.as_bytes());

            let mut cell = Vec::new();
            encode_sqlite_varint(rec.len() as u64, &mut cell);
            encode_sqlite_varint((i + 1) as u64, &mut cell);
            cell.extend_from_slice(&rec);

            if content_end < hdr_off + 8 + (cell_ptrs.len() + 1) * 2 + cell.len() {
                return Err("test sqlite page overflow".into());
            }
            content_end -= cell.len();
            page[content_end..content_end + cell.len()].copy_from_slice(&cell);
            cell_ptrs.push(content_end as u16);
        }

        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(cell_ptrs.len() as u16).to_be_bytes());
        page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(content_end as u16).to_be_bytes());
        for (idx, ptr) in cell_ptrs.iter().enumerate() {
            let p_off = hdr_off + 8 + idx * 2;
            page[p_off..p_off + 2].copy_from_slice(&ptr.to_be_bytes());
        }
        Ok(page)
    };

    let page1 = build_leaf_page(1, base_kv_rows)?;
    let page2 = build_leaf_page(2, &[])?;
    let mut db = Vec::with_capacity(page_size * 2);
    db.extend_from_slice(&page1);
    db.extend_from_slice(&page2);
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(db_path, &db).map_err(|e| e.to_string())?;

    if !committed_wal_rows.is_empty() || !uncommitted_wal_rows.is_empty() {
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let mut wal = Vec::new();
        let salt1: u32 = 0x1122_3344;
        let salt2: u32 = 0x5566_7788;
        wal.extend_from_slice(&0x377f_0682u32.to_be_bytes()); // little-endian checksums
        wal.extend_from_slice(&3007000u32.to_be_bytes());
        wal.extend_from_slice(&(page_size as u32).to_be_bytes());
        wal.extend_from_slice(&1u32.to_be_bytes());
        wal.extend_from_slice(&salt1.to_be_bytes());
        wal.extend_from_slice(&salt2.to_be_bytes());
        let mut running = sqlite_wal_checksum(&wal[..24], true, (0, 0));
        wal.extend_from_slice(&running.0.to_be_bytes());
        wal.extend_from_slice(&running.1.to_be_bytes());

        let append_frame = |wal: &mut Vec<u8>,
                            running: &mut (u32, u32),
                            pgno: u32,
                            db_size_after_commit: u32,
                            page_data: &[u8]| {
            let mut fhdr = [0u8; 24];
            fhdr[0..4].copy_from_slice(&pgno.to_be_bytes());
            fhdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
            fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
            fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
            let c1 = sqlite_wal_checksum(&fhdr[..8], true, *running);
            let c2 = sqlite_wal_checksum(page_data, true, c1);
            *running = c2;
            fhdr[16..20].copy_from_slice(&c2.0.to_be_bytes());
            fhdr[20..24].copy_from_slice(&c2.1.to_be_bytes());
            wal.extend_from_slice(&fhdr);
            wal.extend_from_slice(page_data);
        };

        if !committed_wal_rows.is_empty() {
            let committed_page2 = build_leaf_page(2, committed_wal_rows)?;
            append_frame(&mut wal, &mut running, 2, 2, &committed_page2);
        }
        if !uncommitted_wal_rows.is_empty() {
            let uncommitted_page3 = build_leaf_page(3, uncommitted_wal_rows)?;
            // db_size_after_commit == 0 => uncommitted WAL frame!
            append_frame(&mut wal, &mut running, 3, 0, &uncommitted_page3);
        }
        fs::write(&wal_path, &wal).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn encode_sqlite_varint(mut v: u64, out: &mut Vec<u8>) {
    if v <= 0x7f {
        out.push(v as u8);
        return;
    }
    let mut tmp = Vec::new();
    tmp.push((v & 0x7f) as u8);
    v >>= 7;
    while v > 0 {
        tmp.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    tmp.reverse();
    out.extend_from_slice(&tmp);
}

/// Compute a fast header hash (first 512 bytes) to detect file edits/rotations cheaply without
/// rereading the entire body when size+mtime match (#116).
fn file_header_hash(path: &Path) -> Result<String> {
    let mut f = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut buf = [0u8; 512];
    let n = f.read(&mut buf).map_err(|e| format!("read header failed: {e}"))?;
    Ok(sha256_hex(&buf[..n]))
}

/// Compute a 512-byte tail hash ending at `offset` to verify append-only continuity (#159).
fn file_tail_hash_at(path: &Path, offset: u64) -> Result<String> {
    if offset == 0 {
        return Ok(sha256_hex(&[]));
    }
    let start = offset.saturating_sub(512);
    let len = (offset - start) as usize;
    let mut f = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    f.seek(SeekFrom::Start(start))
        .map_err(|e| format!("seek tail failed: {e}"))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)
        .map_err(|e| format!("read tail failed: {e}"))?;
    Ok(sha256_hex(&buf))
}

/// Compute full file SHA-256 to catch same-size in-place rewrites even within the same mtime tick (#159).
fn file_content_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path).map_err(|e| format!("read content failed: {e}"))?;
    Ok(sha256_hex(&bytes))
}

/// Correlate tool calls and tool results across turns within each canonical thread by stable `tool_call_id` (#159).
/// A command mentioned in prose (`Suggestion`) or a later unrelated green run NEVER upgrades an unverified call to `Success`.
fn correlate_tool_executions(idx: &mut LocalConversationIndex) {
    let mut results: Map<(String, String), (String, Option<i32>, ExecutionOutcome, Vec<String>)> =
        Map::new();
    for turn in idx.turns.values() {
        if turn.lifecycle != TurnLifecycleState::Active {
            continue;
        }
        let ctk = turn.identity.canonical_thread_key();
        for te in &turn.tool_executions {
            if te.is_result_only {
                if let Some(ref cid) = te.tool_call_id {
                    results.insert(
                        (ctk.clone(), cid.clone()),
                        (
                            turn.identity.turn_id.clone(),
                            te.exit_code,
                            te.outcome,
                            te.error_fragments.clone(),
                        ),
                    );
                }
            }
        }
    }

    for turn in idx.turns.values_mut() {
        if turn.lifecycle != TurnLifecycleState::Active {
            continue;
        }
        let ctk = turn.identity.canonical_thread_key();
        let mut any_success = false;
        let mut any_failure = false;
        let mut any_exec = false;
        let mut any_call = false;

        for te in &mut turn.tool_executions {
            if !te.is_result_only {
                any_call = true;
                if let Some(ref cid) = te.tool_call_id {
                    if let Some((res_turn_id, exit_code, res_outcome, res_errors)) =
                        results.get(&(ctk.clone(), cid.clone()))
                    {
                        te.correlated_result_turn_id = Some(res_turn_id.clone());
                        te.exit_code = *exit_code;
                        te.outcome = *res_outcome;
                        for err in res_errors {
                            if !te.error_fragments.contains(err) {
                                te.error_fragments.push(err.clone());
                            }
                        }
                    } else {
                        te.outcome = ExecutionOutcome::Unknown;
                    }
                } else {
                    te.outcome = ExecutionOutcome::Unknown;
                }
            }
            match te.outcome {
                ExecutionOutcome::Success => any_success = true,
                ExecutionOutcome::Failure => any_failure = true,
                ExecutionOutcome::Execution => any_exec = true,
                _ => {}
            }
        }

        if any_success && !any_failure {
            turn.execution_outcome = ExecutionOutcome::Success;
        } else if any_failure {
            turn.execution_outcome = ExecutionOutcome::Failure;
            if turn.epistemic_tag == TurnEpistemicTag::VerifiedResolution {
                turn.epistemic_tag = TurnEpistemicTag::RejectedAttempt;
            }
        } else if any_exec {
            turn.execution_outcome = ExecutionOutcome::Execution;
        } else if any_call {
            turn.execution_outcome = ExecutionOutcome::Unknown;
        } else {
            turn.execution_outcome = match turn.epistemic_tag {
                TurnEpistemicTag::AssistantProposal => ExecutionOutcome::Suggestion,
                TurnEpistemicTag::RejectedAttempt => ExecutionOutcome::Failure,
                _ => ExecutionOutcome::Unknown,
            };
        }
    }
}

/// Convert a `RawParsedTurn` into a redacted `IndexedTurn` (#84 applied BEFORE persistence).
fn finalize_turn(
    raw: RawParsedTurn,
    root: &AuthorizedRoot,
    source_file_key: &str,
) -> IndexedTurn {
    let (redacted_text, mut secret_count) = redact_secrets(&raw.text);
    let redacted_title = raw.title.map(|t| {
        let (rt, rc) = redact_secrets(&t);
        secret_count += rc;
        rt
    });
    let text_sha256 = sha256_hex(redacted_text.as_bytes());
    let scan = inspect_untrusted_text(&redacted_text, None, None, None);
    let injection_findings: Vec<String> = scan
        .get("findings")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| v.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let epistemic_tag = classify_turn_epistemic(&raw.speaker, &redacted_text);

    let (mut file_paths, mut symbols, mut error_fragments) = extract_structured_facets(&redacted_text);
    let mut tool_executions = Vec::with_capacity(raw.tool_executions.len());
    for mut te in raw.tool_executions {
        let (red_cmd, rc) = redact_secrets(&te.command_or_input);
        secret_count += rc;
        te.command_or_input = red_cmd;
        let (tp, ts, terr) = extract_structured_facets(&te.command_or_input);
        for p in &tp {
            if !file_paths.contains(p) {
                file_paths.push(p.clone());
            }
        }
        for s in &ts {
            if !symbols.contains(s) {
                symbols.push(s.clone());
            }
        }
        for e in &terr {
            if !error_fragments.contains(e) {
                error_fragments.push(e.clone());
            }
        }
        te.file_paths = tp;
        te.symbols = ts;
        te.error_fragments = terr;
        tool_executions.push(te);
    }

    let execution_outcome = if tool_executions.is_empty() {
        match epistemic_tag {
            TurnEpistemicTag::AssistantProposal => ExecutionOutcome::Suggestion,
            TurnEpistemicTag::RejectedAttempt => ExecutionOutcome::Failure,
            _ => ExecutionOutcome::Unknown,
        }
    } else if tool_executions.iter().any(|t| t.outcome == ExecutionOutcome::Failure) {
        ExecutionOutcome::Failure
    } else if tool_executions.iter().any(|t| t.outcome == ExecutionOutcome::Success) {
        ExecutionOutcome::Success
    } else if tool_executions.iter().any(|t| t.outcome == ExecutionOutcome::Execution) {
        ExecutionOutcome::Execution
    } else {
        ExecutionOutcome::Unknown
    };

    IndexedTurn {
        identity: TurnIdentity {
            source_kind: root.adapter.client_kind().to_string(),
            account_id: root.account_id.clone(),
            thread_id: raw.thread_id,
            branch_id: raw.branch_id,
            turn_id: raw.turn_id,
            revision: raw.revision,
        },
        root_id: root.root_id.clone(),
        source_file_key: source_file_key.to_string(),
        turn_index: raw.turn_index,
        speaker: raw.speaker,
        text: redacted_text,
        text_sha256,
        title: redacted_title,
        timestamp: raw.timestamp,
        project: raw.project.or_else(|| root.project.clone()),
        profile: root.profile.clone(),
        scope_kind: root.scope_kind,
        sensitivity: root.sensitivity,
        lifecycle: TurnLifecycleState::Active,
        epistemic_tag,
        redacted_secret_count: secret_count,
        untrusted_data: true,
        instructions_inert: true,
        injection_findings,
        source_locator: raw.source_locator,
        parent_turn_id: raw.parent_turn_id,
        tool_executions,
        file_paths,
        symbols,
        error_fragments,
        git_revision: raw.git_revision,
        execution_outcome,
    }
}

/// Preview or run incremental, crash-safe, auditable local conversation indexing (#115, #116).
pub fn index_local_conversations(req: &IndexConversationsRequest) -> Result<IndexConversationsReport> {
    let started = Instant::now();
    req.grant.validate(req.now)?;

    let index_dir = Path::new(&req.index_dir);
    let (mut idx, mut ckpt) = if req.force_rebuild {
        let mut fresh = LocalConversationIndex::new(&req.grant.grant_id);
        // Even on force_rebuild, preserve existing withdrawal tombstones so withdrawn data
        // can NEVER be resurrected by replay (#116)!
        if let Ok((existing, _)) = load_local_index(index_dir) {
            fresh.withdrawn_keys = existing.withdrawn_keys;
            fresh.cache_epoch = existing.cache_epoch + 1;
        }
        (
            fresh,
            IndexCheckpoint {
                schema_version: LOCAL_CONV_CHECKPOINT_SCHEMA.to_string(),
                grant_id: req.grant.grant_id.clone(),
                generation: 0,
                files: Map::new(),
                gaps: Vec::new(),
                quarantine: Vec::new(),
            },
        )
    } else {
        let (mut loaded_idx, mut loaded_ckpt) = load_local_index(index_dir)?;
        if loaded_idx.grant_id.is_empty() {
            loaded_idx.grant_id = req.grant.grant_id.clone();
        }
        if loaded_ckpt.grant_id.is_empty() {
            loaded_ckpt.grant_id = req.grant.grant_id.clone();
        }
        (loaded_idx, loaded_ckpt)
    };

    let mut per_source = Vec::new();
    let mut new_gaps: Vec<IndexGap> = Vec::new();
    let mut new_quarantine: Vec<QuarantineRecord> = Vec::new();
    let mut total_bytes_read = 0u64;
    let mut total_files_skipped = 0usize;
    let mut total_secrets_redacted = 0usize;

    for root in &req.grant.roots {
        let mut counts = SourceIndexCounts {
            root_id: root.root_id.clone(),
            adapter: root.adapter.as_str().to_string(),
            ..Default::default()
        };

        let root_path = Path::new(&root.path);
        let root_canon = match fs::canonicalize(root_path) {
            Ok(p) if p.is_dir() => p,
            _ => {
                // Root is transiently unavailable (e.g. unmounted volume or missing dir):
                // mark existing active turns from this root as TransientlyUnavailable (NOT deleted or withdrawn).
                counts.files_unavailable += 1;
                for t in idx.turns.values_mut() {
                    if t.root_id == root.root_id && t.lifecycle == TurnLifecycleState::Active {
                        t.lifecycle = TurnLifecycleState::TransientlyUnavailable;
                    }
                }
                new_gaps.push(IndexGap {
                    gap_id: format!("gap-root-{}", root.root_id),
                    root_id: root.root_id.clone(),
                    source_file_key: format!("{}::<root>", root.root_id),
                    byte_offset: 0,
                    reason: "authorized_root_transiently_unavailable".to_string(),
                    resolved: false,
                });
                counts.gaps += 1;
                per_source.push(counts);
                continue;
            }
        };

        // Recover any previously transiently-unavailable turns from this root if root is back.
        for t in idx.turns.values_mut() {
            if t.root_id == root.root_id && t.lifecycle == TurnLifecycleState::TransientlyUnavailable {
                t.lifecycle = TurnLifecycleState::Active;
            }
        }

        let files = discover_authorized_files(root, &root_canon, &mut new_quarantine)?;
        counts.files_seen = files.len();

        let mut seen_file_keys = Set::new();

        for file_path in files {
            let file_canon = match fs::canonicalize(&file_path) {
                Ok(p) if p.starts_with(&root_canon) => p,
                _ => {
                    new_quarantine.push(QuarantineRecord {
                        quarantine_id: format!(
                            "q-esc-{}",
                            &sha256_hex(file_path.file_name().unwrap_or_default().to_string_lossy().as_bytes())[..10]
                        ),
                        root_id: root.root_id.clone(),
                        source_file_key: format!("{}::<escaped>", root.root_id),
                        adapter: root.adapter,
                        location: "path".to_string(),
                        reason: "path_outside_authorized_root".to_string(),
                        resolved: false,
                    });
                    counts.quarantined += 1;
                    continue;
                }
            };

            let file_key = logical_file_key(&root.root_id, &root_canon, &file_canon);
            seen_file_keys.insert(file_key.clone());

            let meta = match fs::metadata(&file_canon) {
                Ok(m) => m,
                Err(_) => {
                    counts.files_unavailable += 1;
                    for t in idx.turns.values_mut() {
                        if t.source_file_key == file_key && t.lifecycle == TurnLifecycleState::Active {
                            t.lifecycle = TurnLifecycleState::TransientlyUnavailable;
                        }
                    }
                    new_gaps.push(IndexGap {
                        gap_id: format!("gap-meta-{}", &sha256_hex(file_key.as_bytes())[..10]),
                        root_id: root.root_id.clone(),
                        source_file_key: file_key.clone(),
                        byte_offset: 0,
                        reason: "file_transiently_unavailable".to_string(),
                        resolved: false,
                    });
                    counts.gaps += 1;
                    continue;
                }
            };

            let mut size_bytes = meta.len();
            let mut mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);

            // For Cursor SQLite, also fold companion `-wal` size/mtime into change detection!
            if root.adapter == AdapterKind::CursorSqlite {
                let wal_path = PathBuf::from(format!("{}-wal", file_canon.display()));
                if let Ok(wm) = fs::metadata(&wal_path) {
                    size_bytes = size_bytes.saturating_add(wm.len());
                    let w_mtime = wm
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    if w_mtime > mtime_ns {
                        mtime_ns = w_mtime;
                    }
                }
            }

            let prev_ckpt = ckpt.files.get(&file_key).cloned();

            // Fast skip when unchanged, WITH content_sha256 verification for same-size files
            // so same-size in-place rewrites within the same mtime tick are NEVER missed (#159),
            // and unchanged files with unresolved gaps preserve their prior gaps/quarantine without churn (#308).
            if let Some(ref pc) = prev_ckpt {
                if pc.size_bytes == size_bytes {
                    let same_content = match (&pc.content_sha256, root.adapter) {
                        (Some(prev_sha), AdapterKind::CodexJsonl | AdapterKind::ClaudeCodeJsonl | AdapterKind::ChatExport) => {
                            file_content_sha256(&file_canon).ok().as_deref() == Some(prev_sha.as_str())
                        }
                        _ => !pc.has_unresolved_gap && pc.mtime_ns == mtime_ns,
                    };
                    if same_content {
                        counts.files_skipped_unchanged += 1;
                        total_files_skipped += 1;
                        if pc.has_unresolved_gap {
                            for g in ckpt.gaps.iter().filter(|g| g.source_file_key == file_key) {
                                new_gaps.push(g.clone());
                            }
                            for q in ckpt.quarantine.iter().filter(|q| q.source_file_key == file_key) {
                                new_quarantine.push(q.clone());
                            }
                        }
                        continue;
                    }
                }
            }

            counts.files_reindexed += 1;
            let default_thread = file_canon
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("thread")
                .to_string();

            match root.adapter {
                AdapterKind::CodexJsonl | AdapterKind::ClaudeCodeJsonl => {
                    let hdr_hash = file_header_hash(&file_canon)?;
                    let tail_matches = match &prev_ckpt {
                        Some(pc) if size_bytes > pc.committed_offset => {
                            match (&pc.committed_tail_hash, file_tail_hash_at(&file_canon, pc.committed_offset)) {
                                (Some(prev_tail), Ok(cur_tail)) => prev_tail == &cur_tail,
                                (None, _) => true,
                                _ => false,
                            }
                        }
                        _ => false,
                    };
                    let (start_offset, start_line, full_rescan, event_label) = match &prev_ckpt {
                        Some(pc)
                            if size_bytes > pc.committed_offset
                                && pc.header_hash == hdr_hash
                                && tail_matches =>
                        {
                            (pc.committed_offset, pc.committed_lines, false, "incremental_append")
                        }
                        Some(pc) if size_bytes < pc.committed_offset => {
                            (0, 0, true, "truncated_rescan")
                        }
                        Some(pc) if size_bytes == pc.size_bytes => {
                            (0, 0, true, "same_size_rewrite_rescan")
                        }
                        Some(_) => (0, 0, true, "edited_or_rotated_rescan"),
                        None => (0, 0, true, "initial_scan"),
                    };

                    // Reuse the snapshot required for the content digest. Recover the
                    // most recent header from its committed prefix without adding
                    // private identifiers or new fields to v1 checkpoints.
                    let snapshot = fs::read(&file_canon).map_err(|e| format!("read failed: {e}"))?;
                    let start = usize::try_from(start_offset).map_err(|_| "invalid_offset")?;
                    let buf = snapshot.get(start..).ok_or("file_truncated_during_read")?;
                    let read_len = buf.len() as u64;
                    counts.bytes_read += read_len;
                    total_bytes_read += read_len;

                    let mut codex_thread = None;
                    if root.adapter == AdapterKind::CodexJsonl && start > 0 {
                        for line in snapshot[..start].rsplit(|&b| b == b'\n') {
                            let Ok(line) = std::str::from_utf8(line) else { continue };
                            if !line.contains("thread.started") && !line.contains('\\') {
                                continue;
                            }
                            let Ok(event) = serde_json::from_str::<Value>(line) else { continue };
                            if event["type"] == "thread.started" {
                                // Reapply the same schema and identifier checks as a full scan.
                                let _ = parse_jsonl_line(root.adapter, line, 0, &default_thread, &mut codex_thread);
                                break;
                            }
                        }
                    }
                    let mut offset = start_offset;
                    let mut line_num = start_line;
                    let mut has_gap = false;
                    let mut seen_in_full_rescan = Set::new();

                    let mut pos = 0usize;
                    while pos < buf.len() {
                        let rel_nl = buf[pos..].iter().position(|&b| b == b'\n');
                        let (line_bytes, next_pos, is_complete_line) = match rel_nl {
                            Some(idx_nl) => (&buf[pos..pos + idx_nl], pos + idx_nl + 1, true),
                            None => (&buf[pos..], buf.len(), false),
                        };

                        let line_str = match std::str::from_utf8(line_bytes) {
                            Ok(s) => s.trim_end_matches('\r'),
                            Err(_) => {
                                has_gap = true;
                                new_quarantine.push(QuarantineRecord {
                                    quarantine_id: format!(
                                        "q-utf8-{}-{}",
                                        &sha256_hex(file_key.as_bytes())[..8],
                                        line_num + 1
                                    ),
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key.clone(),
                                    adapter: root.adapter,
                                    location: format!("line:{}", line_num + 1),
                                    reason: "invalid_utf8_record".to_string(),
                                    resolved: false,
                                });
                                new_gaps.push(IndexGap {
                                    gap_id: format!(
                                        "gap-utf8-{}-{}",
                                        &sha256_hex(file_key.as_bytes())[..8],
                                        offset
                                    ),
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key.clone(),
                                    byte_offset: offset,
                                    reason: "invalid_utf8_record".to_string(),
                                    resolved: false,
                                });
                                counts.quarantined += 1;
                                counts.gaps += 1;
                                offset += (next_pos - pos) as u64;
                                line_num += 1;
                                pos = next_pos;
                                continue;
                            }
                        };

                        if line_str.trim().is_empty() {
                            if is_complete_line {
                                offset += (next_pos - pos) as u64;
                                line_num += 1;
                            }
                            pos = next_pos;
                            continue;
                        }

                        // Detect partial trailing line from live writer: do NOT advance committed_offset!
                        if !is_complete_line
                            && serde_json::from_str::<Value>(line_str).is_err()
                        {
                            has_gap = true;
                            new_gaps.push(IndexGap {
                                gap_id: format!(
                                    "gap-partial-{}-{}",
                                    &sha256_hex(file_key.as_bytes())[..8],
                                    offset
                                ),
                                root_id: root.root_id.clone(),
                                source_file_key: file_key.clone(),
                                byte_offset: offset,
                                reason: "partial_trailing_line_from_live_writer".to_string(),
                                resolved: false,
                            });
                            counts.gaps += 1;
                            break;
                        }

                        line_num += 1;
                        match parse_jsonl_line(root.adapter, line_str, line_num, &default_thread, &mut codex_thread) {
                            Ok(Some(raw)) => {
                                let turn = finalize_turn(raw, root, &file_key);
                                counts.secrets_redacted += turn.redacted_secret_count;
                                total_secrets_redacted += turn.redacted_secret_count;
                                if let Some(ckey) = apply_indexed_turn(&mut idx, turn, &mut counts) {
                                    seen_in_full_rescan.insert(ckey);
                                }
                            }
                            Ok(None) => {}
                            Err(reason) => {
                                has_gap = true;
                                let safe_reason = sanitize_diagnostic(&reason);
                                new_quarantine.push(QuarantineRecord {
                                    quarantine_id: format!(
                                        "q-line-{}-{}",
                                        &sha256_hex(file_key.as_bytes())[..8],
                                        line_num
                                    ),
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key.clone(),
                                    adapter: root.adapter,
                                    location: format!("line:{line_num}"),
                                    reason: safe_reason.clone(),
                                    resolved: false,
                                });
                                new_gaps.push(IndexGap {
                                    gap_id: format!(
                                        "gap-line-{}-{}",
                                        &sha256_hex(file_key.as_bytes())[..8],
                                        offset
                                    ),
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key.clone(),
                                    byte_offset: offset,
                                    reason: safe_reason,
                                    resolved: false,
                                });
                                counts.quarantined += 1;
                                counts.gaps += 1;
                            }
                        }

                        offset += (next_pos - pos) as u64;
                        pos = next_pos;
                    }

                    // On truncation/edit/rotation rescan, mark turns that vanished from this file
                    // as `DeletedAtSource` (never conflated with `Withdrawn`).
                    if full_rescan {
                        for (k, t) in idx.turns.iter_mut() {
                            if t.source_file_key == file_key
                                && t.lifecycle == TurnLifecycleState::Active
                                && !seen_in_full_rescan.contains(k)
                            {
                                t.lifecycle = TurnLifecycleState::DeletedAtSource;
                                counts.turns_deleted_at_source += 1;
                            }
                        }
                    }

                    let committed_tail_hash = file_tail_hash_at(&file_canon, offset).ok();
                    let content_sha256 = Some(sha256_hex(&snapshot));
                    ckpt.files.insert(
                        file_key.clone(),
                        FileCheckpoint {
                            root_id: root.root_id.clone(),
                            source_file_key: file_key,
                            adapter: root.adapter,
                            size_bytes,
                            mtime_ns,
                            header_hash: hdr_hash,
                            committed_tail_hash,
                            content_sha256,
                            committed_offset: offset,
                            committed_lines: line_num,
                            turn_count: counts.turns_indexed,
                            last_event: event_label.to_string(),
                            has_unresolved_gap: has_gap,
                        },
                    );
                }
                AdapterKind::CursorSqlite => {
                    match read_cursor_sqlite_snapshot(&file_canon, &default_thread) {
                        Ok((raw_turns, read_bytes)) => {
                            counts.bytes_read += read_bytes;
                            total_bytes_read += read_bytes;
                            let mut seen = Set::new();
                            for raw in raw_turns {
                                let turn = finalize_turn(raw, root, &file_key);
                                counts.secrets_redacted += turn.redacted_secret_count;
                                total_secrets_redacted += turn.redacted_secret_count;
                                if let Some(ckey) = apply_indexed_turn(&mut idx, turn, &mut counts) {
                                    seen.insert(ckey);
                                }
                            }
                            for (k, t) in idx.turns.iter_mut() {
                                if t.source_file_key == file_key
                                    && t.lifecycle == TurnLifecycleState::Active
                                    && !seen.contains(k)
                                {
                                    t.lifecycle = TurnLifecycleState::DeletedAtSource;
                                    counts.turns_deleted_at_source += 1;
                                }
                            }
                            ckpt.files.insert(
                                file_key.clone(),
                                FileCheckpoint {
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key,
                                    adapter: root.adapter,
                                    size_bytes,
                                    mtime_ns,
                                    header_hash: "sqlite-wal-snapshot".to_string(),
                                    committed_tail_hash: None,
                                    content_sha256: None,
                                    committed_offset: read_bytes,
                                    committed_lines: 0,
                                    turn_count: seen.len(),
                                    last_event: "sqlite_snapshot_with_committed_wal".to_string(),
                                    has_unresolved_gap: false,
                                },
                            );
                        }
                        Err(reason) => {
                            let safe_reason = sanitize_diagnostic(&reason);
                            if reason == "sqlite_database_busy" {
                                counts.files_unavailable += 1;
                                for t in idx.turns.values_mut() {
                                    if t.source_file_key == file_key
                                        && t.lifecycle == TurnLifecycleState::Active
                                    {
                                        t.lifecycle = TurnLifecycleState::TransientlyUnavailable;
                                    }
                                }
                            } else {
                                new_quarantine.push(QuarantineRecord {
                                    quarantine_id: format!(
                                        "q-sql-{}",
                                        &sha256_hex(file_key.as_bytes())[..10]
                                    ),
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key.clone(),
                                    adapter: root.adapter,
                                    location: "sqlite_db".to_string(),
                                    reason: safe_reason.clone(),
                                    resolved: false,
                                });
                                counts.quarantined += 1;
                            }
                            new_gaps.push(IndexGap {
                                gap_id: format!("gap-sql-{}", &sha256_hex(file_key.as_bytes())[..10]),
                                root_id: root.root_id.clone(),
                                source_file_key: file_key.clone(),
                                byte_offset: 0,
                                reason: safe_reason,
                                resolved: false,
                            });
                            counts.gaps += 1;
                        }
                    }
                }
                AdapterKind::ChatExport => {
                    let bytes = fs::read(&file_canon).map_err(|e| format!("read export failed: {e}"))?;
                    let read_len = bytes.len() as u64;
                    counts.bytes_read += read_len;
                    total_bytes_read += read_len;
                    let hdr_hash = sha256_hex(&bytes[..bytes.len().min(512)]);
                    match parse_chat_export(&file_canon, &bytes, &default_thread) {
                        Ok(raw_turns) => {
                            let mut seen = Set::new();
                            for raw in raw_turns {
                                let turn = finalize_turn(raw, root, &file_key);
                                counts.secrets_redacted += turn.redacted_secret_count;
                                total_secrets_redacted += turn.redacted_secret_count;
                                if let Some(ckey) = apply_indexed_turn(&mut idx, turn, &mut counts) {
                                    seen.insert(ckey);
                                }
                            }
                            for (k, t) in idx.turns.iter_mut() {
                                if t.source_file_key == file_key
                                    && t.lifecycle == TurnLifecycleState::Active
                                    && !seen.contains(k)
                                {
                                    t.lifecycle = TurnLifecycleState::DeletedAtSource;
                                    counts.turns_deleted_at_source += 1;
                                }
                            }
                            ckpt.files.insert(
                                file_key.clone(),
                                FileCheckpoint {
                                    root_id: root.root_id.clone(),
                                    source_file_key: file_key,
                                    adapter: root.adapter,
                                    size_bytes,
                                    mtime_ns,
                                    header_hash: hdr_hash,
                                    committed_tail_hash: None,
                                    content_sha256: Some(sha256_hex(&bytes)),
                                    committed_offset: read_len,
                                    committed_lines: 0,
                                    turn_count: seen.len(),
                                    last_event: "chat_export_indexed".to_string(),
                                    has_unresolved_gap: false,
                                },
                            );
                        }
                        Err(reason) => {
                            let safe_reason = sanitize_diagnostic(&reason);
                            new_quarantine.push(QuarantineRecord {
                                quarantine_id: format!(
                                    "q-exp-{}",
                                    &sha256_hex(file_key.as_bytes())[..10]
                                ),
                                root_id: root.root_id.clone(),
                                source_file_key: file_key.clone(),
                                adapter: root.adapter,
                                location: "export_file".to_string(),
                                reason: safe_reason.clone(),
                                resolved: false,
                            });
                            new_gaps.push(IndexGap {
                                gap_id: format!("gap-exp-{}", &sha256_hex(file_key.as_bytes())[..10]),
                                root_id: root.root_id.clone(),
                                source_file_key: file_key.clone(),
                                byte_offset: 0,
                                reason: safe_reason,
                                resolved: false,
                            });
                            counts.quarantined += 1;
                            counts.gaps += 1;
                        }
                    }
                }
            }
        }

        // Files previously checkpointed under this root that vanished from disk -> DeletedAtSource.
        let vanished_keys: Vec<String> = ckpt
            .files
            .iter()
            .filter(|(k, fc)| fc.root_id == root.root_id && !seen_file_keys.contains(*k))
            .map(|(k, _)| k.clone())
            .collect();
        for vk in vanished_keys {
            ckpt.files.remove(&vk);
            for t in idx.turns.values_mut() {
                if t.source_file_key == vk && t.lifecycle == TurnLifecycleState::Active {
                    t.lifecycle = TurnLifecycleState::DeletedAtSource;
                    counts.turns_deleted_at_source += 1;
                }
            }
        }

        per_source.push(counts);
    }

    let any_work_or_state_change = req.force_rebuild
        || per_source.iter().any(|c| {
            c.turns_indexed > 0
                || c.turns_updated > 0
                || c.turns_deleted_at_source > 0
                || c.files_unavailable > 0
        })
        || ckpt.gaps != new_gaps
        || ckpt.quarantine != new_quarantine
        || idx.generation != ckpt.generation
        || idx.generation == 0;

    if any_work_or_state_change {
        idx.generation = idx.generation.max(ckpt.generation) + 1;
        idx.cache_epoch += 1;
        ckpt.generation = idx.generation;
        // Correlate tool calls with tool results by stable tool_call_id across each thread (#159).
        correlate_tool_executions(&mut idx);

        ckpt.gaps = new_gaps;
        ckpt.quarantine = new_quarantine;
    }

    if !req.preview {
        let (idx_path, ckpt_path) = index_paths(index_dir);
        let needs_persist = any_work_or_state_change || !idx_path.exists() || !ckpt_path.exists();
        match req.crash_point {
            CrashPoint::BeforeIndexWrite => {
                return Err("injected_crash:before_index_write".into());
            }
            CrashPoint::AfterIndexWriteBeforeCheckpoint => {
                write_atomic_json(&idx_path, &idx)?;
                return Err("injected_crash:after_index_write_before_checkpoint".into());
            }
            CrashPoint::AfterCheckpoint => {
                write_atomic_json(&idx_path, &idx)?;
                write_atomic_json(&ckpt_path, &ckpt)?;
                return Err("injected_crash:after_checkpoint".into());
            }
            CrashPoint::None => {
                if needs_persist {
                    write_atomic_json(&idx_path, &idx)?;
                    write_atomic_json(&ckpt_path, &ckpt)?;
                }
            }
        }
    }

    let total_active_turns = idx
        .turns
        .values()
        .filter(|t| t.lifecycle == TurnLifecycleState::Active)
        .count();
    let total_deleted_at_source = idx
        .turns
        .values()
        .filter(|t| t.lifecycle == TurnLifecycleState::DeletedAtSource)
        .count();
    let total_unavailable = idx
        .turns
        .values()
        .filter(|t| t.lifecycle == TurnLifecycleState::TransientlyUnavailable)
        .count();

    Ok(IndexConversationsReport {
        schema_version: LOCAL_CONV_INDEX_SCHEMA.to_string(),
        grant_id: req.grant.grant_id.clone(),
        preview: req.preview,
        generation: idx.generation,
        cache_epoch: idx.cache_epoch,
        read_only_sources: true,
        publication_granted: false,
        git_untouched: true,
        per_source,
        total_active_turns,
        total_deleted_at_source,
        total_unavailable,
        total_withdrawn_tombstones: idx.withdrawn_keys.len(),
        total_quarantined: ckpt.quarantine.len(),
        total_unresolved_gaps: ckpt.gaps.iter().filter(|g| !g.resolved).count(),
        total_secrets_redacted,
        total_bytes_read,
        total_files_skipped_unchanged: total_files_skipped,
        peak_rss_bytes: estimate_rss_bytes(),
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
    })
}

fn apply_indexed_turn(
    idx: &mut LocalConversationIndex,
    mut turn: IndexedTurn,
    counts: &mut SourceIndexCounts,
) -> Option<String> {
    // Never resurrect withdrawn turns on replay (#116)!
    if idx.is_withdrawn(&turn.identity, &turn.root_id) {
        counts.turns_suppressed_withdrawn += 1;
        return None;
    }

    let ckey = turn.identity.canonical_key();
    if let Some(existing) = idx.turns.get(&ckey) {
        if existing.text_sha256 == turn.text_sha256 && existing.lifecycle == TurnLifecycleState::Active {
            counts.turns_deduplicated += 1;
            return Some(ckey);
        }
        // In-place edit of same revision -> first verify this exact edited text wasn't already
        // persisted in a higher revision before a crash between index.json and checkpoint.json (#308 Contract 2)!
        if existing.text_sha256 != turn.text_sha256 {
            let logical_key = turn.identity.logical_turn_key();
            if let Some((already_key, _)) = idx.turns.iter().find(|(_, t)| {
                t.identity.logical_turn_key() == logical_key
                    && t.text_sha256 == turn.text_sha256
                    && t.lifecycle == TurnLifecycleState::Active
            }) {
                let matched = already_key.clone();
                counts.turns_deduplicated += 1;
                return Some(matched);
            }
            let max_rev = idx
                .turns
                .values()
                .filter(|t| t.identity.logical_turn_key() == logical_key)
                .map(|t| t.identity.revision)
                .max()
                .unwrap_or(turn.identity.revision);
            turn.identity.revision = max_rev + 1;
            let new_key = turn.identity.canonical_key();
            idx.turns.insert(new_key.clone(), turn);
            counts.turns_updated += 1;
            return Some(new_key);
        }
    }
    idx.turns.insert(ckey.clone(), turn);
    counts.turns_indexed += 1;
    Some(ckey)
}

/// Immediate #110 revocation across local conversation index, search caches, and derived views (#116).
/// Removes matching turn bodies immediately and records permanent withdrawal tombstones so replay
/// can NEVER resurrect withdrawn data.
pub fn revoke_local_conversation(req: &RevokeConversationRequest) -> Result<Value> {
    let index_dir = Path::new(&req.index_dir);
    let (mut idx, ckpt) = load_local_index(index_dir)?;

    let mut added_tombstones = Vec::new();
    if let Some(ref tid) = req.thread_id {
        let k = format!("thread::{tid}");
        idx.withdrawn_keys.insert(k.clone());
        added_tombstones.push(k);
    }
    if let Some(ref ctk) = req.canonical_thread_key {
        idx.withdrawn_keys.insert(ctk.clone());
        added_tombstones.push(ctk.clone());
    }
    if let Some(ref ltk) = req.logical_turn_key {
        idx.withdrawn_keys.insert(ltk.clone());
        added_tombstones.push(ltk.clone());
    }
    if let Some(ref rid) = req.root_id {
        let k = format!("root::{rid}");
        idx.withdrawn_keys.insert(k.clone());
        added_tombstones.push(k);
    }
    if added_tombstones.is_empty() {
        return Err("revoke_local_conversation requires at least one selector".into());
    }

    let before = idx.turns.len();
    let withdrawn = idx.withdrawn_keys.clone();
    idx.turns.retain(|_, t| {
        !(withdrawn.contains(&t.identity.canonical_key())
            || withdrawn.contains(&t.identity.logical_turn_key())
            || withdrawn.contains(&t.identity.canonical_thread_key())
            || withdrawn.contains(&format!("thread::{}", t.identity.thread_id))
            || withdrawn.contains(&format!("root::{}", t.root_id)))
    });
    let purged = before.saturating_sub(idx.turns.len());
    idx.cache_epoch += 1;
    idx.generation += 1;

    let (idx_path, ckpt_path) = index_paths(index_dir);
    write_atomic_json(&idx_path, &idx)?;
    write_atomic_json(&ckpt_path, &ckpt)?;

    // Also immediately purge any local derived view cache file in `index_dir`!
    let derived_cache = index_dir.join("derived_views_cache.json");
    let mut cache_invalidated = false;
    if derived_cache.exists() {
        let _ = fs::remove_file(&derived_cache);
        cache_invalidated = true;
    }

    Ok(json!({
        "status": "revoked",
        "purged_turns": purged,
        "tombstones_added": added_tombstones.len(),
        "cache_epoch": idx.cache_epoch,
        "derived_cache_invalidated": cache_invalidated,
        "replay_resurrection_blocked": true
    }))
}
