//! Evolving relevance with attributable evidence (#132).
//!
//! Treats accumulated knowledge as an evolving representation of intellectual interests:
//! - Preserves three strictly separated, independently attributable, timestamped, and
//!   revisable layers per saved link/document:
//!   1. `SourceMaterial` — immutable, untrusted source snapshot + indexed passages
//!      (SHA-256 verified, scanned and delimited against prompt injection, never executed).
//!   2. `UserCommentary` — explicit human-authored notes, capture rationales, and
//!      corrections, structurally attributed only to `UserAuthor::User`.
//!   3. `AgentInterpretation` — inferred relevance, highlighted passages, and
//!      supporting prior-note citations, structurally attributed only to `AgentAuthor::Agent`,
//!      with explicit lifecycle status (`active`, `superseded`, `contradicted`, `withdrawn`).
//! - Structural invariant: an inferred agent interpretation can NEVER become a user
//!   statement through repetition, re-ingestion, or promotion.
//! - Preserves both "Why did I save this then?" (`why_then`) and "Why might it matter
//!   now?" (`why_now`) independently, without mutating source material or erasing T0.
//! - Offline-first, daemonless, zero required settings, zero model service.
//! - Strict store isolation and negative-evidence exclusion (unrelated, superseded,
//!   contradicted, withdrawn, redacted, and over-ceiling sensitivity notes cannot drive
//!   current suggestions or leak across stores, including across warm caches).

use crate::{
    codec::sha256_hex,
    ingest::validate_safe_url,
    retrieval::{inspect_untrusted_text, packed_trigram_cosine, packed_trigrams, stem_token},
    store::{Attention, Graph},
    Datagram, Field, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set, HashMap},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, String>;

pub const RELEVANCE_SCHEMA_VERSION: u8 = 1;
pub const RELEVANCE_CANONICAL_REF: &str = "refs/heads/memoria/relevance";
pub const RELEVANCE_REMOTE_REF: &str = "refs/remotes/origin/memoria/relevance";
pub const RELEVANCE_CANONICAL_PREFIX: &str = "note-data/relevance";
pub const RELEVANCE_DIFF_SCHEMA_VERSION: &str = "memoria.relevance_diff.v1";
const MAX_HIGHLIGHTED_PASSAGES: usize = 5;
const MAX_CITATIONS_PER_PASSAGE: usize = 5;
const MIN_SINGLE_TERM_LEN: usize = 6;
const MIN_SINGLE_TERM_SCORE: f64 = 0.45;
const MIN_MULTI_TERM_SCORE: f64 = 0.18;

// ---------------------------------------------------------------------------
// Strictly separated attribution types
// ---------------------------------------------------------------------------

/// Structurally restricts `UserCommentary` attribution to human users only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAuthor {
    User,
}

/// Structurally restricts `AgentInterpretation` attribution to agents only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAuthor {
    Agent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Agent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentaryKind {
    CaptureRationale,
    Note,
    Correction,
    WithdrawalReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterpretationStatus {
    Active,
    Superseded,
    Contradicted,
    Withdrawn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonState {
    Attributed,
    Unknown,
}

// ---------------------------------------------------------------------------
// Layer 1: Immutable, untrusted SourceMaterial
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePassage {
    pub passage_index: usize,
    pub char_start: usize,
    pub char_end: usize,
    pub text: String,
    pub passage_sha256: String,
    pub untrusted_data: bool,
    pub quarantined: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInjectionReport {
    pub untrusted_data: bool,
    pub executable: bool,
    pub quarantined: bool,
    pub finding_count: usize,
    pub findings: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMaterial {
    pub url: Option<String>,
    pub title: Option<String>,
    pub captured_at: u64,
    pub captured_revision: String,
    pub raw_text: String,
    pub source_sha256: String,
    pub untrusted_data: bool,
    pub executable: bool,
    pub injection_scan: SourceInjectionReport,
    pub passages: Vec<SourcePassage>,
}

// ---------------------------------------------------------------------------
// Layer 2: Explicit UserCommentary (human-only)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCommentary {
    pub commentary_id: String,
    pub author: UserAuthor,
    pub kind: CommentaryKind,
    pub recorded_at: u64,
    pub revision: String,
    pub is_capture_time: bool,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_interpretation_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Layer 3: Revisable AgentInterpretation (agent-only)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCitation {
    pub node_id: u32,
    pub revision: String,
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub labels: Vec<String>,
    pub payload_excerpt: String,
    pub matched_terms: Vec<String>,
    pub score: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighlightedPassage {
    pub passage_index: usize,
    pub char_start: usize,
    pub char_end: usize,
    pub passage_sha256: String,
    pub untrusted_source_data: bool,
    pub quarantined: bool,
    pub excerpt: String,
    pub matched_terms: Vec<String>,
    pub relevance_score: f64,
    pub supporting_evidence: Vec<EvidenceCitation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusTransition {
    pub from: InterpretationStatus,
    pub to: InterpretationStatus,
    pub at: u64,
    pub revision: String,
    pub by: ActorKind,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_commentary_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInterpretation {
    pub interpretation_id: String,
    pub author: AgentAuthor,
    pub status: InterpretationStatus,
    pub recorded_at: u64,
    pub evaluated_revision: String,
    pub is_capture_time: bool,
    pub reason_state: ReasonState,
    pub summary: String,
    pub highlighted_passages: Vec<HighlightedPassage>,
    pub supporting_evidence: Vec<EvidenceCitation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub status_history: Vec<StatusTransition>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Complete persisted record for a saved link/document in a single isolated store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedLinkRecord {
    pub schema_version: u8,
    pub datagram_version: u8,
    pub link_id: String,
    pub source_material: SourceMaterial,
    pub user_commentary: Vec<UserCommentary>,
    pub agent_interpretations: Vec<AgentInterpretation>,
    #[serde(default, skip_serializing_if = "Set::is_empty")]
    pub dismissed_association_nodes: Set<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_archived: bool,
}

// ---------------------------------------------------------------------------
// Request DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveLinkRequest {
    pub revision: String,
    #[serde(default)]
    pub link_id: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub raw_text: String,
    pub now: u64,
    #[serde(default)]
    pub user_commentary: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub skip_enrichment: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhyNowRequest {
    pub link_id: String,
    pub revision: String,
    pub now: u64,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default = "default_true")]
    pub record: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddCommentaryRequest {
    pub link_id: String,
    pub revision: String,
    pub now: u64,
    pub text: String,
    #[serde(default = "default_note_kind")]
    pub kind: CommentaryKind,
    #[serde(default)]
    pub target_interpretation_id: Option<String>,
}

fn default_note_kind() -> CommentaryKind {
    CommentaryKind::Note
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviseInterpretationRequest {
    pub link_id: String,
    pub interpretation_id: String,
    pub new_status: InterpretationStatus,
    pub revision: String,
    pub now: u64,
    #[serde(default = "default_user_actor")]
    pub by: ActorKind,
    pub reason: String,
    #[serde(default)]
    pub user_correction_text: Option<String>,
}

fn default_user_actor() -> ActorKind {
    ActorKind::User
}

// ---------------------------------------------------------------------------
// Store-scoped warm cache (strictly keyed by canonical git-common-dir + commit + ceiling)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CacheKey {
    canonical_git_common_dir: PathBuf,
    commit_oid: String,
    max_sensitivity: Option<u8>,
}

#[derive(Clone, Debug)]
struct IndexedPriorNote {
    node_id: u32,
    provenance: String,
    source: Option<String>,
    time: Option<String>,
    labels: Vec<String>,
    payload: String,
    stems: Map<String, usize>,
    text_parts: Vec<String>,
}

#[derive(Clone, Debug)]
struct IndexedStoreSnapshot {
    commit_oid: String,
    permitted_notes: Vec<IndexedPriorNote>,
    excluded_count: usize,
    excluded_reasons: Map<String, usize>,
    doc_freq: Map<String, usize>,
}

/// Process-local warm cache for prior-research indexing.
///
/// Keyed strictly by `(canonical_git_common_dir, commit_oid, max_sensitivity)` so:
/// - Store A's cached index can NEVER be served to Store B.
/// - Any commit change (e.g., contradicting or withdrawing a prior note) immediately
///   misses stale entries and re-indexes only currently permitted notes.
#[derive(Clone, Debug, Default)]
pub struct RelevanceCache {
    entries: Map<CacheKey, IndexedStoreSnapshot>,
}

impl RelevanceCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

// ---------------------------------------------------------------------------
// Repo-scoped Git helpers (never rely on global state or ambient caches)
// ---------------------------------------------------------------------------

fn git_in(repo_dir: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(repo_dir)
        .arg("--no-replace-objects")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn git: {e}"))?;
    let mut stdin = child.stdin.take().unwrap();
    let (sent, out) = if input.is_empty() {
        drop(stdin);
        let o = child.wait_with_output().map_err(|e| format!("wait git: {e}"));
        (Ok(()), o)
    } else {
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let res = stdin.write_all(input);
                drop(stdin);
                res
            });
            let o = child.wait_with_output().map_err(|e| format!("wait git: {e}"));
            let s = writer
                .join()
                .map_err(|_| std::io::Error::other("git stdin writer panicked"))
                .and_then(|r| r);
            (s, o)
        })
    };
    let out = out?;
    if !out.status.success() || sent.is_err() {
        return Err(format!("git {} failed", args.first().copied().unwrap_or("")));
    }
    Ok(out.stdout)
}

fn canonical_git_common_dir(repo_dir: &Path) -> Result<PathBuf> {
    let raw = git_in(repo_dir, &["rev-parse", "--git-common-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-common-dir")?
        .trim();
    let p = PathBuf::from(s);
    let abs = if p.is_absolute() {
        p
    } else {
        repo_dir.join(p)
    };
    fs::canonicalize(&abs).or(Ok(abs))
}

fn relevance_dir_in(repo_dir: &Path) -> Result<PathBuf> {
    Ok(canonical_git_common_dir(repo_dir)?
        .join("memoria")
        .join("relevance"))
}

fn resolve_commit_in(repo_dir: &Path, rev: &str) -> Result<String> {
    let raw = git_in(
        repo_dir,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
        &[],
    )?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git output")?
        .trim();
    if !matches!(s.len(), 40 | 64) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid commit object id".into());
    }
    Ok(s.to_owned())
}

fn load_snapshot_in(repo_dir: &Path, commit: &str) -> Result<(Graph, Map<u32, Datagram>)> {
    let snap = crate::store::with_repo_root(repo_dir, || crate::store::Snapshot::load(commit))?;
    Ok((snap.graph, snap.records))
}

// ---------------------------------------------------------------------------
// Tokenization, passage segmentation, and prompt-injection confinement
// ---------------------------------------------------------------------------

fn is_relevance_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "about"
            | "above"
            | "after"
            | "again"
            | "all"
            | "also"
            | "am"
            | "an"
            | "and"
            | "any"
            | "are"
            | "as"
            | "at"
            | "be"
            | "because"
            | "been"
            | "before"
            | "being"
            | "between"
            | "both"
            | "but"
            | "by"
            | "can"
            | "could"
            | "did"
            | "do"
            | "does"
            | "doing"
            | "down"
            | "during"
            | "each"
            | "few"
            | "for"
            | "from"
            | "further"
            | "had"
            | "has"
            | "have"
            | "having"
            | "he"
            | "her"
            | "here"
            | "hers"
            | "him"
            | "his"
            | "how"
            | "i"
            | "if"
            | "in"
            | "into"
            | "is"
            | "it"
            | "its"
            | "just"
            | "may"
            | "me"
            | "might"
            | "more"
            | "most"
            | "must"
            | "my"
            | "no"
            | "nor"
            | "not"
            | "now"
            | "of"
            | "off"
            | "on"
            | "once"
            | "only"
            | "or"
            | "other"
            | "our"
            | "out"
            | "over"
            | "own"
            | "same"
            | "she"
            | "should"
            | "so"
            | "some"
            | "such"
            | "than"
            | "that"
            | "the"
            | "their"
            | "them"
            | "then"
            | "there"
            | "these"
            | "they"
            | "this"
            | "those"
            | "through"
            | "to"
            | "too"
            | "under"
            | "until"
            | "up"
            | "us"
            | "use"
            | "used"
            | "using"
            | "very"
            | "was"
            | "we"
            | "were"
            | "what"
            | "when"
            | "where"
            | "which"
            | "while"
            | "who"
            | "why"
            | "will"
            | "with"
            | "would"
            | "you"
            | "your"
    )
}

fn stem_counts(text: &str) -> Map<String, usize> {
    let mut counts = Map::new();
    let mut cur = String::new();
    let flush = |buf: &mut String, map: &mut Map<String, usize>| {
        if buf.len() >= 3 && !is_relevance_stopword(buf) {
            let st = stem_token(buf);
            if st.len() >= 3 && !is_relevance_stopword(&st) {
                *map.entry(st).or_insert(0) += 1;
            }
        }
        buf.clear();
    };
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            flush(&mut cur, &mut counts);
        }
    }
    if !cur.is_empty() {
        flush(&mut cur, &mut counts);
    }
    counts
}

fn scan_source_injection(
    raw_text: &str,
    title: Option<&str>,
    url: Option<&str>,
) -> SourceInjectionReport {
    let env = inspect_untrusted_text(raw_text, title, url, None);
    let findings = env
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let quarantined = env
        .get("quarantined")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    SourceInjectionReport {
        untrusted_data: true,
        executable: false,
        quarantined,
        finding_count: findings.len(),
        findings,
    }
}

/// Deterministically segment untrusted source text into indexed passages with exact offsets.
///
/// Prefers paragraph boundaries (`\n\n`). If the document is a single paragraph containing
/// multiple sentences, falls back to sentence segmentation so individual claims can be
/// highlighted cleanly.
pub fn segment_passages(raw_text: &str) -> Vec<SourcePassage> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let bytes = raw_text.as_bytes();
    let len = bytes.len();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'\n' {
            let mut j = i + 1;
            while j < len && (bytes[j] == b' ' || bytes[j] == b'\t' || bytes[j] == b'\r') {
                j += 1;
            }
            if j < len && bytes[j] == b'\n' {
                spans.push((start, i));
                i = j + 1;
                while i < len && (bytes[i] == b'\n' || bytes[i] == b'\r') {
                    i += 1;
                }
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if start < len {
        spans.push((start, len));
    }

    let trimmed_spans: Vec<(usize, usize)> = spans
        .into_iter()
        .filter_map(|(s, e)| trim_span(raw_text, s, e))
        .collect();

    // If only a single paragraph exists, split into sentences when multiple sentences exist.
    let final_spans = if trimmed_spans.len() == 1 {
        let (p_start, p_end) = trimmed_spans[0];
        let sentence_spans = split_sentences(raw_text, p_start, p_end);
        if sentence_spans.len() > 1 {
            sentence_spans
        } else {
            trimmed_spans
        }
    } else {
        trimmed_spans
    };

    final_spans
        .into_iter()
        .enumerate()
        .map(|(idx, (s, e))| {
            let slice = &raw_text[s..e];
            let inj = inspect_untrusted_text(slice, None, None, None);
            let quarantined = inj
                .get("quarantined")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            SourcePassage {
                passage_index: idx,
                char_start: s,
                char_end: e,
                text: slice.to_owned(),
                passage_sha256: sha256_hex(slice.as_bytes()),
                untrusted_data: true,
                quarantined,
            }
        })
        .collect()
}

fn trim_span(text: &str, mut s: usize, mut e: usize) -> Option<(usize, usize)> {
    while s < e && text[s..e].chars().next().is_some_and(char::is_whitespace) {
        s += text[s..e].chars().next().unwrap().len_utf8();
    }
    while s < e && text[s..e].chars().next_back().is_some_and(char::is_whitespace) {
        e -= text[s..e].chars().next_back().unwrap().len_utf8();
    }
    (s < e).then_some((s, e))
}

fn split_sentences(text: &str, base_start: usize, base_end: usize) -> Vec<(usize, usize)> {
    let slice = &text[base_start..base_end];
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if (b == b'.' || b == b'!' || b == b'?')
            && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace())
        {
            if let Some((ts, te)) = trim_span(text, base_start + start, base_start + i + 1) {
                out.push((ts, te));
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        if let Some((ts, te)) = trim_span(text, base_start + start, base_end) {
            out.push((ts, te));
        }
    }
    out
}

/// Sanitize and delimit untrusted passage text so it is strictly represented as quoted data.
fn delimit_untrusted_excerpt(text: &str) -> String {
    let compact: String = text
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    let trimmed = compact.trim();
    if trimmed.len() <= 320 {
        trimmed.to_owned()
    } else {
        let mut end = 320;
        while !trimmed.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

// ---------------------------------------------------------------------------
// Permitted prior-note indexing & strict negative-evidence exclusion
// ---------------------------------------------------------------------------

fn build_store_index(
    repo_dir: &Path,
    commit_oid: &str,
    max_sensitivity: Option<u8>,
) -> Result<IndexedStoreSnapshot> {
    if let Some(m) = max_sensitivity {
        if m > 3 {
            return Err(format!("invalid max_sensitivity {m} (expected 0..=3)"));
        }
    }
    let (graph, records) = load_snapshot_in(repo_dir, commit_oid)?;

    // Collect graph-level negative-evidence sets without conflating attention state with
    // explicit withdrawal or physical archive transitions (#298, #243):
    // 1. Superseded targets (`supersedes` edge or `MaintenanceState::Superseded`)
    // 2. Withdrawn targets (`withdraws` / `retracts` edge, `GuidanceStatus::Withdrawn`, or label `withdrawn` / `retracted`)
    // 3. Unresolved contradicted notes (both endpoints of `contradicts` edge unless superseded)
    // 4. Explicitly archived labels (`archived`)
    // 5. Reversible attention states (`Attention::Dismissed` -> `dismissed`, `Attention::Dormant` -> `dormant`)
    let mut superseded_ids: Set<u32> = Set::new();
    let mut withdrawn_ids: Set<u32> = Set::new();
    let mut contradicted_ids: Set<u32> = Set::new();
    let mut archived_ids: Set<u32> = Set::new();
    let mut dismissed_ids: Set<u32> = Set::new();
    let mut dormant_ids: Set<u32> = Set::new();

    for (&id, node) in &records {
        if node.metadata.get(Field::MaintenanceState) == Some(MaintenanceState::Superseded.into()) {
            superseded_ids.insert(id);
        }
        if crate::bitemporal::is_withdrawn_current(&graph, id) {
            withdrawn_ids.insert(id);
        }
        if matches!(graph.attention.get(&id), Some(Attention::Dismissed)) {
            dismissed_ids.insert(id);
        }
        if matches!(graph.attention.get(&id), Some(Attention::Dormant)) {
            dormant_ids.insert(id);
        }
    }

    for (&src_id, ctx) in &graph.nodes {
        for &lid in &ctx.labels {
            if let Some(name) = graph.labels.get(&lid) {
                let low = name.trim().to_ascii_lowercase();
                if low == "withdrawn" || low == "retracted" {
                    withdrawn_ids.insert(src_id);
                } else if low == "archived" {
                    archived_ids.insert(src_id);
                }
            }
        }
        for edge in &ctx.edges {
            let kind = edge.kind.trim().to_ascii_lowercase();
            match kind.as_str() {
                "supersedes" | "replaces" => {
                    superseded_ids.insert(edge.target);
                }
                "withdraws" | "retracts" => {
                    withdrawn_ids.insert(edge.target);
                    // A withdrawal record itself is metadata about withdrawal, not active domain support.
                    withdrawn_ids.insert(src_id);
                }
                "contradicts" => {
                    contradicted_ids.insert(src_id);
                    contradicted_ids.insert(edge.target);
                }
                _ => {}
            }
        }
    }

    let mut permitted_notes = Vec::new();
    let mut excluded_count = 0usize;
    let mut excluded_reasons: Map<String, usize> = Map::new();
    let mut doc_freq: Map<String, usize> = Map::new();

    for (&id, node) in &records {
        if node.payload == "[REDACTED]" {
            excluded_count += 1;
            *excluded_reasons.entry("redacted".into()).or_insert(0) += 1;
            continue;
        }
        if let Some(max_s) = max_sensitivity {
            let allowed = node
                .metadata
                .get(Field::Sensitivity)
                .is_some_and(|v| v.code() <= max_s);
            if !allowed {
                excluded_count += 1;
                *excluded_reasons.entry("sensitivity".into()).or_insert(0) += 1;
                continue;
            }
        } else if node
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() >= 3)
        {
            // Restricted sensitivity (code 3) is excluded by default.
            excluded_count += 1;
            *excluded_reasons.entry("restricted".into()).or_insert(0) += 1;
            continue;
        }
        if withdrawn_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("withdrawn".into()).or_insert(0) += 1;
            continue;
        }
        if contradicted_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("contradicted".into()).or_insert(0) += 1;
            continue;
        }
        if superseded_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("superseded".into()).or_insert(0) += 1;
            continue;
        }
        if archived_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("archived".into()).or_insert(0) += 1;
            continue;
        }
        if dismissed_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("dismissed".into()).or_insert(0) += 1;
            continue;
        }
        if dormant_ids.contains(&id) {
            excluded_count += 1;
            *excluded_reasons.entry("dormant".into()).or_insert(0) += 1;
            continue;
        }

        // Quarantine prior notes that themselves contain prompt injection payloads.
        let note_inj = inspect_untrusted_text(&node.payload, None, None, None);
        if note_inj
            .get("quarantined")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            excluded_count += 1;
            *excluded_reasons
                .entry("quarantined_injection".into())
                .or_insert(0) += 1;
            continue;
        }

        let ctx = &graph.nodes[&id];
        let mut labels: Vec<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| graph.labels.get(lid).cloned())
            .collect();
        labels.sort();

        let mut combined = node.payload.clone();
        for l in &labels {
            combined.push(' ');
            combined.push_str(l);
        }
        let stems = stem_counts(&combined);
        for term in stems.keys() {
            *doc_freq.entry(term.clone()).or_insert(0) += 1;
        }

        let mut text_parts = Vec::with_capacity(1 + labels.len());
        text_parts.push(node.payload.clone());
        text_parts.extend(labels.iter().cloned());

        permitted_notes.push(IndexedPriorNote {
            node_id: id,
            provenance: ctx.provenance.clone(),
            source: graph.sources.get(&node.source).cloned(),
            time: graph.times.get(&node.time).cloned(),
            labels,
            payload: node.payload.clone(),
            stems,
            text_parts,
        });
    }

    Ok(IndexedStoreSnapshot {
        commit_oid: commit_oid.to_owned(),
        permitted_notes,
        excluded_count,
        excluded_reasons,
        doc_freq,
    })
}

fn get_or_build_index(
    repo_dir: &Path,
    commit_oid: &str,
    max_sensitivity: Option<u8>,
    cache: Option<&mut RelevanceCache>,
) -> Result<(IndexedStoreSnapshot, bool)> {
    let canonical = canonical_git_common_dir(repo_dir)?;
    let key = CacheKey {
        canonical_git_common_dir: canonical,
        commit_oid: commit_oid.to_owned(),
        max_sensitivity,
    };
    if let Some(c) = cache {
        if let Some(hit) = c.entries.get(&key) {
            return Ok((hit.clone(), true));
        }
        let built = build_store_index(repo_dir, commit_oid, max_sensitivity)?;
        c.entries.insert(key, built.clone());
        return Ok((built, false));
    }
    let built = build_store_index(repo_dir, commit_oid, max_sensitivity)?;
    Ok((built, false))
}

// ---------------------------------------------------------------------------
// Passage-to-prior-research attribution engine
// ---------------------------------------------------------------------------

fn evaluate_passages(
    passages: &[SourcePassage],
    index: &IndexedStoreSnapshot,
) -> (
    ReasonState,
    String,
    Vec<HighlightedPassage>,
    Vec<EvidenceCitation>,
) {
    if index.permitted_notes.is_empty() || passages.is_empty() {
        return (
            ReasonState::Unknown,
            "unknown — insufficient attributable evidence in permitted prior research".into(),
            Vec::new(),
            Vec::new(),
        );
    }

    let n_docs = (index.permitted_notes.len() as f64).max(1.0);
    let mut highlighted: Vec<HighlightedPassage> = Vec::new();
    let mut trigram_scratch: HashMap<u32, u32> = HashMap::new();

    for passage in passages {
        // Quarantined injection passages are treated strictly as untrusted data and never drive
        // attribution or suggestions.
        if passage.quarantined {
            continue;
        }
        let p_stems = stem_counts(&passage.text);
        if p_stems.is_empty() {
            continue;
        }
        let (p_trigrams, p_norm) = packed_trigrams(&passage.text);

        let mut citations: Vec<EvidenceCitation> = Vec::new();
        let mut passage_matched_terms: Set<String> = Set::new();

        for note in &index.permitted_notes {
            let mut matched: Vec<String> = Vec::new();
            let mut idf_sum = 0.0_f64;
            for term in p_stems.keys() {
                if note.stems.contains_key(term) {
                    matched.push(term.clone());
                    let df = *index.doc_freq.get(term).unwrap_or(&1) as f64;
                    let idf = ((n_docs + 1.0) / (df + 0.5)).ln() + 1.0;
                    idf_sum += idf;
                }
            }
            if matched.is_empty() {
                continue;
            }
            matched.sort();

            let parts_ref: Vec<&str> = note.text_parts.iter().map(String::as_str).collect();
            let tri_sim = packed_trigram_cosine(&p_trigrams, p_norm, &parts_ref, &mut trigram_scratch);

            let denom = (p_stems.len().min(note.stems.len()).max(2)) as f64;
            let lexical = (idf_sum / (denom * 2.0)).clamp(0.0, 1.0);
            let combined = (0.75 * lexical + 0.25 * tri_sim).clamp(0.0, 1.0);

            let passes_threshold = if matched.len() >= 2 {
                combined >= MIN_MULTI_TERM_SCORE
            } else {
                matched[0].len() >= MIN_SINGLE_TERM_LEN && combined >= MIN_SINGLE_TERM_SCORE
            };

            if passes_threshold {
                for m in &matched {
                    passage_matched_terms.insert(m.clone());
                }
                citations.push(EvidenceCitation {
                    node_id: note.node_id,
                    revision: index.commit_oid.clone(),
                    provenance: note.provenance.clone(),
                    source: note.source.clone(),
                    time: note.time.clone(),
                    labels: note.labels.clone(),
                    payload_excerpt: delimit_untrusted_excerpt(&note.payload),
                    matched_terms: matched,
                    score: (combined * 10_000.0).round() / 10_000.0,
                });
            }
        }

        if !citations.is_empty() {
            citations.sort_by(|a, b| {
                b.score
                    .total_cmp(&a.score)
                    .then_with(|| a.node_id.cmp(&b.node_id))
            });
            citations.truncate(MAX_CITATIONS_PER_PASSAGE);
            let top_score = citations[0].score;
            highlighted.push(HighlightedPassage {
                passage_index: passage.passage_index,
                char_start: passage.char_start,
                char_end: passage.char_end,
                passage_sha256: passage.passage_sha256.clone(),
                untrusted_source_data: true,
                quarantined: passage.quarantined,
                excerpt: delimit_untrusted_excerpt(&passage.text),
                matched_terms: passage_matched_terms.into_iter().collect(),
                relevance_score: top_score,
                supporting_evidence: citations,
            });
        }
    }

    if highlighted.is_empty() {
        return (
            ReasonState::Unknown,
            "unknown — insufficient attributable evidence in permitted prior research".into(),
            Vec::new(),
            Vec::new(),
        );
    }

    highlighted.sort_by(|a, b| {
        b.relevance_score
            .total_cmp(&a.relevance_score)
            .then_with(|| a.passage_index.cmp(&b.passage_index))
    });
    highlighted.truncate(MAX_HIGHLIGHTED_PASSAGES);

    // Deduplicate union of supporting citations by node_id (keeping highest score).
    let mut union_map: Map<u32, EvidenceCitation> = Map::new();
    for hp in &highlighted {
        for c in &hp.supporting_evidence {
            union_map
                .entry(c.node_id)
                .and_modify(|existing| {
                    if c.score > existing.score {
                        *existing = c.clone();
                    }
                })
                .or_insert_with(|| c.clone());
        }
    }
    let mut supporting_evidence: Vec<EvidenceCitation> = union_map.into_values().collect();
    supporting_evidence.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let passage_indices: Vec<String> = highlighted
        .iter()
        .map(|h| format!("#{}", h.passage_index))
        .collect();
    let note_ids: Vec<String> = supporting_evidence
        .iter()
        .map(|c| format!("note:{}", c.node_id))
        .collect();
    let short_rev = &index.commit_oid[..12.min(index.commit_oid.len())];
    let summary = format!(
        "Highlighted passage(s) {} connected to {} at revision {}.",
        passage_indices.join(", "),
        note_ids.join(", "),
        short_rev
    );

    (
        ReasonState::Attributed,
        summary,
        highlighted,
        supporting_evidence,
    )
}

// ---------------------------------------------------------------------------
// Persistence & integrity verification
// ---------------------------------------------------------------------------

fn validate_link_id(link_id: &str) -> Result<()> {
    if link_id.is_empty()
        || link_id.len() > 80
        || !link_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid link_id (expected 1..=80 ASCII alphanumeric, '-', or '_')".into());
    }
    Ok(())
}

fn verify_record_invariants(rec: &SavedLinkRecord) -> Result<()> {
    let actual_sha = sha256_hex(rec.source_material.raw_text.as_bytes());
    if actual_sha != rec.source_material.source_sha256 {
        return Err("SOURCE_INTEGRITY_VIOLATION: immutable source_material SHA-256 mismatch".into());
    }
    if !rec.source_material.untrusted_data || rec.source_material.executable {
        return Err("SOURCE_CONFINEMENT_VIOLATION: source_material must remain untrusted non-executable data".into());
    }
    for uc in &rec.user_commentary {
        if uc.author != UserAuthor::User {
            return Err("ATTRIBUTION_VIOLATION: user_commentary must be attributed to user".into());
        }
    }
    for ai in &rec.agent_interpretations {
        if ai.author != AgentAuthor::Agent {
            return Err(
                "ATTRIBUTION_VIOLATION: agent_interpretations must be attributed to agent".into(),
            );
        }
    }
    Ok(())
}

fn record_path_in(repo_dir: &Path, link_id: &str) -> Result<PathBuf> {
    validate_link_id(link_id)?;
    Ok(relevance_dir_in(repo_dir)?.join(format!("{link_id}.json")))
}

fn committer_ident_in(repo_dir: &Path) -> String {
    if let Ok(raw) = git_in(repo_dir, &["var", "GIT_COMMITTER_IDENT"], &[]) {
        let s = String::from_utf8_lossy(&raw).trim().to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    "Memoria <memoria@local> 0 +0000".to_owned()
}

/// Return the commit OID of the canonical Git relevance ref (`refs/heads/memoria/relevance`
/// or fetched `refs/remotes/origin/memoria/relevance`), if present (#132).
pub fn canonical_relevance_commit_in(repo_dir: &Path) -> Result<Option<String>> {
    for r in [RELEVANCE_CANONICAL_REF, RELEVANCE_REMOTE_REF] {
        if let Ok(oid) = resolve_commit_in(repo_dir, r) {
            return Ok(Some(oid));
        }
    }
    Ok(None)
}

fn persist_record_to_git_in(repo_dir: &Path, rec: &SavedLinkRecord, encoded: &[u8]) -> Result<String> {
    let parent = canonical_relevance_commit_in(repo_dir)?;
    let ident = committer_ident_in(repo_dir);
    let msg = format!("Record canonical relevance association {}", rec.link_id);
    let path = format!("{RELEVANCE_CANONICAL_PREFIX}/{}.json", rec.link_id);
    let mut stream = Vec::with_capacity(encoded.len() + 256);
    let _ = write!(
        stream,
        "commit {RELEVANCE_CANONICAL_REF}\nmark :1\ncommitter {ident}\ndata {}\n{msg}\n",
        msg.len()
    );
    if let Some(ref p) = parent {
        let _ = writeln!(stream, "from {p}");
    }
    let _ = write!(
        stream,
        "M 100644 inline {path}\ndata {}\n",
        encoded.len()
    );
    stream.extend_from_slice(encoded);
    stream.push(b'\n');
    stream.extend_from_slice(b"get-mark :1\ndone\n");

    let out = git_in(
        repo_dir,
        &[
            "-c",
            "pack.compression=1",
            "-c",
            "core.compression=1",
            "fast-import",
            "--quiet",
            "--done",
        ],
        &stream,
    )?;
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

fn try_load_record_canonical_only_in(
    repo_dir: &Path,
    link_id: &str,
) -> Result<Option<SavedLinkRecord>> {
    validate_link_id(link_id)?;
    let rel = format!("{RELEVANCE_CANONICAL_PREFIX}/{link_id}.json");
    for candidate_ref in [RELEVANCE_CANONICAL_REF, RELEVANCE_REMOTE_REF, "HEAD"] {
        let spec = format!("{candidate_ref}:{rel}");
        if let Ok(bytes) = git_in(repo_dir, &["cat-file", "blob", &spec], &[]) {
            let rec: SavedLinkRecord = serde_json::from_slice(&bytes)
                .map_err(|e| format!("corrupt canonical saved link record: {e}"))?;
            verify_record_invariants(&rec)?;
            return Ok(Some(rec));
        }
    }
    Ok(None)
}

/// Load a `SavedLinkRecord` strictly from canonical Git `note-data/relevance/<link_id>.json`
/// (bypassing any local mirror under `<git-common-dir>/memoria/relevance/`) (#132).
pub fn load_record_canonical_only_in(repo_dir: &Path, link_id: &str) -> Result<SavedLinkRecord> {
    try_load_record_canonical_only_in(repo_dir, link_id)?
        .ok_or_else(|| format!("unknown canonical saved link '{link_id}'"))
}

fn save_record_in(repo_dir: &Path, rec: &SavedLinkRecord) -> Result<PathBuf> {
    verify_record_invariants(rec)?;
    let encoded = serde_json::to_vec_pretty(rec).map_err(|e| format!("encode record: {e}"))?;
    // 1. Persist canonically in Git under `note-data/relevance/<link_id>.json` (#132) so fresh
    //    clones and second agents reproduce identical why-then / why-now / what-changed answers.
    let _ = persist_record_to_git_in(repo_dir, rec, &encoded)?;
    // 2. Mirror atomically to legacy `<git-common-dir>/memoria/relevance/` for backward compatibility.
    let dir = relevance_dir_in(repo_dir)?;
    fs::create_dir_all(&dir).map_err(|e| format!("create relevance dir: {e}"))?;
    let path = dir.join(format!("{}.json", rec.link_id));
    let tmp = dir.join(format!(".{}.tmp.{}", rec.link_id, std::process::id()));
    fs::write(&tmp, &encoded).map_err(|e| format!("write temp record: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("commit record: {e}"))?;
    Ok(path)
}

fn load_record_in(repo_dir: &Path, link_id: &str) -> Result<SavedLinkRecord> {
    let path = record_path_in(repo_dir, link_id)?;
    if path.exists() {
        let bytes = fs::read(&path).map_err(|_| format!("unknown saved link '{link_id}'"))?;
        match serde_json::from_slice::<SavedLinkRecord>(&bytes) {
            Ok(rec) => {
                // Preserve strict fail-closed detection of on-disk semantic/source tampering
                // (e.g. SOURCE_INTEGRITY_VIOLATION).
                verify_record_invariants(&rec)?;
                return Ok(rec);
            }
            Err(parse_err) => {
                // Interrupted/truncated local mirror write: recover deterministically from
                // canonical Git `refs/heads/memoria/relevance` when present (#132, #137),
                // while still failing closed if canonical Git itself is corrupt.
                if let Some(canonical) = try_load_record_canonical_only_in(repo_dir, link_id)? {
                    return Ok(canonical);
                }
                return Err(format!("corrupt saved link record: {parse_err}"));
            }
        }
    }
    try_load_record_canonical_only_in(repo_dir, link_id)?
        .ok_or_else(|| format!("unknown saved link '{link_id}'"))
}

// ---------------------------------------------------------------------------
// Public API (repo-scoped + CWD convenience wrappers)
// ---------------------------------------------------------------------------

/// Hard structural guard: explicitly rejects any attempt to promote an agent
/// interpretation into a user statement.
pub fn attempt_promote_interpretation_to_user(
    _record: &SavedLinkRecord,
    _interpretation_id: &str,
) -> Result<Value> {
    Err(
        "FORBIDDEN_ATTRIBUTION_PROMOTION: agent interpretations can never become user statements"
            .into(),
    )
}

pub fn save_link_in(
    repo_dir: &Path,
    req: &SaveLinkRequest,
    cache: Option<&mut RelevanceCache>,
) -> Result<Value> {
    if req.raw_text.trim().is_empty() {
        return Err("raw_text must be non-empty".into());
    }
    let validated_url = match req.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => {
            validate_safe_url(u)?;
            Some(u.to_owned())
        }
        None => None,
    };
    let title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let commit_oid = resolve_commit_in(repo_dir, &req.revision)?;
    let source_sha256 = sha256_hex(req.raw_text.as_bytes());
    let link_id = match &req.link_id {
        Some(id) => {
            validate_link_id(id)?;
            id.clone()
        }
        None => {
            let mut seed = String::new();
            if let Some(u) = &validated_url {
                seed.push_str(u);
                seed.push('\n');
            }
            seed.push_str(&source_sha256);
            format!("link-{}", &sha256_hex(seed.as_bytes())[..16])
        }
    };

    let existing_path = record_path_in(repo_dir, &link_id)?;
    if existing_path.exists() || load_record_canonical_only_in(repo_dir, &link_id).is_ok() {
        return Err(format!(
            "saved link '{link_id}' already exists; use why-now, link-comment, or revise-interpretation"
        ));
    }

    let injection_scan =
        scan_source_injection(&req.raw_text, title.as_deref(), validated_url.as_deref());
    let passages = segment_passages(&req.raw_text);

    let source_material = SourceMaterial {
        url: validated_url,
        title,
        captured_at: req.now,
        captured_revision: commit_oid.clone(),
        raw_text: req.raw_text.clone(),
        source_sha256: source_sha256.clone(),
        untrusted_data: true,
        executable: false,
        injection_scan: injection_scan.clone(),
        passages,
    };

    let mut user_commentary = Vec::new();
    if let Some(comment) = req
        .user_commentary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        user_commentary.push(UserCommentary {
            commentary_id: "usr-0001".into(),
            author: UserAuthor::User,
            kind: CommentaryKind::CaptureRationale,
            recorded_at: req.now,
            revision: commit_oid.clone(),
            is_capture_time: true,
            text: comment.to_owned(),
            target_interpretation_id: None,
        });
    }

    let (reason_state, summary, highlighted_passages, supporting_evidence, excluded_count, cache_hit) =
        if req.skip_enrichment {
            (
                ReasonState::Unknown,
                "unknown — saved without enrichment".into(),
                Vec::new(),
                Vec::new(),
                0usize,
                false,
            )
        } else {
            let (index, hit) =
                get_or_build_index(repo_dir, &commit_oid, req.max_sensitivity, cache)?;
            let (rs, sum, hp, ev) = evaluate_passages(&source_material.passages, &index);
            (rs, sum, hp, ev, index.excluded_count, hit)
        };

    let capture_interpretation = AgentInterpretation {
        interpretation_id: "agt-0001".into(),
        author: AgentAuthor::Agent,
        status: InterpretationStatus::Active,
        recorded_at: req.now,
        evaluated_revision: commit_oid.clone(),
        is_capture_time: true,
        reason_state,
        summary,
        highlighted_passages,
        supporting_evidence,
        superseded_by: None,
        status_history: Vec::new(),
    };

    let record = SavedLinkRecord {
        schema_version: RELEVANCE_SCHEMA_VERSION,
        datagram_version: VERSION,
        link_id: link_id.clone(),
        source_material,
        user_commentary: user_commentary.clone(),
        agent_interpretations: vec![capture_interpretation.clone()],
        dismissed_association_nodes: Set::new(),
        source_archived: false,
    };
    let path = save_record_in(repo_dir, &record)?;
    let canonical_commit = canonical_relevance_commit_in(repo_dir)?;

    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": link_id,
        "captured_at": req.now,
        "captured_revision": commit_oid,
        "source_sha256": source_sha256,
        "untrusted_data": true,
        "executable": false,
        "injection_scan": injection_scan,
        "reason_state": reason_state,
        "user_commentary": user_commentary,
        "capture_interpretation": capture_interpretation,
        "excluded_evidence_count": excluded_count,
        "cache_hit": cache_hit,
        "llm_invoked": false,
        "canonical_ref": RELEVANCE_CANONICAL_REF,
        "canonical_commit": canonical_commit,
        "canonical_path": format!("{RELEVANCE_CANONICAL_PREFIX}/{link_id}.json"),
        "path": path.to_string_lossy()
    }))
}

pub fn why_then_in(repo_dir: &Path, link_id: &str) -> Result<Value> {
    let rec = load_record_in(repo_dir, link_id)?;
    let original_user_commentary: Vec<&UserCommentary> = rec
        .user_commentary
        .iter()
        .filter(|c| c.is_capture_time)
        .collect();
    let original_agent_interpretation = rec
        .agent_interpretations
        .iter()
        .find(|i| i.is_capture_time)
        .ok_or("missing capture-time agent interpretation")?;
    let later_revisions_count = rec
        .agent_interpretations
        .iter()
        .filter(|i| !i.is_capture_time)
        .count()
        + rec
            .user_commentary
            .iter()
            .filter(|c| !c.is_capture_time)
            .count();

    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "query": "why_then",
        "link_id": rec.link_id,
        "url": rec.source_material.url,
        "title": rec.source_material.title,
        "captured_at": rec.source_material.captured_at,
        "captured_revision": rec.source_material.captured_revision,
        "source_sha256": rec.source_material.source_sha256,
        "source_unmodified": true,
        "hindsight_gated": true,
        "capture_intent_supplied": !original_user_commentary.is_empty(),
        "provenance_mode": if original_user_commentary.is_empty() {
            "contemporary_capture_inference_no_user_intent_supplied"
        } else {
            "explicit_user_capture_intent"
        },
        "original_user_commentary": original_user_commentary,
        "original_agent_interpretation": original_agent_interpretation,
        "later_revisions_count": later_revisions_count,
        "llm_invoked": false
    }))
}

/// Dismiss a suggested association for a saved link without mutating or deleting underlying notes (#137).
pub fn dismiss_association_in(
    repo_dir: &Path,
    link_id: &str,
    node_id: u32,
    reason: &str,
    now: u64,
    revision: &str,
) -> Result<Value> {
    let mut rec = load_record_in(repo_dir, link_id)?;
    let commit = resolve_commit_in(repo_dir, revision)?;
    rec.dismissed_association_nodes.insert(node_id);
    let cid = format!("usr-{:04}", rec.user_commentary.len() + 1);
    rec.user_commentary.push(UserCommentary {
        commentary_id: cid.clone(),
        author: UserAuthor::User,
        kind: CommentaryKind::Correction,
        recorded_at: now,
        revision: commit.clone(),
        is_capture_time: false,
        text: format!("dismissed association with node:{node_id}: {reason}"),
        target_interpretation_id: None,
    });
    save_record_in(repo_dir, &rec)?;
    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "dismissed_node_id": node_id,
        "deleted_underlying_note": false,
        "factual_correction": false,
        "commentary_id": cid,
        "revision": commit,
    }))
}

pub fn why_now_in(
    repo_dir: &Path,
    req: &WhyNowRequest,
    cache: Option<&mut RelevanceCache>,
) -> Result<Value> {
    let mut rec = load_record_in(repo_dir, &req.link_id)?;
    let commit_oid = resolve_commit_in(repo_dir, &req.revision)?;
    let (index, cache_hit) =
        get_or_build_index(repo_dir, &commit_oid, req.max_sensitivity, cache)?;
    let filtered_index;
    let eval_index = if rec.dismissed_association_nodes.is_empty() {
        &index
    } else {
        let mut clone_idx = index.clone();
        clone_idx
            .permitted_notes
            .retain(|n| !rec.dismissed_association_nodes.contains(&n.node_id));
        filtered_index = clone_idx;
        &filtered_index
    };
    let (reason_state, summary, highlighted_passages, supporting_evidence) = if rec.source_archived
    {
        (
            ReasonState::Unknown,
            "unknown — saved source is archived (direct lookup and capture history remain preserved)"
                .into(),
            Vec::new(),
            Vec::new(),
        )
    } else {
        evaluate_passages(&rec.source_material.passages, eval_index)
    };

    let new_id = format!("agt-{:04}", rec.agent_interpretations.len() + 1);
    let mut current = AgentInterpretation {
        interpretation_id: new_id.clone(),
        author: AgentAuthor::Agent,
        status: InterpretationStatus::Active,
        recorded_at: req.now,
        evaluated_revision: commit_oid.clone(),
        is_capture_time: false,
        reason_state,
        summary,
        highlighted_passages,
        supporting_evidence,
        superseded_by: None,
        status_history: Vec::new(),
    };

    if req.record {
        // Check if an identical active interpretation already exists at this exact revision.
        let identical_active = rec.agent_interpretations.iter().rev().find(|i| {
            i.status == InterpretationStatus::Active
                && i.evaluated_revision == commit_oid
                && i.reason_state == current.reason_state
                && i.highlighted_passages == current.highlighted_passages
                && i.supporting_evidence == current.supporting_evidence
        });
        if let Some(existing) = identical_active {
            current = existing.clone();
        } else {
            for prev in &mut rec.agent_interpretations {
                if prev.status == InterpretationStatus::Active {
                    let old_status = prev.status;
                    prev.status = InterpretationStatus::Superseded;
                    prev.superseded_by = Some(new_id.clone());
                    prev.status_history.push(StatusTransition {
                        from: old_status,
                        to: InterpretationStatus::Superseded,
                        at: req.now,
                        revision: commit_oid.clone(),
                        by: ActorKind::Agent,
                        reason: format!("superseded by fresh evaluation at revision {commit_oid}"),
                        superseded_by: Some(new_id.clone()),
                        correction_commentary_id: None,
                    });
                }
            }
            rec.agent_interpretations.push(current.clone());
            save_record_in(repo_dir, &rec)?;
        }
    }

    let original = rec
        .agent_interpretations
        .iter()
        .find(|i| i.is_capture_time)
        .ok_or("missing capture-time agent interpretation")?;

    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "query": "why_now",
        "link_id": rec.link_id,
        "evaluated_at": req.now,
        "evaluated_revision": commit_oid,
        "source_sha256": rec.source_material.source_sha256,
        "source_unmodified": true,
        "current_interpretation": current,
        "user_commentary": rec.user_commentary,
        "original_capture_preserved": {
            "captured_at": rec.source_material.captured_at,
            "captured_revision": rec.source_material.captured_revision,
            "original_interpretation_id": original.interpretation_id,
            "original_reason_state": original.reason_state,
            "original_status": original.status
        },
        "excluded_evidence_count": index.excluded_count,
        "excluded_evidence_reasons": index.excluded_reasons,
        "cache_hit": cache_hit,
        "llm_invoked": false
    }))
}

pub fn add_user_commentary_in(repo_dir: &Path, req: &AddCommentaryRequest) -> Result<Value> {
    let text = req.text.trim();
    if text.is_empty() {
        return Err("user commentary text must be non-empty".into());
    }
    let mut rec = load_record_in(repo_dir, &req.link_id)?;
    let commit_oid = resolve_commit_in(repo_dir, &req.revision)?;
    if let Some(target) = &req.target_interpretation_id {
        if !rec
            .agent_interpretations
            .iter()
            .any(|i| i.interpretation_id == *target)
        {
            return Err(format!("unknown interpretation_id '{target}'"));
        }
    }
    let commentary = UserCommentary {
        commentary_id: format!("usr-{:04}", rec.user_commentary.len() + 1),
        author: UserAuthor::User,
        kind: req.kind,
        recorded_at: req.now,
        revision: commit_oid.clone(),
        is_capture_time: false,
        text: text.to_owned(),
        target_interpretation_id: req.target_interpretation_id.clone(),
    };
    rec.user_commentary.push(commentary.clone());
    save_record_in(repo_dir, &rec)?;

    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "source_sha256": rec.source_material.source_sha256,
        "source_unmodified": true,
        "commentary": commentary,
        "total_user_commentary": rec.user_commentary.len()
    }))
}

pub fn revise_interpretation_in(
    repo_dir: &Path,
    req: &ReviseInterpretationRequest,
) -> Result<Value> {
    if req.reason.trim().is_empty() {
        return Err("revision reason must be non-empty".into());
    }
    let mut rec = load_record_in(repo_dir, &req.link_id)?;
    let commit_oid = resolve_commit_in(repo_dir, &req.revision)?;

    let mut added_commentary: Option<UserCommentary> = None;
    if let Some(corr) = req
        .user_correction_text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if req.by != ActorKind::User {
            return Err(
                "FORBIDDEN_ATTRIBUTION_PROMOTION: only explicit user actions may record user_correction_text"
                    .into(),
            );
        }
        let kind = match req.new_status {
            InterpretationStatus::Withdrawn => CommentaryKind::WithdrawalReason,
            _ => CommentaryKind::Correction,
        };
        let uc = UserCommentary {
            commentary_id: format!("usr-{:04}", rec.user_commentary.len() + 1),
            author: UserAuthor::User,
            kind,
            recorded_at: req.now,
            revision: commit_oid.clone(),
            is_capture_time: false,
            text: corr.to_owned(),
            target_interpretation_id: Some(req.interpretation_id.clone()),
        };
        rec.user_commentary.push(uc.clone());
        added_commentary = Some(uc);
    }

    let interp = rec
        .agent_interpretations
        .iter_mut()
        .find(|i| i.interpretation_id == req.interpretation_id)
        .ok_or_else(|| format!("unknown interpretation_id '{}'", req.interpretation_id))?;

    let old_status = interp.status;
    interp.status = req.new_status;
    interp.status_history.push(StatusTransition {
        from: old_status,
        to: req.new_status,
        at: req.now,
        revision: commit_oid.clone(),
        by: req.by,
        reason: req.reason.trim().to_owned(),
        superseded_by: None,
        correction_commentary_id: added_commentary.as_ref().map(|c| c.commentary_id.clone()),
    });
    let updated = interp.clone();

    save_record_in(repo_dir, &rec)?;

    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "source_sha256": rec.source_material.source_sha256,
        "source_unmodified": true,
        "updated_interpretation": updated,
        "added_user_commentary": added_commentary
    }))
}

pub fn inspect_link_in(repo_dir: &Path, link_id: &str) -> Result<Value> {
    let rec = load_record_in(repo_dir, link_id)?;
    Ok(json!({
        "source_unmodified": true,
        "record": rec
    }))
}

// CWD convenience wrappers used by CLI commands
fn cwd() -> Result<PathBuf> {
    std::env::current_dir().map_err(|e| format!("current_dir: {e}"))
}

pub fn save_link(req: &SaveLinkRequest) -> Result<Value> {
    save_link_in(&cwd()?, req, None)
}

pub fn why_then(link_id: &str) -> Result<Value> {
    why_then_in(&cwd()?, link_id)
}

pub fn why_now(req: &WhyNowRequest) -> Result<Value> {
    why_now_in(&cwd()?, req, None)
}

pub fn add_user_commentary(req: &AddCommentaryRequest) -> Result<Value> {
    add_user_commentary_in(&cwd()?, req)
}

pub fn revise_interpretation(req: &ReviseInterpretationRequest) -> Result<Value> {
    revise_interpretation_in(&cwd()?, req)
}

pub fn inspect_link(link_id: &str) -> Result<Value> {
    inspect_link_in(&cwd()?, link_id)
}

// ---------------------------------------------------------------------------
// #137: Deterministic T1/T2/T3 "What changed?" Diff, Scoped Association Correction,
//       and Incremental-vs-Clean Recomputation Parity
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhatChangedRequest {
    pub link_id: String,
    pub from_revision: String,
    pub to_revision: String,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    pub now: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelevanceChangeDiff {
    pub schema_version: String,
    pub link_id: String,
    pub from_revision: String,
    pub to_revision: String,
    pub from_reason_state: ReasonState,
    pub to_reason_state: ReasonState,
    pub added_passages: Vec<usize>,
    pub removed_passages: Vec<usize>,
    pub retained_passages: Vec<usize>,
    pub added_supporting_nodes: Vec<u32>,
    pub removed_supporting_nodes: Vec<u32>,
    pub retained_supporting_nodes: Vec<u32>,
    pub dismissed_nodes_excluded: Vec<u32>,
    pub source_unmodified: bool,
    pub t0_preserved: bool,
    pub incremental_matches_clean: bool,
}

fn eval_link_at_commit(
    repo_dir: &Path,
    rec: &SavedLinkRecord,
    commit_oid: &str,
    max_sensitivity: Option<u8>,
    cache: Option<&mut RelevanceCache>,
) -> Result<(ReasonState, Set<usize>, Set<u32>)> {
    let (index, _) = get_or_build_index(repo_dir, commit_oid, max_sensitivity, cache)?;
    let filtered_index;
    let eval_index = if rec.dismissed_association_nodes.is_empty() {
        &index
    } else {
        let mut clone_idx = index.clone();
        clone_idx
            .permitted_notes
            .retain(|n| !rec.dismissed_association_nodes.contains(&n.node_id));
        filtered_index = clone_idx;
        &filtered_index
    };
    if rec.source_archived {
        return Ok((ReasonState::Unknown, Set::new(), Set::new()));
    }
    let (rs, _, hp, ev) = evaluate_passages(&rec.source_material.passages, eval_index);
    let pset: Set<usize> = hp.iter().map(|h| h.passage_index).collect();
    let nset: Set<u32> = ev.iter().map(|c| c.node_id).collect();
    Ok((rs, pset, nset))
}

/// Deterministic "What changed?" relevance diff between `from_revision` and `to_revision`
/// (e.g. T1 -> T2 -> T3), proving incremental-vs-clean recomputation parity while preserving
/// immutable source material and T0 capture history (#137).
pub fn what_changed_in(
    repo_dir: &Path,
    req: &WhatChangedRequest,
    mut cache: Option<&mut RelevanceCache>,
) -> Result<RelevanceChangeDiff> {
    let rec = load_record_in(repo_dir, &req.link_id)?;
    let from_oid = resolve_commit_in(repo_dir, &req.from_revision)?;
    let to_oid = resolve_commit_in(repo_dir, &req.to_revision)?;

    let (from_rs, from_p, from_n) = eval_link_at_commit(
        repo_dir,
        &rec,
        &from_oid,
        req.max_sensitivity,
        cache.as_deref_mut(),
    )?;
    let (to_rs, to_p, to_n) = eval_link_at_commit(
        repo_dir,
        &rec,
        &to_oid,
        req.max_sensitivity,
        cache,
    )?;

    // Verify clean (uncached) recomputation produces bit-for-bit identical sets!
    let (clean_from_rs, clean_from_p, clean_from_n) =
        eval_link_at_commit(repo_dir, &rec, &from_oid, req.max_sensitivity, None)?;
    let (clean_to_rs, clean_to_p, clean_to_n) =
        eval_link_at_commit(repo_dir, &rec, &to_oid, req.max_sensitivity, None)?;
    let incremental_matches_clean = from_rs == clean_from_rs
        && from_p == clean_from_p
        && from_n == clean_from_n
        && to_rs == clean_to_rs
        && to_p == clean_to_p
        && to_n == clean_to_n;

    let added_passages: Vec<usize> = to_p.difference(&from_p).copied().collect();
    let removed_passages: Vec<usize> = from_p.difference(&to_p).copied().collect();
    let retained_passages: Vec<usize> = from_p.intersection(&to_p).copied().collect();
    let added_supporting_nodes: Vec<u32> = to_n.difference(&from_n).copied().collect();
    let removed_supporting_nodes: Vec<u32> = from_n.difference(&to_n).copied().collect();
    let retained_supporting_nodes: Vec<u32> = from_n.intersection(&to_n).copied().collect();
    let t0_preserved = rec.agent_interpretations.iter().any(|i| i.is_capture_time);

    Ok(RelevanceChangeDiff {
        schema_version: RELEVANCE_DIFF_SCHEMA_VERSION.to_owned(),
        link_id: rec.link_id,
        from_revision: from_oid,
        to_revision: to_oid,
        from_reason_state: from_rs,
        to_reason_state: to_rs,
        added_passages,
        removed_passages,
        retained_passages,
        added_supporting_nodes,
        removed_supporting_nodes,
        retained_supporting_nodes,
        dismissed_nodes_excluded: rec.dismissed_association_nodes.into_iter().collect(),
        source_unmodified: true,
        t0_preserved,
        incremental_matches_clean,
    })
}

/// Record a scoped user association correction in canonical `note-data/relevance/` without
/// mutating underlying canonical notes or erasing T0 capture history (#137).
pub fn scoped_association_correction_in(
    repo_dir: &Path,
    link_id: &str,
    scope_label: &str,
    suppress_node_id: u32,
    reason: &str,
    now: u64,
    revision: &str,
) -> Result<Value> {
    if scope_label.trim().is_empty() || reason.trim().is_empty() {
        return Err("scope_label and reason must be non-empty".into());
    }
    let mut rec = load_record_in(repo_dir, link_id)?;
    let commit = resolve_commit_in(repo_dir, revision)?;
    rec.dismissed_association_nodes.insert(suppress_node_id);
    let cid = format!("usr-{:04}", rec.user_commentary.len() + 1);
    rec.user_commentary.push(UserCommentary {
        commentary_id: cid.clone(),
        author: UserAuthor::User,
        kind: CommentaryKind::Correction,
        recorded_at: now,
        revision: commit.clone(),
        is_capture_time: false,
        text: format!(
            "[scope:{}] dismissed association with node:{suppress_node_id}: {}",
            scope_label.trim(),
            reason.trim()
        ),
        target_interpretation_id: None,
    });
    save_record_in(repo_dir, &rec)?;
    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "scope_label": scope_label.trim(),
        "suppressed_node_id": suppress_node_id,
        "commentary_id": cid,
        "revision": commit,
        "canonical_ref": RELEVANCE_CANONICAL_REF,
        "underlying_note_mutated": false,
        "t0_preserved": true
    }))
}

/// Non-destructively revert a prior scoped association dismissal in canonical
/// `note-data/relevance/`, restoring eligibility for incremental and clean reconsideration
/// while preserving both the earlier dismissal commentary and T0 capture history (#137).
pub fn revert_association_correction_in(
    repo_dir: &Path,
    link_id: &str,
    scope_label: &str,
    restore_node_id: u32,
    reason: &str,
    now: u64,
    revision: &str,
) -> Result<Value> {
    if scope_label.trim().is_empty() || reason.trim().is_empty() {
        return Err("scope_label and reason must be non-empty".into());
    }
    let mut rec = load_record_in(repo_dir, link_id)?;
    let commit = resolve_commit_in(repo_dir, revision)?;
    let was_dismissed = rec.dismissed_association_nodes.remove(&restore_node_id);
    let cid = format!("usr-{:04}", rec.user_commentary.len() + 1);
    rec.user_commentary.push(UserCommentary {
        commentary_id: cid.clone(),
        author: UserAuthor::User,
        kind: CommentaryKind::Correction,
        recorded_at: now,
        revision: commit.clone(),
        is_capture_time: false,
        text: format!(
            "[revert:scope:{}] restored association with node:{restore_node_id}: {}",
            scope_label.trim(),
            reason.trim()
        ),
        target_interpretation_id: None,
    });
    save_record_in(repo_dir, &rec)?;
    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "scope_label": scope_label.trim(),
        "reverted_node_id": restore_node_id,
        "was_dismissed": was_dismissed,
        "commentary_id": cid,
        "revision": commit,
        "canonical_ref": RELEVANCE_CANONICAL_REF,
        "underlying_note_mutated": false,
        "t0_preserved": true
    }))
}

/// Archive a saved link source in canonical `note-data/relevance/` so unsolicited active
/// suggestions stop while T0 capture history (`why_then_in`) and direct lookup (`inspect_link_in`)
/// remain intact (#137).
pub fn archive_link_source_in(
    repo_dir: &Path,
    link_id: &str,
    reason: &str,
    now: u64,
    revision: &str,
) -> Result<Value> {
    if reason.trim().is_empty() {
        return Err("reason must be non-empty".into());
    }
    let mut rec = load_record_in(repo_dir, link_id)?;
    let commit = resolve_commit_in(repo_dir, revision)?;
    rec.source_archived = true;
    let cid = format!("usr-{:04}", rec.user_commentary.len() + 1);
    rec.user_commentary.push(UserCommentary {
        commentary_id: cid.clone(),
        author: UserAuthor::User,
        kind: CommentaryKind::Correction,
        recorded_at: now,
        revision: commit.clone(),
        is_capture_time: false,
        text: format!("[archived] {}", reason.trim()),
        target_interpretation_id: None,
    });
    save_record_in(repo_dir, &rec)?;
    Ok(json!({
        "schema_version": RELEVANCE_SCHEMA_VERSION,
        "link_id": rec.link_id,
        "source_archived": true,
        "commentary_id": cid,
        "revision": commit,
        "canonical_ref": RELEVANCE_CANONICAL_REF,
        "underlying_note_mutated": false,
        "t0_preserved": true
    }))
}

// ---------------------------------------------------------------------------
// #136: Two-Library Deferred-Enrichment Idempotent Retry State Machine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EnrichmentState {
    Pending,
    Enriched,
    RetryableError {
        attempts: u8,
        max_retries: u8,
        last_error: String,
    },
    TerminalError {
        attempts: u8,
        last_error: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredEnrichmentEntry {
    pub link_id: String,
    pub target_library_revision: String,
    pub state: EnrichmentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrichment_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_interpretation_id: Option<String>,
    pub attempt_count: u8,
    pub max_retries: u8,
}

/// Deterministic, offline two-library deferred-enrichment idempotent retry state machine (#136):
/// `Pending -> Enriched -> idempotent replay (zero duplicate links/interpretations)` with
/// bounded transient error retry (`RetryableError -> TerminalError`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeferredEnrichmentQueue {
    pub entries: Map<String, DeferredEnrichmentEntry>,
}

impl DeferredEnrichmentQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Idempotently enqueue a deferred link for enrichment against `target_library_revision`.
    /// Never resets an already-`Enriched` entry for the same `(link_id, target_library_revision)`.
    pub fn enqueue_pending(
        &mut self,
        link_id: &str,
        target_library_revision: &str,
        max_retries: u8,
    ) -> Result<&DeferredEnrichmentEntry> {
        validate_link_id(link_id)?;
        let key = format!("{link_id}@{target_library_revision}");
        let entry = self.entries.entry(key).or_insert_with(|| DeferredEnrichmentEntry {
            link_id: link_id.to_owned(),
            target_library_revision: target_library_revision.to_owned(),
            state: EnrichmentState::Pending,
            enrichment_digest: None,
            last_interpretation_id: None,
            attempt_count: 0,
            max_retries: max_retries.max(1),
        });
        Ok(entry)
    }

    /// Advance the deferred enrichment state machine for `link_id` against `repo_dir` at
    /// `library_revision`:
    /// - Already `Enriched` -> idempotent no-op returning `duplicate_links_created: 0`.
    /// - `TerminalError` -> fails closed without retrying past `max_retries`.
    /// - Transient error -> increments `attempt_count` into `RetryableError` until `max_retries`
    ///   is reached, then transitions cleanly to `TerminalError`.
    /// - Success -> records evaluation via `why_now_in` and transitions to `Enriched`.
    #[allow(clippy::too_many_arguments)]
    pub fn process_against_library(
        &mut self,
        repo_dir: &Path,
        link_id: &str,
        library_revision: &str,
        now: u64,
        max_sensitivity: Option<u8>,
        simulated_transient_error: Option<&str>,
        cache: Option<&mut RelevanceCache>,
    ) -> Result<Value> {
        validate_link_id(link_id)?;
        let key = format!("{link_id}@{library_revision}");
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or_else(|| format!("ENRICHMENT_ENTRY_NOT_FOUND: '{key}' is not enqueued"))?;

        if entry.state == EnrichmentState::Enriched {
            return Ok(json!({
                "status": "already_enriched_idempotent",
                "link_id": entry.link_id,
                "target_library_revision": entry.target_library_revision,
                "enrichment_digest": entry.enrichment_digest,
                "last_interpretation_id": entry.last_interpretation_id,
                "attempt_count": entry.attempt_count,
                "duplicate_links_created": 0,
                "state": entry.state,
            }));
        }

        if let EnrichmentState::TerminalError { attempts, ref last_error } = entry.state {
            return Ok(json!({
                "status": "terminal_error_bounded",
                "link_id": entry.link_id,
                "target_library_revision": entry.target_library_revision,
                "attempt_count": attempts,
                "max_retries": entry.max_retries,
                "last_error": last_error,
                "duplicate_links_created": 0,
                "state": entry.state,
            }));
        }

        entry.attempt_count = entry.attempt_count.saturating_add(1);
        if let Some(err_msg) = simulated_transient_error {
            if entry.attempt_count >= entry.max_retries {
                entry.state = EnrichmentState::TerminalError {
                    attempts: entry.attempt_count,
                    last_error: err_msg.to_owned(),
                };
            } else {
                entry.state = EnrichmentState::RetryableError {
                    attempts: entry.attempt_count,
                    max_retries: entry.max_retries,
                    last_error: err_msg.to_owned(),
                };
            }
            return Ok(json!({
                "status": if matches!(entry.state, EnrichmentState::TerminalError { .. }) {
                    "terminal_error_bounded"
                } else {
                    "retryable_error"
                },
                "link_id": entry.link_id,
                "target_library_revision": entry.target_library_revision,
                "attempt_count": entry.attempt_count,
                "max_retries": entry.max_retries,
                "duplicate_links_created": 0,
                "state": entry.state,
            }));
        }

        let eval = why_now_in(
            repo_dir,
            &WhyNowRequest {
                link_id: link_id.to_owned(),
                revision: library_revision.to_owned(),
                now,
                max_sensitivity,
                record: true,
            },
            cache,
        );
        match eval {
            Ok(val) => {
                let interp_id = val["current_interpretation"]["interpretation_id"]
                    .as_str()
                    .map(str::to_owned);
                let digest_src = serde_json::to_vec(&val["current_interpretation"])
                    .unwrap_or_default();
                let digest = sha256_hex(&digest_src);
                entry.state = EnrichmentState::Enriched;
                entry.enrichment_digest = Some(digest.clone());
                entry.last_interpretation_id = interp_id.clone();
                Ok(json!({
                    "status": "enriched",
                    "link_id": entry.link_id,
                    "target_library_revision": entry.target_library_revision,
                    "enrichment_digest": digest,
                    "last_interpretation_id": interp_id,
                    "attempt_count": entry.attempt_count,
                    "duplicate_links_created": 0,
                    "state": entry.state,
                    "evaluation": val,
                }))
            }
            Err(err_msg) => {
                if entry.attempt_count >= entry.max_retries {
                    entry.state = EnrichmentState::TerminalError {
                        attempts: entry.attempt_count,
                        last_error: err_msg,
                    };
                } else {
                    entry.state = EnrichmentState::RetryableError {
                        attempts: entry.attempt_count,
                        max_retries: entry.max_retries,
                        last_error: err_msg,
                    };
                }
                Ok(json!({
                    "status": if matches!(entry.state, EnrichmentState::TerminalError { .. }) {
                        "terminal_error_bounded"
                    } else {
                        "retryable_error"
                    },
                    "link_id": entry.link_id,
                    "target_library_revision": entry.target_library_revision,
                    "attempt_count": entry.attempt_count,
                    "max_retries": entry.max_retries,
                    "duplicate_links_created": 0,
                    "state": entry.state,
                }))
            }
        }
    }
}
