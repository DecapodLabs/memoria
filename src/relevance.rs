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
    let sent = stdin.write_all(input);
    drop(stdin);
    let out = child.wait_with_output().map_err(|e| format!("wait git: {e}"))?;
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

fn cat_file_batch_in(repo_dir: &Path, oids: &[String]) -> Result<Vec<Vec<u8>>> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = Vec::with_capacity(oids.len() * 42);
    for id in oids {
        input.extend_from_slice(id.as_bytes());
        input.push(b'\n');
    }
    let out = git_in(repo_dir, &["cat-file", "--batch"], &input)?;
    let mut pos = 0usize;
    let mut blobs = Vec::with_capacity(oids.len());
    for _ in oids {
        let nl = out[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("truncated git cat-file --batch header")?;
        let header = std::str::from_utf8(&out[pos..pos + nl])
            .map_err(|_| "invalid git cat-file --batch header")?;
        pos += nl + 1;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            return Err("missing or non-blob git object".into());
        }
        let size: usize = parts[2]
            .parse()
            .map_err(|_| "invalid blob size in git cat-file --batch")?;
        if pos + size + 1 > out.len() {
            return Err("truncated git cat-file --batch body".into());
        }
        blobs.push(out[pos..pos + size].to_vec());
        pos += size + 1;
    }
    Ok(blobs)
}

fn load_snapshot_in(repo_dir: &Path, commit: &str) -> Result<(Graph, Map<u32, Datagram>)> {
    let listing = git_in(
        repo_dir,
        &["ls-tree", "--full-tree", "-rz", commit, "--", "note-data"],
        &[],
    )?;
    if listing.is_empty() {
        return Ok((Graph::default(), Map::new()));
    }
    let mut files = Map::new();
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let (header, path) = std::str::from_utf8(entry)
            .map_err(|_| "invalid path")?
            .split_once('\t')
            .ok_or("invalid tree")?;
        let hash = header
            .strip_prefix("100644 blob ")
            .ok_or("unexpected mode")?;
        files.insert(path, hash);
    }
    let sidecar = files.remove("note-data/graph").ok_or("missing graph")?;
    let graph_raw = git_in(repo_dir, &["cat-file", "blob", sidecar], &[])?;
    let graph: Graph = serde_json::from_slice(&graph_raw).map_err(|_| "invalid graph")?;
    if graph.index()? != graph.postings || files.len() != graph.nodes.len() {
        return Err("inconsistent graph".into());
    }
    let ordered_ids: Vec<u32> = graph.nodes.keys().copied().collect();
    let mut node_oids = Vec::with_capacity(ordered_ids.len());
    for &id in &ordered_ids {
        let path = format!("note-data/{id}");
        let hash = files.get(path.as_str()).ok_or("missing node")?;
        node_oids.push((*hash).to_owned());
    }
    let raw_nodes = cat_file_batch_in(repo_dir, &node_oids)?;
    let mut records = Map::new();
    for (id, raw) in ordered_ids.into_iter().zip(raw_nodes) {
        let node = Datagram::decode(&raw, &graph).map_err(|e| format!("{e:?}"))?;
        records.insert(id, node);
    }
    Ok((graph, records))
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

    // Collect graph-level negative-evidence sets:
    // 1. Superseded targets (`supersedes` edge)
    // 2. Withdrawn targets (`withdraws` / `retracts` edge, or label `withdrawn` / `retracted`, or `Attention::Dismissed`)
    // 3. Unresolved contradicted notes (both endpoints of `contradicts` edge unless superseded)
    let mut superseded_ids: Set<u32> = Set::new();
    let mut withdrawn_ids: Set<u32> = Set::new();
    let mut contradicted_ids: Set<u32> = Set::new();

    for (&id, node) in &records {
        if node.metadata.get(Field::MaintenanceState) == Some(MaintenanceState::Superseded.into()) {
            superseded_ids.insert(id);
        }
        if matches!(graph.attention.get(&id), Some(Attention::Dismissed)) {
            withdrawn_ids.insert(id);
        }
    }

    for (&src_id, ctx) in &graph.nodes {
        for &lid in &ctx.labels {
            if let Some(name) = graph.labels.get(&lid) {
                let low = name.trim().to_ascii_lowercase();
                if low == "withdrawn" || low == "retracted" {
                    withdrawn_ids.insert(src_id);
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

fn save_record_in(repo_dir: &Path, rec: &SavedLinkRecord) -> Result<PathBuf> {
    verify_record_invariants(rec)?;
    let dir = relevance_dir_in(repo_dir)?;
    fs::create_dir_all(&dir).map_err(|e| format!("create relevance dir: {e}"))?;
    let path = dir.join(format!("{}.json", rec.link_id));
    let tmp = dir.join(format!(".{}.tmp.{}", rec.link_id, std::process::id()));
    let encoded = serde_json::to_vec_pretty(rec).map_err(|e| format!("encode record: {e}"))?;
    fs::write(&tmp, encoded).map_err(|e| format!("write temp record: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("commit record: {e}"))?;
    Ok(path)
}

fn load_record_in(repo_dir: &Path, link_id: &str) -> Result<SavedLinkRecord> {
    let path = record_path_in(repo_dir, link_id)?;
    let bytes = fs::read(&path).map_err(|_| format!("unknown saved link '{link_id}'"))?;
    let rec: SavedLinkRecord =
        serde_json::from_slice(&bytes).map_err(|e| format!("corrupt saved link record: {e}"))?;
    verify_record_invariants(&rec)?;
    Ok(rec)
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
    if existing_path.exists() {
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
    };
    let path = save_record_in(repo_dir, &record)?;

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
        "original_user_commentary": original_user_commentary,
        "original_agent_interpretation": original_agent_interpretation,
        "later_revisions_count": later_revisions_count,
        "llm_invoked": false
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
    let (reason_state, summary, highlighted_passages, supporting_evidence) =
        evaluate_passages(&rec.source_material.passages, &index);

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
