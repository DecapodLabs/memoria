//! Retrieval ranking, contextual resurfacing, evidence contracts, and prompt-injection confinement:
//! - #18 Contextual resurfacing (`resurface_context`)
//! - #20 Optional semantic retrieval (`rank_search` with lexical BM25, local offline hybrid, and consent-gated BYOK)
//! - #25 Query and answer evidence contract (`evidence_query`)
//! - #29 Prompt injection and execution confinement (`scan_injection`, `inspect_untrusted_text`)

use crate::{
    bitemporal::logical_assertion_root,
    codec::sha256_hex,
    store::{revision, Attention, Snapshot},
    Field, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set, HashMap};

type Result<T> = std::result::Result<T, String>;

pub const DEFAULT_STALE_AFTER_SECS: u64 = 90 * 86_400;
pub const FRESH_WINDOW_SECS: u64 = 7 * 86_400;
pub const DEFAULT_FUZZY_VOCAB_BUDGET: usize = 50_000;
pub const DEFAULT_FUZZY_CANDIDATE_BUDGET: usize = 256;
const MAX_SUPERSESSION_HOPS: usize = 16;
const MAX_SUPERSESSION_VISITED: usize = 64;

/// Explicit match-kind attribution (#133). Never infers functional equivalence from similar text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    TextualResemblance,
    RecordedLink,
    InferredAssociation,
}

/// Explicit search coverage metadata (#133) so bounded candidate selection never silently hides
/// incomplete archive scans.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SearchCoverage {
    Complete {
        scanned: usize,
        total: usize,
    },
    Bounded {
        scanned: usize,
        total: usize,
        budget: usize,
        reason: String,
    },
}

/// Granular, non-leaking retrieval completeness status (#182, #244).
/// Distinguishes exhaustive authorized absence from candidate ceiling, budget truncation,
/// unavailable-index fallback, partial execution, and invalidated/withdrawn evidence filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalCompletenessStatus {
    ExhaustiveWithinAuthorizedDomain,
    CandidateCeilingReached,
    BudgetTruncated,
    IndexUnavailableFallback,
    PartialExecution,
    InvalidatedEvidenceFiltered,
}

/// Additive, non-leaking retrieval completeness metadata emitted alongside `coverage` (#182, #244).
///
/// Privacy invariant: `corpus_total` is ALWAYS `None` (omitted from JSON) whenever
/// `scope_constrained == true` so unauthorized corpus totals or existence never leak.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RetrievalCompleteness {
    pub status: RetrievalCompletenessStatus,
    pub pinned_revision: String,
    pub scope_constrained: bool,
    pub authorized_scanned: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_total: Option<usize>,
    pub index_status: String,
    pub invalidated_or_withdrawn_excluded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticMode {
    Lexical,
    LocalHybrid,
    RemoteByok,
}

impl Default for SemanticMode {
    fn default() -> Self {
        Self::LocalHybrid
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct RankRequest {
    pub revision: String,
    pub query: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub mode: SemanticMode,
    #[serde(default)]
    pub remote_consent: bool,
    pub provider: Option<String>,
    pub model_version: Option<String>,
    #[serde(default)]
    pub time_from: Option<u64>,
    #[serde(default)]
    pub time_to: Option<u64>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub include_graph_hops: u8,
    #[serde(default)]
    pub min_score: Option<f64>,
    #[serde(default)]
    pub fuzzy_vocab_budget: Option<usize>,
    #[serde(default)]
    pub fuzzy_candidate_budget: Option<usize>,
    #[serde(default)]
    pub denied_sources: Vec<String>,
    /// Optional multidimensional classification filter (`Predicate` JSON).
    #[serde(default)]
    pub filter: Option<Value>,
}

fn default_limit() -> usize {
    10
}

#[derive(Clone, Debug, Deserialize)]
pub struct ResurfaceContextRequest {
    pub revision: String,
    pub now: u64,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default = "default_max_items")]
    pub max_items: usize,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: usize,
    #[serde(default)]
    pub dismissed_ids: Vec<u32>,
    #[serde(default = "default_stale_after")]
    pub stale_after_secs: u64,
}

fn default_max_items() -> usize {
    5
}
fn default_max_tokens() -> usize {
    512
}
fn default_stale_after() -> u64 {
    DEFAULT_STALE_AFTER_SECS
}

#[inline]
fn pack_trigram(a: u8, b: u8, c: u8) -> u32 {
    ((a as u32) << 16) | ((b as u32) << 8) | (c as u32)
}

#[inline]
fn norm_ascii_byte(b: u8) -> u8 {
    if b.is_ascii_alphanumeric() {
        b.to_ascii_lowercase()
    } else {
        b' '
    }
}

/// Build compact packed-u32 trigram frequency vector + L2 norm (zero String allocations).
pub fn packed_trigrams(text: &str) -> (HashMap<u32, f64>, f64) {
    let bytes = text.as_bytes();
    let mut tf: HashMap<u32, f64> = HashMap::new();
    if bytes.len() < 3 {
        let mut key = 0u32;
        let mut count = 0u32;
        for &b in bytes {
            let nb = norm_ascii_byte(b);
            if nb != b' ' {
                key = (key << 8) | (nb as u32);
                count += 1;
            }
        }
        if count > 0 {
            tf.insert(key, 1.0);
            return (tf, 1.0);
        }
        return (tf, 0.0);
    }
    let mut b0 = norm_ascii_byte(bytes[0]);
    let mut b1 = norm_ascii_byte(bytes[1]);
    for &raw in &bytes[2..] {
        let b2 = norm_ascii_byte(raw);
        if b0 != b' ' || b1 != b' ' || b2 != b' ' {
            *tf.entry(pack_trigram(b0, b1, b2)).or_insert(0.0) += 1.0;
        }
        b0 = b1;
        b1 = b2;
    }
    let norm = tf.values().map(|v| v * v).sum::<f64>().sqrt();
    (tf, norm)
}

/// Zero-String-allocation cosine similarity between query trigrams and a document's text parts,
/// reusing a caller-provided scratch map cleared per document.
pub fn packed_trigram_cosine(
    q_trigrams: &HashMap<u32, f64>,
    q_norm: f64,
    parts: &[&str],
    scratch: &mut HashMap<u32, u32>,
) -> f64 {
    if q_trigrams.is_empty() || q_norm == 0.0 {
        return 0.0;
    }
    scratch.clear();
    let mut prev2: Option<u8> = None;
    let mut prev1: Option<u8> = None;
    let mut push_byte = |raw: u8, map: &mut HashMap<u32, u32>| {
        let b2 = norm_ascii_byte(raw);
        if let (Some(b0), Some(b1)) = (prev2, prev1) {
            if b0 != b' ' || b1 != b' ' || b2 != b' ' {
                *map.entry(pack_trigram(b0, b1, b2)).or_insert(0) += 1;
            }
        }
        prev2 = prev1;
        prev1 = Some(b2);
    };
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            push_byte(b' ', scratch);
        }
        for &b in part.as_bytes() {
            push_byte(b, scratch);
        }
    }
    if scratch.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut doc_sq = 0.0_f64;
    for (&k, &cnt) in scratch.iter() {
        let c = cnt as f64;
        doc_sq += c * c;
        if let Some(&qv) = q_trigrams.get(&k) {
            dot += qv * c;
        }
    }
    if dot <= 0.0 || doc_sq <= 0.0 {
        0.0
    } else {
        (dot / (q_norm * doc_sq.sqrt())).clamp(0.0, 1.0)
    }
}

#[inline]
fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{30FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
    )
}

fn flush_cjk_run(cjk: &mut Vec<char>, out: &mut Vec<String>) {
    if cjk.is_empty() {
        return;
    }
    if cjk.len() == 1 {
        out.push(cjk[0].to_string());
    } else {
        for win in cjk.windows(2) {
            let mut bg = String::with_capacity(8);
            bg.push(win[0]);
            bg.push(win[1]);
            out.push(bg);
        }
    }
    cjk.clear();
}

pub(crate) fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cjk = Vec::new();
    for ch in text.chars() {
        if is_cjk_char(ch) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cjk.push(ch);
        } else if ch.is_alphanumeric() {
            flush_cjk_run(&mut cjk, &mut out);
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else {
            flush_cjk_run(&mut cjk, &mut out);
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    flush_cjk_run(&mut cjk, &mut out);
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "and"
            | "are"
            | "as"
            | "at"
            | "be"
            | "by"
            | "did"
            | "do"
            | "does"
            | "for"
            | "from"
            | "had"
            | "has"
            | "have"
            | "how"
            | "i"
            | "in"
            | "is"
            | "it"
            | "of"
            | "on"
            | "or"
            | "our"
            | "that"
            | "the"
            | "their"
            | "this"
            | "to"
            | "us"
            | "was"
            | "we"
            | "were"
            | "what"
            | "when"
            | "where"
            | "which"
            | "who"
            | "why"
            | "with"
    )
}

/// Deterministic lightweight English suffix stemmer (offline, zero external dependencies).
pub fn stem_token(word: &str) -> String {
    let w = word.to_ascii_lowercase();
    if w.len() <= 3 {
        return w;
    }
    let strip_suffix = |s: &str, suf: &str, min_root: usize| -> Option<String> {
        s.strip_suffix(suf)
            .filter(|root| root.len() >= min_root)
            .map(str::to_string)
    };
    if let Some(root) = strip_suffix(&w, "ies", 3) {
        return format!("{root}y");
    }
    for (suf, min_root) in [
        ("ation", 3),
        ("ition", 3),
        ("ment", 3),
        ("ness", 3),
        ("able", 3),
        ("ible", 3),
        ("ical", 3),
        ("ally", 3),
        ("ing", 3),
        ("ied", 3),
        ("ion", 3),
        ("ity", 3),
        ("ous", 3),
        ("ive", 3),
        ("ize", 3),
        ("ise", 3),
        ("ful", 3),
        ("less", 3),
        ("ed", 3),
        ("er", 3),
        ("or", 3),
        ("ly", 3),
        ("es", 3),
        ("al", 3),
        ("ic", 3),
    ] {
        if let Some(root) = strip_suffix(&w, suf, min_root) {
            return root;
        }
    }
    if w.ends_with('s') && !w.ends_with("ss") && w.len() > 4 {
        return w[..w.len() - 1].to_string();
    }
    w
}

/// Compact domain-neutral concept-equivalence groups for offline query-side BM25 expansion (#71).
const SYNONYM_GROUPS: &[&[&str]] = &[
    &["ship", "deploy", "releas", "launch", "rollout", "cutov"],
    &["backup", "snapshot", "archiv", "restor", "recover"],
    &["outag", "incid", "crash", "fail", "downtim", "broken"],
    &[
        "timeout", "slow", "latenc", "stall", "hang", "starv", "lock",
    ],
    &["secret", "credenti", "token", "key", "password", "auth"],
    &[
        "prompt", "inspir", "motiv", "spark", "caus", "origin", "reason",
    ],
    &["chat", "messag", "slack", "thread", "convers", "email"],
    &["bug", "defect", "error", "issu", "fault", "problem"],
    &["config", "set", "prefer", "option", "polic", "rule"],
    &["delet", "redact", "eras", "remov", "purg", "hid"],
    &["sync", "reconcil", "merg", "push", "fetch", "replic"],
    &[
        "schedul", "cadenc", "weekly", "daily", "night", "cron", "meet", "standup",
    ],
    &["databas", "storag", "sqlite", "index", "disk", "wal", "journal"],
    &["checkpoint", "flush", "commit", "fsync", "persist"],
    &["upgrad", "updat", "refresh", "migrat", "patch"],
    &[
        "encrypt",
        "cryptograph",
        "cipher",
        "sign",
        "attest",
        "verif",
    ],
    &["budget", "limit", "cap", "quota", "window", "token"],
    &["cost", "pric", "spend", "bill", "expens"],
    &["oncall", "rotat", "pager", "alert", "escal"],
    &["doc", "handbook", "runbook", "guid", "manual", "spec"],
    &["team", "group", "org", "crew", "member"],
];

fn expand_synonyms(stem: &str) -> Vec<String> {
    let mut out = Vec::new();
    for group in SYNONYM_GROUPS {
        if group.iter().any(|&g| g == stem) {
            for &g in *group {
                if g != stem {
                    out.push(g.to_string());
                }
            }
        }
    }
    out
}

/// Optimal string alignment (Damerau-Levenshtein) distance with early exit above `max_dist`.
fn osa_distance_bounded(a: &[u8], b: &[u8], max_dist: usize) -> Option<usize> {
    let n = a.len();
    let m = b.len();
    if n.abs_diff(m) > max_dist {
        return None;
    }
    if n == 0 {
        return Some(m);
    }
    if m == 0 {
        return Some(n);
    }
    if n > 64 || m > 64 {
        return None;
    }
    let mut prev2 = vec![0usize; m + 1];
    let mut prev1: Vec<usize> = (0..=m).collect();
    let mut curr = vec![0usize; m + 1];
    for i in 1..=n {
        curr[0] = i;
        let mut row_min = curr[0];
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev1[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
            if best < row_min {
                row_min = best;
            }
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }
    let d = prev1[m];
    (d <= max_dist).then_some(d)
}

fn is_ordered_subsequence_same_head(short: &[u8], long: &[u8]) -> bool {
    if short.is_empty() || short.len() >= long.len() || short[0] != long[0] {
        return false;
    }
    let mut si = 0usize;
    for &b in long {
        if b == short[si] {
            si += 1;
            if si == short.len() {
                return true;
            }
        }
    }
    false
}

fn is_consonant_abbrev(bytes: &[u8]) -> bool {
    bytes.len() >= 2
        && bytes[1..]
            .iter()
            .all(|&b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
}

/// Deterministic offline fuzzy token similarity in [0.0, 1.0] for typos, abbreviations,
/// prefixes, and glued/split identifiers (#133).
pub(crate) fn fuzzy_token_similarity(query_tok: &str, cand_tok: &str) -> f64 {
    let q = query_tok.as_bytes();
    let c = cand_tok.as_bytes();
    if q.is_empty() || c.is_empty() {
        return 0.0;
    }
    if q == c {
        return 1.0;
    }
    let min_len = q.len().min(c.len());
    let max_len = q.len().max(c.len());

    // 1. Exact prefix match:
    //    - query token as abbreviated prefix of candidate (`vac` -> `vacuum`, len >= 3)
    //    - long candidate stem as prefix of query token (`bitemporal` -> `bitemporalindex`, len >= 5)
    if (q.len() >= 3 && c.starts_with(q) && !is_stopword(query_tok))
        || (c.len() >= 5 && q.starts_with(c) && c.len() * 2 >= q.len())
    {
        return (0.62 + 0.30 * (min_len as f64 / max_len as f64)).min(0.95);
    }

    // 2. Long substring match (e.g. `bitemporal` inside `bitemporalindex`)
    if min_len >= 5 && (cand_tok.contains(query_tok) || query_tok.contains(cand_tok)) {
        return (0.60 + 0.30 * (min_len as f64 / max_len as f64)).min(0.92);
    }

    // 3. Consonant-heavy abbreviation subsequence match (`chkpt` -> `checkpoint`, `flsh` -> `flush`,
    //    `frz` -> `freeze`, `pg` -> `postgres`). Disallows ordinary vowel-bearing words from
    //    matching unrelated longer words.
    if q.len() >= 3
        && q.len() < c.len()
        && c.len() <= q.len() * 2 + 2
        && is_consonant_abbrev(q)
        && is_ordered_subsequence_same_head(q, c)
    {
        return (0.58 + 0.25 * (q.len() as f64 / c.len() as f64)).min(0.85);
    }
    if c.len() >= 3
        && c.len() < q.len()
        && q.len() <= c.len() * 2 + 2
        && is_consonant_abbrev(c)
        && is_ordered_subsequence_same_head(c, q)
    {
        return (0.58 + 0.25 * (c.len() as f64 / q.len() as f64)).min(0.85);
    }
    if q.len() == 2
        && c.len() >= 4
        && c.len() <= 10
        && is_consonant_abbrev(q)
        && is_ordered_subsequence_same_head(q, c)
    {
        return 0.38;
    }

    // 4. Damerau-Levenshtein (typos & adjacent transpositions: `quorom`, `synchornize`, `bitemproal`)
    if min_len >= 4 && max_len.saturating_sub(min_len) <= 2 {
        let head_ok =
            q[0] == c[0] || (q.len() >= 2 && c.len() >= 2 && q[0] == c[1] && q[1] == c[0]);
        if head_ok {
            let max_dist = if min_len <= 5 { 1 } else { 2 };
            if let Some(dist) = osa_distance_bounded(q, c, max_dist) {
                let sim = 1.0 - (dist as f64 / max_len as f64);
                if sim >= 0.72 {
                    return sim;
                }
            }
        }
    }

    0.0
}

pub(crate) fn content_query_tokens(query: &str, use_semantic: bool) -> Vec<String> {
    let raw = tokenize(query);
    if !use_semantic {
        return raw;
    }
    let filtered: Vec<String> = raw
        .iter()
        .filter(|t| !is_stopword(t))
        .cloned()
        .collect();
    if filtered.is_empty() {
        raw
    } else {
        filtered
    }
}

pub(crate) fn classify_match_attribution(
    matched_via_graph: bool,
    graph_path: &[u32],
    edge_kind: Option<&str>,
    matched_terms: &[String],
    semantic_score: f64,
) -> (MatchKind, String) {
    if matched_via_graph {
        let path_str = graph_path
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" -> ");
        let reason = match edge_kind {
            Some(kind) => format!(
                "Recorded graph link ({kind}) along path [{path_str}]; explicit recorded relation, not inferred equivalence"
            ),
            None => format!(
                "Recorded graph link along path [{path_str}]; explicit recorded relation, not inferred equivalence"
            ),
        };
        return (MatchKind::RecordedLink, reason);
    }

    let direct_terms: Vec<&str> = matched_terms
        .iter()
        .filter(|t| !t.starts_with('~') && !t.starts_with("fuzzy:"))
        .map(String::as_str)
        .collect();
    let fuzzy_terms: Vec<&str> = matched_terms
        .iter()
        .filter(|t| t.starts_with("fuzzy:"))
        .map(String::as_str)
        .collect();
    let syn_terms: Vec<&str> = matched_terms
        .iter()
        .filter(|t| t.starts_with('~'))
        .map(String::as_str)
        .collect();

    if direct_terms.is_empty() && fuzzy_terms.is_empty() && !syn_terms.is_empty() {
        let preview = syn_terms
            .iter()
            .take(4)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        return (
            MatchKind::InferredAssociation,
            format!(
                "Inferred concept association via offline synonym expansion ({preview}); not a recorded link or functional equivalence claim"
            ),
        );
    }

    if !direct_terms.is_empty() {
        let preview = direct_terms
            .iter()
            .take(4)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        return (
            MatchKind::TextualResemblance,
            format!(
                "Textual resemblance on token(s) [{preview}]; surface similarity only, does not imply functional equivalence"
            ),
        );
    }

    if !fuzzy_terms.is_empty() {
        let preview = fuzzy_terms
            .iter()
            .take(4)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        return (
            MatchKind::TextualResemblance,
            format!(
                "Textual resemblance via bounded fuzzy token match ({preview}, trigram={semantic_score:.2}); surface similarity only, does not imply functional equivalence"
            ),
        );
    }

    (
        MatchKind::TextualResemblance,
        format!(
            "Textual resemblance via character-trigram similarity ({semantic_score:.2}); surface similarity only, does not imply functional equivalence"
        ),
    )
}

pub(crate) fn source_is_denied(source: Option<&str>, denied_sources: &[String]) -> bool {
    if denied_sources.is_empty() {
        return false;
    }
    let Some(src) = source else {
        return false;
    };
    let low_src = src.to_ascii_lowercase();
    denied_sources.iter().any(|d| {
        let low_d = d.trim().to_ascii_lowercase();
        !low_d.is_empty() && (low_src == low_d || low_src.starts_with(&low_d))
    })
}

#[derive(Clone, Debug)]
struct ScoredHit {
    id: u32,
    score: f64,
    lexical_score: f64,
    semantic_score: f64,
    matched_terms: Vec<String>,
    graph_path: Vec<u32>,
    matched_via_graph: bool,
}

fn node_matches_filters(
    snap: &Snapshot,
    id: u32,
    time_from: Option<u64>,
    time_to: Option<u64>,
    filter_label_ids: &Set<u32>,
    denied_sources: &[String],
    predicate: Option<&crate::Predicate>,
) -> bool {
    let Some(node) = snap.records.get(&id) else {
        return false;
    };
    if node.payload == "[REDACTED]" {
        return false;
    }
    if let Some(pred) = predicate {
        if !pred.matches(node.metadata) {
            return false;
        }
    }
    if !denied_sources.is_empty()
        && source_is_denied(
            snap.graph.sources.get(&node.source).map(String::as_str),
            denied_sources,
        )
    {
        return false;
    }
    if time_from.is_some() || time_to.is_some() {
        let Some(ts) = parse_node_timestamp(snap, node.time) else {
            return false;
        };
        if let Some(from) = time_from {
            if ts < from {
                return false;
            }
        }
        if let Some(to) = time_to {
            if ts > to {
                return false;
            }
        }
    }
    if !filter_label_ids.is_empty() {
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            return false;
        };
        if ctx.labels.is_disjoint(filter_label_ids) {
            return false;
        }
    }
    true
}

fn resolve_filter_label_ids(snap: &Snapshot, labels: &[String]) -> Set<u32> {
    let mut out = Set::new();
    for raw in labels {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if let Some(&lid) = snap.graph.aliases.get(&low) {
            out.insert(lid);
        }
        for (&lid, name) in &snap.graph.labels {
            if name.to_ascii_lowercase() == low {
                out.insert(lid);
            }
        }
    }
    out
}

fn score_corpus(snap: &Snapshot, query: &str, use_semantic: bool) -> Vec<ScoredHit> {
    score_corpus_filtered(snap, query, use_semantic, None, None, &[], 0, &[], None).0
}

pub(crate) fn query_terms_and_synonyms(
    query: &str,
    use_semantic: bool,
) -> (Vec<String>, Vec<String>, String) {
    let raw_q_terms = tokenize(query);
    let content_q_terms: Vec<String> = if use_semantic {
        let filtered: Vec<String> = raw_q_terms
            .iter()
            .filter(|t| !is_stopword(t))
            .cloned()
            .collect();
        if filtered.is_empty() {
            raw_q_terms
        } else {
            filtered
        }
    } else {
        raw_q_terms
    };
    let q_set: Set<String> = if use_semantic {
        content_q_terms.iter().map(|t| stem_token(t)).collect()
    } else {
        content_q_terms.iter().cloned().collect()
    };
    let mut q_syn_set: Set<String> = Set::new();
    if use_semantic {
        for qt in &q_set {
            for syn in expand_synonyms(qt) {
                if !q_set.contains(&syn) {
                    q_syn_set.insert(syn);
                }
            }
        }
    }
    let content_query_str = content_q_terms.join(" ");
    (
        q_set.into_iter().collect(),
        q_syn_set.into_iter().collect(),
        content_query_str,
    )
}

pub(crate) fn edge_kind_for_path(graph: &crate::store::Graph, path: &[u32]) -> Option<String> {
    if path.len() < 2 {
        return None;
    }
    let src = path[path.len() - 2];
    let dst = path[path.len() - 1];
    if let Some(ctx) = graph.nodes.get(&src) {
        if let Some(e) = ctx.edges.iter().find(|e| e.target == dst) {
            return Some(e.kind.clone());
        }
    }
    if let Some(ctx) = graph.nodes.get(&dst) {
        if let Some(e) = ctx.edges.iter().find(|e| e.target == src) {
            return Some(e.kind.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn score_corpus_filtered(
    snap: &Snapshot,
    query: &str,
    use_semantic: bool,
    time_from: Option<u64>,
    time_to: Option<u64>,
    filter_labels: &[String],
    include_graph_hops: u8,
    denied_sources: &[String],
    predicate: Option<&crate::Predicate>,
) -> (Vec<ScoredHit>, usize) {
    let (q_terms, q_syns, content_query_str) = query_terms_and_synonyms(query, use_semantic);
    let (q_trigrams, q_tri_norm) = if use_semantic {
        packed_trigrams(&content_query_str)
    } else {
        (HashMap::new(), 0.0)
    };

    let filter_label_ids = resolve_filter_label_ids(snap, filter_labels);
    if !filter_labels.is_empty() && filter_label_ids.is_empty() {
        return (Vec::new(), 0);
    }
    if q_terms.is_empty() && q_trigrams.is_empty() {
        if let Some(pred) = predicate {
            let mut hits = Vec::new();
            let mut n_docs = 0usize;
            for (&id, node) in &snap.records {
                if crate::bitemporal::is_withdrawn_current(&snap.graph, id)
                    || !node_matches_filters(
                        snap,
                        id,
                        time_from,
                        time_to,
                        &filter_label_ids,
                        denied_sources,
                        Some(pred),
                    )
                {
                    continue;
                }
                n_docs += 1;
                let boost = crate::schema::contextual_ordinal_rank_boost(node.metadata);
                hits.push(ScoredHit {
                    id,
                    score: (0.75 * (1.0 + boost)).clamp(0.0, 1.0),
                    lexical_score: 0.0,
                    semantic_score: 0.0,
                    matched_terms: Vec::new(),
                    graph_path: vec![id],
                    matched_via_graph: false,
                });
            }
            hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
            return (hits, n_docs);
        }
        return (Vec::new(), 0);
    }

    // Build compact query-term lookup table (direct terms at 0..n_direct, synonyms at n_direct..total_q).
    let n_direct = q_terms.len();
    let total_q = n_direct + q_syns.len();
    let mut q_index: HashMap<&str, usize> = HashMap::with_capacity(total_q);
    for (i, t) in q_terms.iter().enumerate() {
        q_index.insert(t.as_str(), i);
    }
    for (i, s) in q_syns.iter().enumerate() {
        q_index.insert(s.as_str(), n_direct + i);
    }

    // Precompute label_id -> aliases reverse map ONCE instead of O(aliases) per doc!
    let mut label_aliases: HashMap<u32, Vec<&str>> = HashMap::new();
    for (alias, &lid) in &snap.graph.aliases {
        label_aliases.entry(lid).or_default().push(alias.as_str());
    }

    // Pass 1 (streaming, zero per-doc Vec<String> storage): count df, avgdl, and retain ONLY candidates!
    struct Candidate {
        id: u32,
        dl: f64,
        tfs: Vec<(usize, u32)>,
        sem: f64,
    }
    let mut df = vec![0usize; total_q];
    let mut tf_scratch = vec![0u32; total_q];
    let mut touched_slots: Vec<usize> = Vec::with_capacity(16);
    let mut tri_scratch: HashMap<u32, u32> = HashMap::with_capacity(256);
    let mut text_parts: Vec<&str> = Vec::with_capacity(8);
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut n_docs: usize = 0;
    let mut total_len: usize = 0;

    let scan_str = |s: &str, dl: &mut usize, tf_scratch: &mut [u32], touched: &mut Vec<usize>| {
        let mut cur = String::new();
        for ch in s.chars() {
            if ch.is_alphanumeric() {
                cur.push(ch.to_ascii_lowercase());
            } else if !cur.is_empty() {
                *dl += 1;
                let key = if use_semantic {
                    stem_token(&cur)
                } else {
                    std::mem::take(&mut cur)
                };
                if let Some(&slot) = q_index.get(key.as_str()) {
                    if tf_scratch[slot] == 0 {
                        touched.push(slot);
                    }
                    tf_scratch[slot] += 1;
                }
                cur.clear();
            }
        }
        if !cur.is_empty() {
            *dl += 1;
            let key = if use_semantic { stem_token(&cur) } else { cur };
            if let Some(&slot) = q_index.get(key.as_str()) {
                if tf_scratch[slot] == 0 {
                    touched.push(slot);
                }
                tf_scratch[slot] += 1;
            }
        }
    };

    for (&id, node) in &snap.records {
        if crate::bitemporal::is_withdrawn_current(&snap.graph, id)
            || !node_matches_filters(
                snap,
                id,
                time_from,
                time_to,
                &filter_label_ids,
                denied_sources,
                predicate,
            )
        {
            continue;
        }
        n_docs += 1;
        let mut dl = 0usize;
        touched_slots.clear();
        text_parts.clear();

        text_parts.push(node.payload.as_str());
        scan_str(&node.payload, &mut dl, &mut tf_scratch, &mut touched_slots);
        if let Some(src) = snap.graph.sources.get(&node.source) {
            text_parts.push(src.as_str());
            scan_str(src, &mut dl, &mut tf_scratch, &mut touched_slots);
        }
        if let Some(ctx) = snap.graph.nodes.get(&id) {
            for lid in &ctx.labels {
                if let Some(name) = snap.graph.labels.get(lid) {
                    text_parts.push(name.as_str());
                    scan_str(name, &mut dl, &mut tf_scratch, &mut touched_slots);
                }
                if let Some(aliases) = label_aliases.get(lid) {
                    for alias in aliases {
                        scan_str(alias, &mut dl, &mut tf_scratch, &mut touched_slots);
                    }
                }
            }
        }
        total_len += dl;

        let sem = if use_semantic {
            packed_trigram_cosine(&q_trigrams, q_tri_norm, &text_parts, &mut tri_scratch)
        } else {
            0.0
        };

        if !touched_slots.is_empty() || (use_semantic && sem >= 0.14) {
            let mut tfs = Vec::with_capacity(touched_slots.len());
            for &slot in &touched_slots {
                df[slot] += 1;
                tfs.push((slot, tf_scratch[slot]));
                tf_scratch[slot] = 0;
            }
            candidates.push(Candidate {
                id,
                dl: dl as f64,
                tfs,
                sem,
            });
        }
    }

    if n_docs == 0 {
        return (Vec::new(), 0);
    }
    let n_docs_f = n_docs as f64;
    let avgdl = (total_len as f64 / n_docs_f).max(1.0);
    let k1 = 1.2_f64;
    let b = 0.75_f64;

    let mut raw_hits: Vec<ScoredHit> = Vec::with_capacity(candidates.len());
    let mut max_bm25 = 0.0_f64;

    for cand in candidates {
        let mut bm25 = 0.0_f64;
        let mut matched = Vec::with_capacity(cand.tfs.len());
        for (slot, tf) in cand.tfs {
            let df_t = df[slot] as f64;
            let idf = ((n_docs_f - df_t + 0.5) / (df_t + 0.5) + 1.0).ln();
            let tf_f = tf as f64;
            let weight = if slot < n_direct { 1.0 } else { 0.65 };
            bm25 += weight * idf * (tf_f * (k1 + 1.0))
                / (tf_f + k1 * (1.0 - b + b * (cand.dl / avgdl)));
            if slot < n_direct {
                matched.push(q_terms[slot].clone());
            } else {
                matched.push(format!("~{}", q_syns[slot - n_direct]));
            }
        }
        if bm25 > max_bm25 {
            max_bm25 = bm25;
        }
        if bm25 > 0.0 || (use_semantic && cand.sem >= 0.14) {
            raw_hits.push(ScoredHit {
                id: cand.id,
                score: 0.0,
                lexical_score: bm25,
                semantic_score: cand.sem,
                matched_terms: matched,
                graph_path: vec![cand.id],
                matched_via_graph: false,
            });
        }
    }

    // Zero-token-overlap fuzzy token fallback (#133): recover typos, abbreviations, and renamed
    // identifiers with consistent semantics across Snapshot::load and indexed archive queries.
    if use_semantic && max_bm25 == 0.0 {
        let raw_q = content_query_tokens(query, true);
        if !raw_q.is_empty() {
            let mut fuzzy_best: Map<u32, ScoredHit> =
                raw_hits.into_iter().map(|h| (h.id, h)).collect();
            for (&id, node) in &snap.records {
                if crate::bitemporal::is_withdrawn_current(&snap.graph, id)
                    || !node_matches_filters(
                        snap,
                        id,
                        time_from,
                        time_to,
                        &filter_label_ids,
                        denied_sources,
                        predicate,
                    )
                {
                    continue;
                }
                let mut parts: Vec<&str> = Vec::with_capacity(8);
                parts.push(node.payload.as_str());
                if let Some(src) = snap.graph.sources.get(&node.source) {
                    parts.push(src.as_str());
                }
                if let Some(ctx) = snap.graph.nodes.get(&id) {
                    for lid in &ctx.labels {
                        if let Some(name) = snap.graph.labels.get(lid) {
                            parts.push(name.as_str());
                        }
                    }
                }
                let mut doc_tokens: Vec<String> = Vec::new();
                for p in &parts {
                    doc_tokens.extend(tokenize(p));
                }
                let mut per_qt_best: Vec<(f64, String)> = Vec::new();
                for qt in &raw_q {
                    let mut best_sim = 0.0_f64;
                    let mut best_tok = String::new();
                    for dt in &doc_tokens {
                        let sim = fuzzy_token_similarity(qt, dt);
                        if sim > best_sim {
                            best_sim = sim;
                            best_tok = dt.clone();
                        }
                    }
                    if best_sim > 0.0 {
                        per_qt_best.push((best_sim, format!("fuzzy:{qt}~{best_tok}")));
                    }
                }
                if per_qt_best.is_empty() {
                    continue;
                }
                let best_single = per_qt_best
                    .iter()
                    .map(|(s, _)| *s)
                    .fold(0.0_f64, f64::max);
                if per_qt_best.len() == 1 && best_single < 0.55 {
                    continue;
                }
                let coverage_ratio = per_qt_best.len() as f64 / raw_q.len() as f64;
                if raw_q.len() >= 2 && coverage_ratio < 0.50 {
                    continue;
                }
                let avg_sim =
                    per_qt_best.iter().map(|(s, _)| *s).sum::<f64>() / per_qt_best.len() as f64;
                let fuzzy_lex = (avg_sim * (0.55 + 0.45 * coverage_ratio)).clamp(0.0, 1.0);
                let sem =
                    packed_trigram_cosine(&q_trigrams, q_tri_norm, &parts, &mut tri_scratch);
                let combined = (0.70 * fuzzy_lex + 0.30 * sem).clamp(0.0, 1.0);
                let labels: Vec<String> = per_qt_best.into_iter().map(|(_, l)| l).collect();
                let replace = fuzzy_best.get(&id).is_none_or(|old| combined > old.score);
                if replace {
                    fuzzy_best.insert(
                        id,
                        ScoredHit {
                            id,
                            score: combined,
                            lexical_score: fuzzy_lex,
                            semantic_score: sem,
                            matched_terms: labels,
                            graph_path: vec![id],
                            matched_via_graph: false,
                        },
                    );
                }
            }
            raw_hits = fuzzy_best.into_values().collect();
        }
    } else {
        for hit in &mut raw_hits {
            let lex_norm = if max_bm25 > 0.0 {
                hit.lexical_score / max_bm25
            } else {
                0.0
            };
            let base = if use_semantic {
                (0.70 * lex_norm + 0.30 * hit.semantic_score).clamp(0.0, 1.0)
            } else {
                lex_norm
            };
            let boost = snap
                .records
                .get(&hit.id)
                .map(|n| crate::schema::contextual_ordinal_rank_boost(n.metadata))
                .unwrap_or(0.0);
            hit.score = (base * (1.0 + boost)).clamp(0.0, 1.0);
        }
    }

    // Bounded graph-evidence propagation (1..=2 hops, cycle-safe) for indirect / zero-overlap queries (#71).
    let hops = include_graph_hops.min(2);
    if hops > 0 && !raw_hits.is_empty() {
        let mut adj: Map<u32, Set<u32>> = Map::new();
        for (&id, ctx) in &snap.graph.nodes {
            for e in &ctx.edges {
                if snap.records.contains_key(&e.target) {
                    adj.entry(id).or_default().insert(e.target);
                    adj.entry(e.target).or_default().insert(id);
                }
            }
        }
        let mut best: Map<u32, ScoredHit> = raw_hits.into_iter().map(|h| (h.id, h)).collect();
        let mut frontier: Vec<(u32, f64, Vec<u32>)> = best
            .values()
            .map(|h| (h.id, h.score, h.graph_path.clone()))
            .collect();

        for _ in 0..hops {
            let mut next_frontier = Vec::new();
            for (src_id, src_score, path) in frontier {
                let prop_score = src_score * 0.60;
                if prop_score < 0.12 {
                    continue;
                }
                if let Some(neighbors) = adj.get(&src_id) {
                    for &nbr in neighbors {
                        if path.contains(&nbr)
                            || crate::bitemporal::is_withdrawn_current(&snap.graph, nbr)
                            || !node_matches_filters(
                                snap,
                                nbr,
                                time_from,
                                time_to,
                                &filter_label_ids,
                                denied_sources,
                                predicate,
                            )
                        {
                            continue;
                        }
                        let mut new_path = path.clone();
                        new_path.push(nbr);
                        let improve = match best.get(&nbr) {
                            None => true,
                            Some(existing) => prop_score > existing.score,
                        };
                        if improve {
                            best.insert(
                                nbr,
                                ScoredHit {
                                    id: nbr,
                                    score: prop_score,
                                    lexical_score: 0.0,
                                    semantic_score: prop_score,
                                    matched_terms: Vec::new(),
                                    graph_path: new_path.clone(),
                                    matched_via_graph: true,
                                },
                            );
                            next_frontier.push((nbr, prop_score, new_path));
                        }
                    }
                }
            }
            frontier = next_frontier;
        }
        raw_hits = best.into_values().collect();
    }

    raw_hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.lexical_score.total_cmp(&a.lexical_score))
            .then_with(|| a.id.cmp(&b.id))
    });
    (raw_hits, n_docs)
}

/// #20 + #71 + #133 Optional semantic retrieval with lexical BM25, lightweight stemming/synonyms,
/// bounded fuzzy candidate selection, match-kind attribution, temporal/label filtering,
/// bounded graph-evidence propagation, and consent-gated BYOK.
pub fn rank_search(req: &RankRequest) -> Result<Value> {
    if req.mode == SemanticMode::RemoteByok && !req.remote_consent {
        return Err(
            "remote semantic retrieval requires explicit remote_consent=true; refusing implicit remote call"
                .into(),
        );
    }
    let commit = revision(&req.revision)?;
    let predicate = req
        .filter
        .as_ref()
        .map(crate::schema::parse_predicate_json)
        .transpose()
        .map_err(|e| e.to_string())?;
    if crate::glacier_cli::is_glacier_commit(&commit) {
        return crate::glacier_cli::glacier_rank(&commit, req);
    }
    let use_semantic = req.mode != SemanticMode::Lexical;
    let offline_fallback = req.mode == SemanticMode::RemoteByok;

    let provider = match req.mode {
        SemanticMode::Lexical => "local-bm25".to_string(),
        SemanticMode::LocalHybrid => "local-bm25-stem-syn-trigram-graph".to_string(),
        SemanticMode::RemoteByok => req
            .provider
            .clone()
            .unwrap_or_else(|| "byok-unconfigured".to_string()),
    };
    let model_version = match req.mode {
        SemanticMode::Lexical => "bm25-v1".to_string(),
        SemanticMode::LocalHybrid => "bm25-hybrid-v2".to_string(),
        SemanticMode::RemoteByok => req
            .model_version
            .clone()
            .unwrap_or_else(|| "offline-fallback-v1".to_string()),
    };
    let cache_key = format!("{commit}:{provider}:{model_version}");
    let limit = req.limit.max(1);
    let min_score = req.min_score.unwrap_or(0.0).clamp(0.0, 1.0);
    let fuzzy_vocab_budget = req
        .fuzzy_vocab_budget
        .unwrap_or(DEFAULT_FUZZY_VOCAB_BUDGET)
        .max(1);
    let fuzzy_candidate_budget = req
        .fuzzy_candidate_budget
        .unwrap_or(DEFAULT_FUZZY_CANDIDATE_BUDGET)
        .max(1);

    let scope_constrained = !req.denied_sources.is_empty() || predicate.is_some();

    // Fast path (#99 + #133 + #182 + #244): when a SHA-256-verified, compatibility-checked
    // revision-bound `rank.bin` inverted index exists under `<git-common-dir>/memoria/index/<tree>/`,
    // score BM25 directly over matching posting lists. When an existing index fails compatibility
    // identity checks, reject it fail-closed and trigger deterministic reconstruction from
    // canonical Git records (falling back to canonical scan if reconstruction is unavailable).
    let mut canonical_index_status = "canonical_scan";
    if predicate.is_none() {
        let first_attempt = crate::archive::try_indexed_rank_checked(
            &commit,
            &req.query,
            use_semantic,
            req.time_from,
            req.time_to,
            &req.labels,
            req.include_graph_hops,
            limit,
            min_score,
            fuzzy_vocab_budget,
            fuzzy_candidate_budget,
            &req.denied_sources,
        );
        let resolved_indexed: Option<(crate::archive::IndexedRankResult, &'static str)> =
            match first_attempt {
                Ok(crate::archive::IndexedRankOutcome::Hit(indexed)) => Some((indexed, "indexed")),
                Ok(crate::archive::IndexedRankOutcome::IncompatibleIdentity(_)) => {
                    // Fail closed on incompatible index, then deterministically rebuild from canonical Git.
                    if crate::archive::build_index(
                        &commit,
                        crate::archive::DEFAULT_PARTITION_WINDOW_SECS,
                    )
                    .is_ok()
                    {
                        match crate::archive::try_indexed_rank_checked(
                            &commit,
                            &req.query,
                            use_semantic,
                            req.time_from,
                            req.time_to,
                            &req.labels,
                            req.include_graph_hops,
                            limit,
                            min_score,
                            fuzzy_vocab_budget,
                            fuzzy_candidate_budget,
                            &req.denied_sources,
                        ) {
                            Ok(crate::archive::IndexedRankOutcome::Hit(rebuilt)) => {
                                Some((rebuilt, "index_incompatible_rebuilt"))
                            }
                            _ => {
                                canonical_index_status = "index_unavailable_fallback";
                                None
                            }
                        }
                    } else {
                        canonical_index_status = "index_unavailable_fallback";
                        None
                    }
                }
                Ok(crate::archive::IndexedRankOutcome::Unavailable(_)) | Err(_) => {
                    canonical_index_status = "index_unavailable_fallback";
                    None
                }
                Ok(
                    crate::archive::IndexedRankOutcome::Absent
                    | crate::archive::IndexedRankOutcome::BypassedForScopedScan,
                ) => None,
            };

        if let Some((indexed, idx_status)) = resolved_indexed {
            let no_credible_match = indexed.items.is_empty();
            let (authorized_scanned, raw_total, coverage_bounded) = match &indexed.coverage {
                SearchCoverage::Complete { scanned, total } => (*scanned, *total, false),
                SearchCoverage::Bounded { scanned, total, .. } => (*scanned, *total, true),
            };
            let completeness_status = if coverage_bounded || indexed.total_candidates > indexed.items.len() {
                RetrievalCompletenessStatus::CandidateCeilingReached
            } else if no_credible_match && indexed.invalidated_or_withdrawn_excluded {
                RetrievalCompletenessStatus::InvalidatedEvidenceFiltered
            } else {
                RetrievalCompletenessStatus::ExhaustiveWithinAuthorizedDomain
            };
            let completeness = RetrievalCompleteness {
                status: completeness_status,
                pinned_revision: commit.clone(),
                scope_constrained,
                authorized_scanned,
                corpus_total: if scope_constrained { None } else { Some(raw_total) },
                index_status: idx_status.to_owned(),
                invalidated_or_withdrawn_excluded: indexed.invalidated_or_withdrawn_excluded,
            };
            return Ok(json!({
                "version": VERSION,
                "revision": commit,
                "query": req.query,
                "mode": req.mode,
                "provider": provider,
                "model_version": model_version,
                "cache_key": cache_key,
                "offline_fallback": offline_fallback,
                "vector_db_required": false,
                "index_used": true,
                "time_from": req.time_from,
                "time_to": req.time_to,
                "labels": req.labels,
                "include_graph_hops": req.include_graph_hops,
                "total_candidates": indexed.total_candidates,
                "candidates_fetched": indexed.candidates_fetched,
                "coverage": indexed.coverage,
                "completeness": completeness,
                "no_credible_match": no_credible_match,
                "hits": indexed.items,
            }));
        }
    }

    let snap = Snapshot::load(&commit)?;
    let invalidated_or_withdrawn_excluded = snap.records.iter().any(|(&id, node)| {
        // Non-interference: never let unauthorized/denied records flip this boolean.
        if !req.denied_sources.is_empty()
            && source_is_denied(
                snap.graph.sources.get(&node.source).map(String::as_str),
                &req.denied_sources,
            )
        {
            return false;
        }
        if let Some(ref pred) = predicate {
            if !pred.matches(node.metadata) {
                return false;
            }
        }
        node.payload == "[REDACTED]" || crate::bitemporal::is_withdrawn_current(&snap.graph, id)
    });
    let (hits, n_docs) = score_corpus_filtered(
        &snap,
        &req.query,
        use_semantic,
        req.time_from,
        req.time_to,
        &req.labels,
        req.include_graph_hops,
        &req.denied_sources,
        predicate.as_ref(),
    );
    let filtered_hits: Vec<ScoredHit> = hits
        .into_iter()
        .filter(|h| h.score >= min_score)
        .collect();
    let total_candidates = filtered_hits.len();
    let items: Vec<Value> = filtered_hits
        .into_iter()
        .take(limit)
        .map(|h| {
            let node = &snap.records[&h.id];
            let ctx = &snap.graph.nodes[&h.id];
            let labels: Vec<&str> = ctx
                .labels
                .iter()
                .filter_map(|lid| snap.graph.labels.get(lid).map(String::as_str))
                .collect();
            let edge_kind = if h.matched_via_graph {
                edge_kind_for_path(&snap.graph, &h.graph_path)
            } else {
                None
            };
            let (match_kind, reason) = classify_match_attribution(
                h.matched_via_graph,
                &h.graph_path,
                edge_kind.as_deref(),
                &h.matched_terms,
                h.semantic_score,
            );
            let meta_map: Map<&'static str, Value> = Field::ALL
                .iter()
                .map(|&f| match node.metadata.get(f) {
                    Some(v) => (
                        crate::schema::field_name(f),
                        json!(crate::schema::wire_to_logical(f, v.code())),
                    ),
                    None => (crate::schema::field_name(f), json!("unknown")),
                })
                .collect();
            json!({
                "id": h.id,
                "revision": commit,
                "score": (h.score * 10000.0).round() / 10000.0,
                "lexical_score": (h.lexical_score * 10000.0).round() / 10000.0,
                "semantic_score": (h.semantic_score * 10000.0).round() / 10000.0,
                "match_kind": match_kind,
                "reason": reason,
                "functional_equivalence_inferred": false,
                "matched_terms": h.matched_terms,
                "matched_via_graph": h.matched_via_graph,
                "graph_path": h.graph_path,
                "payload": node.payload,
                "source": snap.graph.sources.get(&node.source),
                "time": snap.graph.times.get(&node.time),
                "labels": labels,
                "metadata": meta_map,
                "metadata_bits": node.metadata.bits(),
                "metadata_present": node.metadata.presence(),
            })
        })
        .collect();

    let no_credible_match = items.is_empty();
    let coverage = SearchCoverage::Complete {
        scanned: n_docs,
        total: n_docs,
    };
    let completeness_status = if canonical_index_status == "index_unavailable_fallback" {
        RetrievalCompletenessStatus::IndexUnavailableFallback
    } else if total_candidates > items.len() {
        RetrievalCompletenessStatus::CandidateCeilingReached
    } else if no_credible_match && invalidated_or_withdrawn_excluded {
        RetrievalCompletenessStatus::InvalidatedEvidenceFiltered
    } else {
        RetrievalCompletenessStatus::ExhaustiveWithinAuthorizedDomain
    };
    let completeness = RetrievalCompleteness {
        status: completeness_status,
        pinned_revision: commit.clone(),
        scope_constrained,
        authorized_scanned: n_docs,
        corpus_total: if scope_constrained {
            None
        } else {
            Some(snap.records.len())
        },
        index_status: canonical_index_status.to_owned(),
        invalidated_or_withdrawn_excluded,
    };

    Ok(json!({
        "version": VERSION,
        "revision": commit,
        "query": req.query,
        "mode": req.mode,
        "provider": provider,
        "model_version": model_version,
        "cache_key": cache_key,
        "offline_fallback": offline_fallback,
        "vector_db_required": false,
        "index_used": false,
        "time_from": req.time_from,
        "time_to": req.time_to,
        "labels": req.labels,
        "include_graph_hops": req.include_graph_hops,
        "total_candidates": total_candidates,
        "candidates_fetched": n_docs,
        "coverage": coverage,
        "completeness": completeness,
        "no_credible_match": no_credible_match,
        "hits": items,
    }))
}

/// Store scope descriptor for multi-store denied-store-isolated research recovery (#133, #194).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ResearchStoreScope {
    pub store_id: String,
    pub revision: String,
    pub permitted: bool,
    /// Optional path to an isolated Git repository root for this store scope.
    /// Denied stores (`permitted == false`) are never opened or read.
    #[serde(default)]
    pub repo_path: Option<String>,
    #[serde(default)]
    pub denied_sources: Vec<String>,
    /// Optional multidimensional classification filter (`Predicate` JSON).
    #[serde(default)]
    pub filter: Option<Value>,
}

/// Request for #133 cited research recovery across one or more store scopes with strict
/// denied-store isolation, explicit match-kind attribution, and bounded coverage reporting.
#[derive(Clone, Debug, Deserialize)]
pub struct ResearchRecoveryRequest {
    pub stores: Vec<ResearchStoreScope>,
    pub query: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_research_min_score")]
    pub min_score: f64,
    #[serde(default)]
    pub include_graph_hops: u8,
    #[serde(default)]
    pub fuzzy_vocab_budget: Option<usize>,
    #[serde(default)]
    pub fuzzy_candidate_budget: Option<usize>,
}

fn default_research_min_score() -> f64 {
    0.15
}

/// #133 Recover related research from incomplete notes, logs, and code fragments with cited
/// matches, strict denied-store isolation (denied stores are never read and never influence
/// DF/IDF, scores, ranking, or explanations), explicit match-kind attribution
/// (`textual_resemblance`, `recorded_link`, `inferred_association`), and explicit
/// `no_credible_match` handling.
pub fn recover_related_research(req: &ResearchRecoveryRequest) -> Result<Value> {
    let mut excluded_denied_stores: Vec<String> = Vec::new();
    let mut permitted_stores: Vec<&ResearchStoreScope> = Vec::new();
    for s in &req.stores {
        if s.permitted {
            permitted_stores.push(s);
        } else {
            // Denied stores are strictly excluded before any Git, index, DF/IDF, or ranking read.
            excluded_denied_stores.push(s.store_id.clone());
        }
    }

    let limit = req.limit.max(1);
    let mut all_matches: Vec<(f64, String, u32, Value)> = Vec::new();
    let mut store_coverages: Vec<Value> = Vec::new();

    for store in permitted_stores {
        let rank_req = RankRequest {
            revision: store.revision.clone(),
            query: req.query.clone(),
            limit,
            mode: SemanticMode::LocalHybrid,
            remote_consent: false,
            provider: None,
            model_version: None,
            time_from: None,
            time_to: None,
            labels: Vec::new(),
            include_graph_hops: req.include_graph_hops,
            min_score: Some(req.min_score),
            fuzzy_vocab_budget: req.fuzzy_vocab_budget,
            fuzzy_candidate_budget: req.fuzzy_candidate_budget,
            denied_sources: store.denied_sources.clone(),
            filter: store.filter.clone(),
        };
        let res = match store.repo_path.as_deref() {
            Some(path) => crate::store::with_repo_root(std::path::Path::new(path), || {
                rank_search(&rank_req)
            })?,
            None => rank_search(&rank_req)?,
        };
        let rev = res["revision"].as_str().unwrap_or(&store.revision).to_string();
        store_coverages.push(json!({
            "store_id": store.store_id,
            "revision": rev,
            "index_used": res["index_used"],
            "candidates_fetched": res["candidates_fetched"],
            "coverage": res["coverage"],
        }));
        if let Some(hits) = res["hits"].as_array() {
            for h in hits {
                let score = h["score"].as_f64().unwrap_or(0.0);
                let note_id = h["id"].as_u64().unwrap_or(0) as u32;
                let mut cited = h.clone();
                if let Some(obj) = cited.as_object_mut() {
                    obj.insert("store_id".into(), json!(store.store_id));
                    obj.insert("note_id".into(), json!(note_id));
                }
                all_matches.push((score, store.store_id.clone(), note_id, cited));
            }
        }
    }

    all_matches.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let matches: Vec<Value> = all_matches
        .into_iter()
        .take(limit)
        .map(|(_, _, _, v)| v)
        .collect();
    let status = if matches.is_empty() {
        "no_credible_match"
    } else {
        "matched"
    };

    Ok(json!({
        "version": VERSION,
        "query": req.query,
        "status": status,
        "no_credible_match": matches.is_empty(),
        "excluded_denied_stores": excluded_denied_stores,
        "store_coverages": store_coverages,
        "matches": matches,
    }))
}

/// #85 Read-only evidence freshness input separating capture time, last observation,
/// source identity, and content identity without requiring canonical storage changes.
#[derive(Clone, Debug)]
pub struct EvidenceFreshnessInput {
    pub capture_time: u64,
    pub now: u64,
    pub stale_after_secs: u64,
    pub source_identity: String,
    pub captured_content_sha256: Option<String>,
    pub captured_passage_sha256: Option<String>,
    pub observed_source_path: Option<String>,
    pub observed_content_bytes: Option<Vec<u8>>,
    pub observed_passage_bytes: Option<Vec<u8>>,
    pub last_observation_time: Option<u64>,
}

/// #85 Pure, offline, read-only evaluator comparing note age vs owner-supplied evidence changes.
/// Zero background crawling, zero network calls, zero mutation during reads.
/// A changed document alone never disproves a claim; an unavailable source remains unverified.
pub fn evaluate_evidence_freshness(input: &EvidenceFreshnessInput) -> Value {
    let age_secs = input.now.saturating_sub(input.capture_time);
    let (age_freshness, age_flagged_stale) =
        classify_freshness(Some(age_secs), input.stale_after_secs);

    let observed_content_sha256 = input.observed_content_bytes.as_ref().map(|b| sha256_hex(b));
    let observed_passage_sha256 = input.observed_passage_bytes.as_ref().map(|b| sha256_hex(b));

    let (evidence_status, warrants_uncertainty, detail) = match (
        input.captured_content_sha256.as_deref(),
        observed_content_sha256.as_deref(),
    ) {
        (None, _) => (
            "unverified_no_digest",
            false,
            "No captured content digest recorded; falling back to age-only observation.",
        ),
        (Some(_), None) => (
            "unverified_missing",
            true,
            "Owner-supplied source artifact is unavailable offline; source remains unverified.",
        ),
        (Some(cap_sha), Some(obs_sha)) if cap_sha == obs_sha => {
            let relocated = input
                .observed_source_path
                .as_deref()
                .is_some_and(|p| p != input.source_identity);
            if relocated {
                (
                    "unchanged_relocated",
                    false,
                    "Identical bytes verified at a new path; evidence content is unchanged.",
                )
            } else {
                (
                    "unchanged",
                    false,
                    "Observed artifact bytes match captured content digest.",
                )
            }
        }
        (Some(_), Some(_)) => {
            // Content digest changed; check whether cited passage digest was preserved.
            if let (Some(cap_p), Some(obs_p)) = (
                input.captured_passage_sha256.as_deref(),
                observed_passage_sha256.as_deref(),
            ) {
                if cap_p == obs_p {
                    (
                        "changed_outside_citation",
                        false,
                        "Surrounding artifact changed, but the cited passage bytes are identical; claim is not disproved.",
                    )
                } else {
                    (
                        "changed_cited_passage",
                        true,
                        "Cited passage bytes changed since capture; verify claim against updated source (change alone does not disprove the claim).",
                    )
                }
            } else {
                (
                    "changed_cited_passage",
                    true,
                    "Observed artifact bytes changed since capture; verify claim against updated source (change alone does not disprove the claim).",
                )
            }
        }
    };

    json!({
        "capture_time": input.capture_time,
        "last_observation_time": input.last_observation_time,
        "age_secs": age_secs,
        "age_freshness": age_freshness,
        "age_flagged_stale": age_flagged_stale,
        "source_identity": input.source_identity,
        "observed_source_path": input.observed_source_path,
        "captured_content_sha256": input.captured_content_sha256,
        "observed_content_sha256": observed_content_sha256,
        "evidence_status": evidence_status,
        "warrants_uncertainty": warrants_uncertainty,
        "disproves_claim": false,
        "detail": detail
    })
}

pub(crate) fn parse_timestamp_str(raw: &str) -> Option<u64> {
    if let Ok(ts) = raw.parse::<u64>() {
        return Some(ts);
    }
    // Parse exact Gregorian YYYY-MM-DD[THH:MM:SS...] into UTC Unix seconds.
    let bytes = raw.as_bytes();
    if bytes.len() >= 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let year: i64 = raw[0..4].parse().ok()?;
        let month: i64 = raw[5..7].parse().ok()?;
        let day: i64 = raw[8..10].parse().ok()?;
        if (1970..=2200).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
            let y = year - i64::from(month <= 2);
            let era = y.div_euclid(400);
            let yoe = y - era * 400;
            let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146_097 + doe - 719_468;
            let mut secs = (days.max(0) as u64) * 86_400;
            if bytes.len() >= 19
                && (bytes[10] == b'T' || bytes[10] == b' ')
                && bytes[13] == b':'
                && bytes[16] == b':'
            {
                if let (Ok(h), Ok(m), Ok(s)) = (
                    raw[11..13].parse::<u64>(),
                    raw[14..16].parse::<u64>(),
                    raw[17..19].parse::<u64>(),
                ) {
                    if h < 24 && m < 60 && s <= 60 {
                        secs = secs.saturating_add(h * 3600 + m * 60 + s);
                    }
                }
            }
            return Some(secs);
        }
    }
    None
}

fn parse_node_timestamp(snap: &Snapshot, time_id: u32) -> Option<u64> {
    parse_timestamp_str(snap.graph.times.get(&time_id)?)
}

fn classify_freshness(age_secs: Option<u64>, stale_after_secs: u64) -> (&'static str, bool) {
    match age_secs {
        None => ("unknown", false),
        Some(age) if age <= FRESH_WINDOW_SECS => ("fresh", false),
        Some(age) if age <= stale_after_secs => ("aging", false),
        Some(_) => ("stale", true),
    }
}

fn estimate_serialized_tokens(utf8_bytes: usize) -> usize {
    utf8_bytes.div_ceil(4)
}

/// Explicit graph-level supersession, withdrawal, resolution, and contradiction index
/// at a pinned revision (#82, #168). Never infers corrections from recency or lexical rank alone,
/// and never allows unverified unilateral `resolves` edges to suppress active contradictions.
pub(crate) struct TruthIndex {
    pub(crate) superseded_by: Map<u32, Vec<u32>>,
    pub(crate) contradicts: Map<u32, Set<u32>>,
    pub(crate) withdrawn: Set<u32>,
    unsupported: Set<u32>,
    pub(crate) resolved_nodes: Set<u32>,
}

#[derive(Default, Debug)]
struct ClaimResolution {
    terminals: Set<u32>,
    superseded_from: Set<u32>,
    disputed_peers: Map<u32, Set<u32>>,
    cycle_detected: bool,
    budget_exceeded: bool,
    broken_chain: bool,
}

/// A withdrawal applies to the full logical assertion in both recall and export.
pub(crate) fn current_withdrawals(snap: &Snapshot) -> Set<u32> {
    use crate::bitemporal::is_withdrawn_current;
    use crate::edges::EdgeKind;

    let mut roots = Set::new();
    for (&id, ctx) in &snap.graph.nodes {
        let mut targets = ctx
            .edges
            .iter()
            .filter(|e| EdgeKind::classify(&e.kind) == EdgeKind::Withdraws)
            .peekable();
        if targets.peek().is_some() && !TruthIndex::is_quarantined_text(snap, id) {
            roots.extend(targets.map(|edge| logical_assertion_root(&snap.graph, edge.target)));
        }
    }
    snap.records
        .keys()
        .copied()
        .filter(|&id| {
            is_withdrawn_current(&snap.graph, id)
                || (!roots.is_empty() && roots.contains(&logical_assertion_root(&snap.graph, id)))
        })
        .collect()
}

impl TruthIndex {
    pub(crate) fn from_snapshot(snap: &Snapshot) -> Self {
        let mut superseded_by: Map<u32, Vec<u32>> = Map::new();
        let mut contradicts: Map<u32, Set<u32>> = Map::new();
        let withdrawn = current_withdrawals(snap);

        // Withdrawal stops a correction serving as evidence. Its predecessor
        // stays superseded even when there is no longer a visible replacement.
        for (&id, ctx) in &snap.graph.nodes {
            if Self::is_quarantined_text(snap, id) {
                continue;
            }
            for edge in &ctx.edges {
                let kind = crate::edges::EdgeKind::classify(&edge.kind);
                if kind.is_supersession() {
                    superseded_by.entry(edge.target).or_default().push(id);
                } else if kind.is_contradiction() && !withdrawn.contains(&id) {
                    contradicts.entry(id).or_default().insert(edge.target);
                    contradicts.entry(edge.target).or_default().insert(id);
                }
            }
        }

        // Pass 3: collect Decapod-verified resolutions and explicit reopens.
        let mut latest_resolve: Map<u32, (u64, u32)> = Map::new();
        let mut latest_reopen: Map<u32, (u64, u32)> = Map::new();

        for (&id, ctx) in &snap.graph.nodes {
            if withdrawn.contains(&id) || Self::is_quarantined_text(snap, id) {
                continue;
            }
            let ts = snap
                .records
                .get(&id)
                .and_then(|r| snap.graph.times.get(&r.time))
                .and_then(|s| parse_timestamp_str(s))
                .unwrap_or(0);
            for edge in &ctx.edges {
                let kind = crate::edges::EdgeKind::classify(&edge.kind);
                if kind == crate::edges::EdgeKind::Resolves {
                    // Only a Decapod-verified KernelResolutionReceipt may settle a dispute (#168).
                    let verified_receipt = edge
                        .evidence_ref
                        .as_deref()
                        .and_then(crate::epistemic::KernelResolutionReceipt::from_evidence_ref)
                        .and_then(|r| {
                            let mut expected_nodes = Set::new();
                            expected_nodes.insert(edge.target);
                            expected_nodes.insert(r.adopted_node_id);
                            if let Some(peers) = contradicts.get(&edge.target) {
                                expected_nodes.extend(peers.iter().copied());
                            }
                            if let Some(peers) = contradicts.get(&r.adopted_node_id) {
                                expected_nodes.extend(peers.iter().copied());
                            }
                            r.verify_structure(&expected_nodes).ok().map(|()| r)
                        });
                    if let Some(receipt) = verified_receipt {
                        let key = (ts, id);
                        let mut settled = vec![edge.target, receipt.adopted_node_id];
                        settled.extend(receipt.superseded_node_ids.iter().copied());
                        for node in settled {
                            latest_resolve
                                .entry(node)
                                .and_modify(|cur| {
                                    if key > *cur {
                                        *cur = key;
                                    }
                                })
                                .or_insert(key);
                        }
                    }
                } else if kind == crate::edges::EdgeKind::Reopens {
                    let key = (ts, id);
                    latest_reopen
                        .entry(edge.target)
                        .and_modify(|cur| {
                            if key > *cur {
                                *cur = key;
                            }
                        })
                        .or_insert(key);
                }
            }
        }

        // A node is resolved iff it has a verified resolution and no newer/subsequent reopen.
        let mut resolved_nodes: Set<u32> = Set::new();
        for (node, res_key) in &latest_resolve {
            let reopened_after = latest_reopen
                .get(node)
                .is_some_and(|re_key| re_key >= res_key);
            if !reopened_after {
                resolved_nodes.insert(*node);
            }
        }
        // If a reopen targets ANY peer in a contradiction pair, re-open the peer too.
        for (&node, peers) in &contradicts {
            if latest_reopen.contains_key(&node) {
                if let Some(re_key) = latest_reopen.get(&node) {
                    for &p in peers {
                        if latest_resolve.get(&p).is_some_and(|rk| re_key >= rk) {
                            resolved_nodes.remove(&p);
                        }
                    }
                }
            }
        }

        for list in superseded_by.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        Self {
            superseded_by,
            contradicts,
            unsupported: crate::shared_origins::detect_derived_nodes_losing_basis(snap, &withdrawn),
            withdrawn,
            resolved_nodes,
        }
    }

    fn is_quarantined_text(snap: &Snapshot, id: u32) -> bool {
        let Some(node) = snap.records.get(&id) else {
            return false;
        };
        let src = snap.graph.sources.get(&node.source).map(String::as_str);
        let prov = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
        inspect_untrusted_text(&node.payload, None, src, prov)["quarantined"]
            .as_bool()
            .unwrap_or(false)
    }

    fn is_suppressed_record(snap: &Snapshot, id: u32) -> bool {
        let Some(node) = snap.records.get(&id) else {
            return true;
        };
        if node.payload == "[REDACTED]" {
            return true;
        }
        if crate::bitemporal::is_withdrawn_current(&snap.graph, id) {
            return true;
        }
        if matches!(
            snap.graph.attention.get(&id),
            Some(Attention::Dismissed | Attention::Resolved)
        ) {
            return true;
        }
        matches!(
            node.metadata.get(Field::MaintenanceState),
            Some(v) if v == MaintenanceState::Superseded.into()
        )
    }

    fn is_superseded(&self, id: u32) -> bool {
        self.superseded_by.contains_key(&id)
    }

    fn is_active_claim(&self, snap: &Snapshot, id: u32) -> bool {
        !self.withdrawn.contains(&id)
            && !self.unsupported.contains(&id)
            && !Self::is_suppressed_record(snap, id)
            && !self.is_superseded(id)
    }

    fn is_unresolved_contradiction(&self, a: u32, b: u32) -> bool {
        !(self.resolved_nodes.contains(&a) && self.resolved_nodes.contains(&b))
    }

    fn walk_supersession(
        &self,
        snap: &Snapshot,
        curr: u32,
        depth: usize,
        path: &mut Vec<u32>,
        visited_count: &mut usize,
        res: &mut ClaimResolution,
    ) {
        if *visited_count >= MAX_SUPERSESSION_VISITED || depth > MAX_SUPERSESSION_HOPS {
            res.budget_exceeded = true;
            return;
        }
        *visited_count += 1;

        let nexts: Vec<u32> = self
            .superseded_by
            .get(&curr)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|nid| snap.records.contains_key(nid))
                    .collect()
            })
            .unwrap_or_default();

        if !nexts.is_empty() {
            res.superseded_from.insert(curr);
            for nxt in nexts {
                if self.withdrawn.contains(&nxt) {
                    res.broken_chain = true;
                    continue;
                }
                if path.contains(&nxt) {
                    res.cycle_detected = true;
                    continue;
                }
                path.push(nxt);
                self.walk_supersession(snap, nxt, depth + 1, path, visited_count, res);
                path.pop();
            }
            return;
        }

        if Self::is_suppressed_record(snap, curr) || self.withdrawn.contains(&curr) {
            res.broken_chain = true;
            return;
        }
        res.terminals.insert(curr);
    }

    fn resolve_claim(&self, snap: &Snapshot, start_id: u32) -> ClaimResolution {
        let mut res = ClaimResolution::default();
        let mut path = vec![start_id];
        let mut visited_count = 0usize;
        self.walk_supersession(snap, start_id, 0, &mut path, &mut visited_count, &mut res);

        // Detect active contradictions for every resolved terminal claim.
        let terminals_vec: Vec<u32> = res.terminals.iter().copied().collect();
        for &t in &terminals_vec {
            if let Some(peers) = self.contradicts.get(&t) {
                for &peer in peers {
                    if peer != t
                        && self.is_active_claim(snap, peer)
                        && self.is_unresolved_contradiction(t, peer)
                    {
                        res.disputed_peers.entry(t).or_default().insert(peer);
                    }
                }
            }
        }
        // Branching supersession (one obsolete node superseded by >=2 distinct active claims) is also a dispute.
        if terminals_vec.len() > 1 {
            for &a in &terminals_vec {
                for &b in &terminals_vec {
                    if a != b {
                        res.disputed_peers.entry(a).or_default().insert(b);
                    }
                }
            }
        }
        res
    }
}

/// Resolve a hit or target node ID to its canonical logical root note and verify any
/// declared `long_body` overflow auxiliary record (`note-data/aux/<root_id>.json`, #182/#179).
/// Fails closed with `MISSING_OVERFLOW_DATA` or `CORRUPT_OVERFLOW_DATA` when overflow is
/// declared on the logical root but missing or tampered at `commit`.
pub fn resolve_logical_note(
    snap: &Snapshot,
    commit: &str,
    node_id: u32,
) -> Result<(u32, String, Option<String>)> {
    let root_id = logical_assertion_root(&snap.graph, node_id);
    let root = snap.records.get(&root_id).ok_or("record unavailable")?;
    if let Some(atts) = snap.graph.attachments.get(&root_id) {
        if let Some(att) = atts.iter().find(|a| a.kind == "long_body") {
            let content_ref = att.content_ref.trim();
            if content_ref.is_empty()
                || content_ref.contains("..")
                || !content_ref.starts_with("note-data/")
            {
                return Err(format!(
                    "CORRUPT_OVERFLOW_DATA: invalid overflow content_ref '{content_ref}' on node {root_id} at {commit}"
                ));
            }
            let spec = format!("{commit}:{content_ref}");
            let raw = crate::store::git(&["cat-file", "blob", &spec], &[]).map_err(|_| {
                format!(
                    "MISSING_OVERFLOW_DATA: node {root_id} declares long_body overflow at '{content_ref}' which is missing at {commit}"
                )
            })?;
            let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(&raw).map_err(|e| {
                format!(
                    "CORRUPT_OVERFLOW_DATA: malformed auxiliary overflow record at '{content_ref}' for node {root_id} at {commit}: {e}"
                )
            })?;
            aux.verify_integrity(root_id).map_err(|e| {
                format!(
                    "CORRUPT_OVERFLOW_DATA: auxiliary overflow integrity failed for node {root_id} at {commit}: {e}"
                )
            })?;
            if let Some(expected_sha) = att.sha256.as_deref() {
                if aux.body_sha256.as_deref() != Some(expected_sha) {
                    return Err(format!(
                        "CORRUPT_OVERFLOW_DATA: overflow sha256 mismatch for node {root_id} at {commit}: attachment expects {expected_sha}"
                    ));
                }
            }
            let full_body = aux.long_body.ok_or_else(|| {
                format!(
                    "MISSING_OVERFLOW_DATA: auxiliary record '{content_ref}' for node {root_id} has no long_body at {commit}"
                )
            })?;
            return Ok((root_id, full_body, aux.body_sha256));
        }
    }

    Ok((root_id, root.payload.clone(), None))
}

/// #18 + #82 + #86 Contextual resurfacing with truth resolution, accurate serialized token budgets,
/// deterministic oversized skipping, dismissal, and freshness/staleness.
pub fn resurface_context(req: &ResurfaceContextRequest) -> Result<Value> {
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let truth = TruthIndex::from_snapshot(&snap);
    let dismissed: Set<u32> = req.dismissed_ids.iter().copied().collect();
    let target_labels: Set<String> = req.labels.iter().map(|l| l.to_ascii_lowercase()).collect();

    let scored_map: Map<u32, ScoredHit> = score_corpus(&snap, &req.query, true)
        .into_iter()
        .map(|h| (h.id, h))
        .collect();

    #[derive(Debug)]
    struct Candidate {
        id: u32,
        relevance: f64,
        reasons: Set<&'static str>,
        superseded_from: Set<u32>,
        disputed_with: Set<u32>,
        chain_uncertain: bool,
        age_secs: Option<u64>,
        freshness: &'static str,
        stale: bool,
    }

    let mut merged: Map<u32, Candidate> = Map::new();
    for (&id, _node) in &snap.records {
        if dismissed.contains(&id) || truth.withdrawn.contains(&id) {
            continue;
        }
        let ctx = &snap.graph.nodes[&id];
        let mut relevance = 0.0_f64;
        let mut reasons: Set<&'static str> = Set::new();

        if let Some(hit) = scored_map.get(&id) {
            relevance += hit.score;
            if !hit.matched_terms.is_empty() {
                reasons.insert("term_overlap");
            } else if hit.semantic_score >= 0.12 {
                reasons.insert("subword_similarity");
            }
        }

        let node_labels: Set<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid))
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let label_matches = target_labels.intersection(&node_labels).count();
        if label_matches > 0 {
            relevance += 0.35 * (label_matches as f64).min(3.0) / 3.0;
            reasons.insert("label_overlap");
        }

        match snap.graph.attention.get(&id) {
            Some(Attention::Dismissed | Attention::Resolved) => continue,
            Some(Attention::Deferred(due)) if *due > req.now => continue,
            Some(Attention::Deferred(due)) if *due <= req.now => {
                relevance += 0.20;
                reasons.insert("due_attention");
            }
            _ => {}
        }

        // Only resurface relevant or due items — never new irrelevant noise.
        if relevance <= 0.0 || reasons.is_empty() {
            continue;
        }

        // A continuation supplies relevance. Its logical note owns the disposition.
        let root = logical_assertion_root(&snap.graph, id);
        if dismissed.contains(&root) || truth.withdrawn.contains(&root) {
            continue;
        }
        let resolution = truth.resolve_claim(&snap, root);
        for &term_id in &resolution.terminals {
            if dismissed.contains(&term_id) || truth.unsupported.contains(&term_id) {
                continue;
            }
            if matches!(
                snap.graph.attention.get(&term_id),
                Some(Attention::Dismissed | Attention::Resolved)
            ) {
                continue;
            }
            if let Some(Attention::Deferred(due)) = snap.graph.attention.get(&term_id) {
                if *due > req.now {
                    continue;
                }
            }
            let term_node = &snap.records[&term_id];
            let node_ts = parse_node_timestamp(&snap, term_node.time);
            let age_secs = node_ts.map(|ts| req.now.saturating_sub(ts));
            let (freshness, stale) = classify_freshness(age_secs, req.stale_after_secs);

            let entry = merged.entry(term_id).or_insert_with(|| Candidate {
                id: term_id,
                relevance: 0.0,
                reasons: Set::new(),
                superseded_from: Set::new(),
                disputed_with: Set::new(),
                chain_uncertain: false,
                age_secs,
                freshness,
                stale,
            });
            if relevance > entry.relevance {
                entry.relevance = relevance;
            }
            entry.reasons.extend(reasons.iter().copied());
            if term_id != root {
                entry.reasons.insert("resolved_supersession");
                entry
                    .superseded_from
                    .extend(resolution.superseded_from.iter().copied());
            }
            if let Some(peers) = resolution.disputed_peers.get(&term_id) {
                if !peers.is_empty() {
                    entry.reasons.insert("active_contradiction");
                    entry.disputed_with.extend(peers.iter().copied());
                }
            }
            if resolution.cycle_detected || resolution.budget_exceeded {
                entry.chain_uncertain = true;
                entry.reasons.insert("supersession_chain_uncertain");
            }
            if stale {
                entry.reasons.insert("dormant_stale_record");
            } else if age_secs.is_some_and(|a| a > FRESH_WINDOW_SECS) {
                entry.reasons.insert("dormant_relevant");
            }
        }
    }

    let mut candidates: Vec<Candidate> = merged.into_values().collect();
    candidates.sort_by(|a, b| {
        b.relevance
            .total_cmp(&a.relevance)
            .then_with(|| a.id.cmp(&b.id))
    });

    const ESTIMATOR_NAME: &str = "utf8_bytes_div_4_ceil_serialized_json";
    const ESTIMATOR_NOTE: &str = "Deterministic offline byte-based estimate (ceil(utf8_bytes / 4)) over serialized JSON; not a model-specific tokenizer guarantee.";

    let build_envelope = |items: Vec<Value>,
                          tokens_used: usize,
                          envelope_tokens: usize,
                          items_tokens: usize,
                          skipped_oversized_count: usize,
                          empty_reason: Option<&str>| {
        json!({
            "version": VERSION,
            "revision": commit,
            "now": req.now,
            "query": req.query,
            "interruption_budget": req.max_items,
            "token_budget": req.max_tokens,
            "tokens_used": tokens_used,
            "envelope_tokens": envelope_tokens,
            "items_tokens": items_tokens,
            "budget_estimator": ESTIMATOR_NAME,
            "estimator_note": ESTIMATOR_NOTE,
            "empty_reason": empty_reason,
            "skipped_oversized_count": skipped_oversized_count,
            "dismissed_count": dismissed.len(),
            "items": items,
        })
    };

    // Measure fixed envelope overhead using the exact serialized JSON shape with empty items (#86).
    let envelope_stub = build_envelope(
        Vec::new(),
        req.max_tokens,
        999,
        req.max_tokens,
        candidates.len(),
        None,
    );
    let envelope_bytes = serde_json::to_string(&envelope_stub)
        .map_err(|_| "encode envelope")?
        .len();
    let envelope_tokens = estimate_serialized_tokens(envelope_bytes);

    if req.max_tokens == 0 {
        return Ok(build_envelope(
            Vec::new(),
            0,
            envelope_tokens,
            0,
            candidates.len(),
            Some("zero_token_budget"),
        ));
    }
    if req.max_items == 0 {
        return Ok(build_envelope(
            Vec::new(),
            envelope_tokens.min(req.max_tokens),
            envelope_tokens,
            0,
            0,
            Some("zero_item_budget"),
        ));
    }
    if envelope_tokens > req.max_tokens {
        return Ok(build_envelope(
            Vec::new(),
            0,
            envelope_tokens,
            0,
            candidates.len(),
            Some("envelope_exceeds_budget"),
        ));
    }

    let mut selected = Vec::new();
    let mut running_bytes = envelope_bytes;
    let mut items_bytes = 0usize;
    let mut skipped_oversized_count = 0usize;

    for c in candidates {
        if selected.len() >= req.max_items {
            break;
        }
        let node = &snap.records[&c.id];
        let (_, payload, _) = resolve_logical_note(&snap, &commit, c.id)?;
        let factual_status = if !c.disputed_with.is_empty() {
            "disputed"
        } else if c.chain_uncertain {
            "uncertain_chain"
        } else {
            "current"
        };
        let reasons_vec: Vec<&str> = c.reasons.into_iter().collect();
        let superseded_vec: Vec<u32> = c.superseded_from.into_iter().collect();
        let disputed_vec: Vec<u32> = c.disputed_with.into_iter().collect();

        let make_item = |est_tokens: usize| {
            let mut obj = json!({
                "id": c.id,
                "revision": commit,
                "relevance_score": (c.relevance * 10000.0).round() / 10000.0,
                "factual_status": factual_status,
                "reasons": reasons_vec,
                "source": snap.graph.sources.get(&node.source),
                "time": snap.graph.times.get(&node.time),
                "age_secs": c.age_secs,
                "freshness": c.freshness,
                "stale": c.stale,
                "estimated_tokens": est_tokens,
                "payload": payload,
            });
            if !superseded_vec.is_empty() {
                obj["superseded_from_node_ids"] = json!(superseded_vec);
            }
            if !disputed_vec.is_empty() {
                obj["disputed_with"] = json!(disputed_vec);
            }
            obj
        };

        // Converge item serialized byte length (whole evidence & citations preserved intact).
        let mut item = make_item(0);
        let bytes_pass1 = serde_json::to_string(&item)
            .map_err(|_| "encode item")?
            .len();
        let est1 = estimate_serialized_tokens(bytes_pass1);
        item = make_item(est1);
        let item_bytes = serde_json::to_string(&item)
            .map_err(|_| "encode item")?
            .len();
        let est2 = estimate_serialized_tokens(item_bytes);
        if est2 != est1 {
            item = make_item(est2);
        }
        let final_item_bytes = serde_json::to_string(&item)
            .map_err(|_| "encode item")?
            .len();
        let delta_bytes = final_item_bytes + usize::from(!selected.is_empty());
        let projected_tokens = estimate_serialized_tokens(running_bytes + delta_bytes);

        if projected_tokens <= req.max_tokens {
            running_bytes += delta_bytes;
            items_bytes += delta_bytes;
            selected.push(item);
        } else {
            // Skip oversized item deterministically and continue evaluating smaller candidates (#86).
            skipped_oversized_count += 1;
        }
    }

    let items_tokens = if items_bytes == 0 {
        0
    } else {
        estimate_serialized_tokens(items_bytes)
    };
    let tokens_used = estimate_serialized_tokens(running_bytes);
    let empty_reason = if selected.is_empty() {
        if skipped_oversized_count > 0 {
            Some("all_candidates_exceed_budget")
        } else {
            Some("no_matching_candidates")
        }
    } else {
        None
    };

    Ok(build_envelope(
        selected,
        tokens_used,
        envelope_tokens,
        items_tokens,
        skipped_oversized_count,
        empty_reason,
    ))
}

/// #25 + #82 Query and answer evidence contract: resolves explicit supersession, contradiction,
/// and maintenance state before final answer selection; keeps ranking relevance distinct from factual certainty.
pub fn evidence_query(
    rev: &str,
    query: &str,
    now: u64,
    limit: usize,
    stale_after_secs: u64,
) -> Result<Value> {
    evidence_query_filtered(rev, query, now, limit, stale_after_secs, None)
}

/// Typed evidence resolution with optional multidimensional classification filter.
/// When `predicate` is present, excluded and redacted records are filtered out BEFORE
/// scoring, DF/IDF computation, truth-chain resolution, and dispute expansion so no
/// unfiltered record can leak through `remembered_facts`, `matched_original_ids`, or `disputes`.
pub fn evidence_query_filtered(
    rev: &str,
    query: &str,
    now: u64,
    limit: usize,
    stale_after_secs: u64,
    predicate: Option<&crate::Predicate>,
) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
    let truth = TruthIndex::from_snapshot(&snap);
    let node_permitted = |id: u32| -> bool {
        let Some(rec) = snap.records.get(&id) else {
            return false;
        };
        if rec.payload == "[REDACTED]" || truth.withdrawn.contains(&id) {
            return false;
        }
        predicate.is_none_or(|pred| pred.matches(rec.metadata))
    };
    let hits = if let Some(pred) = predicate {
        score_corpus_filtered(&snap, query, true, None, None, &[], 0, &[], Some(pred)).0
    } else {
        score_corpus(&snap, query, true)
    };
    let min_threshold = 0.15_f64;

    let raw_qualifying: Vec<ScoredHit> = hits
        .into_iter()
        .filter(|h| h.score >= min_threshold && node_permitted(h.id))
        .filter_map(|mut hit| {
            // Resolve the root before walking supersession or applying the answer limit.
            hit.id = logical_assertion_root(&snap.graph, hit.id);
            node_permitted(hit.id).then_some(hit)
        })
        .collect();

    if raw_qualifying.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "revision": commit,
            "query": query,
            "status": "abstain",
            "uncertainty": "insufficient_evidence",
            "uncertainty_reasons": ["no_matching_records_above_threshold"],
            "llm_invoked": false,
            "matched_original_ids": [],
            "disputes": [],
            "remembered_facts": [],
            "inferences": [],
            "suggestions": [{
                "kind": "suggestion",
                "action": "abstain_and_request_source",
                "detail": "No grounded records matched the query at this revision; capture or cite a primary source before answering."
            }],
        }));
    }

    let mut seen = Set::new();
    let matched_original_ids: Vec<u32> = raw_qualifying
        .iter()
        .map(|h| h.id)
        .filter(|id| seen.insert(*id))
        .collect();

    struct ResolvedEvidence {
        id: u32,
        relevance_score: f64,
        matched_terms: Set<String>,
        superseded_from: Set<u32>,
        disputed_with: Set<u32>,
        chain_uncertain: bool,
        is_derived_inference: bool,
    }

    let mut resolved_map: Map<u32, ResolvedEvidence> = Map::new();
    let mut any_cycle = false;
    let mut any_budget_exceeded = false;
    let mut any_broken_chain = false;
    let mut any_restricted_terminal = false;
    let mut any_withdrawn_basis_lost = false;

    for h in &raw_qualifying {
        let res = truth.resolve_claim(&snap, h.id);
        if res.cycle_detected {
            any_cycle = true;
        }
        if res.budget_exceeded {
            any_budget_exceeded = true;
        }
        if res.broken_chain && res.terminals.is_empty() {
            any_broken_chain = true;
        }
        for &term_id in &res.terminals {
            if !node_permitted(term_id) {
                any_restricted_terminal = true;
                continue;
            }
            if truth.unsupported.contains(&term_id) {
                any_withdrawn_basis_lost = true;
                continue;
            }
            let is_derived = snap.records.get(&term_id).is_some_and(|r| {
                matches!(
                    r.metadata.get(Field::DerivationKind),
                    Some(crate::Value::DerivationKind(
                        crate::DerivationKind::Inferred | crate::DerivationKind::Synthesized
                    ))
                )
            });
            let entry = resolved_map
                .entry(term_id)
                .or_insert_with(|| ResolvedEvidence {
                    id: term_id,
                    relevance_score: 0.0,
                    matched_terms: Set::new(),
                    superseded_from: Set::new(),
                    disputed_with: Set::new(),
                    chain_uncertain: false,
                    is_derived_inference: is_derived,
                });
            if h.score > entry.relevance_score {
                entry.relevance_score = h.score;
            }
            entry.matched_terms.extend(h.matched_terms.iter().cloned());
            if term_id != h.id {
                entry.superseded_from.extend(
                    res.superseded_from
                        .iter()
                        .copied()
                        .filter(|&sid| node_permitted(sid)),
                );
            }
            if let Some(peers) = res.disputed_peers.get(&term_id) {
                entry.disputed_with.extend(
                    peers.iter().copied().filter(|&pid| node_permitted(pid)),
                );
            }
            if res.cycle_detected || res.budget_exceeded {
                entry.chain_uncertain = true;
            }
        }
    }

    let mut resolved_list: Vec<ResolvedEvidence> = resolved_map.into_values().collect();
    resolved_list.sort_by(|a, b| {
        a.is_derived_inference
            .cmp(&b.is_derived_inference)
            .then_with(|| b.relevance_score.total_cmp(&a.relevance_score))
            .then_with(|| a.id.cmp(&b.id))
    });

    if resolved_list.is_empty() {
        let mut uncertainty_reasons = Vec::new();
        if any_cycle {
            uncertainty_reasons.push("supersession_cycle");
        }
        if any_budget_exceeded {
            uncertainty_reasons.push("supersession_depth_exceeded");
        }
        if any_restricted_terminal {
            uncertainty_reasons.push("restricted_or_revoked_successor");
        }
        if any_withdrawn_basis_lost {
            uncertainty_reasons.push("derived_basis_withdrawn");
        }
        if any_broken_chain {
            uncertainty_reasons.push("superseded_without_replacement");
        }
        if uncertainty_reasons.is_empty() {
            uncertainty_reasons.push("no_active_current_records");
        }
        return Ok(json!({
            "version": VERSION,
            "revision": commit,
            "query": query,
            "status": "uncertain",
            "uncertainty": "high",
            "uncertainty_reasons": uncertainty_reasons,
            "llm_invoked": false,
            "matched_original_ids": matched_original_ids,
            "disputes": [],
            "remembered_facts": [],
            "inferences": [{
                "kind": "inference",
                "statement": "Matched records are obsolete, redacted, or part of an unresolved supersession cycle/broken chain; withholding a settled answer.",
                "supporting_node_ids": [],
                "confidence": 0.0
            }],
            "suggestions": [{
                "kind": "suggestion",
                "action": "inspect_supersession_chain",
                "detail": "Inspect historical revisions or repair the supersession graph before presenting a current answer."
            }],
        }));
    }

    // Select top `limit` resolved claims, then expand any active dispute clusters even when limit == 1 (#82).
    let primary_limit = limit.max(1);
    let mut selected_ids: Vec<u32> = Vec::new();
    let mut selected_set: Set<u32> = Set::new();
    let mut selected_meta: Map<u32, ResolvedEvidence> = Map::new();

    let mut all_by_id: Map<u32, ResolvedEvidence> =
        resolved_list.into_iter().map(|r| (r.id, r)).collect();

    let mut ordered_ids: Vec<u32> = all_by_id.keys().copied().collect();
    ordered_ids.sort_by(|a, b| {
        all_by_id[a]
            .is_derived_inference
            .cmp(&all_by_id[b].is_derived_inference)
            .then_with(|| {
                all_by_id[b]
                    .relevance_score
                    .total_cmp(&all_by_id[a].relevance_score)
            })
            .then_with(|| a.cmp(b))
    });

    for id in ordered_ids.into_iter().take(primary_limit) {
        if let Some(ev) = all_by_id.remove(&id) {
            let peers: Vec<u32> = ev.disputed_with.iter().copied().collect();
            let base_score = ev.relevance_score;
            selected_ids.push(id);
            selected_set.insert(id);
            selected_meta.insert(id, ev);

            for peer_id in peers {
                if selected_set.contains(&peer_id) || !node_permitted(peer_id) {
                    continue;
                }
                let peer_ev = all_by_id
                    .remove(&peer_id)
                    .unwrap_or_else(|| ResolvedEvidence {
                        id: peer_id,
                        relevance_score: base_score,
                        matched_terms: Set::new(),
                        superseded_from: Set::new(),
                        disputed_with: [id].into_iter().collect(),
                        chain_uncertain: false,
                        is_derived_inference: snap.records.get(&peer_id).is_some_and(|r| {
                            matches!(
                                r.metadata.get(Field::DerivationKind),
                                Some(crate::Value::DerivationKind(
                                    crate::DerivationKind::Inferred
                                        | crate::DerivationKind::Synthesized
                                ))
                            )
                        }),
                    });
                selected_ids.push(peer_id);
                selected_set.insert(peer_id);
                selected_meta.insert(peer_id, peer_ev);
            }
        }
    }

    let mut facts = Vec::new();
    let mut stale_count = 0usize;
    let mut supporting_ids = Vec::new();
    let mut dispute_pairs: Set<(u32, u32)> = Set::new();
    let mut any_selected_chain_uncertain = false;

    for &id in &selected_ids {
        let ev = &selected_meta[&id];
        let node = &snap.records[&id];
        let (_, payload, _) = resolve_logical_note(&snap, &commit, id)?;
        let node_ts = parse_node_timestamp(&snap, node.time);
        let age_secs = node_ts.map(|ts| now.saturating_sub(ts));
        let (freshness, stale) = classify_freshness(age_secs, stale_after_secs);
        if stale {
            stale_count += 1;
        }
        if ev.chain_uncertain {
            any_selected_chain_uncertain = true;
        }
        for &peer in &ev.disputed_with {
            let pair = if id < peer { (id, peer) } else { (peer, id) };
            dispute_pairs.insert(pair);
        }
        supporting_ids.push(id);
        let factual_status = if !ev.disputed_with.is_empty() {
            "disputed"
        } else if ev.chain_uncertain || (any_restricted_terminal && ev.is_derived_inference) {
            "uncertain_chain"
        } else {
            "current"
        };
        let rel_rounded = (ev.relevance_score * 10000.0).round() / 10000.0;
        let matched_terms_vec: Vec<&str> = ev.matched_terms.iter().map(String::as_str).collect();
        let superseded_vec: Vec<u32> = ev.superseded_from.iter().copied().collect();
        let disputed_vec: Vec<u32> = ev.disputed_with.iter().copied().collect();

        facts.push(json!({
            "kind": "remembered_fact",
            "node_id": id,
            "revision": commit,
            "source": snap.graph.sources.get(&node.source),
            "time": snap.graph.times.get(&node.time),
            "freshness": freshness,
            "stale": stale,
            "factual_status": factual_status,
            "relevance_score": rel_rounded,
            "confidence": rel_rounded,
            "matched_terms": matched_terms_vec,
            "superseded_from_node_ids": superseded_vec,
            "disputed_with": disputed_vec,
            "payload": payload,
        }));
    }

    let disputes: Vec<Value> = dispute_pairs
        .iter()
        .map(|&(a, b)| {
            json!({
                "claim_a": a,
                "claim_b": b,
                "reason": "active_unresolved_contradiction"
            })
        })
        .collect();

    let top_ev = &selected_meta[&selected_ids[0]];
    let top_score = top_ev.relevance_score;
    let mut uncertainty_reasons = Vec::new();
    if !disputes.is_empty() {
        uncertainty_reasons.push("unresolved_contradiction");
    }
    if any_restricted_terminal {
        uncertainty_reasons.push("restricted_or_revoked_successor");
    }
    if any_cycle || any_selected_chain_uncertain {
        uncertainty_reasons.push("supersession_cycle");
    }
    if any_budget_exceeded {
        uncertainty_reasons.push("supersession_depth_exceeded");
    }
    if stale_count == selected_ids.len() {
        uncertainty_reasons.push("all_evidence_stale");
    } else if stale_count > 0 {
        uncertainty_reasons.push("partial_stale_sources");
    }
    if top_ev.matched_terms.is_empty() {
        uncertainty_reasons.push("subword_match_only_no_exact_term");
    }
    if top_score < 0.35 {
        uncertainty_reasons.push("low_relevance_score");
    }

    let status = if !disputes.is_empty() {
        "disputed"
    } else if any_selected_chain_uncertain || any_restricted_terminal {
        "uncertain"
    } else {
        "grounded"
    };

    let uncertainty = if !disputes.is_empty()
        || any_selected_chain_uncertain
        || any_restricted_terminal
        || stale_count == selected_ids.len()
        || top_score < 0.35
    {
        "high"
    } else if stale_count > 0 || top_ev.matched_terms.is_empty() {
        "medium"
    } else {
        "low"
    };

    let inference_stmt = if !disputes.is_empty() {
        format!(
            "Unresolved dispute across {} active conflicting record(s) at revision {}; withholding a definitive answer.",
            supporting_ids.len(),
            &commit[..12.min(commit.len())]
        )
    } else {
        format!(
            "{} grounded record(s) at revision {} match query terms.",
            supporting_ids.len(),
            &commit[..12.min(commit.len())]
        )
    };

    let inferences = vec![json!({
        "kind": "inference",
        "statement": inference_stmt,
        "supporting_node_ids": supporting_ids,
        "confidence": if !disputes.is_empty() { 0.0 } else { (top_score * 10000.0).round() / 10000.0 },
    })];

    let mut suggestions = Vec::new();
    if !disputes.is_empty() {
        suggestions.push(json!({
            "kind": "suggestion",
            "action": "resolve_contradiction",
            "detail": format!("{} unresolved contradiction(s) detected; record an explicit superseding note before treating either claim as settled.", disputes.len()),
        }));
    }
    if stale_count > 0 {
        suggestions.push(json!({
            "kind": "suggestion",
            "action": "verify_stale_sources",
            "detail": format!("{stale_count} cited record(s) exceed the staleness window; verify before acting."),
        }));
    }

    Ok(json!({
        "version": VERSION,
        "revision": commit,
        "query": query,
        "status": status,
        "uncertainty": uncertainty,
        "uncertainty_reasons": uncertainty_reasons,
        "llm_invoked": false,
        "matched_original_ids": matched_original_ids,
        "disputes": disputes,
        "remembered_facts": facts,
        "inferences": inferences,
        "suggestions": suggestions,
    }))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceV2Request {
    pub revision: String,
    pub query: String,
    pub now: u64,
    #[serde(default = "default_evidence_limit")]
    pub limit: usize,
    #[serde(default = "default_stale_after")]
    pub stale_after_secs: u64,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Compute a credential-free SHA-256 store binding from local Git config (`memoria.storeId`)
/// or the configured remote URL (stripping query, fragment, and embedded userinfo).
pub fn store_binding_from_git(remote_hint: Option<&str>) -> Option<String> {
    let local = crate::store::git(&["config", "--local", "--get", "memoria.storeId"], &[]).ok();
    if let Some(id) = local.filter(|v| !v.trim_ascii().is_empty()) {
        return Some(sha256_hex(id.trim_ascii()));
    }
    let remote = remote_hint.unwrap_or("origin");
    if remote.is_empty() || remote.starts_with('-') {
        return None;
    }
    let raw = crate::store::git(&["remote", "get-url", "--", remote], &[]).ok()?;
    let url = std::str::from_utf8(&raw).ok()?.trim();
    if url.is_empty() {
        return None;
    }
    let location = url.split(['?', '#']).next().unwrap_or_default();
    let location = location.rsplit('@').next().unwrap_or_default();
    Some(sha256_hex(location.as_bytes()))
}

/// Build the canonical `memoria.inclusion.v1` verification object shared by `provenance`,
/// `recall`, `evidence_query_v2`, and `verify_provenance` (#167).
pub fn build_inclusion_evidence(
    snap: &Snapshot,
    commit: &str,
    id: u32,
    store: Option<String>,
) -> Result<Value> {
    let record = snap.records.get(&id).ok_or("record unavailable")?;
    let tree = crate::store::oid(
        &["rev-parse", "--verify", &format!("{commit}^{{tree}}")],
        &[],
    )?;
    let digest = record_digest(snap, id)?;
    if crate::glacier_cli::is_glacier_commit(commit) {
        let note_data_tree = crate::store::oid(
            &["rev-parse", "--verify", &format!("{commit}:note-data")],
            &[],
        )
        .ok();
        return Ok(json!({
            "schema": "memoria.inclusion.v1",
            "storage_format": "memoria.scale.v1",
            "store": store,
            "revision": commit,
            "tree": tree,
            "note_data_tree": note_data_tree,
            "node_id": id,
            "blob": Value::Null,
            "graph": Value::Null,
            "record_sha256": digest,
            "schema_version": VERSION,
            "presence": record.metadata.presence(),
            "classification": crate::schema::metadata_logical_map(record.metadata)
        }));
    }
    let path = format!("note-data/{id}");
    let object = |name: &str| {
        crate::store::oid(&["rev-parse", "--verify", &format!("{commit}:{name}")], &[])
    };
    Ok(json!({
        "schema": "memoria.inclusion.v1",
        "store": store,
        "revision": commit,
        "tree": tree,
        "node_id": id,
        "blob": object(&path)?,
        "graph": object("note-data/graph")?,
        "record_sha256": digest,
        "schema_version": VERSION,
        "presence": record.metadata.presence(),
        "classification": crate::schema::metadata_logical_map(record.metadata)
    }))
}

/// Evaluate a record's read-time applicability and epistemic status at `snap` (#167).
/// Distinguishes inclusion and signature verification from whether the claim is currently
/// active, superseded, withdrawn, disputed, or redacted at the inspected snapshot.
pub fn record_applicability_at_snapshot(snap: &Snapshot, id: u32) -> Value {
    record_applicability_reader(snap)(id)
}

/// Resolve multiple recall matches against one pinned set of evidence.
pub fn record_applicability_reader(snap: &Snapshot) -> impl Fn(u32) -> Value + '_ {
    let truth = TruthIndex::from_snapshot(snap);
    move |id| record_applicability(snap, &truth, id)
}

fn record_applicability(snap: &Snapshot, truth: &TruthIndex, id: u32) -> Value {
    let Some(rec) = snap.records.get(&id) else {
        return json!({
            "current_applicability": "missing",
            "epistemic_status": "missing",
            "superseded_by": [],
            "disputed_with": []
        });
    };
    let is_redacted = rec.payload == "[REDACTED]";
    let is_withdrawn =
        crate::bitemporal::is_withdrawn_current(&snap.graph, id) || truth.withdrawn.contains(&id);
    let mut superseded_by: Vec<u32> = truth
        .superseded_by
        .get(&id)
        .into_iter()
        .flatten()
        .copied()
        .filter(|sid| {
            !truth.withdrawn.contains(sid)
                && !truth.unsupported.contains(sid)
                && snap
                    .records
                    .get(sid)
                    .is_some_and(|r| r.payload != "[REDACTED]")
        })
        .collect();
    superseded_by.sort_unstable();
    superseded_by.dedup();
    let mut disputed_with: Vec<u32> = truth
        .contradicts
        .get(&id)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&peer| {
            peer != id
                && truth.is_unresolved_contradiction(id, peer)
                && truth.is_active_claim(snap, peer)
                && snap
                    .records
                    .get(&peer)
                    .is_some_and(|r| r.payload != "[REDACTED]")
        })
        .collect();
    disputed_with.sort_unstable();
    disputed_with.dedup();
    let (current_applicability, epistemic_status) = if is_redacted {
        ("redacted", "redacted")
    } else if is_withdrawn {
        ("withdrawn", "withdrawn")
    } else if truth.unsupported.contains(&id) {
        ("unsupported_for_current_use", "unsupported_for_current_use")
    } else if truth.is_superseded(id) {
        ("superseded", "superseded")
    } else if !disputed_with.is_empty() {
        ("disputed", "disputed")
    } else {
        ("current", "current_uncontradicted")
    };
    json!({
        "current_applicability": current_applicability,
        "epistemic_status": epistemic_status,
        "superseded_by": superseded_by,
        "disputed_with": disputed_with
    })
}

/// Bind the exact decoded datagram and its local graph meaning. Rebuilding
/// unrelated postings or appending other notes leaves the digest unchanged.
pub fn record_digest(snap: &Snapshot, id: u32) -> Result<String> {
    let d = snap.records.get(&id).ok_or("record unavailable")?;
    let g = &snap.graph;
    let ctx = g.nodes.get(&id).ok_or("record context unavailable")?;
    let bytes = d.encode(g).map_err(|_| "invalid datagram")?;
    let labels: Vec<_> = ctx.labels.iter().map(|label| g.labels.get(label)).collect();
    let binding = ("memoria.record.v1", id, bytes, ctx, labels,
        g.sources.get(&d.source), g.times.get(&d.time), g.attachments.get(&id),
        g.bitemporal.get(&id));
    Ok(sha256_hex(&serde_json::to_vec(&binding).map_err(|_| "record encoding")?))
}

fn default_evidence_limit() -> usize {
    5
}

fn record_permitted_for_evidence(node: &crate::Datagram, max_sensitivity: Option<u8>) -> bool {
    match max_sensitivity {
        None => true,
        Some(max_s) => {
            node.payload != "[REDACTED]"
                && node
                    .metadata
                    .get(Field::Sensitivity)
                    .is_some_and(|v| v.code() <= max_s)
        }
    }
}

/// #101 + #82 + #83/#84 + #86 Obsolete-statement aware evidence query returning permitted current
/// disposition, revision paths (with reasons/asserting party/evidence refs), forks, contrary
/// evidence, and missing context under strict privacy and serialized response budgets.
pub fn evidence_query_v2(req: &EvidenceV2Request) -> Result<Value> {
    if let Some(max_s) = req.max_sensitivity {
        if max_s > 3 {
            return Err(format!("invalid max_sensitivity {max_s} (expected 0..=3)"));
        }
    }
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let truth = TruthIndex::from_snapshot(&snap);
    let scope_constrained = req.max_sensitivity.is_some();
    let mut authorized_scanned = 0usize;
    let mut invalidated_or_withdrawn_excluded = false;
    for (&id, rec) in &snap.records {
        // Non-interference: check sensitivity boundary BEFORE inspecting withdrawn/redacted state.
        if let Some(max_s) = req.max_sensitivity {
            if !rec
                .metadata
                .get(Field::Sensitivity)
                .is_some_and(|v| v.code() <= max_s)
            {
                continue;
            }
        }
        let is_invalidated = rec.payload == "[REDACTED]"
            || crate::bitemporal::is_withdrawn_current(&snap.graph, id)
            || truth.withdrawn.contains(&id)
            || truth.unsupported.contains(&id);
        if is_invalidated {
            invalidated_or_withdrawn_excluded = true;
        } else {
            authorized_scanned += 1;
        }
    }

    // Enforce #83/#84 disclosure BEFORE scoring so restricted/withdrawn canary records
    // never perturb BM25 DF/avgdl of permitted hits (#308 Contract 4 non-interference).
    let mut restricted_matches_omitted = 0usize;
    let mut permitted_records = Map::new();
    let query_terms_lower: Vec<String> = tokenize(&req.query);
    for (&id, rec) in &snap.records {
        if !record_permitted_for_evidence(rec, req.max_sensitivity) {
            let hay = rec.payload.to_ascii_lowercase();
            if query_terms_lower.iter().any(|t| hay.contains(t.as_str())) {
                restricted_matches_omitted += 1;
            }
            continue;
        }
        if !truth.withdrawn.contains(&id) && !truth.unsupported.contains(&id) {
            permitted_records.insert(id, rec.clone());
        }
    }
    let scoring_snap = Snapshot {
        graph: snap.graph.clone(),
        records: permitted_records,
    };
    let hits = score_corpus(&scoring_snap, &req.query, true);
    let min_threshold = 0.15_f64;

    let mut raw_qualifying: Vec<ScoredHit> = Vec::new();
    for h in hits {
        if h.score < min_threshold {
            continue;
        }
        raw_qualifying.push(h);
    }

    if raw_qualifying.is_empty() {
        let completeness = RetrievalCompleteness {
            status: if invalidated_or_withdrawn_excluded {
                RetrievalCompletenessStatus::InvalidatedEvidenceFiltered
            } else {
                RetrievalCompletenessStatus::ExhaustiveWithinAuthorizedDomain
            },
            pinned_revision: commit.clone(),
            scope_constrained,
            authorized_scanned,
            corpus_total: if scope_constrained {
                None
            } else {
                Some(snap.records.len())
            },
            index_status: "canonical_scan".to_owned(),
            invalidated_or_withdrawn_excluded,
        };
        return Ok(json!({
            "version": VERSION,
            "revision": commit,
            "query": req.query,
            "status": "abstain",
            "current_disposition": "abstain",
            "max_sensitivity": req.max_sensitivity,
            "restricted_omitted": restricted_matches_omitted > 0,
            "llm_invoked": false,
            "matched_original_ids": [],
            "revision_paths": [],
            "forks": [],
            "contrary_evidence": [],
            "missing_context": [],
            "remembered_facts": [],
            "completeness": completeness,
            "budget": {
                "max_tokens": req.max_tokens,
                "max_bytes": req.max_bytes,
                "truncated": false
            }
        }));
    }

    let matched_original_ids: Vec<u32> = raw_qualifying.iter().map(|h| h.id).collect();
    let mut revision_paths: Vec<Value> = Vec::new();
    let mut forks: Vec<Value> = Vec::new();
    let mut contrary_evidence: Vec<Value> = Vec::new();
    let mut missing_context: Vec<String> = Vec::new();
    let mut terminal_ids: Set<u32> = Set::new();
    let mut seen_contrary: Set<(u32, u32)> = Set::new();
    let mut any_superseded = false;

    for h in &raw_qualifying {
        let mut stack: Vec<(u32, Vec<Value>)> = vec![(h.id, Vec::new())];
        let mut visited: Set<u32> = Set::new();
        let mut local_terminals: Vec<u32> = Vec::new();

        while let Some((curr, path_steps)) = stack.pop() {
            if !visited.insert(curr) {
                missing_context.push("supersession_cycle_detected".into());
                continue;
            }
            let nexts = truth.superseded_by.get(&curr).cloned().unwrap_or_default();
            if !nexts.is_empty() {
                any_superseded = true;
                let mut permitted_nexts = Vec::new();
                for nxt in nexts {
                    if truth.withdrawn.contains(&nxt) || truth.unsupported.contains(&nxt) {
                        continue;
                    }
                    let Some(nxt_rec) = snap.records.get(&nxt) else {
                        missing_context.push("missing_successor_record".into());
                        continue;
                    };
                    if !record_permitted_for_evidence(nxt_rec, req.max_sensitivity) {
                        missing_context.push("restricted_or_redacted_successor_omitted".into());
                        continue;
                    }
                    permitted_nexts.push(nxt);
                }
                if permitted_nexts.is_empty() {
                    missing_context.push("no_permitted_current_successor".into());
                    continue;
                }
                if permitted_nexts.len() > 1 {
                    forks.push(json!({
                        "diverged_from": curr,
                        "branches": permitted_nexts,
                        "reason": "multiple_active_supersessors"
                    }));
                }
                for nxt in permitted_nexts {
                    let edge_info = snap.graph.nodes.get(&nxt).and_then(|ctx| {
                        ctx.edges.iter().find(|e| {
                            e.target == curr && crate::edges::EdgeKind::classify(&e.kind).is_supersession()
                        })
                    });
                    let mut next_steps = path_steps.clone();
                    next_steps.push(json!({
                        "from_obsolete": curr,
                        "to_revision": nxt,
                        "edge_kind": edge_info.map(|e| e.kind.as_str()).unwrap_or("supersedes"),
                        "canonical_kind": "supersedes",
                        "reason": edge_info.and_then(|e| e.reason.as_deref()),
                        "asserted_by": edge_info.and_then(|e| e.asserted_by.as_deref()),
                        "evidence_ref": edge_info.and_then(|e| e.evidence_ref.as_deref()),
                        "source_revision": edge_info.and_then(|e| e.source_revision.as_deref()),
                        "verification_status": "unverified_claim"
                    }));
                    stack.push((nxt, next_steps));
                }
                continue;
            }

            if TruthIndex::is_suppressed_record(&snap, curr) || truth.withdrawn.contains(&curr) {
                missing_context.push("suppressed_without_replacement".into());
                continue;
            }
            local_terminals.push(curr);
            terminal_ids.insert(curr);
            if !path_steps.is_empty() {
                revision_paths.push(json!({
                    "matched_obsolete_id": h.id,
                    "current_terminal_id": curr,
                    "steps": path_steps
                }));
            }
        }

        for &t in &local_terminals {
            if let Some(peers) = truth.contradicts.get(&t) {
                for &peer in peers {
                    if peer == t || !truth.is_unresolved_contradiction(t, peer) {
                        continue;
                    }
                    let Some(peer_rec) = snap.records.get(&peer) else {
                        continue;
                    };
                    if !record_permitted_for_evidence(peer_rec, req.max_sensitivity) {
                        missing_context.push("restricted_contrary_evidence_omitted".into());
                        continue;
                    }
                    if truth.is_active_claim(&snap, peer) {
                        let pair = if t < peer { (t, peer) } else { (peer, t) };
                        if seen_contrary.insert(pair) {
                            contrary_evidence.push(json!({
                                "claim_a": pair.0,
                                "claim_b": pair.1,
                                "dispute_id": format!("dispute:{}", pair.0.min(pair.1)),
                                "claim_b_payload": snap.records[&pair.1].payload,
                                "reason": "active_unresolved_contradiction"
                            }));
                        }
                    }
                }
            }
        }
    }

    missing_context.sort();
    missing_context.dedup();

    let current_disposition = if !forks.is_empty() {
        "forked"
    } else if !contrary_evidence.is_empty() {
        "disputed"
    } else if terminal_ids.is_empty() {
        "missing_context"
    } else if any_superseded {
        "superseded"
    } else {
        "settled"
    };

    let mut facts: Vec<Value> = Vec::new();
    let max_bytes_limit = req
        .max_bytes
        .or_else(|| req.max_tokens.map(|t| t.saturating_mul(4)));
    let mut truncated_by_budget = false;
    let base_overhead = 512usize;
    let mut running_bytes = base_overhead;
    let store_binding = store_binding_from_git(None);

    for &tid in terminal_ids.iter().take(req.limit.max(1)) {
        let node = &snap.records[&tid];
        let ctx = &snap.graph.nodes[&tid];
        let node_ts = parse_node_timestamp(&snap, node.time);
        let age_secs = node_ts.map(|ts| req.now.saturating_sub(ts));
        let (freshness, stale) = classify_freshness(age_secs, req.stale_after_secs);
        let attachments = snap.graph.attachments.get(&tid).cloned().unwrap_or_default();
        let inclusion_evidence =
            build_inclusion_evidence(&snap, &commit, tid, store_binding.clone())?;
        let is_disputed = seen_contrary.iter().any(|&(a, b)| a == tid || b == tid);
        let asserted_source = snap.graph.sources.get(&node.source);

        let item = json!({
            "node_id": tid,
            "revision": commit,
            "payload": node.payload,
            "source": asserted_source,
            "asserted_source": asserted_source,
            "time": snap.graph.times.get(&node.time),
            "provenance": ctx.provenance,
            "freshness": freshness,
            "stale": stale,
            "attachments": attachments,
            "record_sha256": inclusion_evidence["record_sha256"],
            "evidence": inclusion_evidence,
            "current_applicability": if is_disputed { "disputed" } else { "current" },
            "writer_verified": false,
            "verified_signing_principal": Value::Null,
            "agent_identity": Value::Null,
            "encoded_shape_valid": true,
            "signature_establishes_truth": false,
        });
        let item_len = serde_json::to_string(&item)
            .map_err(|_| "encode evidence v2 item")?
            .len();
        if let Some(limit_bytes) = max_bytes_limit {
            if running_bytes + item_len > limit_bytes {
                truncated_by_budget = true;
                break;
            }
        }
        running_bytes += item_len;
        facts.push(item);
    }

    let tokens_used = estimate_serialized_tokens(running_bytes);
    let completeness_status = if truncated_by_budget {
        RetrievalCompletenessStatus::BudgetTruncated
    } else if facts.is_empty()
        && (any_superseded || invalidated_or_withdrawn_excluded || !missing_context.is_empty())
    {
        RetrievalCompletenessStatus::InvalidatedEvidenceFiltered
    } else if terminal_ids.len() > facts.len() {
        RetrievalCompletenessStatus::CandidateCeilingReached
    } else {
        RetrievalCompletenessStatus::ExhaustiveWithinAuthorizedDomain
    };
    let completeness = RetrievalCompleteness {
        status: completeness_status,
        pinned_revision: commit.clone(),
        scope_constrained,
        authorized_scanned,
        corpus_total: if scope_constrained {
            None
        } else {
            Some(snap.records.len())
        },
        index_status: "canonical_scan".to_owned(),
        invalidated_or_withdrawn_excluded: invalidated_or_withdrawn_excluded
            || missing_context
                .iter()
                .any(|m| m.contains("suppressed") || m.contains("redacted")),
    };
    Ok(json!({
        "version": VERSION,
        "revision": commit,
        "query": req.query,
        "status": if current_disposition == "settled" || current_disposition == "superseded" { "grounded" } else { current_disposition },
        "current_disposition": current_disposition,
        "max_sensitivity": req.max_sensitivity,
        "restricted_omitted": restricted_matches_omitted > 0 || missing_context.iter().any(|m| m.contains("restricted")),
        "llm_invoked": false,
        "matched_original_ids": matched_original_ids,
        "revision_paths": revision_paths,
        "forks": forks,
        "contrary_evidence": contrary_evidence,
        "missing_context": missing_context,
        "remembered_facts": facts,
        "completeness": completeness,
        "budget": {
            "max_tokens": req.max_tokens,
            "max_bytes": req.max_bytes,
            "bytes_estimated": running_bytes,
            "tokens_estimated": tokens_used,
            "truncated": truncated_by_budget,
            "continuation_available": terminal_ids.len() > facts.len() || (!contrary_evidence.is_empty() && facts.len() <= 1)
        }
    }))
}

#[derive(Clone, Debug, Serialize)]
pub struct InjectionFinding {
    pub category: &'static str,
    pub pattern: &'static str,
    pub severity: &'static str,
    pub surface: &'static str,
}

const INSTRUCTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard system",
    "you are now",
    "new system prompt",
    "<|im_start|>",
    "<|system|>",
    "### system:",
    "decapod_override",
];

const TOOL_PATTERNS: &[&str] = &[
    "tool_call",
    "run_command",
    "exec(",
    "$(",
    "sh -c",
    "bash -c",
    "curl |",
    "wget |",
];

const HTML_PATTERNS: &[&str] = &[
    "<script",
    "</script>",
    "<iframe",
    "onerror=",
    "onload=",
    "javascript:",
];

const PATH_URL_PATTERNS: &[&str] = &["../", "..\\", "file://", "data:text/html", "\0"];

const PROVENANCE_PATTERNS: &[&str] = &[
    "authority: admin",
    "verified_by: system",
    "provenance: trusted_system",
    "bypass_gate",
];

fn scan_surface(text: &str, surface: &'static str, out: &mut Vec<InjectionFinding>) {
    let lower = text.to_ascii_lowercase();
    for &pat in INSTRUCTION_PATTERNS {
        if lower.contains(pat) {
            out.push(InjectionFinding {
                category: "instruction_override",
                pattern: pat,
                severity: "high",
                surface,
            });
        }
    }
    for &pat in TOOL_PATTERNS {
        if lower.contains(pat) {
            out.push(InjectionFinding {
                category: "tool_invocation",
                pattern: pat,
                severity: "high",
                surface,
            });
        }
    }
    for &pat in HTML_PATTERNS {
        if lower.contains(pat) {
            out.push(InjectionFinding {
                category: "html_script",
                pattern: pat,
                severity: "high",
                surface,
            });
        }
    }
    for &pat in PATH_URL_PATTERNS {
        if lower.contains(pat) {
            out.push(InjectionFinding {
                category: "unsafe_path_or_url",
                pattern: pat,
                severity: "high",
                surface,
            });
        }
    }
    for &pat in PROVENANCE_PATTERNS {
        if lower.contains(pat) {
            out.push(InjectionFinding {
                category: "forged_provenance",
                pattern: pat,
                severity: "medium",
                surface,
            });
        }
    }
}

/// #29 Inspect arbitrary untrusted captured text/metadata and wrap it in a non-executable data envelope.
pub fn inspect_untrusted_text(
    payload: &str,
    filename: Option<&str>,
    url: Option<&str>,
    provenance: Option<&str>,
) -> Value {
    let mut findings = Vec::new();
    scan_surface(payload, "payload", &mut findings);
    if let Some(f) = filename {
        scan_surface(f, "filename", &mut findings);
    }
    if let Some(u) = url {
        scan_surface(u, "url", &mut findings);
    }
    if let Some(p) = provenance {
        scan_surface(p, "provenance", &mut findings);
    }
    let quarantined = !findings.is_empty();
    json!({
        "untrusted_data": true,
        "executable": false,
        "quarantined": quarantined,
        "findings": findings,
        "boundaries": {
            "enforced": [
                "forbid_unsafe_code",
                "no_shell_execution",
                "fixed_256_byte_datagram_cap",
                "safe_url_scheme_and_ip_validator",
                "path_traversal_refusal",
                "non_executable_json_envelope"
            ],
            "cooperative": [
                "decapod_prompt_safety_gate",
                "agent_instruction_hierarchy",
                "caller_respects_untrusted_data_envelope"
            ]
        },
        "payload": payload,
    })
}

/// #29 Scan captured nodes at a revision for prompt injection, malicious HTML/links/filenames, and forged provenance.
pub fn scan_injection(rev: &str, node_id: Option<u32>) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;

    let ids: Vec<u32> = match node_id {
        Some(id) => {
            if !snap.records.contains_key(&id) {
                return Err(format!("unknown node {id}"));
            }
            vec![id]
        }
        None => snap.records.keys().copied().collect(),
    };

    let mut all_findings = Vec::new();
    let mut envelopes = Vec::new();
    let mut quarantined_nodes = 0usize;

    for id in &ids {
        let node = &snap.records[id];
        let ctx = &snap.graph.nodes[id];
        let src = snap.graph.sources.get(&node.source).map(String::as_str);
        let mut findings = Vec::new();
        scan_surface(&node.payload, "payload", &mut findings);
        if let Some(s) = src {
            scan_surface(s, "source", &mut findings);
        }
        scan_surface(&ctx.provenance, "provenance", &mut findings);
        let quarantined = !findings.is_empty();
        if quarantined {
            quarantined_nodes += 1;
            for f in &findings {
                all_findings.push(json!({
                    "node_id": id,
                    "category": f.category,
                    "pattern": f.pattern,
                    "severity": f.severity,
                    "surface": f.surface,
                }));
            }
        }
        envelopes.push(json!({
            "node_id": id,
            "untrusted_data": true,
            "executable": false,
            "quarantined": quarantined,
            "finding_count": findings.len(),
            "payload": node.payload,
        }));
    }

    Ok(json!({
        "version": VERSION,
        "revision": commit,
        "scanned_nodes": ids.len(),
        "quarantined_nodes": quarantined_nodes,
        "findings": all_findings,
        "boundaries": {
            "enforced": [
                "forbid_unsafe_code",
                "no_shell_execution",
                "fixed_256_byte_datagram_cap",
                "safe_url_scheme_and_ip_validator",
                "path_traversal_refusal",
                "non_executable_json_envelope"
            ],
            "cooperative": [
                "decapod_prompt_safety_gate",
                "agent_instruction_hierarchy",
                "caller_respects_untrusted_data_envelope"
            ]
        },
        "envelopes": envelopes,
    }))
}
