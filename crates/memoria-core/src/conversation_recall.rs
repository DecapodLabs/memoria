//! Symptom-to-conversation recall (#113).
//!
//! Finds the originating conversation and supporting turns from a natural-language
//! description of a symptom — without requiring thread title, client name, date,
//! exact error string, or repository name — offline with zero mandatory cloud
//! services or embeddings.
//!
//! Guarantees:
//! - Filters revoked, redacted, dismissed, expired-retention, and over-sensitivity
//!   records BEFORE ranking, scoring, counting, or grouping (zero leaks via snippets,
//!   counts, caches, or metadata).
//! - Distinguishes permitted-but-unavailable sources (`permitted_unavailable`) from
//!   revoked sources (completely excluded as if absent). Never fabricates a link.
//! - Groups overlapping hits by canonical source conversation (`client::conv[::branch]`)
//!   so repeated summaries never crowd out distinct threads.
//! - Prefers diagnostic exchanges (`verified_resolution`, `correction`, diagnostic
//!   `original_statement`) over incidental mentions or discarded theories (`hypothesis`
//!   or superseded claims).
//! - Distinguishes `"where did we discuss this?"` (`find_discussion`) from
//!   `"what is the current fix?"` (`current_fix`), preserving historical context and
//!   labeling later corrections.
//! - Abstains on insufficient evidence; surfaces distinguishable candidates and one
//!   clarifying question when genuinely ambiguous.
//! - Treats all returned excerpts and payloads as `untrusted_data: true`, `executable: false`.
//! - Works offline across active and archived tiers (both Git-native snapshots and
//!   50K+ `ScaleStore` immutable `.mba` archives).

use crate::{
    archive::memoria_derived_dir,
    bitemporal::GuidanceStatus,
    edges::EdgeKind,
    provenance::{
        load_all_auxiliary, provenance_from_aux, CaptureMode, ConversationProvenance,
        EpistemicRole, SourceAccessState, TurnSpan,
    },
    retrieval::{packed_trigram_cosine, packed_trigrams, stem_token, tokenize},
    scale_store::{IoStats, ScaleStore},
    store::{revision, Attention, Snapshot},
    Field, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set, HashMap};
use std::fs;

type Result<T> = std::result::Result<T, String>;

pub const CONVERSATION_RECALL_SCHEMA_VERSION: &str = "memoria.conversation_recall.v1";
pub const DEFAULT_MIN_SCORE: f64 = 0.20;
pub const AMBIGUITY_RATIO_THRESHOLD: f64 = 0.90;

/// Query intent: locating the originating discussion vs retrieving the current fix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryIntent {
    #[default]
    Auto,
    FindDiscussion,
    CurrentFix,
}

impl QueryIntent {
    pub fn resolve(self, query: &str) -> Self {
        match self {
            Self::FindDiscussion | Self::CurrentFix => self,
            Self::Auto => {
                let q = query.to_ascii_lowercase();
                let fix_cues = [
                    "current fix",
                    "what is the fix",
                    "what's the fix",
                    "how do we fix",
                    "how did we fix",
                    "current resolution",
                    "what is the resolution",
                    "latest fix",
                    "final fix",
                    "what should we do",
                    "workaround",
                ];
                let discussion_cues = [
                    "where did we",
                    "which conversation",
                    "which thread",
                    "which chat",
                    "when did we discuss",
                    "where we discussed",
                    "where we figured out",
                    "find the conversation",
                    "find the thread",
                ];
                if fix_cues.iter().any(|c| q.contains(c))
                    && !discussion_cues.iter().any(|c| q.contains(c))
                {
                    Self::CurrentFix
                } else {
                    Self::FindDiscussion
                }
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::FindDiscussion => "find_discussion",
            Self::CurrentFix => "current_fix",
        }
    }
}

/// Request for `conversation_recall` / `memoria conversation-recall`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationRecallRequest {
    pub revision: String,
    pub query: String,
    #[serde(default)]
    pub intent: QueryIntent,
    /// Optional clues (never required).
    #[serde(default)]
    pub client_kind: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub time_from: Option<i64>,
    #[serde(default)]
    pub time_to: Option<i64>,
    /// Maximum permitted sensitivity level (0=PublicSafe, 1=Internal, 2=Confidential, 3=Restricted).
    #[serde(default = "default_max_sensitivity")]
    pub max_sensitivity: u8,
    /// Optional current Unix timestamp for retention deadline checks.
    #[serde(default)]
    pub now: Option<i64>,
    #[serde(default = "default_max_conversations")]
    pub max_conversations: usize,
    #[serde(default = "default_max_notes")]
    pub max_notes: usize,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub min_score: Option<f64>,
    #[serde(default = "default_true")]
    pub include_archived: bool,
}

fn default_max_sensitivity() -> u8 {
    1
}
fn default_max_conversations() -> usize {
    5
}
fn default_max_notes() -> usize {
    10
}
fn default_true() -> bool {
    true
}

/// Domain-neutral engineering symptom concept groups for offline query expansion (#113).
/// Maps everyday user symptom phrasing to technical diagnostic vocabulary without cloud/embeddings.
const SYMPTOM_CONCEPT_GROUPS: &[&[&str]] = &[
    // Duplicate / double operations & idempotency / retries
    &[
        "two", "doubl", "duplic", "twice", "repeat", "idempoten", "retri", "retry", "replay",
    ],
    // Billing / charges / payments
    &[
        "charg", "bill", "payment", "invoic", "debit", "refund", "checkout", "custom",
    ],
    // Timeouts / expired windows / stalls
    &[
        "timeout", "time", "expir", "window", "ttl", "stall", "hang", "slow", "latenc",
    ],
    // Crashes / OOM / memory leaks
    &[
        "crash", "oom", "memor", "leak", "kill", "heap", "alloc", "bloated",
    ],
    // Auth / tokens / 401 / 403 / sessions
    &[
        "auth", "login", "token", "session", "401", "403", "credenti", "jwt", "unauthor",
    ],
    // Deadlocks / locks / contention / freezes
    &[
        "deadlock", "lock", "mutex", "freez", "content", "block", "starv", "concurr",
    ],
    // Connection pools / sockets / exhaustion
    &[
        "pool", "exhaust", "connect", "socket", "fd", "descript", "refus", "satur",
    ],
    // Caching / stale data / drift / mismatch
    &[
        "cach", "stale", "drift", "mismatch", "inconsist", "invalid", "corrupt",
    ],
    // Webhooks / queues / callbacks / workers
    &[
        "webhook", "queue", "worker", "callback", "consum", "backpressur", "lag",
    ],
    // Migrations / schemas / rollbacks / deploys
    &[
        "migrat", "schema", "rollback", "deploy", "releas", "upgrad", "revert",
    ],
    // TLS / certificates / handshakes
    &[
        "tls", "ssl", "cert", "certific", "handshak", "expir", "x509",
    ],
    // Disk / storage / WAL / compaction
    &[
        "disk", "storag", "wal", "compact", "sqlite", "space", "full", "iops",
    ],
    // Rate limits / throttling / 429
    &[
        "429", "throttl", "rate", "quota", "burst", "backof", "limit",
    ],
];

fn is_query_stopword(w: &str) -> bool {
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
            | "after"
            | "before"
            | "about"
            | "into"
            | "out"
            | "saw"
            | "see"
            | "got"
            | "get"
            | "figur"
            | "discuss"
            | "talk"
            | "convers"
            | "thread"
            | "chat"
            | "fix"
            | "current"
            | "latest"
            | "resolv"
            | "resolut"
    )
}

/// Expand a query into `(exact_stems, expanded_stems)` for offline symptom matching.
pub(crate) fn expand_symptom_query(query: &str) -> (Vec<String>, Vec<(String, f64)>) {
    let raw_tokens = tokenize(query);
    let mut exact = Vec::new();
    let mut seen_exact = Set::new();
    for tok in raw_tokens {
        let stem = stem_token(&tok);
        if stem.len() >= 2 && !is_query_stopword(&stem) && seen_exact.insert(stem.clone()) {
            exact.push(stem);
        }
    }
    let mut expanded: Map<String, f64> = Map::new();
    for s in &exact {
        expanded.insert(s.clone(), 1.0);
        for group in SYMPTOM_CONCEPT_GROUPS {
            if group.iter().any(|&g| g == s || s.starts_with(g) || g.starts_with(s.as_str())) {
                for &member in *group {
                    expanded
                        .entry(member.to_string())
                        .and_modify(|w| {
                            if *w < 0.72 {
                                *w = 0.72;
                            }
                        })
                        .or_insert(0.72);
                }
            }
        }
    }
    (exact, expanded.into_iter().collect())
}

fn stem_bag(text: &str) -> HashMap<String, u32> {
    let mut bag: HashMap<String, u32> = HashMap::new();
    for tok in tokenize(text) {
        let stem = stem_token(&tok);
        if stem.len() >= 2 && !is_query_stopword(&stem) {
            *bag.entry(stem).or_insert(0) += 1;
        }
    }
    bag
}

fn parse_unix_time(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Ok(v) = t.parse::<i64>() {
        return Some(v);
    }
    // Parse YYYY-MM-DD prefix to approximate epoch seconds for range filtering.
    let bytes = t.as_bytes();
    if bytes.len() >= 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let y: i64 = t[0..4].parse().ok()?;
        let m: i64 = t[5..7].parse().ok()?;
        let d: i64 = t[8..10].parse().ok()?;
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        // Civil-from-days inverse (Howard Hinnant).
        let y_adj = y - i64::from(m <= 2);
        let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
        let yoe = (y_adj - era * 400) as u64;
        let doy = (153 * ((m + if m > 2 { -3 } else { 9 }) as u64) + 2) / 5 + (d as u64) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + (doe as i64) - 719_468;
        return Some(days * 86_400);
    }
    None
}

/// Detect archived node IDs from `<git-common-dir>/memoria/state.json` (best-effort, offline).
fn load_archived_node_ids() -> Set<u32> {
    let mut archived = Set::new();
    let Ok(dir) = memoria_derived_dir() else {
        return archived;
    };
    let state_path = dir.join("state.json");
    if let Ok(raw) = fs::read(&state_path) {
        if let Ok(val) = serde_json::from_slice::<Value>(&raw) {
            if let Some(obj) = val["archived_versions"].as_object() {
                for (k, v) in obj {
                    if let Ok(id) = k.parse::<u32>() {
                        if v.as_array().is_some_and(|a| !a.is_empty()) {
                            archived.insert(id);
                        }
                    }
                }
            }
        }
    }
    archived
}

/// Locator status distinguishing verified available, permitted-but-unavailable, and reference-only.
/// Revoked sources never reach this function because they are filtered before ranking.
fn classify_locator_status(prov: &ConversationProvenance) -> &'static str {
    match prov.access_state {
        SourceAccessState::Unavailable => "permitted_unavailable",
        SourceAccessState::Available => {
            if prov.source_url.is_some() {
                "verified_available"
            } else if prov.capture_mode == CaptureMode::ReferenceOnly {
                "reference_only_no_locator"
            } else {
                "offline_local_only"
            }
        }
        SourceAccessState::Revoked => "revoked_filtered",
    }
}

/// Diagnostic quality multiplier based on epistemic role, supersession state, and query intent.
fn diagnostic_role_multiplier(
    role: Option<EpistemicRole>,
    is_superseded: bool,
    intent: QueryIntent,
) -> f64 {
    match (role, is_superseded, intent) {
        (Some(EpistemicRole::VerifiedResolution), false, QueryIntent::CurrentFix) => 1.48,
        (Some(EpistemicRole::VerifiedResolution), false, _) => 1.38,
        (Some(EpistemicRole::VerifiedResolution), true, QueryIntent::CurrentFix) => 0.72,
        (Some(EpistemicRole::VerifiedResolution), true, _) => 1.10,
        (Some(EpistemicRole::Correction), false, QueryIntent::CurrentFix) => 1.38,
        (Some(EpistemicRole::Correction), false, _) => 1.24,
        (Some(EpistemicRole::Correction), true, QueryIntent::CurrentFix) => 0.65,
        (Some(EpistemicRole::Correction), true, _) => 1.00,
        (Some(EpistemicRole::OriginalStatement), false, _) => 1.15,
        (Some(EpistemicRole::OriginalStatement), true, QueryIntent::CurrentFix) => 0.65,
        (Some(EpistemicRole::OriginalStatement), true, _) => 1.05,
        (Some(EpistemicRole::Hypothesis), false, _) => 0.72,
        (Some(EpistemicRole::Hypothesis), true, _) => 0.38, // discarded theory strongly demoted
        (None, false, _) => 0.75,
        (None, true, _) => 0.40,
    }
}

/// Candidate record prepared AFTER strict access/sensitivity/revocation filtering.
#[derive(Clone, Debug)]
struct PermittedNote {
    node_id: u32,
    payload: String,
    long_body: Option<String>,
    prov: Option<ConversationProvenance>,
    labels: Vec<String>,
    time_str: Option<String>,
    storage_tier: &'static str,
    is_superseded: bool,
    superseded_by: Vec<u32>,
    body_stems: HashMap<String, u32>,
    title_stems: HashMap<String, u32>,
    body_len: usize,
}

#[derive(Clone, Debug)]
struct ScoredNote {
    node_id: u32,
    score: f64,
    matched_terms: Vec<String>,
    thread_key: String,
    storage_tier: &'static str,
}

/// Score a permitted corpus and produce grouped conversation + note recall output.
fn score_and_group(
    notes: &[PermittedNote],
    commit: &str,
    query: &str,
    intent: QueryIntent,
    client_clue: Option<&str>,
    project_clue: Option<&str>,
    label_clues: &[String],
    max_conversations: usize,
    max_notes: usize,
    max_bytes: Option<usize>,
    max_tokens: Option<usize>,
    min_score: f64,
) -> Result<Value> {
    let (exact_stems, expanded_stems) = expand_symptom_query(query);
    if exact_stems.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "schema_version": CONVERSATION_RECALL_SCHEMA_VERSION,
            "revision": commit,
            "query": query,
            "intent": intent.as_str(),
            "status": "abstained",
            "abstention_reason": "empty_or_stopword_only_query",
            "fabricated_links": false,
            "llm_invoked": false,
            "conversations": [],
            "notes": [],
            "clarifying_question": "Please describe the symptom, component, or behavior you want to recall."
        }));
    }

    // Build IDF strictly over PERMITTED notes (zero leakage from filtered/revoked records!).
    let n_docs = notes.len().max(1) as f64;
    let avg_dl = (notes.iter().map(|n| n.body_len).sum::<usize>() as f64 / n_docs).max(1.0);
    let mut df: HashMap<&str, usize> = HashMap::new();
    for note in notes {
        for (term, _) in &expanded_stems {
            if note.body_stems.contains_key(term.as_str())
                || note.title_stems.contains_key(term.as_str())
            {
                *df.entry(term.as_str()).or_insert(0) += 1;
            }
        }
    }

    let (q_tri, q_tri_norm) = packed_trigrams(query);
    let mut tri_scratch: HashMap<u32, u32> = HashMap::new();
    let k1 = 1.2_f64;
    let b = 0.75_f64;

    let note_by_id: HashMap<u32, &PermittedNote> = notes.iter().map(|n| (n.node_id, n)).collect();

    let mut scored_notes: Vec<ScoredNote> = Vec::new();
    for note in notes {
        let dl = note.body_len.max(1) as f64;
        let mut bm25 = 0.0_f64;
        let mut matched_exact = 0usize;
        let mut matched_expanded = 0usize;
        let mut matched_terms = Vec::new();
        let mut body_term_hits = 0usize;

        for (term, weight) in &expanded_stems {
            let body_tf = note.body_stems.get(term.as_str()).copied().unwrap_or(0) as f64;
            // Title matches get a reduced 0.25x weight so misleading titles never hijack diagnostic content.
            let title_tf = note.title_stems.get(term.as_str()).copied().unwrap_or(0) as f64 * 0.25;
            let tf = body_tf + title_tf;
            if tf > 0.0 {
                let d = *df.get(term.as_str()).unwrap_or(&0) as f64;
                let idf = ((n_docs - d + 0.5) / (d + 0.5) + 1.0).ln().max(0.15);
                let num = tf * (k1 + 1.0);
                let den = tf + k1 * (1.0 - b + b * (dl / avg_dl));
                bm25 += weight * idf * (num / den);
                matched_expanded += 1;
                if body_tf > 0.0 {
                    body_term_hits += 1;
                }
                if *weight >= 0.99 {
                    matched_exact += 1;
                }
                matched_terms.push(term.clone());
            }
        }

        if matched_expanded == 0 {
            continue;
        }

        // Normalize BM25 to [0, 1) and blend with exact/concept coverage + trigram cosine.
        let bm25_norm = bm25 / (bm25 + 2.2);
        let exact_cov = matched_exact as f64 / exact_stems.len().max(1) as f64;
        let concept_cov = (matched_expanded as f64 / (exact_stems.len().max(1) as f64 * 1.6)).min(1.0);

        let mut parts: Vec<&str> = vec![note.payload.as_str()];
        if let Some(ref lb) = note.long_body {
            parts.push(lb.as_str());
        }
        if let Some(ref prov) = note.prov {
            for ex in &prov.excerpts {
                parts.push(ex.text.as_str());
            }
        }
        let tri_sim = packed_trigram_cosine(&q_tri, q_tri_norm, &parts, &mut tri_scratch);

        // Penalize notes that ONLY matched on a misleading title with zero body/excerpt match.
        let title_only_penalty = if body_term_hits == 0 { 0.35 } else { 1.0 };

        let mut score =
            (0.52 * bm25_norm + 0.24 * concept_cov + 0.14 * exact_cov + 0.10 * tri_sim)
                * title_only_penalty;

        // Diagnostic role weighting.
        let role = note.prov.as_ref().map(|p| p.epistemic_role);
        score *= diagnostic_role_multiplier(role, note.is_superseded, intent);

        // Optional clue boosts (never required!).
        if let Some(c_clue) = client_clue {
            if note
                .prov
                .as_ref()
                .is_some_and(|p| p.client_kind.eq_ignore_ascii_case(c_clue))
            {
                score *= 1.15;
            }
        }
        if let Some(p_clue) = project_clue {
            if note
                .prov
                .as_ref()
                .and_then(|p| p.project.as_deref())
                .is_some_and(|p| p.eq_ignore_ascii_case(p_clue))
            {
                score *= 1.20;
            }
        }
        if !label_clues.is_empty() {
            let hit = label_clues.iter().any(|lc| {
                note.labels
                    .iter()
                    .any(|nl| nl.eq_ignore_ascii_case(lc.trim()))
            });
            if hit {
                score *= 1.10;
            }
        }

        // Small boost for having verified offline excerpt evidence vs bare unlinked note.
        if let Some(ref prov) = note.prov {
            if !prov.excerpts.is_empty() {
                score *= 1.05;
            }
        }

        if score < min_score * 0.5 {
            continue;
        }

        let thread_key = note
            .prov
            .as_ref()
            .map(ConversationProvenance::canonical_thread_key)
            .unwrap_or_else(|| format!("note::{}", note.node_id));

        scored_notes.push(ScoredNote {
            node_id: note.node_id,
            score,
            matched_terms,
            thread_key,
            storage_tier: note.storage_tier,
        });
    }

    scored_notes.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    // Group overlapping hits by canonical conversation key so repeated summaries NEVER crowd out distinct threads!
    let mut groups: Map<String, Vec<ScoredNote>> = Map::new();
    for sn in &scored_notes {
        groups.entry(sn.thread_key.clone()).or_default().push(sn.clone());
    }

    struct RankedConversation {
        thread_key: String,
        score: f64,
        best_note_id: u32,
        members: Vec<ScoredNote>,
    }

    let mut ranked_convs: Vec<RankedConversation> = Vec::new();
    for (thread_key, mut members) in groups {
        members.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        let best = &members[0];

        // Count distinct non-overlapping turn spans in this conversation (bounded small corroboration;
        // repeated summaries of the same span contribute 0.0!).
        let mut distinct_spans: Vec<&TurnSpan> = Vec::new();
        for m in &members {
            if let Some(span) = note_by_id[&m.node_id]
                .prov
                .as_ref()
                .and_then(|p| p.turn_span.as_ref())
            {
                if !distinct_spans.iter().any(|s| s.overlaps(span)) {
                    distinct_spans.push(span);
                }
            }
        }
        let span_bonus = ((distinct_spans.len().saturating_sub(1)) as f64 * 0.03).min(0.06);
        let conv_score = best.score + span_bonus;
        if conv_score >= min_score {
            ranked_convs.push(RankedConversation {
                thread_key,
                score: conv_score,
                best_note_id: best.node_id,
                members,
            });
        }
    }

    ranked_convs.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.thread_key.cmp(&b.thread_key))
    });

    // Abstain on insufficient evidence.
    if ranked_convs.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "schema_version": CONVERSATION_RECALL_SCHEMA_VERSION,
            "revision": commit,
            "query": query,
            "intent": intent.as_str(),
            "status": "abstained",
            "abstention_reason": "insufficient_evidence",
            "fabricated_links": false,
            "llm_invoked": false,
            "conversations": [],
            "notes": [],
            "clarifying_question": "No saved conversation has sufficient evidence for that symptom. Can you share an additional symptom keyword, component name, or timeframe?"
        }));
    }

    // Ambiguity detection: top 2 distinct conversations within AMBIGUITY_RATIO_THRESHOLD.
    let is_ambiguous = ranked_convs.len() >= 2
        && ranked_convs[1].score >= ranked_convs[0].score * AMBIGUITY_RATIO_THRESHOLD;
    let clarifying_question = if is_ambiguous {
        let p0 = note_by_id[&ranked_convs[0].best_note_id]
            .prov
            .as_ref()
            .and_then(|p| p.project.as_deref().or(p.title.as_deref()))
            .unwrap_or(&ranked_convs[0].thread_key);
        let p1 = note_by_id[&ranked_convs[1].best_note_id]
            .prov
            .as_ref()
            .and_then(|p| p.project.as_deref().or(p.title.as_deref()))
            .unwrap_or(&ranked_convs[1].thread_key);
        Some(format!(
            "Multiple conversations match closely ({p0} vs {p1}). Which project, client, or timeframe did you mean?"
        ))
    } else {
        None
    };

    // Context budget enforcement.
    let max_bytes_limit = max_bytes.or_else(|| max_tokens.map(|t| t.saturating_mul(4)));
    let mut running_bytes = 512usize;
    let mut truncated_by_budget = false;

    let mut conv_results: Vec<Value> = Vec::new();
    for rc in ranked_convs.iter().take(max_conversations.max(1)) {
        let primary_note = note_by_id[&rc.best_note_id];
        let prov = primary_note.prov.as_ref();

        // Collect later corrections (following `superseded_by` links to permitted notes only!).
        let mut later_corrections: Vec<Value> = Vec::new();
        let mut visited_corr: Set<u32> = Set::new();
        let mut stack: Vec<u32> = primary_note.superseded_by.clone();
        while let Some(cid) = stack.pop() {
            if !visited_corr.insert(cid) {
                continue;
            }
            if let Some(cnote) = note_by_id.get(&cid) {
                let cprov = cnote.prov.as_ref();
                later_corrections.push(json!({
                    "node_id": cnote.node_id,
                    "conversation_id": cprov.map(|p| p.conversation_id.as_str()),
                    "client_kind": cprov.map(|p| p.client_kind.as_str()),
                    "epistemic_role": cprov.map(|p| p.epistemic_role),
                    "source_revision": cprov.map(|p| p.source_revision.as_str()),
                    "payload": cnote.payload,
                    "untrusted_data": true,
                    "executable": false,
                }));
                for &nxt in &cnote.superseded_by {
                    stack.push(nxt);
                }
            }
        }

        // Also include any higher-authority correction/resolution within the same conversation group.
        for m in &rc.members {
            if m.node_id == primary_note.node_id || visited_corr.contains(&m.node_id) {
                continue;
            }
            let mn = note_by_id[&m.node_id];
            if let Some(mp) = mn.prov.as_ref() {
                if matches!(
                    mp.epistemic_role,
                    EpistemicRole::Correction | EpistemicRole::VerifiedResolution
                ) && prov.is_some_and(|pp| pp.epistemic_role != EpistemicRole::VerifiedResolution)
                {
                    visited_corr.insert(m.node_id);
                    later_corrections.push(json!({
                        "node_id": mn.node_id,
                        "conversation_id": mp.conversation_id,
                        "client_kind": mp.client_kind,
                        "epistemic_role": mp.epistemic_role,
                        "source_revision": mp.source_revision,
                        "payload": mn.payload,
                        "untrusted_data": true,
                        "executable": false,
                    }));
                }
            }
        }

        // Deduplicated supporting turn spans & authorized offline excerpts.
        let mut supporting_spans: Vec<Value> = Vec::new();
        let mut seen_spans: Vec<TurnSpan> = Vec::new();
        let mut excerpts_out: Vec<Value> = Vec::new();
        let mut seen_turns: Set<u32> = Set::new();
        let mut supporting_note_ids: Vec<u32> = Vec::new();

        for m in rc.members.iter().take(3) {
            supporting_note_ids.push(m.node_id);
            let mn = note_by_id[&m.node_id];
            if let Some(mp) = mn.prov.as_ref() {
                if let Some(ref sp) = mp.turn_span {
                    if !seen_spans.iter().any(|s| s == sp) {
                        seen_spans.push(sp.clone());
                        supporting_spans.push(serde_json::to_value(sp).unwrap_or(Value::Null));
                    }
                }
                for ex in &mp.excerpts {
                    if seen_turns.insert(ex.turn_index) {
                        excerpts_out.push(json!({
                            "turn_index": ex.turn_index,
                            "turn_id": ex.turn_id,
                            "speaker": ex.speaker,
                            "text": ex.text,
                            "timestamp": ex.timestamp,
                            "edit_revision": ex.edit_revision,
                            "branch_id": ex.branch_id,
                            "untrusted_data": true,
                            "executable": false,
                            "quarantined": mp.quarantined,
                        }));
                    }
                }
            }
        }

        let locator_status = prov
            .map(classify_locator_status)
            .unwrap_or("unlinked_note");
        let source_url = prov.and_then(|p| {
            if p.access_state == SourceAccessState::Available {
                p.source_url.as_deref()
            } else {
                None
            }
        });

        let explanation = match intent {
            QueryIntent::CurrentFix => {
                if !later_corrections.is_empty() {
                    format!(
                        "Resolved via later correction/resolution linked from {} ({} supporting note(s)).",
                        rc.thread_key,
                        rc.members.len()
                    )
                } else {
                    format!(
                        "Active {} from {} matching symptom terms [{}].",
                        prov.map(|p| p.epistemic_role.as_str()).unwrap_or("note"),
                        rc.thread_key,
                        rc.members[0].matched_terms.join(", ")
                    )
                }
            }
            _ => format!(
                "Diagnostic {} in {} matching symptom terms [{}]{}.",
                prov.map(|p| p.epistemic_role.as_str()).unwrap_or("note"),
                rc.thread_key,
                rc.members[0].matched_terms.join(", "),
                if later_corrections.is_empty() {
                    ""
                } else {
                    " (later correction recorded)"
                }
            ),
        };

        let item = json!({
            "canonical_thread_key": rc.thread_key,
            "conversation_id": prov.map(|p| p.conversation_id.as_str()),
            "client_kind": prov.map(|p| p.client_kind.as_str()),
            "client_ref": prov.and_then(|p| p.client_ref.as_deref()),
            "title": prov.and_then(|p| p.title.as_deref()),
            "branch_id": prov.and_then(|p| p.branch_id.as_deref()),
            "project": prov.and_then(|p| p.project.as_deref()),
            "source_revision": prov.map(|p| p.source_revision.as_str()),
            "available_time": prov.and_then(|p| p.available_time.as_deref()).or(primary_note.time_str.as_deref()),
            "epistemic_role": prov.map(|p| p.epistemic_role),
            "capture_mode": prov.map(|p| p.capture_mode),
            "locator_status": locator_status,
            "source_url": source_url,
            "storage_tier": primary_note.storage_tier,
            "score": (rc.score * 10_000.0).round() / 10_000.0,
            "primary_node_id": primary_note.node_id,
            "primary_payload": primary_note.payload,
            "explanation": explanation,
            "supporting_note_ids": supporting_note_ids,
            "supporting_spans": supporting_spans,
            "excerpts": excerpts_out,
            "later_corrections": later_corrections,
            "has_later_corrections": !later_corrections.is_empty(),
            "context_completeness": prov.map(|p| p.context_completeness),
            "missing_fields": prov.map(|p| &p.missing_fields),
            "untrusted_data": true,
            "executable": false,
            "quarantined": prov.is_some_and(|p| p.quarantined),
        });

        let item_len = serde_json::to_string(&item)
            .map_err(|_| "encode conversation recall item")?
            .len();
        if let Some(limit_bytes) = max_bytes_limit {
            if running_bytes + item_len > limit_bytes && !conv_results.is_empty() {
                truncated_by_budget = true;
                break;
            }
        }
        running_bytes += item_len;
        conv_results.push(item);
    }

    // Also return ranked individual notes (deduplicated, filtered, bounded).
    let mut note_results: Vec<Value> = Vec::new();
    for sn in scored_notes.iter().filter(|s| s.score >= min_score).take(max_notes.max(1)) {
        let note = note_by_id[&sn.node_id];
        let prov = note.prov.as_ref();
        note_results.push(json!({
            "node_id": note.node_id,
            "score": (sn.score * 10_000.0).round() / 10_000.0,
            "canonical_thread_key": sn.thread_key,
            "conversation_id": prov.map(|p| p.conversation_id.as_str()),
            "client_kind": prov.map(|p| p.client_kind.as_str()),
            "epistemic_role": prov.map(|p| p.epistemic_role),
            "turn_span": prov.and_then(|p| p.turn_span.as_ref()),
            "source_revision": prov.map(|p| p.source_revision.as_str()),
            "storage_tier": sn.storage_tier,
            "payload": note.payload,
            "untrusted_data": true,
            "executable": false,
            "quarantined": prov.is_some_and(|p| p.quarantined),
        }));
    }

    let status = if is_ambiguous { "ambiguous" } else { "grounded" };
    Ok(json!({
        "version": VERSION,
        "schema_version": CONVERSATION_RECALL_SCHEMA_VERSION,
        "revision": commit,
        "query": query,
        "intent": intent.as_str(),
        "status": status,
        "fabricated_links": false,
        "llm_invoked": false,
        "conversation_count": conv_results.len(),
        "note_count": note_results.len(),
        "conversations": conv_results,
        "notes": note_results,
        "clarifying_question": clarifying_question,
        "budget": {
            "max_tokens": max_tokens,
            "max_bytes": max_bytes,
            "bytes_estimated": running_bytes,
            "tokens_estimated": running_bytes.div_ceil(4),
            "truncated": truncated_by_budget,
        }
    }))
}

/// Symptom-to-conversation recall over a Git-native Memoria repository revision (#113).
pub fn conversation_recall(req: &ConversationRecallRequest) -> Result<Value> {
    if req.query.trim().is_empty() {
        return Err("query must not be empty".into());
    }
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let aux_map = load_all_auxiliary(&commit)?;
    let archived_ids = load_archived_node_ids();
    let intent = req.intent.resolve(&req.query);
    let min_score = req.min_score.unwrap_or(DEFAULT_MIN_SCORE);

    // Precompute supersession map over the graph (links are later filtered to permitted nodes only).
    let mut superseded_by: Map<u32, Vec<u32>> = Map::new();
    for (&nid, ctx) in &snap.graph.nodes {
        for edge in &ctx.edges {
            if EdgeKind::classify(&edge.kind).is_supersession() {
                superseded_by.entry(edge.target).or_default().push(nid);
            }
        }
    }
    for (&nid, aux) in &aux_map {
        if let Some(prov) = provenance_from_aux(aux) {
            if let Some(target) = prov.supersedes_note_id {
                let entry = superseded_by.entry(target).or_default();
                if !entry.contains(&nid) {
                    entry.push(nid);
                }
            }
        }
    }

    // STRICT PRE-RANKING FILTERING:
    // Revoked, redacted, dismissed, expired-retention, and over-sensitivity records are
    // dropped BEFORE IDF, scoring, counting, or grouping. Zero leaks!
    let mut permitted: Vec<PermittedNote> = Vec::new();
    for (&id, rec) in &snap.records {
        // 1. Redacted or dismissed
        if rec.payload == "[REDACTED]" {
            continue;
        }
        if snap.graph.attention.get(&id) == Some(&Attention::Dismissed) {
            continue;
        }
        // 2. Sensitivity check
        let sens = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(0);
        if sens > req.max_sensitivity {
            continue;
        }
        // 3. Retention deadline check (from #110 bitemporal metadata)
        if let Some(bt) = snap.graph.bitemporal.get(&id) {
            if let (Some(ret_until), Some(now)) = (bt.retention_until, req.now) {
                if ret_until < now {
                    continue;
                }
            }
            if matches!(bt.status, GuidanceStatus::Withdrawn { .. }) {
                continue;
            }
        }
        // 4. Archive tier filter
        let is_archived = archived_ids.contains(&id);
        if is_archived && !req.include_archived {
            continue;
        }

        let aux = aux_map.get(&id);
        let prov = aux.and_then(provenance_from_aux);

        // 5. Revoked source conversation MUST be excluded before ranking!
        if prov
            .as_ref()
            .is_some_and(|p| p.access_state == SourceAccessState::Revoked)
        {
            continue;
        }

        // 6. Optional time range filter (when caller provides explicit time_from / time_to clues)
        let time_str = prov
            .as_ref()
            .and_then(|p| p.available_time.clone())
            .or_else(|| snap.graph.times.get(&rec.time).cloned());
        if req.time_from.is_some() || req.time_to.is_some() {
            if let Some(ts) = time_str.as_deref().and_then(parse_unix_time) {
                if req.time_from.is_some_and(|from| ts < from) {
                    continue;
                }
                if req.time_to.is_some_and(|to| ts > to) {
                    continue;
                }
            }
        }

        let is_superseded = superseded_by.contains_key(&id)
            || rec.metadata.get(Field::MaintenanceState)
                == Some(MaintenanceState::Superseded.into())
            || snap
                .graph
                .bitemporal
                .get(&id)
                .is_some_and(|bt| matches!(bt.status, GuidanceStatus::Superseded { .. }));

        let labels: Vec<String> = snap
            .graph
            .nodes
            .get(&id)
            .map(|ctx| {
                ctx.labels
                    .iter()
                    .filter_map(|lid| snap.graph.labels.get(lid).cloned())
                    .collect()
            })
            .unwrap_or_default();

        let long_body = aux.and_then(|a| a.long_body.clone());

        // Build body stem bag (payload + long_body + excerpts + labels + project) separately from title.
        let mut body_text = rec.payload.clone();
        if let Some(ref lb) = long_body {
            body_text.push(' ');
            body_text.push_str(lb);
        }
        if let Some(ref p) = prov {
            for ex in &p.excerpts {
                body_text.push(' ');
                body_text.push_str(&ex.text);
            }
            if let Some(ref proj) = p.project {
                body_text.push(' ');
                body_text.push_str(proj);
            }
        }
        for lbl in &labels {
            body_text.push(' ');
            body_text.push_str(lbl);
        }
        let body_stems = stem_bag(&body_text);
        let body_len = body_stems.values().sum::<u32>() as usize;
        let title_stems = prov
            .as_ref()
            .and_then(|p| p.title.as_deref())
            .map(stem_bag)
            .unwrap_or_default();

        permitted.push(PermittedNote {
            node_id: id,
            payload: rec.payload.clone(),
            long_body,
            prov,
            labels,
            time_str,
            storage_tier: if is_archived { "archived" } else { "active" },
            is_superseded,
            superseded_by: superseded_by.get(&id).cloned().unwrap_or_default(),
            body_stems,
            title_stems,
            body_len,
        });
    }

    score_and_group(
        &permitted,
        &commit,
        &req.query,
        intent,
        req.client_kind.as_deref(),
        req.project.as_deref(),
        &req.labels,
        req.max_conversations,
        req.max_notes,
        req.max_bytes,
        req.max_tokens,
        min_score,
    )
}

/// 50K+ scale symptom-to-conversation recall over `ScaleStore` (active segment + sealed `.mba`
/// immutable block archives) + sidecar `ConversationProvenance` map (#113, #114).
///
/// Uses `ScaleStore`'s paged hash-sharded term routing (`routing/terms/<00..ff>.rtg`) and
/// per-archive ledgers (`archives/<00..ff>/<id:08>.led`) to selectively fetch only matching
/// blocks across 50,000+ records without full scans, then applies the exact same pre-ranking
/// access/revocation filter, conversation grouping, diagnostic weighting, and abstention rules.
pub fn conversation_recall_scale(
    store: &ScaleStore,
    provenance_map: &Map<u32, ConversationProvenance>,
    superseded_by: &Map<u32, Vec<u32>>,
    sensitivity_map: &Map<u32, u8>,
    query: &str,
    intent: QueryIntent,
    project_clue: Option<&str>,
    max_sensitivity: u8,
    max_conversations: usize,
    max_notes: usize,
    min_score: Option<f64>,
) -> Result<(Value, IoStats)> {
    let resolved_intent = intent.resolve(query);
    let min_score = min_score.unwrap_or(DEFAULT_MIN_SCORE);
    let (exact_stems, expanded_stems) = expand_symptom_query(query);

    let mut total_io = IoStats::default();
    if exact_stems.is_empty() {
        let out = score_and_group(
            &[],
            "scale-store",
            query,
            resolved_intent,
            None,
            None,
            &[],
            max_conversations,
            max_notes,
            None,
            None,
            min_score,
        )?;
        return Ok((out, total_io));
    }

    // Collect candidate records selectively via ScaleStore's sharded term router + active segment.
    // Query both exact raw tokens and expanded concept tokens (capped to keep I/O bounded).
    let mut query_terms: Set<String> = Set::new();
    for tok in tokenize(query) {
        if tok.len() >= 2 && !is_query_stopword(&stem_token(&tok)) {
            query_terms.insert(tok);
        }
    }
    for (stem, _) in &expanded_stems {
        query_terms.insert(stem.clone());
    }

    let mut candidate_records: Map<u32, (crate::scale_store::ScaleRecord, &'static str)> =
        Map::new();
    let active_ids: Set<u32> = store
        .load_active(&mut total_io)?
        .into_iter()
        .map(|r| r.id)
        .collect();

    for term in &query_terms {
        let (hits, io) = store.search_routed(&[term.as_str()], None, 64)?;
        total_io.routing_shards_opened += io.routing_shards_opened;
        total_io.ledgers_opened += io.ledgers_opened;
        total_io.archives_skipped += io.archives_skipped;
        total_io.blocks_inflated += io.blocks_inflated;
        total_io.payloads_decoded += io.payloads_decoded;
        total_io.bytes_read += io.bytes_read;
        for rec in hits {
            let tier = if active_ids.contains(&rec.id) {
                "active"
            } else {
                "archived"
            };
            candidate_records.entry(rec.id).or_insert((rec, tier));
        }
    }

    // Also include any provenance-linked notes whose offline excerpts match query terms
    // (since excerpts live in auxiliary provenance outside the 256-byte wire datagram).
    for (&nid, prov) in provenance_map {
        if prov.access_state == SourceAccessState::Revoked {
            continue;
        }
        if candidate_records.contains_key(&nid) {
            continue;
        }
        let has_excerpt_match = prov.excerpts.iter().any(|ex| {
            let bag = stem_bag(&ex.text);
            expanded_stems.iter().any(|(s, _)| bag.contains_key(s.as_str()))
        });
        if has_excerpt_match {
            if let Ok((Some(rec), io)) = store.get_by_id(nid) {
                total_io.ledgers_opened += io.ledgers_opened;
                total_io.blocks_inflated += io.blocks_inflated;
                total_io.payloads_decoded += io.payloads_decoded;
                total_io.bytes_read += io.bytes_read;
                let tier = if active_ids.contains(&rec.id) {
                    "active"
                } else {
                    "archived"
                };
                candidate_records.insert(nid, (rec, tier));
            }
        }
    }

    // Apply strict pre-ranking filtering on candidates.
    let mut permitted: Vec<PermittedNote> = Vec::new();
    for (id, (rec, tier)) in candidate_records {
        if rec.payload == "[REDACTED]" {
            continue;
        }
        let sens = sensitivity_map.get(&id).copied().unwrap_or(1);
        if sens > max_sensitivity {
            continue;
        }
        let prov = provenance_map.get(&id).cloned();
        if prov
            .as_ref()
            .is_some_and(|p| p.access_state == SourceAccessState::Revoked)
        {
            continue;
        }

        let mut body_text = rec.payload.clone();
        if let Some(ref p) = prov {
            for ex in &p.excerpts {
                body_text.push(' ');
                body_text.push_str(&ex.text);
            }
            if let Some(ref proj) = p.project {
                body_text.push(' ');
                body_text.push_str(proj);
            }
        }
        let body_stems = stem_bag(&body_text);
        let body_len = body_stems.values().sum::<u32>() as usize;
        let title_stems = prov
            .as_ref()
            .and_then(|p| p.title.as_deref())
            .map(stem_bag)
            .unwrap_or_default();

        let is_superseded = superseded_by.contains_key(&id);
        permitted.push(PermittedNote {
            node_id: id,
            payload: rec.payload,
            long_body: None,
            prov,
            labels: Vec::new(),
            time_str: Some(rec.time_unix.to_string()),
            storage_tier: tier,
            is_superseded,
            superseded_by: superseded_by.get(&id).cloned().unwrap_or_default(),
            body_stems,
            title_stems,
            body_len,
        });
    }

    let out = score_and_group(
        &permitted,
        "scale-store",
        query,
        resolved_intent,
        None,
        project_clue,
        &[],
        max_conversations,
        max_notes,
        None,
        None,
        min_score,
    )?;
    Ok((out, total_io))
}
