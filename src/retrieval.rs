//! Retrieval ranking, contextual resurfacing, evidence contracts, and prompt-injection confinement:
//! - #18 Contextual resurfacing (`resurface_context`)
//! - #20 Optional semantic retrieval (`rank_search` with lexical BM25, local offline hybrid, and consent-gated BYOK)
//! - #25 Query and answer evidence contract (`evidence_query`)
//! - #29 Prompt injection and execution confinement (`scan_injection`, `inspect_untrusted_text`)

use crate::{
    store::{revision, Attention, Snapshot},
    VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

pub const DEFAULT_STALE_AFTER_SECS: u64 = 90 * 86_400;
pub const FRESH_WINDOW_SECS: u64 = 7 * 86_400;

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

fn trigrams(text: &str) -> Map<String, f64> {
    let norm: String = text
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let chars: Vec<char> = norm.chars().collect();
    let mut tf: Map<String, f64> = Map::new();
    if chars.len() < 3 {
        let trimmed = norm.trim();
        if !trimmed.is_empty() {
            *tf.entry(trimmed.to_string()).or_insert(0.0) += 1.0;
        }
        return tf;
    }
    for w in chars.windows(3) {
        if w.iter().all(|c| *c == ' ') {
            continue;
        }
        let g: String = w.iter().collect();
        *tf.entry(g).or_insert(0.0) += 1.0;
    }
    tf
}

fn cosine_similarity(a: &Map<String, f64>, b: &Map<String, f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0;
    for (k, va) in a {
        if let Some(vb) = b.get(k) {
            dot += va * vb;
        }
    }
    if dot <= 0.0 {
        return 0.0;
    }
    let na: f64 = a.values().map(|v| v * v).sum::<f64>().sqrt();
    let nb: f64 = b.values().map(|v| v * v).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        (dot / (na * nb)).clamp(0.0, 1.0)
    }
}

fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn doc_terms(snap: &Snapshot, id: u32) -> Vec<String> {
    let mut terms = Vec::new();
    if let Some(node) = snap.records.get(&id) {
        terms.extend(tokenize(&node.payload));
        if let Some(src) = snap.graph.sources.get(&node.source) {
            terms.extend(tokenize(src));
        }
    }
    if let Some(ctx) = snap.graph.nodes.get(&id) {
        for lid in &ctx.labels {
            if let Some(name) = snap.graph.labels.get(lid) {
                terms.extend(tokenize(name));
            }
        }
    }
    terms
}

fn doc_text(snap: &Snapshot, id: u32) -> String {
    let mut parts = Vec::new();
    if let Some(node) = snap.records.get(&id) {
        parts.push(node.payload.as_str());
        if let Some(src) = snap.graph.sources.get(&node.source) {
            parts.push(src.as_str());
        }
    }
    if let Some(ctx) = snap.graph.nodes.get(&id) {
        for lid in &ctx.labels {
            if let Some(name) = snap.graph.labels.get(lid) {
                parts.push(name.as_str());
            }
        }
    }
    parts.join(" ")
}

#[derive(Clone, Debug)]
struct ScoredHit {
    id: u32,
    score: f64,
    lexical_score: f64,
    semantic_score: f64,
    matched_terms: Vec<String>,
}

fn score_corpus(snap: &Snapshot, query: &str, use_semantic: bool) -> Vec<ScoredHit> {
    let q_terms: Vec<String> = tokenize(query);
    let q_set: Set<String> = q_terms.iter().cloned().collect();
    let q_trigrams = if use_semantic {
        trigrams(query)
    } else {
        Map::new()
    };

    let n_docs = snap.records.len() as f64;
    if n_docs == 0.0 || (q_set.is_empty() && q_trigrams.is_empty()) {
        return Vec::new();
    }

    let mut doc_term_lists: Map<u32, Vec<String>> = Map::new();
    let mut df: Map<String, usize> = Map::new();
    let mut total_len: usize = 0;

    for &id in snap.records.keys() {
        let terms = doc_terms(snap, id);
        total_len += terms.len();
        let unique: Set<String> = terms.iter().cloned().collect();
        for t in unique {
            if q_set.contains(&t) {
                *df.entry(t).or_insert(0) += 1;
            }
        }
        doc_term_lists.insert(id, terms);
    }

    let avgdl = (total_len as f64 / n_docs).max(1.0);
    let k1 = 1.2_f64;
    let b = 0.75_f64;

    let mut raw_hits: Vec<ScoredHit> = Vec::new();
    let mut max_bm25 = 0.0_f64;

    for (&id, terms) in &doc_term_lists {
        let dl = terms.len() as f64;
        let mut tf_map: Map<&str, usize> = Map::new();
        for t in terms {
            *tf_map.entry(t.as_str()).or_insert(0) += 1;
        }

        let mut bm25 = 0.0_f64;
        let mut matched = Vec::new();
        for qt in &q_set {
            if let Some(&tf) = tf_map.get(qt.as_str()) {
                let df_t = *df.get(qt).unwrap_or(&0) as f64;
                let idf = ((n_docs - df_t + 0.5) / (df_t + 0.5) + 1.0).ln();
                let tf_f = tf as f64;
                bm25 += idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * (dl / avgdl)));
                matched.push(qt.clone());
            }
        }
        if bm25 > max_bm25 {
            max_bm25 = bm25;
        }

        let sem = if use_semantic {
            let text = doc_text(snap, id);
            cosine_similarity(&q_trigrams, &trigrams(&text))
        } else {
            0.0
        };

        if bm25 > 0.0 || (use_semantic && sem >= 0.12) {
            raw_hits.push(ScoredHit {
                id,
                score: 0.0,
                lexical_score: bm25,
                semantic_score: sem,
                matched_terms: matched,
            });
        }
    }

    for hit in &mut raw_hits {
        let lex_norm = if max_bm25 > 0.0 {
            hit.lexical_score / max_bm25
        } else {
            0.0
        };
        hit.score = if use_semantic {
            (0.70 * lex_norm + 0.30 * hit.semantic_score).clamp(0.0, 1.0)
        } else {
            lex_norm
        };
    }

    raw_hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.lexical_score.total_cmp(&a.lexical_score))
            .then_with(|| a.id.cmp(&b.id))
    });
    raw_hits
}

/// #20 Optional semantic retrieval with lexical BM25 baseline, local offline hybrid, and consent-gated BYOK.
pub fn rank_search(req: &RankRequest) -> Result<Value> {
    if req.mode == SemanticMode::RemoteByok && !req.remote_consent {
        return Err(
            "remote semantic retrieval requires explicit remote_consent=true; refusing implicit remote call"
                .into(),
        );
    }
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let use_semantic = req.mode != SemanticMode::Lexical;
    let offline_fallback = req.mode == SemanticMode::RemoteByok;

    let provider = match req.mode {
        SemanticMode::Lexical => "local-bm25".to_string(),
        SemanticMode::LocalHybrid => "local-bm25-trigram".to_string(),
        SemanticMode::RemoteByok => req
            .provider
            .clone()
            .unwrap_or_else(|| "byok-unconfigured".to_string()),
    };
    let model_version = match req.mode {
        SemanticMode::Lexical => "bm25-v1".to_string(),
        SemanticMode::LocalHybrid => "bm25-trigram-v1".to_string(),
        SemanticMode::RemoteByok => req
            .model_version
            .clone()
            .unwrap_or_else(|| "offline-fallback-v1".to_string()),
    };
    let cache_key = format!("{commit}:{provider}:{model_version}");

    let hits = score_corpus(&snap, &req.query, use_semantic);
    let total_candidates = hits.len();
    let limit = req.limit.max(1);
    let items: Vec<Value> = hits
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
            json!({
                "id": h.id,
                "score": (h.score * 10000.0).round() / 10000.0,
                "lexical_score": (h.lexical_score * 10000.0).round() / 10000.0,
                "semantic_score": (h.semantic_score * 10000.0).round() / 10000.0,
                "matched_terms": h.matched_terms,
                "payload": node.payload,
                "source": snap.graph.sources.get(&node.source),
                "time": snap.graph.times.get(&node.time),
                "labels": labels,
            })
        })
        .collect();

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
        "total_candidates": total_candidates,
        "hits": items,
    }))
}

fn parse_node_timestamp(snap: &Snapshot, time_id: u32) -> Option<u64> {
    let raw = snap.graph.times.get(&time_id)?;
    if let Ok(ts) = raw.parse::<u64>() {
        return Some(ts);
    }
    // Parse YYYY-MM-DD prefix into approximate Unix seconds for freshness comparison.
    let bytes = raw.as_bytes();
    if bytes.len() >= 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let year: i64 = raw[0..4].parse().ok()?;
        let month: i64 = raw[5..7].parse().ok()?;
        let day: i64 = raw[8..10].parse().ok()?;
        if (1970..=2200).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day) {
            let days = (year - 1970) * 365 + (year - 1969) / 4 + (month - 1) * 30 + (day - 1);
            return Some((days.max(0) as u64) * 86_400);
        }
    }
    None
}

fn classify_freshness(age_secs: Option<u64>, stale_after_secs: u64) -> (&'static str, bool) {
    match age_secs {
        None => ("unknown", false),
        Some(age) if age <= FRESH_WINDOW_SECS => ("fresh", false),
        Some(age) if age <= stale_after_secs => ("aging", false),
        Some(_) => ("stale", true),
    }
}

fn estimate_tokens(text: &str) -> usize {
    (text.len().div_ceil(4)) + 16
}

/// #18 Contextual resurfacing with interruption and token budgets, dismissal, and freshness/staleness.
pub fn resurface_context(req: &ResurfaceContextRequest) -> Result<Value> {
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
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
        reasons: Vec<&'static str>,
        age_secs: Option<u64>,
        freshness: &'static str,
        stale: bool,
        tokens: usize,
    }

    let mut candidates = Vec::new();
    for (&id, node) in &snap.records {
        if dismissed.contains(&id) {
            continue;
        }
        let ctx = &snap.graph.nodes[&id];
        let mut relevance = 0.0_f64;
        let mut reasons = Vec::new();

        if let Some(hit) = scored_map.get(&id) {
            relevance += hit.score;
            if !hit.matched_terms.is_empty() {
                reasons.push("term_overlap");
            } else if hit.semantic_score >= 0.12 {
                reasons.push("subword_similarity");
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
            reasons.push("label_overlap");
        }

        match snap.graph.attention.get(&id) {
            Some(Attention::Dismissed | Attention::Resolved) => continue,
            Some(Attention::Deferred(due)) if *due > req.now => continue,
            Some(Attention::Deferred(due)) if *due <= req.now => {
                relevance += 0.20;
                reasons.push("due_attention");
            }
            _ => {}
        }

        // Only resurface relevant or due items — never new irrelevant noise.
        if relevance <= 0.0 || reasons.is_empty() {
            continue;
        }

        let node_ts = parse_node_timestamp(&snap, node.time);
        let age_secs = node_ts.map(|ts| req.now.saturating_sub(ts));
        let (freshness, stale) = classify_freshness(age_secs, req.stale_after_secs);
        if stale {
            reasons.push("dormant_stale_record");
        } else if age_secs.is_some_and(|a| a > FRESH_WINDOW_SECS) {
            reasons.push("dormant_relevant");
        }

        candidates.push(Candidate {
            id,
            relevance,
            reasons,
            age_secs,
            freshness,
            stale,
            tokens: estimate_tokens(&node.payload),
        });
    }

    candidates.sort_by(|a, b| {
        b.relevance
            .total_cmp(&a.relevance)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut selected = Vec::new();
    let mut tokens_used = 0usize;
    for c in candidates {
        if selected.len() >= req.max_items {
            break;
        }
        if tokens_used + c.tokens > req.max_tokens && !selected.is_empty() {
            break;
        }
        if tokens_used + c.tokens > req.max_tokens && selected.is_empty() {
            // Respect strict token budget even on first item.
            continue;
        }
        tokens_used += c.tokens;
        let node = &snap.records[&c.id];
        selected.push(json!({
            "id": c.id,
            "revision": commit,
            "relevance_score": (c.relevance * 10000.0).round() / 10000.0,
            "reasons": c.reasons,
            "source": snap.graph.sources.get(&node.source),
            "time": snap.graph.times.get(&node.time),
            "age_secs": c.age_secs,
            "freshness": c.freshness,
            "stale": c.stale,
            "estimated_tokens": c.tokens,
            "payload": node.payload,
        }));
    }

    Ok(json!({
        "version": VERSION,
        "revision": commit,
        "now": req.now,
        "query": req.query,
        "interruption_budget": req.max_items,
        "token_budget": req.max_tokens,
        "tokens_used": tokens_used,
        "dismissed_count": dismissed.len(),
        "items": selected,
    }))
}

/// #25 Query and answer evidence contract: typed facts, inferences, suggestions, uncertainty, and abstention.
pub fn evidence_query(
    rev: &str,
    query: &str,
    now: u64,
    limit: usize,
    stale_after_secs: u64,
) -> Result<Value> {
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
    let hits = score_corpus(&snap, query, true);
    let min_threshold = 0.15_f64;

    let qualifying: Vec<ScoredHit> = hits
        .into_iter()
        .filter(|h| h.score >= min_threshold)
        .take(limit.max(1))
        .collect();

    if qualifying.is_empty() {
        return Ok(json!({
            "version": VERSION,
            "revision": commit,
            "query": query,
            "status": "abstain",
            "uncertainty": "insufficient_evidence",
            "uncertainty_reasons": ["no_matching_records_above_threshold"],
            "llm_invoked": false,
            "remembered_facts": [],
            "inferences": [],
            "suggestions": [{
                "kind": "suggestion",
                "action": "abstain_and_request_source",
                "detail": "No grounded records matched the query at this revision; capture or cite a primary source before answering."
            }],
        }));
    }

    let mut facts = Vec::new();
    let mut stale_count = 0usize;
    let mut supporting_ids = Vec::new();
    for h in &qualifying {
        let node = &snap.records[&h.id];
        let node_ts = parse_node_timestamp(&snap, node.time);
        let age_secs = node_ts.map(|ts| now.saturating_sub(ts));
        let (freshness, stale) = classify_freshness(age_secs, stale_after_secs);
        if stale {
            stale_count += 1;
        }
        supporting_ids.push(h.id);
        facts.push(json!({
            "kind": "remembered_fact",
            "node_id": h.id,
            "revision": commit,
            "source": snap.graph.sources.get(&node.source),
            "time": snap.graph.times.get(&node.time),
            "freshness": freshness,
            "stale": stale,
            "confidence": (h.score * 10000.0).round() / 10000.0,
            "matched_terms": h.matched_terms,
            "payload": node.payload,
        }));
    }

    let top_score = qualifying[0].score;
    let mut uncertainty_reasons = Vec::new();
    if stale_count == qualifying.len() {
        uncertainty_reasons.push("all_evidence_stale");
    } else if stale_count > 0 {
        uncertainty_reasons.push("partial_stale_sources");
    }
    if qualifying[0].matched_terms.is_empty() {
        uncertainty_reasons.push("subword_match_only_no_exact_term");
    }
    if top_score < 0.35 {
        uncertainty_reasons.push("low_relevance_score");
    }

    let uncertainty = if stale_count == qualifying.len() || top_score < 0.35 {
        "high"
    } else if stale_count > 0 || qualifying[0].matched_terms.is_empty() {
        "medium"
    } else {
        "low"
    };

    let inferences = vec![json!({
        "kind": "inference",
        "statement": format!(
            "{} grounded record(s) at revision {} match query terms.",
            supporting_ids.len(),
            &commit[..12.min(commit.len())]
        ),
        "supporting_node_ids": supporting_ids,
        "confidence": (top_score * 10000.0).round() / 10000.0,
    })];

    let mut suggestions = Vec::new();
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
        "status": "grounded",
        "uncertainty": uncertainty,
        "uncertainty_reasons": uncertainty_reasons,
        "llm_invoked": false,
        "remembered_facts": facts,
        "inferences": inferences,
        "suggestions": suggestions,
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
