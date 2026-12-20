//! Retrieval ranking, contextual resurfacing, evidence contracts, and prompt-injection confinement:
//! - #18 Contextual resurfacing (`resurface_context`)
//! - #20 Optional semantic retrieval (`rank_search` with lexical BM25, local offline hybrid, and consent-gated BYOK)
//! - #25 Query and answer evidence contract (`evidence_query`)
//! - #29 Prompt injection and execution confinement (`scan_injection`, `inspect_untrusted_text`)

use crate::{
    store::{revision, Attention, Snapshot},
    Field, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

pub const DEFAULT_STALE_AFTER_SECS: u64 = 90 * 86_400;
pub const FRESH_WINDOW_SECS: u64 = 7 * 86_400;
const MAX_SUPERSESSION_HOPS: usize = 16;
const MAX_SUPERSESSION_VISITED: usize = 64;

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

    for (&id, node) in &snap.records {
        if node.payload == "[REDACTED]" {
            continue;
        }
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

fn estimate_serialized_tokens(utf8_bytes: usize) -> usize {
    utf8_bytes.div_ceil(4)
}

/// Explicit graph-level supersession and contradiction index at a pinned revision (#82).
/// Never infers corrections from recency or lexical rank alone.
struct TruthIndex {
    superseded_by: Map<u32, Vec<u32>>,
    contradicts: Map<u32, Set<u32>>,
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

impl TruthIndex {
    fn from_snapshot(snap: &Snapshot) -> Self {
        let mut superseded_by: Map<u32, Vec<u32>> = Map::new();
        let mut contradicts: Map<u32, Set<u32>> = Map::new();
        for (&id, ctx) in &snap.graph.nodes {
            for edge in &ctx.edges {
                let kind = edge.kind.to_ascii_lowercase();
                if kind == "supersedes" || kind == "corrects" {
                    superseded_by.entry(edge.target).or_default().push(id);
                } else if kind == "contradicts" || kind == "disputes" {
                    contradicts.entry(id).or_default().insert(edge.target);
                    contradicts.entry(edge.target).or_default().insert(id);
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
        }
    }

    fn is_suppressed_record(snap: &Snapshot, id: u32) -> bool {
        let Some(node) = snap.records.get(&id) else {
            return true;
        };
        if node.payload == "[REDACTED]" {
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

    fn has_live_supersessor(&self, snap: &Snapshot, id: u32) -> bool {
        self.superseded_by
            .get(&id)
            .is_some_and(|nexts| nexts.iter().any(|nid| snap.records.contains_key(nid)))
    }

    fn is_active_claim(&self, snap: &Snapshot, id: u32) -> bool {
        !Self::is_suppressed_record(snap, id) && !self.has_live_supersessor(snap, id)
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

        if Self::is_suppressed_record(snap, curr) {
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
                    if peer != t && self.is_active_claim(snap, peer) {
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
        if dismissed.contains(&id) {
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

        // Resolve explicit supersession, contradiction, and maintenance state (#82).
        let resolution = truth.resolve_claim(&snap, id);
        for &term_id in &resolution.terminals {
            if dismissed.contains(&term_id) {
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
            if term_id != id {
                entry.reasons.insert("resolved_supersession");
                entry.superseded_from.extend(resolution.superseded_from.iter().copied());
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
                "payload": node.payload,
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
    let commit = revision(rev)?;
    let snap = Snapshot::load(&commit)?;
    let truth = TruthIndex::from_snapshot(&snap);
    let hits = score_corpus(&snap, query, true);
    let min_threshold = 0.15_f64;

    let raw_qualifying: Vec<ScoredHit> = hits
        .into_iter()
        .filter(|h| h.score >= min_threshold)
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

    let matched_original_ids: Vec<u32> = raw_qualifying.iter().map(|h| h.id).collect();

    struct ResolvedEvidence {
        id: u32,
        relevance_score: f64,
        matched_terms: Set<String>,
        superseded_from: Set<u32>,
        disputed_with: Set<u32>,
        chain_uncertain: bool,
    }

    let mut resolved_map: Map<u32, ResolvedEvidence> = Map::new();
    let mut any_cycle = false;
    let mut any_budget_exceeded = false;
    let mut any_broken_chain = false;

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
            let entry = resolved_map
                .entry(term_id)
                .or_insert_with(|| ResolvedEvidence {
                    id: term_id,
                    relevance_score: 0.0,
                    matched_terms: Set::new(),
                    superseded_from: Set::new(),
                    disputed_with: Set::new(),
                    chain_uncertain: false,
                });
            if h.score > entry.relevance_score {
                entry.relevance_score = h.score;
            }
            entry.matched_terms.extend(h.matched_terms.iter().cloned());
            if term_id != h.id {
                entry.superseded_from.extend(res.superseded_from.iter().copied());
            }
            if let Some(peers) = res.disputed_peers.get(&term_id) {
                entry.disputed_with.extend(peers.iter().copied());
            }
            if res.cycle_detected || res.budget_exceeded {
                entry.chain_uncertain = true;
            }
        }
    }

    let mut resolved_list: Vec<ResolvedEvidence> = resolved_map.into_values().collect();
    resolved_list.sort_by(|a, b| {
        b.relevance_score
            .total_cmp(&a.relevance_score)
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

    let mut all_by_id: Map<u32, ResolvedEvidence> = resolved_list
        .into_iter()
        .map(|r| (r.id, r))
        .collect();

    let mut ordered_ids: Vec<u32> = all_by_id.keys().copied().collect();
    ordered_ids.sort_by(|a, b| {
        all_by_id[b]
            .relevance_score
            .total_cmp(&all_by_id[a].relevance_score)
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
                if selected_set.contains(&peer_id) || !snap.records.contains_key(&peer_id) {
                    continue;
                }
                let peer_ev = all_by_id.remove(&peer_id).unwrap_or_else(|| ResolvedEvidence {
                    id: peer_id,
                    relevance_score: base_score,
                    matched_terms: Set::new(),
                    superseded_from: Set::new(),
                    disputed_with: [id].into_iter().collect(),
                    chain_uncertain: false,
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
        } else if ev.chain_uncertain {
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
            "payload": node.payload,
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
    } else if any_selected_chain_uncertain {
        "uncertain"
    } else {
        "grounded"
    };

    let uncertainty = if !disputes.is_empty()
        || any_selected_chain_uncertain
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
