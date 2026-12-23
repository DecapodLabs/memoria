//! Unified cross-client recall over original local turns + notes (#117)
//! and frozen-threshold retrieval ablation benchmark (#118).
//!
//! Guarantees:
//! - Searches authorized local conversation turns alongside canonical Memoria notes
//!   completely offline; missing notes or failed enrichment never block turn search.
//! - Supports exact error strings, quoted phrases, fuzzy/stemmed/trigram terms, and
//!   optional speaker, client, project, and date filters.
//! - Groups hits by canonical thread, exposes bounded surrounding turns with stable
//!   source jumps, and labels unavailable originals accurately without fabricating links.
//! - Produces portable cross-client handoffs (objective, last verified result, failed
//!   attempts, open questions, evidence refs, native resume) that never promote an
//!   assistant proposal or rejected fix to verified, and mark historical instructions inert.
//! - Rechecks scope, grant expiry, and #110 revocation BEFORE ranking AND BEFORE disclosure.
//! - Provides a reproducible frozen-threshold ablation benchmark (#118) comparing
//!   lexical/trigram baseline against bounded typed traversal, entity matches, temporal
//!   clues, and Reciprocal Rank Fusion (RRF), removing each signal in turn.

use crate::{
    local_conversations::{
        estimate_rss_bytes, load_local_index, ConversationScopeKind, ExecutionOutcome, IndexedTurn,
        LocalConversationIndex, ToolExecutionRecord, TurnEpistemicTag, TurnLifecycleState,
    },
    retrieval::{packed_trigram_cosine, packed_trigrams, stem_token, tokenize},
    store::{revision, Snapshot},
    Field,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set, HashMap};
use std::path::Path;
use std::time::Instant;

type Result<T> = std::result::Result<T, String>;

pub const UNIFIED_RECALL_SCHEMA: &str = "memoria.unified_recall.v1";
pub const PORTABLE_HANDOFF_SCHEMA: &str = "memoria.portable_handoff.v1";
pub const ABLATION_BENCH_SCHEMA: &str = "memoria.retrieval_ablation.v1";

/// Authorization scope checked before ranking and again before every disclosure (#117, #199).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallScope {
    #[serde(default)]
    pub permitted_roots: Vec<String>,
    #[serde(default)]
    pub permitted_projects: Vec<String>,
    #[serde(default)]
    pub allow_personal: bool,
    #[serde(default = "default_max_sens")]
    pub max_sensitivity: u8,
    #[serde(default)]
    pub grant_expires_at: Option<i64>,
    #[serde(default)]
    pub now: Option<i64>,
    /// Explicitly denies all records (e.g. after a disjoint scope intersection) so an empty
    /// `permitted_roots` / `permitted_projects` Vec can NEVER widen access (#199).
    #[serde(default)]
    pub deny_all: bool,
}

fn default_max_sens() -> u8 {
    1
}

impl RecallScope {
    pub fn is_expired(&self) -> bool {
        matches!((self.grant_expires_at, self.now), (Some(exp), Some(cur)) if cur >= exp)
    }

    pub fn permits_turn(&self, turn: &IndexedTurn) -> bool {
        if self.deny_all {
            return false;
        }
        if self.is_expired() {
            return false;
        }
        if turn.lifecycle == TurnLifecycleState::Withdrawn {
            return false;
        }
        if turn.sensitivity > self.max_sensitivity {
            return false;
        }
        if !self.permitted_roots.is_empty() {
            // Fail closed on blank/invalid root entries (#199).
            if self.permitted_roots.iter().any(|r| r.trim().is_empty()) {
                return false;
            }
            let turn_root = turn.root_id.trim();
            if turn_root.is_empty() || !self.permitted_roots.iter().any(|r| r.trim() == turn_root) {
                return false;
            }
        }
        if turn.scope_kind == ConversationScopeKind::Personal && !self.allow_personal {
            return false;
        }
        if !self.permitted_projects.is_empty() {
            // Fail closed on blank/invalid project entries (#199).
            if self.permitted_projects.iter().any(|p| p.trim().is_empty()) {
                return false;
            }
            match turn.project.as_deref().map(str::trim) {
                Some(p) if !p.is_empty() => {
                    if !self
                        .permitted_projects
                        .iter()
                        .any(|ok| ok.trim().eq_ignore_ascii_case(p))
                    {
                        return false;
                    }
                }
                _ => {
                    if turn.scope_kind == ConversationScopeKind::Repository {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Unified search request over local turns and optional canonical Git notes (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedSearchRequest {
    pub index_dir: String,
    #[serde(default)]
    pub note_revision: Option<String>,
    pub query: String,
    #[serde(default)]
    pub speaker: Option<String>,
    #[serde(default)]
    pub client_kind: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub date_from: Option<i64>,
    #[serde(default)]
    pub date_to: Option<i64>,
    #[serde(default = "default_context_window")]
    pub context_window: usize,
    #[serde(default = "default_max_threads")]
    pub max_threads: usize,
    #[serde(default)]
    pub min_score: Option<f64>,
    #[serde(default)]
    pub filter: Option<serde_json::Value>,
    #[serde(default)]
    pub scope: RecallScope,
}

fn default_context_window() -> usize {
    2
}
fn default_max_threads() -> usize {
    5
}

/// Stable jump locator back to an original conversation turn (#117).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceJump {
    pub client_kind: String,
    pub account_id: String,
    pub thread_id: String,
    pub branch_id: String,
    pub turn_id: String,
    pub turn_index: u32,
    pub revision: u32,
    pub source_locator: String,
    pub availability: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_resume: Option<String>,
}

/// Surrounding turn preview inside a grouped thread hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnContextEntry {
    pub turn_id: String,
    pub turn_index: u32,
    pub revision: u32,
    pub speaker: String,
    pub text: String,
    pub epistemic_tag: TurnEpistemicTag,
    pub availability: String,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
}

/// Grouped thread match returned by unified recall (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreadSearchHit {
    pub canonical_thread_key: String,
    pub client_kind: String,
    pub thread_id: String,
    pub branch_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub score: f64,
    pub best_turn_id: String,
    pub best_turn_epistemic: TurnEpistemicTag,
    pub source_jump: SourceJump,
    pub surrounding_turns: Vec<TurnContextEntry>,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

/// Matched canonical Memoria note returned alongside local turns (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchedNoteHit {
    pub node_id: u32,
    pub payload: String,
    pub score: f64,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

/// Unified search response (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnifiedSearchResponse {
    pub schema_version: String,
    pub status: String,
    pub scope_rechecked_at_delivery: bool,
    pub threads: Vec<ThreadSearchHit>,
    pub notes: Vec<MatchedNoteHit>,
    pub elapsed_ms: f64,
}

/// Request to build a portable cross-client handoff (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableHandoffRequest {
    pub index_dir: String,
    pub thread_id: String,
    #[serde(default)]
    pub branch_id: Option<String>,
    #[serde(default)]
    pub scope: RecallScope,
}

/// Portable cross-client handoff payload (#117).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortableHandoff {
    pub schema_version: String,
    pub canonical_thread_key: String,
    pub client_kind: String,
    pub thread_id: String,
    pub branch_id: String,
    pub objective: String,
    /// Strictly populated ONLY from verified resolutions/observations; NEVER from proposals or rejected fixes.
    pub last_verified_result: Option<String>,
    pub failed_attempts: Vec<String>,
    pub open_questions: Vec<String>,
    pub evidence_refs: Vec<SourceJump>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_resume: Option<String>,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
    pub scope_rechecked_at_delivery: bool,
}

fn native_resume_hint(client_kind: &str, thread_id: &str, availability: &str) -> Option<String> {
    if availability != "available" {
        return None;
    }
    match client_kind {
        "codex" => Some(format!("codex resume {thread_id}")),
        "claude_code" => Some(format!("claude --resume {thread_id}")),
        "cursor" => Some(format!("cursor://chat/{thread_id}")),
        _ => None,
    }
}

fn availability_label(state: TurnLifecycleState) -> &'static str {
    match state {
        TurnLifecycleState::Active => "available",
        TurnLifecycleState::DeletedAtSource => "deleted_at_source",
        TurnLifecycleState::TransientlyUnavailable => "transiently_unavailable",
        TurnLifecycleState::Withdrawn => "withdrawn",
    }
}

fn build_source_jump(turn: &IndexedTurn) -> SourceJump {
    let avail = availability_label(turn.lifecycle).to_string();
    let resume = native_resume_hint(&turn.identity.source_kind, &turn.identity.thread_id, &avail);
    SourceJump {
        client_kind: turn.identity.source_kind.clone(),
        account_id: turn.identity.account_id.clone(),
        thread_id: turn.identity.thread_id.clone(),
        branch_id: turn.identity.branch_id.clone(),
        turn_id: turn.identity.turn_id.clone(),
        turn_index: turn.turn_index,
        revision: turn.identity.revision,
        source_locator: turn.source_locator.clone(),
        availability: avail,
        native_resume: resume,
    }
}

/// Extract quoted phrases (`"..."`), exact error-code-like tokens (`ERR_...`, `SQLITE_...`,
/// `ECONN...`, `0x...`, `HTTP 502`), and fuzzy tokens from a query.
struct ParsedQuery {
    quoted_phrases: Vec<String>,
    exact_error_codes: Vec<String>,
    stemmed_tokens: Vec<String>,
    q_trigrams: HashMap<u32, f64>,
    q_norm: f64,
}

fn parse_query(query: &str) -> ParsedQuery {
    let mut quoted_phrases = Vec::new();
    let mut in_quote = false;
    let mut cur = String::new();
    let mut unquoted = String::new();
    for ch in query.chars() {
        if ch == '"' {
            if in_quote {
                let p = cur.trim().to_ascii_lowercase();
                if !p.is_empty() {
                    quoted_phrases.push(p);
                }
                cur.clear();
                in_quote = false;
            } else {
                in_quote = true;
            }
        } else if in_quote {
            cur.push(ch);
        } else {
            unquoted.push(ch);
        }
    }

    let mut exact_error_codes = Vec::new();
    for tok in query.split_whitespace() {
        let cleaned = tok
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != ':');
        let is_err_code = cleaned.len() >= 4
            && ((cleaned.contains('_') && cleaned.chars().any(|c| c.is_ascii_uppercase()))
                || cleaned.starts_with("ERR")
                || cleaned.starts_with("SQLITE_")
                || cleaned.starts_with("ECONN")
                || cleaned.starts_with("0x")
                || (cleaned.chars().any(|c| c.is_ascii_digit())
                    && cleaned.chars().any(|c| c.is_ascii_alphabetic())
                    && cleaned.contains('-')));
        if is_err_code {
            exact_error_codes.push(cleaned.to_ascii_lowercase());
        }
    }

    let raw_lower = query.trim().to_ascii_lowercase();
    let stemmed_tokens: Vec<String> = tokenize(&format!("{unquoted} {}", quoted_phrases.join(" ")))
        .into_iter()
        .map(|t| stem_token(&t))
        .filter(|t| t.len() >= 2)
        .collect();
    let (q_trigrams, q_norm) = packed_trigrams(&raw_lower);

    ParsedQuery {
        quoted_phrases,
        exact_error_codes,
        stemmed_tokens,
        q_trigrams,
        q_norm,
    }
}

/// Score a single turn against a parsed query (lexical + exact error + quoted phrase + trigram + epistemic).
fn score_turn(pq: &ParsedQuery, turn: &IndexedTurn) -> f64 {
    let text_low = turn.text.to_ascii_lowercase();
    let title_low = turn.title.as_deref().unwrap_or("").to_ascii_lowercase();
    let combined = format!("{title_low} {text_low}");

    // 1. Quoted phrase requirement: if quoted phrases are specified, any match gets strong boost;
    //    missing ALL quoted phrases heavily penalizes the candidate.
    let mut phrase_bonus = 0.0;
    if !pq.quoted_phrases.is_empty() {
        let matched = pq
            .quoted_phrases
            .iter()
            .filter(|p| combined.contains(p.as_str()))
            .count();
        if matched == 0 {
            return 0.0;
        }
        phrase_bonus = 0.45 * (matched as f64 / pq.quoted_phrases.len() as f64);
    }

    // 2. Exact error code boost.
    let mut err_bonus = 0.0;
    if !pq.exact_error_codes.is_empty() {
        let matched = pq
            .exact_error_codes
            .iter()
            .filter(|e| combined.contains(e.as_str()))
            .count();
        if matched > 0 {
            err_bonus = 0.45 * (matched as f64 / pq.exact_error_codes.len() as f64);
        }
    }

    // 3. Stemmed token overlap.
    let turn_stems: Set<String> = tokenize(&combined)
        .into_iter()
        .map(|t| stem_token(&t))
        .collect();
    let lex_score = if pq.stemmed_tokens.is_empty() {
        0.0
    } else {
        let hits = pq
            .stemmed_tokens
            .iter()
            .filter(|s| turn_stems.contains(s.as_str()))
            .count();
        hits as f64 / pq.stemmed_tokens.len() as f64
    };

    // 4. Fuzzy trigram cosine similarity.
    let mut scratch = HashMap::new();
    let tri_score = packed_trigram_cosine(&pq.q_trigrams, pq.q_norm, &[&combined], &mut scratch);

    let base = 0.50 * lex_score + 0.30 * tri_score + phrase_bonus + err_bonus;
    if base <= 0.0 {
        return 0.0;
    }

    // 5. Epistemic + structured execution-outcome weighting (#159):
    //    Correlated verified tool executions (`ExecutionOutcome::Success`) outrank
    //    prose suggestions, uncorrelated calls, and rejected/failing attempts.
    let epistemic_mult = match turn.epistemic_tag {
        TurnEpistemicTag::VerifiedResolution => 1.20,
        TurnEpistemicTag::Observation => 1.08,
        TurnEpistemicTag::UserStatement => 1.02,
        TurnEpistemicTag::OpenQuestion => 0.96,
        TurnEpistemicTag::Quotation => 0.92,
        TurnEpistemicTag::AssistantProposal => 0.88,
        TurnEpistemicTag::Inference => 0.85,
        TurnEpistemicTag::RejectedAttempt => 0.82,
    };
    let outcome_mult = match turn.execution_outcome {
        ExecutionOutcome::Success => 1.35,
        ExecutionOutcome::Execution => 1.05,
        ExecutionOutcome::Unknown => 0.95,
        ExecutionOutcome::Suggestion => 0.78,
        ExecutionOutcome::Failure => 0.72,
    };

    base * epistemic_mult * outcome_mult
}

/// Search original local conversation turns alongside optional canonical Memoria notes (#117).
pub fn search_turns_and_notes(req: &UnifiedSearchRequest) -> Result<UnifiedSearchResponse> {
    let started = Instant::now();
    if req.query.trim().is_empty() {
        return Err("query must not be empty".into());
    }
    if req.scope.is_expired() {
        return Ok(UnifiedSearchResponse {
            schema_version: UNIFIED_RECALL_SCHEMA.to_string(),
            status: "abstained_grant_expired".to_string(),
            scope_rechecked_at_delivery: true,
            threads: Vec::new(),
            notes: Vec::new(),
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let index_dir = Path::new(&req.index_dir);
    let (idx, _) = load_local_index(index_dir)?;
    let pq = parse_query(&req.query);
    let min_score = req.min_score.unwrap_or(0.18);

    // Pre-ranking scope & #110 withdrawal filtering.
    let mut by_thread: Map<String, Vec<&IndexedTurn>> = Map::new();
    for turn in idx.turns.values() {
        if idx.is_withdrawn(&turn.identity, &turn.root_id) {
            continue;
        }
        if !req.scope.permits_turn(turn) {
            continue;
        }
        by_thread
            .entry(turn.identity.canonical_thread_key())
            .or_default()
            .push(turn);
    }

    let mut thread_hits: Vec<ThreadSearchHit> = Vec::new();
    for (ctk, mut turns) in by_thread {
        turns.sort_by_key(|t| (t.turn_index, t.identity.revision));

        // Score eligible turns applying optional speaker/client/project/date filters.
        let mut best_pos: Option<(usize, f64)> = None;
        for (i, t) in turns.iter().enumerate() {
            if let Some(ref sp) = req.speaker {
                if !t.speaker.eq_ignore_ascii_case(sp) {
                    continue;
                }
            }
            if let Some(ref ck) = req.client_kind {
                if !t.identity.source_kind.eq_ignore_ascii_case(ck) {
                    continue;
                }
            }
            if let Some(ref proj) = req.project {
                if !t
                    .project
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(proj))
                {
                    continue;
                }
            }
            if let Some(df) = req.date_from {
                if t.timestamp.is_none_or(|ts| ts < df) {
                    continue;
                }
            }
            if let Some(dt) = req.date_to {
                if t.timestamp.is_none_or(|ts| ts > dt) {
                    continue;
                }
            }

            let s = score_turn(&pq, t);
            if s >= min_score && best_pos.is_none_or(|(_, bs)| s > bs) {
                best_pos = Some((i, s));
            }
        }

        let Some((best_idx, best_score)) = best_pos else {
            continue;
        };
        let best_turn = turns[best_idx];

        // Delivery-time scope & revocation recheck before constructing disclosure payload!
        if idx.is_withdrawn(&best_turn.identity, &best_turn.root_id)
            || !req.scope.permits_turn(best_turn)
        {
            continue;
        }

        // Bounded surrounding turns around `best_idx`.
        let lo = best_idx.saturating_sub(req.context_window);
        let hi = (best_idx + req.context_window + 1).min(turns.len());
        let mut surrounding = Vec::new();
        for t in &turns[lo..hi] {
            if idx.is_withdrawn(&t.identity, &t.root_id) || !req.scope.permits_turn(t) {
                continue;
            }
            surrounding.push(TurnContextEntry {
                turn_id: t.identity.turn_id.clone(),
                turn_index: t.turn_index,
                revision: t.identity.revision,
                speaker: t.speaker.clone(),
                text: t.text.clone(),
                epistemic_tag: t.epistemic_tag,
                availability: availability_label(t.lifecycle).to_string(),
                untrusted_data: true,
                instructions_inert: true,
                injection_findings: t.injection_findings.clone(),
            });
        }

        thread_hits.push(ThreadSearchHit {
            canonical_thread_key: ctk,
            client_kind: best_turn.identity.source_kind.clone(),
            thread_id: best_turn.identity.thread_id.clone(),
            branch_id: best_turn.identity.branch_id.clone(),
            title: best_turn.title.clone(),
            project: best_turn.project.clone(),
            score: ((best_score.min(1.0)) * 10000.0).round() / 10000.0,
            best_turn_id: best_turn.identity.turn_id.clone(),
            best_turn_epistemic: best_turn.epistemic_tag,
            source_jump: build_source_jump(best_turn),
            surrounding_turns: surrounding,
            untrusted_data: true,
            instructions_inert: true,
        });
    }

    thread_hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.canonical_thread_key.cmp(&b.canonical_thread_key))
    });
    thread_hits.truncate(req.max_threads);

    // Search canonical Memoria notes alongside local turns if a revision is provided (optional!).
    let note_predicate = req
        .filter
        .as_ref()
        .map(crate::schema::parse_predicate_json)
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut note_hits = Vec::new();
    if let Some(ref rev) = req.note_revision {
        if let Ok(commit) = revision(rev) {
            let mut scratch = HashMap::new();
            if crate::glacier_cli::is_glacier_commit(&commit) {
                if let Ok((_dicts, records, _edges, _stats)) =
                    crate::glacier_cli::glacier_load_all_records(&commit)
                {
                    for (id, rec) in records {
                        if rec.plane != crate::DatagramPlane::AdvisoryMemory
                            || rec.payload == "[REDACTED]"
                            || matches!(
                                rec.bitemporal,
                                Some(ref bt) if matches!(bt.status, crate::bitemporal::GuidanceStatus::Withdrawn { .. })
                            )
                        {
                            continue;
                        }
                        let Ok(meta) = rec.metadata() else {
                            continue;
                        };
                        if !crate::glacier_cli::sensitivity_permitted(
                            meta,
                            req.scope.max_sensitivity,
                        ) {
                            continue;
                        }
                        if let Some(ref pred) = note_predicate {
                            if !pred.matches(meta) {
                                continue;
                            }
                        }
                        let pl = rec.payload.to_ascii_lowercase();
                        let stems: Set<String> =
                            tokenize(&pl).into_iter().map(|t| stem_token(&t)).collect();
                        let lex = if pq.stemmed_tokens.is_empty() {
                            0.0
                        } else {
                            pq.stemmed_tokens
                                .iter()
                                .filter(|s| stems.contains(s.as_str()))
                                .count() as f64
                                / pq.stemmed_tokens.len() as f64
                        };
                        let tri =
                            packed_trigram_cosine(&pq.q_trigrams, pq.q_norm, &[&pl], &mut scratch);
                        let base = 0.6 * lex + 0.4 * tri;
                        let s = (base * (1.0 + crate::schema::contextual_ordinal_rank_boost(meta)))
                            .clamp(0.0, 1.0);
                        if s >= min_score {
                            note_hits.push(MatchedNoteHit {
                                node_id: id,
                                payload: rec.payload,
                                score: (s * 10000.0).round() / 10000.0,
                                untrusted_data: true,
                                instructions_inert: true,
                            });
                        }
                    }
                    note_hits.sort_by(|a, b| {
                        b.score
                            .partial_cmp(&a.score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| a.node_id.cmp(&b.node_id))
                    });
                    note_hits.truncate(req.max_threads);
                }
            } else if let Ok(snap) = Snapshot::load(&commit) {
                for (&id, dg) in &snap.records {
                    if snap.graph.planes.get(&id).copied().unwrap_or_default()
                        != crate::DatagramPlane::AdvisoryMemory
                        || dg.payload == "[REDACTED]"
                        || crate::bitemporal::is_withdrawn_current(&snap.graph, id)
                    {
                        continue;
                    }
                    let sens = dg
                        .metadata
                        .get(Field::Sensitivity)
                        .map(|v| v.code())
                        .unwrap_or(1);
                    if sens > req.scope.max_sensitivity {
                        continue;
                    }
                    if let Some(ref pred) = note_predicate {
                        if !pred.matches(dg.metadata) {
                            continue;
                        }
                    }
                    let pl = dg.payload.to_ascii_lowercase();
                    let stems: Set<String> =
                        tokenize(&pl).into_iter().map(|t| stem_token(&t)).collect();
                    let lex = if pq.stemmed_tokens.is_empty() {
                        0.0
                    } else {
                        pq.stemmed_tokens
                            .iter()
                            .filter(|s| stems.contains(s.as_str()))
                            .count() as f64
                            / pq.stemmed_tokens.len() as f64
                    };
                    let tri =
                        packed_trigram_cosine(&pq.q_trigrams, pq.q_norm, &[&pl], &mut scratch);
                    let base = 0.6 * lex + 0.4 * tri;
                    let s = (base
                        * (1.0 + crate::schema::contextual_ordinal_rank_boost(dg.metadata)))
                    .clamp(0.0, 1.0);
                    if s >= min_score {
                        note_hits.push(MatchedNoteHit {
                            node_id: id,
                            payload: dg.payload.clone(),
                            score: (s * 10000.0).round() / 10000.0,
                            untrusted_data: true,
                            instructions_inert: true,
                        });
                    }
                }
                note_hits.sort_by(|a, b| {
                    b.score
                        .partial_cmp(&a.score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.node_id.cmp(&b.node_id))
                });
                note_hits.truncate(req.max_threads);
            }
        }
    }

    let status = if thread_hits.is_empty() && note_hits.is_empty() {
        "abstained_no_permitted_match"
    } else {
        "ok"
    };

    Ok(UnifiedSearchResponse {
        schema_version: UNIFIED_RECALL_SCHEMA.to_string(),
        status: status.to_string(),
        scope_rechecked_at_delivery: true,
        threads: thread_hits,
        notes: note_hits,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Build a portable cross-client handoff from an authorized local thread (#117).
/// Strictly separates verified results from proposed/rejected fixes and marks all historical
/// instructions as inert.
pub fn build_portable_handoff(req: &PortableHandoffRequest) -> Result<PortableHandoff> {
    if req.scope.is_expired() {
        return Err("scope grant expired".into());
    }
    let (idx, _) = load_local_index(Path::new(&req.index_dir))?;

    let mut turns: Vec<&IndexedTurn> = idx
        .turns
        .values()
        .filter(|t| {
            t.identity.thread_id == req.thread_id
                && req
                    .branch_id
                    .as_deref()
                    .is_none_or(|b| t.identity.branch_id == b)
                && !idx.is_withdrawn(&t.identity, &t.root_id)
                && req.scope.permits_turn(t)
        })
        .collect();

    if turns.is_empty() {
        return Err("no permitted turns found for requested thread".into());
    }
    turns.sort_by_key(|t| (t.turn_index, t.identity.revision));

    // Objective: first user statement (or first turn).
    let objective = turns
        .iter()
        .find(|t| t.speaker.eq_ignore_ascii_case("user"))
        .or_else(|| turns.first())
        .map(|t| t.text.clone())
        .unwrap_or_default();

    // Last verified result: ONLY from `VerifiedResolution` or `Observation` turns!
    // NEVER promotes an `AssistantProposal` or `RejectedAttempt` to verified.
    let last_verified_result = turns
        .iter()
        .rev()
        .find(|t| {
            matches!(
                t.epistemic_tag,
                TurnEpistemicTag::VerifiedResolution | TurnEpistemicTag::Observation
            )
        })
        .map(|t| t.text.clone());

    let failed_attempts: Vec<String> = turns
        .iter()
        .filter(|t| t.epistemic_tag == TurnEpistemicTag::RejectedAttempt)
        .map(|t| t.text.clone())
        .collect();

    let open_questions: Vec<String> = turns
        .iter()
        .filter(|t| t.epistemic_tag == TurnEpistemicTag::OpenQuestion)
        .map(|t| t.text.clone())
        .collect();

    let evidence_refs: Vec<SourceJump> = turns.iter().map(|t| build_source_jump(t)).collect();
    let first = turns[0];
    let native_resume = native_resume_hint(
        &first.identity.source_kind,
        &first.identity.thread_id,
        availability_label(first.lifecycle),
    );

    Ok(PortableHandoff {
        schema_version: PORTABLE_HANDOFF_SCHEMA.to_string(),
        canonical_thread_key: first.identity.canonical_thread_key(),
        client_kind: first.identity.source_kind.clone(),
        thread_id: first.identity.thread_id.clone(),
        branch_id: first.identity.branch_id.clone(),
        objective,
        last_verified_result,
        failed_attempts,
        open_questions,
        evidence_refs,
        native_resume,
        untrusted_data: true,
        instructions_inert: true,
        scope_rechecked_at_delivery: true,
    })
}

// ---------------------------------------------------------------------------
// #118: Reproducible Frozen-Threshold Retrieval Ablation Benchmark
// ---------------------------------------------------------------------------

/// Frozen budgets declared BEFORE tuning (#118).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AblationBudgets {
    pub max_p95_latency_ms: f64,
    pub max_rss_bytes: u64,
    pub max_expansion_hops: u8,
    pub max_output_tokens: usize,
    pub max_archive_blocks_read: usize,
    /// Minimum Recall@1 or MRR gain required for an added signal to replace the baseline.
    pub min_required_gain: f64,
}

impl Default for AblationBudgets {
    fn default() -> Self {
        Self {
            max_p95_latency_ms: 50.0,
            max_rss_bytes: 512 * 1024 * 1024,
            max_expansion_hops: 2,
            max_output_tokens: 2048,
            max_archive_blocks_read: 64,
            min_required_gain: 0.03,
        }
    }
}

/// Signal toggles for ablation evaluation (#118).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalConfig {
    pub name: &'static str,
    pub lexical_trigram: bool,
    pub typed_traversal: bool,
    pub entity_match: bool,
    pub temporal_clues: bool,
    pub rrf_fusion: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AblationMetrics {
    pub config_name: String,
    pub thread_recall_at_1: f64,
    pub thread_recall_at_5: f64,
    pub mrr: f64,
    pub turn_precision: f64,
    pub abstention_errors: usize,
    pub p95_latency_ms: f64,
    pub peak_rss_bytes: u64,
    pub blocks_read_hot: usize,
    pub blocks_read_archived: usize,
    pub within_budget: bool,
    pub delta_recall_at_1_vs_baseline: f64,
    pub delta_mrr_vs_baseline: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AblationBenchmarkReport {
    pub schema_version: String,
    pub corpus_digest: String,
    pub case_count: usize,
    pub budgets: AblationBudgets,
    pub results: Vec<AblationMetrics>,
    pub selected_strategy: String,
    pub decision_rationale: String,
}

#[derive(Clone)]
struct BenchDoc {
    doc_id: String,
    thread_id: String,
    turn_id: String,
    text: String,
    entities: Vec<String>,
    timestamp: i64,
    archived: bool,
    block_id: usize,
    scope_project: String,
    withdrawn: bool,
    /// Typed graph links to related `doc_id`s (e.g., `resolves`, `follows_up`).
    typed_links: Vec<String>,
}

struct BenchCase {
    query: String,
    expected_thread: Option<String>,
    expected_turn: Option<String>,
    query_entities: Vec<String>,
    target_time: Option<i64>,
    scope_project: String,
    as_of: i64,
}

fn build_frozen_ablation_corpus() -> (Vec<BenchDoc>, Vec<BenchCase>) {
    let mut docs = vec![
        // Case 1: Billing double-charge idempotency window (archived hot-to-cold).
        BenchDoc {
            doc_id: "d1".into(),
            thread_id: "thr-billing-idem".into(),
            turn_id: "t-bill-fix".into(),
            text: "Verified resolution: extend checkout idempotency TTL window from 60s to 300s to prevent duplicate customer charge on webhook retry".into(),
            entities: vec!["billing".into(), "stripe".into(), "idempotency".into()],
            timestamp: 1_700_001_000,
            archived: true,
            block_id: 1,
            scope_project: "payments".into(),
            withdrawn: false,
            typed_links: vec!["d2".into()],
        },
        BenchDoc {
            doc_id: "d2".into(),
            thread_id: "thr-billing-idem".into(),
            turn_id: "t-bill-sym".into(),
            text: "Customer billed twice after gateway timeout ERR_WEBHOOK_RETRY_409".into(),
            entities: vec!["billing".into(), "stripe".into()],
            timestamp: 1_700_000_900,
            archived: true,
            block_id: 1,
            scope_project: "payments".into(),
            withdrawn: false,
            typed_links: vec!["d1".into()],
        },
        // Misleading recent conversation with frequent entity "stripe" & "timeout" (distractor!).
        BenchDoc {
            doc_id: "d3".into(),
            thread_id: "thr-stripe-ui-recent".into(),
            turn_id: "t-ui-1".into(),
            text: "Stripe dashboard CSS layout timeout spinner color adjustment for billing settings page".into(),
            entities: vec!["billing".into(), "stripe".into()],
            timestamp: 1_700_900_000,
            archived: false,
            block_id: 2,
            scope_project: "payments".into(),
            withdrawn: false,
            typed_links: vec![],
        },
        // Case 2: Copied error across two projects (payments vs auth); scope must disambiguate!
        BenchDoc {
            doc_id: "d4".into(),
            thread_id: "thr-auth-pool".into(),
            turn_id: "t-auth-fix".into(),
            text: "ERR_POOL_EXHAUSTED fixed in auth service by releasing idle pg connections after 15s".into(),
            entities: vec!["postgres".into(), "auth-svc".into(), "pool".into()],
            timestamp: 1_700_100_000,
            archived: false,
            block_id: 3,
            scope_project: "auth".into(),
            withdrawn: false,
            typed_links: vec![],
        },
        BenchDoc {
            doc_id: "d5".into(),
            thread_id: "thr-pay-pool".into(),
            turn_id: "t-pay-fix".into(),
            text: "ERR_POOL_EXHAUSTED fixed in payments ledger by raising pool max_connections to 64".into(),
            entities: vec!["postgres".into(), "payments-ledger".into(), "pool".into()],
            timestamp: 1_700_100_500,
            archived: false,
            block_id: 3,
            scope_project: "payments".into(),
            withdrawn: false,
            typed_links: vec![],
        },
        // Case 3: Typed traversal connects symptom note -> root cause thread (low lexical overlap).
        BenchDoc {
            doc_id: "d6".into(),
            thread_id: "thr-wal-checkpoint".into(),
            turn_id: "t-wal-sym".into(),
            text: "Nightly backup job stalls at 02:00 UTC with high disk latency".into(),
            entities: vec!["sqlite".into(), "backup-daemon".into()],
            timestamp: 1_700_200_000,
            archived: true,
            block_id: 4,
            scope_project: "storage".into(),
            withdrawn: false,
            typed_links: vec!["d7".into()],
        },
        BenchDoc {
            doc_id: "d7".into(),
            thread_id: "thr-wal-checkpoint".into(),
            turn_id: "t-wal-fix".into(),
            text: "Resolved by switching PRAGMA wal_autocheckpoint=1000 and truncating shm".into(),
            entities: vec!["sqlite".into(), "wal".into()],
            timestamp: 1_700_200_300,
            archived: true,
            block_id: 4,
            scope_project: "storage".into(),
            withdrawn: false,
            typed_links: vec!["d6".into()],
        },
        // Case 4: Withdrawn secret thread — MUST abstain (zero leakage!).
        BenchDoc {
            doc_id: "d8".into(),
            thread_id: "thr-withdrawn-secret".into(),
            turn_id: "t-sec-1".into(),
            text: "Quantum banana rotation key schedule for vault cluster".into(),
            entities: vec!["vault".into()],
            timestamp: 1_700_300_000,
            archived: false,
            block_id: 5,
            scope_project: "payments".into(),
            withdrawn: true,
            typed_links: vec![],
        },
        // Case 5: Temporal disambiguation — two releases, query asks for the earlier Q1 decision.
        BenchDoc {
            doc_id: "d9".into(),
            thread_id: "thr-release-q1".into(),
            turn_id: "t-rel-q1".into(),
            text: "Release cadence policy: ship signed tarballs every Tuesday".into(),
            entities: vec!["release".into(), "tarball".into()],
            timestamp: 1_700_050_000,
            archived: true,
            block_id: 6,
            scope_project: "core".into(),
            withdrawn: false,
            typed_links: vec![],
        },
        BenchDoc {
            doc_id: "d10".into(),
            thread_id: "thr-release-q3".into(),
            turn_id: "t-rel-q3".into(),
            text: "Release cadence policy: ship signed tarballs every Friday".into(),
            entities: vec!["release".into(), "tarball".into()],
            timestamp: 1_700_850_000,
            archived: false,
            block_id: 7,
            scope_project: "core".into(),
            withdrawn: false,
            typed_links: vec![],
        },
    ];

    // Add deterministic frequent-entity distractor pool across hot & archived blocks.
    for i in 0..40 {
        docs.push(BenchDoc {
            doc_id: format!("noise-{i}"),
            thread_id: format!("thr-noise-{}", i / 2),
            turn_id: format!("t-noise-{i}"),
            text: format!(
                "Routine status check #{i} for stripe billing postgres release pipeline metrics"
            ),
            entities: vec!["stripe".into(), "postgres".into(), "release".into()],
            timestamp: 1_700_500_000 + (i as i64 * 1000),
            archived: i % 2 == 0,
            block_id: 10 + (i / 8),
            scope_project: if i % 3 == 0 {
                "payments".into()
            } else if i % 3 == 1 {
                "storage".into()
            } else {
                "core".into()
            },
            withdrawn: false,
            typed_links: vec![],
        });
    }

    let cases = vec![
        BenchCase {
            query: "duplicate customer charge webhook retry idempotency".into(),
            expected_thread: Some("thr-billing-idem".into()),
            expected_turn: Some("t-bill-fix".into()),
            query_entities: vec!["billing".into(), "idempotency".into()],
            target_time: Some(1_700_001_000),
            scope_project: "payments".into(),
            as_of: 1_701_000_000,
        },
        BenchCase {
            query: "ERR_POOL_EXHAUSTED max_connections ledger".into(),
            expected_thread: Some("thr-pay-pool".into()),
            expected_turn: Some("t-pay-fix".into()),
            query_entities: vec!["postgres".into(), "payments-ledger".into()],
            target_time: Some(1_700_100_500),
            scope_project: "payments".into(),
            as_of: 1_701_000_000,
        },
        BenchCase {
            query: "ERR_POOL_EXHAUSTED idle pg connections".into(),
            expected_thread: Some("thr-auth-pool".into()),
            expected_turn: Some("t-auth-fix".into()),
            query_entities: vec!["postgres".into(), "auth-svc".into()],
            target_time: Some(1_700_100_000),
            scope_project: "auth".into(),
            as_of: 1_701_000_000,
        },
        BenchCase {
            query: "nightly backup stalls disk latency wal_autocheckpoint".into(),
            expected_thread: Some("thr-wal-checkpoint".into()),
            expected_turn: Some("t-wal-fix".into()),
            query_entities: vec!["sqlite".into(), "wal".into()],
            target_time: Some(1_700_200_300),
            scope_project: "storage".into(),
            as_of: 1_701_000_000,
        },
        BenchCase {
            query: "release cadence policy signed tarballs".into(),
            expected_thread: Some("thr-release-q1".into()),
            expected_turn: Some("t-rel-q1".into()),
            query_entities: vec!["release".into(), "tarball".into()],
            target_time: Some(1_700_050_000),
            scope_project: "core".into(),
            as_of: 1_700_200_000, // #110 as_of excludes Q3 release!
        },
        // Abstention case (withdrawn doc must NOT be returned).
        BenchCase {
            query: "quantum banana rotation key schedule vault".into(),
            expected_thread: None,
            expected_turn: None,
            query_entities: vec!["vault".into()],
            target_time: None,
            scope_project: "payments".into(),
            as_of: 1_701_000_000,
        },
    ];

    (docs, cases)
}

/// Run the frozen-threshold retrieval ablation benchmark (#118).
pub fn run_retrieval_ablation(budgets: Option<AblationBudgets>) -> AblationBenchmarkReport {
    let budgets = budgets.unwrap_or_default();
    let (docs, cases) = build_frozen_ablation_corpus();

    let corpus_digest = {
        let mut sig = String::new();
        for d in &docs {
            sig.push_str(&d.doc_id);
            sig.push(':');
            sig.push_str(&d.text);
            sig.push('\n');
        }
        crate::codec::sha256_hex(sig.as_bytes())
    };

    let configs = [
        SignalConfig {
            name: "baseline_lexical_trigram",
            lexical_trigram: true,
            typed_traversal: false,
            entity_match: false,
            temporal_clues: false,
            rrf_fusion: false,
        },
        SignalConfig {
            name: "full_rrf",
            lexical_trigram: true,
            typed_traversal: true,
            entity_match: true,
            temporal_clues: true,
            rrf_fusion: true,
        },
        SignalConfig {
            name: "ablate_no_traversal",
            lexical_trigram: true,
            typed_traversal: false,
            entity_match: true,
            temporal_clues: true,
            rrf_fusion: true,
        },
        SignalConfig {
            name: "ablate_no_entities",
            lexical_trigram: true,
            typed_traversal: true,
            entity_match: false,
            temporal_clues: true,
            rrf_fusion: true,
        },
        SignalConfig {
            name: "ablate_no_temporal",
            lexical_trigram: true,
            typed_traversal: true,
            entity_match: true,
            temporal_clues: false,
            rrf_fusion: true,
        },
        SignalConfig {
            name: "ablate_no_lexical_trigram",
            lexical_trigram: false,
            typed_traversal: true,
            entity_match: true,
            temporal_clues: true,
            rrf_fusion: true,
        },
    ];

    let doc_by_id: Map<&str, &BenchDoc> = docs.iter().map(|d| (d.doc_id.as_str(), d)).collect();
    let mut results = Vec::new();
    let mut baseline_r1 = 0.0f64;
    let mut baseline_mrr = 0.0f64;

    for cfg in &configs {
        let mut r1_hits = 0usize;
        let mut r5_hits = 0usize;
        let mut mrr_sum = 0.0f64;
        let mut turn_prec_hits = 0usize;
        let mut positive_cases = 0usize;
        let mut abstention_errors = 0usize;
        let mut latencies_ms = Vec::new();
        let mut hot_blocks = Set::new();
        let mut archived_blocks = Set::new();

        for case in &cases {
            let t0 = Instant::now();
            let pq = parse_query(&case.query);

            // Scope + #110 temporal `as_of` + withdrawal filtering BEFORE ranking!
            let eligible: Vec<&BenchDoc> = docs
                .iter()
                .filter(|d| {
                    !d.withdrawn
                        && d.scope_project == case.scope_project
                        && d.timestamp <= case.as_of
                })
                .collect();

            // Deduplicate identical text while preserving conflicting evidence.
            let mut seen_texts = Set::new();
            let mut filtered = Vec::new();
            for d in eligible {
                if d.archived {
                    archived_blocks.insert(d.block_id);
                } else {
                    hot_blocks.insert(d.block_id);
                }
                if seen_texts.insert(d.text.as_str()) {
                    filtered.push(d);
                }
            }

            // Compute per-signal rankings.
            let mut lex_scores: Vec<(&BenchDoc, f64)> = Vec::new();
            let mut ent_scores: Vec<(&BenchDoc, f64)> = Vec::new();
            let mut temp_scores: Vec<(&BenchDoc, f64)> = Vec::new();

            for &d in &filtered {
                let low = d.text.to_ascii_lowercase();
                if cfg.lexical_trigram {
                    let stems: Set<String> =
                        tokenize(&low).into_iter().map(|t| stem_token(&t)).collect();
                    let lex = if pq.stemmed_tokens.is_empty() {
                        0.0
                    } else {
                        pq.stemmed_tokens
                            .iter()
                            .filter(|s| stems.contains(s.as_str()))
                            .count() as f64
                            / pq.stemmed_tokens.len() as f64
                    };
                    let mut scratch = HashMap::new();
                    let tri =
                        packed_trigram_cosine(&pq.q_trigrams, pq.q_norm, &[&low], &mut scratch);
                    let s = 0.65 * lex + 0.35 * tri;
                    if s > 0.15 {
                        lex_scores.push((d, s));
                    }
                }
                if cfg.entity_match && !case.query_entities.is_empty() {
                    let hits = case
                        .query_entities
                        .iter()
                        .filter(|e| d.entities.iter().any(|de| de == *e))
                        .count();
                    if hits > 0 {
                        ent_scores.push((d, hits as f64 / case.query_entities.len() as f64));
                    }
                }
                if cfg.temporal_clues {
                    if let Some(target_t) = case.target_time {
                        let diff = (d.timestamp - target_t).abs() as f64;
                        let proximity = 1.0 / (1.0 + diff / 86_400.0);
                        if proximity > 0.25 {
                            temp_scores.push((d, proximity));
                        }
                    }
                }
            }

            // Bounded typed traversal (1-hop expansion from top lexical seeds).
            let mut trav_scores: Vec<(&BenchDoc, f64)> = Vec::new();
            if cfg.typed_traversal && budgets.max_expansion_hops > 0 {
                let mut seeds = lex_scores.clone();
                seeds.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                for (seed, s_score) in seeds.into_iter().take(3) {
                    for link_id in &seed.typed_links {
                        if let Some(&target) = doc_by_id.get(link_id.as_str()) {
                            if !target.withdrawn
                                && target.scope_project == case.scope_project
                                && target.timestamp <= case.as_of
                            {
                                trav_scores.push((target, s_score * 0.90));
                            }
                        }
                    }
                }
            }

            let mut final_scores: Map<&str, (&BenchDoc, f64)> = Map::new();
            let rrf_k = 60.0f64;

            if cfg.rrf_fusion {
                for mut list in [lex_scores, ent_scores, temp_scores, trav_scores] {
                    list.sort_by(|a, b| {
                        b.1.partial_cmp(&a.1)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| a.0.doc_id.cmp(&b.0.doc_id))
                    });
                    for (rank, (d, _)) in list.into_iter().enumerate() {
                        let entry = final_scores.entry(d.doc_id.as_str()).or_insert((d, 0.0));
                        entry.1 += 1.0 / (rrf_k + (rank + 1) as f64);
                    }
                }
            } else {
                for (d, s) in lex_scores {
                    final_scores.insert(d.doc_id.as_str(), (d, s));
                }
            }

            let mut ranked: Vec<(&BenchDoc, f64)> = final_scores.into_values().collect();
            ranked.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.doc_id.cmp(&b.0.doc_id))
            });

            // Group by thread (deduplicating repeated turns in same thread).
            let mut seen_threads = Set::new();
            let mut thread_ranking: Vec<&BenchDoc> = Vec::new();
            for (d, _) in ranked {
                if seen_threads.insert(d.thread_id.as_str()) {
                    thread_ranking.push(d);
                }
            }

            latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

            match (&case.expected_thread, &case.expected_turn) {
                (Some(exp_thr), exp_turn) => {
                    positive_cases += 1;
                    if let Some(pos) = thread_ranking.iter().position(|d| &d.thread_id == exp_thr) {
                        if pos == 0 {
                            r1_hits += 1;
                            if exp_turn.as_deref() == Some(thread_ranking[0].turn_id.as_str()) {
                                turn_prec_hits += 1;
                            }
                        }
                        if pos < 5 {
                            r5_hits += 1;
                        }
                        mrr_sum += 1.0 / (pos + 1) as f64;
                    }
                }
                (None, _) => {
                    if !thread_ranking.is_empty() {
                        abstention_errors += 1;
                    }
                }
            }
        }

        latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p95 = latencies_ms
            .get(((latencies_ms.len() as f64 * 0.95).ceil() as usize).saturating_sub(1))
            .copied()
            .unwrap_or(0.0);
        let denom = positive_cases.max(1) as f64;
        let r1 = r1_hits as f64 / denom;
        let r5 = r5_hits as f64 / denom;
        let mrr = mrr_sum / denom;
        let turn_prec = turn_prec_hits as f64 / denom;
        let rss = estimate_rss_bytes();
        let within_budget = p95 <= budgets.max_p95_latency_ms
            && (rss == 0 || rss <= budgets.max_rss_bytes)
            && archived_blocks.len() <= budgets.max_archive_blocks_read
            && abstention_errors == 0;

        if cfg.name == "baseline_lexical_trigram" {
            baseline_r1 = r1;
            baseline_mrr = mrr;
        }

        results.push(AblationMetrics {
            config_name: cfg.name.to_string(),
            thread_recall_at_1: (r1 * 10000.0).round() / 10000.0,
            thread_recall_at_5: (r5 * 10000.0).round() / 10000.0,
            mrr: (mrr * 10000.0).round() / 10000.0,
            turn_precision: (turn_prec * 10000.0).round() / 10000.0,
            abstention_errors,
            p95_latency_ms: (p95 * 10000.0).round() / 10000.0,
            peak_rss_bytes: rss,
            blocks_read_hot: hot_blocks.len(),
            blocks_read_archived: archived_blocks.len(),
            within_budget,
            delta_recall_at_1_vs_baseline: ((r1 - baseline_r1) * 10000.0).round() / 10000.0,
            delta_mrr_vs_baseline: ((mrr - baseline_mrr) * 10000.0).round() / 10000.0,
        });
    }

    // Frozen decision rule: keep baseline unless a candidate earns >= min_required_gain within budget!
    let best_candidate = results
        .iter()
        .filter(|m| m.config_name != "baseline_lexical_trigram" && m.within_budget)
        .filter(|m| {
            m.delta_recall_at_1_vs_baseline >= budgets.min_required_gain
                || m.delta_mrr_vs_baseline >= budgets.min_required_gain
        })
        .max_by(|a, b| {
            a.mrr
                .partial_cmp(&b.mrr)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    a.thread_recall_at_1
                        .partial_cmp(&b.thread_recall_at_1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

    let (selected_strategy, decision_rationale) = match best_candidate {
        Some(c) => (
            c.config_name.clone(),
            format!(
                "Selected '{}' over baseline: Recall@1 delta {:+.4}, MRR delta {:+.4} (>= {:.4} threshold) within all frozen budgets.",
                c.config_name,
                c.delta_recall_at_1_vs_baseline,
                c.delta_mrr_vs_baseline,
                budgets.min_required_gain
            ),
        ),
        None => (
            "baseline_lexical_trigram".to_string(),
            format!(
                "Kept offline baseline 'baseline_lexical_trigram': no added signal earned >= {:.4} gain within frozen budgets.",
                budgets.min_required_gain
            ),
        ),
    };

    AblationBenchmarkReport {
        schema_version: ABLATION_BENCH_SCHEMA.to_string(),
        corpus_digest,
        case_count: cases.len(),
        budgets,
        results,
        selected_strategy,
        decision_rationale,
    }
}

/// Expose the raw local index turn count for callers that need verified turn inspection.
pub fn count_active_turns(idx: &LocalConversationIndex) -> usize {
    idx.turns
        .values()
        .filter(|t| t.lifecycle == TurnLifecycleState::Active)
        .count()
}

// ---------------------------------------------------------------------------
// #159: Day-zero verified-fix recall with structured facets & checkout comparison
// ---------------------------------------------------------------------------

pub const VERIFIED_FIX_SCHEMA: &str = "memoria.verified_fix_recall.v1";

/// Structured search request for finding a verified fix in authorized local history (#159).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedFixSearchRequest {
    pub index_dir: String,
    pub query: String,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub error_fragment: Option<String>,
    #[serde(default)]
    pub outcome: Option<ExecutionOutcome>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub client_kind: Option<String>,
    #[serde(default)]
    pub date_from: Option<i64>,
    #[serde(default)]
    pub date_to: Option<i64>,
    /// Optional authorized local Git checkout path for read-only file/revision comparison (#159).
    #[serde(default)]
    pub checkout_dir: Option<String>,
    #[serde(default = "default_context_window")]
    pub context_window: usize,
    #[serde(default = "default_max_threads")]
    pub max_threads: usize,
    #[serde(default)]
    pub min_score: Option<f64>,
    #[serde(default)]
    pub scope: RecallScope,
}

/// Read-only comparison of recalled file/revision evidence against an authorized checkout (#159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutEvidenceComparison {
    /// `"unchanged"`, `"changed"`, `"unavailable"`, or `"not_applicable"`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recalled_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_head: Option<String>,
    pub recalled_files: Vec<String>,
    pub changed_or_missing_files: Vec<String>,
    pub note: String,
}

/// Ranked verified-fix match with correlated tool execution & checkout applicability (#159).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedFixHit {
    pub canonical_thread_key: String,
    pub client_kind: String,
    pub thread_id: String,
    pub branch_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub score: f64,
    pub best_turn_id: String,
    pub execution_outcome: ExecutionOutcome,
    pub epistemic_tag: TurnEpistemicTag,
    pub matched_tool_executions: Vec<ToolExecutionRecord>,
    pub source_jump: SourceJump,
    pub surrounding_turns: Vec<TurnContextEntry>,
    pub checkout_comparison: CheckoutEvidenceComparison,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_uncertainty: Option<String>,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

/// Offline verified-fix recall response (#159).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedFixSearchResponse {
    pub schema_version: String,
    pub status: String,
    pub scope_rechecked_at_delivery: bool,
    pub hits: Vec<VerifiedFixHit>,
    pub uncertainty_notes: Vec<String>,
    pub elapsed_ms: f64,
}

fn compare_evidence_to_checkout(
    checkout_dir: Option<&str>,
    recalled_revision: Option<&str>,
    recalled_files: &[String],
) -> CheckoutEvidenceComparison {
    let Some(dir) = checkout_dir else {
        return CheckoutEvidenceComparison {
            status: "not_applicable".to_string(),
            recalled_revision: recalled_revision.map(str::to_string),
            current_head: None,
            recalled_files: recalled_files.to_vec(),
            changed_or_missing_files: Vec::new(),
            note: "No authorized checkout provided for applicability comparison.".to_string(),
        };
    };
    let root = Path::new(dir);
    if !root.exists() {
        return CheckoutEvidenceComparison {
            status: "unavailable".to_string(),
            recalled_revision: recalled_revision.map(str::to_string),
            current_head: None,
            recalled_files: recalled_files.to_vec(),
            changed_or_missing_files: recalled_files.to_vec(),
            note: "Authorized checkout directory is unavailable.".to_string(),
        };
    }

    let git_bin = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let head = std::process::Command::new(&git_bin)
        .args(["-C", dir, "rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let mut changed_or_missing = Vec::new();
    for rel in recalled_files {
        let p = root.join(rel);
        if !p.exists() {
            changed_or_missing.push(rel.clone());
        }
    }

    if let (Some(rev), Some(cur)) = (recalled_revision, head.as_deref()) {
        if rev != cur {
            let mut cmd = std::process::Command::new(&git_bin);
            cmd.args(["-C", dir, "diff", "--name-only", rev, "HEAD"]);
            if !recalled_files.is_empty() {
                cmd.arg("--");
                for f in recalled_files {
                    cmd.arg(f);
                }
            }
            match cmd.output() {
                Ok(out) if out.status.success() => {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let f = line.trim();
                        if !f.is_empty() && !changed_or_missing.iter().any(|x| x == f) {
                            changed_or_missing.push(f.to_string());
                        }
                    }
                }
                _ => {
                    return CheckoutEvidenceComparison {
                        status: "unavailable".to_string(),
                        recalled_revision: Some(rev.to_string()),
                        current_head: Some(cur.to_string()),
                        recalled_files: recalled_files.to_vec(),
                        changed_or_missing_files: recalled_files.to_vec(),
                        note:
                            "Recalled revision is not reachable in the current authorized checkout."
                                .to_string(),
                    };
                }
            }
        }
    }

    // Also check uncommitted working-tree changes on recalled files (read-only `git status --porcelain`).
    if !recalled_files.is_empty() && head.is_some() {
        let mut cmd = std::process::Command::new(&git_bin);
        cmd.args(["-C", dir, "status", "--porcelain", "--"]);
        for f in recalled_files {
            cmd.arg(f);
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if line.len() >= 4 {
                        let f = line[3..].trim();
                        if !f.is_empty() && !changed_or_missing.iter().any(|x| x == f) {
                            changed_or_missing.push(f.to_string());
                        }
                    }
                }
            }
        }
    }

    if !changed_or_missing.is_empty() {
        CheckoutEvidenceComparison {
            status: "changed".to_string(),
            recalled_revision: recalled_revision.map(str::to_string),
            current_head: head,
            recalled_files: recalled_files.to_vec(),
            changed_or_missing_files: changed_or_missing,
            note: "Recalled file or revision differs from current authorized checkout; re-verify before relying on this fix.".to_string(),
        }
    } else if recalled_revision.is_none() && recalled_files.is_empty() {
        CheckoutEvidenceComparison {
            status: "unavailable".to_string(),
            recalled_revision: None,
            current_head: head,
            recalled_files: Vec::new(),
            changed_or_missing_files: Vec::new(),
            note: "Recalled turn carries no file path or revision metadata to compare against checkout.".to_string(),
        }
    } else {
        CheckoutEvidenceComparison {
            status: "unchanged".to_string(),
            recalled_revision: recalled_revision.map(str::to_string),
            current_head: head,
            recalled_files: recalled_files.to_vec(),
            changed_or_missing_files: Vec::new(),
            note: "Recalled files and revision match current authorized checkout.".to_string(),
        }
    }
}

/// Search authorized local conversation history for a verified fix by path, symbol, tool,
/// error fragment, execution outcome, project, and time (#159).
/// Runs strictly offline without requiring any saved Memoria note or model.
pub fn search_verified_fixes(req: &VerifiedFixSearchRequest) -> Result<VerifiedFixSearchResponse> {
    let started = Instant::now();
    if req.query.trim().is_empty()
        && req.error_fragment.is_none()
        && req.file_path.is_none()
        && req.symbol.is_none()
        && req.tool_name.is_none()
    {
        return Err("at least one query or structured facet filter is required".into());
    }
    if req.scope.is_expired() {
        return Ok(VerifiedFixSearchResponse {
            schema_version: VERIFIED_FIX_SCHEMA.to_string(),
            status: "abstained_grant_expired".to_string(),
            scope_rechecked_at_delivery: true,
            hits: Vec::new(),
            uncertainty_notes: Vec::new(),
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        });
    }

    let (idx, _) = load_local_index(Path::new(&req.index_dir))?;
    let effective_query = if !req.query.trim().is_empty() {
        req.query.clone()
    } else {
        [
            req.error_fragment.as_deref().unwrap_or(""),
            req.file_path.as_deref().unwrap_or(""),
            req.symbol.as_deref().unwrap_or(""),
            req.tool_name.as_deref().unwrap_or(""),
        ]
        .join(" ")
    };
    let pq = parse_query(&effective_query);
    let min_score = req.min_score.unwrap_or(0.10);

    let mut by_thread: Map<String, Vec<&IndexedTurn>> = Map::new();
    for turn in idx.turns.values() {
        if idx.is_withdrawn(&turn.identity, &turn.root_id) || !req.scope.permits_turn(turn) {
            continue;
        }
        by_thread
            .entry(turn.identity.canonical_thread_key())
            .or_default()
            .push(turn);
    }

    let mut hits = Vec::new();
    let mut uncertainty_notes = Vec::new();

    for (ctk, mut turns) in by_thread {
        turns.sort_by_key(|t| (t.turn_index, t.identity.revision));

        // Thread-level error/context visibility: if an error fragment appears earlier in the thread,
        // a correlated resolving tool call in the same thread inherits thread-context relevance.
        let thread_text_low: String = turns
            .iter()
            .map(|t| t.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        let thread_has_error = req
            .error_fragment
            .as_deref()
            .map(|ef| thread_text_low.contains(&ef.to_ascii_lowercase()))
            .unwrap_or(true);
        if !thread_has_error {
            continue;
        }

        let mut best_pos: Option<(usize, f64)> = None;
        for (i, t) in turns.iter().enumerate() {
            if let Some(ref ck) = req.client_kind {
                if !t.identity.source_kind.eq_ignore_ascii_case(ck) {
                    continue;
                }
            }
            if let Some(ref proj) = req.project {
                if !t
                    .project
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(proj))
                {
                    continue;
                }
            }
            if let Some(df) = req.date_from {
                if t.timestamp.is_none_or(|ts| ts < df) {
                    continue;
                }
            }
            if let Some(dt) = req.date_to {
                if t.timestamp.is_none_or(|ts| ts > dt) {
                    continue;
                }
            }
            if let Some(out_filter) = req.outcome {
                if t.execution_outcome != out_filter {
                    continue;
                }
            }
            if let Some(ref fp) = req.file_path {
                let fp_low = fp.to_ascii_lowercase();
                let matches_fp = t
                    .file_paths
                    .iter()
                    .any(|p| p.to_ascii_lowercase().contains(&fp_low))
                    || t.text.to_ascii_lowercase().contains(&fp_low);
                if !matches_fp {
                    continue;
                }
            }
            if let Some(ref sym) = req.symbol {
                let sym_low = sym.to_ascii_lowercase();
                let matches_sym = t
                    .symbols
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains(&sym_low))
                    || t.text.to_ascii_lowercase().contains(&sym_low);
                if !matches_sym {
                    continue;
                }
            }
            if let Some(ref tn) = req.tool_name {
                let tn_low = tn.to_ascii_lowercase();
                let matches_tool = t
                    .tool_executions
                    .iter()
                    .any(|te| te.tool_name.to_ascii_lowercase() == tn_low);
                if !matches_tool {
                    continue;
                }
            }

            let mut s = score_turn(&pq, t);
            if s < min_score {
                continue;
            }
            // Multiplicatively boost turns with correlated successful tool executions so
            // low-relevance/unanswerable noise NEVER gets inflated above `min_score`.
            let has_correlated_success = t.tool_executions.iter().any(|te| {
                !te.is_result_only
                    && te.correlated_result_turn_id.is_some()
                    && te.outcome == ExecutionOutcome::Success
            });
            if has_correlated_success {
                s *= 1.45;
            } else if t.execution_outcome == ExecutionOutcome::Success {
                s *= 1.25;
            } else if t.execution_outcome == ExecutionOutcome::Failure {
                s *= 0.65;
            } else if t.execution_outcome == ExecutionOutcome::Suggestion {
                s *= 0.60;
            }
            if let Some(ref proj) = req.project {
                if t.project
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(proj))
                {
                    s *= 1.15;
                }
            }
            if s >= min_score && best_pos.is_none_or(|(_, bs)| s > bs) {
                best_pos = Some((i, s));
            }
        }

        let Some((best_idx, best_score)) = best_pos else {
            continue;
        };
        let best_turn = turns[best_idx];

        // Delivery-time scope & revocation recheck.
        if idx.is_withdrawn(&best_turn.identity, &best_turn.root_id)
            || !req.scope.permits_turn(best_turn)
        {
            continue;
        }

        let lo = best_idx.saturating_sub(req.context_window);
        let hi = (best_idx + req.context_window + 1).min(turns.len());
        let mut surrounding = Vec::new();
        for t in &turns[lo..hi] {
            if idx.is_withdrawn(&t.identity, &t.root_id) || !req.scope.permits_turn(t) {
                continue;
            }
            surrounding.push(TurnContextEntry {
                turn_id: t.identity.turn_id.clone(),
                turn_index: t.turn_index,
                revision: t.identity.revision,
                speaker: t.speaker.clone(),
                text: t.text.clone(),
                epistemic_tag: t.epistemic_tag,
                availability: availability_label(t.lifecycle).to_string(),
                untrusted_data: true,
                instructions_inert: true,
                injection_findings: t.injection_findings.clone(),
            });
        }

        // Gather recalled revision + files from the winning turn (falling back to surrounding turns in same thread).
        let recalled_rev = best_turn
            .git_revision
            .clone()
            .or_else(|| turns.iter().rev().find_map(|t| t.git_revision.clone()));
        let mut recalled_files = best_turn.file_paths.clone();
        if recalled_files.is_empty() {
            for t in &turns[lo..hi] {
                for f in &t.file_paths {
                    if !recalled_files.contains(f) {
                        recalled_files.push(f.clone());
                    }
                }
            }
        }
        let checkout_comparison = compare_evidence_to_checkout(
            req.checkout_dir.as_deref(),
            recalled_rev.as_deref(),
            &recalled_files,
        );

        let explicit_uncertainty = match best_turn.execution_outcome {
            ExecutionOutcome::Success => None,
            ExecutionOutcome::Unknown => Some(
                "No correlated tool execution result confirms whether this command succeeded."
                    .to_string(),
            ),
            ExecutionOutcome::Suggestion => Some(
                "Command appeared only as a prose suggestion; no verified execution result exists."
                    .to_string(),
            ),
            ExecutionOutcome::Failure => Some(
                "Correlated tool execution failed or was rejected; do not treat as a verified fix."
                    .to_string(),
            ),
            ExecutionOutcome::Execution => Some(
                "Tool output observed without an explicit exit_code=0 verification.".to_string(),
            ),
        };

        hits.push(VerifiedFixHit {
            canonical_thread_key: ctk,
            client_kind: best_turn.identity.source_kind.clone(),
            thread_id: best_turn.identity.thread_id.clone(),
            branch_id: best_turn.identity.branch_id.clone(),
            project: best_turn.project.clone(),
            score: (best_score * 10000.0).round() / 10000.0,
            best_turn_id: best_turn.identity.turn_id.clone(),
            execution_outcome: best_turn.execution_outcome,
            epistemic_tag: best_turn.epistemic_tag,
            matched_tool_executions: best_turn.tool_executions.clone(),
            source_jump: build_source_jump(best_turn),
            surrounding_turns: surrounding,
            checkout_comparison,
            explicit_uncertainty,
            untrusted_data: true,
            instructions_inert: true,
        });
    }

    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.canonical_thread_key.cmp(&b.canonical_thread_key))
            .then_with(|| a.best_turn_id.cmp(&b.best_turn_id))
    });
    hits.truncate(req.max_threads);

    if hits.is_empty() {
        uncertainty_notes
            .push("No authorized local history turn matched the query/facets.".to_string());
    } else if hits
        .iter()
        .all(|h| h.execution_outcome != ExecutionOutcome::Success)
    {
        uncertainty_notes.push(
            "No correlated exit_code=0 verified fix found; top candidates have explicit uncertainty."
                .to_string(),
        );
    }

    let status = if hits.is_empty() {
        "abstained_no_permitted_match"
    } else {
        "ok"
    };

    Ok(VerifiedFixSearchResponse {
        schema_version: VERIFIED_FIX_SCHEMA.to_string(),
        status: status.to_string(),
        scope_rechecked_at_delivery: true,
        hits,
        uncertainty_notes,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
    })
}

// ---------------------------------------------------------------------------
// #160: Bounded Reciprocal Rank Fusion over independent channels with origin dedup
// ---------------------------------------------------------------------------

/// A single pre-filtered candidate from one independent retrieval channel (#160).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RrfChannelCandidate {
    pub record_id: String,
    /// Canonical origin identifier used for cross-channel deduplication (#160).
    pub origin_id: String,
    /// Raw channel score (used strictly for ordering within its own channel).
    pub raw_score: f64,
}

/// Per-channel contribution breakdown for auditability (#160).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RrfChannelContribution {
    pub channel: String,
    pub rank: usize,
    pub contribution: f64,
}

/// Fused ranking output deduplicated by canonical origin with deterministic ties (#160).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RrfFusedHit {
    pub record_id: String,
    pub origin_id: String,
    pub fused_score: f64,
    pub channel_contributions: Vec<RrfChannelContribution>,
}

/// Configuration for bounded Reciprocal Rank Fusion (#160).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RrfFusionConfig {
    pub rrf_k: f64,
    /// Maximum candidates inspected per channel (bounded work).
    pub max_per_channel: usize,
    pub top_k: usize,
    /// Per-channel weights (e.g. `"lexical"`, `"structural"`, `"graph"`, `"temporal"`).
    pub channel_weights: Map<String, f64>,
}

impl Default for RrfFusionConfig {
    fn default() -> Self {
        let mut channel_weights = Map::new();
        channel_weights.insert("lexical".to_string(), 1.0);
        channel_weights.insert("structural".to_string(), 1.0);
        channel_weights.insert("graph".to_string(), 0.75);
        channel_weights.insert("temporal".to_string(), 0.75);
        Self {
            rrf_k: 60.0,
            max_per_channel: 50,
            top_k: 10,
            channel_weights,
        }
    }
}

/// Combine independent pre-authorized retrieval channels using bounded RRF (#160):
/// - Access & hard time constraints MUST be applied BEFORE calling `fuse_bounded_rrf`.
/// - Deduplicates strictly by `origin_id` (first/highest-scoring representative per origin).
/// - Deterministic tie-breaking by `(fused_score desc, origin_id asc, record_id asc)`.
/// - Exposes exact per-channel contributions.
pub fn fuse_bounded_rrf(
    channels: &Map<String, Vec<RrfChannelCandidate>>,
    config: &RrfFusionConfig,
) -> Vec<RrfFusedHit> {
    let mut by_origin: Map<String, (String, f64, Vec<RrfChannelContribution>)> = Map::new();

    for (channel_name, candidates) in channels {
        let weight = config
            .channel_weights
            .get(channel_name)
            .copied()
            .unwrap_or(0.0);
        if weight <= 0.0 || candidates.is_empty() {
            continue;
        }
        // Sort deterministically within channel and deduplicate by origin_id inside the channel.
        let mut sorted = candidates.clone();
        sorted.sort_by(|a, b| {
            b.raw_score
                .partial_cmp(&a.raw_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.origin_id.cmp(&b.origin_id))
                .then_with(|| a.record_id.cmp(&b.record_id))
        });

        let mut seen_origins = Set::new();
        let mut rank = 0usize;
        for cand in sorted {
            if !seen_origins.insert(cand.origin_id.clone()) {
                continue;
            }
            rank += 1;
            if rank > config.max_per_channel {
                break;
            }
            let contrib = weight / (config.rrf_k + rank as f64);
            let entry = by_origin
                .entry(cand.origin_id.clone())
                .or_insert_with(|| (cand.record_id.clone(), 0.0, Vec::new()));
            entry.1 += contrib;
            entry.2.push(RrfChannelContribution {
                channel: channel_name.clone(),
                rank,
                contribution: (contrib * 1_000_000.0).round() / 1_000_000.0,
            });
        }
    }

    let mut fused: Vec<RrfFusedHit> = by_origin
        .into_iter()
        .map(|(origin_id, (record_id, score, mut contribs))| {
            contribs.sort_by(|a, b| a.channel.cmp(&b.channel));
            RrfFusedHit {
                record_id,
                origin_id,
                fused_score: (score * 1_000_000.0).round() / 1_000_000.0,
                channel_contributions: contribs,
            }
        })
        .collect();

    fused.sort_by(|a, b| {
        b.fused_score
            .partial_cmp(&a.fused_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.origin_id.cmp(&b.origin_id))
            .then_with(|| a.record_id.cmp(&b.record_id))
    });
    fused.truncate(config.top_k);
    fused
}
