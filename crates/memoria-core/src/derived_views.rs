//! Optional offline derived view for recurring questions with source-linked,
//! revisable claims (#119).
//!
//! Guarantees:
//! - Offline-readable without any model, daemon, or Decapod dependency (`#![forbid(unsafe_code)]`).
//! - Links every individual claim to authorized source revisions and spans.
//! - Strictly distinguishes `user_statement`, `quotation`, `assistant_proposal`,
//!   `observation`, and `inference`.
//! - Repetition of one source adds ZERO independent support (`independent_support_count`
//!   deduplicates by canonical origin).
//! - An `assistant_proposal` NEVER becomes a user decision by repetition; rejected
//!   suggestions remain explicitly rejected.
//! - Supports project-scoped exceptions (#110 `ApplicabilityScope`), later reversals
//!   (`as_of` bitemporal resolution), and change-history timelines ("when did I change my mind?").
//! - Refreshes affected answers when evidence changes; surfaces uncertainty, conflicts,
//!   and stale coverage.
//! - Suppresses withdrawn/revoked sources IMMEDIATELY across derived views, cached
//!   summaries, and exports.
//! - Derived answers confer ZERO authority to act or publish (`authority_to_act: false`,
//!   `authority_to_publish: false`).

use crate::{
    bitemporal::{ApplicabilityScope, ScopeKind},
    codec::sha256_hex,
    librarian::{
        intersect_source_permissions, LibrarianAction, LibrarianGrant, SourceAccessBoundary,
    },
    local_conversations::load_local_index,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs;
use std::path::Path;

type Result<T> = std::result::Result<T, String>;

pub const DERIVED_VIEW_SCHEMA: &str = "memoria.derived_view.v1";

/// Strict epistemic classification of each source-linked claim (#119).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimAttribution {
    UserStatement,
    Quotation,
    AssistantProposal,
    Observation,
    Inference,
}

/// Disposition of a claim relative to user acceptance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimDisposition {
    #[default]
    Active,
    /// Explicitly rejected by the user (e.g., rejected assistant proposal).
    Rejected,
    /// Superseded by a later user decision in the same or narrower scope.
    Superseded,
}

/// Exact authorized source revision + span pointer for a single claim (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimSourceSpan {
    /// Canonical origin identifier (e.g., `client::account::thread::branch`).
    /// Multiple repetitions from the same `origin_id` count as 1 independent support!
    pub origin_id: String,
    pub source_id: String,
    pub revision: u32,
    pub turn_id: String,
    #[serde(default)]
    pub char_start: usize,
    #[serde(default)]
    pub char_end: usize,
    pub timestamp: i64,
    #[serde(default)]
    pub root_id: Option<String>,
}

/// A single source-linked claim contributing to a recurring question (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedClaim {
    pub claim_id: String,
    pub question_key: String,
    pub statement: String,
    pub attribution: ClaimAttribution,
    #[serde(default)]
    pub disposition: ClaimDisposition,
    #[serde(default)]
    pub scope: ApplicabilityScope,
    /// All evidence citations for this claim (deduplicated by `origin_id` for support!).
    pub evidence: Vec<ClaimSourceSpan>,
    /// Optional ID of an earlier claim that this claim explicitly reverses/supersedes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverses_claim_id: Option<String>,
    /// Optional sensitivity (0..=3).
    #[serde(default = "default_sens")]
    pub sensitivity: u8,
}

fn default_sens() -> u8 {
    1
}

/// Persistent offline store for derived recurring-question claims + cached summaries (#119, #158).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedViewStore {
    pub schema_version: String,
    pub evidence_epoch: u64,
    pub claims: Map<String, DerivedClaim>,
    /// Withdrawn source/origin/thread keys mirrored from #110/#116 for immediate suppression.
    pub withdrawn_sources: Set<String>,
    /// Cached summary answers invalidated automatically when `evidence_epoch` changes or on revocation.
    pub cached_answers: Map<String, DerivedQuestionAnswer>,
    /// Current observed corpus revision for coverage tracking (#158).
    #[serde(default)]
    pub corpus_revision: String,
    /// Origin provenance/lineage records keyed by `origin_id` for copy/cycle/reimport accounting (#158, #135).
    #[serde(default)]
    pub origin_lineage: Map<String, OriginLineageRecord>,
    /// Per-source access boundaries keyed by `origin_id` or `source_id` or `root::<root_id>` (#139).
    #[serde(default)]
    pub source_access: Map<String, SourceAccessBoundary>,
    /// Pinned recurring-question subscriptions tracking coverage beyond original citations (#158).
    #[serde(default)]
    pub pinned_questions: Map<String, PinnedQuestion>,
}

/// Provenance/lineage metadata for a single origin used to collapse copies, reimports,
/// and cyclic summaries and to flag unknown lineage (#158, #135).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginLineageRecord {
    pub origin_id: String,
    /// Upstream origins from which this origin was copied, reimported, or summarized.
    #[serde(default)]
    pub derived_from_origins: Vec<String>,
    /// True if this origin is a model/agent-generated summary or earlier PRISM output.
    #[serde(default)]
    pub is_generated_summary: bool,
    /// False if provenance is unknown or ambiguous (cannot prove independence!).
    #[serde(default = "default_true")]
    pub lineage_known: bool,
}

fn default_true() -> bool {
    true
}

/// Result of canonical origin accounting across a set of evidence spans (#158, #135).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginAccountingReport {
    /// Truly independent primary root origins (copies, reimports, and summaries collapsed).
    pub independent_origins: Set<String>,
    pub independent_support_count: usize,
    /// Origins whose independence cannot be proven (unknown lineage or pure summary cycle).
    pub uncertain_independence_origins: Set<String>,
    /// Number of spans transitively invalidated because a primary ancestor was withdrawn.
    pub withdrawn_transitive_count: usize,
    pub raw_span_count: usize,
}

/// Time semantics distinguishing a live current answer from a pinned historical as-of answer (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TimeSemantics {
    Current,
    AsOf {
        valid_at: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_at: Option<i64>,
    },
}

/// Freshness state of a pinned recurring answer (#158).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerFreshness {
    #[default]
    Fresh,
    Stale,
    Incomplete,
}

/// Pinned recurring-question subscription tracking coverage beyond original citations (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedQuestion {
    pub pin_id: String,
    pub question_key: String,
    #[serde(default)]
    pub scope: ApplicabilityScope,
    pub time_semantics: TimeSemantics,
    pub permitted_corpus_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_scope_digest: Option<String>,
    #[serde(default)]
    pub pinned_source_spans: Vec<ClaimSourceSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_answer: Option<DerivedQuestionAnswer>,
    #[serde(default)]
    pub freshness: AnswerFreshness,
    #[serde(default)]
    pub stale_reasons: Vec<String>,
    pub generation: u64,
    #[serde(default)]
    pub agent_interpretation_gaps: Vec<String>,
}

/// Structured delta describing what changed since the previous pinned evaluation and why (#158).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerChangeDelta {
    pub added_corroboration: Vec<String>,
    pub new_conflicts: Vec<String>,
    pub uncited_reversals: Vec<String>,
    pub withdrawn_evidence: Vec<String>,
    pub uncertain_independence: Vec<String>,
    pub coverage_changed_outside_citations: bool,
    pub summary_reasons: Vec<String>,
}

/// Bounded offline result of refreshing a pinned recurring question (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedRefreshResult {
    pub pin_id: String,
    pub freshness: AnswerFreshness,
    pub time_semantics: TimeSemantics,
    pub corpus_revision: String,
    pub generation: u64,
    pub answer: DerivedQuestionAnswer,
    pub delta: AnswerChangeDelta,
    pub agent_interpretation_gaps: Vec<String>,
    pub authority_to_act: bool,
    pub authority_to_publish: bool,
}

/// A single decision timeline event ("when did I change my mind?").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionChangeEvent {
    pub claim_id: String,
    pub timestamp: i64,
    pub statement: String,
    pub scope_kind: ScopeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_target: Option<String>,
    pub independent_support_count: usize,
    pub raw_mention_count: usize,
    pub reverses_claim_id: Option<String>,
    pub evidence: Vec<ClaimSourceSpan>,
}

/// Evaluated claim summary with exact attribution and independent support count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedClaimView {
    pub claim_id: String,
    pub statement: String,
    pub attribution: ClaimAttribution,
    pub disposition: ClaimDisposition,
    pub is_user_decision: bool,
    pub scope_kind: ScopeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_target: Option<String>,
    /// Deduplicated by `origin_id`: repeating the same source adds NO independent support!
    pub independent_support_count: usize,
    /// Raw mention count (telemetry only, NEVER used as support or truth).
    pub raw_mention_count: usize,
    pub latest_timestamp: i64,
    pub evidence: Vec<ClaimSourceSpan>,
}

/// Offline-readable answer to a recurring question (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedQuestionAnswer {
    pub schema_version: String,
    pub question_key: String,
    pub as_of: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Current effective user decision (ONLY from accepted `UserStatement`, NEVER from `AssistantProposal`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_decision: Option<EvaluatedClaimView>,
    /// Applicable project/domain/path exceptions overriding the general decision.
    pub scoped_exceptions: Vec<EvaluatedClaimView>,
    /// Unaccepted assistant proposals (explicitly separated from user decisions).
    pub proposals: Vec<EvaluatedClaimView>,
    /// Rejected proposals/claims (never silently treated as decisions).
    pub rejected_claims: Vec<EvaluatedClaimView>,
    /// Supporting observations, quotations, and inferences.
    pub supporting_context: Vec<EvaluatedClaimView>,
    /// Chronological history of user decisions & reversals ("when did I change my mind?").
    pub change_timeline: Vec<DecisionChangeEvent>,
    /// Conflicting active user decisions at the same scope level.
    pub conflicts: Vec<String>,
    /// Explicit uncertainty notes (e.g., no user decision yet, only proposals).
    pub uncertainty: Vec<String>,
    /// True if underlying index epoch advanced since cache was built or if evidence is stale.
    pub stale_coverage: bool,
    pub evidence_digest: String,
    /// Derived answers NEVER confer authority to act or publish (#119).
    pub authority_to_act: bool,
    pub authority_to_publish: bool,
}

/// Request to refresh, query, or revoke derived views (#119).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DerivedViewRequest {
    UpsertClaims {
        view_path: String,
        claims: Vec<DerivedClaim>,
    },
    RevokeSource {
        view_path: String,
        source_or_origin: String,
    },
    Query {
        view_path: String,
        #[serde(default)]
        index_dir: Option<String>,
        question_key: String,
        as_of: i64,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default = "default_sens")]
        max_sensitivity: u8,
        #[serde(default)]
        stale_after_secs: Option<i64>,
    },
    Export {
        view_path: String,
        #[serde(default)]
        index_dir: Option<String>,
        as_of: i64,
        #[serde(default = "default_sens")]
        max_sensitivity: u8,
    },
    AuthorizedQuery {
        view_path: String,
        #[serde(default)]
        index_dir: Option<String>,
        question_key: String,
        as_of: i64,
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        domain: Option<String>,
        grant: LibrarianGrant,
        #[serde(default)]
        delegated_for: Option<LibrarianGrant>,
        required_action: LibrarianAction,
        now: i64,
        #[serde(default)]
        stale_after_secs: Option<i64>,
    },
    AuthorizedExport {
        view_path: String,
        #[serde(default)]
        index_dir: Option<String>,
        as_of: i64,
        grant: LibrarianGrant,
        #[serde(default)]
        delegated_for: Option<LibrarianGrant>,
        now: i64,
    },
}

pub fn load_derived_view_store(view_path: &Path) -> Result<DerivedViewStore> {
    if !view_path.exists() {
        return Ok(DerivedViewStore {
            schema_version: DERIVED_VIEW_SCHEMA.to_string(),
            evidence_epoch: 1,
            claims: Map::new(),
            withdrawn_sources: Set::new(),
            cached_answers: Map::new(),
            corpus_revision: "rev-0".to_string(),
            origin_lineage: Map::new(),
            source_access: Map::new(),
            pinned_questions: Map::new(),
        });
    }
    let bytes = fs::read(view_path).map_err(|e| format!("read derived view failed: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse derived view failed: {e}"))
}

pub fn save_derived_view_store(view_path: &Path, store: &DerivedViewStore) -> Result<()> {
    let lock_dir = view_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(lock_dir).map_err(|e| format!("create dir failed: {e}"))?;
    let _lock = crate::archive::ArchiveLock::acquire(lock_dir)?;
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| format!("serialize failed: {e}"))?;
    crate::scale_store::atomic_write_bytes(view_path, &bytes)?;
    Ok(())
}

fn is_span_withdrawn(
    span: &ClaimSourceSpan,
    store_withdrawn: &Set<String>,
    index_withdrawn: &Set<String>,
) -> bool {
    let checks = [
        span.origin_id.as_str(),
        span.source_id.as_str(),
        span.turn_id.as_str(),
    ];
    for c in checks {
        if store_withdrawn.contains(c)
            || index_withdrawn.contains(c)
            || store_withdrawn.contains(&format!("thread::{c}"))
            || index_withdrawn.contains(&format!("thread::{c}"))
        {
            return true;
        }
    }
    if let Some(ref rid) = span.root_id {
        let rk = format!("root::{rid}");
        if store_withdrawn.contains(&rk) || index_withdrawn.contains(&rk) {
            return true;
        }
    }
    false
}

/// Evaluate a recurring question offline at timestamp `as_of` (#119).
pub fn evaluate_question(
    store: &DerivedViewStore,
    index_withdrawn: &Set<String>,
    question_key: &str,
    as_of: i64,
    project: Option<&str>,
    domain: Option<&str>,
    max_sensitivity: u8,
    stale_after_secs: Option<i64>,
) -> DerivedQuestionAnswer {
    let mut active_user_decisions: Vec<EvaluatedClaimView> = Vec::new();
    let mut scoped_exceptions: Vec<EvaluatedClaimView> = Vec::new();
    let mut proposals: Vec<EvaluatedClaimView> = Vec::new();
    let mut rejected_claims: Vec<EvaluatedClaimView> = Vec::new();
    let mut supporting_context: Vec<EvaluatedClaimView> = Vec::new();
    let mut change_timeline: Vec<DecisionChangeEvent> = Vec::new();
    let mut reversed_ids: Set<String> = Set::new();

    // Pass 1: filter eligible evidence spans as of `as_of`, excluding withdrawn sources & high sensitivity.
    let mut eligible_claims: Vec<(&DerivedClaim, Vec<ClaimSourceSpan>)> = Vec::new();
    for claim in store.claims.values() {
        if claim.question_key != question_key || claim.sensitivity > max_sensitivity {
            continue;
        }
        let valid_spans: Vec<ClaimSourceSpan> = claim
            .evidence
            .iter()
            .filter(|s| {
                s.timestamp <= as_of
                    && !is_span_withdrawn(s, &store.withdrawn_sources, index_withdrawn)
            })
            .cloned()
            .collect();
        if valid_spans.is_empty() {
            continue;
        }
        if !claim.scope.matches_context(domain, project, None) {
            continue;
        }
        if let Some(exp) = claim.scope.expires_at {
            if as_of >= exp {
                continue;
            }
        }
        if let Some(ref rev_id) = claim.reverses_claim_id {
            if claim.attribution == ClaimAttribution::UserStatement
                && claim.disposition == ClaimDisposition::Active
            {
                reversed_ids.insert(rev_id.clone());
            }
        }
        eligible_claims.push((claim, valid_spans));
    }

    let mut latest_evidence_ts = 0i64;
    let mut digest_input = String::new();

    for (claim, spans) in &eligible_claims {
        let acct = resolve_independent_origins(
            spans,
            &store.origin_lineage,
            &store.withdrawn_sources,
            index_withdrawn,
        );
        // If all spans were transitively invalidated by a withdrawn primary origin, skip this claim!
        if acct.independent_support_count == 0 && acct.uncertain_independence_origins.is_empty() {
            continue;
        }
        // Filter out any individual span whose transitive primary lineage was withdrawn (#308 Contract 4).
        let live_spans: Vec<ClaimSourceSpan> = spans
            .iter()
            .filter(|s| {
                let single = std::slice::from_ref(*s);
                let sa = resolve_independent_origins(
                    single,
                    &store.origin_lineage,
                    &store.withdrawn_sources,
                    index_withdrawn,
                );
                sa.independent_support_count > 0 || !sa.uncertain_independence_origins.is_empty()
            })
            .cloned()
            .collect();
        if live_spans.is_empty() {
            continue;
        }
        let independent_support_count = acct.independent_support_count;
        let raw_mention_count = live_spans.len();
        let latest_ts = live_spans.iter().map(|s| s.timestamp).max().unwrap_or(0);
        if latest_ts > latest_evidence_ts {
            latest_evidence_ts = latest_ts;
        }
        digest_input.push_str(&format!(
            "{}:{}:{}:{}\n",
            claim.claim_id, latest_ts, independent_support_count, raw_mention_count
        ));

        let effective_disp = if reversed_ids.contains(&claim.claim_id) {
            ClaimDisposition::Superseded
        } else {
            claim.disposition
        };

        // Strict invariant: ONLY an active/non-rejected `UserStatement` is a user decision!
        // Repetition of an `AssistantProposal` NEVER promotes it to a user decision.
        let is_user_decision = claim.attribution == ClaimAttribution::UserStatement
            && effective_disp == ClaimDisposition::Active;

        let view = EvaluatedClaimView {
            claim_id: claim.claim_id.clone(),
            statement: claim.statement.clone(),
            attribution: claim.attribution,
            disposition: effective_disp,
            is_user_decision,
            scope_kind: claim.scope.kind,
            scope_target: claim.scope.target.clone(),
            independent_support_count,
            raw_mention_count,
            latest_timestamp: latest_ts,
            evidence: live_spans.clone(),
        };

        if claim.attribution == ClaimAttribution::UserStatement
            && claim.disposition != ClaimDisposition::Rejected
        {
            change_timeline.push(DecisionChangeEvent {
                claim_id: claim.claim_id.clone(),
                timestamp: latest_ts,
                statement: claim.statement.clone(),
                scope_kind: claim.scope.kind,
                scope_target: claim.scope.target.clone(),
                independent_support_count,
                raw_mention_count,
                reverses_claim_id: claim.reverses_claim_id.clone(),
                evidence: live_spans,
            });
        }

        if effective_disp == ClaimDisposition::Rejected {
            rejected_claims.push(view);
        } else if is_user_decision {
            if claim.scope.kind > ScopeKind::Global {
                scoped_exceptions.push(view);
            } else {
                active_user_decisions.push(view);
            }
        } else if claim.attribution == ClaimAttribution::AssistantProposal {
            proposals.push(view);
        } else if effective_disp == ClaimDisposition::Active {
            supporting_context.push(view);
        }
    }

    change_timeline.sort_by_key(|e| (e.timestamp, e.claim_id.clone()));
    active_user_decisions.sort_by(|a, b| {
        b.latest_timestamp.cmp(&a.latest_timestamp).then_with(|| {
            b.independent_support_count
                .cmp(&a.independent_support_count)
        })
    });
    scoped_exceptions.sort_by(|a, b| {
        b.scope_kind
            .specificity()
            .cmp(&a.scope_kind.specificity())
            .then_with(|| b.latest_timestamp.cmp(&a.latest_timestamp))
    });

    let mut conflicts = Vec::new();
    if active_user_decisions.len() > 1 {
        conflicts.push(format!(
            "{} active global user decisions exist for '{}' without explicit supersession",
            active_user_decisions.len(),
            question_key
        ));
    }

    // Effective current decision: most specific active scoped exception if present, else latest global user decision.
    let current_decision = scoped_exceptions
        .first()
        .cloned()
        .or_else(|| active_user_decisions.first().cloned());

    let mut uncertainty = Vec::new();
    if current_decision.is_none() {
        if !proposals.is_empty() {
            uncertainty.push(
                "No user decision recorded; only unconfirmed assistant proposals exist (suggestions are not decisions).".to_string(),
            );
        } else if !rejected_claims.is_empty() {
            uncertainty.push(
                "Prior proposals were explicitly rejected; no active decision exists.".to_string(),
            );
        } else {
            uncertainty
                .push("No authorized supporting evidence found as of requested time.".to_string());
        }
    }
    if !conflicts.is_empty() {
        uncertainty.push("Conflicting active decisions require human resolution.".to_string());
    }

    let stale_coverage = match stale_after_secs {
        Some(limit) if latest_evidence_ts > 0 => as_of.saturating_sub(latest_evidence_ts) > limit,
        _ => false,
    };

    DerivedQuestionAnswer {
        schema_version: DERIVED_VIEW_SCHEMA.to_string(),
        question_key: question_key.to_string(),
        as_of,
        project: project.map(str::to_string),
        current_decision,
        scoped_exceptions,
        proposals,
        rejected_claims,
        supporting_context,
        change_timeline,
        conflicts,
        uncertainty,
        stale_coverage,
        evidence_digest: sha256_hex(digest_input.as_bytes()),
        authority_to_act: false,
        authority_to_publish: false,
    }
}

/// Dispatch derived view operations (upsert/refresh, immediate revocation, offline query, export).
pub fn handle_derived_view(req: &DerivedViewRequest) -> Result<serde_json::Value> {
    match req {
        DerivedViewRequest::UpsertClaims { view_path, claims } => {
            let path = Path::new(view_path);
            let mut store = load_derived_view_store(path)?;
            for claim in claims {
                store.claims.insert(claim.claim_id.clone(), claim.clone());
            }
            store.evidence_epoch += 1;
            // Invalidate cached summaries whenever evidence changes!
            store.cached_answers.clear();
            save_derived_view_store(path, &store)?;
            Ok(serde_json::json!({
                "status": "ok",
                "evidence_epoch": store.evidence_epoch,
                "total_claims": store.claims.len(),
                "cached_answers_invalidated": true
            }))
        }
        DerivedViewRequest::RevokeSource {
            view_path,
            source_or_origin,
        } => {
            let path = Path::new(view_path);
            let mut store = load_derived_view_store(path)?;
            store.withdrawn_sources.insert(source_or_origin.clone());
            // Immediately purge directly and transitively withdrawn spans from stored claims and invalidate cached/pinned views (#308 Contract 4)!
            let empty_idx = Set::new();
            let lineage = store.origin_lineage.clone();
            let withdrawn = store.withdrawn_sources.clone();
            for claim in store.claims.values_mut() {
                claim.evidence.retain(|s| {
                    let direct_match = s.origin_id == *source_or_origin
                        || s.source_id == *source_or_origin
                        || s.turn_id == *source_or_origin
                        || s.root_id.as_deref() == Some(source_or_origin.as_str());
                    if direct_match || is_span_withdrawn(s, &withdrawn, &empty_idx) {
                        return false;
                    }
                    let single = std::slice::from_ref(s);
                    let sa = resolve_independent_origins(single, &lineage, &withdrawn, &empty_idx);
                    sa.independent_support_count > 0 || !sa.uncertain_independence_origins.is_empty()
                });
            }
            store.claims.retain(|_, c| !c.evidence.is_empty());
            store.cached_answers.clear();
            store.evidence_epoch += 1;
            let mut invalidated_pins = 0usize;
            for pin in store.pinned_questions.values_mut() {
                if pin.time_semantics == TimeSemantics::Current {
                    pin.freshness = AnswerFreshness::Stale;
                    let reason = format!("source_revoked:{source_or_origin}");
                    if !pin.stale_reasons.contains(&reason) {
                        pin.stale_reasons.push(reason);
                    }
                    invalidated_pins += 1;
                }
            }
            save_derived_view_store(path, &store)?;
            Ok(serde_json::json!({
                "status": "revoked",
                "evidence_epoch": store.evidence_epoch,
                "remaining_claims": store.claims.len(),
                "invalidated_pinned_questions": invalidated_pins,
                "cached_summaries_purged": true
            }))
        }
        DerivedViewRequest::Query {
            view_path,
            index_dir,
            question_key,
            as_of,
            project,
            domain,
            max_sensitivity,
            stale_after_secs,
        } => {
            let path = Path::new(view_path);
            let store = load_derived_view_store(path)?;
            // Fail closed when `index_dir` is specified so withdrawal checks are never silently skipped (#200).
            let index_withdrawn = match index_dir.as_deref() {
                Some(d) => load_local_index(Path::new(d))?.0.withdrawn_keys,
                None => Set::new(),
            };

            let answer = evaluate_question(
                &store,
                &index_withdrawn,
                question_key,
                *as_of,
                project.as_deref(),
                domain.as_deref(),
                *max_sensitivity,
                *stale_after_secs,
            );
            serde_json::to_value(&answer).map_err(|e| e.to_string())
        }
        DerivedViewRequest::Export {
            view_path,
            index_dir,
            as_of,
            max_sensitivity,
        } => {
            let path = Path::new(view_path);
            let store = load_derived_view_store(path)?;
            // Fail closed when `index_dir` is specified so withdrawal checks are never silently skipped (#200).
            let index_withdrawn = match index_dir.as_deref() {
                Some(d) => load_local_index(Path::new(d))?.0.withdrawn_keys,
                None => Set::new(),
            };

            let question_keys: Set<&str> = store
                .claims
                .values()
                .map(|c| c.question_key.as_str())
                .collect();
            let mut exported = Vec::new();
            for qk in question_keys {
                let ans = evaluate_question(
                    &store,
                    &index_withdrawn,
                    qk,
                    *as_of,
                    None,
                    None,
                    *max_sensitivity,
                    None,
                );
                if ans.current_decision.is_some()
                    || !ans.proposals.is_empty()
                    || !ans.supporting_context.is_empty()
                {
                    exported.push(ans);
                }
            }
            Ok(serde_json::json!({
                "schema_version": DERIVED_VIEW_SCHEMA,
                "mediation_mode": "owner_local_unmediated",
                "as_of": as_of,
                "exported_questions": exported,
                "authority_to_act": false,
                "authority_to_publish": false
            }))
        }
        DerivedViewRequest::AuthorizedQuery {
            view_path,
            index_dir,
            question_key,
            as_of,
            project,
            domain,
            grant,
            delegated_for,
            required_action,
            now,
            stale_after_secs,
        } => {
            let path = Path::new(view_path);
            let store = load_derived_view_store(path)?;
            let index_withdrawn = match index_dir.as_deref() {
                Some(d) => load_local_index(Path::new(d))?.0.withdrawn_keys,
                None => Set::new(),
            };
            let effective = match delegated_for {
                Some(req_grant) => grant.intersect_with_requesting_caller(req_grant),
                None => grant.clone(),
            };
            let answer = evaluate_question_authorized(
                &store,
                &index_withdrawn,
                question_key,
                *as_of,
                project.as_deref(),
                domain.as_deref(),
                &effective,
                *required_action,
                *now,
                *stale_after_secs,
            );
            serde_json::to_value(&answer).map_err(|e| e.to_string())
        }
        DerivedViewRequest::AuthorizedExport {
            view_path,
            index_dir,
            as_of,
            grant,
            delegated_for,
            now,
        } => {
            let path = Path::new(view_path);
            let store = load_derived_view_store(path)?;
            let index_withdrawn = match index_dir.as_deref() {
                Some(d) => load_local_index(Path::new(d))?.0.withdrawn_keys,
                None => Set::new(),
            };
            let effective = match delegated_for {
                Some(req_grant) => grant.intersect_with_requesting_caller(req_grant),
                None => grant.clone(),
            };
            Ok(export_authorized_views(
                &store,
                &index_withdrawn,
                *as_of,
                &effective,
                *now,
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// #158 + #139: Canonical Origin Accounting, Pinned Coverage, CAS Refresh, Grant Gating
// ---------------------------------------------------------------------------

fn normalize_lineage_ref(raw: &str) -> &str {
    let trimmed = raw.trim();
    for prefix in [
        "derived_from:",
        "recalled_from:",
        "origin_lineage:",
        "transcript_capture:",
        "echo_of:",
        "paraphrase_of:",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim();
        }
    }
    trimmed
}

fn origin_is_withdrawn(
    origin: &str,
    store_withdrawn: &Set<String>,
    index_withdrawn: &Set<String>,
) -> bool {
    let norm = normalize_lineage_ref(origin);
    store_withdrawn.contains(origin)
        || index_withdrawn.contains(origin)
        || store_withdrawn.contains(norm)
        || index_withdrawn.contains(norm)
        || store_withdrawn.contains(&format!("thread::{origin}"))
        || index_withdrawn.contains(&format!("thread::{origin}"))
        || store_withdrawn.contains(&format!("thread::{norm}"))
        || index_withdrawn.contains(&format!("thread::{norm}"))
}

/// Resolve transitive canonical primary origins for a slice of evidence spans (#158, #135).
///
/// Guarantees:
/// - 20 copies, reimports, or generated summaries of one observation collapse to 1 independent origin.
/// - Cyclic summaries (`A -> B -> A`) NEVER inflate support; without an external primary root they
///   are marked uncertain independence.
/// - Unknown/ambiguous lineage (`lineage_known == false`, empty, or `"unknown"`) NEVER proves
///   independence and is recorded in `uncertain_independence_origins`.
/// - Withdrawing a primary observation transitively invalidates all copies and generated summaries
///   derived from it (copies CANNOT restore withdrawn support!).
pub fn resolve_independent_origins(
    spans: &[ClaimSourceSpan],
    lineage_map: &Map<String, OriginLineageRecord>,
    store_withdrawn: &Set<String>,
    index_withdrawn: &Set<String>,
) -> OriginAccountingReport {
    let mut report = OriginAccountingReport {
        raw_span_count: spans.len(),
        ..Default::default()
    };

    for span in spans {
        if is_span_withdrawn(span, store_withdrawn, index_withdrawn) {
            report.withdrawn_transitive_count += 1;
            continue;
        }
        let oid = span.origin_id.trim();
        if oid.is_empty() || oid.eq_ignore_ascii_case("unknown") || oid.starts_with("unknown:") {
            report
                .uncertain_independence_origins
                .insert(if oid.is_empty() {
                    "unknown".to_string()
                } else {
                    oid.to_string()
                });
            continue;
        }

        // BFS/DFS through `derived_from_origins` with cycle detection.
        let mut stack = vec![oid.to_string()];
        let mut visited = Set::new();
        let mut roots = Set::new();
        let mut saw_withdrawn = false;
        let mut saw_unknown = false;
        let mut saw_cycle_only = false;

        while let Some(cur) = stack.pop() {
            if origin_is_withdrawn(&cur, store_withdrawn, index_withdrawn) {
                saw_withdrawn = true;
                break;
            }
            if !visited.insert(cur.clone()) {
                saw_cycle_only = true;
                continue;
            }
            if cur.trim().is_empty()
                || cur.eq_ignore_ascii_case("unknown")
                || cur.starts_with("unknown:")
            {
                saw_unknown = true;
                continue;
            }
            if let Some(rec) = lineage_map.get(&cur) {
                if !rec.lineage_known {
                    saw_unknown = true;
                    continue;
                }
                if rec.derived_from_origins.is_empty() {
                    if rec.is_generated_summary {
                        // A generated summary with no known primary origin cannot prove independence.
                        saw_unknown = true;
                    } else {
                        roots.insert(cur);
                    }
                } else {
                    for raw_parent in &rec.derived_from_origins {
                        let parent = normalize_lineage_ref(raw_parent);
                        if origin_is_withdrawn(parent, store_withdrawn, index_withdrawn) {
                            saw_withdrawn = true;
                            break;
                        }
                        if visited.contains(parent) {
                            saw_cycle_only = true;
                        } else {
                            stack.push(parent.to_string());
                        }
                    }
                    if saw_withdrawn {
                        break;
                    }
                }
            } else {
                // Leaf primary origin with known identity.
                roots.insert(cur);
            }
        }

        if saw_withdrawn {
            report.withdrawn_transitive_count += 1;
        } else if !roots.is_empty() {
            for r in roots {
                report.independent_origins.insert(r);
            }
        } else if saw_unknown || saw_cycle_only {
            report
                .uncertain_independence_origins
                .insert(oid.to_string());
        }
    }

    report.independent_support_count = report.independent_origins.len();
    report
}

fn span_access_boundary(
    span: &ClaimSourceSpan,
    claim: &DerivedClaim,
    store: &DerivedViewStore,
) -> SourceAccessBoundary {
    if let Some(b) = store.source_access.get(&span.origin_id) {
        return b.clone();
    }
    if let Some(b) = store.source_access.get(&span.source_id) {
        return b.clone();
    }
    if let Some(ref rid) = span.root_id {
        if let Some(b) = store.source_access.get(&format!("root::{rid}")) {
            return b.clone();
        }
    }
    SourceAccessBoundary {
        store_id: None,
        root_id: span.root_id.clone(),
        project: match claim.scope.kind {
            ScopeKind::Repository => claim.scope.target.clone(),
            _ => None,
        },
        is_personal: false,
        sensitivity: claim.sensitivity,
        allowed_audiences: Vec::new(),
        audience_intersection_empty: false,
        constituent_boundaries: Vec::new(),
    }
}

/// Evaluate a recurring question strictly under a `#139` `LibrarianGrant` BEFORE ranking,
/// explanation generation, or delivery. Enforces the intersection of permissions across ALL
/// supporting sources of each derived claim and emits zero hidden-source counts or hints
/// (canary non-interference, #199).
///
/// Fail-closed declassification rule (#199): a derived claim is admitted ONLY if its
/// evidence set is non-empty AND **every** supporting span is permitted by `grant` at `now`
/// (and their full conjunctive `intersect_source_permissions` boundary is permitted).
/// Stripping citations from a mixed-dependency claim statement is NOT safe declassification.
pub fn evaluate_question_authorized(
    store: &DerivedViewStore,
    index_withdrawn: &Set<String>,
    question_key: &str,
    as_of: i64,
    project: Option<&str>,
    domain: Option<&str>,
    grant: &LibrarianGrant,
    required_action: LibrarianAction,
    now: i64,
    stale_after_secs: Option<i64>,
) -> DerivedQuestionAnswer {
    // Filter a shallow clone of store to ONLY claims whose COMPLETE evidence closure is
    // permitted by `grant` at `now`.
    // Zero-leakage: denied claims are completely absent before evaluation so rankings,
    // counts, explanations, conflicts, and digests are identical to a store without them!
    let mut filtered = DerivedViewStore {
        schema_version: store.schema_version.clone(),
        evidence_epoch: store.evidence_epoch,
        claims: Map::new(),
        withdrawn_sources: store.withdrawn_sources.clone(),
        cached_answers: Map::new(),
        corpus_revision: store.corpus_revision.clone(),
        origin_lineage: store.origin_lineage.clone(),
        source_access: store.source_access.clone(),
        pinned_questions: Map::new(),
    };

    if now < grant.expires_at
        && !grant.denied_by_empty_intersection
        && grant.allowed_actions.contains(&required_action)
    {
        for (cid, claim) in &store.claims {
            if claim.question_key != question_key || claim.evidence.is_empty() {
                continue;
            }
            let boundaries: Vec<SourceAccessBoundary> = claim
                .evidence
                .iter()
                .map(|s| span_access_boundary(s, claim, store))
                .collect();
            // Fail closed: EVERY supporting span must be permitted; never clone a
            // mixed-dependency statement after dropping denied citations (#199).
            if !boundaries
                .iter()
                .all(|b| grant.permits_source(b, now, required_action))
            {
                continue;
            }
            let intersected = intersect_source_permissions(&boundaries);
            if !grant.permits_source(&intersected, now, required_action) {
                continue;
            }
            filtered.claims.insert(cid.clone(), claim.clone());
        }
    }

    evaluate_question(
        &filtered,
        index_withdrawn,
        question_key,
        as_of,
        project,
        domain,
        grant.max_sensitivity,
        stale_after_secs,
    )
}

/// Pin a recurring question with scope, time semantics (`Current` vs `AsOf`),
/// permitted corpus revision, and initial source spans (#158).
#[allow(clippy::too_many_arguments)]
pub fn pin_recurring_question(
    store: &mut DerivedViewStore,
    index_withdrawn: &Set<String>,
    pin_id: &str,
    question_key: &str,
    scope: ApplicabilityScope,
    time_semantics: TimeSemantics,
    grant: Option<&LibrarianGrant>,
    now: i64,
    stale_after_secs: Option<i64>,
) -> PinnedQuestion {
    let eval_as_of = match &time_semantics {
        TimeSemantics::Current => now,
        TimeSemantics::AsOf { valid_at, .. } => *valid_at,
    };
    let proj = match scope.kind {
        ScopeKind::Repository => scope.target.as_deref(),
        _ => None,
    };
    let dom = match scope.kind {
        ScopeKind::Domain => scope.target.as_deref(),
        _ => None,
    };
    let answer = match grant {
        Some(g) => evaluate_question_authorized(
            store,
            index_withdrawn,
            question_key,
            eval_as_of,
            proj,
            dom,
            g,
            LibrarianAction::Disclose,
            now,
            stale_after_secs,
        ),
        None => evaluate_question(
            store,
            index_withdrawn,
            question_key,
            eval_as_of,
            proj,
            dom,
            1,
            stale_after_secs,
        ),
    };

    let mut pinned_spans = Vec::new();
    if let Some(ref dec) = answer.current_decision {
        pinned_spans.extend(dec.evidence.clone());
    }
    for ex in &answer.scoped_exceptions {
        pinned_spans.extend(ex.evidence.clone());
    }

    let pin = PinnedQuestion {
        pin_id: pin_id.to_string(),
        question_key: question_key.to_string(),
        scope,
        time_semantics,
        permitted_corpus_revision: store.corpus_revision.clone(),
        grant_scope_digest: grant.map(LibrarianGrant::scope_digest),
        pinned_source_spans: pinned_spans,
        last_answer: Some(answer),
        freshness: AnswerFreshness::Fresh,
        stale_reasons: Vec::new(),
        generation: store.evidence_epoch,
        agent_interpretation_gaps: Vec::new(),
    };
    store
        .pinned_questions
        .insert(pin_id.to_string(), pin.clone());
    pin
}

/// Notify pinned questions that the underlying corpus changed (additions, edits, deletions,
/// branch divergence, reverted files, or grant changes) — including evidence OUTSIDE the
/// original citations (#158). Uses conservative invalidation when affected keys are unknown.
pub fn record_corpus_change(
    store: &mut DerivedViewStore,
    new_corpus_revision: &str,
    affected_question_keys: Option<&[String]>,
    change_reason: &str,
    grant_changed: bool,
) -> Vec<String> {
    store.corpus_revision = new_corpus_revision.to_string();
    store.evidence_epoch += 1;
    store.cached_answers.clear();

    let mut invalidated = Vec::new();
    for (pin_id, pin) in store.pinned_questions.iter_mut() {
        let key_affected = match affected_question_keys {
            None => true, // Conservative invalidation when impact is unknown (#158).
            Some(keys) => keys.iter().any(|k| k == &pin.question_key),
        };
        if !key_affected && !grant_changed {
            continue;
        }
        // Distinguish `Current` answers from pinned historical `AsOf` answers (#158):
        // An `AsOf` pin is ONLY invalidated by grant changes or historical/late-evidence changes,
        // whereas a `Current` pin is invalidated by any in-scope corpus change!
        let should_invalidate = match pin.time_semantics {
            TimeSemantics::Current => true,
            TimeSemantics::AsOf { .. } => {
                grant_changed
                    || change_reason.contains("late_evidence")
                    || change_reason.contains("withdrawal")
                    || change_reason.contains("reverted")
                    || affected_question_keys.is_none()
            }
        };
        if should_invalidate {
            pin.freshness = AnswerFreshness::Stale;
            if !pin.stale_reasons.iter().any(|r| r == change_reason) {
                pin.stale_reasons.push(change_reason.to_string());
            }
            invalidated.push(pin_id.clone());
        }
    }
    invalidated
}

/// Refresh a pinned recurring question with CAS fencing (`expected_evidence_epoch`) to reject
/// stale writes when an interruption, concurrent update, or mid-refresh withdrawal occurred (#158, #139).
#[allow(clippy::too_many_arguments)]
pub fn refresh_pinned_question_cas(
    store: &mut DerivedViewStore,
    index_withdrawn: &Set<String>,
    pin_id: &str,
    expected_evidence_epoch: u64,
    grant: Option<&LibrarianGrant>,
    now: i64,
    stale_after_secs: Option<i64>,
) -> Result<PinnedRefreshResult> {
    if store.evidence_epoch != expected_evidence_epoch {
        return Err(format!(
            "stale_write_rejected: store evidence_epoch {} != expected {}",
            store.evidence_epoch, expected_evidence_epoch
        ));
    }
    let Some(prev_pin) = store.pinned_questions.get(pin_id).cloned() else {
        return Err(format!("unknown pin_id: {pin_id}"));
    };

    let eval_as_of = match &prev_pin.time_semantics {
        TimeSemantics::Current => now,
        TimeSemantics::AsOf { valid_at, .. } => *valid_at,
    };
    let proj = match prev_pin.scope.kind {
        ScopeKind::Repository => prev_pin.scope.target.as_deref(),
        _ => None,
    };
    let dom = match prev_pin.scope.kind {
        ScopeKind::Domain => prev_pin.scope.target.as_deref(),
        _ => None,
    };

    let new_answer = match grant {
        Some(g) => evaluate_question_authorized(
            store,
            index_withdrawn,
            &prev_pin.question_key,
            eval_as_of,
            proj,
            dom,
            g,
            LibrarianAction::Disclose,
            now,
            stale_after_secs,
        ),
        None => evaluate_question(
            store,
            index_withdrawn,
            &prev_pin.question_key,
            eval_as_of,
            proj,
            dom,
            1,
            stale_after_secs,
        ),
    };

    // Build structured "what changed and why" delta (strictly from permitted answers — zero hidden canary hints!).
    let mut delta = AnswerChangeDelta::default();
    let prev_dec_id = prev_pin
        .last_answer
        .as_ref()
        .and_then(|a| a.current_decision.as_ref())
        .map(|d| d.claim_id.clone());
    let new_dec_id = new_answer
        .current_decision
        .as_ref()
        .map(|d| d.claim_id.clone());

    let prev_span_ids: Set<String> = prev_pin
        .pinned_source_spans
        .iter()
        .map(|s| format!("{}::{}", s.origin_id, s.turn_id))
        .collect();
    let mut new_spans = Vec::new();
    if let Some(ref d) = new_answer.current_decision {
        new_spans.extend(d.evidence.clone());
    }
    for ex in &new_answer.scoped_exceptions {
        new_spans.extend(ex.evidence.clone());
    }
    let new_span_ids: Set<String> = new_spans
        .iter()
        .map(|s| format!("{}::{}", s.origin_id, s.turn_id))
        .collect();

    if prev_dec_id != new_dec_id {
        if let Some(ref nd) = new_answer.current_decision {
            if prev_dec_id.is_some() {
                delta.uncited_reversals.push(format!(
                    "Decision changed to '{}' ({})",
                    nd.claim_id, nd.statement
                ));
                delta.coverage_changed_outside_citations = true;
                delta
                    .summary_reasons
                    .push("uncited_reversal_detected".to_string());
            } else {
                delta.added_corroboration.push(format!(
                    "New active decision '{}' ({})",
                    nd.claim_id, nd.statement
                ));
                delta
                    .summary_reasons
                    .push("new_decision_captured".to_string());
            }
        } else if prev_dec_id.is_some() {
            delta.withdrawn_evidence.push(
                "Previously active decision is no longer supported by permitted evidence."
                    .to_string(),
            );
            delta
                .summary_reasons
                .push("prior_decision_removed_or_inapplicable".to_string());
        }
    } else if let (Some(prev_d), Some(new_d)) = (
        prev_pin
            .last_answer
            .as_ref()
            .and_then(|a| a.current_decision.as_ref()),
        new_answer.current_decision.as_ref(),
    ) {
        if new_d.independent_support_count > prev_d.independent_support_count {
            delta.added_corroboration.push(format!(
                "Independent support for '{}' increased from {} to {}",
                new_d.claim_id, prev_d.independent_support_count, new_d.independent_support_count
            ));
            delta
                .summary_reasons
                .push("new_independent_corroboration".to_string());
        }
    }

    if !new_span_ids.is_subset(&prev_span_ids) {
        delta.coverage_changed_outside_citations = true;
    }
    for c in &new_answer.conflicts {
        delta.new_conflicts.push(c.clone());
        delta
            .summary_reasons
            .push("conflicting_evidence".to_string());
    }

    // Check uncertain independence on active permitted claims for this question.
    for claim in store.claims.values() {
        if claim.question_key != prev_pin.question_key {
            continue;
        }
        let permitted_spans: Vec<ClaimSourceSpan> = match grant {
            Some(g) => claim
                .evidence
                .iter()
                .filter(|s| {
                    let b = span_access_boundary(s, claim, store);
                    g.permits_source(&b, now, LibrarianAction::Disclose)
                })
                .cloned()
                .collect(),
            None => claim.evidence.clone(),
        };
        let acct = resolve_independent_origins(
            &permitted_spans,
            &store.origin_lineage,
            &store.withdrawn_sources,
            index_withdrawn,
        );
        for u in acct.uncertain_independence_origins {
            delta.uncertain_independence.push(format!(
                "claim '{}' has uncertain lineage origin '{}'",
                claim.claim_id, u
            ));
        }
    }

    let mut agent_gaps = Vec::new();
    if !new_answer.conflicts.is_empty() {
        agent_gaps.push(
            "Conflicting active decisions exist; an agent or human must adjudicate without fabricating reconciled prose.".to_string(),
        );
    }
    if new_answer.current_decision.is_none() && !new_answer.proposals.is_empty() {
        agent_gaps.push(
            "Only unconfirmed assistant proposals exist; agent/user confirmation required."
                .to_string(),
        );
    }
    if !delta.uncertain_independence.is_empty() {
        agent_gaps.push(
            "Some supporting spans have unknown or cyclic lineage; independent support cannot be proven.".to_string(),
        );
    }

    let freshness = if !agent_gaps.is_empty() || new_answer.stale_coverage {
        AnswerFreshness::Incomplete
    } else {
        AnswerFreshness::Fresh
    };

    let next_gen = prev_pin.generation + 1;
    let updated_pin = PinnedQuestion {
        pin_id: prev_pin.pin_id.clone(),
        question_key: prev_pin.question_key.clone(),
        scope: prev_pin.scope.clone(),
        time_semantics: prev_pin.time_semantics.clone(),
        permitted_corpus_revision: store.corpus_revision.clone(),
        grant_scope_digest: grant.map(LibrarianGrant::scope_digest),
        pinned_source_spans: new_spans,
        last_answer: Some(new_answer.clone()),
        freshness,
        stale_reasons: Vec::new(),
        generation: next_gen,
        agent_interpretation_gaps: agent_gaps.clone(),
    };
    store
        .pinned_questions
        .insert(prev_pin.pin_id.clone(), updated_pin);

    Ok(PinnedRefreshResult {
        pin_id: prev_pin.pin_id,
        freshness,
        time_semantics: prev_pin.time_semantics,
        corpus_revision: store.corpus_revision.clone(),
        generation: next_gen,
        answer: new_answer,
        delta,
        agent_interpretation_gaps: agent_gaps,
        authority_to_act: false,
        authority_to_publish: false,
    })
}

/// Export authorized derived views strictly under a `#139` `LibrarianGrant` (`Export` action).
/// Zero-leakage: denied/withdrawn/canary questions produce ZERO entries, ZERO counts, and ZERO hints.
pub fn export_authorized_views(
    store: &DerivedViewStore,
    index_withdrawn: &Set<String>,
    as_of: i64,
    grant: &LibrarianGrant,
    now: i64,
) -> serde_json::Value {
    let mut exported = Vec::new();
    if now < grant.expires_at && grant.allowed_actions.contains(&LibrarianAction::Export) {
        let question_keys: Set<&str> = store
            .claims
            .values()
            .map(|c| c.question_key.as_str())
            .collect();
        for qk in question_keys {
            let ans = evaluate_question_authorized(
                store,
                index_withdrawn,
                qk,
                as_of,
                None,
                None,
                grant,
                LibrarianAction::Export,
                now,
                None,
            );
            if ans.current_decision.is_some()
                || !ans.proposals.is_empty()
                || !ans.supporting_context.is_empty()
            {
                exported.push(ans);
            }
        }
    }
    serde_json::json!({
        "schema_version": DERIVED_VIEW_SCHEMA,
        "as_of": as_of,
        "audience": grant.audience,
        "exported_questions": exported,
        "authority_to_act": false,
        "authority_to_publish": false
    })
}

// ---------------------------------------------------------------------------
// #243 + #244: Recursive Anti-Contamination Lineage, Model-Free Echo/Paraphrase
// Detector, and Single-Origin Withdrawal Preserving Independent Support
// ---------------------------------------------------------------------------

pub const ECHO_TOKEN_JACCARD_THRESHOLD: f64 = 0.45;
pub const ECHO_TOKEN_CONTAINMENT_THRESHOLD: f64 = 0.65;
pub const ECHO_SHINGLE3_OVERLAP_THRESHOLD: f64 = 0.50;

/// Deterministic, model-free echo/paraphrase similarity breakdown (#243, #244).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct EchoSimilarity {
    pub token_jaccard: f64,
    pub token_containment: f64,
    pub shingle3_overlap: f64,
    pub echo_suspected: bool,
}

fn is_echo_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "and"
            | "are"
            | "as"
            | "at"
            | "be"
            | "by"
            | "for"
            | "from"
            | "had"
            | "has"
            | "have"
            | "in"
            | "into"
            | "is"
            | "it"
            | "its"
            | "of"
            | "on"
            | "or"
            | "our"
            | "per"
            | "that"
            | "the"
            | "their"
            | "they"
            | "this"
            | "to"
            | "us"
            | "via"
            | "was"
            | "we"
            | "were"
            | "with"
    )
}

fn normalized_content_stems(text: &str) -> Vec<String> {
    crate::retrieval::tokenize(text)
        .into_iter()
        .filter(|t| !is_echo_stopword(t))
        .map(|t| crate::retrieval::stem_token(&t))
        .filter(|t| !t.is_empty())
        .collect()
}

fn normalized_char_shingles3(stems: &[String]) -> Set<String> {
    let joined = stems.join(" ");
    let chars: Vec<char> = joined.chars().collect();
    let mut out = Set::new();
    if chars.len() < 3 {
        if !joined.is_empty() {
            out.insert(joined);
        }
        return out;
    }
    for win in chars.windows(3) {
        let mut s = String::with_capacity(6);
        for &c in win {
            s.push(c);
        }
        out.insert(s);
    }
    out
}

/// Returns `true` when `source` indicates an agent, assistant, transcript, recalled-memory,
/// or derived secondary channel rather than an independent primary observation.
pub fn is_secondary_or_transcript_source(source: &str) -> bool {
    let low = source.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    const SECONDARY_PREFIXES: &[&str] = &[
        "agent:",
        "agent-",
        "assistant:",
        "assistant-",
        "transcript:",
        "transcript-",
        "recalled:",
        "recalled-",
        "recall:",
        "session:",
        "session-",
        "chat-log:",
        "chat_log:",
        "summary:",
        "echo:",
        "paraphrase:",
        "mcp-recall:",
        "secondary:",
        "derived:",
    ];
    if SECONDARY_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    low.contains("transcript_capture")
        || low.contains("recalled_from")
        || low.contains("session-transcript")
        || low.contains("chat-transcript")
        || low.contains("agent-replay")
        || low.contains("memory-recall")
        || low.contains("paraphrase")
}

/// Pure, deterministic, model-free echo/paraphrase overlap detector using stemmed
/// content-token Jaccard, containment, and normalized 3-shingle Dice overlap (#243, #244).
pub fn compute_text_echo_similarity(primary_text: &str, candidate_text: &str) -> EchoSimilarity {
    let norm_a = primary_text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let norm_b = candidate_text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if norm_a.is_empty() || norm_b.is_empty() {
        return EchoSimilarity {
            token_jaccard: 0.0,
            token_containment: 0.0,
            shingle3_overlap: 0.0,
            echo_suspected: false,
        };
    }
    if norm_a == norm_b {
        return EchoSimilarity {
            token_jaccard: 1.0,
            token_containment: 1.0,
            shingle3_overlap: 1.0,
            echo_suspected: true,
        };
    }

    let stems_a = normalized_content_stems(primary_text);
    let stems_b = normalized_content_stems(candidate_text);
    let set_a: Set<&str> = stems_a.iter().map(String::as_str).collect();
    let set_b: Set<&str> = stems_b.iter().map(String::as_str).collect();
    let inter = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    let min_tok = set_a.len().min(set_b.len());

    let token_jaccard = if union > 0 {
        inter as f64 / union as f64
    } else {
        0.0
    };
    let token_containment = if min_tok > 0 {
        inter as f64 / min_tok as f64
    } else {
        0.0
    };

    let sh_a = normalized_char_shingles3(&stems_a);
    let sh_b = normalized_char_shingles3(&stems_b);
    let sh_inter = sh_a.intersection(&sh_b).count();
    let sh_denom = sh_a.len() + sh_b.len();
    let shingle3_overlap = if sh_denom > 0 {
        (2.0 * sh_inter as f64) / sh_denom as f64
    } else {
        0.0
    };

    let echo_suspected = min_tok >= 3
        && (token_jaccard >= ECHO_TOKEN_JACCARD_THRESHOLD
            || token_containment >= ECHO_TOKEN_CONTAINMENT_THRESHOLD
            || shingle3_overlap >= ECHO_SHINGLE3_OVERLAP_THRESHOLD);

    EchoSimilarity {
        token_jaccard: (token_jaccard * 10_000.0).round() / 10_000.0,
        token_containment: (token_containment * 10_000.0).round() / 10_000.0,
        shingle3_overlap: (shingle3_overlap * 10_000.0).round() / 10_000.0,
        echo_suspected,
    }
}

/// Supporting evidence record evaluated for anti-contamination lineage & single-origin
/// withdrawal (#243, #244).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportEvidenceNode {
    pub record_id: String,
    pub origin_id: String,
    pub source: String,
    pub statement: String,
    #[serde(default)]
    pub derived_from: Vec<String>,
    #[serde(default)]
    pub recalled_from: Vec<String>,
    #[serde(default)]
    pub origin_lineage: Vec<String>,
    #[serde(default)]
    pub transcript_capture: Vec<String>,
    #[serde(default)]
    pub is_secondary_source: bool,
    #[serde(default)]
    pub has_independent_primary_attestation: bool,
    #[serde(default = "default_true")]
    pub lineage_known: bool,
    #[serde(default)]
    pub timestamp: i64,
}

impl SupportEvidenceNode {
    /// Construct an independent primary evidence record.
    pub fn primary(
        record_id: impl Into<String>,
        origin_id: impl Into<String>,
        source: impl Into<String>,
        statement: impl Into<String>,
        timestamp: i64,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            origin_id: origin_id.into(),
            source: source.into(),
            statement: statement.into(),
            derived_from: Vec::new(),
            recalled_from: Vec::new(),
            origin_lineage: Vec::new(),
            transcript_capture: Vec::new(),
            is_secondary_source: false,
            has_independent_primary_attestation: true,
            lineage_known: true,
            timestamp,
        }
    }

    /// Construct a secondary/agent/transcript evidence record without primary attestation.
    pub fn secondary(
        record_id: impl Into<String>,
        origin_id: impl Into<String>,
        source: impl Into<String>,
        statement: impl Into<String>,
        timestamp: i64,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            origin_id: origin_id.into(),
            source: source.into(),
            statement: statement.into(),
            derived_from: Vec::new(),
            recalled_from: Vec::new(),
            origin_lineage: Vec::new(),
            transcript_capture: Vec::new(),
            is_secondary_source: true,
            has_independent_primary_attestation: false,
            lineage_known: true,
            timestamp,
        }
    }
}

/// Overall support disposition after lineage collapse, echo suppression, and withdrawal (#243, #244).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLineageStatus {
    IndependentlySupported,
    WithdrawnAllOrigins,
    UncertainLineageOnly,
    NoSupport,
}

/// Per-record attribution and echo/withdrawal disposition in `SupportLineageReport`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SupportRecordDecision {
    pub record_id: String,
    pub origin_id: String,
    pub counted_as_independent: bool,
    pub resolved_roots: Vec<String>,
    pub echo_suspected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo_matched_origin: Option<String>,
    pub token_jaccard: f64,
    pub shingle3_overlap: f64,
    pub withdrawn: bool,
    pub reason: String,
}

/// Deterministic anti-contamination support lineage report (#243, #244).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SupportLineageReport {
    pub status: SupportLineageStatus,
    pub independent_origins: Set<String>,
    pub independent_support_count: usize,
    pub raw_record_count: usize,
    pub collapsed_echo_count: usize,
    pub collapsed_lineage_count: usize,
    pub withdrawn_record_count: usize,
    pub uncertain_origins: Set<String>,
    pub records: Vec<SupportRecordDecision>,
}

/// Evaluate independent corroboration across supporting records with recursive provenance
/// collapse (`derived_from`, `recalled_from`, `origin_lineage`, `transcript_capture`),
/// exact-copy deduplication, deterministic model-free echo/paraphrase detection, and
/// single-provenance-path withdrawal that preserves remaining independent origins (#243, #244).
pub fn evaluate_independent_support_lineage(
    records: &[SupportEvidenceNode],
    withdrawn_origins: &Set<String>,
) -> SupportLineageReport {
    let empty_set = Set::new();

    // Sort indices deterministically by (timestamp, record_id) so earliest primary anchors copies/echoes.
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|&a, &b| {
        records[a]
            .timestamp
            .cmp(&records[b].timestamp)
            .then_with(|| records[a].record_id.cmp(&records[b].record_id))
    });

    // Map record_id -> origin_id so provenance links referencing record IDs resolve cleanly.
    let mut record_to_origin: Map<String, String> = Map::new();
    for r in records {
        let oid = r.origin_id.trim();
        if !oid.is_empty() {
            record_to_origin.insert(r.record_id.clone(), oid.to_owned());
        }
    }

    // Collect explicit lineage graph AND identify primary anchor statements (including withdrawn
    // primaries so echoes of a withdrawn primary are transitively withdrawn too!).
    let mut lineage_map: Map<String, OriginLineageRecord> = Map::new();
    let mut first_by_norm_text: Map<String, String> = Map::new();
    let mut primary_anchors: Vec<(String, String, String)> = Vec::new(); // (origin_id, source, statement)
    let mut echo_matches: Map<usize, (String, EchoSimilarity)> = Map::new();
    let mut exact_copy_parent: Map<usize, String> = Map::new();

    for &idx in &order {
        let r = &records[idx];
        let oid = r.origin_id.trim().to_owned();
        let src_norm = r.source.trim().to_ascii_lowercase();
        let norm_text = r
            .statement
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();

        let mut explicit_parents: Vec<String> = Vec::new();
        for raw in r
            .derived_from
            .iter()
            .chain(r.recalled_from.iter())
            .chain(r.origin_lineage.iter())
            .chain(r.transcript_capture.iter())
        {
            let norm = normalize_lineage_ref(raw);
            if norm.is_empty() {
                continue;
            }
            let mapped = record_to_origin
                .get(norm)
                .cloned()
                .unwrap_or_else(|| norm.to_owned());
            if mapped != oid && !explicit_parents.contains(&mapped) {
                explicit_parents.push(mapped);
            }
        }

        let is_secondary = r.is_secondary_source || is_secondary_or_transcript_source(&r.source);
        let has_explicit_lineage = !explicit_parents.is_empty();

        // Exact normalized text copy from another record collapses to the earliest origin
        // unless this record carries explicit independent primary attestation from a distinct
        // non-secondary primary source.
        if !norm_text.is_empty() && !has_explicit_lineage {
            if let Some(first_oid) = first_by_norm_text.get(&norm_text) {
                let distinct_primary_attested =
                    r.has_independent_primary_attestation && !is_secondary && first_oid != &oid;
                if !distinct_primary_attested && first_oid != &oid {
                    exact_copy_parent.insert(idx, first_oid.clone());
                    explicit_parents.push(first_oid.clone());
                }
            } else if !oid.is_empty() {
                first_by_norm_text.insert(norm_text.clone(), oid.clone());
            }
        }

        // Echo/paraphrase detection for secondary/agent/transcript/recalled sources lacking
        // independent primary source attestation.
        if !has_explicit_lineage
            && !exact_copy_parent.contains_key(&idx)
            && is_secondary
            && !r.has_independent_primary_attestation
        {
            let mut best: Option<(String, EchoSimilarity)> = None;
            for (anchor_oid, _anchor_src, anchor_stmt) in &primary_anchors {
                if anchor_oid == &oid {
                    continue;
                }
                let sim = compute_text_echo_similarity(anchor_stmt, &r.statement);
                if sim.echo_suspected {
                    let score = sim
                        .token_jaccard
                        .max(sim.token_containment)
                        .max(sim.shingle3_overlap);
                    let better = best.as_ref().is_none_or(|(_, prev)| {
                        let prev_score = prev
                            .token_jaccard
                            .max(prev.token_containment)
                            .max(prev.shingle3_overlap);
                        score > prev_score
                    });
                    if better {
                        best = Some((anchor_oid.clone(), sim));
                    }
                }
            }
            if let Some((matched_origin, sim)) = best {
                explicit_parents.push(matched_origin.clone());
                echo_matches.insert(idx, (matched_origin, sim));
            }
        }

        if !has_explicit_lineage
            && !exact_copy_parent.contains_key(&idx)
            && !echo_matches.contains_key(&idx)
            && (!is_secondary || r.has_independent_primary_attestation)
            && !oid.is_empty()
            && !oid.eq_ignore_ascii_case("unknown")
            && !oid.starts_with("unknown:")
        {
            primary_anchors.push((oid.clone(), src_norm, r.statement.clone()));
        }

        if !oid.is_empty() {
            lineage_map
                .entry(oid.clone())
                .and_modify(|existing| {
                    for p in &explicit_parents {
                        if !existing.derived_from_origins.contains(p) {
                            existing.derived_from_origins.push(p.clone());
                        }
                    }
                    existing.is_generated_summary |= is_secondary && !r.has_independent_primary_attestation;
                    existing.lineage_known &= r.lineage_known;
                })
                .or_insert(OriginLineageRecord {
                    origin_id: oid,
                    derived_from_origins: explicit_parents,
                    is_generated_summary: is_secondary && !r.has_independent_primary_attestation,
                    lineage_known: r.lineage_known,
                });
        }
    }

    let mut independent_origins: Set<String> = Set::new();
    let mut uncertain_origins: Set<String> = Set::new();
    let mut collapsed_echo_count = 0usize;
    let mut collapsed_lineage_count = 0usize;
    let mut withdrawn_record_count = 0usize;
    let mut decisions: Vec<SupportRecordDecision> = Vec::with_capacity(records.len());

    for (idx, r) in records.iter().enumerate() {
        let span = ClaimSourceSpan {
            origin_id: r.origin_id.clone(),
            source_id: r.source.clone(),
            revision: 1,
            turn_id: r.record_id.clone(),
            char_start: 0,
            char_end: r.statement.len(),
            timestamp: r.timestamp,
            root_id: None,
        };
        let acct = resolve_independent_origins(
            std::slice::from_ref(&span),
            &lineage_map,
            withdrawn_origins,
            &empty_set,
        );
        let echo_info = echo_matches.get(&idx);
        let is_exact_copy = exact_copy_parent.contains_key(&idx);
        let has_explicit = !r.derived_from.is_empty()
            || !r.recalled_from.is_empty()
            || !r.origin_lineage.is_empty()
            || !r.transcript_capture.is_empty();

        if acct.withdrawn_transitive_count > 0 {
            withdrawn_record_count += 1;
            decisions.push(SupportRecordDecision {
                record_id: r.record_id.clone(),
                origin_id: r.origin_id.clone(),
                counted_as_independent: false,
                resolved_roots: Vec::new(),
                echo_suspected: echo_info.is_some(),
                echo_matched_origin: echo_info.map(|(o, _)| o.clone()),
                token_jaccard: echo_info.map(|(_, s)| s.token_jaccard).unwrap_or(0.0),
                shingle3_overlap: echo_info.map(|(_, s)| s.shingle3_overlap).unwrap_or(0.0),
                withdrawn: true,
                reason: if echo_info.is_some() {
                    "withdrawn_via_matched_echo_origin".to_owned()
                } else {
                    "withdrawn_origin_or_ancestor".to_owned()
                },
            });
            continue;
        }

        if let Some((matched_origin, sim)) = echo_info {
            collapsed_echo_count += 1;
            let roots: Vec<String> = acct.independent_origins.iter().cloned().collect();
            decisions.push(SupportRecordDecision {
                record_id: r.record_id.clone(),
                origin_id: r.origin_id.clone(),
                counted_as_independent: false,
                resolved_roots: roots,
                echo_suspected: true,
                echo_matched_origin: Some(matched_origin.clone()),
                token_jaccard: sim.token_jaccard,
                shingle3_overlap: sim.shingle3_overlap,
                withdrawn: false,
                reason: format!(
                    "echo_suspected_collapsed_to:{matched_origin}"
                ),
            });
            continue;
        }

        if !acct.independent_origins.is_empty() {
            let mut added_new_origin = false;
            for root in &acct.independent_origins {
                if independent_origins.insert(root.clone()) {
                    added_new_origin = true;
                }
            }
            let collapsed = !added_new_origin || is_exact_copy || has_explicit;
            if collapsed && !added_new_origin {
                collapsed_lineage_count += 1;
            }
            let reason = if is_exact_copy {
                "exact_copy_collapsed".to_owned()
            } else if has_explicit && !added_new_origin {
                "provenance_lineage_collapsed".to_owned()
            } else if !added_new_origin {
                "shared_origin_deduplicated".to_owned()
            } else {
                "independent_primary_origin".to_owned()
            };
            decisions.push(SupportRecordDecision {
                record_id: r.record_id.clone(),
                origin_id: r.origin_id.clone(),
                counted_as_independent: added_new_origin && !is_exact_copy,
                resolved_roots: acct.independent_origins.into_iter().collect(),
                echo_suspected: false,
                echo_matched_origin: None,
                token_jaccard: if is_exact_copy { 1.0 } else { 0.0 },
                shingle3_overlap: if is_exact_copy { 1.0 } else { 0.0 },
                withdrawn: false,
                reason,
            });
        } else {
            for u in &acct.uncertain_independence_origins {
                uncertain_origins.insert(u.clone());
            }
            decisions.push(SupportRecordDecision {
                record_id: r.record_id.clone(),
                origin_id: r.origin_id.clone(),
                counted_as_independent: false,
                resolved_roots: Vec::new(),
                echo_suspected: false,
                echo_matched_origin: None,
                token_jaccard: 0.0,
                shingle3_overlap: 0.0,
                withdrawn: false,
                reason: "uncertain_or_unattested_secondary_lineage".to_owned(),
            });
        }
    }

    let independent_support_count = independent_origins.len();
    let status = if independent_support_count > 0 {
        SupportLineageStatus::IndependentlySupported
    } else if withdrawn_record_count > 0 {
        SupportLineageStatus::WithdrawnAllOrigins
    } else if !uncertain_origins.is_empty() {
        SupportLineageStatus::UncertainLineageOnly
    } else {
        SupportLineageStatus::NoSupport
    };

    SupportLineageReport {
        status,
        independent_origins,
        independent_support_count,
        raw_record_count: records.len(),
        collapsed_echo_count,
        collapsed_lineage_count,
        withdrawn_record_count,
        uncertain_origins,
        records: decisions,
    }
}
