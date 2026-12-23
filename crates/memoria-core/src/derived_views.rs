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
    if let Some(parent) = view_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
    }
    let tmp = view_path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| format!("serialize failed: {e}"))?;
    fs::write(&tmp, &bytes).map_err(|e| format!("write temp failed: {e}"))?;
    fs::rename(&tmp, view_path).map_err(|e| format!("rename failed: {e}"))?;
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
        let independent_support_count = acct.independent_support_count;
        let raw_mention_count = spans.len();
        let latest_ts = spans.iter().map(|s| s.timestamp).max().unwrap_or(0);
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
            evidence: spans.clone(),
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
                evidence: spans.clone(),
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
            // Immediately purge withdrawn spans from stored claims and invalidate all cached summaries!
            for claim in store.claims.values_mut() {
                claim.evidence.retain(|s| {
                    s.origin_id != *source_or_origin
                        && s.source_id != *source_or_origin
                        && s.turn_id != *source_or_origin
                });
            }
            store.claims.retain(|_, c| !c.evidence.is_empty());
            store.cached_answers.clear();
            store.evidence_epoch += 1;
            save_derived_view_store(path, &store)?;
            Ok(serde_json::json!({
                "status": "revoked",
                "evidence_epoch": store.evidence_epoch,
                "remaining_claims": store.claims.len(),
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
            let mut store = load_derived_view_store(path)?;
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
            let cache_key = format!(
                "{question_key}::{as_of}::{}::{}",
                project.as_deref().unwrap_or("*"),
                max_sensitivity
            );
            store.cached_answers.insert(cache_key, answer.clone());
            save_derived_view_store(path, &store)?;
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

fn origin_is_withdrawn(
    origin: &str,
    store_withdrawn: &Set<String>,
    index_withdrawn: &Set<String>,
) -> bool {
    store_withdrawn.contains(origin)
        || index_withdrawn.contains(origin)
        || store_withdrawn.contains(&format!("thread::{origin}"))
        || index_withdrawn.contains(&format!("thread::{origin}"))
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
                    for parent in &rec.derived_from_origins {
                        if origin_is_withdrawn(parent, store_withdrawn, index_withdrawn) {
                            saw_withdrawn = true;
                            break;
                        }
                        if visited.contains(parent) {
                            saw_cycle_only = true;
                        } else {
                            stack.push(parent.clone());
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

/// Directly ingest authorized claims from a Glacier v2 commit into a `DerivedViewStore` (#179).
/// Enforces `LibrarianGrant` (`Sensitivity` fail-closed + `DatagramPlane::AdvisoryMemory` separation),
/// excludes `[REDACTED]` and `Withdrawn` records, and preserves `provenance` and `bitemporal` scope
/// without any v2 flat-tree fallback.
pub fn ingest_glacier_claims(
    store: &mut DerivedViewStore,
    rev: &str,
    question_key: &str,
    grant: &LibrarianGrant,
    now: i64,
) -> Result<usize> {
    let commit = crate::store::revision(rev)?;
    if !crate::glacier_cli::is_glacier_commit(&commit) {
        return Err("commit is not a Glacier store".into());
    }
    let (_dicts, records, _edges, _stats) = crate::glacier_cli::glacier_load_all_records(&commit)?;
    let mut added = 0usize;
    for (id, rec) in records {
        if !grant.permits_glacier_record(&rec, now, LibrarianAction::Disclose) {
            continue;
        }
        let meta = rec.metadata()?;
        let sens = meta
            .get(crate::Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let origin_id = if rec.provenance.is_empty() {
            format!("glacier::note::{id}")
        } else {
            rec.provenance.clone()
        };
        let scope = rec
            .bitemporal
            .as_ref()
            .and_then(|bt| bt.scopes.first().cloned())
            .unwrap_or_default();
        let claim = DerivedClaim {
            claim_id: format!("glacier:{question_key}:{id}"),
            question_key: question_key.to_owned(),
            statement: rec.payload.clone(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope,
            evidence: vec![ClaimSourceSpan {
                origin_id,
                source_id: format!("note:{id}"),
                revision: 1,
                turn_id: format!("glacier:{id}"),
                char_start: 0,
                char_end: rec.payload.len(),
                timestamp: rec.time_unix as i64,
                root_id: None,
            }],
            reverses_claim_id: None,
            sensitivity: sens,
        };
        store.claims.insert(claim.claim_id.clone(), claim);
        added += 1;
    }
    if added > 0 {
        store.evidence_epoch = store.evidence_epoch.saturating_add(1);
        store.corpus_revision = commit;
        store.cached_answers.clear();
    }
    Ok(added)
}
