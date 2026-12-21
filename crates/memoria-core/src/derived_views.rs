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

/// Persistent offline store for derived recurring-question claims + cached summaries (#119).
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
}

pub fn load_derived_view_store(view_path: &Path) -> Result<DerivedViewStore> {
    if !view_path.exists() {
        return Ok(DerivedViewStore {
            schema_version: DERIVED_VIEW_SCHEMA.to_string(),
            evidence_epoch: 1,
            claims: Map::new(),
            withdrawn_sources: Set::new(),
            cached_answers: Map::new(),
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
        let unique_origins: Set<&str> = spans.iter().map(|s| s.origin_id.as_str()).collect();
        let independent_support_count = unique_origins.len();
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
        b.latest_timestamp
            .cmp(&a.latest_timestamp)
            .then_with(|| b.independent_support_count.cmp(&a.independent_support_count))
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
            uncertainty.push("No authorized supporting evidence found as of requested time.".to_string());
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
            let index_withdrawn = index_dir
                .as_deref()
                .and_then(|d| load_local_index(Path::new(d)).ok())
                .map(|(i, _)| i.withdrawn_keys)
                .unwrap_or_default();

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
            let index_withdrawn = index_dir
                .as_deref()
                .and_then(|d| load_local_index(Path::new(d)).ok())
                .map(|(i, _)| i.withdrawn_keys)
                .unwrap_or_default();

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
                "as_of": as_of,
                "exported_questions": exported,
                "authority_to_act": false,
                "authority_to_publish": false
            }))
        }
    }
}
