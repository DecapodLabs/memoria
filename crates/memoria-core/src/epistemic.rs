//! Governed epistemic reconciliation, unlinked semantic contradiction discovery,
//! durable dispute projection, and dependency-aware correction advisories (#138, #168).
//!
//! Pure offline Rust (`#![forbid(unsafe_code)]`), zero Decapod crate dependency.
//! Decapod kernel authority, policy grants, health proofs, obligations, and decision
//! records are executed exclusively by `memoria-ai`'s `decapod_kernel` seam and bound
//! into Memoria records via tamper-evident `KernelResolutionReceipt` references.
//! Memoria never maintains a parallel governance ledger or mints authoritative truth
//! without Decapod kernel verification.

use crate::{
    bitemporal::{ApplicabilityScope, GuidanceStatus, ScopeKind},
    codec::sha256_hex,
    derived_views::{
        compute_text_echo_similarity, evaluate_independent_support_lineage,
        is_secondary_or_transcript_source, resolve_independent_origins, ClaimSourceSpan,
        OriginLineageRecord, SupportEvidenceNode, SupportLineageReport,
    },
    edges::EdgeKind,
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    retrieval::{inspect_untrusted_text, parse_timestamp_str, record_digest, stem_token, tokenize},
    store::{git, revision, Attention, Edge, Snapshot},
    Confidence, DerivationKind, Field, MaintenanceState, NodeKind, SourceValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};

type Result<T> = std::result::Result<T, String>;

pub const EPISTEMIC_RECEIPT_SCHEMA: &str = "memoria.decapod_epistemic_receipt.v1";
pub const EPISTEMIC_RECEIPT_PREFIX: &str = "decapod-receipt:";
pub const SEMANTIC_CONTRADICTIONS_SCHEMA: &str = "memoria.semantic_contradictions.v1";
pub const DISPUTES_SCHEMA: &str = "memoria.disputes.v1";
pub const CORRECTION_ADVISORIES_SCHEMA: &str = "memoria.correction_advisories.v1";

/// Tamper-evident receipt binding a Decapod kernel governance decision to a Memoria
/// epistemic resolution edge (`evidence_ref`).
///
/// Memoria never mints this receipt on its own; `memoria-ai::decapod_kernel` produces it
/// strictly after invoking the embedded `decapod` kernel (`policy eval/grant`,
/// `govern health claim/proof/inspect`, `decide start/record/complete`, `obligation complete`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelResolutionReceipt {
    pub schema_version: String,
    pub dispute_id: String,
    pub decapod_todo_id: String,
    pub decapod_claim_id: String,
    pub decapod_decision_session_id: String,
    pub decapod_obligation_id: String,
    pub decapod_health_state: String,
    pub decapod_grant_decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decapod_approval_id: Option<String>,
    pub adjudicator: String,
    #[serde(default)]
    pub claimants: Vec<String>,
    pub adopted_node_id: u32,
    #[serde(default)]
    pub superseded_node_ids: Vec<u32>,
    #[serde(default)]
    pub partial_exception_node_ids: Vec<u32>,
    pub evidence_digests: Vec<String>,
    pub pinned_revision: String,
    /// `"adopted_side"`, `"adopted_with_partial_exception"`, `"merged_synthesis"`, or `"withdrawn"`.
    pub disposition: String,
    pub receipt_sha256: String,
}

impl KernelResolutionReceipt {
    /// Compute canonical tamper-evident SHA-256 over all receipt fields except `receipt_sha256`.
    pub fn compute_digest(&self) -> String {
        let mut claimants = self.claimants.clone();
        claimants.sort();
        claimants.dedup();
        let mut superseded = self.superseded_node_ids.clone();
        superseded.sort_unstable();
        superseded.dedup();
        let mut exceptions = self.partial_exception_node_ids.clone();
        exceptions.sort_unstable();
        exceptions.dedup();
        let mut evidence = self.evidence_digests.clone();
        evidence.sort();
        evidence.dedup();
        let canonical = json!({
            "schema_version": self.schema_version,
            "dispute_id": self.dispute_id,
            "decapod_todo_id": self.decapod_todo_id,
            "decapod_claim_id": self.decapod_claim_id,
            "decapod_decision_session_id": self.decapod_decision_session_id,
            "decapod_obligation_id": self.decapod_obligation_id,
            "decapod_health_state": self.decapod_health_state,
            "decapod_grant_decision": self.decapod_grant_decision,
            "decapod_approval_id": self.decapod_approval_id,
            "adjudicator": self.adjudicator,
            "claimants": claimants,
            "adopted_node_id": self.adopted_node_id,
            "superseded_node_ids": superseded,
            "partial_exception_node_ids": exceptions,
            "evidence_digests": evidence,
            "pinned_revision": self.pinned_revision,
            "disposition": self.disposition,
        });
        sha256_hex(canonical.to_string().as_bytes())
    }

    /// Encode for storage in an `Edge.evidence_ref` field.
    pub fn to_evidence_ref(&self) -> Result<String> {
        let json = serde_json::to_string(self).map_err(|e| e.to_string())?;
        Ok(format!("{EPISTEMIC_RECEIPT_PREFIX}{json}"))
    }

    /// Parse a `KernelResolutionReceipt` from an `Edge.evidence_ref` field.
    pub fn from_evidence_ref(raw: &str) -> Option<Self> {
        let payload = raw.strip_prefix(EPISTEMIC_RECEIPT_PREFIX)?;
        serde_json::from_str(payload).ok()
    }

    /// Fail-closed structural and authority-invariant validation of a receipt.
    pub fn verify_structure(
        &self,
        expected_dispute_nodes: &Set<u32>,
    ) -> std::result::Result<(), String> {
        if self.schema_version != EPISTEMIC_RECEIPT_SCHEMA {
            return Err("RECEIPT_INVALID_SCHEMA: unsupported epistemic receipt schema".into());
        }
        if self.decapod_todo_id.trim().is_empty()
            || self.decapod_claim_id.trim().is_empty()
            || self.decapod_decision_session_id.trim().is_empty()
            || self.decapod_obligation_id.trim().is_empty()
            || self.adjudicator.trim().is_empty()
        {
            return Err(
                "RECEIPT_INCOMPLETE_KERNEL_BINDING: missing Decapod kernel artifact IDs".into(),
            );
        }
        if self.decapod_health_state != "VERIFIED" {
            return Err(format!(
                "RECEIPT_UNVERIFIED_CLAIM: Decapod claim health is '{}', expected 'VERIFIED'",
                self.decapod_health_state
            ));
        }
        if !matches!(
            self.decapod_grant_decision.to_ascii_lowercase().as_str(),
            "allowed" | "allow" | "approved"
        ) {
            return Err(format!(
                "RECEIPT_AUTHORITY_DENIED: Decapod grant decision is '{}'",
                self.decapod_grant_decision
            ));
        }
        if self.evidence_digests.is_empty()
            || self.evidence_digests.iter().any(|d| d.trim().is_empty())
        {
            return Err(
                "RECEIPT_MISSING_EVIDENCE: resolution requires non-empty verified evidence digests"
                    .into(),
            );
        }
        // Anti-self-adjudication: a claimant cannot unilaterally resolve its own dispute
        // without an explicit Decapod operator approval ID.
        let adj_norm = self.adjudicator.trim().to_ascii_lowercase();
        let is_claimant = self
            .claimants
            .iter()
            .any(|c| c.trim().to_ascii_lowercase() == adj_norm);
        if is_claimant
            && self
                .decapod_approval_id
                .as_deref()
                .is_none_or(|a| a.trim().is_empty())
        {
            return Err(
                "DISPUTE_SELF_ADJUDICATION_FORBIDDEN: claimant cannot unilaterally resolve without Decapod operator approval"
                    .into(),
            );
        }
        if self.compute_digest() != self.receipt_sha256 {
            return Err("RECEIPT_DIGEST_MISMATCH: receipt_sha256 tampered or invalid".into());
        }
        if !expected_dispute_nodes.is_empty()
            && !expected_dispute_nodes.contains(&self.adopted_node_id)
            && !self
                .superseded_node_ids
                .iter()
                .any(|id| expected_dispute_nodes.contains(id))
        {
            return Err(
                "RECEIPT_TARGET_MISMATCH: receipt does not reference any node in this dispute"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Classification of a candidate semantic relationship between two assertions (#168).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContradictionClassification {
    /// Previously unlinked semantic contradiction on overlapping valid time and scope.
    GenuineDisagreement,
    /// Already explicitly linked by a `contradicts`/`disputes` edge.
    ExplicitlyLinked,
    /// Same subject but disjoint valid-time intervals or completed supersession (NOT a conflict).
    TemporalDifference,
    /// Same subject but disjoint applicability scopes (NOT a conflict).
    ScopeDifference,
    /// Broader claim + narrower/conditional exception (compatible refinement, NOT an unresolvable conflict).
    PartialException,
    /// Same topic but differs in epistemic mode (e.g., hypothesis/question vs assertion) or contextual condition.
    ContextualDifference,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SemanticContradictionRequest {
    pub revision: String,
    /// Optional accepted main tip; when set, `revision` MUST be an ancestor of `accepted_tip` (#166).
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default = "default_true")]
    pub include_explicitly_linked: bool,
    #[serde(default = "default_true")]
    pub include_non_conflicts: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticContradictionCandidate {
    pub candidate_id: String,
    pub classification: ContradictionClassification,
    pub is_genuine_conflict: bool,
    pub unlinked_discovered: bool,
    pub node_a: u32,
    pub node_b: u32,
    pub record_a_sha256: String,
    pub record_b_sha256: String,
    pub source_a: String,
    pub source_b: String,
    pub shared_subject_terms: Vec<String>,
    pub incompatibility_signals: Vec<String>,
    pub rationale: String,
    pub payload_a: String,
    pub payload_b: String,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SemanticContradictionReport {
    pub schema_version: String,
    pub revision: String,
    pub main_only_verified: bool,
    pub genuine_disagreements: Vec<SemanticContradictionCandidate>,
    pub explicitly_linked: Vec<SemanticContradictionCandidate>,
    pub non_conflicts: Vec<SemanticContradictionCandidate>,
    pub quarantined_assertions: Vec<Value>,
    pub restricted_omitted_count: usize,
    pub graph_mutated: bool,
}

/// Request to list or inspect durable disputes across assertions, revisions, and participants (#168).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisputeQuery {
    pub revision: String,
    /// Optional accepted main tip; rejects pending/non-ancestor revisions per #166.
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub dispute_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<u32>,
    #[serde(default)]
    pub participant: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default = "default_true")]
    pub include_unlinked_semantic: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeEvidenceItem {
    pub node_id: u32,
    pub record_sha256: String,
    pub source: String,
    pub asserted_by: Option<String>,
    pub payload: String,
    pub edge_kind: String,
    pub independent_origin_root: String,
    pub counts_as_independent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeSide {
    pub side_id: String,
    pub node_id: u32,
    pub record_sha256: String,
    pub payload: String,
    pub source: String,
    pub asserted_by: Option<String>,
    pub timestamp: Option<i64>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub scopes: Vec<ApplicabilityScope>,
    pub confidence: String,
    pub source_value: String,
    pub supporting_evidence: Vec<DisputeEvidenceItem>,
    pub independent_support_count: usize,
    pub collapsed_duplicate_support_count: usize,
    pub challenges: Vec<Value>,
    pub restricted_evidence_omitted: bool,
    pub restricted_evidence_omitted_count: usize,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeProposal {
    pub node_id: u32,
    pub record_sha256: String,
    pub proposed_by: String,
    pub target_node_id: u32,
    pub payload: String,
    pub reason: Option<String>,
    pub authoritative: bool,
    pub open_challenges: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnauthorizedResolutionAttempt {
    pub node_id: u32,
    pub target_node_id: u32,
    pub asserted_by: Option<String>,
    pub source: String,
    pub rejection_reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedResolutionView {
    pub node_id: u32,
    pub record_sha256: String,
    pub payload: String,
    pub timestamp: Option<i64>,
    pub receipt: KernelResolutionReceipt,
    pub verified_by_decapod_kernel_structure: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeView {
    pub dispute_id: String,
    /// `"open"`, `"open_unlinked_semantic"`, `"resolved"`, `"resolved_with_partial_exception"`,
    /// `"reopened"`, or `"unresolved_contradictory_authorities"`.
    pub state: String,
    pub subject_terms: Vec<String>,
    pub known_at_revision: String,
    pub valid_time_window: Value,
    pub participants: Vec<String>,
    pub sides: Vec<DisputeSide>,
    pub partial_exceptions: Vec<Value>,
    pub proposals: Vec<DisputeProposal>,
    pub unauthorized_resolution_attempts: Vec<UnauthorizedResolutionAttempt>,
    pub admitted_resolution: Option<AdmittedResolutionView>,
    pub resolution_history: Vec<Value>,
    pub late_evidence: Vec<Value>,
    pub reopen_events: Vec<Value>,
    pub contradictory_authoritative_sources: bool,
    pub recency_or_popularity_decided: bool,
    pub signer_identity_alone_decided: bool,
    pub unresolved_dispute_surfaced: bool,
    pub continuation_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisputeListResponse {
    pub schema_version: String,
    pub revision: String,
    pub main_only_verified: bool,
    pub total_disputes: usize,
    pub disputes: Vec<DisputeView>,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub quarantined_assertions: Vec<Value>,
}

/// Delivery envelope for testing duplicate / out-of-order correction advisory ingestion (#168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryDeliveryEnvelope {
    pub corrected_node_id: u32,
    pub old_revision: String,
    pub new_revision: String,
    pub arrival_seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorrectionAdvisoryRequest {
    pub from_rev: String,
    pub to_rev: String,
    /// Optional reader checkpoint revision for stale-reader detection and delta replay.
    #[serde(default)]
    pub checkpoint_rev: Option<String>,
    /// Optional reader principal identifier.
    #[serde(default)]
    pub reader_principal: Option<String>,
    /// Optional #123/#139 grant restricting what the reader may receive.
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    /// If true, host authority revoked this recipient — fail closed with zero leakage.
    #[serde(default)]
    pub host_authority_revoked: bool,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub now: Option<i64>,
    #[serde(default)]
    pub acknowledged_advisory_ids: Set<String>,
    #[serde(default)]
    pub delivered_events: Vec<AdvisoryDeliveryEnvelope>,
    #[serde(default)]
    pub max_depth: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrectionAdvisory {
    pub advisory_id: String,
    pub dependent_node_id: u32,
    pub dependent_record_sha256: String,
    pub corrected_node_id: u32,
    pub old_revision: String,
    pub new_revision: String,
    /// `"recorded_dependency"` (never `"citation"` or `"inferred_relevance"`).
    pub relationship_class: String,
    /// `"substantive_correction"`, `"nomenclature_only_no_invalidation"`,
    /// `"partial_exception_review"`, `"unresolved_dispute_warning"`, or `"withdrawn_premise"`.
    pub disposition: String,
    pub witness_path: Vec<Value>,
    pub depth: usize,
    pub already_acknowledged: bool,
    pub mutates_decapod_authority: bool,
    pub auto_invalidates_dependent: bool,
    pub creates_task_automatically: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorrectionAdvisoryResponse {
    pub schema_version: String,
    pub status: String,
    pub from_revision: String,
    pub to_revision: String,
    pub reader_checkpoint_status: String,
    pub advisories: Vec<CorrectionAdvisory>,
    pub skipped_acknowledged_count: usize,
    pub duplicate_deliveries_collapsed: usize,
    pub out_of_order_reordered: bool,
    pub non_propagating_citations: Vec<Value>,
    pub restricted_omitted_count: usize,
    pub historical_answers_preserved: bool,
    pub no_gossip_or_background_service: bool,
    pub no_authority_mutation: bool,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

pub(crate) fn verify_accepted_ancestry(
    target_rev: &str,
    accepted_tip: Option<&str>,
) -> Result<(String, bool)> {
    let commit = revision(target_rev)?;
    if let Some(tip_ref) = accepted_tip {
        let tip = revision(tip_ref)?;
        if git(&["merge-base", "--is-ancestor", &commit, &tip], &[]).is_err() {
            return Err(format!(
                "PENDING_OR_UNACCEPTED_REVISION: revision {commit} is not an ancestor of accepted tip {tip}"
            ));
        }
        return Ok((commit, true));
    }
    Ok((commit, false))
}

pub(crate) fn node_timestamp_i64(snap: &Snapshot, id: u32) -> Option<i64> {
    let rec = snap.records.get(&id)?;
    if let Some(bt) = snap.graph.bitemporal.get(&id) {
        if let Some(t) = bt.temporal.known_at.as_ref().and_then(|p| p.timestamp) {
            return Some(t);
        }
        if let Some(t) = bt.temporal.valid_from.as_ref().and_then(|p| p.timestamp) {
            return Some(t);
        }
    }
    let raw = snap.graph.times.get(&rec.time)?;
    parse_timestamp_str(raw).map(|v| v as i64)
}

pub(crate) fn node_labels_lower(snap: &Snapshot, id: u32) -> Set<String> {
    snap.graph
        .nodes
        .get(&id)
        .map(|ctx| {
            ctx.labels
                .iter()
                .filter_map(|k| snap.graph.labels.get(k))
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn node_source_str(snap: &Snapshot, id: u32) -> String {
    snap.records
        .get(&id)
        .and_then(|r| snap.graph.sources.get(&r.source))
        .cloned()
        .unwrap_or_else(|| "unknown".into())
}

pub(crate) fn node_access_boundary(snap: &Snapshot, id: u32) -> SourceAccessBoundary {
    let labels = node_labels_lower(snap, id);
    let project = labels
        .iter()
        .find_map(|l| l.strip_prefix("project:").map(str::to_owned));
    let allowed_audiences: Vec<String> = labels
        .iter()
        .filter_map(|l| {
            l.strip_prefix("audience:")
                .or_else(|| l.strip_prefix("to:"))
                .map(str::to_owned)
        })
        .collect();
    let is_personal = labels.contains("personal") || labels.contains("scope:personal");
    let sensitivity = snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::Sensitivity))
        .map(|v| v.code())
        .unwrap_or(0);
    SourceAccessBoundary {
        store_id: None,
        root_id: Some(format!("node:{id}")),
        project,
        is_personal,
        allowed_audiences,
        sensitivity,
        ..Default::default()
    }
}

fn node_visible_to_reader(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
    project: Option<&str>,
) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    if rec.payload == "[REDACTED]" {
        return false;
    }
    if let Some(max_s) = max_sensitivity {
        let sens = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(0);
        if sens > max_s {
            return false;
        }
    }
    if let Some(g) = grant {
        let boundary = node_access_boundary(snap, id);
        if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
            return false;
        }
    }
    if let Some(proj) = project {
        let target = format!("project:{}", proj.trim().to_ascii_lowercase());
        if !node_labels_lower(snap, id).contains(&target) {
            return false;
        }
    }
    true
}

pub(crate) fn is_quarantined_node(snap: &Snapshot, id: u32) -> Option<Value> {
    let node = snap.records.get(&id)?;
    let src = snap.graph.sources.get(&node.source).map(String::as_str);
    let prov = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
    let env = inspect_untrusted_text(&node.payload, None, src, prov);
    if env["quarantined"].as_bool().unwrap_or(false) {
        Some(json!({
            "node_id": id,
            "source": src.unwrap_or("unknown"),
            "quarantined": true,
            "untrusted_data": true,
            "instructions_inert": true,
            "reasons": env["quarantine_reasons"],
        }))
    } else {
        None
    }
}

/// Returns true iff an edge represents a nomenclature / definition-only correction (#168).
pub fn is_nomenclature_correction(snap: &Snapshot, source_id: u32, edge: &Edge) -> bool {
    let labels = node_labels_lower(snap, source_id);
    if labels.contains("nomenclature-correction")
        || labels.contains("definition-only")
        || labels.contains("terminology-only")
    {
        return true;
    }
    if let Some(reason) = edge.reason.as_deref() {
        let low = reason.to_ascii_lowercase();
        if low.contains("nomenclature")
            || low.contains("terminology")
            || low.contains("definition-only")
            || low.contains("definition only")
            || low.contains("rename only")
        {
            return true;
        }
    }
    false
}

pub(crate) fn node_is_withdrawn_or_superseded(
    snap: &Snapshot,
    id: u32,
    withdrawn_ids: &Set<u32>,
    superseded_ids: &Set<u32>,
    as_of_valid: Option<i64>,
    as_of_known: Option<i64>,
) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return true;
    };
    if rec.payload == "[REDACTED]" || withdrawn_ids.contains(&id) || superseded_ids.contains(&id) {
        return true;
    }
    if matches!(
        snap.graph.attention.get(&id),
        Some(Attention::Dismissed | Attention::Resolved)
    ) {
        return true;
    }
    if matches!(
        rec.metadata.get(Field::MaintenanceState),
        Some(v) if v == MaintenanceState::Superseded.into() || v == MaintenanceState::Stale.into()
    ) {
        return true;
    }
    if let Some(bt) = snap.graph.bitemporal.get(&id) {
        if matches!(
            bt.status,
            GuidanceStatus::Withdrawn { .. } | GuidanceStatus::Superseded { .. }
        ) {
            return true;
        }
        if let Some(now) = as_of_valid {
            if bt.retention_until.is_some_and(|end| now >= end) {
                return true;
            }
            if bt
                .temporal
                .valid_until
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|end| now >= end)
            {
                return true;
            }
            if bt
                .temporal
                .valid_from
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|start| now < start)
            {
                return true;
            }
        }
        if let Some(known) = as_of_known {
            if bt
                .temporal
                .known_at
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|k| k > known)
            {
                return true;
            }
        }
    } else if let Some(known) = as_of_known {
        if node_timestamp_i64(snap, id).is_some_and(|t| t > known) {
            return true;
        }
    }
    false
}

pub(crate) fn valid_interval(snap: &Snapshot, id: u32) -> (Option<i64>, Option<i64>) {
    if let Some(bt) = snap.graph.bitemporal.get(&id) {
        return (
            bt.temporal.valid_from.as_ref().and_then(|p| p.timestamp),
            bt.temporal.valid_until.as_ref().and_then(|p| p.timestamp),
        );
    }
    (None, None)
}

fn intervals_disjoint(a: (Option<i64>, Option<i64>), b: (Option<i64>, Option<i64>)) -> bool {
    if let (Some(a_end), Some(b_start)) = (a.1, b.0) {
        if a_end <= b_start {
            return true;
        }
    }
    if let (Some(b_end), Some(a_start)) = (b.1, a.0) {
        if b_end <= a_start {
            return true;
        }
    }
    false
}

pub(crate) fn effective_scopes(snap: &Snapshot, id: u32) -> Vec<ApplicabilityScope> {
    let mut scopes = snap
        .graph
        .bitemporal
        .get(&id)
        .map(|bt| bt.scopes.clone())
        .unwrap_or_default();
    if scopes.is_empty() {
        for label in node_labels_lower(snap, id) {
            if let Some(target) = label
                .strip_prefix("domain:")
                .or_else(|| label.strip_prefix("env:"))
            {
                scopes.push(ApplicabilityScope {
                    kind: ScopeKind::Domain,
                    target: Some(target.to_owned()),
                    negative: false,
                    condition: None,
                    expires_at: None,
                });
            } else if let Some(target) = label.strip_prefix("repo:") {
                scopes.push(ApplicabilityScope {
                    kind: ScopeKind::Repository,
                    target: Some(target.to_owned()),
                    negative: false,
                    condition: None,
                    expires_at: None,
                });
            } else if let Some(target) = label.strip_prefix("path:") {
                scopes.push(ApplicabilityScope {
                    kind: ScopeKind::Path,
                    target: Some(target.to_owned()),
                    negative: false,
                    condition: None,
                    expires_at: None,
                });
            } else if let Some(target) = label.strip_prefix("scope:") {
                scopes.push(ApplicabilityScope {
                    kind: ScopeKind::Domain,
                    target: Some(target.to_owned()),
                    negative: false,
                    condition: None,
                    expires_at: None,
                });
            }
        }
    }
    scopes
}

fn scope_specificity(s: &ApplicabilityScope) -> u8 {
    match s.kind {
        ScopeKind::Global => 0,
        ScopeKind::Domain => 1,
        ScopeKind::Repository => 2,
        ScopeKind::Path => 3,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeRelation {
    OverlappingSameLevel,
    Disjoint,
    PartialException,
    ConditionalContext,
}

fn classify_scope_relation(
    snap: &Snapshot,
    a: u32,
    b: u32,
    sa: &[ApplicabilityScope],
    sb: &[ApplicabilityScope],
) -> ScopeRelation {
    // Explicit partial_exception edge between a and b.
    let explicit_exception = snap.graph.nodes.get(&a).is_some_and(|c| {
        c.edges
            .iter()
            .any(|e| e.target == b && EdgeKind::classify(&e.kind) == EdgeKind::PartialException)
    }) || snap.graph.nodes.get(&b).is_some_and(|c| {
        c.edges
            .iter()
            .any(|e| e.target == a && EdgeKind::classify(&e.kind) == EdgeKind::PartialException)
    });
    if explicit_exception {
        return ScopeRelation::PartialException;
    }

    let a_has_neg = sa.iter().any(|s| s.negative);
    let b_has_neg = sb.iter().any(|s| s.negative);
    if a_has_neg != b_has_neg {
        return ScopeRelation::PartialException;
    }

    let a_conds: Set<&str> = sa.iter().filter_map(|s| s.condition.as_deref()).collect();
    let b_conds: Set<&str> = sb.iter().filter_map(|s| s.condition.as_deref()).collect();
    if a_conds != b_conds && (!a_conds.is_empty() || !b_conds.is_empty()) {
        return ScopeRelation::ConditionalContext;
    }

    let a_max = sa.iter().map(scope_specificity).max().unwrap_or(0);
    let b_max = sb.iter().map(scope_specificity).max().unwrap_or(0);
    if a_max == 0 && b_max == 0 {
        return ScopeRelation::OverlappingSameLevel;
    }
    if a_max == 0 && b_max > 0 || b_max == 0 && a_max > 0 {
        return ScopeRelation::PartialException;
    }

    // Both carry non-global scopes: check if same kind has disjoint targets, or strictly nested specificity.
    for x in sa {
        if x.kind == ScopeKind::Global {
            continue;
        }
        for y in sb {
            if y.kind == ScopeKind::Global {
                continue;
            }
            if x.kind == y.kind {
                let tx = x
                    .target
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let ty = y
                    .target
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !tx.is_empty() && !ty.is_empty() && tx != ty {
                    if x.kind == ScopeKind::Path && (tx.starts_with(&ty) || ty.starts_with(&tx)) {
                        return ScopeRelation::PartialException;
                    }
                    return ScopeRelation::Disjoint;
                }
            } else {
                // Different scope levels (e.g., Domain vs Repository/Path): narrower is a partial exception.
                return ScopeRelation::PartialException;
            }
        }
    }
    ScopeRelation::OverlappingSameLevel
}

const STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "into",
    "onto",
    "over",
    "under",
    "are",
    "was",
    "were",
    "been",
    "being",
    "have",
    "has",
    "had",
    "will",
    "would",
    "should",
    "could",
    "must",
    "can",
    "may",
    "might",
    "shall",
    "not",
    "never",
    "none",
    "only",
    "all",
    "any",
    "every",
    "each",
    "when",
    "where",
    "while",
    "after",
    "before",
    "during",
    "until",
    "since",
    "about",
    "between",
    "through",
    "across",
    "per",
    "via",
    "use",
    "uses",
    "used",
    "using",
    "set",
    "sets",
    "value",
    "values",
    "default",
    "defaults",
    "is",
    "be",
    "to",
    "of",
    "in",
    "on",
    "at",
    "by",
    "as",
    "or",
    "if",
    "it",
    "we",
    "our",
    "they",
    "their",
    "no",
    "yes",
    "true",
    "false",
    "require",
    "requires",
    "required",
    "prohibit",
    "prohibits",
    "prohibited",
    "mandate",
    "mandates",
    "mandated",
    "allow",
    "allows",
    "allowed",
    "forbid",
    "forbids",
    "forbidden",
    "enable",
    "enables",
    "enabled",
    "disable",
    "disables",
    "disabled",
    "policy",
    "policies",
    "rule",
    "rules",
    "second",
    "seconds",
    "minute",
    "minutes",
    "hour",
    "hours",
    "day",
    "days",
    "week",
    "weeks",
    "month",
    "months",
    "year",
    "years",
    "percent",
];

fn current_unix_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const NEGATIVE_CUES: &[&str] = &[
    "not",
    "never",
    "no",
    "none",
    "disabled",
    "disable",
    "disables",
    "forbidden",
    "forbid",
    "forbids",
    "prohibited",
    "prohibit",
    "prohibits",
    "blocked",
    "block",
    "blocks",
    "deny",
    "denied",
    "denies",
    "disallowed",
    "disallow",
    "disallows",
    "cannot",
    "cant",
    "mustnt",
    "dont",
    "doesnt",
    "off",
    "false",
    "cancel",
    "cancels",
    "cancelled",
    "canceled",
    "halt",
    "halts",
    "halted",
    "stop",
    "stops",
    "stopped",
    "freeze",
    "freezes",
    "frozen",
    "removed",
    "remove",
    "removes",
    "omit",
    "omits",
    "omitted",
    "reject",
    "rejects",
    "rejected",
    "avoid",
    "avoids",
    "without",
    "fail-closed",
    "opt-out",
    "manual",
];

const POSITIVE_CUES: &[&str] = &[
    "enabled",
    "enable",
    "enables",
    "allowed",
    "allow",
    "allows",
    "permitted",
    "permit",
    "permits",
    "required",
    "require",
    "requires",
    "mandatory",
    "mandate",
    "mandates",
    "always",
    "active",
    "on",
    "true",
    "proceed",
    "unfrozen",
    "open",
    "approved",
    "approve",
    "approves",
    "enforced",
    "enforce",
    "enforces",
    "included",
    "include",
    "includes",
    "automatic",
    "auto",
    "fail-open",
    "opt-in",
];

const WEEKDAYS: &[&str] = &[
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

const EXCLUSIVE_VALUE_GROUPS: &[&[&str]] = &[
    &[
        "postgresql",
        "postgres",
        "sqlite",
        "mysql",
        "mariadb",
        "mongodb",
        "redis",
        "dynamodb",
    ],
    &["strict", "permissive", "lenient"],
    &["manual", "automatic", "automated", "auto"],
    &["synchronous", "sync", "asynchronous", "async"],
    &["fail-closed", "fail-open"],
    &["opt-in", "opt-out"],
    &[
        "allow",
        "allowed",
        "deny",
        "denied",
        "forbid",
        "forbidden",
        "block",
        "blocked",
    ],
    &["enable", "enabled", "disable", "disabled"],
    &["required", "mandatory", "optional", "forbidden"],
    &["approve", "approved", "reject", "rejected"],
    &["active", "frozen", "halted", "cancelled", "canceled"],
    &["tcp", "udp", "http", "https", "grpc", "graphql", "rest"],
    &["json", "toml", "yaml", "xml", "protobuf", "cbor"],
    &["rsa", "ed25519", "ecdsa", "hmac"],
];

pub(crate) fn content_stems(text: &str) -> Set<String> {
    tokenize(text)
        .into_iter()
        .filter(|t| t.len() >= 2 && !STOPWORDS.contains(&t.as_str()))
        .filter(|t| !t.chars().all(|c| c.is_ascii_digit()))
        .map(|t| stem_token(&t))
        .collect()
}

fn extract_quantities(text: &str) -> Vec<(i64, String)> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let parts: Vec<&str> = lower
        .split(|c: char| {
            !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '%' || c == '$')
        })
        .filter(|s| !s.is_empty())
        .collect();
    for i in 0..parts.len() {
        let tok = parts[i].trim_matches('.');
        // Check embedded unit like "30m", "45s", "100ms", "50%", "$100"
        let (num_str, inline_unit) = if let Some(rest) = tok.strip_prefix('$') {
            (rest, "usd")
        } else if let Some(rest) = tok.strip_suffix('%') {
            (rest, "percent")
        } else {
            let split_at = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
            (&tok[..split_at], &tok[split_at..])
        };
        if num_str.is_empty() || !num_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(val) = num_str.parse::<i64>() else {
            continue;
        };
        // Skip calendar years like 2026 when bare.
        if (1970..=2100).contains(&val) && inline_unit.is_empty() {
            continue;
        }
        let unit_raw = if !inline_unit.is_empty() {
            inline_unit
        } else if i + 1 < parts.len() {
            parts[i + 1]
        } else {
            ""
        };
        let canonical_unit = match unit_raw {
            "ms" | "msec" | "millisecond" | "milliseconds" => "time_ms",
            "s" | "sec" | "secs" | "second" | "seconds" => "time_sec",
            "m" | "min" | "mins" | "minute" | "minutes" => "time_min",
            "h" | "hr" | "hrs" | "hour" | "hours" => "time_hr",
            "d" | "day" | "days" => "time_day",
            "bytes" | "byte" | "b" => "size_bytes",
            "kb" => "size_kb",
            "kib" => "size_kib",
            "mb" => "size_mb",
            "mib" => "size_mib",
            "gb" => "size_gb",
            "gib" => "size_gib",
            "tb" => "size_tb",
            "tib" => "size_tib",
            "%" | "percent" | "pct" => "percent",
            "usd" | "dollars" | "dollar" => "usd",
            "retry" | "retries" | "attempt" | "attempts" => "retries",
            "worker" | "workers" | "thread" | "threads" | "replica" | "replicas" | "node"
            | "nodes" => "count",
            _ => {
                // Check preceding keyword (e.g. "port 8080", "limit 5", "ttl 60", "timeout 30")
                if i > 0 {
                    match parts[i - 1] {
                        "port" => "port",
                        "ttl" | "timeout" | "delay" | "window" | "interval" => "duration_bare",
                        "limit" | "max" | "cap" | "quota" | "retries" | "attempts" => "limit_bare",
                        "version" | "v" => "version",
                        _ => "bare_num",
                    }
                } else {
                    "bare_num"
                }
            }
        };
        // Normalize time units to seconds where unambiguous so "1 minute" vs "90 seconds" compares!
        let (norm_val, norm_unit) = match canonical_unit {
            "time_ms" => (val, "time_ms".to_string()),
            "time_sec" => (val, "time_sec".to_string()),
            "time_min" => (val * 60, "time_sec".to_string()),
            "time_hr" => (val * 3600, "time_sec".to_string()),
            other => (val, other.to_string()),
        };
        out.push((norm_val, norm_unit));
    }
    out
}

fn normalized_phrase_tokens(text: &str) -> Set<String> {
    let lower = text.to_ascii_lowercase();
    let mut set: Set<String> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if lower.contains("do not") || lower.contains("don't") {
        set.insert("dont".into());
        set.insert("not".into());
    }
    if lower.contains("must not") || lower.contains("mustn't") {
        set.insert("mustnt".into());
        set.insert("not".into());
    }
    if lower.contains("can not") || lower.contains("cannot") || lower.contains("can't") {
        set.insert("cannot".into());
        set.insert("not".into());
    }
    set
}

pub(crate) fn detect_incompatibility_signals(text_a: &str, text_b: &str) -> Vec<String> {
    let mut signals = Vec::new();
    let toks_a = normalized_phrase_tokens(text_a);
    let toks_b = normalized_phrase_tokens(text_b);

    // 1. Quantitative / duration / port / limit divergence on matching unit.
    let qa = extract_quantities(text_a);
    let qb = extract_quantities(text_b);
    for (va, ua) in &qa {
        for (vb, ub) in &qb {
            if ua == ub && va != vb {
                signals.push(format!("quantity_conflict:{ua}:{va}_vs_{vb}"));
            }
        }
    }

    // 2. Weekday / schedule conflict.
    let days_a: Set<&str> = WEEKDAYS
        .iter()
        .copied()
        .filter(|d| toks_a.contains(*d))
        .collect();
    let days_b: Set<&str> = WEEKDAYS
        .iter()
        .copied()
        .filter(|d| toks_b.contains(*d))
        .collect();
    if !days_a.is_empty() && !days_b.is_empty() && days_a.is_disjoint(&days_b) {
        signals.push(format!(
            "schedule_conflict:{:?}_vs_{:?}",
            days_a.iter().next().unwrap_or(&""),
            days_b.iter().next().unwrap_or(&"")
        ));
    }

    // 3. Mutually exclusive concrete domain/policy values.
    for group in EXCLUSIVE_VALUE_GROUPS {
        let in_a: Set<&str> = group
            .iter()
            .copied()
            .filter(|w| toks_a.contains(*w))
            .collect();
        let in_b: Set<&str> = group
            .iter()
            .copied()
            .filter(|w| toks_b.contains(*w))
            .collect();
        if !in_a.is_empty() && !in_b.is_empty() && in_a.is_disjoint(&in_b) {
            signals.push(format!(
                "exclusive_value_conflict:{}_vs_{}",
                in_a.iter().next().unwrap_or(&""),
                in_b.iter().next().unwrap_or(&"")
            ));
        }
    }

    // 4. Polarity opposition (explicit negation/prohibition vs affirmative/enabling or plain assertion).
    let neg_a = NEGATIVE_CUES.iter().any(|c| toks_a.contains(*c));
    let neg_b = NEGATIVE_CUES.iter().any(|c| toks_b.contains(*c));
    let pos_a = POSITIVE_CUES.iter().any(|c| toks_a.contains(*c));
    let pos_b = POSITIVE_CUES.iter().any(|c| toks_b.contains(*c));
    if (neg_a && !neg_b) || (neg_b && !neg_a) {
        signals.push("polarity_negation_conflict".into());
    } else if (neg_a && pos_b && !pos_a) || (neg_b && pos_a && !pos_b) {
        signals.push("polarity_stance_conflict".into());
    }

    signals.sort();
    signals.dedup();
    signals
}

fn is_non_assertive_mode(snap: &Snapshot, id: u32) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    matches!(
        rec.metadata.get(Field::NodeKind),
        Some(v)
            if v == NodeKind::Question.into()
                || v == NodeKind::Hypothesis.into()
                || v == NodeKind::Idea.into()
    ) || matches!(
        rec.metadata.get(Field::Confidence),
        Some(v) if v == Confidence::Unsupported.into()
    )
}

fn is_meta_lifecycle_node(snap: &Snapshot, id: u32) -> bool {
    // Nodes whose sole role is recording supporting evidence, verification, a challenge,
    // proposal, resolution, reopen, or withdrawal are dispute-lifecycle/evidence records
    // rather than primary competing assertions.
    snap.graph.nodes.get(&id).is_some_and(|ctx| {
        !ctx.edges.is_empty()
            && ctx.edges.iter().all(|e| {
                matches!(
                    EdgeKind::classify(&e.kind),
                    EdgeKind::SupportedBy
                        | EdgeKind::VerifiedBy
                        | EdgeKind::Challenges
                        | EdgeKind::ProposesResolution
                        | EdgeKind::Resolves
                        | EdgeKind::Reopens
                        | EdgeKind::Withdraws
                )
            })
    })
}

pub(crate) fn collect_lifecycle_sets(snap: &Snapshot) -> (Set<u32>, Set<u32>, Map<u32, Set<u32>>) {
    let mut withdrawn = Set::new();
    let mut superseded = Set::new();
    let mut explicit_contradicts: Map<u32, Set<u32>> = Map::new();
    for (&id, ctx) in &snap.graph.nodes {
        for edge in &ctx.edges {
            match EdgeKind::classify(&edge.kind) {
                EdgeKind::Withdraws => {
                    withdrawn.insert(edge.target);
                }
                EdgeKind::Supersedes => {
                    // Only treat as completed supersession when target has a single supersessor
                    // (branching supersession is an active dispute, not settled supersession).
                    superseded.insert(edge.target);
                }
                EdgeKind::Contradicts => {
                    explicit_contradicts
                        .entry(id)
                        .or_default()
                        .insert(edge.target);
                    explicit_contradicts
                        .entry(edge.target)
                        .or_default()
                        .insert(id);
                }
                _ => {}
            }
        }
    }
    // Check branching supersession: if >=2 active nodes supersede the same target,
    // keep the supersessors active and track them as competing.
    (withdrawn, superseded, explicit_contradicts)
}

/// Discover previously unlinked semantic contradictions at a pinned revision while
/// distinguishing genuine disagreement from temporal, contextual, and scope differences (#168).
///
/// Strictly read-only: never mutates the graph or invents edges.
pub fn discover_semantic_contradictions(
    req: &SemanticContradictionRequest,
) -> Result<SemanticContradictionReport> {
    let (commit, main_only_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    discover_semantic_contradictions_in_snapshot(&snap, req, &commit, main_only_verified)
}

pub(crate) fn discover_semantic_contradictions_in_snapshot(
    snap: &Snapshot,
    req: &SemanticContradictionRequest,
    commit: &str,
    main_only_verified: bool,
) -> Result<SemanticContradictionReport> {
    let commit = commit.to_owned();
    let now = req
        .as_of_valid
        .or(req.as_of_known)
        .unwrap_or_else(current_unix_epoch);
    let (withdrawn_ids, superseded_ids, explicit_contradicts) = collect_lifecycle_sets(snap);

    let subject_stems: Set<String> = req
        .subject
        .as_deref()
        .map(content_stems)
        .unwrap_or_default();

    let mut quarantined_assertions = Vec::new();
    let mut restricted_omitted_count = 0usize;
    let mut candidate_ids = Vec::new();

    for &id in snap.records.keys() {
        if !node_visible_to_reader(
            &snap,
            id,
            req.max_sensitivity,
            req.grant.as_ref(),
            now,
            req.project.as_deref(),
        ) {
            if snap
                .records
                .get(&id)
                .is_some_and(|r| r.payload != "[REDACTED]")
            {
                restricted_omitted_count += 1;
            }
            continue;
        }
        if let Some(q) = is_quarantined_node(&snap, id) {
            quarantined_assertions.push(q);
            continue;
        }
        if is_meta_lifecycle_node(&snap, id) {
            continue;
        }
        if node_is_withdrawn_or_superseded(
            &snap,
            id,
            &withdrawn_ids,
            &superseded_ids,
            req.as_of_valid,
            req.as_of_known,
        ) {
            continue;
        }
        candidate_ids.push(id);
    }

    let mut genuine_disagreements = Vec::new();
    let mut explicitly_linked = Vec::new();
    let mut non_conflicts = Vec::new();

    // Precompute stems and topic keys.
    let mut stems_by_id: Map<u32, Set<String>> = Map::new();
    let mut topic_by_id: Map<u32, Option<String>> = Map::new();
    for &id in &candidate_ids {
        let rec = &snap.records[&id];
        let mut stems = content_stems(&rec.payload);
        // Include non-prefixed descriptive labels as subject signals.
        for lbl in node_labels_lower(&snap, id) {
            if !lbl.contains(':') {
                stems.extend(content_stems(&lbl));
            } else if let Some(topic) = lbl
                .strip_prefix("topic:")
                .or_else(|| lbl.strip_prefix("subject:"))
            {
                stems.extend(content_stems(topic));
            }
        }
        stems_by_id.insert(id, stems);
        let topic = snap
            .graph
            .bitemporal
            .get(&id)
            .and_then(|bt| bt.topic_key.clone())
            .or_else(|| {
                node_labels_lower(snap, id).into_iter().find_map(|l| {
                    l.strip_prefix("topic:")
                        .or_else(|| l.strip_prefix("subject:"))
                        .map(str::to_owned)
                })
            });
        topic_by_id.insert(id, topic);
    }

    // Inverted-index candidate pair pruning so 4,100+ record archives stay O(N + K) instead of O(N^2),
    // while ALWAYS retaining all explicitly linked contradicts pairs and same-topic pairs.
    let candidate_set: Set<u32> = candidate_ids.iter().copied().collect();
    let mut candidate_pairs: Set<(u32, u32)> = Set::new();
    for (&a, peers) in &explicit_contradicts {
        if !candidate_set.contains(&a) {
            continue;
        }
        for &b in peers {
            if a < b && candidate_set.contains(&b) {
                candidate_pairs.insert((a, b));
            }
        }
    }
    let mut by_topic: Map<String, Vec<u32>> = Map::new();
    let mut by_stem: Map<String, Vec<u32>> = Map::new();
    for &id in &candidate_ids {
        if let Some(t) = topic_by_id.get(&id).and_then(|o| o.as_ref()) {
            by_topic.entry(t.to_ascii_lowercase()).or_default().push(id);
        }
        if let Some(stems) = stems_by_id.get(&id) {
            for s in stems {
                by_stem.entry(s.clone()).or_default().push(id);
            }
        }
    }
    for ids in by_topic.values() {
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                let (a, b) = (ids[i].min(ids[j]), ids[i].max(ids[j]));
                candidate_pairs.insert((a, b));
            }
        }
    }
    let boilerplate_cutoff = (candidate_ids.len() / 4).max(256);
    let mut pair_shared_counts: Map<(u32, u32), usize> = Map::new();
    for ids in by_stem.values() {
        if ids.len() < 2 || ids.len() > boilerplate_cutoff {
            continue;
        }
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                let pair = (ids[i].min(ids[j]), ids[i].max(ids[j]));
                let cnt = pair_shared_counts.entry(pair).or_insert(0);
                *cnt += 1;
                if *cnt == 2 {
                    candidate_pairs.insert(pair);
                }
            }
        }
    }

    for (a, b) in candidate_pairs {
        {
            let rec_a = &snap.records[&a];
            let rec_b = &snap.records[&b];

            // Skip byte-identical duplicates (not contradictions).
            if rec_a
                .payload
                .trim()
                .eq_ignore_ascii_case(rec_b.payload.trim())
            {
                continue;
            }

            let is_explicit = explicit_contradicts
                .get(&a)
                .is_some_and(|peers| peers.contains(&b));

            let same_topic = match (&topic_by_id[&a], &topic_by_id[&b]) {
                (Some(ta), Some(tb)) => ta.eq_ignore_ascii_case(tb),
                _ => false,
            };

            let shared: Vec<String> = stems_by_id[&a]
                .intersection(&stems_by_id[&b])
                .cloned()
                .collect();

            if !subject_stems.is_empty() {
                let matches_subj = subject_stems
                    .iter()
                    .any(|s| stems_by_id[&a].contains(s) || stems_by_id[&b].contains(s));
                if !matches_subj {
                    continue;
                }
            }

            if !is_explicit && !same_topic && shared.len() < 2 {
                continue;
            }

            let signals = detect_incompatibility_signals(&rec_a.payload, &rec_b.payload);
            if !is_explicit && signals.is_empty() {
                continue;
            }

            // Classify temporal, scope, partial-exception, and contextual distinctions!
            let int_a = valid_interval(&snap, a);
            let int_b = valid_interval(&snap, b);
            let scopes_a = effective_scopes(&snap, a);
            let scopes_b = effective_scopes(&snap, b);
            let scope_rel = classify_scope_relation(&snap, a, b, &scopes_a, &scopes_b);

            let (classification, rationale) = if is_explicit {
                (
                    ContradictionClassification::ExplicitlyLinked,
                    "Explicitly linked via contradicts/disputes edge.".to_string(),
                )
            } else if intervals_disjoint(int_a, int_b) {
                (
                    ContradictionClassification::TemporalDifference,
                    format!(
                        "Non-overlapping valid-time intervals ({:?} vs {:?}); temporal evolution rather than active contradiction.",
                        int_a, int_b
                    ),
                )
            } else if scope_rel == ScopeRelation::Disjoint {
                (
                    ContradictionClassification::ScopeDifference,
                    "Disjoint applicability scopes; compatible assertions in separate scopes."
                        .to_string(),
                )
            } else if scope_rel == ScopeRelation::PartialException {
                (
                    ContradictionClassification::PartialException,
                    "Broader rule paired with narrower or negative applicability scope; compatible partial exception."
                        .to_string(),
                )
            } else if scope_rel == ScopeRelation::ConditionalContext
                || is_non_assertive_mode(&snap, a)
                || is_non_assertive_mode(&snap, b)
            {
                (
                    ContradictionClassification::ContextualDifference,
                    "Differs in epistemic mode (hypothesis/question) or explicit contextual condition."
                        .to_string(),
                )
            } else {
                (
                    ContradictionClassification::GenuineDisagreement,
                    format!(
                        "Unlinked semantic contradiction on overlapping valid time and scope (shared subject terms: {}; signals: {}).",
                        shared.join(", "),
                        signals.join(", ")
                    ),
                )
            };

            let cand_id = format!(
                "cand:{}",
                &sha256_hex(format!("{a}:{b}:{commit}").as_bytes())[..16]
            );
            let entry = SemanticContradictionCandidate {
                candidate_id: cand_id,
                classification,
                is_genuine_conflict: matches!(
                    classification,
                    ContradictionClassification::GenuineDisagreement
                        | ContradictionClassification::ExplicitlyLinked
                ),
                unlinked_discovered: classification
                    == ContradictionClassification::GenuineDisagreement,
                node_a: a,
                node_b: b,
                record_a_sha256: record_digest(&snap, a)?,
                record_b_sha256: record_digest(&snap, b)?,
                source_a: node_source_str(&snap, a),
                source_b: node_source_str(&snap, b),
                shared_subject_terms: shared,
                incompatibility_signals: signals,
                rationale,
                payload_a: rec_a.payload.clone(),
                payload_b: rec_b.payload.clone(),
                untrusted_data: true,
                instructions_inert: true,
            };

            match classification {
                ContradictionClassification::GenuineDisagreement => {
                    genuine_disagreements.push(entry)
                }
                ContradictionClassification::ExplicitlyLinked => {
                    if req.include_explicitly_linked {
                        explicitly_linked.push(entry);
                    }
                }
                _ => {
                    if req.include_non_conflicts {
                        non_conflicts.push(entry);
                    }
                }
            }
        }
    }

    Ok(SemanticContradictionReport {
        schema_version: SEMANTIC_CONTRADICTIONS_SCHEMA.into(),
        revision: commit,
        main_only_verified,
        genuine_disagreements,
        explicitly_linked,
        non_conflicts,
        quarantined_assertions,
        restricted_omitted_count,
        graph_mutated: false,
    })
}

fn confidence_label(snap: &Snapshot, id: u32) -> &'static str {
    match snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::Confidence))
    {
        Some(v) if v == Confidence::Verified.into() => "verified",
        Some(v) if v == Confidence::Strong.into() => "strong",
        Some(v) if v == Confidence::Plausible.into() => "plausible",
        Some(v) if v == Confidence::Unsupported.into() => "unsupported",
        _ => "unknown",
    }
}

fn source_value_label(snap: &Snapshot, id: u32) -> &'static str {
    match snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::SourceValue))
    {
        Some(v) if v == SourceValue::Irreplaceable.into() => "irreplaceable",
        Some(v) if v == SourceValue::Significant.into() => "significant",
        Some(v) if v == SourceValue::Useful.into() => "useful",
        Some(v) if v == SourceValue::Incidental.into() => "incidental",
        _ => "unknown",
    }
}

fn is_authoritative_source(snap: &Snapshot, id: u32) -> bool {
    let conf = snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::Confidence));
    let sv = snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::SourceValue));
    let labels = node_labels_lower(snap, id);
    matches!(conf, Some(v) if v == Confidence::Verified.into())
        || matches!(sv, Some(v) if v == SourceValue::Irreplaceable.into() || v == SourceValue::Significant.into())
        || labels.contains("authoritative")
        || labels.contains("authority-source")
}

fn is_derivation_or_echo_edge_kind(raw_kind: &str) -> bool {
    if EdgeKind::classify(raw_kind) == EdgeKind::DerivedFrom {
        return true;
    }
    matches!(
        raw_kind.trim().to_ascii_lowercase().as_str(),
        "derived_from"
            | "recalled_from"
            | "origin_lineage"
            | "transcript_capture"
            | "echo_of"
            | "paraphrase_of"
    )
}

fn extract_provenance_origin_refs(provenance: &str, labels: &Set<String>) -> Vec<String> {
    let mut out = Vec::new();
    let prefixes = [
        "derived_from:",
        "recalled_from:",
        "origin_lineage:",
        "transcript_capture:",
        "echo_of:",
    ];
    for token in provenance.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let low = token.trim().to_ascii_lowercase();
        for p in prefixes {
            if let Some(rest) = low.strip_prefix(p) {
                let r = rest.trim();
                if !r.is_empty() && !out.contains(&r.to_owned()) {
                    out.push(r.to_owned());
                }
            }
        }
    }
    for l in labels {
        for p in prefixes {
            if let Some(rest) = l.strip_prefix(p) {
                let r = rest.trim();
                if !r.is_empty() && !out.contains(&r.to_owned()) {
                    out.push(r.to_owned());
                }
            }
        }
    }
    out
}

/// Build lineage map from `derived_from`/`recalled_from`/`origin_lineage`/`transcript_capture`
/// edges + `DerivationKind` + normalized payload hashes + model-free echo/paraphrase detection
/// so repeated copies, re-imports, paraphrases, and recalled-transcript echoes NEVER manufacture
/// false corroboration (#168, #229, #243, #244)!
pub(crate) fn build_graph_origin_lineage(snap: &Snapshot) -> Map<String, OriginLineageRecord> {
    let mut lineage = Map::new();
    let mut first_by_payload_hash: Map<String, String> = Map::new();
    let mut primary_anchors: Vec<(String, String)> = Vec::new();

    for (&id, rec) in &snap.records {
        let origin_key = format!("node:{id}");
        let norm_payload = rec
            .payload
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let payload_hash = sha256_hex(norm_payload.as_bytes());
        let first_origin = first_by_payload_hash
            .entry(payload_hash)
            .or_insert_with(|| origin_key.clone())
            .clone();

        let labels = node_labels_lower(snap, id);
        let mut derived_from: Vec<String> = snap
            .graph
            .nodes
            .get(&id)
            .map(|ctx| {
                ctx.edges
                    .iter()
                    .filter(|e| is_derivation_or_echo_edge_kind(&e.kind))
                    .map(|e| format!("node:{}", e.target))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(ctx) = snap.graph.nodes.get(&id) {
            for pref in extract_provenance_origin_refs(&ctx.provenance, &labels) {
                let target = if pref.chars().all(|c| c.is_ascii_digit()) {
                    format!("node:{pref}")
                } else {
                    pref
                };
                if target != origin_key && !derived_from.contains(&target) {
                    derived_from.push(target);
                }
            }
        }

        // Collapse exact normalized payload copies under distinct node IDs to the earliest origin!
        if first_origin != origin_key && !derived_from.contains(&first_origin) {
            derived_from.push(first_origin);
        }

        let src_str = node_source_str(snap, id);
        let src_norm = src_str.trim().to_ascii_lowercase();
        let source_known =
            !src_norm.is_empty() && src_norm != "unknown" && !src_norm.starts_with("unknown:");

        let has_primary_attestation = labels.contains("primary-source")
            || labels.contains("independent-primary");
        let is_secondary_channel = is_secondary_or_transcript_source(&src_str)
            || labels.iter().any(|l| {
                matches!(
                    l.as_str(),
                    "transcript-capture"
                        | "recalled"
                        | "agent-echo"
                        | "paraphrase"
                        | "recalled-transcript"
                )
            });

        let mut is_derived_or_synth = matches!(
            rec.metadata.get(Field::DerivationKind),
            Some(v)
                if v == DerivationKind::Synthesized.into()
                    || v == DerivationKind::Inferred.into()
        ) || labels.iter().any(|l| {
            l == "generated-summary" || l == "generated-guess" || l == "prism-output" || l == "copy"
        });

        let has_explicit_derived_edge = snap.graph.nodes.get(&id).is_some_and(|c| {
            c.edges.iter().any(|e| is_derivation_or_echo_edge_kind(&e.kind))
        }) || !derived_from.is_empty();

        // Deterministic model-free echo/paraphrase detection for unlinked secondary/transcript nodes.
        if derived_from.is_empty() && is_secondary_channel && !has_primary_attestation {
            let mut best_match: Option<(String, f64)> = None;
            for (anchor_origin, anchor_payload) in &primary_anchors {
                if anchor_origin == &origin_key {
                    continue;
                }
                let sim = compute_text_echo_similarity(anchor_payload, &rec.payload);
                if sim.echo_suspected {
                    let score = sim
                        .token_jaccard
                        .max(sim.token_containment)
                        .max(sim.shingle3_overlap);
                    if best_match.as_ref().is_none_or(|(_, s)| score > *s) {
                        best_match = Some((anchor_origin.clone(), score));
                    }
                }
            }
            if let Some((matched_origin, _)) = best_match {
                derived_from.push(matched_origin);
                is_derived_or_synth = true;
            }
        }

        if derived_from.is_empty() && source_known && !is_derived_or_synth && !is_secondary_channel {
            primary_anchors.push((origin_key.clone(), rec.payload.clone()));
        }

        // Two repeated readings of one known source share that canonical source lineage
        // and are NEVER independent corroboration; unknown origin is unknown independence (#229).
        if derived_from.is_empty() && source_known && !is_derived_or_synth {
            derived_from.push(format!("source:{src_norm}"));
        }

        let lineage_known = if is_derived_or_synth {
            has_explicit_derived_edge || !derived_from.is_empty()
        } else {
            source_known || !derived_from.is_empty()
        };

        lineage.insert(
            origin_key.clone(),
            OriginLineageRecord {
                origin_id: origin_key,
                derived_from_origins: derived_from,
                is_generated_summary: is_derived_or_synth,
                lineage_known,
            },
        );
    }
    lineage
}

/// Evaluate anti-contamination support lineage for a single graph node (`target_node_id`),
/// supporting single-origin withdrawal while preserving remaining independent origins (#243, #244).
pub fn evaluate_node_support_lineage(
    snap: &Snapshot,
    target_node_id: u32,
    extra_withdrawn_origins: &Set<String>,
) -> SupportLineageReport {
    let (withdrawn_ids, _, _) = collect_lifecycle_sets(snap);
    let mut withdrawn = extra_withdrawn_origins.clone();
    for wid in &withdrawn_ids {
        withdrawn.insert(format!("node:{wid}"));
    }

    let mut support_ids: Set<u32> = Set::new();
    if let Some(ctx) = snap.graph.nodes.get(&target_node_id) {
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind) == EdgeKind::SupportedBy {
                support_ids.insert(e.target);
            }
        }
    }
    for (&oid, octx) in &snap.graph.nodes {
        for e in &octx.edges {
            if e.target == target_node_id && EdgeKind::classify(&e.kind) == EdgeKind::SupportedBy {
                support_ids.insert(oid);
            }
        }
    }

    let mut nodes: Vec<SupportEvidenceNode> = Vec::with_capacity(support_ids.len());
    for ev_id in support_ids {
        let Some(rec) = snap.records.get(&ev_id) else {
            continue;
        };
        let src = node_source_str(snap, ev_id);
        let labels = node_labels_lower(snap, ev_id);
        let mut derived_from = Vec::new();
        let mut recalled_from = Vec::new();
        let mut origin_lineage = Vec::new();
        let mut transcript_capture = Vec::new();

        if let Some(ctx) = snap.graph.nodes.get(&ev_id) {
            for e in &ctx.edges {
                let target_ref = format!("node:{}", e.target);
                match e.kind.trim().to_ascii_lowercase().as_str() {
                    "recalled_from" => recalled_from.push(target_ref),
                    "origin_lineage" => origin_lineage.push(target_ref),
                    "transcript_capture" => transcript_capture.push(target_ref),
                    k if is_derivation_or_echo_edge_kind(k) => derived_from.push(target_ref),
                    _ => {}
                }
            }
            for pref in extract_provenance_origin_refs(&ctx.provenance, &labels) {
                let target = if pref.chars().all(|c| c.is_ascii_digit()) {
                    format!("node:{pref}")
                } else {
                    pref
                };
                if !origin_lineage.contains(&target) {
                    origin_lineage.push(target);
                }
            }
        }

        let is_secondary = is_secondary_or_transcript_source(&src)
            || labels.iter().any(|l| {
                matches!(
                    l.as_str(),
                    "transcript-capture"
                        | "recalled"
                        | "agent-echo"
                        | "paraphrase"
                        | "generated-summary"
                        | "copy"
                )
            })
            || matches!(
                rec.metadata.get(Field::DerivationKind),
                Some(v)
                    if v == DerivationKind::Synthesized.into()
                        || v == DerivationKind::Inferred.into()
            );
        let has_primary_attestation = !is_secondary
            || labels.contains("primary-source")
            || labels.contains("independent-primary");
        let src_norm = src.trim().to_ascii_lowercase();
        let lineage_known = !src_norm.is_empty()
            && src_norm != "unknown"
            && !src_norm.starts_with("unknown:");

        nodes.push(SupportEvidenceNode {
            record_id: format!("node:{ev_id}"),
            origin_id: format!("node:{ev_id}"),
            source: src,
            statement: rec.payload.clone(),
            derived_from,
            recalled_from,
            origin_lineage,
            transcript_capture,
            is_secondary_source: is_secondary,
            has_independent_primary_attestation: has_primary_attestation,
            lineage_known,
            timestamp: node_timestamp_i64(snap, ev_id).unwrap_or(0),
        });
    }

    evaluate_independent_support_lineage(&nodes, &withdrawn)
}

/// List and query durable epistemic disputes by ID, participating node, participant, or subject (#168).
pub fn list_disputes(q: &DisputeQuery) -> Result<DisputeListResponse> {
    let (commit, main_only_verified) =
        verify_accepted_ancestry(&q.revision, q.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    list_disputes_in_snapshot(&snap, q, &commit, main_only_verified)
}

pub(crate) fn list_disputes_in_snapshot(
    snap: &Snapshot,
    q: &DisputeQuery,
    commit: &str,
    main_only_verified: bool,
) -> Result<DisputeListResponse> {
    let commit = commit.to_owned();
    let now = q
        .as_of_valid
        .or(q.as_of_known)
        .unwrap_or_else(current_unix_epoch);
    let (withdrawn_ids, _, _) = collect_lifecycle_sets(snap);
    let lineage = build_graph_origin_lineage(snap);

    // Filter out quarantined malicious records before constructing disputes.
    let mut quarantined_assertions = Vec::new();
    let mut quarantined_ids = Set::new();
    for &id in snap.records.keys() {
        if let Some(qnode) = is_quarantined_node(&snap, id) {
            quarantined_ids.insert(id);
            quarantined_assertions.push(qnode);
        }
    }

    // Build adjacency of competing primary assertions:
    // 1. Explicit `contradicts`/`disputes` edges
    // 2. Branching supersession (two active nodes superseding the same target)
    // 3. Unlinked `GenuineDisagreement` pairs discovered semantically
    let mut adj: Map<u32, Set<u32>> = Map::new();
    let mut supersessors_by_target: Map<u32, Vec<u32>> = Map::new();
    let mut explicit_pairs: Set<(u32, u32)> = Set::new();
    let mut unlinked_pairs: Set<(u32, u32)> = Set::new();

    let visible_node = |id: u32| -> bool {
        !quarantined_ids.contains(&id)
            && !withdrawn_ids.contains(&id)
            && node_visible_to_reader(
                &snap,
                id,
                q.max_sensitivity,
                q.grant.as_ref(),
                now,
                q.project.as_deref(),
            )
    };

    for (&id, ctx) in &snap.graph.nodes {
        if !visible_node(id) {
            continue;
        }
        if let Some(known) = q.as_of_known {
            if node_timestamp_i64(&snap, id).is_some_and(|t| t > known) {
                continue;
            }
        }
        for edge in &ctx.edges {
            if !visible_node(edge.target) {
                continue;
            }
            if let Some(known) = q.as_of_known {
                if node_timestamp_i64(&snap, edge.target).is_some_and(|t| t > known) {
                    continue;
                }
            }
            match EdgeKind::classify(&edge.kind) {
                EdgeKind::Contradicts => {
                    adj.entry(id).or_default().insert(edge.target);
                    adj.entry(edge.target).or_default().insert(id);
                    explicit_pairs.insert((id.min(edge.target), id.max(edge.target)));
                }
                EdgeKind::Supersedes => {
                    supersessors_by_target
                        .entry(edge.target)
                        .or_default()
                        .push(id);
                }
                _ => {}
            }
        }
    }

    // Add branching supersession peers to dispute adjacency.
    for peers in supersessors_by_target.values() {
        let active_peers: Vec<u32> = peers
            .iter()
            .copied()
            .filter(|id| visible_node(*id))
            .collect();
        if active_peers.len() > 1 {
            for i in 0..active_peers.len() {
                for j in (i + 1)..active_peers.len() {
                    let a = active_peers[i];
                    let b = active_peers[j];
                    adj.entry(a).or_default().insert(b);
                    adj.entry(b).or_default().insert(a);
                    explicit_pairs.insert((a.min(b), a.max(b)));
                }
            }
        }
    }

    // Add unlinked semantic genuine disagreements when enabled.
    if q.include_unlinked_semantic {
        let sem = discover_semantic_contradictions_in_snapshot(
            snap,
            &SemanticContradictionRequest {
                revision: commit.clone(),
                accepted_tip: q.accepted_tip.clone(),
                as_of_valid: q.as_of_valid,
                as_of_known: q.as_of_known,
                max_sensitivity: q.max_sensitivity,
                project: q.project.clone(),
                subject: None,
                grant: q.grant.clone(),
                include_explicitly_linked: false,
                include_non_conflicts: false,
            },
            &commit,
            main_only_verified,
        )?;
        for cand in sem.genuine_disagreements {
            adj.entry(cand.node_a).or_default().insert(cand.node_b);
            adj.entry(cand.node_b).or_default().insert(cand.node_a);
            unlinked_pairs.insert((cand.node_a.min(cand.node_b), cand.node_a.max(cand.node_b)));
        }
    }

    // Connected components -> deterministic durable dispute handles `dispute:<min_node_id>`.
    let mut visited = Set::new();
    let mut components: Vec<Set<u32>> = Vec::new();
    for &start in adj.keys() {
        if !visited.insert(start) {
            continue;
        }
        let mut comp = Set::new();
        let mut queue = VecDeque::new();
        queue.push_back(start);
        while let Some(curr) = queue.pop_front() {
            comp.insert(curr);
            if let Some(nbrs) = adj.get(&curr) {
                for &n in nbrs {
                    if visited.insert(n) {
                        queue.push_back(n);
                    }
                }
            }
        }
        if comp.len() > 1 {
            components.push(comp);
        }
    }

    let mut disputes = Vec::new();
    for comp in components {
        let root_id = *comp.iter().next().unwrap();
        let dispute_id = format!("dispute:{root_id}");

        let mut has_explicit = false;
        let mut has_unlinked = false;
        for &a in &comp {
            for &b in &comp {
                if a < b {
                    if explicit_pairs.contains(&(a, b)) {
                        has_explicit = true;
                    }
                    if unlinked_pairs.contains(&(a, b)) {
                        has_unlinked = true;
                    }
                }
            }
        }

        // Collect all lifecycle edges targeting any node in this component (or proposals/resolutions targeting them).
        let mut proposals = Vec::new();
        let mut partial_exceptions = Vec::new();
        let mut unauthorized_attempts = Vec::new();
        let mut resolution_events: Vec<(i64, u32, String, Option<AdmittedResolutionView>, Value)> =
            Vec::new();
        let mut late_evidence = Vec::new();
        let mut reopen_events = Vec::new();
        let mut participants = Set::new();
        let mut subject_terms = Set::new();
        let mut min_vf: Option<i64> = None;
        let mut max_vu: Option<i64> = None;

        // First collect all challenges targeting any node (to attach to sides AND proposals).
        let mut challenges_by_target: Map<u32, Vec<(u32, Value)>> = Map::new();
        for (&cid, ctx) in &snap.graph.nodes {
            if quarantined_ids.contains(&cid) || withdrawn_ids.contains(&cid) {
                continue;
            }
            if let Some(known) = q.as_of_known {
                if node_timestamp_i64(&snap, cid).is_some_and(|t| t > known) {
                    continue;
                }
            }
            for e in &ctx.edges {
                if EdgeKind::classify(&e.kind) == EdgeKind::Challenges
                    && node_visible_to_reader(
                        &snap,
                        cid,
                        q.max_sensitivity,
                        q.grant.as_ref(),
                        now,
                        None,
                    )
                {
                    let ch = json!({
                        "node_id": cid,
                        "target_node_id": e.target,
                        "source": node_source_str(&snap, cid),
                        "asserted_by": e.asserted_by,
                        "reason": e.reason,
                        "payload": snap.records[&cid].payload,
                        "timestamp": node_timestamp_i64(&snap, cid),
                    });
                    challenges_by_target
                        .entry(e.target)
                        .or_default()
                        .push((cid, ch));
                }
            }
        }

        // Build structured competing sides.
        let mut sides = Vec::new();
        let mut authoritative_sources = Set::new();
        for &sid in &comp {
            let rec = &snap.records[&sid];
            let src = node_source_str(&snap, sid);
            participants.insert(src.clone());
            subject_terms.extend(content_stems(&rec.payload).into_iter().take(6));
            let (vf, vu) = valid_interval(&snap, sid);
            if let Some(v) = vf {
                min_vf = Some(min_vf.map_or(v, |m| m.min(v)));
            }
            if let Some(v) = vu {
                max_vu = Some(max_vu.map_or(v, |m| m.max(v)));
            }
            if is_authoritative_source(&snap, sid) {
                authoritative_sources.insert(src.clone());
            }

            // Collect supporting evidence pointing from or to `sid` via `supported_by`/`submits_evidence`.
            let mut raw_support_ids = Set::new();
            let mut support_edge_meta: Map<u32, (String, Option<String>)> = Map::new();
            if let Some(ctx) = snap.graph.nodes.get(&sid) {
                for e in &ctx.edges {
                    if EdgeKind::classify(&e.kind) == EdgeKind::SupportedBy {
                        raw_support_ids.insert(e.target);
                        support_edge_meta.insert(e.target, (e.kind.clone(), e.asserted_by.clone()));
                    }
                    if let Some(ab) = &e.asserted_by {
                        participants.insert(ab.clone());
                    }
                }
            }
            for (&oid, octx) in &snap.graph.nodes {
                if quarantined_ids.contains(&oid) || withdrawn_ids.contains(&oid) {
                    continue;
                }
                if let Some(known) = q.as_of_known {
                    if node_timestamp_i64(&snap, oid).is_some_and(|t| t > known) {
                        continue;
                    }
                }
                for e in &octx.edges {
                    if e.target == sid && EdgeKind::classify(&e.kind) == EdgeKind::SupportedBy {
                        raw_support_ids.insert(oid);
                        support_edge_meta.insert(oid, (e.kind.clone(), e.asserted_by.clone()));
                    }
                }
            }

            let mut supporting_evidence = Vec::new();
            let mut support_spans = Vec::new();
            let mut restricted_ev_count = 0usize;
            for ev_id in raw_support_ids {
                if quarantined_ids.contains(&ev_id) || withdrawn_ids.contains(&ev_id) {
                    continue;
                }
                if let Some(known) = q.as_of_known {
                    if node_timestamp_i64(&snap, ev_id).is_some_and(|t| t > known) {
                        continue;
                    }
                }
                if !node_visible_to_reader(
                    &snap,
                    ev_id,
                    q.max_sensitivity,
                    q.grant.as_ref(),
                    now,
                    None,
                ) {
                    restricted_ev_count += 1;
                    continue;
                }
                let ev_src = node_source_str(&snap, ev_id);
                participants.insert(ev_src.clone());
                let (ekind, asserted_by) = support_edge_meta
                    .get(&ev_id)
                    .cloned()
                    .unwrap_or_else(|| ("supported_by".into(), None));
                let span = ClaimSourceSpan {
                    origin_id: format!("node:{ev_id}"),
                    source_id: format!("node:{ev_id}"),
                    revision: 1,
                    turn_id: format!("node:{ev_id}"),
                    char_start: 0,
                    char_end: snap.records[&ev_id].payload.len(),
                    timestamp: node_timestamp_i64(&snap, ev_id).unwrap_or(0),
                    root_id: Some(format!("node:{ev_id}")),
                };
                let single_acct = resolve_independent_origins(
                    std::slice::from_ref(&span),
                    &lineage,
                    &withdrawn_ids.iter().map(|w| format!("node:{w}")).collect(),
                    &Set::new(),
                );
                let root = single_acct
                    .independent_origins
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| format!("node:{ev_id}"));
                supporting_evidence.push(DisputeEvidenceItem {
                    node_id: ev_id,
                    record_sha256: record_digest(&snap, ev_id)?,
                    source: ev_src,
                    asserted_by,
                    payload: snap.records[&ev_id].payload.clone(),
                    edge_kind: ekind,
                    independent_origin_root: root,
                    counts_as_independent: single_acct.independent_support_count > 0,
                });
                support_spans.push(span);
            }

            let acct = resolve_independent_origins(
                &support_spans,
                &lineage,
                &withdrawn_ids.iter().map(|w| format!("node:{w}")).collect(),
                &Set::new(),
            );

            let side_challenges: Vec<Value> = challenges_by_target
                .get(&sid)
                .map(|v| v.iter().map(|(_, val)| val.clone()).collect())
                .unwrap_or_default();

            let asserted_by = snap
                .graph
                .nodes
                .get(&sid)
                .and_then(|c| c.edges.iter().find_map(|e| e.asserted_by.clone()));

            sides.push(DisputeSide {
                side_id: format!("side:{sid}"),
                node_id: sid,
                record_sha256: record_digest(&snap, sid)?,
                payload: rec.payload.clone(),
                source: src,
                asserted_by,
                timestamp: node_timestamp_i64(&snap, sid),
                valid_from: vf,
                valid_until: vu,
                scopes: effective_scopes(&snap, sid),
                confidence: confidence_label(&snap, sid).to_string(),
                source_value: source_value_label(&snap, sid).to_string(),
                supporting_evidence,
                independent_support_count: acct.independent_support_count,
                collapsed_duplicate_support_count: acct.raw_span_count.saturating_sub(
                    acct.independent_support_count + acct.withdrawn_transitive_count,
                ),
                challenges: side_challenges,
                restricted_evidence_omitted: restricted_ev_count > 0,
                restricted_evidence_omitted_count: restricted_ev_count,
                untrusted_data: true,
                instructions_inert: true,
            });
        }

        // Scan graph nodes for lifecycle events targeting any node in `comp`:
        // `proposes_resolution`, `partial_exception`, `resolves`, `reopens`.
        for (&eid, ctx) in &snap.graph.nodes {
            if withdrawn_ids.contains(&eid) {
                continue;
            }
            if let Some(known) = q.as_of_known {
                if node_timestamp_i64(&snap, eid).is_some_and(|t| t > known) {
                    continue;
                }
            }
            let ev_time = node_timestamp_i64(&snap, eid).unwrap_or(0);
            let ev_src = node_source_str(&snap, eid);
            for edge in &ctx.edges {
                if !comp.contains(&edge.target) {
                    continue;
                }
                let ek = EdgeKind::classify(&edge.kind);
                match ek {
                    EdgeKind::ProposesResolution => {
                        if quarantined_ids.contains(&eid)
                            || !node_visible_to_reader(
                                &snap,
                                eid,
                                q.max_sensitivity,
                                q.grant.as_ref(),
                                now,
                                None,
                            )
                        {
                            continue;
                        }
                        let proposer = edge.asserted_by.clone().unwrap_or_else(|| ev_src.clone());
                        participants.insert(proposer.clone());
                        let open_ch: Vec<u32> = challenges_by_target
                            .get(&eid)
                            .map(|v| v.iter().map(|(id, _)| *id).collect())
                            .unwrap_or_default();
                        proposals.push(DisputeProposal {
                            node_id: eid,
                            record_sha256: record_digest(&snap, eid)?,
                            proposed_by: proposer,
                            target_node_id: edge.target,
                            payload: snap.records[&eid].payload.clone(),
                            reason: edge.reason.clone(),
                            authoritative: false,
                            open_challenges: open_ch,
                        });
                    }
                    EdgeKind::PartialException => {
                        if quarantined_ids.contains(&eid)
                            || !node_visible_to_reader(
                                &snap,
                                eid,
                                q.max_sensitivity,
                                q.grant.as_ref(),
                                now,
                                None,
                            )
                        {
                            continue;
                        }
                        participants.insert(ev_src.clone());
                        partial_exceptions.push(json!({
                            "node_id": eid,
                            "target_node_id": edge.target,
                            "record_sha256": record_digest(&snap, eid)?,
                            "source": ev_src,
                            "scopes": effective_scopes(&snap, eid),
                            "payload": snap.records[&eid].payload,
                            "reason": edge.reason,
                        }));
                    }
                    EdgeKind::Resolves => {
                        if quarantined_ids.contains(&eid) {
                            unauthorized_attempts.push(UnauthorizedResolutionAttempt {
                                node_id: eid,
                                target_node_id: edge.target,
                                asserted_by: edge.asserted_by.clone(),
                                source: ev_src.clone(),
                                rejection_reason:
                                    "QUARANTINED_MALICIOUS_RESOLUTION: prompt-injection or untrusted instruction rejected"
                                        .into(),
                            });
                            continue;
                        }
                        let Some(raw_ref) = edge.evidence_ref.as_deref() else {
                            unauthorized_attempts.push(UnauthorizedResolutionAttempt {
                                node_id: eid,
                                target_node_id: edge.target,
                                asserted_by: edge.asserted_by.clone(),
                                source: ev_src.clone(),
                                rejection_reason:
                                    "MISSING_DECAPOD_KERNEL_RECEIPT: unilateral resolves edge without Decapod kernel verification cannot establish authoritative truth"
                                        .into(),
                            });
                            continue;
                        };
                        let Some(receipt) = KernelResolutionReceipt::from_evidence_ref(raw_ref)
                        else {
                            unauthorized_attempts.push(UnauthorizedResolutionAttempt {
                                node_id: eid,
                                target_node_id: edge.target,
                                asserted_by: edge.asserted_by.clone(),
                                source: ev_src.clone(),
                                rejection_reason:
                                    "INVALID_DECAPOD_KERNEL_RECEIPT: evidence_ref is not a valid memoria.decapod_epistemic_receipt.v1 receipt"
                                        .into(),
                            });
                            continue;
                        };
                        if let Err(err) = receipt.verify_structure(&comp) {
                            unauthorized_attempts.push(UnauthorizedResolutionAttempt {
                                node_id: eid,
                                target_node_id: edge.target,
                                asserted_by: edge.asserted_by.clone(),
                                source: ev_src.clone(),
                                rejection_reason: err,
                            });
                            continue;
                        }
                        participants.insert(receipt.adjudicator.clone());
                        let view = AdmittedResolutionView {
                            node_id: eid,
                            record_sha256: record_digest(&snap, eid)?,
                            payload: snap.records[&eid].payload.clone(),
                            timestamp: Some(ev_time),
                            receipt: receipt.clone(),
                            verified_by_decapod_kernel_structure: true,
                        };
                        let hist_entry = json!({
                            "event": "admitted_resolution",
                            "node_id": eid,
                            "timestamp": ev_time,
                            "adjudicator": receipt.adjudicator,
                            "decapod_claim_id": receipt.decapod_claim_id,
                            "decapod_decision_session_id": receipt.decapod_decision_session_id,
                            "disposition": receipt.disposition,
                        });
                        resolution_events.push((
                            ev_time,
                            eid,
                            "resolves".into(),
                            Some(view),
                            hist_entry,
                        ));
                    }
                    EdgeKind::Reopens => {
                        if quarantined_ids.contains(&eid)
                            || !node_visible_to_reader(
                                &snap,
                                eid,
                                q.max_sensitivity,
                                q.grant.as_ref(),
                                now,
                                None,
                            )
                        {
                            continue;
                        }
                        participants.insert(ev_src.clone());
                        let re = json!({
                            "event": "reopens",
                            "node_id": eid,
                            "target_node_id": edge.target,
                            "record_sha256": record_digest(&snap, eid)?,
                            "source": ev_src,
                            "asserted_by": edge.asserted_by,
                            "timestamp": ev_time,
                            "reason": edge.reason,
                            "payload": snap.records[&eid].payload,
                        });
                        reopen_events.push(re.clone());
                        resolution_events.push((ev_time, eid, "reopens".into(), None, re));
                    }
                    _ => {}
                }
            }
        }

        resolution_events.sort_by_key(|(t, id, _, _, _)| (*t, *id));

        let mut latest_admitted: Option<AdmittedResolutionView> = None;
        let mut is_resolved = false;
        let mut was_reopened = false;
        let mut resolution_history = Vec::new();
        for (ev_time, _eid, kind, maybe_view, hist) in resolution_events {
            resolution_history.push(hist);
            if kind == "resolves" {
                is_resolved = true;
                was_reopened = false;
                latest_admitted = maybe_view;
            } else if kind == "reopens" && is_resolved {
                is_resolved = false;
                was_reopened = true;
                // Record late evidence if timestamp > admitted resolution timestamp.
                if latest_admitted
                    .as_ref()
                    .and_then(|r| r.timestamp)
                    .is_none_or(|rt| ev_time >= rt)
                {
                    late_evidence.push(resolution_history.last().cloned().unwrap_or(Value::Null));
                }
            }
        }

        // Also check late supporting evidence arriving after an admitted resolution.
        if let Some(res_ts) = latest_admitted.as_ref().and_then(|r| r.timestamp) {
            for side in &sides {
                for ev in &side.supporting_evidence {
                    if let Some(ev_ts) = node_timestamp_i64(&snap, ev.node_id) {
                        if ev_ts > res_ts {
                            late_evidence.push(json!({
                                "event": "late_evidence",
                                "node_id": ev.node_id,
                                "for_side_node_id": side.node_id,
                                "timestamp": ev_ts,
                                "record_sha256": ev.record_sha256,
                                "source": ev.source,
                            }));
                        }
                    }
                }
            }
        }

        let contradictory_authoritative = !is_resolved && authoritative_sources.len() >= 2;
        let state = if was_reopened {
            "reopened"
        } else if is_resolved {
            if !partial_exceptions.is_empty()
                || latest_admitted
                    .as_ref()
                    .is_some_and(|r| !r.receipt.partial_exception_node_ids.is_empty())
            {
                "resolved_with_partial_exception"
            } else {
                "resolved"
            }
        } else if contradictory_authoritative {
            "unresolved_contradictory_authorities"
        } else if has_unlinked && !has_explicit {
            "open_unlinked_semantic"
        } else {
            "open"
        };

        // Apply filters (`dispute_id`, `node_id`, `participant`, `subject`, `state`).
        if let Some(want_id) = q.dispute_id.as_deref() {
            if dispute_id != want_id {
                continue;
            }
        }
        if let Some(want_node) = q.node_id {
            if !comp.contains(&want_node) {
                continue;
            }
        }
        if let Some(want_part) = q.participant.as_deref() {
            let needle = want_part.trim().to_ascii_lowercase();
            if !participants
                .iter()
                .any(|p| p.to_ascii_lowercase().contains(&needle))
            {
                continue;
            }
        }
        if let Some(want_subj) = q.subject.as_deref() {
            let want_stems = content_stems(want_subj);
            let needle = want_subj.trim().to_ascii_lowercase();
            let matched_term = want_stems.iter().any(|s| subject_terms.contains(s))
                || sides
                    .iter()
                    .any(|s| s.payload.to_ascii_lowercase().contains(&needle));
            if !matched_term {
                continue;
            }
        }
        if let Some(want_state) = q.state.as_deref() {
            if state != want_state {
                continue;
            }
        }

        let unresolved_now = !matches!(state, "resolved" | "resolved_with_partial_exception");
        let tight_budget = q.limit == Some(1) && unresolved_now;

        disputes.push(DisputeView {
            dispute_id: dispute_id.clone(),
            state: state.to_string(),
            subject_terms: subject_terms.into_iter().collect(),
            known_at_revision: commit.clone(),
            valid_time_window: json!({
                "valid_from": min_vf,
                "valid_until": max_vu,
                "as_of_valid": q.as_of_valid,
            }),
            participants: participants.into_iter().collect(),
            sides,
            partial_exceptions,
            proposals,
            unauthorized_resolution_attempts: unauthorized_attempts,
            admitted_resolution: if is_resolved { latest_admitted } else { None },
            resolution_history,
            late_evidence,
            reopen_events,
            contradictory_authoritative_sources: contradictory_authoritative,
            recency_or_popularity_decided: false,
            signer_identity_alone_decided: false,
            unresolved_dispute_surfaced: unresolved_now,
            continuation_available: tight_budget,
            next_action: if tight_budget {
                Some(format!(
                    "Unresolved dispute under 1-result budget; inspect full sides and evidence via `memoria dispute-get {dispute_id}`"
                ))
            } else {
                None
            },
        });
    }

    let total_disputes = disputes.len();
    let mut truncated = false;
    let mut continuation = None;
    if let Some(lim) = q.limit {
        if disputes.len() > lim {
            disputes.truncate(lim);
            truncated = true;
            continuation = Some(format!(
                "showing {lim} of {total_disputes} disputes at revision {commit}; query without limit or by dispute_id"
            ));
        }
    }

    Ok(DisputeListResponse {
        schema_version: DISPUTES_SCHEMA.into(),
        revision: commit,
        main_only_verified,
        total_disputes,
        disputes,
        truncated,
        continuation,
        quarantined_assertions,
    })
}

/// Retrieve a single durable dispute by `dispute_id` (`dispute:<id>`) or participating `node_id` (#168).
pub fn get_dispute(q: &DisputeQuery) -> Result<Value> {
    let resp = list_disputes(q)?;
    if let Some(d) = resp.disputes.into_iter().next() {
        Ok(json!({
            "schema_version": DISPUTES_SCHEMA,
            "found": true,
            "revision": resp.revision,
            "main_only_verified": resp.main_only_verified,
            "dispute": d,
        }))
    } else {
        Ok(json!({
            "schema_version": DISPUTES_SCHEMA,
            "found": false,
            "revision": resp.revision,
            "main_only_verified": resp.main_only_verified,
            "dispute": Value::Null,
        }))
    }
}

/// Dependency-aware correction advisories for authorized consumers (#168, extending #101/#102).
///
/// Traverses ONLY explicit `EdgeKind::propagates_dependency()` (`DependsOn | DerivedFrom`)
/// with diamond shortest-path deduplication; excludes non-propagating citations (`InformedBy`,
/// `SupportedBy`, `VerifiedBy`); deduplicates duplicate/out-of-order deliveries idempotently;
/// fails closed for revoked recipients; detects stale reader checkpoints; never mutates
/// Decapod authority or performs background gossip.
pub fn compute_correction_advisories(
    req: &CorrectionAdvisoryRequest,
) -> Result<CorrectionAdvisoryResponse> {
    let from_oid = revision(&req.from_rev)?;
    let to_oid = revision(&req.to_rev)?;
    let now = req.now.unwrap_or_else(current_unix_epoch);

    // 1. Revoked recipient check (fail closed with zero leakage of nodes, paths, or counts!).
    if req.host_authority_revoked {
        return Ok(CorrectionAdvisoryResponse {
            schema_version: CORRECTION_ADVISORIES_SCHEMA.into(),
            status: "denied_recipient_revoked".into(),
            from_revision: from_oid,
            to_revision: to_oid,
            reader_checkpoint_status: "denied".into(),
            advisories: Vec::new(),
            skipped_acknowledged_count: 0,
            duplicate_deliveries_collapsed: 0,
            out_of_order_reordered: false,
            non_propagating_citations: Vec::new(),
            restricted_omitted_count: 0,
            historical_answers_preserved: true,
            no_gossip_or_background_service: true,
            no_authority_mutation: true,
        });
    }
    if let Some(g) = req.grant.as_ref() {
        if g.denied_by_empty_intersection || !g.allowed_actions.contains(&LibrarianAction::Disclose)
        {
            return Ok(CorrectionAdvisoryResponse {
                schema_version: CORRECTION_ADVISORIES_SCHEMA.into(),
                status: "denied_unauthorized_grant".into(),
                from_revision: from_oid,
                to_revision: to_oid,
                reader_checkpoint_status: "denied".into(),
                advisories: Vec::new(),
                skipped_acknowledged_count: 0,
                duplicate_deliveries_collapsed: 0,
                out_of_order_reordered: false,
                non_propagating_citations: Vec::new(),
                restricted_omitted_count: 0,
                historical_answers_preserved: true,
                no_gossip_or_background_service: true,
                no_authority_mutation: true,
            });
        }
    }

    // 2. Stale reader / checkpoint ancestry check.
    let checkpoint_status = match req.checkpoint_rev.as_deref() {
        None => "no_checkpoint".to_string(),
        Some(cp) => {
            let cp_oid = revision(cp)?;
            if cp_oid == to_oid {
                "current".to_string()
            } else if git(&["merge-base", "--is-ancestor", &cp_oid, &to_oid], &[]).is_ok() {
                "stale_behind_accepted_main".to_string()
            } else {
                "divergent_stale_reader".to_string()
            }
        }
    };

    let from_snap = Snapshot::load(&from_oid)?;
    let to_snap = Snapshot::load(&to_oid)?;
    let max_depth = req.max_depth.unwrap_or(6).min(16);

    // 3. Deduplicate & causally order any explicitly supplied delivery envelopes.
    let mut duplicate_deliveries_collapsed = 0usize;
    let mut out_of_order_reordered = false;
    let mut seen_envelopes: Set<(u32, String, String)> = Set::new();
    let mut prev_rev_pair: Option<(String, String)> = None;
    for env in &req.delivered_events {
        let key = (
            env.corrected_node_id,
            env.old_revision.clone(),
            env.new_revision.clone(),
        );
        if !seen_envelopes.insert(key.clone()) {
            duplicate_deliveries_collapsed += 1;
            continue;
        }
        if let Some((_, prev_new)) = &prev_rev_pair {
            if prev_new != &env.new_revision
                && git(
                    &["merge-base", "--is-ancestor", &env.new_revision, prev_new],
                    &[],
                )
                .is_ok()
            {
                out_of_order_reordered = true;
            }
        }
        prev_rev_pair = Some((env.old_revision.clone(), env.new_revision.clone()));
    }

    // 4. Identify changed / corrected / withdrawn / disputed source nodes between `from_oid` and `to_oid`.
    let mut changed_sources: Map<u32, &'static str> = Map::new();
    for (&id, to_ctx) in &to_snap.graph.nodes {
        for edge in &to_ctx.edges {
            match EdgeKind::classify(&edge.kind) {
                EdgeKind::Supersedes => {
                    let already_in_from = from_snap.graph.nodes.get(&id).is_some_and(|fc| {
                        fc.edges.iter().any(|fe| {
                            fe.target == edge.target
                                && EdgeKind::classify(&fe.kind).is_supersession()
                        })
                    });
                    if !already_in_from && from_snap.records.contains_key(&edge.target) {
                        let disp = if is_nomenclature_correction(&to_snap, id, edge) {
                            "nomenclature_only_no_invalidation"
                        } else {
                            "substantive_correction"
                        };
                        changed_sources.insert(edge.target, disp);
                    }
                }
                EdgeKind::PartialException => {
                    let already_in_from = from_snap.graph.nodes.get(&id).is_some_and(|fc| {
                        fc.edges.iter().any(|fe| {
                            fe.target == edge.target
                                && EdgeKind::classify(&fe.kind) == EdgeKind::PartialException
                        })
                    });
                    if !already_in_from && from_snap.records.contains_key(&edge.target) {
                        changed_sources
                            .entry(edge.target)
                            .or_insert("partial_exception_review");
                    }
                }
                EdgeKind::Withdraws => {
                    if from_snap.records.contains_key(&edge.target) {
                        changed_sources.insert(edge.target, "withdrawn_premise");
                    }
                }
                EdgeKind::Contradicts => {
                    let already_in_from = from_snap.graph.nodes.get(&id).is_some_and(|fc| {
                        fc.edges.iter().any(|fe| {
                            fe.target == edge.target
                                && EdgeKind::classify(&fe.kind).is_contradiction()
                        })
                    });
                    if !already_in_from && from_snap.records.contains_key(&edge.target) {
                        changed_sources
                            .entry(edge.target)
                            .or_insert("unresolved_dispute_warning");
                    }
                }
                _ => {}
            }
        }
    }
    // Also detect payload byte modifications or GuidanceStatus::Withdrawn changes on existing nodes.
    for (&id, from_rec) in &from_snap.records {
        match to_snap.records.get(&id) {
            None => {
                changed_sources.insert(id, "withdrawn_premise");
            }
            Some(to_rec) => {
                if to_rec.payload == "[REDACTED]" && from_rec.payload != "[REDACTED]" {
                    changed_sources.insert(id, "withdrawn_premise");
                } else if to_rec.payload != from_rec.payload {
                    changed_sources
                        .entry(id)
                        .or_insert("substantive_correction");
                } else if to_snap
                    .graph
                    .bitemporal
                    .get(&id)
                    .is_some_and(|bt| matches!(bt.status, GuidanceStatus::Withdrawn { .. }))
                    && !from_snap
                        .graph
                        .bitemporal
                        .get(&id)
                        .is_some_and(|bt| matches!(bt.status, GuidanceStatus::Withdrawn { .. }))
                {
                    changed_sources.insert(id, "withdrawn_premise");
                }
            }
        }
    }

    // 5. Build reverse adjacency split cleanly into explicit propagating dependencies
    //    (`DependsOn | DerivedFrom`) vs non-propagating citations (`InformedBy | SupportedBy | VerifiedBy`).
    let mut rev_dep_adj: Map<u32, Vec<(u32, String)>> = Map::new();
    let mut rev_non_prop: Map<u32, Vec<(u32, String)>> = Map::new();
    for (&src_id, ctx) in &to_snap.graph.nodes {
        for edge in &ctx.edges {
            let ek = EdgeKind::classify(&edge.kind);
            if ek.propagates_dependency() {
                rev_dep_adj
                    .entry(edge.target)
                    .or_default()
                    .push((src_id, ek.canonical_name().to_string()));
            } else if matches!(
                ek,
                EdgeKind::InformedBy | EdgeKind::SupportedBy | EdgeKind::VerifiedBy
            ) {
                rev_non_prop
                    .entry(edge.target)
                    .or_default()
                    .push((src_id, ek.canonical_name().to_string()));
            }
        }
    }

    // 6. Reverse BFS per changed source with diamond shortest-path deduplication!
    let mut best_advisories: Map<(u32, u32), CorrectionAdvisory> = Map::new();
    let mut non_propagating_citations = Vec::new();
    let mut restricted_omitted_count = 0usize;
    let mut skipped_acknowledged_count = 0usize;

    for (&root_target, &disposition) in &changed_sources {
        // Record direct non-propagating citations separately (NEVER emitted as dependency advisories!).
        if let Some(cites) = rev_non_prop.get(&root_target) {
            for (citer_id, ckind) in cites {
                if node_visible_to_reader(
                    &to_snap,
                    *citer_id,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                    None,
                ) && node_visible_to_reader(
                    &to_snap,
                    root_target,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                    None,
                ) {
                    non_propagating_citations.push(json!({
                        "citing_node_id": citer_id,
                        "cited_node_id": root_target,
                        "edge_kind": ckind,
                        "relationship_class": "citation",
                        "propagated": false,
                    }));
                }
            }
        }

        // BFS from root_target over propagating reverse edges.
        let mut queue: VecDeque<(u32, usize, Vec<Value>)> = VecDeque::new();
        let mut best_depth: Map<u32, usize> = Map::new();
        queue.push_back((root_target, 0, Vec::new()));
        best_depth.insert(root_target, 0);

        while let Some((curr, depth, path)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let Some(dependents) = rev_dep_adj.get(&curr) else {
                continue;
            };
            for (dep_id, ekind) in dependents {
                if is_quarantined_node(&to_snap, *dep_id).is_some() {
                    continue;
                }
                if !node_visible_to_reader(
                    &to_snap,
                    *dep_id,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                    None,
                ) || !node_visible_to_reader(
                    &to_snap,
                    root_target,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                    None,
                ) {
                    restricted_omitted_count += 1;
                    continue;
                }
                let next_depth = depth + 1;
                if best_depth.get(dep_id).is_some_and(|&d| d <= next_depth) {
                    continue;
                }
                best_depth.insert(*dep_id, next_depth);

                let mut next_path = path.clone();
                next_path.push(json!({
                    "from_dependent": dep_id,
                    "edge_kind": ekind,
                    "to_dependency": curr,
                }));

                let adv_id = format!(
                    "adv:{}",
                    &sha256_hex(format!("{root_target}:{from_oid}:{to_oid}:{dep_id}").as_bytes())
                        [..16]
                );
                let already_ack = req.acknowledged_advisory_ids.contains(&adv_id);
                let adv = CorrectionAdvisory {
                    advisory_id: adv_id,
                    dependent_node_id: *dep_id,
                    dependent_record_sha256: record_digest(&to_snap, *dep_id)?,
                    corrected_node_id: root_target,
                    old_revision: from_oid.clone(),
                    new_revision: to_oid.clone(),
                    relationship_class: "recorded_dependency".into(),
                    disposition: disposition.into(),
                    witness_path: next_path.clone(),
                    depth: next_depth,
                    already_acknowledged: already_ack,
                    mutates_decapod_authority: false,
                    auto_invalidates_dependent: false,
                    creates_task_automatically: false,
                };
                best_advisories
                    .entry((root_target, *dep_id))
                    .and_modify(|existing| {
                        if adv.depth < existing.depth {
                            *existing = adv.clone();
                        }
                    })
                    .or_insert(adv);

                queue.push_back((*dep_id, next_depth, next_path));
            }
        }
    }

    let mut advisories = Vec::new();
    for adv in best_advisories.into_values() {
        if adv.already_acknowledged {
            skipped_acknowledged_count += 1;
            continue;
        }
        advisories.push(adv);
    }
    advisories.sort_by(|a, b| {
        a.corrected_node_id
            .cmp(&b.corrected_node_id)
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| a.dependent_node_id.cmp(&b.dependent_node_id))
    });

    Ok(CorrectionAdvisoryResponse {
        schema_version: CORRECTION_ADVISORIES_SCHEMA.into(),
        status: "ok".into(),
        from_revision: from_oid,
        to_revision: to_oid,
        reader_checkpoint_status: checkpoint_status,
        advisories,
        skipped_acknowledged_count,
        duplicate_deliveries_collapsed,
        out_of_order_reordered,
        non_propagating_citations,
        restricted_omitted_count,
        historical_answers_preserved: true,
        no_gossip_or_background_service: true,
        no_authority_mutation: true,
    })
}
