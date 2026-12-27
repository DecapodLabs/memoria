//! Provider-neutral experiential intake, epistemic tiering, and evidence-addressable
//! progressive recall (`DecapodLabs/memoria#288`).
//!
//! Guarantees:
//! - Pure offline Rust (`#![forbid(unsafe_code)]`, zero Decapod dependency, zero
//!   mandatory external model or daemon).
//! - Versioned `ExperientialEventEnvelope` preserving unknown event kinds verbatim
//!   without granting authority.
//! - Resumable `IncrementalIntakeCursor` handling partial writes, log rotation,
//!   truncation, retries, and restarts without skipping or double-counting.
//! - Exact deduplication on `(source_id, source_span, content_digest_sha256)` while
//!   preserving distinct same-text observations (different turn/span/source).
//! - Strict recapture guard: observations with `recalled_from_memory == true` can
//!   NEVER become independent `AdmittedKnowledge`.
//! - Explicit separation of `Observation`, `CandidateInterpretation`, and
//!   `AdmittedKnowledge` (preserving failed attempts, rationale, corrections, and
//!   independently verified outcomes).
//! - Progressive evidence expansion (`L0Headers -> L1BoundedSnippets -> L2FullEvidence`)
//!   with exact `(store_id, revision, node_id, source_id, source_span, attribution,
//!   uncertainty, correction_state)`.

use crate::codec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BTreeMap as Map, BTreeSet as Set},
};

/// Current wire schema version for `ExperientialEventEnvelope`.
pub const EXPERIENTIAL_ENVELOPE_SCHEMA_VERSION: u32 = 1;

/// Provider-neutral experiential event kind.
///
/// Unknown event kinds are preserved verbatim as `Unknown(String)` and NEVER
/// confer authority or direct admission eligibility.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExperientialEventKind {
    UserMessage,
    AssistantMessage,
    ToolCall,
    ToolResult,
    FailedAttempt,
    Correction,
    VerifiedOutcome,
    Rationale,
    SubagentSpawn,
    SubagentReport,
    Unknown(String),
}

impl ExperientialEventKind {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user_message" => Self::UserMessage,
            "assistant_message" => Self::AssistantMessage,
            "tool_call" => Self::ToolCall,
            "tool_result" => Self::ToolResult,
            "failed_attempt" => Self::FailedAttempt,
            "correction" => Self::Correction,
            "verified_outcome" => Self::VerifiedOutcome,
            "rationale" => Self::Rationale,
            "subagent_spawn" => Self::SubagentSpawn,
            "subagent_report" => Self::SubagentReport,
            _ => Self::Unknown(raw.trim().to_owned()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::UserMessage => "user_message",
            Self::AssistantMessage => "assistant_message",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::FailedAttempt => "failed_attempt",
            Self::Correction => "correction",
            Self::VerifiedOutcome => "verified_outcome",
            Self::Rationale => "rationale",
            Self::SubagentSpawn => "subagent_spawn",
            Self::SubagentReport => "subagent_report",
            Self::Unknown(s) => s.as_str(),
        }
    }

    /// Experiential events NEVER confer control-plane authority by themselves.
    pub const fn grants_authority(&self) -> bool {
        false
    }

    /// Unknown event kinds are preserved verbatim for auditability but cannot
    /// independently authorize knowledge admission.
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }
}

impl Serialize for ExperientialEventKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ExperientialEventKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(&raw))
    }
}

/// Byte/line span within an external experiential transcript or log source.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start_byte: u64,
    pub end_byte: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u32>,
}

/// Versioned, provider-neutral experiential event envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperientialEventEnvelope {
    pub schema_version: u32,
    pub source_id: String,
    pub harness_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_id: Option<String>,
    pub turn_index: u32,
    pub block_index: u32,
    pub observed_at: String,
    pub event_kind: ExperientialEventKind,
    pub content: String,
    pub content_digest_sha256: String,
    pub source_span: SourceSpan,
    #[serde(default)]
    pub recalled_from_memory: bool,
}

impl ExperientialEventEnvelope {
    /// Construct a validated v1 envelope with computed SHA-256 content digest.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source_id: impl Into<String>,
        harness_id: impl Into<String>,
        session_id: impl Into<String>,
        parent_session_id: Option<String>,
        subagent_id: Option<String>,
        turn_index: u32,
        block_index: u32,
        observed_at: impl Into<String>,
        event_kind: ExperientialEventKind,
        content: impl Into<String>,
        source_span: SourceSpan,
        recalled_from_memory: bool,
    ) -> Self {
        let content_str = content.into();
        let digest = sha256_hex(content_str.as_bytes());
        Self {
            schema_version: EXPERIENTIAL_ENVELOPE_SCHEMA_VERSION,
            source_id: source_id.into(),
            harness_id: harness_id.into(),
            session_id: session_id.into(),
            parent_session_id,
            subagent_id,
            turn_index,
            block_index,
            observed_at: observed_at.into(),
            event_kind,
            content: content_str,
            content_digest_sha256: digest,
            source_span,
            recalled_from_memory,
        }
    }

    /// Validate schema version, required fields, span bounds, and content digest integrity.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != EXPERIENTIAL_ENVELOPE_SCHEMA_VERSION {
            return Err(format!(
                "UNSUPPORTED_ENVELOPE_VERSION: unsupported schema_version {} (expected {EXPERIENTIAL_ENVELOPE_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.source_id.trim().is_empty() {
            return Err("INVALID_ENVELOPE: source_id must be non-empty".into());
        }
        if self.harness_id.trim().is_empty() {
            return Err("INVALID_ENVELOPE: harness_id must be non-empty".into());
        }
        if self.session_id.trim().is_empty() {
            return Err("INVALID_ENVELOPE: session_id must be non-empty".into());
        }
        if self.observed_at.trim().is_empty() {
            return Err("INVALID_ENVELOPE: observed_at must be non-empty".into());
        }
        if self.source_span.end_byte < self.source_span.start_byte {
            return Err("INVALID_ENVELOPE: source_span.end_byte < start_byte".into());
        }
        let expected_digest = sha256_hex(self.content.as_bytes());
        if self.content_digest_sha256 != expected_digest {
            return Err(format!(
                "ENVELOPE_DIGEST_MISMATCH: expected {expected_digest}, got {}",
                self.content_digest_sha256
            ));
        }
        Ok(())
    }

    /// Exact deduplication key: `(source_id, source_span, content_digest_sha256)`.
    ///
    /// Distinct same-text observations at different turns, spans, or sources produce
    /// distinct keys and are preserved independently.
    pub fn dedup_key(&self) -> DedupKey {
        DedupKey {
            source_id: self.source_id.clone(),
            start_byte: self.source_span.start_byte,
            end_byte: self.source_span.end_byte,
            content_digest_sha256: self.content_digest_sha256.clone(),
        }
    }
}

/// Exact deduplication key for experiential observations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DedupKey {
    pub source_id: String,
    pub start_byte: u64,
    pub end_byte: u64,
    pub content_digest_sha256: String,
}

impl DedupKey {
    pub fn to_storage_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.source_id, self.start_byte, self.end_byte, self.content_digest_sha256
        )
    }
}

/// Resumable incremental cursor per intake source.
///
/// Tracks byte offset, stream header fingerprint (for rotation detection),
/// processed event count, and restarts cleanly across partial writes, rotation,
/// truncation, and retries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalIntakeCursor {
    pub source_id: String,
    pub byte_offset: u64,
    pub last_event_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_fingerprint_sha256: Option<String>,
    pub rotation_count: u64,
    pub truncation_count: u64,
    pub processed_keys: Set<DedupKey>,
}

impl IncrementalIntakeCursor {
    pub fn new(source_id: impl Into<String>) -> Self {
        Self {
            source_id: source_id.into(),
            ..Self::default()
        }
    }
}

/// Summary of an incremental experiential intake batch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeBatchReport {
    pub ingested_count: usize,
    pub duplicates_skipped: usize,
    pub recapture_flagged_count: usize,
    pub unknown_kind_preserved_count: usize,
    pub partial_tail_bytes: usize,
    pub rotation_detected: bool,
    pub truncation_detected: bool,
    pub ingested_node_ids: Vec<u32>,
}

/// Explicit epistemic separation between raw observations, candidate interpretations,
/// and independently verified admitted knowledge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicTier {
    Observation,
    CandidateInterpretation,
    AdmittedKnowledge,
}

/// Correction and freshness state surfaced transparently in every recall hit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CorrectionState {
    #[default]
    Current,
    Corrected {
        superseded_by: String,
        reason: String,
    },
    Stale {
        reason: String,
    },
    Withdrawn {
        reason: String,
    },
}

/// Raw ingested experiential observation (tier 1: non-authoritative).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationRecord {
    pub observation_id: String,
    pub node_id: u32,
    pub envelope: ExperientialEventEnvelope,
    pub tier: EpistemicTier,
    pub eligible_for_admission: bool,
    pub correction_state: CorrectionState,
    pub failed_attempt: bool,
}

/// Candidate interpretation synthesized from observations (tier 2: unverified).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateInterpretation {
    pub candidate_id: String,
    pub node_id: u32,
    pub summary: String,
    pub rationale: String,
    pub supporting_observation_ids: Vec<String>,
    pub failed_attempt_ids: Vec<String>,
    pub uncertainty: String,
    pub correction_state: CorrectionState,
    pub recalled_only: bool,
}

/// Independently verified admitted knowledge (tier 3: backed by verification proof).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedKnowledge {
    pub knowledge_id: String,
    pub node_id: u32,
    pub claim: String,
    pub rationale: String,
    pub supporting_observation_ids: Vec<String>,
    pub failed_attempt_ids: Vec<String>,
    pub verification_evidence_ref: String,
    pub verified_outcome: String,
    pub uncertainty: String,
    pub correction_state: CorrectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
}

/// Progressive recall disclosure depth (`L0 -> L1 -> L2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressiveRecallLevel {
    L0Headers,
    L1BoundedSnippets,
    L2FullEvidence,
}

/// Provenance and lineage attribution attached to every evidence hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceAttribution {
    pub harness_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    pub epistemic_tier: EpistemicTier,
    pub recalled_from_memory: bool,
}

/// Evidence-addressable recall hit with bounded progressive payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHit {
    pub store_id: String,
    pub revision: String,
    pub node_id: u32,
    pub record_id: String,
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
    pub source_available: bool,
    pub level: ProgressiveRecallLevel,
    pub score: u64,
    pub header: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_evidence: Option<String>,
    pub attribution: EvidenceAttribution,
    pub uncertainty: String,
    pub correction_state: CorrectionState,
    pub estimated_tokens: usize,
}

/// Request parameters for offline lexical/graph progressive recall.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressiveRecallRequest {
    pub query: String,
    pub level: ProgressiveRecallLevel,
    pub limit: usize,
    #[serde(default)]
    pub include_stale: bool,
    #[serde(default)]
    pub include_corrected: bool,
    #[serde(default)]
    pub include_recalled_from_memory: bool,
    #[serde(default = "default_max_snippet_chars")]
    pub max_snippet_chars: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_filter: Option<String>,
}

fn default_max_snippet_chars() -> usize {
    160
}

impl ProgressiveRecallRequest {
    pub fn new(query: impl Into<String>, level: ProgressiveRecallLevel, limit: usize) -> Self {
        Self {
            query: query.into(),
            level,
            limit,
            include_stale: false,
            include_corrected: false,
            include_recalled_from_memory: false,
            max_snippet_chars: default_max_snippet_chars(),
            session_filter: None,
            harness_filter: None,
        }
    }
}

/// Response from `progressive_recall`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressiveRecallResponse {
    pub store_id: String,
    pub revision: String,
    pub level: ProgressiveRecallLevel,
    pub retrieval_mode: String,
    pub external_model_used: bool,
    pub daemon_required: bool,
    pub total_estimated_tokens: usize,
    pub hits: Vec<EvidenceHit>,
}

/// In-memory / serializable experiential store with disposable rebuildable lexical index.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExperientialStore {
    pub store_id: String,
    pub revision: String,
    next_node_id: u32,
    pub observations: Map<String, ObservationRecord>,
    pub candidates: Map<String, CandidateInterpretation>,
    pub admitted: Map<String, AdmittedKnowledge>,
    pub node_to_record_id: Map<u32, String>,
    pub dedup_index: Map<String, String>,
    pub missing_sources: Set<String>,
    /// Derived disposable lexical inverted index (`term -> Set<node_id>`).
    #[serde(skip)]
    lexical_index: Map<String, Set<u32>>,
    /// Derived disposable adjacency index (`node_id -> Set<node_id>`).
    #[serde(skip)]
    lineage_graph: Map<u32, Set<u32>>,
}

impl ExperientialStore {
    pub fn new(store_id: impl Into<String>, revision: impl Into<String>) -> Self {
        Self {
            store_id: store_id.into(),
            revision: revision.into(),
            next_node_id: 1,
            ..Self::default()
        }
    }

    pub fn observation_count(&self) -> usize {
        self.observations.len()
    }

    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    pub fn admitted_count(&self) -> usize {
        self.admitted.len()
    }

    /// Mark an external source file/stream as unavailable so recall degrades gracefully
    /// without crashing and surfaces `source_available = false` in hit uncertainty.
    pub fn mark_source_missing(&mut self, source_id: &str) {
        self.missing_sources.insert(source_id.to_owned());
    }

    /// Clear missing-source status once a source becomes available again.
    pub fn mark_source_available(&mut self, source_id: &str) {
        self.missing_sources.remove(source_id);
    }

    /// Drop and deterministically rebuild the derived lexical and lineage graph index
    /// purely from canonical records (proving derived indexes are disposable).
    pub fn rebuild_lexical_index(&mut self) {
        self.lexical_index.clear();
        self.lineage_graph.clear();

        // Index observations and parent/subagent session lineage.
        let mut session_nodes: Map<String, Vec<u32>> = Map::new();
        for obs in self.observations.values() {
            index_text(&mut self.lexical_index, obs.node_id, &obs.envelope.content);
            index_text(
                &mut self.lexical_index,
                obs.node_id,
                &obs.envelope.harness_id,
            );
            index_text(
                &mut self.lexical_index,
                obs.node_id,
                &obs.envelope.session_id,
            );
            if let Some(ref sub) = obs.envelope.subagent_id {
                index_text(&mut self.lexical_index, obs.node_id, sub);
            }
            session_nodes
                .entry(obs.envelope.session_id.clone())
                .or_default()
                .push(obs.node_id);
        }

        // Link child subagent session observations to parent session observations.
        for obs in self.observations.values() {
            if let Some(ref parent_sess) = obs.envelope.parent_session_id {
                if let Some(parent_ids) = session_nodes.get(parent_sess) {
                    for &pid in parent_ids {
                        self.lineage_graph
                            .entry(obs.node_id)
                            .or_default()
                            .insert(pid);
                        self.lineage_graph
                            .entry(pid)
                            .or_default()
                            .insert(obs.node_id);
                    }
                }
            }
        }

        // Index candidate interpretations and link to supporting observations / failed attempts.
        for cand in self.candidates.values() {
            index_text(&mut self.lexical_index, cand.node_id, &cand.summary);
            index_text(&mut self.lexical_index, cand.node_id, &cand.rationale);
            for obs_id in cand
                .supporting_observation_ids
                .iter()
                .chain(cand.failed_attempt_ids.iter())
            {
                if let Some(obs) = self.observations.get(obs_id) {
                    self.lineage_graph
                        .entry(cand.node_id)
                        .or_default()
                        .insert(obs.node_id);
                    self.lineage_graph
                        .entry(obs.node_id)
                        .or_default()
                        .insert(cand.node_id);
                }
            }
        }

        // Index admitted knowledge and link to supporting observations / failed attempts.
        for know in self.admitted.values() {
            index_text(&mut self.lexical_index, know.node_id, &know.claim);
            index_text(&mut self.lexical_index, know.node_id, &know.rationale);
            index_text(
                &mut self.lexical_index,
                know.node_id,
                &know.verified_outcome,
            );
            for obs_id in know
                .supporting_observation_ids
                .iter()
                .chain(know.failed_attempt_ids.iter())
            {
                if let Some(obs) = self.observations.get(obs_id) {
                    self.lineage_graph
                        .entry(know.node_id)
                        .or_default()
                        .insert(obs.node_id);
                    self.lineage_graph
                        .entry(obs.node_id)
                        .or_default()
                        .insert(know.node_id);
                }
            }
        }
    }

    fn alloc_node_id(&mut self) -> u32 {
        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        id
    }

    /// Create a non-authoritative `CandidateInterpretation` linked to supporting
    /// observations and any preserved failed attempts.
    pub fn propose_candidate(
        &mut self,
        summary: impl Into<String>,
        rationale: impl Into<String>,
        supporting_observation_ids: Vec<String>,
        failed_attempt_ids: Vec<String>,
        uncertainty: impl Into<String>,
    ) -> Result<CandidateInterpretation, String> {
        let summary_str = summary.into();
        let rationale_str = rationale.into();
        if summary_str.trim().is_empty() {
            return Err("INVALID_CANDIDATE: summary must be non-empty".into());
        }
        if supporting_observation_ids.is_empty() {
            return Err(
                "INVALID_CANDIDATE: at least one supporting_observation_id is required".into(),
            );
        }
        let mut all_recalled = true;
        for id in &supporting_observation_ids {
            let obs = self
                .observations
                .get(id)
                .ok_or_else(|| format!("UNKNOWN_OBSERVATION: {id}"))?;
            if !obs.envelope.recalled_from_memory {
                all_recalled = false;
            }
        }
        for id in &failed_attempt_ids {
            if !self.observations.contains_key(id) {
                return Err(format!("UNKNOWN_FAILED_ATTEMPT_OBSERVATION: {id}"));
            }
        }
        let node_id = self.alloc_node_id();
        let id_seed = format!(
            "cand|{}|{}|{}",
            node_id,
            summary_str,
            supporting_observation_ids.join(",")
        );
        let candidate_id = format!("cand:{}", &sha256_hex(id_seed.as_bytes())[..16]);
        let candidate = CandidateInterpretation {
            candidate_id: candidate_id.clone(),
            node_id,
            summary: summary_str,
            rationale: rationale_str,
            supporting_observation_ids,
            failed_attempt_ids,
            uncertainty: uncertainty.into(),
            correction_state: CorrectionState::Current,
            recalled_only: all_recalled,
        };
        self.node_to_record_id.insert(node_id, candidate_id.clone());
        self.candidates.insert(candidate_id, candidate.clone());
        self.rebuild_lexical_index();
        Ok(candidate)
    }

    /// Promote a `CandidateInterpretation` to `AdmittedKnowledge` with an independent
    /// verification reference.
    ///
    /// Enforces the recapture guard: rejects promotion if supporting observations do not
    /// include at least one independent, non-recalled, known-kind observation.
    pub fn admit_knowledge(
        &mut self,
        candidate_id: &str,
        verification_evidence_ref: impl Into<String>,
        verified_outcome: impl Into<String>,
    ) -> Result<AdmittedKnowledge, String> {
        let ver_ref = verification_evidence_ref.into();
        let outcome = verified_outcome.into();
        if ver_ref.trim().is_empty() {
            return Err(
                "ADMISSION_UNVERIFIED: independent verification_evidence_ref is required".into(),
            );
        }
        if outcome.trim().is_empty() {
            return Err("ADMISSION_UNVERIFIED: verified_outcome must be non-empty".into());
        }
        let cand = self
            .candidates
            .get(candidate_id)
            .cloned()
            .ok_or_else(|| format!("UNKNOWN_CANDIDATE: {candidate_id}"))?;

        let has_independent_evidence = cand.supporting_observation_ids.iter().any(|obs_id| {
            self.observations.get(obs_id).is_some_and(|obs| {
                obs.eligible_for_admission
                    && !obs.envelope.recalled_from_memory
                    && !obs.envelope.event_kind.is_unknown()
            })
        });
        if !has_independent_evidence {
            return Err(
                "RECAPTURE_GUARD_BLOCKED: recalled_from_memory or unknown-kind observations cannot become independent AdmittedKnowledge"
                    .into(),
            );
        }

        let node_id = self.alloc_node_id();
        let id_seed = format!("know|{}|{}|{}", node_id, cand.summary, ver_ref);
        let knowledge_id = format!("know:{}", &sha256_hex(id_seed.as_bytes())[..16]);
        let admitted = AdmittedKnowledge {
            knowledge_id: knowledge_id.clone(),
            node_id,
            claim: cand.summary,
            rationale: cand.rationale,
            supporting_observation_ids: cand.supporting_observation_ids,
            failed_attempt_ids: cand.failed_attempt_ids,
            verification_evidence_ref: ver_ref,
            verified_outcome: outcome,
            uncertainty: "verified_with_independent_evidence".into(),
            correction_state: CorrectionState::Current,
            superseded_by: None,
        };
        self.node_to_record_id.insert(node_id, knowledge_id.clone());
        self.admitted.insert(knowledge_id, admitted.clone());
        self.rebuild_lexical_index();
        Ok(admitted)
    }

    /// Correct an existing `AdmittedKnowledge` record by creating a superseding record
    /// while preserving the historical record intact with `CorrectionState::Corrected`.
    pub fn correct_knowledge(
        &mut self,
        target_knowledge_id: &str,
        new_claim: impl Into<String>,
        reason: impl Into<String>,
        verification_evidence_ref: impl Into<String>,
        verified_outcome: impl Into<String>,
        supporting_observation_ids: Vec<String>,
    ) -> Result<AdmittedKnowledge, String> {
        let new_claim_str = new_claim.into();
        let reason_str = reason.into();
        let ver_ref = verification_evidence_ref.into();
        let outcome = verified_outcome.into();

        if !self.admitted.contains_key(target_knowledge_id) {
            return Err(format!("UNKNOWN_KNOWLEDGE: {target_knowledge_id}"));
        }
        if new_claim_str.trim().is_empty() || reason_str.trim().is_empty() {
            return Err("INVALID_CORRECTION: new_claim and reason must be non-empty".into());
        }
        if ver_ref.trim().is_empty() {
            return Err("ADMISSION_UNVERIFIED: verification_evidence_ref is required".into());
        }
        let has_independent_evidence = supporting_observation_ids.iter().any(|obs_id| {
            self.observations.get(obs_id).is_some_and(|obs| {
                obs.eligible_for_admission
                    && !obs.envelope.recalled_from_memory
                    && !obs.envelope.event_kind.is_unknown()
            })
        });
        if !has_independent_evidence {
            return Err(
                "RECAPTURE_GUARD_BLOCKED: correction requires independent non-recalled observation evidence"
                    .into(),
            );
        }

        let prev_failed = self
            .admitted
            .get(target_knowledge_id)
            .map(|k| k.failed_attempt_ids.clone())
            .unwrap_or_default();

        let node_id = self.alloc_node_id();
        let id_seed = format!(
            "know|{}|{}|supersedes|{}",
            node_id, new_claim_str, target_knowledge_id
        );
        let new_id = format!("know:{}", &sha256_hex(id_seed.as_bytes())[..16]);

        if let Some(old) = self.admitted.get_mut(target_knowledge_id) {
            old.correction_state = CorrectionState::Corrected {
                superseded_by: new_id.clone(),
                reason: reason_str.clone(),
            };
            old.superseded_by = Some(new_id.clone());
        }

        let replacement = AdmittedKnowledge {
            knowledge_id: new_id.clone(),
            node_id,
            claim: new_claim_str,
            rationale: format!("Supersedes {target_knowledge_id}: {reason_str}"),
            supporting_observation_ids,
            failed_attempt_ids: prev_failed,
            verification_evidence_ref: ver_ref,
            verified_outcome: outcome,
            uncertainty: "verified_correction_with_independent_evidence".into(),
            correction_state: CorrectionState::Current,
            superseded_by: None,
        };
        self.node_to_record_id.insert(node_id, new_id.clone());
        self.admitted.insert(new_id, replacement.clone());
        self.rebuild_lexical_index();
        Ok(replacement)
    }

    /// Mark an observation, candidate, or admitted record as stale without deleting it.
    pub fn mark_stale(&mut self, record_id: &str, reason: impl Into<String>) -> Result<(), String> {
        let state = CorrectionState::Stale {
            reason: reason.into(),
        };
        if let Some(obs) = self.observations.get_mut(record_id) {
            obs.correction_state = state;
            return Ok(());
        }
        if let Some(cand) = self.candidates.get_mut(record_id) {
            cand.correction_state = state;
            return Ok(());
        }
        if let Some(know) = self.admitted.get_mut(record_id) {
            know.correction_state = state;
            return Ok(());
        }
        Err(format!("UNKNOWN_RECORD: {record_id}"))
    }
}

/// Incrementally ingest experiential event envelopes using `cursor`.
///
/// - Validates every envelope (schema version, required fields, SHA-256 content digest).
/// - Deduplicates exact `(source_id, source_span, content_digest_sha256)` tuples while
///   preserving distinct same-text observations at different turns, spans, or sources.
/// - Flags `recalled_from_memory == true` and `Unknown(_)` event kinds as ineligible
///   for independent `AdmittedKnowledge` promotion.
pub fn ingest_experiential_events(
    store: &mut ExperientialStore,
    cursor: &mut IncrementalIntakeCursor,
    events: &[ExperientialEventEnvelope],
) -> Result<IntakeBatchReport, String> {
    let mut report = IntakeBatchReport::default();

    for ev in events {
        ev.validate()?;
        let key = ev.dedup_key();
        let storage_key = key.to_storage_key();
        if store.dedup_index.contains_key(&storage_key) || cursor.processed_keys.contains(&key) {
            report.duplicates_skipped += 1;
            continue;
        }

        let node_id = store.alloc_node_id();
        let id_seed = format!(
            "{}|{}|{}|{}|{}|{}",
            ev.source_id,
            ev.source_span.start_byte,
            ev.source_span.end_byte,
            ev.turn_index,
            ev.block_index,
            ev.content_digest_sha256
        );
        let observation_id = format!("obs:{}", &sha256_hex(id_seed.as_bytes())[..16]);

        let is_recalled = ev.recalled_from_memory;
        let is_unknown = ev.event_kind.is_unknown();
        if is_recalled {
            report.recapture_flagged_count += 1;
        }
        if is_unknown {
            report.unknown_kind_preserved_count += 1;
        }

        let obs = ObservationRecord {
            observation_id: observation_id.clone(),
            node_id,
            envelope: ev.clone(),
            tier: EpistemicTier::Observation,
            eligible_for_admission: !is_recalled && !is_unknown,
            correction_state: CorrectionState::Current,
            failed_attempt: ev.event_kind == ExperientialEventKind::FailedAttempt,
        };

        store.dedup_index.insert(storage_key, observation_id.clone());
        store.node_to_record_id.insert(node_id, observation_id.clone());
        store.observations.insert(observation_id, obs);

        cursor.processed_keys.insert(key);
        cursor.byte_offset = cursor.byte_offset.max(ev.source_span.end_byte);
        cursor.last_event_index = cursor.last_event_index.saturating_add(1);

        report.ingested_count += 1;
        report.ingested_node_ids.push(node_id);
    }

    if report.ingested_count > 0 {
        store.rebuild_lexical_index();
    }
    Ok(report)
}

/// Incrementally ingest a JSONL byte stream of `ExperientialEventEnvelope` records.
///
/// Resumes cleanly across:
/// - **Partial writes**: stops before any incomplete trailing line not terminated by `\n`,
///   leaving `cursor.byte_offset` at the last complete newline boundary.
/// - **Log rotation**: detects when the initial header prefix fingerprint changes, resets
///   `cursor.byte_offset` to `0`, increments `cursor.rotation_count`, and preserves dedup keys.
/// - **Truncation**: detects when `raw_bytes.len() < cursor.byte_offset`, resets
///   `cursor.byte_offset` to `0`, increments `cursor.truncation_count`, and preserves dedup keys.
/// - **Retries and restarts**: idempotent replay without skipping or double-counting.
pub fn ingest_experiential_jsonl_stream(
    store: &mut ExperientialStore,
    cursor: &mut IncrementalIntakeCursor,
    source_id: &str,
    raw_bytes: &[u8],
) -> Result<IntakeBatchReport, String> {
    if cursor.source_id.is_empty() {
        cursor.source_id = source_id.to_owned();
    }
    let mut rotation_detected = false;
    let mut truncation_detected = false;

    // Detect header fingerprint change (rotation) when the stream has at least one complete line.
    if let Some(first_nl) = raw_bytes.iter().position(|&b| b == b'\n') {
        let header_fp = sha256_hex(&raw_bytes[..=first_nl]);
        if let Some(ref prev_fp) = cursor.header_fingerprint_sha256 {
            if prev_fp != &header_fp {
                rotation_detected = true;
                cursor.rotation_count = cursor.rotation_count.saturating_add(1);
                cursor.byte_offset = 0;
            }
        }
        cursor.header_fingerprint_sha256 = Some(header_fp);
    }

    // Detect truncation if stream shrank below recorded byte offset.
    if (raw_bytes.len() as u64) < cursor.byte_offset {
        truncation_detected = true;
        cursor.truncation_count = cursor.truncation_count.saturating_add(1);
        cursor.byte_offset = 0;
    }

    let start = cursor.byte_offset as usize;
    let slice = &raw_bytes[start..];

    // Only parse complete newline-terminated lines; leave incomplete tail for the next resume.
    let mut parsed_events = Vec::new();
    let mut consumed = 0usize;
    let mut pos = 0usize;
    while pos < slice.len() {
        let Some(rel_nl) = slice[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let line_bytes = &slice[pos..pos + rel_nl];
        let line_str = std::str::from_utf8(line_bytes)
            .map_err(|_| "INVALID_JSONL_UTF8: experiential stream contains non-UTF-8 bytes")?
            .trim();
        if !line_str.is_empty() {
            let env: ExperientialEventEnvelope = serde_json::from_str(line_str)
                .map_err(|e| format!("INVALID_JSONL_EVENT: {e}"))?;
            parsed_events.push(env);
        }
        pos += rel_nl + 1;
        consumed = pos;
    }

    let partial_tail_bytes = slice.len().saturating_sub(consumed);
    let mut report = ingest_experiential_events(store, cursor, &parsed_events)?;
    cursor.byte_offset = (start + consumed) as u64;
    report.partial_tail_bytes = partial_tail_bytes;
    report.rotation_detected = rotation_detected;
    report.truncation_detected = truncation_detected;
    Ok(report)
}

/// Offline lexical + lineage-graph progressive recall returning bounded,
/// evidence-addressable hits (`L0Headers`, `L1BoundedSnippets`, or `L2FullEvidence`).
///
/// Requires zero external models and zero background daemons.
pub fn progressive_recall(
    store: &ExperientialStore,
    req: &ProgressiveRecallRequest,
) -> ProgressiveRecallResponse {
    if req.limit == 0 {
        return ProgressiveRecallResponse {
            store_id: store.store_id.clone(),
            revision: store.revision.clone(),
            level: req.level,
            retrieval_mode: "offline_lexical_graph".into(),
            external_model_used: false,
            daemon_required: false,
            total_estimated_tokens: 0,
            hits: Vec::new(),
        };
    }

    let terms = tokenize_query(&req.query);
    let mut base_scores: Map<u32, u64> = Map::new();

    for term in &terms {
        if let Some(nodes) = store.lexical_index.get(term) {
            for &nid in nodes {
                *base_scores.entry(nid).or_insert(0) += 20;
            }
        }
        // Prefix fallback for offline lexical recall when exact token wasn't matched.
        for (indexed_term, nodes) in &store.lexical_index {
            if indexed_term != term && indexed_term.contains(term.as_str()) {
                for &nid in nodes {
                    *base_scores.entry(nid).or_insert(0) += 8;
                }
            }
        }
    }

    // Apply 1-hop lineage/support graph boost.
    let mut scores = base_scores.clone();
    for (&nid, &score) in &base_scores {
        let boost = (score / 4).max(1);
        if let Some(neighbors) = store.lineage_graph.get(&nid) {
            for &nb in neighbors {
                *scores.entry(nb).or_insert(0) += boost;
            }
        }
    }

    let mut ranked_hits: Vec<EvidenceHit> = Vec::new();
    for (nid, raw_score) in scores {
        let Ok(mut hit) = expand_evidence_hit(store, nid, req.level, req.max_snippet_chars) else {
            continue;
        };

        // Filter by session/harness if requested.
        if let Some(ref sess) = req.session_filter {
            let matches_session = hit.attribution.session_id == *sess
                || hit.attribution.parent_session_id.as_deref() == Some(sess.as_str());
            if !matches_session {
                continue;
            }
        }
        if let Some(ref harness) = req.harness_filter {
            if hit.attribution.harness_id != *harness {
                continue;
            }
        }

        // Filter recalled-from-memory, stale, and corrected records unless explicitly requested.
        if hit.attribution.recalled_from_memory && !req.include_recalled_from_memory {
            continue;
        }
        match hit.correction_state {
            CorrectionState::Stale { .. } if !req.include_stale => continue,
            CorrectionState::Corrected { .. } if !req.include_corrected => continue,
            CorrectionState::Withdrawn { .. } => continue,
            _ => {}
        }

        // Apply epistemic tier and freshness scoring adjustments.
        let mut adjusted = raw_score;
        match hit.attribution.epistemic_tier {
            EpistemicTier::AdmittedKnowledge => adjusted += 60,
            EpistemicTier::CandidateInterpretation => adjusted += 15,
            EpistemicTier::Observation => {}
        }
        if matches!(
            hit.correction_state,
            CorrectionState::Stale { .. } | CorrectionState::Corrected { .. }
        ) {
            adjusted /= 2;
        }
        if hit.attribution.recalled_from_memory {
            adjusted /= 3;
        }
        hit.score = adjusted.max(1);
        ranked_hits.push(hit);
    }

    ranked_hits.sort_by_key(|h| (Reverse(h.score), h.node_id));
    ranked_hits.truncate(req.limit);

    let total_estimated_tokens: usize = ranked_hits.iter().map(|h| h.estimated_tokens).sum();

    ProgressiveRecallResponse {
        store_id: store.store_id.clone(),
        revision: store.revision.clone(),
        level: req.level,
        retrieval_mode: "offline_lexical_graph".into(),
        external_model_used: false,
        daemon_required: false,
        total_estimated_tokens,
        hits: ranked_hits,
    }
}

/// Expand a specific evidence hit by `node_id` to `target_level` (`L0Headers`,
/// `L1BoundedSnippets`, or `L2FullEvidence`) with exact addressability and attribution.
pub fn expand_evidence_hit(
    store: &ExperientialStore,
    node_id: u32,
    target_level: ProgressiveRecallLevel,
    max_snippet_chars: usize,
) -> Result<EvidenceHit, String> {
    let record_id = store
        .node_to_record_id
        .get(&node_id)
        .ok_or_else(|| format!("UNKNOWN_NODE_ID: node_id {node_id} not found in store"))?;

    let snippet_budget = if max_snippet_chars == 0 {
        default_max_snippet_chars()
    } else {
        max_snippet_chars
    };

    if let Some(obs) = store.observations.get(record_id) {
        let source_available = !store.missing_sources.contains(&obs.envelope.source_id);
        let mut uncertainty = if obs.envelope.recalled_from_memory {
            "recalled_from_memory_non_independent".to_owned()
        } else if obs.envelope.event_kind.is_unknown() {
            format!(
                "unknown_event_kind_non_authoritative:{}",
                obs.envelope.event_kind.as_str()
            )
        } else if obs.failed_attempt {
            "failed_attempt_preserved".to_owned()
        } else {
            "raw_unverified_observation".to_owned()
        };
        if !source_available {
            uncertainty.push_str(";source_unavailable");
        }

        let header = format!(
            "[obs#{}|{}|{}] {}",
            obs.node_id,
            obs.envelope.event_kind.as_str(),
            obs.envelope.harness_id,
            truncate_chars(&obs.envelope.content, 48)
        );
        let snippet = match target_level {
            ProgressiveRecallLevel::L0Headers => None,
            ProgressiveRecallLevel::L1BoundedSnippets | ProgressiveRecallLevel::L2FullEvidence => {
                Some(truncate_chars(&obs.envelope.content, snippet_budget))
            }
        };
        let full_evidence = match target_level {
            ProgressiveRecallLevel::L2FullEvidence => Some(format!(
                "source={} span={}..{} digest={} content={}",
                obs.envelope.source_id,
                obs.envelope.source_span.start_byte,
                obs.envelope.source_span.end_byte,
                obs.envelope.content_digest_sha256,
                obs.envelope.content
            )),
            _ => None,
        };
        let estimated_tokens =
            estimate_tokens(&header, snippet.as_deref(), full_evidence.as_deref());
        return Ok(EvidenceHit {
            store_id: store.store_id.clone(),
            revision: store.revision.clone(),
            node_id: obs.node_id,
            record_id: obs.observation_id.clone(),
            source_id: obs.envelope.source_id.clone(),
            source_span: Some(obs.envelope.source_span.clone()),
            source_available,
            level: target_level,
            score: 0,
            header,
            snippet,
            full_evidence,
            attribution: EvidenceAttribution {
                harness_id: obs.envelope.harness_id.clone(),
                session_id: obs.envelope.session_id.clone(),
                parent_session_id: obs.envelope.parent_session_id.clone(),
                subagent_id: obs.envelope.subagent_id.clone(),
                turn_index: Some(obs.envelope.turn_index),
                block_index: Some(obs.envelope.block_index),
                observed_at: Some(obs.envelope.observed_at.clone()),
                epistemic_tier: EpistemicTier::Observation,
                recalled_from_memory: obs.envelope.recalled_from_memory,
            },
            uncertainty,
            correction_state: obs.correction_state.clone(),
            estimated_tokens,
        });
    }

    if let Some(cand) = store.candidates.get(record_id) {
        let primary_obs = cand
            .supporting_observation_ids
            .first()
            .and_then(|id| store.observations.get(id));
        let source_id = primary_obs
            .map(|o| o.envelope.source_id.clone())
            .unwrap_or_else(|| "derived:candidate".into());
        let source_span = primary_obs.map(|o| o.envelope.source_span.clone());
        let source_available = !store.missing_sources.contains(&source_id);
        let mut uncertainty = cand.uncertainty.clone();
        if !source_available {
            uncertainty.push_str(";source_unavailable");
        }

        let header = format!(
            "[cand#{}] {}",
            cand.node_id,
            truncate_chars(&cand.summary, 52)
        );
        let snippet = match target_level {
            ProgressiveRecallLevel::L0Headers => None,
            ProgressiveRecallLevel::L1BoundedSnippets | ProgressiveRecallLevel::L2FullEvidence => {
                Some(truncate_chars(
                    &format!("{} (rationale: {})", cand.summary, cand.rationale),
                    snippet_budget,
                ))
            }
        };
        let full_evidence = match target_level {
            ProgressiveRecallLevel::L2FullEvidence => Some(format!(
                "summary={} rationale={} supporting=[{}] failed_attempts=[{}]",
                cand.summary,
                cand.rationale,
                cand.supporting_observation_ids.join(","),
                cand.failed_attempt_ids.join(",")
            )),
            _ => None,
        };
        let estimated_tokens =
            estimate_tokens(&header, snippet.as_deref(), full_evidence.as_deref());
        return Ok(EvidenceHit {
            store_id: store.store_id.clone(),
            revision: store.revision.clone(),
            node_id: cand.node_id,
            record_id: cand.candidate_id.clone(),
            source_id,
            source_span,
            source_available,
            level: target_level,
            score: 0,
            header,
            snippet,
            full_evidence,
            attribution: EvidenceAttribution {
                harness_id: primary_obs
                    .map(|o| o.envelope.harness_id.clone())
                    .unwrap_or_else(|| "unknown".into()),
                session_id: primary_obs
                    .map(|o| o.envelope.session_id.clone())
                    .unwrap_or_else(|| "unknown".into()),
                parent_session_id: primary_obs.and_then(|o| o.envelope.parent_session_id.clone()),
                subagent_id: primary_obs.and_then(|o| o.envelope.subagent_id.clone()),
                turn_index: primary_obs.map(|o| o.envelope.turn_index),
                block_index: primary_obs.map(|o| o.envelope.block_index),
                observed_at: primary_obs.map(|o| o.envelope.observed_at.clone()),
                epistemic_tier: EpistemicTier::CandidateInterpretation,
                recalled_from_memory: cand.recalled_only,
            },
            uncertainty,
            correction_state: cand.correction_state.clone(),
            estimated_tokens,
        });
    }

    if let Some(know) = store.admitted.get(record_id) {
        let primary_obs = know
            .supporting_observation_ids
            .first()
            .and_then(|id| store.observations.get(id));
        let source_id = primary_obs
            .map(|o| o.envelope.source_id.clone())
            .unwrap_or_else(|| "admitted:verified".into());
        let source_span = primary_obs.map(|o| o.envelope.source_span.clone());
        let source_available = !store.missing_sources.contains(&source_id);
        let mut uncertainty = know.uncertainty.clone();
        if !source_available {
            uncertainty.push_str(";source_unavailable");
        }

        let header = format!(
            "[know#{}] {}",
            know.node_id,
            truncate_chars(&know.claim, 52)
        );
        let snippet = match target_level {
            ProgressiveRecallLevel::L0Headers => None,
            ProgressiveRecallLevel::L1BoundedSnippets | ProgressiveRecallLevel::L2FullEvidence => {
                Some(truncate_chars(
                    &format!("{} [verified: {}]", know.claim, know.verified_outcome),
                    snippet_budget,
                ))
            }
        };
        let full_evidence = match target_level {
            ProgressiveRecallLevel::L2FullEvidence => Some(format!(
                "claim={} rationale={} verified_outcome={} verification_ref={} supporting=[{}] failed_attempts=[{}]",
                know.claim,
                know.rationale,
                know.verified_outcome,
                know.verification_evidence_ref,
                know.supporting_observation_ids.join(","),
                know.failed_attempt_ids.join(",")
            )),
            _ => None,
        };
        let estimated_tokens =
            estimate_tokens(&header, snippet.as_deref(), full_evidence.as_deref());
        return Ok(EvidenceHit {
            store_id: store.store_id.clone(),
            revision: store.revision.clone(),
            node_id: know.node_id,
            record_id: know.knowledge_id.clone(),
            source_id,
            source_span,
            source_available,
            level: target_level,
            score: 0,
            header,
            snippet,
            full_evidence,
            attribution: EvidenceAttribution {
                harness_id: primary_obs
                    .map(|o| o.envelope.harness_id.clone())
                    .unwrap_or_else(|| "verified".into()),
                session_id: primary_obs
                    .map(|o| o.envelope.session_id.clone())
                    .unwrap_or_else(|| "verified".into()),
                parent_session_id: primary_obs.and_then(|o| o.envelope.parent_session_id.clone()),
                subagent_id: primary_obs.and_then(|o| o.envelope.subagent_id.clone()),
                turn_index: primary_obs.map(|o| o.envelope.turn_index),
                block_index: primary_obs.map(|o| o.envelope.block_index),
                observed_at: primary_obs.map(|o| o.envelope.observed_at.clone()),
                epistemic_tier: EpistemicTier::AdmittedKnowledge,
                recalled_from_memory: false,
            },
            uncertainty,
            correction_state: know.correction_state.clone(),
            estimated_tokens,
        });
    }

    Err(format!(
        "UNKNOWN_RECORD_ID: node_id {node_id} mapped to missing record {record_id}"
    ))
}

fn index_text(index: &mut Map<String, Set<u32>>, node_id: u32, text: &str) {
    for token in tokenize_query(text) {
        index.entry(token).or_default().insert(node_id);
    }
}

fn tokenize_query(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = Set::new();
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':' && c != '.') {
        let t = raw.trim().to_ascii_lowercase();
        if t.len() >= 2 && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn estimate_tokens(header: &str, snippet: Option<&str>, full: Option<&str>) -> usize {
    let chars = header.chars().count()
        + snippet.map(|s| s.chars().count()).unwrap_or(0)
        + full.map(|s| s.chars().count()).unwrap_or(0);
    chars.div_ceil(4).max(1)
}
