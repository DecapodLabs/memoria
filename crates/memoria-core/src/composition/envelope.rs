//! Faithful semantic write decomposition, atomic contribution envelopes, correlated proof
//! portfolios, and stage-bound operation receipts (#341, #348, #349, #355).
//!
//! Preserves `#44` max-256-byte variable-length datagrams (16-byte header + `1..=240` UTF-8 bytes)
//! and `#186` 14 classification fields strictly intact, storing atomic contribution envelopes as
//! additive deterministic JSON objects inside canonical Git trees.

use crate::{
    bitemporal::TemporalEnvelope,
    codec::sha256_hex,
    composition::context::{ClaimPolarity, ContextScope},
    schema::validate_classification_value,
    Datagram, Metadata, RecordId, References,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const CONTRIBUTION_ENVELOPE_SCHEMA: &str = "memoria.contribution.envelope.v1";
pub const OPERATION_RECEIPT_SCHEMA: &str = "memoria.operation.receipt.v1";

/// Maximum UTF-8 payload byte width of one `#44` wire datagram (16-byte header + `<=240` bytes).
pub const MAX_DATAGRAM_PAYLOAD_UTF8_BYTES: usize = 240;

/// Explicit caller write intention (#348, #341, #350).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteIntentKind {
    /// New independent observation; commutes with disjoint observations without global lock.
    IndependentObservation,
    /// Derived conclusion declaring exact required premises / correlated proof portfolio.
    DerivativeWithSupport,
    /// Conditional correction/supersession targeting an exact prior record/revision.
    ExactTargetCorrection,
    /// Explicit withdrawal targeting an exact prior assertion/scope (retains immutable history).
    ExactTargetWithdrawal,
    /// Explicit retry / no-op reconciliation of an existing immutable operation identity.
    NoOpRetry,
}

/// Epistemic claim kind separating source quotes, user statements, and agent inferences (#348).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    #[default]
    Observation,
    Quotation,
    UserStatement,
    Decision,
    Inference,
    Hypothesis,
}

/// Whether multi-datagram decomposition represents jointly necessary fragments (single atomic
/// envelope) or independently valid observations (separate atomic envelopes) (#348).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecompositionKind {
    JointlyNecessaryFragments,
    IndependentObservations,
}

/// Authoritative source/origin binding separating independent corroboration from copied echoes (#348).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceOriginBinding {
    /// Exact authorized source URI, document ID, or `"unavailable"` when honestly unavailable.
    pub source_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_digest_sha256: Option<String>,
    pub origin_available: bool,
    /// Stable independent origin identity; two echoes of one source share `independent_origin_id`.
    pub independent_origin_id: String,
    /// Optional upstream record/origin copied or quoted (prevents echo self-corroboration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo_of_origin: Option<String>,
}

/// Meaning-critical qualifiers bound to the exact proposition across split/overflow (#348).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticQualifiers {
    #[serde(default)]
    pub negation: bool,
    /// Explicit modality/conditionality (`"only_if"`, `"unless"`, `"tentative"`, `"conditional"`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Exact physical/domain units preserved verbatim (e.g. `"ms"`, `"KiB"`, `"USD"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    /// Explicit uncertainty / limitation (never invented or upgraded to fact).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertainty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserting_party: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporal: Option<TemporalEnvelope>,
    pub source_binding: SourceOriginBinding,
}

/// Result of lossless UTF-8 byte-boundary decomposition for payloads exceeding 240 UTF-8 bytes (#348).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaithfulPayloadDecomposition {
    pub full_payload_utf8: String,
    pub full_payload_bytes: usize,
    pub full_payload_sha256: String,
    pub requires_overflow: bool,
    pub kind: DecompositionKind,
    /// Strictly non-empty UTF-8 slices each `<= 240` bytes whose exact concatenation equals
    /// `full_payload_utf8` (zero trimmed whitespace, zero truncated tail, zero split codepoints).
    pub datagram_slices: Vec<String>,
}

/// Decompose `full_text` strictly by UTF-8 **byte** boundaries (`<= 240` bytes per `#44` datagram)
/// without dropping whitespace, stripping trailing clauses, or splitting multibyte UTF-8 characters
/// (CJK, combining marks, 4-byte emoji) (#348, #44).
pub fn decompose_faithful_payload_utf8(
    full_text: &str,
    kind: DecompositionKind,
) -> Result<FaithfulPayloadDecomposition, String> {
    if full_text.is_empty()
        || full_text
            .chars()
            .all(|c| c.is_whitespace() || c.is_control())
    {
        return Err("INVALID_SEMANTIC_PAYLOAD: payload cannot be empty or whitespace-only".into());
    }
    let bytes = full_text.as_bytes();
    let digest = sha256_hex(bytes);
    if bytes.len() <= MAX_DATAGRAM_PAYLOAD_UTF8_BYTES {
        return Ok(FaithfulPayloadDecomposition {
            full_payload_utf8: full_text.to_owned(),
            full_payload_bytes: bytes.len(),
            full_payload_sha256: digest,
            requires_overflow: false,
            kind,
            datagram_slices: vec![full_text.to_owned()],
        });
    }

    let mut slices: Vec<String> = Vec::new();
    let mut start = 0usize;
    while start < bytes.len() {
        let mut end = (start + MAX_DATAGRAM_PAYLOAD_UTF8_BYTES).min(bytes.len());
        while end > start && !full_text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            return Err("UTF8_SPLIT_ERROR: single scalar exceeded datagram budget".into());
        }
        // If a slice would be purely whitespace/control (which Datagram::encode rejects), pull back
        // 1 valid character from the previous slice or advance carefully when possible.
        let slice = &full_text[start..end];
        if slice.chars().all(|c| c.is_whitespace() || c.is_control()) {
            // Borrow non-whitespace character by shrinking the previous slice if possible.
            if let Some(prev) = slices.last_mut() {
                if let Some((last_char_idx, _)) = prev.char_indices().next_back() {
                    if last_char_idx > 0 {
                        let borrowed = prev.split_off(last_char_idx);
                        let combined = format!("{borrowed}{slice}");
                        if combined.len() <= MAX_DATAGRAM_PAYLOAD_UTF8_BYTES {
                            slices.push(combined);
                            start = end;
                            continue;
                        }
                        prev.push_str(&borrowed);
                    }
                }
            }
            return Err(
                "WHITESPACE_ONLY_DATAGRAM_FRAGMENT: trailing whitespace slice cannot form valid datagram"
                    .into(),
            );
        }
        slices.push(slice.to_owned());
        start = end;
    }

    // Self-check lossless round-trip invariant!
    let reassembled: String = slices.concat();
    if reassembled != full_text {
        return Err("DECOMPOSITION_ROUNDTRIP_MISMATCH".into());
    }
    Ok(FaithfulPayloadDecomposition {
        full_payload_utf8: full_text.to_owned(),
        full_payload_bytes: bytes.len(),
        full_payload_sha256: digest,
        requires_overflow: true,
        kind,
        datagram_slices: slices,
    })
}

/// Policy for an empty declared proof clause (`role_bindings.is_empty()`) (#355).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyClausePolicy {
    /// Empty clause is NEVER treated as valid evidence (default fail-closed).
    #[default]
    NotEvidence,
    /// Explicitly declared axiomatic base fact requiring zero premises (opt-in only).
    ExplicitAxiom,
}

/// Role-bound required premise inside one conjunctive proof clause (#355).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePremise {
    pub role: String,
    pub premise_id: RecordId,
}

/// One explicit conjunctive (ALL-OF) proof clause preserving role correlation & owner (#355).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofClause {
    pub clause_id: String,
    pub declared_by_writer: String,
    pub role_bindings: Vec<RolePremise>,
    #[serde(default = "default_unknown_scope")]
    pub clause_context: ContextScope,
    #[serde(default)]
    pub empty_clause_policy: EmptyClausePolicy,
}

fn default_unknown_scope() -> ContextScope {
    ContextScope::Unknown
}

/// Explicit DNF (OR-of-AND) correlated proof portfolio preserving alternative clauses without
/// collapsing them into independent role marginals (#355).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofPortfolio {
    pub clauses: Vec<ProofClause>,
}

/// Explicit target of a withdrawal member (#343, #355).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawalTarget {
    pub target_record_id: RecordId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_op_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional explicit scope restriction for scoped withdrawal; `None` withdraws across all worlds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ContextScope>,
}

/// One record member inside an atomic [`ContributionEnvelope`] (#341, #342, #348, #355).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeMember {
    /// Full-width 128-bit record identifier (#180, #270).
    pub record_id: RecordId,
    /// Mandatory 14-dimension classification form (`memoria.classification.v2`, #186), strictly
    /// distinct from `context`.
    pub classification_14d: Value,
    /// Exact encoded `#44` wire datagram SHA-256 (`16..=256` bytes).
    pub datagram_sha256: String,
    pub datagram_bytes_len: usize,
    /// Datagram inline UTF-8 payload (`<= 240` bytes).
    pub datagram_payload_utf8: String,
    /// Full lossless payload UTF-8 (equals `datagram_payload_utf8` if `<=240B`, else matches
    /// verified overflow blob).
    pub full_payload_utf8: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_sha256: Option<String>,
    #[serde(default)]
    pub overflow_len: u64,
    /// Optional comparable claim key for conjunctive query matching and context-local disagreement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_key: Option<String>,
    #[serde(default)]
    pub polarity: ClaimPolarity,
    #[serde(default)]
    pub claim_kind: ClaimKind,
    pub qualifiers: SemanticQualifiers,
    /// Exact correlated evidential context scope (`Unknown` is NEVER universal!).
    pub context: ContextScope,
    /// Explicit required causal/evidential prerequisite record IDs (ALL required for admission &
    /// transitive scope intersection).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_dependencies: Vec<RecordId>,
    /// Optional explicit OR-of-AND correlated proof portfolio (#355).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_portfolio: Option<ProofPortfolio>,
    /// Non-propagating citations (NEVER treated as required dependencies!).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incidental_citations: Vec<RecordId>,
    /// Present iff this member is an explicit withdrawal event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawal_target: Option<WithdrawalTarget>,
    /// Optional exact target record superseded by this correction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_target: Option<RecordId>,
    /// Optional explicit joint-lifetime group identifier; atomic admission NEVER implies joint
    /// lifetime unless explicitly declared here (#343).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joint_lifetime_group: Option<String>,
    /// Sensitivity ceiling (`0..=3`, aligned with `Field::Sensitivity` for fail-closed reads).
    #[serde(default)]
    pub sensitivity: u8,
    /// Optional project tag for `#199` scoped authorization filtering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

struct AcceptAllRefs;
impl References for AcceptAllRefs {
    fn source(&self, _id: u32) -> bool {
        true
    }
    fn time(&self, _id: u32) -> bool {
        true
    }
}

impl EnvelopeMember {
    /// Construct a validated [`EnvelopeMember`] backed by a real encoded `#44` `Datagram`
    /// (`16..=256` bytes) and validated `#186` 14D classification form.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        record_id: RecordId,
        classification_14d: Value,
        full_payload_utf8: impl Into<String>,
        claim_key: Option<String>,
        polarity: ClaimPolarity,
        claim_kind: ClaimKind,
        qualifiers: SemanticQualifiers,
        context: ContextScope,
        required_dependencies: Vec<RecordId>,
        proof_portfolio: Option<ProofPortfolio>,
        incidental_citations: Vec<RecordId>,
        withdrawal_target: Option<WithdrawalTarget>,
        supersedes_target: Option<RecordId>,
        joint_lifetime_group: Option<String>,
        project: Option<String>,
    ) -> Result<(Self, Vec<u8>, Option<Vec<u8>>), String> {
        let validated = validate_classification_value(&classification_14d)
            .map_err(|e| format!("{}: {}", e.code(), e))?;
        let sensitivity = validated
            .metadata
            .get(crate::Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(1);

        let full_str = full_payload_utf8.into();
        let decomp =
            decompose_faithful_payload_utf8(&full_str, DecompositionKind::JointlyNecessaryFragments)?;
        let inline_payload = decomp.datagram_slices[0].clone();
        let (overflow_sha256, overflow_len, overflow_bytes) = if decomp.requires_overflow {
            let b = full_str.as_bytes().to_vec();
            (Some(decomp.full_payload_sha256), b.len() as u64, Some(b))
        } else {
            (None, 0, None)
        };

        let datagram = Datagram {
            metadata: validated.metadata,
            source: 1,
            time: 1,
            payload: inline_payload.clone(),
        };
        let wire_bytes = datagram
            .encode(&AcceptAllRefs)
            .map_err(|e| format!("DATAGRAM_ENCODE_FAILED: {e:?}"))?;
        // Verify exact `#44` round-trip decode!
        let decoded = Datagram::decode(&wire_bytes, &AcceptAllRefs)
            .map_err(|e| format!("DATAGRAM_DECODE_FAILED: {e:?}"))?;
        if decoded.payload != inline_payload || !(16..=256).contains(&wire_bytes.len()) {
            return Err("DATAGRAM_CONTRACT_VIOLATION".into());
        }

        let member = Self {
            record_id,
            classification_14d,
            datagram_sha256: sha256_hex(&wire_bytes),
            datagram_bytes_len: wire_bytes.len(),
            datagram_payload_utf8: inline_payload,
            full_payload_utf8: full_str,
            overflow_sha256,
            overflow_len,
            claim_key,
            polarity,
            claim_kind,
            qualifiers,
            context,
            required_dependencies,
            proof_portfolio,
            incidental_citations,
            withdrawal_target,
            supersedes_target,
            joint_lifetime_group,
            sensitivity,
            project,
        };
        Ok((member, wire_bytes, overflow_bytes))
    }

    pub fn validate_wire_and_classification(&self) -> Result<Metadata, String> {
        let validated = validate_classification_value(&self.classification_14d)
            .map_err(|e| format!("{}: {}", e.code(), e))?;
        if self.datagram_payload_utf8.is_empty()
            || self.datagram_payload_utf8.len() > MAX_DATAGRAM_PAYLOAD_UTF8_BYTES
        {
            return Err("INVALID_DATAGRAM_PAYLOAD_LEN".into());
        }
        if !(16..=256).contains(&self.datagram_bytes_len) {
            return Err("INVALID_DATAGRAM_BYTES_LEN".into());
        }
        let datagram = Datagram {
            metadata: validated.metadata,
            source: 1,
            time: 1,
            payload: self.datagram_payload_utf8.clone(),
        };
        let wire = datagram
            .encode(&AcceptAllRefs)
            .map_err(|e| format!("DATAGRAM_REENCODE_FAILED: {e:?}"))?;
        if wire.len() != self.datagram_bytes_len || sha256_hex(&wire) != self.datagram_sha256 {
            return Err("DATAGRAM_DIGEST_MISMATCH".into());
        }
        if self.full_payload_utf8.len() > MAX_DATAGRAM_PAYLOAD_UTF8_BYTES {
            let Some(ref osha) = self.overflow_sha256 else {
                return Err("MISSING_OVERFLOW_DIGEST_FOR_LONG_PAYLOAD".into());
            };
            if sha256_hex(self.full_payload_utf8.as_bytes()) != *osha
                || self.full_payload_utf8.len() as u64 != self.overflow_len
            {
                return Err("OVERFLOW_DIGEST_MISMATCH".into());
            }
        }
        if self.qualifiers.source_binding.independent_origin_id.trim().is_empty() {
            return Err("MISSING_INDEPENDENT_ORIGIN_ID".into());
        }
        Ok(validated.metadata)
    }

    pub fn is_withdrawal(&self) -> bool {
        self.withdrawal_target.is_some()
    }
}

/// Writer's observed frontier at write time — explicitly NEVER an evidential prerequisite (#350).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedFrontier {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed_writer_tips: BTreeMap<String, String>,
    /// Normative contract marker: observed unrelated history never becomes an evidential premise.
    #[serde(default = "default_true")]
    pub observed_is_not_prerequisite: bool,
}

fn default_true() -> bool {
    true
}

/// Explicit compare-and-apply conditional precondition checked atomically at acceptance (#350, #349).
/// Never silently rebased on conflict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalPrecondition {
    /// Expected accepted frontier commit OID (or `"none"` if expecting empty accepted frontier).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_accepted_oid: Option<String>,
    /// Exact target record ID that must currently be active (un-superseded, un-withdrawn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_active_target: Option<RecordId>,
    /// Exact expected datagram/body digest of `expected_active_target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_digest: Option<String>,
    /// Optional exclusive invariant key (e.g. `"slot:singleton-leader"` or `"budget:account-1"`):
    /// at most ONE competing conditional mutation declaring the same `(exclusive_invariant_key,
    /// expected_invariant_version)` may succeed at acceptance (#350 write-skew / exclusive control).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_invariant_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_invariant_version: Option<String>,
    /// New version token established when this exclusive conditional mutation is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_invariant_version: Option<String>,
}

/// Canonical atomic multi-record contribution envelope stored under
/// `note-data/envelopes/<op_id>.json` in canonical Git trees (#341, #348, #349).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionEnvelope {
    pub schema_version: String,
    /// Stable immutable operation identity (idempotency & recovery key).
    pub op_id: String,
    pub store_id: String,
    /// Logical writer lane identity (distinct from process incarnation & op_id, #350).
    pub writer_id: String,
    /// Process/installation incarnation token (distinct from writer_id & PID, #350).
    pub incarnation_id: String,
    pub intent: WriteIntentKind,
    pub context_schema_id: String,
    pub context_schema_version: u32,
    #[serde(default)]
    pub observed_frontier: ObservedFrontier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition: Option<ConditionalPrecondition>,
    /// Complete immutable member set (all-or-none historical admission!).
    pub members: Vec<EnvelopeMember>,
}

impl ContributionEnvelope {
    /// Deterministic SHA-256 over the exact immutable canonical envelope bytes (independent of
    /// Git commit OIDs, wall clocks, or delivery order).
    pub fn canonical_body_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.members.sort_by_key(|m| m.record_id);
        let bytes = serde_json::to_vec(&clone).unwrap_or_default();
        sha256_hex(&bytes)
    }

    pub fn validate_op_id(op_id: &str) -> Result<(), String> {
        if op_id.is_empty()
            || op_id.len() > 128
            || !op_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || op_id.contains("..")
            || op_id.starts_with('.')
        {
            return Err(format!("INVALID_OPERATION_ID: '{op_id}'"));
        }
        Ok(())
    }

    /// Perform full structural validation (all 6 structural negative classes from DL-RES-007 v0.4).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.schema_version != CONTRIBUTION_ENVELOPE_SCHEMA {
            return Err(format!(
                "UNSUPPORTED_ENVELOPE_SCHEMA: '{}'",
                self.schema_version
            ));
        }
        Self::validate_op_id(&self.op_id)?;
        if self.store_id.trim().is_empty()
            || self.writer_id.trim().is_empty()
            || self.incarnation_id.trim().is_empty()
        {
            return Err("MISSING_ENVELOPE_IDENTITY_FIELDS".into());
        }
        if self.members.is_empty() {
            return Err("EMPTY_ENVELOPE_MEMBERS".into());
        }
        let mut local_ids = BTreeSet::new();
        let mut local_withdrawals = BTreeSet::new();
        for m in &self.members {
            if !local_ids.insert(m.record_id) {
                return Err(format!(
                    "DUPLICATE_MEMBER_RECORD_ID: {} in op {}",
                    m.record_id, self.op_id
                ));
            }
            m.validate_wire_and_classification()?;
            if let Some((sid, sver)) = m.context.schema_binding() {
                if sid != self.context_schema_id || sver != self.context_schema_version {
                    return Err(format!(
                        "MEMBER_CONTEXT_SCHEMA_MISMATCH: expected ({}, v{}), got ({sid}, v{sver})",
                        self.context_schema_id, self.context_schema_version
                    ));
                }
            }
            if let Some(ref wt) = m.withdrawal_target {
                if wt.target_record_id == m.record_id {
                    return Err("SELF_WITHDRAWAL_FORBIDDEN".into());
                }
                if m.claim_key.is_some() {
                    return Err("MALFORMED_WITHDRAWAL_ASSERTS_PROPOSITION".into());
                }
                local_withdrawals.insert(m.record_id);
            }
            if m.required_dependencies.contains(&m.record_id) {
                return Err("INTERNAL_SELF_DEPENDENCY_CYCLE".into());
            }
        }
        // Check no member depends on a local withdrawal member & check internal record DAG acyclicity.
        let mut adj: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
        for m in &self.members {
            let mut deps = Vec::new();
            for &dep in &m.required_dependencies {
                if local_withdrawals.contains(&dep) {
                    return Err("DEPENDENCY_ON_WITHDRAWAL_FORBIDDEN".into());
                }
                if local_ids.contains(&dep) {
                    deps.push(dep);
                }
            }
            if let Some(ref pf) = m.proof_portfolio {
                for c in &pf.clauses {
                    for rp in &c.role_bindings {
                        if rp.premise_id == m.record_id {
                            return Err("INTERNAL_PORTFOLIO_SELF_CYCLE".into());
                        }
                        if local_withdrawals.contains(&rp.premise_id) {
                            return Err("DEPENDENCY_ON_WITHDRAWAL_FORBIDDEN".into());
                        }
                        if local_ids.contains(&rp.premise_id) {
                            deps.push(rp.premise_id);
                        }
                    }
                }
            }
            adj.insert(m.record_id, deps);
        }
        // 3-color DFS cycle check on internal record dependencies.
        let mut color: BTreeMap<RecordId, u8> = BTreeMap::new();
        fn dfs(
            u: RecordId,
            adj: &BTreeMap<RecordId, Vec<RecordId>>,
            color: &mut BTreeMap<RecordId, u8>,
        ) -> bool {
            color.insert(u, 1);
            if let Some(ns) = adj.get(&u) {
                for &v in ns {
                    match color.get(&v).copied().unwrap_or(0) {
                        1 => return true,
                        0 if dfs(v, adj, color) => return true,
                        _ => {}
                    }
                }
            }
            color.insert(u, 2);
            false
        }
        for &id in &local_ids {
            if color.get(&id).copied().unwrap_or(0) == 0 && dfs(id, &adj, &mut color) {
                return Err(format!("INTERNAL_RECORD_CYCLE in op {}", self.op_id));
            }
        }
        Ok(())
    }

    /// Collect all external prerequisite record IDs referenced by any member (either in
    /// `required_dependencies`, `proof_portfolio`, or `withdrawal_target`).
    pub fn external_prerequisites(&self) -> BTreeSet<RecordId> {
        let local: BTreeSet<RecordId> = self.members.iter().map(|m| m.record_id).collect();
        let mut ext = BTreeSet::new();
        for m in &self.members {
            for &d in &m.required_dependencies {
                if !local.contains(&d) {
                    ext.insert(d);
                }
            }
            if let Some(ref pf) = m.proof_portfolio {
                for c in &pf.clauses {
                    for rp in &c.role_bindings {
                        if !local.contains(&rp.premise_id) {
                            ext.insert(rp.premise_id);
                        }
                    }
                }
            }
            if let Some(ref wt) = m.withdrawal_target {
                if !local.contains(&wt.target_record_id) {
                    ext.insert(wt.target_record_id);
                }
            }
        }
        ext
    }
}

/// Exact observable lifecycle stage of an operation (#349). Never overstates a stronger stage
/// from a weaker one; applicability is non-monotone and explicitly NOT a durability stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStage {
    ProposedValidated,
    StagedObjects,
    LocallyDurable,
    RemoteWriterPublished,
    AcceptedFrontierIncluded,
    BlockedPendingPrerequisite,
    RejectedConflict,
    EquivocationQuarantined,
    Indeterminate,
}

/// Machine-readable stage-bound receipt returned by writes and recovery reconciliation (#349, #351).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationReceipt {
    pub schema_version: String,
    pub op_id: String,
    pub canonical_body_sha256: String,
    pub store_id: String,
    pub writer_id: String,
    pub incarnation_id: String,
    pub member_ids: Vec<RecordId>,
    pub stage: OperationStage,
    pub idempotent_replay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_writer_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_writer_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_writer_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_frontier_digest: Option<String>,
    /// True ONLY after independently verifying full member/object readback at the claimed stage.
    pub verified_by_readback: bool,
    /// True when writer identity is self-asserted rather than cryptographically verified.
    pub asserted_writer_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_recovery_action: Option<String>,
    /// Explicit epistemic boundary: historical receipt NEVER guarantees current applicability or truth.
    pub current_applicability_not_guaranteed: bool,
    pub proves_global_truth: bool,
}
