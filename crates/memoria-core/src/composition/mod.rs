//! Context-preserving composition, atomic contribution envelopes, correlated proof portfolios,
//! stage-bound operation receipts, multi-writer frontier algebra, and session read floors
//! (`DecapodLabs/memoria#339`, `#340`–`#351`, `#354`, `#355`; `DL-RES-007`).
//!
//! Architectural invariants:
//! - Strictly pure-Rust `#![forbid(unsafe_code)]`, zero new Cargo dependencies, zero Decapod runtime dependency.
//! - Preserves `#44` max-256-byte variable-length datagrams (16-byte header + `1..=240` UTF-8 bytes)
//!   and `#186` 14 classification dimensions verbatim; classification fields remain strictly distinct
//!   from correlated evidential context worlds (`ContextScope`).
//! - Stores atomic contribution envelopes (`memoria.contribution.envelope.v1`) as additive,
//!   deterministic JSON objects inside canonical Git trees alongside datagram/overflow blobs —
//!   no second canonical state store, no global ordering lock for independent writes, no main mutation.
//! - Separates two independent frontier evaluators (`ReferenceFrontierEvaluator` vs
//!   `IndexedFrontierEvaluator`) sharing only canonical input types.

pub mod context;
pub mod envelope;
pub mod evaluator;
pub mod replication;

pub use context::{
    evaluate_scoped_disagreement, ClaimPolarity, ContextAxis, ContextSchema, ContextScope,
    ContextWorld, ContextWorldSet, DisagreementProjectionMode, ScopedDisagreementPartition,
};
pub use envelope::{
    decompose_faithful_payload_utf8, ClaimKind, ConditionalPrecondition, ContributionEnvelope,
    DecompositionKind, EmptyClausePolicy, EnvelopeMember, FaithfulPayloadDecomposition,
    ObservedFrontier, OperationReceipt, OperationStage, ProofClause, ProofPortfolio, RolePremise,
    SemanticQualifiers, SourceOriginBinding, WithdrawalTarget, WriteIntentKind,
    CONTRIBUTION_ENVELOPE_SCHEMA, OPERATION_RECEIPT_SCHEMA,
};
pub use evaluator::{
    evaluate_frontier_exact, evaluate_frontier_indexed, ConjunctiveQuery, ConjunctiveWitness,
    EvaluationWorkMetrics, EvaluatorMode, FactorizedWitnessPage, FactorizedWitnessRelation,
    FrontierCertificate, FrontierEvaluation, FrontierEvaluatorPolicy, IndexedFrontierEvaluator,
    PortfolioEvaluationResult, PortfolioWitness, QuarantineReason, QuarantinedEnvelope,
    ReferenceFrontierEvaluator, SurvivingClauseWitness, EVALUATOR_POLICY_VERSION,
};
pub use replication::{
    query_with_session_floor, reconcile_operation, rollup_writers_to_accepted,
    write_contribution_to_lane, ComposeQueryRequest, ComposeQueryResponse,
    ComposeRollupReport, ComposeRollupRequest, ComposeWriteRequest, ComposeWriteResponse,
    FloorStage, ReconciledOperationReport, RejectedConditionalMutation, SessionFrontierFloor,
    StoreTargetSpec, VerifiedFloorOutcome,
};

use serde_json::{json, Value};

pub const COMPOSITION_CONTRACT_VERSION: &str = "memoria.composition.v1";

/// Machine-discoverable capability contract exposed via `memoria discover`, `MemoriaEngine::info()`,
/// and `memoria mcp schema` (#347).
pub fn composition_capabilities_json() -> Value {
    json!({
        "contract_version": COMPOSITION_CONTRACT_VERSION,
        "envelope_schema": CONTRIBUTION_ENVELOPE_SCHEMA,
        "receipt_schema": OPERATION_RECEIPT_SCHEMA,
        "evaluator_policy_version": EVALUATOR_POLICY_VERSION,
        "preserves_256_byte_datagram": true,
        "preserves_14_classification_fields_distinct_from_context": true,
        "requires_global_lock_for_independent_writes": false,
        "mutates_ordinary_heads_or_tags": false,
        "decapod_runtime_required": false,
        "supports": {
            "exact_correlated_context_worlds": true,
            "transitive_dependency_scope_narrowing": true,
            "atomic_multi_record_envelopes": true,
            "correlated_proof_portfolios_dnf": true,
            "context_local_disagreement_partition": true,
            "stage_bound_operation_receipts": true,
            "optional_session_frontier_floor": true,
            "disposable_indexed_factorized_evaluator": true,
            "embedded_project_git_store_354": true,
            "standalone_isolated_git_store_325": true
        },
        "explicit_limitations": [
            "restricted_to_finite_explicit_versioned_context_schemas_and_positive_conjunctive_queries",
            "no_arbitrary_natural_language_entailment_or_world_truth_proof",
            "frontier_certificate_is_frontier_relative_and_not_irrevocable",
            "exclusive_conditional_mutations_require_atomic_authority_cas",
            "legacy_records_without_envelopes_retain_explicit_unknown_context_without_retroactive_widening"
        ]
    })
}
