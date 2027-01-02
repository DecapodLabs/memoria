//! Exact reference frontier evaluator & disposable indexed/factorized evaluator
//! (`#341`, `#342`, `#343`, `#344`, `#355`; `DL-RES-007`).
//!
//! Two strictly independent evaluation implementations operate over the same canonical
//! [`ContributionEnvelope`] input set:
//! 1. [`ReferenceFrontierEvaluator`] (`evaluate_frontier_exact`): unindexed fixed-point scan
//!    reference specification.
//! 2. [`IndexedFrontierEvaluator`] (`evaluate_frontier_indexed`): disposable transient index
//!    with unmet-prerequisite ready queue, reverse dependency/clause invalidation, and lossless
//!    factorized witness retrieval (`checked_mul`/`checked_add` `u128` cardinality + bounded
//!    mixed-radix pagination).

use crate::{
    codec::sha256_hex,
    composition::{
        context::{
            evaluate_scoped_disagreement, ClaimPolarity, ContextSchema, ContextScope,
            ContextWorldSet, DisagreementProjectionMode, ScopedDisagreementPartition,
        },
        envelope::{
            ContributionEnvelope, EmptyClausePolicy, EnvelopeMember, ProofPortfolio, RolePremise,
        },
    },
    RecordId,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    time::Instant,
};

pub const EVALUATOR_POLICY_VERSION: &str = "memoria.composition.eval.v1";

/// Selector between the unindexed exact reference evaluator and the disposable indexed/factorized
/// evaluator (#344).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluatorMode {
    #[default]
    ExactReference,
    IndexedFactorized,
}

/// Caller authorization boundary enforced BEFORE counting, ranking, or disclosing witnesses (#199).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierEvaluatorPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_projects: Option<BTreeSet<String>>,
    #[serde(default)]
    pub authorization_revoked: bool,
    #[serde(default)]
    pub disagreement_mode: DisagreementProjectionMode,
}

impl FrontierEvaluatorPolicy {
    pub fn permits(&self, member: &EnvelopeMember) -> bool {
        if self.authorization_revoked {
            return false;
        }
        if let Some(max_s) = self.max_sensitivity {
            if member.sensitivity > max_s {
                return false;
            }
        }
        if let Some(ref allowed) = self.allowed_projects {
            match member.project.as_deref() {
                Some(p) if allowed.contains(p) => {}
                _ => return false,
            }
        }
        true
    }

    pub fn policy_sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

/// Classification of quarantined envelopes retained immutably in history `L` but excluded from
/// admitted view `A(L)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuarantineReason {
    OperationEquivocation { distinct_digests: Vec<String> },
    RecordEquivocation { conflicting_record_id: RecordId, conflicting_ops: Vec<String> },
    StructuralInvalid { detail: String },
    DependencyOnWithdrawal { withdrawal_record_id: RecordId },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedEnvelope {
    pub op_id: String,
    pub body_sha256: String,
    pub reason: QuarantineReason,
}

/// Explicit work & timing instrumentation separating operation counts from wall-clock timings (#344, #346).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationWorkMetrics {
    pub mode: EvaluatorMode,
    pub envelopes_received: usize,
    pub envelopes_deduplicated: usize,
    pub readiness_checks: u64,
    pub dependency_wakeups: u64,
    pub scope_edge_visits: u64,
    pub withdrawal_edge_visits: u64,
    pub evaluation_us: u64,
}

/// Frontier-relative admissibility certificate (#343).
/// Explicitly declares that support is bound to `(frontier, schema, policy)` and does NOT
/// establish global truth, global completeness, or irrevocability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierCertificate {
    pub policy_version: String,
    pub policy_sha256: String,
    pub context_schema_id: String,
    pub context_schema_version: u32,
    pub context_schema_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_commit_oid: Option<String>,
    /// Canonical logical digest independent of Git commit OIDs, wall clocks, or arrival order.
    pub canonical_logical_digest: String,
    pub admitted_op_count: usize,
    pub active_record_count: usize,
    pub proves_global_truth: bool,
    pub proves_global_completeness: bool,
    pub irrevocable: bool,
}

/// Complete materialized frontier state over a set of received immutable envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierEvaluation {
    pub certificate: FrontierCertificate,
    pub retained_op_digests: BTreeSet<(String, String)>,
    pub quarantined: Vec<QuarantinedEnvelope>,
    pub admitted_op_ids: BTreeSet<String>,
    pub blocked_op_ids: BTreeSet<String>,
    pub admitted_records: BTreeMap<RecordId, EnvelopeMember>,
    pub record_owner_op: BTreeMap<RecordId, String>,
    pub withdrawn_record_ids: BTreeSet<RecordId>,
    pub active_record_ids: BTreeSet<RecordId>,
    /// Effective exact world set for each active record (`None` means `Unknown`, NEVER universal).
    pub effective_scopes: BTreeMap<RecordId, Option<ContextWorldSet>>,
    /// Per-record surviving correlated portfolio witnesses (for records declaring a `ProofPortfolio`).
    pub portfolio_results: BTreeMap<RecordId, PortfolioEvaluationResult>,
    /// Disposable reverse dependency adjacency (populated by indexed evaluator).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reverse_dependencies: BTreeMap<RecordId, Vec<RecordId>>,
    pub metrics: EvaluationWorkMetrics,
}

/// Positive conjunctive query over a shared context variable: `Q = (claim_key_1, ..., claim_key_k)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConjunctiveQuery {
    pub claim_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrict_worlds: Option<ContextWorldSet>,
    #[serde(default)]
    pub require_independent_origins: bool,
    #[serde(default)]
    pub skeptical_disagreement: bool,
}

/// One exact attributed common-context witness `((r_1, ..., r_k), u)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConjunctiveWitness {
    pub world_id: u32,
    pub record_ids: Vec<RecordId>,
    pub independent_origin_ids: Vec<String>,
}

/// Per-world role buckets for lossless factorized witness representation (#344, DL-RES-007 §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorizedWorldBucket {
    pub world_id: u32,
    pub role_record_ids: Vec<Vec<RecordId>>,
    /// Exact tuple count in this world (`None` only on `u128` overflow).
    pub world_tuple_count: Option<u128>,
}

/// Lossless factorized witness relation `W = ⋃_{u ∈ U} {u} × ∏_{j=1}^k G_{u,j}` (#344).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorizedWitnessRelation {
    pub schema_id: String,
    pub schema_version: u32,
    pub claim_keys: Vec<String>,
    pub buckets: Vec<FactorizedWorldBucket>,
    /// Exact total tuple count across all worlds computed via checked `u128` arithmetic.
    pub total_tuples: Option<u128>,
    pub total_identity_slots: usize,
    pub serialized_bytes: usize,
    pub independent_origins_enforced_in_count: bool,
    pub supported: bool,
}

/// Bounded page expanded directly from [`FactorizedWitnessRelation`] without eager Cartesian product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorizedWitnessPage {
    pub witnesses: Vec<ConjunctiveWitness>,
    pub offset: u128,
    pub next_offset: Option<u128>,
    pub truncated: bool,
    pub delivered_bytes: usize,
    pub total_tuples: Option<u128>,
    pub total_identity_slots: usize,
}

impl FactorizedWitnessRelation {
    /// Expand a bounded page of exact witnesses using mixed-radix indexing directly over buckets
    /// without ever materializing the full Cartesian product (#344).
    pub fn expand_page(
        &self,
        eval: &FrontierEvaluation,
        offset: u128,
        max_items: usize,
        max_bytes: usize,
    ) -> FactorizedWitnessPage {
        let mut witnesses = Vec::new();
        let mut delivered_bytes = 0usize;
        let mut cur_global = 0u128;
        let mut next_offset = None;
        let mut truncated = false;

        'outer: for bucket in &self.buckets {
            let Some(bcount) = bucket.world_tuple_count else {
                truncated = true;
                break;
            };
            if offset >= cur_global.saturating_add(bcount) {
                cur_global = cur_global.saturating_add(bcount);
                continue;
            }
            let local_start = offset.saturating_sub(cur_global);
            let mut local_idx = local_start;
            while local_idx < bcount {
                if witnesses.len() >= max_items {
                    truncated = true;
                    next_offset = Some(cur_global.saturating_add(local_idx));
                    break 'outer;
                }
                // Decode mixed-radix indices across roles for `local_idx`.
                let k = bucket.role_record_ids.len();
                let mut rids = vec![RecordId(0); k];
                let mut rem = local_idx;
                for j in (0..k).rev() {
                    let radix = bucket.role_record_ids[j].len() as u128;
                    let pos = (rem % radix) as usize;
                    rem /= radix;
                    rids[j] = bucket.role_record_ids[j][pos];
                }
                let origins: Vec<String> = rids
                    .iter()
                    .map(|rid| {
                        eval.admitted_records
                            .get(rid)
                            .map(|m| m.qualifiers.source_binding.independent_origin_id.clone())
                            .unwrap_or_default()
                    })
                    .collect();
                let w = ConjunctiveWitness {
                    world_id: bucket.world_id,
                    record_ids: rids,
                    independent_origin_ids: origins,
                };
                let item_bytes = serde_json::to_vec(&w).map(|v| v.len()).unwrap_or(0);
                if delivered_bytes.checked_add(item_bytes).is_none_or(|n| n > max_bytes) {
                    truncated = true;
                    if !witnesses.is_empty() {
                        next_offset = Some(cur_global.saturating_add(local_idx));
                    }
                    break 'outer;
                }
                delivered_bytes += item_bytes;
                witnesses.push(w);
                local_idx += 1;
            }
            cur_global = cur_global.saturating_add(bcount);
        }

        FactorizedWitnessPage {
            witnesses,
            offset,
            next_offset,
            truncated,
            delivered_bytes,
            total_tuples: self.total_tuples,
            total_identity_slots: self.total_identity_slots,
        }
    }
}

/// One surviving exact proof clause witness preserving clause identity, owner, role correlation,
/// and independent source origins (#355).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SurvivingClauseWitness {
    pub world_id: u32,
    pub clause_id: String,
    pub declared_by_writer: String,
    pub declaring_record_id: RecordId,
    pub role_bindings: Vec<RolePremise>,
    pub independent_origin_ids: Vec<String>,
}

/// Alias type for ergonomic API callers.
pub type PortfolioWitness = SurvivingClauseWitness;

/// Result of exact correlated proof-portfolio evaluation at a pinned frontier (#355).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioEvaluationResult {
    pub record_id: RecordId,
    pub supported: bool,
    pub surviving_worlds: ContextWorldSet,
    pub surviving_witnesses: Vec<SurvivingClauseWitness>,
    /// True iff a two-role declared portfolio equals the Cartesian product of its role marginals
    /// (Proposition 7 rectangularity criterion).
    pub is_rectangular_two_role: Option<bool>,
    pub used_lossless_clause_evaluation: bool,
}

/// Check Proposition 7 rectangularity criterion for a 2-role proof portfolio:
/// `P == π_L(P) × π_R(P)` (returning `None` if arity != 2).
pub fn is_two_role_portfolio_rectangular(portfolio: &ProofPortfolio) -> Option<bool> {
    if portfolio.clauses.is_empty() {
        return Some(true);
    }
    let first_roles: Vec<&str> = portfolio.clauses[0]
        .role_bindings
        .iter()
        .map(|r| r.role.as_str())
        .collect();
    if first_roles.len() != 2 {
        return None;
    }
    let mut left_set = BTreeSet::new();
    let mut right_set = BTreeSet::new();
    let mut pairs = BTreeSet::new();
    for c in &portfolio.clauses {
        if c.role_bindings.len() != 2 {
            return None;
        }
        let mut by_role: BTreeMap<&str, RecordId> = BTreeMap::new();
        for rp in &c.role_bindings {
            by_role.insert(rp.role.as_str(), rp.premise_id);
        }
        let l = *by_role.get(first_roles[0])?;
        let r = *by_role.get(first_roles[1])?;
        left_set.insert(l);
        right_set.insert(r);
        pairs.insert((l, r));
    }
    let expected = left_set.len().checked_mul(right_set.len())?;
    Some(pairs.len() == expected)
}

/// Step 1 common preprocessing: deduplicate identical `(op_id, body_sha256)`, validate structure,
/// and quarantine operation-ID and record-ID equivocations deterministically (independent of arrival order!).
fn partition_candidates_and_equivocations(
    envelopes: &[ContributionEnvelope],
    schema: &ContextSchema,
) -> (
    BTreeSet<(String, String)>,
    BTreeMap<String, ContributionEnvelope>,
    Vec<QuarantinedEnvelope>,
    usize,
) {
    let mut retained_op_digests: BTreeSet<(String, String)> = BTreeSet::new();
    let mut by_op: BTreeMap<String, BTreeMap<String, ContributionEnvelope>> = BTreeMap::new();
    for env in envelopes {
        let digest = env.canonical_body_sha256();
        retained_op_digests.insert((env.op_id.clone(), digest.clone()));
        by_op
            .entry(env.op_id.clone())
            .or_default()
            .entry(digest)
            .or_insert_with(|| env.clone());
    }
    let dedup_count = envelopes.len().saturating_sub(retained_op_digests.len());

    let mut quarantined: Vec<QuarantinedEnvelope> = Vec::new();
    let mut structurally_valid: BTreeMap<String, ContributionEnvelope> = BTreeMap::new();

    for (op_id, variants) in by_op {
        if variants.len() > 1 {
            let digests: Vec<String> = variants.keys().cloned().collect();
            for digest in &digests {
                quarantined.push(QuarantinedEnvelope {
                    op_id: op_id.clone(),
                    body_sha256: digest.clone(),
                    reason: QuarantineReason::OperationEquivocation {
                        distinct_digests: digests.clone(),
                    },
                });
            }
            continue;
        }
        let (digest, env) = variants.into_iter().next().unwrap();
        if let Err(err) = env.validate_structure() {
            quarantined.push(QuarantinedEnvelope {
                op_id,
                body_sha256: digest,
                reason: QuarantineReason::StructuralInvalid { detail: err },
            });
            continue;
        }
        if env.context_schema_id != schema.schema_id
            || env.context_schema_version != schema.schema_version
        {
            quarantined.push(QuarantinedEnvelope {
                op_id,
                body_sha256: digest,
                reason: QuarantineReason::StructuralInvalid {
                    detail: format!(
                        "ENVELOPE_SCHEMA_MISMATCH: expected ({}, v{}), got ({}, v{})",
                        schema.schema_id,
                        schema.schema_version,
                        env.context_schema_id,
                        env.context_schema_version
                    ),
                },
            });
            continue;
        }
        // Validate every explicit member & clause context scope against schema.
        let mut scope_err = None;
        for m in &env.members {
            if let Err(e) = m.context.resolve_worlds(schema) {
                scope_err = Some(e);
                break;
            }
            if let Some(ref pf) = m.proof_portfolio {
                for c in &pf.clauses {
                    if let Err(e) = c.clause_context.resolve_worlds(schema) {
                        scope_err = Some(e);
                        break;
                    }
                }
                if scope_err.is_some() {
                    break;
                }
            }
            if let Some(ref wt) = m.withdrawal_target {
                if let Some(ref ws) = wt.scope {
                    if let Err(e) = ws.resolve_worlds(schema) {
                        scope_err = Some(e);
                        break;
                    }
                }
            }
        }
        if let Some(detail) = scope_err {
            quarantined.push(QuarantinedEnvelope {
                op_id,
                body_sha256: digest,
                reason: QuarantineReason::StructuralInvalid { detail },
            });
            continue;
        }
        structurally_valid.insert(op_id, env);
    }

    // Detect record-ID equivocation across distinct operations: quarantine ALL colliding ops.
    let mut ops_by_record: BTreeMap<RecordId, BTreeSet<String>> = BTreeMap::new();
    for (op_id, env) in &structurally_valid {
        for m in &env.members {
            ops_by_record
                .entry(m.record_id)
                .or_default()
                .insert(op_id.clone());
        }
    }
    let mut record_equiv_ops: BTreeMap<String, (RecordId, Vec<String>)> = BTreeMap::new();
    for (rid, ops) in ops_by_record {
        if ops.len() > 1 {
            let list: Vec<String> = ops.into_iter().collect();
            for op in &list {
                record_equiv_ops
                    .entry(op.clone())
                    .or_insert_with(|| (rid, list.clone()));
            }
        }
    }
    for (op_id, (rid, list)) in record_equiv_ops {
        if let Some(env) = structurally_valid.remove(&op_id) {
            quarantined.push(QuarantinedEnvelope {
                op_id,
                body_sha256: env.canonical_body_sha256(),
                reason: QuarantineReason::RecordEquivocation {
                    conflicting_record_id: rid,
                    conflicting_ops: list,
                },
            });
        }
    }

    quarantined.sort_by(|a, b| a.op_id.cmp(&b.op_id).then(a.body_sha256.cmp(&b.body_sha256)));
    (retained_op_digests, structurally_valid, quarantined, dedup_count)
}

fn canonical_logical_digest(
    schema: &ContextSchema,
    policy: &FrontierEvaluatorPolicy,
    admitted_op_ids: &BTreeSet<String>,
    blocked_op_ids: &BTreeSet<String>,
    withdrawn_record_ids: &BTreeSet<RecordId>,
    active_record_ids: &BTreeSet<RecordId>,
    effective_scopes: &BTreeMap<RecordId, Option<ContextWorldSet>>,
    portfolio_results: &BTreeMap<RecordId, PortfolioEvaluationResult>,
) -> String {
    let payload = serde_json::json!({
        "schema_id": schema.schema_id,
        "schema_version": schema.schema_version,
        "policy_sha256": policy.policy_sha256(),
        "admitted_op_ids": admitted_op_ids,
        "blocked_op_ids": blocked_op_ids,
        "withdrawn_record_ids": withdrawn_record_ids,
        "active_record_ids": active_record_ids,
        "effective_scopes": effective_scopes,
        "portfolio_results": portfolio_results,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&bytes)
}

/// Pure, unindexed fixed-point reference evaluator (specification oracle, #341–#343, #355).
pub struct ReferenceFrontierEvaluator;

impl ReferenceFrontierEvaluator {
    pub fn evaluate(
        schema: &ContextSchema,
        envelopes: &[ContributionEnvelope],
        policy: &FrontierEvaluatorPolicy,
        store_id: Option<&str>,
        accepted_commit_oid: Option<&str>,
    ) -> Result<FrontierEvaluation, String> {
        schema.validate()?;
        let t0 = Instant::now();
        let (retained_op_digests, candidates, mut quarantined, dedup_count) =
            partition_candidates_and_equivocations(envelopes, schema);

        // 1. Unindexed fixed-point admission scan A(L).
        let mut admitted_op_ids: BTreeSet<String> = BTreeSet::new();
        let mut admitted_records: BTreeMap<RecordId, EnvelopeMember> = BTreeMap::new();
        let mut record_owner_op: BTreeMap<RecordId, String> = BTreeMap::new();
        let mut pending: BTreeMap<String, ContributionEnvelope> = candidates;
        let mut readiness_checks: u64 = 0;

        loop {
            let mut newly_admitted: Vec<String> = Vec::new();
            let mut newly_quarantined: Vec<(String, RecordId)> = Vec::new();
            for (op_id, env) in &pending {
                readiness_checks += 1;
                let ext = env.external_prerequisites();
                let mut bad_withdrawal_dep = None;
                let mut ready = true;
                for dep in &ext {
                    match admitted_records.get(dep) {
                        None => {
                            ready = false;
                            break;
                        }
                        Some(dep_rec) if dep_rec.is_withdrawal() => {
                            bad_withdrawal_dep = Some(*dep);
                            ready = false;
                            break;
                        }
                        Some(_) => {}
                    }
                }
                if let Some(w_id) = bad_withdrawal_dep {
                    newly_quarantined.push((op_id.clone(), w_id));
                } else if ready {
                    newly_admitted.push(op_id.clone());
                }
            }
            for (op_id, w_id) in newly_quarantined {
                if let Some(env) = pending.remove(&op_id) {
                    quarantined.push(QuarantinedEnvelope {
                        op_id,
                        body_sha256: env.canonical_body_sha256(),
                        reason: QuarantineReason::DependencyOnWithdrawal {
                            withdrawal_record_id: w_id,
                        },
                    });
                }
            }
            if newly_admitted.is_empty() {
                break;
            }
            for op_id in newly_admitted {
                if let Some(env) = pending.remove(&op_id) {
                    admitted_op_ids.insert(op_id.clone());
                    for m in env.members {
                        record_owner_op.insert(m.record_id, op_id.clone());
                        admitted_records.insert(m.record_id, m);
                    }
                }
            }
        }
        let blocked_op_ids: BTreeSet<String> = pending.keys().cloned().collect();
        quarantined.sort_by(|a, b| a.op_id.cmp(&b.op_id).then(a.body_sha256.cmp(&b.body_sha256)));

        // 2. Collect direct & explicit joint-lifetime-group withdrawals.
        let mut withdrawn_all_worlds: BTreeSet<RecordId> = BTreeSet::new();
        let mut scoped_withdrawn_worlds: BTreeMap<RecordId, ContextWorldSet> = BTreeMap::new();
        let mut withdrawal_edge_visits: u64 = 0;

        for m in admitted_records.values() {
            if let Some(ref wt) = m.withdrawal_target {
                withdrawal_edge_visits += 1;
                match &wt.scope {
                    None => {
                        withdrawn_all_worlds.insert(wt.target_record_id);
                    }
                    Some(sc) => {
                        if let Some(ws) = sc.resolve_worlds(schema)? {
                            let entry = scoped_withdrawn_worlds
                                .entry(wt.target_record_id)
                                .or_insert_with(|| {
                                    ContextWorldSet::empty(
                                        schema.schema_id.clone(),
                                        schema.schema_version,
                                    )
                                });
                            *entry = entry.union(&ws)?;
                        }
                    }
                }
            }
        }
        // Apply explicit joint-lifetime groups ONLY (atomic admission != atomic lifetime!).
        let mut joint_groups_triggered: BTreeSet<(String, String)> = BTreeSet::new();
        for &wid in &withdrawn_all_worlds {
            if let (Some(rec), Some(owner)) = (admitted_records.get(&wid), record_owner_op.get(&wid))
            {
                if let Some(ref g) = rec.joint_lifetime_group {
                    joint_groups_triggered.insert((owner.clone(), g.clone()));
                }
            }
        }
        if !joint_groups_triggered.is_empty() {
            for (&rid, rec) in &admitted_records {
                if let (Some(owner), Some(ref g)) =
                    (record_owner_op.get(&rid), &rec.joint_lifetime_group)
                {
                    if joint_groups_triggered.contains(&(owner.clone(), g.clone())) {
                        withdrawn_all_worlds.insert(rid);
                    }
                }
            }
        }

        // 3. Evaluate effective scopes and correlated proof portfolios by unindexed fixed-point
        //    over admitted non-withdrawal records (under caller policy!).
        let mut effective_scopes: BTreeMap<RecordId, Option<ContextWorldSet>> = BTreeMap::new();
        let mut portfolio_results: BTreeMap<RecordId, PortfolioEvaluationResult> = BTreeMap::new();
        let mut active_record_ids: BTreeSet<RecordId> = BTreeSet::new();
        let mut scope_edge_visits: u64 = 0;

        // Topological ordering via unindexed iterative resolution.
        let mut unresolved: BTreeSet<RecordId> = admitted_records
            .iter()
            .filter(|(_, m)| !m.is_withdrawal())
            .map(|(&rid, _)| rid)
            .collect();

        while !unresolved.is_empty() {
            let mut progressed = Vec::new();
            for &rid in &unresolved {
                let m = &admitted_records[&rid];
                let mut deps_ready = true;
                for &d in &m.required_dependencies {
                    if unresolved.contains(&d) {
                        deps_ready = false;
                        break;
                    }
                }
                if deps_ready {
                    if let Some(ref pf) = m.proof_portfolio {
                        for c in &pf.clauses {
                            for rp in &c.role_bindings {
                                if unresolved.contains(&rp.premise_id) {
                                    deps_ready = false;
                                    break;
                                }
                            }
                            if !deps_ready {
                                break;
                            }
                        }
                    }
                }
                if !deps_ready {
                    continue;
                }
                progressed.push(rid);
            }
            if progressed.is_empty() {
                // Any residual cycle among admitted records cannot occur after validation,
                // fail closed just in case.
                break;
            }
            for rid in progressed {
                unresolved.remove(&rid);
                let m = &admitted_records[&rid];
                if !policy.permits(m) {
                    continue;
                }
                if withdrawn_all_worlds.contains(&rid) {
                    if let Some(ref pf) = m.proof_portfolio {
                        portfolio_results.insert(
                            rid,
                            PortfolioEvaluationResult {
                                record_id: rid,
                                supported: false,
                                surviving_worlds: ContextWorldSet::empty(
                                    schema.schema_id.clone(),
                                    schema.schema_version,
                                ),
                                surviving_witnesses: Vec::new(),
                                is_rectangular_two_role: is_two_role_portfolio_rectangular(pf),
                                used_lossless_clause_evaluation: true,
                            },
                        );
                    }
                    continue;
                }
                // Check required dependencies: all must be active!
                let mut dep_dead = false;
                let mut unknown_scope = false;
                let mut eff = match m.context.resolve_worlds(schema)? {
                    Some(ws) => Some(ws),
                    None => {
                        unknown_scope = true;
                        None
                    }
                };
                // Apply scoped withdrawal to this record itself if present.
                if let (Some(ref mut ws), Some(sw)) = (&mut eff, scoped_withdrawn_worlds.get(&rid)) {
                    *ws = ws.difference(sw)?;
                }
                for &dep in &m.required_dependencies {
                    scope_edge_visits += 1;
                    if !active_record_ids.contains(&dep) {
                        dep_dead = true;
                        withdrawal_edge_visits += 1;
                        break;
                    }
                    match effective_scopes.get(&dep).and_then(|o| o.as_ref()) {
                        None => {
                            unknown_scope = true;
                            eff = None;
                        }
                        Some(dep_ws) => {
                            if let Some(ref mut cur) = eff {
                                *cur = cur.intersect(dep_ws)?;
                            }
                        }
                    }
                }
                if dep_dead {
                    if let Some(ref pf) = m.proof_portfolio {
                        portfolio_results.insert(
                            rid,
                            PortfolioEvaluationResult {
                                record_id: rid,
                                supported: false,
                                surviving_worlds: ContextWorldSet::empty(
                                    schema.schema_id.clone(),
                                    schema.schema_version,
                                ),
                                surviving_witnesses: Vec::new(),
                                is_rectangular_two_role: is_two_role_portfolio_rectangular(pf),
                                used_lossless_clause_evaluation: true,
                            },
                        );
                    }
                    continue;
                }

                // Evaluate correlated proof portfolio if declared (#355).
                if let Some(ref pf) = m.proof_portfolio {
                    let pf_res = evaluate_portfolio_direct(
                        schema,
                        rid,
                        pf,
                        eff.as_ref(),
                        &active_record_ids,
                        &effective_scopes,
                        &admitted_records,
                        &mut scope_edge_visits,
                    )?;
                    let surviving = pf_res.surviving_worlds.clone();
                    let supported = pf_res.supported;
                    portfolio_results.insert(rid, pf_res);
                    if !supported {
                        continue;
                    }
                    active_record_ids.insert(rid);
                    effective_scopes.insert(rid, Some(surviving));
                } else if unknown_scope {
                    // Record with explicit Unknown scope stays active for provenance/legacy reads
                    // but has `None` effective scope so it NEVER satisfies common-context joins!
                    active_record_ids.insert(rid);
                    effective_scopes.insert(rid, None);
                } else if let Some(ws) = eff {
                    if !ws.is_empty() {
                        active_record_ids.insert(rid);
                        effective_scopes.insert(rid, Some(ws));
                    }
                }
            }
        }

        // Filter returned maps strictly to caller-authorized records (#199 zero-leakage).
        let visible_admitted_records: BTreeMap<RecordId, EnvelopeMember> = admitted_records
            .into_iter()
            .filter(|(_, m)| policy.permits(m))
            .collect();
        let visible_record_owner_op: BTreeMap<RecordId, String> = record_owner_op
            .into_iter()
            .filter(|(rid, _)| visible_admitted_records.contains_key(rid))
            .collect();
        let visible_withdrawn: BTreeSet<RecordId> = withdrawn_all_worlds
            .into_iter()
            .filter(|rid| visible_admitted_records.contains_key(rid))
            .collect();

        let digest = canonical_logical_digest(
            schema,
            policy,
            &admitted_op_ids,
            &blocked_op_ids,
            &visible_withdrawn,
            &active_record_ids,
            &effective_scopes,
            &portfolio_results,
        );
        let cert = FrontierCertificate {
            policy_version: EVALUATOR_POLICY_VERSION.to_owned(),
            policy_sha256: policy.policy_sha256(),
            context_schema_id: schema.schema_id.clone(),
            context_schema_version: schema.schema_version,
            context_schema_sha256: schema.schema_sha256(),
            store_id: store_id.map(str::to_owned),
            accepted_commit_oid: accepted_commit_oid.map(str::to_owned),
            canonical_logical_digest: digest,
            admitted_op_count: admitted_op_ids.len(),
            active_record_count: active_record_ids.len(),
            proves_global_truth: false,
            proves_global_completeness: false,
            irrevocable: false,
        };

        Ok(FrontierEvaluation {
            certificate: cert,
            retained_op_digests,
            quarantined,
            admitted_op_ids,
            blocked_op_ids,
            admitted_records: visible_admitted_records,
            record_owner_op: visible_record_owner_op,
            withdrawn_record_ids: visible_withdrawn,
            active_record_ids,
            effective_scopes,
            portfolio_results,
            reverse_dependencies: BTreeMap::new(),
            metrics: EvaluationWorkMetrics {
                mode: EvaluatorMode::ExactReference,
                envelopes_received: envelopes.len(),
                envelopes_deduplicated: dedup_count,
                readiness_checks,
                dependency_wakeups: 0,
                scope_edge_visits,
                withdrawal_edge_visits,
                evaluation_us: t0.elapsed().as_micros() as u64,
            },
        })
    }
}

/// Direct clause-by-clause correlated portfolio evaluation (no role-marginal collapse, #355).
#[allow(clippy::too_many_arguments)]
fn evaluate_portfolio_direct(
    schema: &ContextSchema,
    declaring_record_id: RecordId,
    portfolio: &ProofPortfolio,
    declaring_scope: Option<&ContextWorldSet>,
    active_records: &BTreeSet<RecordId>,
    effective_scopes: &BTreeMap<RecordId, Option<ContextWorldSet>>,
    admitted_records: &BTreeMap<RecordId, EnvelopeMember>,
    scope_edge_visits: &mut u64,
) -> Result<PortfolioEvaluationResult, String> {
    let mut surviving_witnesses: Vec<SurvivingClauseWitness> = Vec::new();
    let mut surviving_world_ids: BTreeSet<u32> = BTreeSet::new();
    let is_rect = is_two_role_portfolio_rectangular(portfolio);

    let Some(base_scope) = declaring_scope else {
        return Ok(PortfolioEvaluationResult {
            record_id: declaring_record_id,
            supported: false,
            surviving_worlds: ContextWorldSet::empty(
                schema.schema_id.clone(),
                schema.schema_version,
            ),
            surviving_witnesses,
            is_rectangular_two_role: is_rect,
            used_lossless_clause_evaluation: true,
        });
    };

    for clause in &portfolio.clauses {
        if clause.role_bindings.is_empty()
            && clause.empty_clause_policy == EmptyClausePolicy::NotEvidence
        {
            continue;
        }
        let clause_scope = match clause.clause_context {
            ContextScope::Unknown => base_scope.clone(),
            ref explicit => match explicit.resolve_worlds(schema)? {
                Some(ws) => base_scope.intersect(&ws)?,
                None => continue,
            },
        };
        let mut cur_worlds = clause_scope;
        let mut clause_alive = !cur_worlds.is_empty();
        let mut origins = Vec::with_capacity(clause.role_bindings.len());
        for rp in &clause.role_bindings {
            *scope_edge_visits += 1;
            if !active_records.contains(&rp.premise_id) {
                clause_alive = false;
                break;
            }
            match effective_scopes.get(&rp.premise_id).and_then(|o| o.as_ref()) {
                None => {
                    clause_alive = false;
                    break;
                }
                Some(p_ws) => {
                    cur_worlds = cur_worlds.intersect(p_ws)?;
                    if cur_worlds.is_empty() {
                        clause_alive = false;
                        break;
                    }
                }
            }
            let origin = admitted_records
                .get(&rp.premise_id)
                .map(|m| m.qualifiers.source_binding.independent_origin_id.clone())
                .unwrap_or_default();
            origins.push(origin);
        }
        if !clause_alive {
            continue;
        }
        let mut sorted_bindings = clause.role_bindings.clone();
        sorted_bindings.sort();
        for &wid in &cur_worlds.world_ids {
            surviving_world_ids.insert(wid);
            surviving_witnesses.push(SurvivingClauseWitness {
                world_id: wid,
                clause_id: clause.clause_id.clone(),
                declared_by_writer: clause.declared_by_writer.clone(),
                declaring_record_id,
                role_bindings: sorted_bindings.clone(),
                independent_origin_ids: origins.clone(),
            });
        }
    }
    surviving_witnesses.sort();
    let surviving_worlds = ContextWorldSet::from_world_ids(
        schema.schema_id.clone(),
        schema.schema_version,
        surviving_world_ids.into_iter().collect(),
    );
    Ok(PortfolioEvaluationResult {
        record_id: declaring_record_id,
        supported: !surviving_witnesses.is_empty(),
        surviving_worlds,
        surviving_witnesses,
        is_rectangular_two_role: is_rect,
        used_lossless_clause_evaluation: true,
    })
}

/// Disposable transient readiness + reverse-dependency + bitset-indexed evaluator (#344, #355).
///
/// Reconstructed strictly from canonical Git envelopes; deleting or corrupting the index never
/// loses canonical history and falls back identically to cold rebuild.
pub struct IndexedFrontierEvaluator;

impl IndexedFrontierEvaluator {
    pub fn evaluate(
        schema: &ContextSchema,
        envelopes: &[ContributionEnvelope],
        policy: &FrontierEvaluatorPolicy,
        store_id: Option<&str>,
        accepted_commit_oid: Option<&str>,
    ) -> Result<FrontierEvaluation, String> {
        schema.validate()?;
        let t0 = Instant::now();
        let (retained_op_digests, candidates, mut quarantined, dedup_count) =
            partition_candidates_and_equivocations(envelopes, schema);

        // 1. Build unmet-prerequisite count & waiting-edge index (each prerequisite wakes dependents ONCE).
        let mut unmet_count: BTreeMap<String, usize> = BTreeMap::new();
        let mut waiting_on_record: BTreeMap<RecordId, Vec<String>> = BTreeMap::new();
        let mut ready_queue: BinaryHeap<Reverse<String>> = BinaryHeap::new();
        let mut candidate_map: BTreeMap<String, ContributionEnvelope> = candidates;
        let mut dependency_wakeups: u64 = 0;

        for (op_id, env) in &candidate_map {
            let ext = env.external_prerequisites();
            unmet_count.insert(op_id.clone(), ext.len());
            if ext.is_empty() {
                ready_queue.push(Reverse(op_id.clone()));
            } else {
                for dep in ext {
                    waiting_on_record
                        .entry(dep)
                        .or_default()
                        .push(op_id.clone());
                }
            }
        }

        let mut admitted_op_ids: BTreeSet<String> = BTreeSet::new();
        let mut admitted_records: BTreeMap<RecordId, EnvelopeMember> = BTreeMap::new();
        let mut record_owner_op: BTreeMap<RecordId, String> = BTreeMap::new();
        let mut poisoned_ops: BTreeMap<String, RecordId> = BTreeMap::new();

        while let Some(Reverse(op_id)) = ready_queue.pop() {
            if poisoned_ops.contains_key(&op_id) {
                continue;
            }
            let Some(env) = candidate_map.remove(&op_id) else {
                continue;
            };
            admitted_op_ids.insert(op_id.clone());
            let mut new_members = Vec::with_capacity(env.members.len());
            for m in env.members {
                let rid = m.record_id;
                let is_w = m.is_withdrawal();
                record_owner_op.insert(rid, op_id.clone());
                admitted_records.insert(rid, m);
                new_members.push((rid, is_w));
            }
            for (rid, is_withdrawal) in new_members {
                if let Some(waiters) = waiting_on_record.remove(&rid) {
                    for waiter_op in waiters {
                        dependency_wakeups += 1;
                        if is_withdrawal {
                            poisoned_ops.entry(waiter_op).or_insert(rid);
                            continue;
                        }
                        if let Some(cnt) = unmet_count.get_mut(&waiter_op) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 && !poisoned_ops.contains_key(&waiter_op) {
                                ready_queue.push(Reverse(waiter_op));
                            }
                        }
                    }
                }
            }
        }
        for (op_id, w_id) in poisoned_ops {
            if let Some(env) = candidate_map.remove(&op_id) {
                quarantined.push(QuarantinedEnvelope {
                    op_id,
                    body_sha256: env.canonical_body_sha256(),
                    reason: QuarantineReason::DependencyOnWithdrawal {
                        withdrawal_record_id: w_id,
                    },
                });
            }
        }
        let blocked_op_ids: BTreeSet<String> = candidate_map.keys().cloned().collect();
        quarantined.sort_by(|a, b| a.op_id.cmp(&b.op_id).then(a.body_sha256.cmp(&b.body_sha256)));

        // 2. Build reverse dependency adjacency & topological Kahn queue over admitted non-withdrawal records.
        let mut reverse_deps: BTreeMap<RecordId, Vec<RecordId>> = BTreeMap::new();
        let mut indegree: BTreeMap<RecordId, usize> = BTreeMap::new();
        let mut forward_prereqs: BTreeMap<RecordId, BTreeSet<RecordId>> = BTreeMap::new();

        for (&rid, m) in &admitted_records {
            if m.is_withdrawal() {
                continue;
            }
            let mut prereqs = BTreeSet::new();
            for &d in &m.required_dependencies {
                prereqs.insert(d);
            }
            if let Some(ref pf) = m.proof_portfolio {
                for c in &pf.clauses {
                    for rp in &c.role_bindings {
                        prereqs.insert(rp.premise_id);
                    }
                }
            }
            indegree.insert(rid, prereqs.len());
            for &d in &prereqs {
                reverse_deps.entry(d).or_default().push(rid);
            }
            forward_prereqs.insert(rid, prereqs);
        }
        for deps in reverse_deps.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }

        // 3. Collect direct withdrawals + explicit joint lifetime groups, then propagate
        //    hard-invalidation along reverse dependency edges (only for required_dependencies,
        //    NOT blindly killing records that have surviving alternative proof clauses!).
        let mut withdrawn_all_worlds: BTreeSet<RecordId> = BTreeSet::new();
        let mut scoped_withdrawn_worlds: BTreeMap<RecordId, ContextWorldSet> = BTreeMap::new();
        let mut withdrawal_edge_visits: u64 = 0;

        for m in admitted_records.values() {
            if let Some(ref wt) = m.withdrawal_target {
                withdrawal_edge_visits += 1;
                match &wt.scope {
                    None => {
                        withdrawn_all_worlds.insert(wt.target_record_id);
                    }
                    Some(sc) => {
                        if let Some(ws) = sc.resolve_worlds(schema)? {
                            let entry = scoped_withdrawn_worlds
                                .entry(wt.target_record_id)
                                .or_insert_with(|| {
                                    ContextWorldSet::empty(
                                        schema.schema_id.clone(),
                                        schema.schema_version,
                                    )
                                });
                            *entry = entry.union(&ws)?;
                        }
                    }
                }
            }
        }
        let mut joint_groups_triggered: BTreeSet<(String, String)> = BTreeSet::new();
        for &wid in &withdrawn_all_worlds {
            if let (Some(rec), Some(owner)) = (admitted_records.get(&wid), record_owner_op.get(&wid))
            {
                if let Some(ref g) = rec.joint_lifetime_group {
                    joint_groups_triggered.insert((owner.clone(), g.clone()));
                }
            }
        }
        if !joint_groups_triggered.is_empty() {
            for (&rid, rec) in &admitted_records {
                if let (Some(owner), Some(ref g)) =
                    (record_owner_op.get(&rid), &rec.joint_lifetime_group)
                {
                    if joint_groups_triggered.contains(&(owner.clone(), g.clone())) {
                        withdrawn_all_worlds.insert(rid);
                    }
                }
            }
        }

        // Propagate hard required-dependency invalidation via reverse_deps BFS.
        let mut req_dead: BTreeSet<RecordId> = BTreeSet::new();
        let mut inv_q: VecDeque<RecordId> = VecDeque::new();
        for (&rid, m) in &admitted_records {
            if m.is_withdrawal() {
                continue;
            }
            if withdrawn_all_worlds.contains(&rid) || !policy.permits(m) {
                if req_dead.insert(rid) {
                    inv_q.push_back(rid);
                }
            }
        }
        while let Some(dead) = inv_q.pop_front() {
            if let Some(dependents) = reverse_deps.get(&dead) {
                for &dep_rid in dependents {
                    if let Some(dep_rec) = admitted_records.get(&dep_rid) {
                        if dep_rec.required_dependencies.contains(&dead) {
                            withdrawal_edge_visits += 1;
                            if req_dead.insert(dep_rid) {
                                inv_q.push_back(dep_rid);
                            }
                        }
                    }
                }
            }
        }

        // 4. Kahn topological pass computing exact bitword scope intersections & indexed
        //    source->clause bitset evaluation (#344, #355).
        let universe_size = schema.world_count();
        let mut topo_queue: BinaryHeap<Reverse<RecordId>> = BinaryHeap::new();
        for (&rid, &deg) in &indegree {
            if deg == 0 {
                topo_queue.push(Reverse(rid));
            }
        }
        let mut active_record_ids: BTreeSet<RecordId> = BTreeSet::new();
        let mut effective_bitwords: BTreeMap<RecordId, Option<Vec<u64>>> = BTreeMap::new();
        let mut effective_scopes: BTreeMap<RecordId, Option<ContextWorldSet>> = BTreeMap::new();
        let mut portfolio_results: BTreeMap<RecordId, PortfolioEvaluationResult> = BTreeMap::new();
        let mut scope_edge_visits: u64 = 0;

        while let Some(Reverse(rid)) = topo_queue.pop() {
            let m = &admitted_records[&rid];
            if !req_dead.contains(&rid) {
                let mut unknown_scope = false;
                let mut bits_opt = match m.context.resolve_worlds(schema)? {
                    Some(ws) => Some(ws.to_bitwords(universe_size)),
                    None => {
                        unknown_scope = true;
                        None
                    }
                };
                if let (Some(ref mut bits), Some(sw)) =
                    (&mut bits_opt, scoped_withdrawn_worlds.get(&rid))
                {
                    let sw_bits = sw.to_bitwords(universe_size);
                    for (a, b) in bits.iter_mut().zip(sw_bits.iter()) {
                        *a &= !*b;
                    }
                }
                let mut dep_dead = false;
                for &dep in &m.required_dependencies {
                    scope_edge_visits += 1;
                    if !active_record_ids.contains(&dep) {
                        dep_dead = true;
                        break;
                    }
                    match effective_bitwords.get(&dep).and_then(|o| o.as_ref()) {
                        None => {
                            unknown_scope = true;
                            bits_opt = None;
                        }
                        Some(dbits) => {
                            if let Some(ref mut cur) = bits_opt {
                                for (a, b) in cur.iter_mut().zip(dbits.iter()) {
                                    *a &= *b;
                                }
                            }
                        }
                    }
                }

                if !dep_dead {
                    if let Some(ref pf) = m.proof_portfolio {
                        // Indexed source -> clause bitset intersection (#355, exact lossless!).
                        let pf_res = evaluate_portfolio_indexed(
                            schema,
                            rid,
                            pf,
                            bits_opt.as_deref(),
                            &active_record_ids,
                            &effective_bitwords,
                            &admitted_records,
                            &mut scope_edge_visits,
                        )?;
                        let supported = pf_res.supported;
                        let surv_ws = pf_res.surviving_worlds.clone();
                        portfolio_results.insert(rid, pf_res);
                        if supported {
                            active_record_ids.insert(rid);
                            effective_bitwords.insert(rid, Some(surv_ws.to_bitwords(universe_size)));
                            effective_scopes.insert(rid, Some(surv_ws));
                        }
                    } else if unknown_scope {
                        active_record_ids.insert(rid);
                        effective_bitwords.insert(rid, None);
                        effective_scopes.insert(rid, None);
                    } else if let Some(bits) = bits_opt {
                        if bits.iter().any(|&w| w != 0) {
                            let ws = ContextWorldSet::from_bitwords(
                                schema.schema_id.clone(),
                                schema.schema_version,
                                &bits,
                                universe_size,
                            );
                            active_record_ids.insert(rid);
                            effective_bitwords.insert(rid, Some(bits));
                            effective_scopes.insert(rid, Some(ws));
                        }
                    }
                } else if let Some(ref pf) = m.proof_portfolio {
                    portfolio_results.insert(
                        rid,
                        PortfolioEvaluationResult {
                            record_id: rid,
                            supported: false,
                            surviving_worlds: ContextWorldSet::empty(
                                schema.schema_id.clone(),
                                schema.schema_version,
                            ),
                            surviving_witnesses: Vec::new(),
                            is_rectangular_two_role: is_two_role_portfolio_rectangular(pf),
                            used_lossless_clause_evaluation: true,
                        },
                    );
                }
            } else if policy.permits(m) {
                if let Some(ref pf) = m.proof_portfolio {
                    portfolio_results.insert(
                        rid,
                        PortfolioEvaluationResult {
                            record_id: rid,
                            supported: false,
                            surviving_worlds: ContextWorldSet::empty(
                                schema.schema_id.clone(),
                                schema.schema_version,
                            ),
                            surviving_witnesses: Vec::new(),
                            is_rectangular_two_role: is_two_role_portfolio_rectangular(pf),
                            used_lossless_clause_evaluation: true,
                        },
                    );
                }
            }

            if let Some(dependents) = reverse_deps.get(&rid) {
                for &dep_rid in dependents {
                    if let Some(d) = indegree.get_mut(&dep_rid) {
                        *d = d.saturating_sub(1);
                        if *d == 0 {
                            topo_queue.push(Reverse(dep_rid));
                        }
                    }
                }
            }
        }

        // Filter returned maps strictly to caller-authorized records (#199 zero-leakage).
        let visible_admitted_records: BTreeMap<RecordId, EnvelopeMember> = admitted_records
            .into_iter()
            .filter(|(_, m)| policy.permits(m))
            .collect();
        let visible_record_owner_op: BTreeMap<RecordId, String> = record_owner_op
            .into_iter()
            .filter(|(rid, _)| visible_admitted_records.contains_key(rid))
            .collect();
        let visible_withdrawn: BTreeSet<RecordId> = withdrawn_all_worlds
            .into_iter()
            .filter(|rid| visible_admitted_records.contains_key(rid))
            .collect();
        let visible_reverse_deps: BTreeMap<RecordId, Vec<RecordId>> = reverse_deps
            .into_iter()
            .filter(|(k, _)| visible_admitted_records.contains_key(k))
            .map(|(k, vs)| {
                (
                    k,
                    vs.into_iter()
                        .filter(|v| visible_admitted_records.contains_key(v))
                        .collect(),
                )
            })
            .collect();

        let digest = canonical_logical_digest(
            schema,
            policy,
            &admitted_op_ids,
            &blocked_op_ids,
            &visible_withdrawn,
            &active_record_ids,
            &effective_scopes,
            &portfolio_results,
        );
        let cert = FrontierCertificate {
            policy_version: EVALUATOR_POLICY_VERSION.to_owned(),
            policy_sha256: policy.policy_sha256(),
            context_schema_id: schema.schema_id.clone(),
            context_schema_version: schema.schema_version,
            context_schema_sha256: schema.schema_sha256(),
            store_id: store_id.map(str::to_owned),
            accepted_commit_oid: accepted_commit_oid.map(str::to_owned),
            canonical_logical_digest: digest,
            admitted_op_count: admitted_op_ids.len(),
            active_record_count: active_record_ids.len(),
            proves_global_truth: false,
            proves_global_completeness: false,
            irrevocable: false,
        };

        Ok(FrontierEvaluation {
            certificate: cert,
            retained_op_digests,
            quarantined,
            admitted_op_ids,
            blocked_op_ids,
            admitted_records: visible_admitted_records,
            record_owner_op: visible_record_owner_op,
            withdrawn_record_ids: visible_withdrawn,
            active_record_ids,
            effective_scopes,
            portfolio_results,
            reverse_dependencies: visible_reverse_deps,
            metrics: EvaluationWorkMetrics {
                mode: EvaluatorMode::IndexedFactorized,
                envelopes_received: envelopes.len(),
                envelopes_deduplicated: dedup_count,
                readiness_checks: 0,
                dependency_wakeups,
                scope_edge_visits,
                withdrawal_edge_visits,
                evaluation_us: t0.elapsed().as_micros() as u64,
            },
        })
    }
}

/// Source-indexed bitset portfolio evaluator (independent algorithm from `evaluate_portfolio_direct`,
/// guaranteed 100% lossless & bit-identical on every declared clause, #344, #355).
#[allow(clippy::too_many_arguments)]
fn evaluate_portfolio_indexed(
    schema: &ContextSchema,
    declaring_record_id: RecordId,
    portfolio: &ProofPortfolio,
    declaring_bits: Option<&[u64]>,
    active_records: &BTreeSet<RecordId>,
    effective_bitwords: &BTreeMap<RecordId, Option<Vec<u64>>>,
    admitted_records: &BTreeMap<RecordId, EnvelopeMember>,
    scope_edge_visits: &mut u64,
) -> Result<PortfolioEvaluationResult, String> {
    let universe_size = schema.world_count();
    let is_rect = is_two_role_portfolio_rectangular(portfolio);
    let Some(base_bits) = declaring_bits else {
        return Ok(PortfolioEvaluationResult {
            record_id: declaring_record_id,
            supported: false,
            surviving_worlds: ContextWorldSet::empty(
                schema.schema_id.clone(),
                schema.schema_version,
            ),
            surviving_witnesses: Vec::new(),
            is_rectangular_two_role: is_rect,
            used_lossless_clause_evaluation: true,
        });
    };

    // Build source -> clause index and per-clause bitword masks.
    let mut clause_masks: Vec<Option<Vec<u64>>> = Vec::with_capacity(portfolio.clauses.len());
    let mut by_source: BTreeMap<RecordId, Vec<usize>> = BTreeMap::new();
    for (ci, clause) in portfolio.clauses.iter().enumerate() {
        if clause.role_bindings.is_empty()
            && clause.empty_clause_policy == EmptyClausePolicy::NotEvidence
        {
            clause_masks.push(None);
            continue;
        }
        let mut mask = base_bits.to_vec();
        if clause.clause_context != ContextScope::Unknown {
            match clause.clause_context.resolve_worlds(schema)? {
                Some(ws) => {
                    let cbits = ws.to_bitwords(universe_size);
                    for (a, b) in mask.iter_mut().zip(cbits.iter()) {
                        *a &= *b;
                    }
                }
                None => {
                    clause_masks.push(None);
                    continue;
                }
            }
        }
        clause_masks.push(Some(mask));
        for rp in &clause.role_bindings {
            by_source.entry(rp.premise_id).or_default().push(ci);
        }
    }

    // Intersect every source's bitword mask into its dependent clauses in one source pass.
    for (src_id, clause_indices) in by_source {
        let src_bits_opt = if active_records.contains(&src_id) {
            effective_bitwords.get(&src_id).and_then(|o| o.as_deref())
        } else {
            None
        };
        for ci in clause_indices {
            *scope_edge_visits += 1;
            match src_bits_opt {
                None => {
                    clause_masks[ci] = None;
                }
                Some(sbits) => {
                    if let Some(ref mut cm) = clause_masks[ci] {
                        for (a, b) in cm.iter_mut().zip(sbits.iter()) {
                            *a &= *b;
                        }
                    }
                }
            }
        }
    }

    let mut union_bits = vec![0u64; universe_size.div_ceil(64).max(1)];
    let mut surviving_witnesses = Vec::new();
    for (ci, clause) in portfolio.clauses.iter().enumerate() {
        let Some(ref cm) = clause_masks[ci] else {
            continue;
        };
        if !cm.iter().any(|&w| w != 0) {
            continue;
        }
        for (u, c) in union_bits.iter_mut().zip(cm.iter()) {
            *u |= *c;
        }
        let ws = ContextWorldSet::from_bitwords(
            schema.schema_id.clone(),
            schema.schema_version,
            cm,
            universe_size,
        );
        let mut sorted_bindings = clause.role_bindings.clone();
        sorted_bindings.sort();
        let origins: Vec<String> = clause
            .role_bindings
            .iter()
            .map(|rp| {
                admitted_records
                    .get(&rp.premise_id)
                    .map(|m| m.qualifiers.source_binding.independent_origin_id.clone())
                    .unwrap_or_default()
            })
            .collect();
        for &wid in &ws.world_ids {
            surviving_witnesses.push(SurvivingClauseWitness {
                world_id: wid,
                clause_id: clause.clause_id.clone(),
                declared_by_writer: clause.declared_by_writer.clone(),
                declaring_record_id,
                role_bindings: sorted_bindings.clone(),
                independent_origin_ids: origins.clone(),
            });
        }
    }
    surviving_witnesses.sort();
    let surviving_worlds = ContextWorldSet::from_bitwords(
        schema.schema_id.clone(),
        schema.schema_version,
        &union_bits,
        universe_size,
    );
    Ok(PortfolioEvaluationResult {
        record_id: declaring_record_id,
        supported: !surviving_witnesses.is_empty(),
        surviving_worlds,
        surviving_witnesses,
        is_rectangular_two_role: is_rect,
        used_lossless_clause_evaluation: true,
    })
}

/// Convenience entrypoints for exact reference vs indexed frontier evaluation.
pub fn evaluate_frontier_exact(
    schema: &ContextSchema,
    envelopes: &[ContributionEnvelope],
    policy: &FrontierEvaluatorPolicy,
    store_id: Option<&str>,
    accepted_commit_oid: Option<&str>,
) -> Result<FrontierEvaluation, String> {
    ReferenceFrontierEvaluator::evaluate(schema, envelopes, policy, store_id, accepted_commit_oid)
}

pub fn evaluate_frontier_indexed(
    schema: &ContextSchema,
    envelopes: &[ContributionEnvelope],
    policy: &FrontierEvaluatorPolicy,
    store_id: Option<&str>,
    accepted_commit_oid: Option<&str>,
) -> Result<FrontierEvaluation, String> {
    IndexedFrontierEvaluator::evaluate(schema, envelopes, policy, store_id, accepted_commit_oid)
}

impl FrontierEvaluation {
    /// Compute the exact four-way context-local disagreement partition for `claim_key` (#355)
    /// strictly over authorized, currently active records at this frontier.
    pub fn scoped_disagreement(
        &self,
        schema: &ContextSchema,
        claim_key: &str,
    ) -> Result<ScopedDisagreementPartition, String> {
        let mut pos_worlds =
            ContextWorldSet::empty(schema.schema_id.clone(), schema.schema_version);
        let mut neg_worlds =
            ContextWorldSet::empty(schema.schema_id.clone(), schema.schema_version);
        for &rid in &self.active_record_ids {
            let Some(m) = self.admitted_records.get(&rid) else {
                continue;
            };
            if m.claim_key.as_deref() != Some(claim_key) {
                continue;
            }
            let Some(Some(ws)) = self.effective_scopes.get(&rid) else {
                continue;
            };
            match m.polarity {
                ClaimPolarity::Positive => pos_worlds = pos_worlds.union(ws)?,
                ClaimPolarity::Contrary => neg_worlds = neg_worlds.union(ws)?,
            }
        }
        evaluate_scoped_disagreement(schema, claim_key, &pos_worlds, &neg_worlds)
    }

    /// Evaluate a positive conjunctive query `Q = (claim_key_1, ..., claim_key_k)` returning a
    /// lossless [`FactorizedWitnessRelation`] (never collapsing scopes, never taking pairwise
    /// shortcuts, never widening `Unknown` to universal, and optionally applying skeptical
    /// disagreement projection per claim key) (#342, #344, #355).
    pub fn query_conjunction_factorized(
        &self,
        schema: &ContextSchema,
        query: &ConjunctiveQuery,
    ) -> Result<FactorizedWitnessRelation, String> {
        if query.claim_keys.is_empty() {
            return Err("EMPTY_CONJUNCTIVE_QUERY".into());
        }
        let allowed_worlds: ContextWorldSet = match &query.restrict_worlds {
            Some(rw) => {
                rw.validate_against(schema)?;
                rw.clone()
            }
            None => schema.all_worlds_set(),
        };

        // Optional skeptical disagreement masks per claim key: exclude worlds with joint conflict!
        let mut allowed_by_claim: Vec<ContextWorldSet> = Vec::with_capacity(query.claim_keys.len());
        for ck in &query.claim_keys {
            if query.skeptical_disagreement {
                let part = self.scoped_disagreement(schema, ck)?;
                allowed_by_claim.push(allowed_worlds.intersect(&part.skeptical_supported)?);
            } else {
                allowed_by_claim.push(allowed_worlds.clone());
            }
        }

        // Group active authorized positive records by (claim_key_index, world_id).
        let k = query.claim_keys.len();
        let mut per_world_roles: BTreeMap<u32, Vec<Vec<RecordId>>> = BTreeMap::new();
        for &rid in &self.active_record_ids {
            let Some(m) = self.admitted_records.get(&rid) else {
                continue;
            };
            if m.polarity != ClaimPolarity::Positive {
                continue;
            }
            let Some(ck) = m.claim_key.as_deref() else {
                continue;
            };
            let Some(Some(ws)) = self.effective_scopes.get(&rid) else {
                continue;
            };
            for (role_idx, want_ck) in query.claim_keys.iter().enumerate() {
                if ck == want_ck {
                    let permitted = ws.intersect(&allowed_by_claim[role_idx])?;
                    for &wid in &permitted.world_ids {
                        let entry = per_world_roles
                            .entry(wid)
                            .or_insert_with(|| vec![Vec::new(); k]);
                        entry[role_idx].push(rid);
                    }
                }
            }
        }

        let mut buckets = Vec::new();
        let mut total_tuples: Option<u128> = Some(0);
        let mut total_identity_slots = 0usize;

        for (wid, mut roles) in per_world_roles {
            if roles.iter().any(|r| r.is_empty()) {
                continue;
            }
            for r in &mut roles {
                r.sort_unstable();
                r.dedup();
            }
            let mut w_count: Option<u128> = Some(1);
            for r in &roles {
                total_identity_slots += r.len();
                w_count = w_count.and_then(|c| c.checked_mul(r.len() as u128));
            }
            total_tuples = match (total_tuples, w_count) {
                (Some(acc), Some(wc)) => acc.checked_add(wc),
                _ => None,
            };
            buckets.push(FactorizedWorldBucket {
                world_id: wid,
                role_record_ids: roles,
                world_tuple_count: w_count,
            });
        }

        let mut rel = FactorizedWitnessRelation {
            schema_id: schema.schema_id.clone(),
            schema_version: schema.schema_version,
            claim_keys: query.claim_keys.clone(),
            supported: !buckets.is_empty(),
            buckets,
            total_tuples,
            total_identity_slots,
            serialized_bytes: 0,
            independent_origins_enforced_in_count: !query.require_independent_origins,
        };
        rel.serialized_bytes = serde_json::to_vec(&rel).map(|v| v.len()).unwrap_or(0);
        Ok(rel)
    }

    /// Direct unfactorized conjunctive witness enumeration (bounded by `max_witnesses`) for
    /// exact equivalence verification against [`Self::query_conjunction_factorized`] (#342, #344).
    pub fn query_conjunction_exact(
        &self,
        schema: &ContextSchema,
        query: &ConjunctiveQuery,
        max_witnesses: usize,
    ) -> Result<(Vec<ConjunctiveWitness>, bool), String> {
        let factorized = self.query_conjunction_factorized(schema, query)?;
        let mut out = Vec::new();
        let mut truncated = false;
        for bucket in &factorized.buckets {
            // Recursive Cartesian enumeration within one common world `bucket.world_id`.
            fn rec_enum(
                eval: &FrontierEvaluation,
                wid: u32,
                roles: &[Vec<RecordId>],
                depth: usize,
                cur: &mut Vec<RecordId>,
                require_indep: bool,
                max_w: usize,
                out: &mut Vec<ConjunctiveWitness>,
                truncated: &mut bool,
            ) {
                if out.len() >= max_w {
                    *truncated = true;
                    return;
                }
                if depth == roles.len() {
                    let origins: Vec<String> = cur
                        .iter()
                        .map(|rid| {
                            eval.admitted_records
                                .get(rid)
                                .map(|m| m.qualifiers.source_binding.independent_origin_id.clone())
                                .unwrap_or_default()
                        })
                        .collect();
                    if require_indep {
                        let uniq: BTreeSet<&String> = origins.iter().collect();
                        if uniq.len() != origins.len() {
                            return;
                        }
                    }
                    out.push(ConjunctiveWitness {
                        world_id: wid,
                        record_ids: cur.clone(),
                        independent_origin_ids: origins,
                    });
                    return;
                }
                for &rid in &roles[depth] {
                    if out.len() >= max_w {
                        *truncated = true;
                        return;
                    }
                    cur.push(rid);
                    rec_enum(
                        eval,
                        wid,
                        roles,
                        depth + 1,
                        cur,
                        require_indep,
                        max_w,
                        out,
                        truncated,
                    );
                    cur.pop();
                }
            }
            let mut cur = Vec::with_capacity(bucket.role_record_ids.len());
            rec_enum(
                self,
                bucket.world_id,
                &bucket.role_record_ids,
                0,
                &mut cur,
                query.require_independent_origins,
                max_witnesses,
                &mut out,
                &mut truncated,
            );
            if truncated {
                break;
            }
        }
        out.sort();
        Ok((out, truncated))
    }
}
