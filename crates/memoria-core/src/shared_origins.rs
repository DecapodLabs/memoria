//! Multi-assertion shared-origin provenance, inspectable permitted witness paths,
//! all-of vs any-of support evaluation, in-memory counterfactual withdrawal simulation,
//! and withdrawn-source-through-summary blocking (#252, #229, #298).
//!
//! Pure offline Rust (`#![forbid(unsafe_code)]`, zero Decapod dependency, zero graph writes).
//! Groups strictly by explicit derivation and source identity—similar text, different
//! authors, or different URLs alone never prove independence, and incidental `informed_by`
//! or `supersedes` rationale links never propagate loss of support.
#![forbid(unsafe_code)]

use crate::{
    bitemporal::{is_withdrawn_current, logical_assertion_root},
    edges::EdgeKind,
    epistemic::{
        is_quarantined_node, node_access_boundary, node_labels_lower, verify_accepted_ancestry,
    },
    librarian::{LibrarianAction, LibrarianGrant},
    provenance::load_all_auxiliary,
    store::Snapshot,
    DerivationKind, Field,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const SHARED_ORIGINS_SCHEMA: &str = "memoria.shared-origins.v1";

/// How multiple supporting origins combine for a claim (#252).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportRequirement {
    /// Any surviving independent origin suffices (disjunctive).
    #[default]
    AnyOf,
    /// Every required supporting branch must retain at least one surviving independent origin (conjunctive).
    AllOf,
}

/// One conjunctive (AND) proof clause inside a [`CorrelatedOriginPortfolio`] (#360, #355).
///
/// The clause survives origin exclusion iff EVERY required origin (and every required claim ID,
/// if specified) survives simultaneously inside this exact clause.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedPortfolioClause {
    pub clause_id: String,
    /// Origins that must ALL remain unexcluded and non-withdrawn for this clause to survive.
    #[serde(default)]
    pub required_origins: Vec<String>,
    /// Optional claim IDs (from `SharedOriginRequest::claim_ids`) that must ALL remain
    /// `Supported` under exclusion for this clause to survive.
    #[serde(default)]
    pub required_claim_ids: Vec<u32>,
}

/// Disjunctive (OR-of-AND) correlated proof portfolio preserving joint clause witnesses without
/// collapsing distinct clauses into independent role marginals (#360, #355).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedOriginPortfolio {
    pub portfolio_id: String,
    pub clauses: Vec<CorrelatedPortfolioClause>,
}

/// Exact counterfactual evaluation of one [`CorrelatedOriginPortfolio`] (#360, #355).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedPortfolioEvaluation {
    pub portfolio_id: String,
    pub supported: bool,
    pub state: ClaimSupportState,
    pub surviving_clause_ids: Vec<String>,
    pub lost_clause_ids: Vec<String>,
    pub indeterminate_clause_ids: Vec<String>,
    /// True iff a naive role-marginalized union over clause slots would falsely report support
    /// even though zero declared clauses actually survive intact.
    pub marginal_would_false_support: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedOriginRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    /// Bounded set of claims to analyze (1..=64).
    pub claim_ids: Vec<u32>,
    /// Optional explicit support mode per claim (`any_of` default; `all_of` conjunctive).
    #[serde(default)]
    pub support_requirements: BTreeMap<u32, SupportRequirement>,
    /// Optional correlated OR-of-AND proof portfolios evaluated without role-marginalization (#360).
    #[serde(default)]
    pub portfolios: Vec<CorrelatedOriginPortfolio>,
    /// Optional origins to exclude in memory for counterfactual evaluation (zero graph writes).
    #[serde(default)]
    pub exclude_origins: Vec<String>,
    /// Optional origin node IDs to exclude in memory for counterfactual evaluation (zero graph writes).
    #[serde(default)]
    pub exclude_node_ids: Vec<u32>,
    /// Optional node IDs representing omitted pages / unavailable ancestry in partial reads.
    #[serde(default)]
    pub omitted_node_ids: BTreeSet<u32>,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_max_visits")]
    pub max_visits: usize,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

fn default_head() -> String {
    "HEAD".into()
}
fn default_max_depth() -> usize {
    12
}
fn default_max_visits() -> usize {
    512
}

impl Default for SharedOriginRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            claim_ids: Vec::new(),
            support_requirements: BTreeMap::new(),
            portfolios: Vec::new(),
            exclude_origins: Vec::new(),
            exclude_node_ids: Vec::new(),
            omitted_node_ids: BTreeSet::new(),
            max_depth: default_max_depth(),
            max_visits: default_max_visits(),
            max_sensitivity: None,
            grant: None,
            now_unix: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportCoverage {
    Complete,
    Unavailable,
    IncompleteDepthLimit,
    IncompleteVisitLimit,
    IncompleteHiddenIntermediate,
    IncompleteOmittedPage,
    IncompleteCycle,
    IncompleteUnknownLineage,
}

impl SupportCoverage {
    pub fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// One inspectable permitted witness path from a claim to an underlying visible origin (#252).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginWitnessPath {
    pub claim_id: u32,
    pub origin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_node_id: Option<u32>,
    /// Ordered permitted node IDs from `claim_id` to the visible origin node.
    pub node_path: Vec<u32>,
    /// Canonical support edge kinds along each hop (`derived_from`, `depends_on`, `supported_by`).
    pub edge_kinds: Vec<String>,
}

/// Shared primary origin grouping all claims that trace back to it (#252).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedOriginGroup {
    pub origin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_node_id: Option<u32>,
    pub claim_ids: Vec<u32>,
    /// Exactly one inspectable permitted path per `(origin, claim)` pair.
    pub witness_paths: Vec<OriginWitnessPath>,
    pub currently_withdrawn: bool,
}

/// One direct required support branch of a claim (used to preserve `all_of` vs `any_of` without another store read).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBranch {
    pub branch_id: String,
    pub edge_kind: String,
    pub resolved_origins: Vec<String>,
    pub has_withdrawn_origin: bool,
    pub is_indeterminate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indeterminate_reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSupportState {
    Supported,
    UnsupportedForCurrentUse,
    Indeterminate,
    Unavailable,
}

/// Per-claim shared-origin & support accounting (#252).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimSupportReport {
    pub claim_id: u32,
    pub requirement: SupportRequirement,
    pub coverage: SupportCoverage,
    pub state: ClaimSupportState,
    /// Distinct visible non-withdrawn independent primary origins.
    pub independent_origins: Vec<String>,
    /// Distinct visible primary origins that are already withdrawn in the snapshot.
    pub withdrawn_origins: Vec<String>,
    /// Direct support branches preserving conjunctive (`all_of`) vs disjunctive (`any_of`) structure
    /// so downstream consumers can simulate exclusions purely from this response!
    pub branches: Vec<SupportBranch>,
    /// Intermediate echoes/quotations/summaries collapsed to the same primary origin(s).
    pub collapsed_intermediate_nodes: Vec<u32>,
    /// Separate count of unknown/incomplete ancestry branches (never merged into independent origins).
    pub unknown_ancestry_count: usize,
    pub incomplete_reasons: Vec<String>,
    /// True if this claim lost its last sufficient basis via withdrawal while remaining historically recorded.
    pub blocked_returning_through_summary: bool,
    /// Losing current basis NEVER makes a historical observation historically false (#252).
    pub historically_falsified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualClaimDisposition {
    pub claim_id: u32,
    pub requirement: SupportRequirement,
    pub status: ClaimSupportState,
    pub surviving_alternatives: Vec<String>,
    pub lost_origins: Vec<String>,
    pub indeterminate_reasons: Vec<String>,
    /// Losing current basis makes the conclusion unsupported for current use, NOT historically false.
    pub historically_falsified: bool,
    /// An independent survivor NEVER grants permission to repeat excluded/withdrawn/redacted material.
    pub permits_repeating_excluded_material: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualSupportReport {
    pub excluded_origins: Vec<String>,
    pub graph_mutated: bool,
    pub claims_still_supported: Vec<u32>,
    pub claims_support_lost: Vec<u32>,
    pub claims_indeterminate: Vec<u32>,
    pub dispositions: Vec<CounterfactualClaimDisposition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedOriginReport {
    pub schema_version: String,
    pub revision: String,
    pub accepted_ancestry_verified: bool,
    pub graph_mutated: bool,
    pub max_depth: usize,
    pub max_visits: usize,
    pub shared_origins: Vec<SharedOriginGroup>,
    pub claims: Vec<ClaimSupportReport>,
    pub unknown_ancestry_claim_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterfactual: Option<CounterfactualSupportReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portfolio_evaluations: Vec<CorrelatedPortfolioEvaluation>,
    pub similarity_alone_proves_independence: bool,
}

fn is_support_edge(kind: &str) -> Option<&'static str> {
    match EdgeKind::classify(kind) {
        EdgeKind::DerivedFrom => Some("derived_from"),
        EdgeKind::DependsOn => Some("depends_on"),
        EdgeKind::SupportedBy => Some("supported_by"),
        // Incidental citations (`informed_by`), rationale links (`supersedes`), contradictions,
        // and withdrawals NEVER propagate support dependency (#252).
        _ => None,
    }
}

fn node_is_secondary_or_derived_without_primary_proof(
    snap: &Snapshot,
    id: u32,
    aux_meta: Option<&BTreeMap<String, serde_json::Value>>,
) -> bool {
    if let Some(m) = aux_meta {
        if m.get("lineage_known").and_then(|v| v.as_bool()) == Some(false) {
            return true;
        }
        if m.get("is_generated_summary").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    let Some(rec) = snap.records.get(&id) else {
        return true;
    };
    let labels = node_labels_lower(snap, id);
    if labels.contains("unknown-lineage")
        || labels.contains("unverified-echo")
        || labels.contains("summary")
        || labels.contains("session-summary")
    {
        return true;
    }
    matches!(
        rec.metadata.get(Field::DerivationKind),
        Some(crate::Value::DerivationKind(
            DerivationKind::Inferred | DerivationKind::Synthesized
        ))
    )
}

fn explicit_origin_identity(
    snap: &Snapshot,
    id: u32,
    aux_meta: Option<&BTreeMap<String, serde_json::Value>>,
) -> Option<String> {
    if let Some(m) = aux_meta {
        if m.get("lineage_known").and_then(|v| v.as_bool()) == Some(false) {
            return None;
        }
        if let Some(oid) = m
            .get("origin_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if oid.eq_ignore_ascii_case("unknown") || oid.starts_with("unknown:") {
                return None;
            }
            return Some(oid.to_owned());
        }
    }
    let rec = snap.records.get(&id)?;
    let labels = node_labels_lower(snap, id);
    if let Some(origin_lbl) = labels
        .iter()
        .find_map(|l| l.strip_prefix("origin:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if origin_lbl.eq_ignore_ascii_case("unknown") || origin_lbl.starts_with("unknown:") {
            return None;
        }
        return Some(origin_lbl.to_owned());
    }
    let src = snap
        .graph
        .sources
        .get(&rec.source)
        .map(|s| s.trim())
        .unwrap_or("");
    if src.is_empty()
        || src.eq_ignore_ascii_case("unknown")
        || src.starts_with("unknown:")
        || src == "[REDACTED]"
    {
        return None;
    }
    Some(format!("node:{id}::source:{src}"))
}

fn claim_support_requirement(
    snap: &Snapshot,
    id: u32,
    req_override: Option<SupportRequirement>,
    aux_meta: Option<&BTreeMap<String, serde_json::Value>>,
) -> SupportRequirement {
    if let Some(r) = req_override {
        return r;
    }
    if let Some(m) = aux_meta {
        if let Some(mode) = m.get("support_requirement").and_then(|v| v.as_str()) {
            if mode.eq_ignore_ascii_case("all_of") {
                return SupportRequirement::AllOf;
            }
            if mode.eq_ignore_ascii_case("any_of") {
                return SupportRequirement::AnyOf;
            }
        }
    }
    let labels = node_labels_lower(snap, id);
    if labels.contains("support:all_of") || labels.contains("all-of-support") {
        SupportRequirement::AllOf
    } else {
        SupportRequirement::AnyOf
    }
}

fn withdrawal_targets(snap: &Snapshot) -> impl Iterator<Item = u32> + '_ {
    snap.graph
        .nodes
        .iter()
        .filter(|(src, _)| snap.records.get(src).is_some_and(|r| r.payload != "[REDACTED]"))
        .flat_map(|(_, ctx)| &ctx.edges)
        .filter(|e| EdgeKind::classify(&e.kind) == EdgeKind::Withdraws)
        .map(|e| e.target)
}

fn node_withdrawn_in_snapshot(snap: &Snapshot, id: u32) -> bool {
    let root = logical_assertion_root(&snap.graph, id);
    is_withdrawn_current(&snap.graph, id)
        || withdrawal_targets(snap).any(|target| target == id || target == root)
}

/// Analyze shared origins across a bounded set of claims at a pinned accepted revision (#252).
pub fn analyze_shared_origins(req: &SharedOriginRequest) -> Result<SharedOriginReport, String> {
    if req.claim_ids.is_empty() || req.claim_ids.len() > 64 {
        return Err("shared-origins requires 1..=64 claim_ids".into());
    }
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let aux_map = load_all_auxiliary(&commit).unwrap_or_default();
    Ok(analyze_shared_origins_in_snapshot(
        &snap,
        &commit,
        accepted_ancestry_verified,
        &aux_map,
        req,
    ))
}

/// Reusable snapshot-level implementation of `#252` shared-origin provenance analysis.
pub fn analyze_shared_origins_in_snapshot(
    snap: &Snapshot,
    commit: &str,
    accepted_ancestry_verified: bool,
    aux_map: &BTreeMap<u32, crate::engine::AuxiliaryRecord>,
    req: &SharedOriginRequest,
) -> SharedOriginReport {
    let max_depth = req.max_depth.clamp(1, 32);
    let max_visits = req.max_visits.clamp(1, 2048);
    let now = req.now_unix.unwrap_or(0);

    // Permission check (fail closed). Note: withdrawn nodes are checked separately so withdrawal
    // is never confused with a hidden permission barrier when visible to the caller, whereas
    // redacted or sensitivity/grant-denied records stay strictly invisible!
    let node_permitted_visible = |id: u32| -> bool {
        let Some(rec) = snap.records.get(&id) else {
            return false;
        };
        if rec.payload == "[REDACTED]" || is_quarantined_node(snap, id).is_some() {
            return false;
        }
        let bt = snap.graph.bitemporal.get(&id);
        if now > 0 && bt.and_then(|b| b.retention_until).is_some_and(|dl| now > dl) {
            return false;
        }
        if let Some(max_s) = req.max_sensitivity {
            if !rec
                .metadata
                .get(Field::Sensitivity)
                .is_some_and(|v| v.code() <= max_s)
            {
                return false;
            }
            if bt.is_some_and(|b| b.dimensions.sensitivity.is_some_and(|s| s > max_s)) {
                return false;
            }
        }
        if let Some(ref g) = req.grant {
            let boundary = node_access_boundary(snap, id);
            if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
                return false;
            }
        }
        true
    };

    // Map origin_id -> (optional visible node_id, withdrawn flag, claim_id -> first witness path).
    #[derive(Default)]
    struct OriginAccum {
        origin_node_id: Option<u32>,
        withdrawn: bool,
        claim_paths: BTreeMap<u32, OriginWitnessPath>,
    }
    let mut origin_groups: BTreeMap<String, OriginAccum> = BTreeMap::new();
    let mut claim_reports: Vec<ClaimSupportReport> = Vec::with_capacity(req.claim_ids.len());
    let mut unknown_ancestry_claim_ids: BTreeSet<u32> = BTreeSet::new();

    for &claim_id in &req.claim_ids {
        // Invisible or nonexistent claims are completely indistinguishable (`Unavailable`)!
        if req.omitted_node_ids.contains(&claim_id) || !node_permitted_visible(claim_id) {
            claim_reports.push(ClaimSupportReport {
                claim_id,
                requirement: req
                    .support_requirements
                    .get(&claim_id)
                    .copied()
                    .unwrap_or(SupportRequirement::AnyOf),
                coverage: SupportCoverage::Unavailable,
                state: ClaimSupportState::Unavailable,
                independent_origins: Vec::new(),
                withdrawn_origins: Vec::new(),
                branches: Vec::new(),
                collapsed_intermediate_nodes: Vec::new(),
                unknown_ancestry_count: 0,
                incomplete_reasons: Vec::new(),
                blocked_returning_through_summary: false,
                historically_falsified: false,
            });
            continue;
        }

        let claim_aux = aux_map.get(&claim_id).map(|a| &a.metadata);
        let requirement = claim_support_requirement(
            snap,
            claim_id,
            req.support_requirements.get(&claim_id).copied(),
            claim_aux,
        );

        // Gather direct support edges from `claim_id` (excluding incidental `informed_by` and `supersedes`!).
        let direct_edges: Vec<(u32, &'static str)> = snap
            .graph
            .nodes
            .get(&claim_id)
            .map(|ctx| {
                ctx.edges
                    .iter()
                    .filter_map(|e| {
                        is_support_edge(&e.kind)
                            .filter(|_| e.target != claim_id)
                            .map(|k| (e.target, k))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut branches: Vec<SupportBranch> = Vec::new();
        let mut independent_origins: BTreeSet<String> = BTreeSet::new();
        let mut withdrawn_origins: BTreeSet<String> = BTreeSet::new();
        let mut collapsed_intermediates: BTreeSet<u32> = BTreeSet::new();
        let mut incomplete_reasons: BTreeSet<String> = BTreeSet::new();
        let mut worst_coverage = SupportCoverage::Complete;
        let mut visits = 0usize;

        let mut note_coverage = |cov: SupportCoverage, reason: &str, reasons: &mut BTreeSet<String>| {
            if worst_coverage == SupportCoverage::Complete {
                worst_coverage = cov;
            }
            reasons.insert(reason.to_owned());
        };

        if direct_edges.is_empty() {
            // Claim itself is either a primary observation or an unlinked secondary/unknown-lineage claim.
            let is_secondary =
                node_is_secondary_or_derived_without_primary_proof(snap, claim_id, claim_aux);
            let explicit_derived_origins: Vec<String> = claim_aux
                .and_then(|m| m.get("derived_from_origins").and_then(|v| v.as_array()))
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            if !explicit_derived_origins.is_empty() {
                for (bi, orig) in explicit_derived_origins.iter().enumerate() {
                    let is_unknown = orig.eq_ignore_ascii_case("unknown") || orig.starts_with("unknown:");
                    if is_unknown {
                        note_coverage(
                            SupportCoverage::IncompleteUnknownLineage,
                            "unknown_origin_ancestry",
                            &mut incomplete_reasons,
                        );
                        branches.push(SupportBranch {
                            branch_id: format!("aux:{bi}"),
                            edge_kind: "derived_from".into(),
                            resolved_origins: Vec::new(),
                            has_withdrawn_origin: false,
                            is_indeterminate: true,
                            indeterminate_reasons: vec!["unknown_origin_ancestry".into()],
                        });
                    } else {
                        let w = node_withdrawn_in_snapshot(snap, claim_id);
                        if w {
                            withdrawn_origins.insert(orig.clone());
                        } else {
                            independent_origins.insert(orig.clone());
                        }
                        let acc = origin_groups.entry(orig.clone()).or_default();
                        acc.withdrawn |= w;
                        acc.claim_paths.entry(claim_id).or_insert(OriginWitnessPath {
                            claim_id,
                            origin_id: orig.clone(),
                            origin_node_id: Some(claim_id),
                            node_path: vec![claim_id],
                            edge_kinds: Vec::new(),
                        });
                        branches.push(SupportBranch {
                            branch_id: format!("aux:{bi}"),
                            edge_kind: "derived_from".into(),
                            resolved_origins: if w { Vec::new() } else { vec![orig.clone()] },
                            has_withdrawn_origin: w,
                            is_indeterminate: false,
                            indeterminate_reasons: Vec::new(),
                        });
                    }
                }
            } else if is_secondary {
                // Secondary/summary/synthesized claim with zero known primary lineage -> unknown ancestry!
                note_coverage(
                    SupportCoverage::IncompleteUnknownLineage,
                    "secondary_without_primary_lineage",
                    &mut incomplete_reasons,
                );
                branches.push(SupportBranch {
                    branch_id: format!("self:{claim_id}"),
                    edge_kind: "self".into(),
                    resolved_origins: Vec::new(),
                    has_withdrawn_origin: false,
                    is_indeterminate: true,
                    indeterminate_reasons: vec!["secondary_without_primary_lineage".into()],
                });
            } else if let Some(orig) = explicit_origin_identity(snap, claim_id, claim_aux) {
                let w = node_withdrawn_in_snapshot(snap, claim_id);
                if w {
                    withdrawn_origins.insert(orig.clone());
                } else {
                    independent_origins.insert(orig.clone());
                }
                let acc = origin_groups.entry(orig.clone()).or_default();
                if acc.origin_node_id.is_none() {
                    acc.origin_node_id = Some(claim_id);
                }
                acc.withdrawn |= w;
                acc.claim_paths.entry(claim_id).or_insert(OriginWitnessPath {
                    claim_id,
                    origin_id: orig.clone(),
                    origin_node_id: Some(claim_id),
                    node_path: vec![claim_id],
                    edge_kinds: Vec::new(),
                });
                branches.push(SupportBranch {
                    branch_id: format!("self:{claim_id}"),
                    edge_kind: "self".into(),
                    resolved_origins: if w { Vec::new() } else { vec![orig] },
                    has_withdrawn_origin: w,
                    is_indeterminate: false,
                    indeterminate_reasons: Vec::new(),
                });
            } else {
                note_coverage(
                    SupportCoverage::IncompleteUnknownLineage,
                    "unknown_origin_ancestry",
                    &mut incomplete_reasons,
                );
                branches.push(SupportBranch {
                    branch_id: format!("self:{claim_id}"),
                    edge_kind: "self".into(),
                    resolved_origins: Vec::new(),
                    has_withdrawn_origin: false,
                    is_indeterminate: true,
                    indeterminate_reasons: vec!["unknown_origin_ancestry".into()],
                });
            }
        } else {
            // Walk each direct support branch independently so conjunctive (`all_of`) semantics
            // remain exact even across diamond DAGs, cycles, omitted pages, and hidden intermediates!
            for (branch_idx, (first_target, first_kind)) in direct_edges.into_iter().enumerate() {
                let mut branch_origins: BTreeSet<String> = BTreeSet::new();
                let mut branch_withdrawn = false;
                let mut branch_indeterminate = false;
                let mut branch_indet_reasons: BTreeSet<String> = BTreeSet::new();

                // BFS queue entries: (node_id, node_path_from_claim, edge_kinds_from_claim)
                let mut queue: VecDeque<(u32, Vec<u32>, Vec<String>)> = VecDeque::new();
                if req.omitted_node_ids.contains(&first_target) {
                    branch_indeterminate = true;
                    branch_indet_reasons.insert("omitted_page_node".into());
                    note_coverage(
                        SupportCoverage::IncompleteOmittedPage,
                        "omitted_page_node",
                        &mut incomplete_reasons,
                    );
                } else if !node_permitted_visible(first_target) {
                    // Do NOT leak hidden node ID into branch_id or reasons!
                    branch_indeterminate = true;
                    branch_indet_reasons.insert("hidden_or_redacted_intermediate".into());
                    note_coverage(
                        SupportCoverage::IncompleteHiddenIntermediate,
                        "hidden_or_redacted_intermediate",
                        &mut incomplete_reasons,
                    );
                } else {
                    queue.push_back((
                        first_target,
                        vec![claim_id, first_target],
                        vec![first_kind.to_owned()],
                    ));
                }

                let mut seen_in_branch: BTreeSet<u32> = BTreeSet::from([claim_id]);

                while let Some((cur, path, kinds)) = queue.pop_front() {
                    if visits >= max_visits {
                        branch_indeterminate = true;
                        branch_indet_reasons.insert("visit_limit_reached".into());
                        note_coverage(
                            SupportCoverage::IncompleteVisitLimit,
                            "visit_limit_reached",
                            &mut incomplete_reasons,
                        );
                        break;
                    }
                    visits += 1;

                    let cur_aux = aux_map.get(&cur).map(|a| &a.metadata);
                    let cur_withdrawn = node_withdrawn_in_snapshot(snap, cur);
                    let next_support_edges: Vec<(u32, &'static str)> = snap
                        .graph
                        .nodes
                        .get(&cur)
                        .map(|ctx| {
                            ctx.edges
                                .iter()
                                .filter_map(|e| {
                                    is_support_edge(&e.kind)
                                        .filter(|_| e.target != cur)
                                        .map(|k| (e.target, k))
                                })
                                .collect()
                        })
                        .unwrap_or_default();

                    if next_support_edges.is_empty() {
                        // Leaf node in the support graph.
                        let is_secondary = node_is_secondary_or_derived_without_primary_proof(
                            snap, cur, cur_aux,
                        );
                        let explicit_derived: Vec<String> = cur_aux
                            .and_then(|m| m.get("derived_from_origins").and_then(|v| v.as_array()))
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| {
                                        v.as_str()
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            .map(str::to_owned)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();

                        if !explicit_derived.is_empty() {
                            for orig in explicit_derived {
                                if orig.eq_ignore_ascii_case("unknown")
                                    || orig.starts_with("unknown:")
                                {
                                    branch_indeterminate = true;
                                    branch_indet_reasons.insert("unknown_origin_ancestry".into());
                                    note_coverage(
                                        SupportCoverage::IncompleteUnknownLineage,
                                        "unknown_origin_ancestry",
                                        &mut incomplete_reasons,
                                    );
                                } else {
                                    if cur_withdrawn {
                                        branch_withdrawn = true;
                                        withdrawn_origins.insert(orig.clone());
                                    } else {
                                        branch_origins.insert(orig.clone());
                                        independent_origins.insert(orig.clone());
                                    }
                                    let acc = origin_groups.entry(orig.clone()).or_default();
                                    acc.withdrawn |= cur_withdrawn;
                                    acc.claim_paths.entry(claim_id).or_insert(OriginWitnessPath {
                                        claim_id,
                                        origin_id: orig,
                                        origin_node_id: Some(cur),
                                        node_path: path.clone(),
                                        edge_kinds: kinds.clone(),
                                    });
                                }
                            }
                        } else if is_secondary {
                            branch_indeterminate = true;
                            branch_indet_reasons.insert("secondary_without_primary_lineage".into());
                            note_coverage(
                                SupportCoverage::IncompleteUnknownLineage,
                                "secondary_without_primary_lineage",
                                &mut incomplete_reasons,
                            );
                        } else if let Some(orig) = explicit_origin_identity(snap, cur, cur_aux) {
                            if cur_withdrawn {
                                branch_withdrawn = true;
                                withdrawn_origins.insert(orig.clone());
                            } else {
                                branch_origins.insert(orig.clone());
                                independent_origins.insert(orig.clone());
                            }
                            let acc = origin_groups.entry(orig.clone()).or_default();
                            if acc.origin_node_id.is_none() {
                                acc.origin_node_id = Some(cur);
                            }
                            acc.withdrawn |= cur_withdrawn;
                            acc.claim_paths.entry(claim_id).or_insert(OriginWitnessPath {
                                claim_id,
                                origin_id: orig,
                                origin_node_id: Some(cur),
                                node_path: path.clone(),
                                edge_kinds: kinds.clone(),
                            });
                        } else {
                            branch_indeterminate = true;
                            branch_indet_reasons.insert("unknown_origin_ancestry".into());
                            note_coverage(
                                SupportCoverage::IncompleteUnknownLineage,
                                "unknown_origin_ancestry",
                                &mut incomplete_reasons,
                            );
                        }
                    } else {
                        // Intermediate node (echo, quotation, summary, intermediate conclusion).
                        collapsed_intermediates.insert(cur);
                        if cur_withdrawn {
                            // If an intermediate node itself was withdrawn, mark branch withdrawn
                            // (cannot bypass a withdrawn intermediate silently).
                            branch_withdrawn = true;
                            if let Some(orig) = explicit_origin_identity(snap, cur, cur_aux) {
                                withdrawn_origins.insert(orig);
                            }
                        }
                        if kinds.len() >= max_depth {
                            branch_indeterminate = true;
                            branch_indet_reasons.insert("depth_limit_reached".into());
                            note_coverage(
                                SupportCoverage::IncompleteDepthLimit,
                                "depth_limit_reached",
                                &mut incomplete_reasons,
                            );
                            continue;
                        }
                        for (nxt, nxt_kind) in next_support_edges {
                            if path.contains(&nxt) {
                                branch_indeterminate = true;
                                branch_indet_reasons.insert("citation_cycle_detected".into());
                                note_coverage(
                                    SupportCoverage::IncompleteCycle,
                                    "citation_cycle_detected",
                                    &mut incomplete_reasons,
                                );
                                continue;
                            }
                            if req.omitted_node_ids.contains(&nxt) {
                                branch_indeterminate = true;
                                branch_indet_reasons.insert("omitted_page_node".into());
                                note_coverage(
                                    SupportCoverage::IncompleteOmittedPage,
                                    "omitted_page_node",
                                    &mut incomplete_reasons,
                                );
                                continue;
                            }
                            if !node_permitted_visible(nxt) {
                                branch_indeterminate = true;
                                branch_indet_reasons.insert("hidden_or_redacted_intermediate".into());
                                note_coverage(
                                    SupportCoverage::IncompleteHiddenIntermediate,
                                    "hidden_or_redacted_intermediate",
                                    &mut incomplete_reasons,
                                );
                                continue;
                            }
                            if seen_in_branch.insert(nxt) {
                                let mut next_path = path.clone();
                                next_path.push(nxt);
                                let mut next_kinds = kinds.clone();
                                next_kinds.push(nxt_kind.to_owned());
                                queue.push_back((nxt, next_path, next_kinds));
                            }
                        }
                    }
                }

                // Use opaque branch index so hidden first_target IDs never leak!
                branches.push(SupportBranch {
                    branch_id: format!("branch:{branch_idx}"),
                    edge_kind: first_kind.to_owned(),
                    resolved_origins: branch_origins.into_iter().collect(),
                    has_withdrawn_origin: branch_withdrawn,
                    is_indeterminate: branch_indeterminate,
                    indeterminate_reasons: branch_indet_reasons.into_iter().collect(),
                });
            }
        }

        let unknown_ancestry_count = branches.iter().filter(|b| b.is_indeterminate).count();
        if unknown_ancestry_count > 0 || !worst_coverage.is_complete() {
            unknown_ancestry_claim_ids.insert(claim_id);
        }

        // Compute current support state preserving exact AllOf vs AnyOf and Indeterminate distinction!
        let state = evaluate_branches_state(requirement, &branches, &BTreeSet::new());
        let blocked_returning_through_summary =
            state == ClaimSupportState::UnsupportedForCurrentUse && !withdrawn_origins.is_empty();

        claim_reports.push(ClaimSupportReport {
            claim_id,
            requirement,
            coverage: worst_coverage,
            state,
            independent_origins: independent_origins.into_iter().collect(),
            withdrawn_origins: withdrawn_origins.into_iter().collect(),
            branches,
            collapsed_intermediate_nodes: collapsed_intermediates.into_iter().collect(),
            unknown_ancestry_count,
            incomplete_reasons: incomplete_reasons.into_iter().collect(),
            blocked_returning_through_summary,
            historically_falsified: false,
        });
    }

    let shared_origins: Vec<SharedOriginGroup> = origin_groups
        .into_iter()
        .map(|(origin_id, acc)| {
            let claim_ids: Vec<u32> = acc.claim_paths.keys().copied().collect();
            let witness_paths: Vec<OriginWitnessPath> = acc.claim_paths.into_values().collect();
            SharedOriginGroup {
                origin_id,
                origin_node_id: acc.origin_node_id,
                claim_ids,
                witness_paths,
                currently_withdrawn: acc.withdrawn,
            }
        })
        .collect();

    let mut report = SharedOriginReport {
        schema_version: SHARED_ORIGINS_SCHEMA.into(),
        revision: commit.to_owned(),
        accepted_ancestry_verified,
        graph_mutated: false,
        max_depth,
        max_visits,
        shared_origins,
        claims: claim_reports,
        unknown_ancestry_claim_ids: unknown_ancestry_claim_ids.into_iter().collect(),
        counterfactual: None,
        portfolio_evaluations: Vec::new(),
        similarity_alone_proves_independence: false,
    };

    // Resolve excluded origin set in memory without mutating any graph.
    let mut excluded: BTreeSet<String> = req.exclude_origins.iter().cloned().collect();
    for &nid in &req.exclude_node_ids {
        // Map visible origin_node_id -> origin_id without disclosing hidden nodes.
        for grp in &report.shared_origins {
            if grp.origin_node_id == Some(nid) {
                excluded.insert(grp.origin_id.clone());
            }
        }
        if node_permitted_visible(nid) {
            let aux_m = aux_map.get(&nid).map(|a| &a.metadata);
            if let Some(oid) = explicit_origin_identity(snap, nid, aux_m) {
                excluded.insert(oid);
            }
        }
    }

    // Optional in-memory counterfactual simulation without mutating any graph!
    if !req.exclude_origins.is_empty() || !req.exclude_node_ids.is_empty() {
        report.counterfactual = Some(simulate_origin_exclusion(&report, &excluded));
    }
    // Optional correlated OR-of-AND proof portfolio evaluation (#360, #355).
    if !req.portfolios.is_empty() {
        report.portfolio_evaluations =
            simulate_correlated_portfolio_exclusion(&report, &req.portfolios, &excluded);
    }

    report
}

fn evaluate_branches_state(
    requirement: SupportRequirement,
    branches: &[SupportBranch],
    excluded_origins: &BTreeSet<String>,
) -> ClaimSupportState {
    if branches.is_empty() {
        return ClaimSupportState::UnsupportedForCurrentUse;
    }
    match requirement {
        SupportRequirement::AnyOf => {
            let any_supported = branches.iter().any(|b| {
                !b.has_withdrawn_origin
                    && b.resolved_origins
                        .iter()
                        .any(|o| !excluded_origins.contains(o))
            });
            if any_supported {
                ClaimSupportState::Supported
            } else if branches.iter().any(|b| b.is_indeterminate) {
                ClaimSupportState::Indeterminate
            } else {
                ClaimSupportState::UnsupportedForCurrentUse
            }
        }
        SupportRequirement::AllOf => {
            let mut any_indeterminate = false;
            for b in branches {
                let branch_ok = !b.has_withdrawn_origin
                    && b.resolved_origins
                        .iter()
                        .any(|o| !excluded_origins.contains(o));
                if !branch_ok {
                    if b.is_indeterminate {
                        any_indeterminate = true;
                    } else {
                        // A known required branch has ZERO surviving origins -> exact known lack of support!
                        return ClaimSupportState::UnsupportedForCurrentUse;
                    }
                }
            }
            if any_indeterminate {
                ClaimSupportState::Indeterminate
            } else {
                ClaimSupportState::Supported
            }
        }
    }
}

/// Pure consumer-side counterfactual origin exclusion over an already-returned bounded
/// `SharedOriginReport` — performs ZERO store reads and ZERO graph writes (#252).
pub fn simulate_origin_exclusion(
    report: &SharedOriginReport,
    excluded_origins: &BTreeSet<String>,
) -> CounterfactualSupportReport {
    let mut claims_still_supported = Vec::new();
    let mut claims_support_lost = Vec::new();
    let mut claims_indeterminate = Vec::new();
    let mut dispositions = Vec::with_capacity(report.claims.len());

    for claim in &report.claims {
        if claim.state == ClaimSupportState::Unavailable {
            dispositions.push(CounterfactualClaimDisposition {
                claim_id: claim.claim_id,
                requirement: claim.requirement,
                status: ClaimSupportState::Unavailable,
                surviving_alternatives: Vec::new(),
                lost_origins: Vec::new(),
                indeterminate_reasons: Vec::new(),
                historically_falsified: false,
                permits_repeating_excluded_material: false,
            });
            continue;
        }
        let surviving: Vec<String> = claim
            .independent_origins
            .iter()
            .filter(|o| !excluded_origins.contains(*o))
            .cloned()
            .collect();
        let lost: Vec<String> = claim
            .independent_origins
            .iter()
            .filter(|o| excluded_origins.contains(*o))
            .cloned()
            .collect();
        let status = evaluate_branches_state(claim.requirement, &claim.branches, excluded_origins);
        match status {
            ClaimSupportState::Supported => claims_still_supported.push(claim.claim_id),
            ClaimSupportState::UnsupportedForCurrentUse => claims_support_lost.push(claim.claim_id),
            ClaimSupportState::Indeterminate => claims_indeterminate.push(claim.claim_id),
            ClaimSupportState::Unavailable => {}
        }
        dispositions.push(CounterfactualClaimDisposition {
            claim_id: claim.claim_id,
            requirement: claim.requirement,
            status,
            surviving_alternatives: surviving,
            lost_origins: lost,
            indeterminate_reasons: claim.incomplete_reasons.clone(),
            historically_falsified: false,
            permits_repeating_excluded_material: false,
        });
    }

    CounterfactualSupportReport {
        excluded_origins: excluded_origins.iter().cloned().collect(),
        graph_mutated: false,
        claims_still_supported,
        claims_support_lost,
        claims_indeterminate,
        dispositions,
    }
}

/// Pure consumer-side evaluation of correlated OR-of-AND proof portfolios under counterfactual
/// origin exclusion — performs ZERO store reads, ZERO graph writes, and NEVER marginalizes
/// distinct clauses into independent role sets (#360, #355).
pub fn simulate_correlated_portfolio_exclusion(
    report: &SharedOriginReport,
    portfolios: &[CorrelatedOriginPortfolio],
    excluded_origins: &BTreeSet<String>,
) -> Vec<CorrelatedPortfolioEvaluation> {
    let mut removed_origins: BTreeSet<String> = excluded_origins.clone();
    for grp in &report.shared_origins {
        if grp.currently_withdrawn {
            removed_origins.insert(grp.origin_id.clone());
        }
    }

    // Resolve each analyzed claim's effective support state under `excluded_origins`.
    let mut claim_states: BTreeMap<u32, ClaimSupportState> = BTreeMap::new();
    for claim in &report.claims {
        let st = if claim.state == ClaimSupportState::Unavailable {
            ClaimSupportState::Unavailable
        } else if excluded_origins.is_empty() {
            claim.state
        } else {
            evaluate_branches_state(claim.requirement, &claim.branches, excluded_origins)
        };
        claim_states.insert(claim.claim_id, st);
    }

    let mut out = Vec::with_capacity(portfolios.len());
    for pf in portfolios {
        let mut surviving_clause_ids = Vec::new();
        let mut lost_clause_ids = Vec::new();
        let mut indeterminate_clause_ids = Vec::new();

        for clause in &pf.clauses {
            if clause.required_origins.is_empty() && clause.required_claim_ids.is_empty() {
                lost_clause_ids.push(clause.clause_id.clone());
                continue;
            }
            let any_origin_removed = clause
                .required_origins
                .iter()
                .any(|o| removed_origins.contains(o));
            if any_origin_removed {
                lost_clause_ids.push(clause.clause_id.clone());
                continue;
            }
            let mut any_claim_lost = false;
            let mut any_claim_indeterminate = false;
            for &cid in &clause.required_claim_ids {
                match claim_states.get(&cid).copied() {
                    Some(ClaimSupportState::Supported) => {}
                    Some(ClaimSupportState::Indeterminate) => any_claim_indeterminate = true,
                    Some(ClaimSupportState::UnsupportedForCurrentUse)
                    | Some(ClaimSupportState::Unavailable)
                    | None => any_claim_lost = true,
                }
            }
            if any_claim_lost {
                lost_clause_ids.push(clause.clause_id.clone());
            } else if any_claim_indeterminate {
                indeterminate_clause_ids.push(clause.clause_id.clone());
            } else {
                surviving_clause_ids.push(clause.clause_id.clone());
            }
        }

        let (supported, state) = if !surviving_clause_ids.is_empty() {
            (true, ClaimSupportState::Supported)
        } else if !indeterminate_clause_ids.is_empty() {
            (false, ClaimSupportState::Indeterminate)
        } else {
            (false, ClaimSupportState::UnsupportedForCurrentUse)
        };

        // Detect whether a naive role-marginalized union over clause slots would have falsely
        // reported support even though zero declared clauses survive intact.
        let marginal_would_false_support = if !supported && !pf.clauses.is_empty() {
            let origin_arity = pf.clauses[0].required_origins.len();
            let uniform_origin_marginal = origin_arity >= 2
                && pf
                    .clauses
                    .iter()
                    .all(|c| c.required_origins.len() == origin_arity)
                && (0..origin_arity).all(|slot| {
                    pf.clauses
                        .iter()
                        .any(|c| !removed_origins.contains(&c.required_origins[slot]))
                });
            let claim_arity = pf.clauses[0].required_claim_ids.len();
            let uniform_claim_marginal = claim_arity >= 2
                && pf
                    .clauses
                    .iter()
                    .all(|c| c.required_claim_ids.len() == claim_arity)
                && (0..claim_arity).all(|slot| {
                    pf.clauses.iter().any(|c| {
                        claim_states.get(&c.required_claim_ids[slot])
                            == Some(&ClaimSupportState::Supported)
                    })
                });
            uniform_origin_marginal || uniform_claim_marginal
        } else {
            false
        };

        out.push(CorrelatedPortfolioEvaluation {
            portfolio_id: pf.portfolio_id.clone(),
            supported,
            state,
            surviving_clause_ids,
            lost_clause_ids,
            indeterminate_clause_ids,
            marginal_would_false_support,
        });
    }
    out
}

/// Detect all derived/summary/conclusion nodes in `snap` that lost their last sufficient
/// supporting basis because an upstream dependency/derivation origin was withdrawn or redacted
/// (across 1, 2, or N hops!).
///
/// Nodes that STILL retain at least one surviving non-withdrawn independent origin (under `any_of`)
/// are NOT returned here. Incidental `informed_by` citations and `supersedes` links never propagate!
pub fn detect_derived_nodes_losing_basis(
    snap: &Snapshot,
    extra_withdrawn_ids: &BTreeSet<u32>,
) -> BTreeSet<u32> {
    let mut losing = BTreeSet::new();
    // Index the explicit edges once for the whole snapshot, including
    // logical assertion roots. The traversal may visit a shared source often.
    let targets: BTreeSet<_> = withdrawal_targets(snap).collect();
    let is_removed = |id: u32| -> bool {
        extra_withdrawn_ids.contains(&id)
            || is_withdrawn_current(&snap.graph, id)
            || (!targets.is_empty()
                && (targets.contains(&id)
                    || targets.contains(&logical_assertion_root(&snap.graph, id))))
            || snap
                .records
                .get(&id)
                .is_some_and(|r| r.payload == "[REDACTED]")
    };

    for (&id, rec) in &snap.records {
        if is_removed(id) {
            continue;
        }
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            continue;
        };
        let direct_support: Vec<u32> = ctx
            .edges
            .iter()
            .filter_map(|e| is_support_edge(&e.kind).filter(|_| e.target != id).map(|_| e.target))
            .collect();
        if direct_support.is_empty() {
            continue;
        }
        let labels = node_labels_lower(snap, id);
        let is_derived = labels.contains("summary")
            || labels.contains("session-summary")
            || labels.contains("conclusion")
            || matches!(
                rec.metadata.get(Field::DerivationKind),
                Some(crate::Value::DerivationKind(
                    DerivationKind::Inferred | DerivationKind::Synthesized | DerivationKind::Extracted
                ))
            )
            || ctx.edges.iter().any(|e| {
                matches!(
                    EdgeKind::classify(&e.kind),
                    EdgeKind::DerivedFrom | EdgeKind::DependsOn
                )
            });
        if !is_derived {
            continue;
        }
        let req_mode = claim_support_requirement(snap, id, None, None);

        // Evaluate each direct support branch via bounded BFS.
        let mut saw_any_removed = false;
        let mut surviving_branches = 0usize;
        let mut dead_branches = 0usize;
        for &target in &direct_support {
            let mut q = VecDeque::from([(target, 1usize)]);
            let mut visited = BTreeSet::from([id]);
            let mut branch_has_live_origin = false;
            let mut branch_saw_removed = false;

            while let Some((cur, depth)) = q.pop_front() {
                if is_removed(cur) {
                    branch_saw_removed = true;
                    continue;
                }
                if !visited.insert(cur) || depth > 12 {
                    continue;
                }
                let nexts: Vec<u32> = snap
                    .graph
                    .nodes
                    .get(&cur)
                    .map(|c| {
                        c.edges
                            .iter()
                            .filter_map(|e| {
                                is_support_edge(&e.kind)
                                    .filter(|_| e.target != cur)
                                    .map(|_| e.target)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if nexts.is_empty() {
                    // Reached a live non-withdrawn primary leaf!
                    branch_has_live_origin = true;
                } else {
                    for nxt in nexts {
                        q.push_back((nxt, depth + 1));
                    }
                }
            }
            if branch_saw_removed {
                saw_any_removed = true;
            }
            if branch_has_live_origin {
                surviving_branches += 1;
            } else if branch_saw_removed {
                dead_branches += 1;
            }
        }

        if saw_any_removed {
            let lost = match req_mode {
                SupportRequirement::AnyOf => surviving_branches == 0 && dead_branches > 0,
                SupportRequirement::AllOf => dead_branches > 0,
            };
            if lost {
                losing.insert(id);
            }
        }
    }

    losing
}
