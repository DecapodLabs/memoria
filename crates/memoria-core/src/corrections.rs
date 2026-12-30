//! Read-only, host-mediated correction paths for exact Git citations and
//! bidirectional decision-reversal rationale chains (#251).
//!
//! Links report authored observations. They do not settle a dispute, adopt a
//! proposal, grant execution authority, or certify that an empty result proves
//! current applicability.
#![forbid(unsafe_code)]

use crate::{
    bitemporal::{
        is_withdrawn_current, logical_assertion_root, ApplicabilityScope, GuidanceStatus,
    },
    codec::sha256_hex,
    edges::EdgeKind,
    epistemic::{
        is_quarantined_node, node_access_boundary, node_labels_lower, node_source_str,
        node_timestamp_i64, verify_accepted_ancestry, KernelResolutionReceipt,
    },
    librarian::{HostAuthorityProvider, LibrarianAction, LibrarianGrant},
    provenance::load_all_auxiliary,
    retrieval::record_digest,
    store::{current_repo_root, revision, Attention, Snapshot},
    DerivationKind, Field, NodeKind,
};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

const MAIN: &str = "refs/heads/main";
const UNAVAILABLE: &str = "citation snapshot unavailable";
const DENIED: &str = "current citation authority unavailable";

pub const CITATION_CORRECTIONS_SCHEMA: &str = "memoria.citation-corrections.v1";
pub const DECISION_CHAIN_SCHEMA: &str = "memoria.decision-chain.v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Citation {
    pub node_id: u32,
    pub revision: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionRequest {
    pub as_of: String,
    pub citations: Vec<Citation>,
    pub max_depth: u8,
    pub max_links: usize,
    pub page_size: usize,
    #[serde(default)]
    pub cursor: Option<CorrectionCursor>,
}

/// Scoped (non-host-file) request for CLI/MCP read-only batch citation corrections (#251).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCorrectionRequest {
    pub as_of: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    pub citations: Vec<Citation>,
    #[serde(default = "default_max_depth")]
    pub max_depth: u8,
    #[serde(default = "default_max_links")]
    pub max_links: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
    #[serde(default)]
    pub cursor: Option<CorrectionCursor>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

fn default_max_depth() -> u8 {
    8
}
fn default_max_links() -> usize {
    64
}
fn default_page_size() -> usize {
    64
}

/// Continuations page over input positions, never over unfiltered graph rows.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CorrectionCursor {
    binding: String,
    offset: usize,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Replacement,
    Invalidation,
    /// Explicit contradiction. This read never adjudicates either endpoint.
    Disagreement,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CorrectionLink {
    pub from: u32,
    pub to: u32,
    pub kind: LinkKind,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Unavailable,
    /// Exhausted the visible authored links only. Absence cannot certify currency.
    Visible,
    DepthLimit,
    LinkLimit,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorrectionPath {
    pub input_index: usize,
    pub coverage: Coverage,
    pub links: Vec<CorrectionLink>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorrectionBatch {
    pub schema_version: String,
    pub as_of: String,
    pub max_depth: u8,
    pub max_links: usize,
    pub results: Vec<CorrectionPath>,
    pub next: Option<CorrectionCursor>,
}

fn full_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl CorrectionRequest {
    fn page(&self) -> Result<(std::ops::Range<usize>, Option<CorrectionCursor>), String> {
        if !full_oid(&self.as_of)
            || !(1..=64).contains(&self.citations.len())
            || !(1..=64).contains(&self.page_size)
            || !(1..=16).contains(&self.max_depth)
            || !(1..=128).contains(&self.max_links)
            || self
                .citations
                .iter()
                .any(|c| !full_oid(&c.revision) || c.node_id == 0)
        {
            return Err("invalid citation bounds or exact revision".into());
        }
        let binding = sha256_hex(
            &serde_json::to_vec(&(
                &self.as_of,
                &self.citations,
                self.max_depth,
                self.max_links,
                self.page_size,
            ))
            .map_err(|_| "invalid citation input")?,
        );
        let offset = match &self.cursor {
            None => 0,
            Some(c) if c.binding == binding && c.offset < self.citations.len() => c.offset,
            Some(_) => return Err("citation cursor does not match request".into()),
        };
        let end = (offset + self.page_size).min(self.citations.len());
        let next = (end < self.citations.len()).then_some(CorrectionCursor {
            binding,
            offset: end,
        });
        Ok((offset..end, next))
    }
}

struct Reader {
    grant: LibrarianGrant,
    now: i64,
    valid_through: Cell<i64>,
}

impl Reader {
    fn permits(&self, snap: &Snapshot, id: u32) -> bool {
        let root = logical_assertion_root(&snap.graph, id);
        self.permits_item(snap, id) && (id == root || self.permits_item(snap, root))
    }

    fn permits_item(&self, snap: &Snapshot, id: u32) -> bool {
        let Some(record) = snap.records.get(&id) else {
            return false;
        };
        let temporal = snap.graph.bitemporal.get(&id);
        let deadline = temporal.and_then(|r| r.retention_until).unwrap_or(i64::MAX);
        if record.payload == "[REDACTED]"
            || record.metadata.get(Field::Sensitivity).is_none()
            || self.now > deadline
            || temporal.is_some_and(|r| {
                matches!(r.status, GuidanceStatus::Withdrawn { .. })
                    || r.dimensions
                        .sensitivity
                        .is_some_and(|s| s > self.grant.max_sensitivity)
            })
        {
            return false;
        }
        let boundary = node_access_boundary(snap, id);
        let projects = self.grant.effective_project_scope();
        // Never let a missing or second project label widen a restricted grant.
        let allowed = projects.permits(boundary.project.as_deref(), true, true)
            && node_labels_lower(snap, id)
                .iter()
                .filter_map(|l| l.strip_prefix("project:"))
                .all(|p| projects.permits(Some(p), true, false))
            && self
                .grant
                .permits_source(&boundary, self.now, LibrarianAction::Disclose)
            && is_quarantined_node(snap, id).is_none();
        if allowed {
            self.valid_through
                .set(self.valid_through.get().min(deadline));
        }
        allowed
    }
}

fn scoped_permits_item(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
) -> bool {
    let Some(record) = snap.records.get(&id) else {
        return false;
    };
    if record.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, id) {
        return false;
    }
    if is_quarantined_node(snap, id).is_some() {
        return false;
    }
    let temporal = snap.graph.bitemporal.get(&id);
    if now > 0
        && temporal
            .and_then(|r| r.retention_until)
            .is_some_and(|dl| now > dl)
    {
        return false;
    }
    if let Some(max_s) = max_sensitivity {
        let Some(sens) = record.metadata.get(Field::Sensitivity).map(|v| v.code()) else {
            return false;
        };
        if sens > max_s {
            return false;
        }
        if temporal.is_some_and(|r| r.dimensions.sensitivity.is_some_and(|s| s > max_s)) {
            return false;
        }
    }
    if let Some(g) = grant {
        let boundary = node_access_boundary(snap, id);
        let projects = g.effective_project_scope();
        if !projects.permits(boundary.project.as_deref(), true, true)
            || !node_labels_lower(snap, id)
                .iter()
                .filter_map(|l| l.strip_prefix("project:"))
                .all(|p| projects.permits(Some(p), true, false))
            || !g.permits_source(&boundary, now, LibrarianAction::Disclose)
        {
            return false;
        }
    }
    true
}

fn scoped_permits(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
) -> bool {
    let root = logical_assertion_root(&snap.graph, id);
    scoped_permits_item(snap, id, max_sensitivity, grant, now)
        && (id == root || scoped_permits_item(snap, root, max_sensitivity, grant, now))
}

// Node IDs can be reused or edited in place. Only carry the same authored
// assertion across revisions. Graph edges and audience labels can evolve.
fn same_item(a: &Snapshot, b: &Snapshot, id: u32) -> bool {
    let (Some(x), Some(y)) = (a.records.get(&id), b.records.get(&id)) else {
        return false;
    };
    x.payload == y.payload
        && a.graph.sources.get(&x.source) == b.graph.sources.get(&y.source)
        && a.graph.times.get(&x.time) == b.graph.times.get(&y.time)
        && a.graph.nodes[&id].provenance == b.graph.nodes[&id].provenance
        && a.graph.attachments.get(&id) == b.graph.attachments.get(&id)
}

type Index = BTreeMap<u32, BTreeSet<CorrectionLink>>;

fn index_links_with<F>(pinned: &Snapshot, live: &Snapshot, mut permits_fn: F) -> Index
where
    F: FnMut(&Snapshot, u32) -> bool,
{
    let mut visible = BTreeMap::new();
    let mut allowed = |id| {
        *visible.entry(id).or_insert_with(|| {
            permits_fn(pinned, id)
                && (std::ptr::eq(pinned, live)
                    || (same_item(pinned, live, id) && permits_fn(live, id)))
        })
    };
    let mut links = Index::new();
    let mut add = |from, to, kind| {
        links
            .entry(from)
            .or_default()
            .insert(CorrectionLink { from, to, kind });
    };
    for (&id, context) in &pinned.graph.nodes {
        if let Some(GuidanceStatus::Superseded { by, .. }) =
            pinned.graph.bitemporal.get(&id).map(|r| &r.status)
        {
            if allowed(id) && allowed(*by) {
                add(id, *by, LinkKind::Replacement);
            }
        }
        for edge in &context.edges {
            let kind = match EdgeKind::classify(&edge.kind) {
                EdgeKind::Supersedes => LinkKind::Replacement,
                EdgeKind::Withdraws => LinkKind::Invalidation,
                EdgeKind::Contradicts => LinkKind::Disagreement,
                _ => continue,
            };
            if allowed(id) && allowed(edge.target) {
                add(edge.target, id, kind);
                if kind == LinkKind::Disagreement {
                    add(id, edge.target, kind);
                }
            }
        }
    }
    links
}

fn walk(index: &Index, id: u32, max_depth: u8, max_links: usize) -> (Coverage, Vec<CorrectionLink>) {
    let mut queue = VecDeque::from([(id, 0u8)]);
    let mut seen = BTreeSet::from([id]);
    let mut links = Vec::new();
    while let Some((from, depth)) = queue.pop_front() {
        let Some(outgoing) = index.get(&from) else {
            continue;
        };
        if depth >= max_depth {
            return (Coverage::DepthLimit, links);
        }
        for link in outgoing {
            if links.len() == max_links {
                return (Coverage::LinkLimit, links);
            }
            links.push(link.clone());
            if link.kind == LinkKind::Replacement && seen.insert(link.to) {
                queue.push_back((link.to, depth + 1));
            }
        }
    }
    (Coverage::Visible, links)
}

pub(crate) fn resolve(
    req: &CorrectionRequest,
    authority: &dyn HostAuthorityProvider,
) -> Result<CorrectionBatch, String> {
    let (page, next) = req.page()?;
    let (initial, now) = authority.resolve_live_authority().map_err(|_| DENIED)?;
    let grant = match &initial.delegated_for {
        Some(other) => initial.grant.intersect_with_requesting_caller(other),
        None => initial.grant.clone(),
    };
    let root = current_repo_root()?.canonicalize().map_err(|_| DENIED)?;
    if initial.revoked
        || now >= grant.expires_at
        || !grant
            .effective_store_scope()
            .permits(root.to_str(), false, false)
        || ![
            LibrarianAction::Search,
            LibrarianAction::Disclose,
            LibrarianAction::Cite,
        ]
        .iter()
        .all(|action| grant.allowed_actions.contains(action))
    {
        return Err(DENIED.into());
    }
    let reader = Reader {
        grant,
        now,
        valid_through: Cell::new(i64::MAX),
    };
    let tip = revision(MAIN).map_err(|_| UNAVAILABLE)?;
    let (commit, _) = verify_accepted_ancestry(&req.as_of, Some(&tip)).map_err(|_| UNAVAILABLE)?;
    if commit != req.as_of {
        return Err(UNAVAILABLE.into());
    }
    let pinned = Snapshot::load(&commit).map_err(|_| UNAVAILABLE)?;
    let current = (tip != commit)
        .then(|| Snapshot::load(&tip))
        .transpose()
        .map_err(|_| UNAVAILABLE)?;
    let live = current.as_ref().unwrap_or(&pinned);
    let index = index_links_with(&pinned, live, |s, id| reader.permits(s, id));

    // Group by historical revision. Keep at most one additional snapshot alive.
    let mut groups = BTreeMap::<&str, BTreeSet<u32>>::new();
    for citation in &req.citations[page.clone()] {
        groups
            .entry(&citation.revision)
            .or_default()
            .insert(citation.node_id);
    }
    let mut available = BTreeSet::new();
    let mut walks = BTreeMap::new();
    for (rev, ids) in groups {
        let prior = if rev == commit {
            None
        } else {
            let Ok((exact, _)) = verify_accepted_ancestry(rev, Some(&commit)) else {
                continue;
            };
            if exact != rev {
                continue;
            }
            let Ok(snapshot) = Snapshot::load(rev) else {
                continue;
            };
            Some(snapshot)
        };
        for id in ids {
            if reader.permits(&pinned, id)
                && (current.is_none() || (same_item(&pinned, live, id) && reader.permits(live, id)))
                && prior
                    .as_ref()
                    .is_none_or(|s| same_item(s, &pinned, id) && reader.permits(s, id))
            {
                available.insert((rev, id));
                walks
                    .entry(id)
                    .or_insert_with(|| walk(&index, id, req.max_depth, req.max_links));
            }
        }
    }
    let results = page
        .map(|input_index| {
            let c = &req.citations[input_index];
            let (coverage, links) = if available.contains(&(c.revision.as_str(), c.node_id)) {
                walks[&c.node_id].clone()
            } else {
                (Coverage::Unavailable, Vec::new())
            };
            CorrectionPath {
                input_index,
                coverage,
                links,
            }
        })
        .collect();

    // A new redaction or revoked grant racing the read invalidates the entire projection.
    let (delivery, at) = authority.resolve_live_authority().map_err(|_| DENIED)?;
    if delivery != initial
        || at < now
        || at >= reader.grant.expires_at
        || at > reader.valid_through.get()
        || revision(MAIN).as_deref() != Ok(tip.as_str())
    {
        return Err(DENIED.into());
    }
    Ok(CorrectionBatch {
        schema_version: CITATION_CORRECTIONS_SCHEMA.into(),
        as_of: commit,
        max_depth: req.max_depth,
        max_links: req.max_links,
        results,
        next,
    })
}

/// Scoped read-only batch citation corrections for CLI / MCP / embedded callers without a
/// `HostAuthorityProvider` file, honoring sensitivity ceilings, grants, and accepted-tip ancestry (#251).
pub fn resolve_scoped_citation_corrections(
    req: &ScopedCorrectionRequest,
) -> Result<CorrectionBatch, String> {
    let tip = match req.accepted_tip.as_deref() {
        Some(t) => revision(t).map_err(|_| UNAVAILABLE)?,
        None => revision(MAIN).or_else(|_| revision("HEAD")).map_err(|_| UNAVAILABLE)?,
    };
    let as_of_resolved = revision(&req.as_of).map_err(|_| UNAVAILABLE)?;
    let (commit, _) =
        verify_accepted_ancestry(&as_of_resolved, Some(&tip)).map_err(|_| UNAVAILABLE)?;
    let citations_resolved: Vec<Citation> = req
        .citations
        .iter()
        .map(|c| Citation {
            node_id: c.node_id,
            revision: if full_oid(&c.revision) {
                c.revision.clone()
            } else {
                revision(&c.revision).unwrap_or_else(|_| c.revision.clone())
            },
        })
        .collect();
    let core_req = CorrectionRequest {
        as_of: commit.clone(),
        citations: citations_resolved,
        max_depth: req.max_depth,
        max_links: req.max_links,
        page_size: req.page_size,
        cursor: req.cursor.clone(),
    };
    let (page, next) = core_req.page()?;
    let now = req.now_unix.unwrap_or(0);
    if let Some(ref g) = req.grant {
        if (now > 0 && now >= g.expires_at) || g.denied_by_empty_intersection {
            return Err(DENIED.into());
        }
    }

    let pinned = Snapshot::load(&commit).map_err(|_| UNAVAILABLE)?;
    let current = (tip != commit)
        .then(|| Snapshot::load(&tip))
        .transpose()
        .map_err(|_| UNAVAILABLE)?;
    let live = current.as_ref().unwrap_or(&pinned);
    let max_s = req.max_sensitivity;
    let grant = req.grant.as_ref();
    let index = index_links_with(&pinned, live, |s, id| scoped_permits(s, id, max_s, grant, now));

    let mut groups = BTreeMap::<&str, BTreeSet<u32>>::new();
    for citation in &core_req.citations[page.clone()] {
        groups
            .entry(&citation.revision)
            .or_default()
            .insert(citation.node_id);
    }
    let mut available = BTreeSet::new();
    let mut walks = BTreeMap::new();
    for (rev, ids) in groups {
        let prior = if rev == commit {
            None
        } else {
            let Ok((exact, _)) = verify_accepted_ancestry(rev, Some(&commit)) else {
                continue;
            };
            if exact != rev {
                continue;
            }
            let Ok(snapshot) = Snapshot::load(rev) else {
                continue;
            };
            Some(snapshot)
        };
        for id in ids {
            if scoped_permits(&pinned, id, max_s, grant, now)
                && (current.is_none()
                    || (same_item(&pinned, live, id) && scoped_permits(live, id, max_s, grant, now)))
                && prior.as_ref().is_none_or(|s| {
                    same_item(s, &pinned, id) && scoped_permits(s, id, max_s, grant, now)
                })
            {
                available.insert((rev, id));
                walks.entry(id).or_insert_with(|| {
                    walk(&index, id, core_req.max_depth, core_req.max_links)
                });
            }
        }
    }
    let results = page
        .map(|input_index| {
            let c = &core_req.citations[input_index];
            let (coverage, links) = if available.contains(&(c.revision.as_str(), c.node_id)) {
                walks[&c.node_id].clone()
            } else {
                (Coverage::Unavailable, Vec::new())
            };
            CorrectionPath {
                input_index,
                coverage,
                links,
            }
        })
        .collect();

    Ok(CorrectionBatch {
        schema_version: CITATION_CORRECTIONS_SCHEMA.into(),
        as_of: commit,
        max_depth: core_req.max_depth,
        max_links: core_req.max_links,
        results,
        next,
    })
}

// ---------------------------------------------------------------------------
// #251 Bidirectional Decision Rationale & Applicability Resolution (30 -> 7 -> 30)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionChainRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    /// Optional starting decision node ID (e.g. D3 to walk D3 -> D2 -> D1, or D1 to walk D1 -> D2 -> D3).
    #[serde(default)]
    pub start_node_id: Option<u32>,
    /// Optional logical topic key to locate applicable accepted decisions in scope.
    #[serde(default)]
    pub topic_key: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Requested effective valid-time coordinate ("What applies now?").
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    /// Requested epistemic known-time coordinate (prevents hindsight leakage).
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default = "default_chain_depth")]
    pub max_depth: usize,
}

fn default_head() -> String {
    "HEAD".into()
}
fn default_chain_depth() -> usize {
    16
}

impl Default for DecisionChainRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            start_node_id: None,
            topic_key: None,
            domain: None,
            repository: None,
            path: None,
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: None,
            grant: None,
            now_unix: None,
            max_depth: default_chain_depth(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionApplicabilityStatus {
    Applicable,
    UnresolvedAlternatives,
    WithdrawnNoSuccessor,
    SupersededNoVisibleCurrent,
    IncompleteHistory,
    NoApplicableDecision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionChainEntry {
    pub node_id: u32,
    pub record_sha256: String,
    pub payload: String,
    /// Distinct version identity even when wording matches an earlier decision (30 -> 7 -> 30).
    pub version_identity: String,
    pub predecessor_ids: Vec<u32>,
    pub successor_ids: Vec<u32>,
    /// Explicit rationale for replacing the predecessor; `"unavailable"` when not authored.
    pub change_reason: String,
    /// Who proposed the change; `"unavailable"` when not authored.
    pub proposed_by: String,
    /// Who authorized the change (e.g. receipt adjudicator / aux `authorized_by`); `"unavailable"` when not recorded.
    pub authorized_by: String,
    /// When the decision was recorded (known_at / observation_time / node time); `"unavailable"` when absent.
    pub recorded_at: String,
    /// When the decision took effect (`valid_from`); `"unavailable"` when absent.
    pub effective_from: String,
    /// Optional end of effectiveness (`valid_until`); `"unavailable"` when open-ended or absent.
    pub effective_until: String,
    pub scopes: Vec<ApplicabilityScope>,
    pub lifecycle_status: String,
    pub is_applicable_at_request: bool,
    pub excluded_from_current_reason: Option<String>,
    /// Supporting advice cited via `informed_by` / `supported_by` — strictly kept separate from decisions.
    pub supporting_advice_ids: Vec<u32>,
    pub predecessor_history_incomplete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionChainReport {
    pub schema_version: String,
    pub revision: String,
    pub accepted_ancestry_verified: bool,
    pub status: DecisionApplicabilityStatus,
    /// Answer to "What applies now?" at the requested `(as_of_valid, as_of_known, scope)`.
    pub applicable_decisions: Vec<DecisionChainEntry>,
    /// Unresolved competing accepted alternatives (never collapsed by write timestamp!).
    pub unresolved_alternatives: Vec<DecisionChainEntry>,
    /// Backward rationale chain from current/start choice to earliest visible predecessor (D3 -> D2 -> D1).
    pub predecessor_chain: Vec<DecisionChainEntry>,
    /// Forward successor chain from start choice to permitted replacements (D1 -> D2 -> D3).
    pub successor_chain: Vec<DecisionChainEntry>,
    /// Pending proposals, rejected changes, future-effective replacements, or out-of-scope decisions
    /// explicitly kept separate so they never displace the applicable decision.
    pub non_applicable_candidates: Vec<DecisionChainEntry>,
    /// Supporting advice nodes kept strictly distinct from decisions.
    pub supporting_advice_ids: Vec<u32>,
    pub incomplete_history: bool,
    pub history_gap_reasons: Vec<String>,
    pub recency_selected: bool,
    pub adopts_proposal: bool,
    pub authority_to_act: bool,
}

fn is_decision_node(snap: &Snapshot, id: u32) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    if rec.metadata.get(Field::NodeKind) == Some(NodeKind::Decision.into()) {
        return true;
    }
    let labels = node_labels_lower(snap, id);
    labels.contains("decision") || labels.contains("profile:decision")
}

fn is_non_accepted_proposal_or_rejected(snap: &Snapshot, id: u32) -> Option<&'static str> {
    let Some(rec) = snap.records.get(&id) else {
        return Some("missing");
    };
    let labels = node_labels_lower(snap, id);
    if labels.contains("rejected") || labels.contains("rejected-proposal") {
        return Some("rejected_change");
    }
    if labels.contains("deprecated") {
        return Some("rejected_or_deprecated");
    }
    if labels.contains("proposal")
        || labels.contains("pending-proposal")
        || labels.contains("draft")
        || labels.contains("unaccepted")
    {
        return Some("pending_proposal");
    }
    if let Some(ctx) = snap.graph.nodes.get(&id) {
        let has_propose_edge = ctx
            .edges
            .iter()
            .any(|e| EdgeKind::classify(&e.kind) == EdgeKind::ProposesResolution);
        let has_verified_resolve = ctx.edges.iter().any(|e| {
            EdgeKind::classify(&e.kind) == EdgeKind::Resolves
                && e.evidence_ref
                    .as_deref()
                    .and_then(KernelResolutionReceipt::from_evidence_ref)
                    .is_some()
        });
        if has_propose_edge && !has_verified_resolve {
            return Some("pending_proposal");
        }
    }
    if matches!(
        rec.metadata.get(Field::DerivationKind),
        Some(crate::Value::DerivationKind(
            DerivationKind::Inferred | DerivationKind::Synthesized
        ))
    ) && !labels.contains("accepted")
        && !labels.contains("owner-approved")
    {
        // Inferred/synthesized recommendation cannot silently adopt a decision.
        if labels.contains("recommendation") || labels.contains("agent-proposal") {
            return Some("pending_proposal");
        }
    }
    None
}

fn scope_matches_request(snap: &Snapshot, id: u32, req: &DecisionChainRequest) -> bool {
    let bt = snap.graph.bitemporal.get(&id);
    if let Some(ref want_topic) = req.topic_key {
        let has_topic = bt
            .and_then(|b| b.topic_key.as_deref())
            .is_some_and(|t| t.eq_ignore_ascii_case(want_topic));
        let labels = node_labels_lower(snap, id);
        let label_topic = labels.contains(&format!("topic:{}", want_topic.to_ascii_lowercase()))
            || labels.contains(&want_topic.to_ascii_lowercase());
        if !has_topic && !label_topic {
            return false;
        }
    }

    let scopes = bt.map(|b| b.scopes.as_slice()).unwrap_or(&[]);
    if !scopes.is_empty() {
        let any_positive_match = scopes.iter().any(|s| {
            !s.negative
                && s.matches_context(
                    req.domain.as_deref(),
                    req.repository.as_deref(),
                    req.path.as_deref(),
                )
        });
        let any_negative_match = scopes.iter().any(|s| {
            s.negative
                && s.matches_context(
                    req.domain.as_deref(),
                    req.repository.as_deref(),
                    req.path.as_deref(),
                )
        });
        return any_positive_match && !any_negative_match;
    }

    // Fallback to `project:` / `domain:` labels if no bitemporal scopes are declared.
    let labels = node_labels_lower(snap, id);
    if let Some(ref want_repo) = req.repository {
        let node_projs: Vec<&str> = labels
            .iter()
            .filter_map(|l| l.strip_prefix("project:").or_else(|| l.strip_prefix("repo:")))
            .collect();
        if !node_projs.is_empty()
            && !node_projs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(want_repo))
        {
            return false;
        }
    }
    if let Some(ref want_domain) = req.domain {
        let node_doms: Vec<&str> = labels
            .iter()
            .filter_map(|l| l.strip_prefix("domain:"))
            .collect();
        if !node_doms.is_empty()
            && !node_doms
                .iter()
                .any(|d| d.eq_ignore_ascii_case(want_domain))
        {
            return false;
        }
    }
    true
}

fn time_exclusion_reason(
    snap: &Snapshot,
    id: u32,
    as_of_valid: Option<i64>,
    as_of_known: Option<i64>,
) -> Option<&'static str> {
    let bt = snap.graph.bitemporal.get(&id);
    if let Some(ak) = as_of_known {
        let known_ts = bt
            .and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
            .or_else(|| node_timestamp_i64(snap, id));
        if known_ts.is_some_and(|k| k > ak) {
            return Some("not_yet_known_at_as_of_known");
        }
    }
    if let Some(av) = as_of_valid {
        if let Some(b) = bt {
            if b.temporal
                .valid_from
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|vf| vf > av)
            {
                return Some("future_effective_replacement");
            }
            if b.temporal
                .valid_until
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|vu| vu <= av)
            {
                return Some("expired_before_as_of_valid");
            }
            if !b.scopes.is_empty()
                && b.scopes
                    .iter()
                    .all(|s| s.expires_at.is_some_and(|exp| exp <= av))
            {
                return Some("scope_expired");
            }
        }
    }
    None
}

/// Resolve bidirectional decision rationale chains (`D3 -> D2 -> D1` and `D1 -> D2 -> D3`)
/// and separate "What applies now?" from "Why did we try the first approach?" (#251).
pub fn resolve_decision_chain(req: &DecisionChainRequest) -> Result<DecisionChainReport, String> {
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let aux_map = load_all_auxiliary(&commit).unwrap_or_default();
    let now = req.now_unix.unwrap_or(0);
    let max_depth = req.max_depth.clamp(1, 64);

    // Build visible permission check (NOTE: `Attention::Dismissed` removes from current ordinary
    // applicability without turning a record into a permission denial or reviving predecessors!).
    // The knowledge cutoff also bounds traversal and excluded candidates.
    // A later decision's payload and rationale cannot explain an earlier choice.
    let known = |id| time_exclusion_reason(&snap, id, None, req.as_of_known).is_none();
    let visible_permitted = |id: u32| -> bool {
        if !known(id) {
            return false;
        }
        let Some(rec) = snap.records.get(&id) else {
            return false;
        };
        if rec.payload == "[REDACTED]" || is_quarantined_node(&snap, id).is_some() {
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
            let boundary = node_access_boundary(&snap, id);
            if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
                return false;
            }
        }
        true
    };

    // Build full graph supersession edges (both visible and raw to detect hidden/removed predecessors
    // or hidden successors without leaking their IDs/payloads!).
    let mut raw_predecessors: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut raw_successors: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut withdrawn_by_edge: BTreeSet<u32> = BTreeSet::new();

    for (&src_id, ctx) in &snap.graph.nodes {
        if !known(src_id) {
            continue;
        }
        for e in &ctx.edges {
            if !known(e.target) {
                continue;
            }
            match EdgeKind::classify(&e.kind) {
                EdgeKind::Supersedes if e.target != src_id => {
                    raw_predecessors.entry(src_id).or_default().push(e.target);
                    raw_successors.entry(e.target).or_default().push(src_id);
                }
                EdgeKind::Withdraws if e.target != src_id => {
                    withdrawn_by_edge.insert(e.target);
                }
                _ => {}
            }
        }
    }
    for (&id, bt) in &snap.graph.bitemporal {
        if let GuidanceStatus::Superseded { by, .. } = &bt.status {
            if *by != id && known(id) && known(*by) {
                raw_predecessors.entry(*by).or_default().push(id);
                raw_successors.entry(id).or_default().push(*by);
            }
        }
    }
    for v in raw_predecessors.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for v in raw_successors.values_mut() {
        v.sort_unstable();
        v.dedup();
    }

    let is_withdrawn = |id: u32| -> bool {
        is_withdrawn_current(&snap.graph, id) || withdrawn_by_edge.contains(&id)
    };

    let build_entry = |id: u32| -> Option<DecisionChainEntry> {
        if !visible_permitted(id) {
            return None;
        }
        let rec = snap.records.get(&id)?;
        let ctx = snap.graph.nodes.get(&id)?;
        let bt = snap.graph.bitemporal.get(&id);
        let aux = aux_map.get(&id);

        let raw_preds = raw_predecessors.get(&id).cloned().unwrap_or_default();
        let visible_preds: Vec<u32> = raw_preds
            .iter()
            .copied()
            .filter(|&p| visible_permitted(p))
            .collect();
        let pred_incomplete = visible_preds.len() < raw_preds.len()
            || raw_preds
                .iter()
                .any(|p| !snap.records.contains_key(p) || snap.records.get(p).is_some_and(|r| r.payload == "[REDACTED]"));

        let visible_succs: Vec<u32> = raw_successors
            .get(&id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|&s| visible_permitted(s) && is_non_accepted_proposal_or_rejected(&snap, s).is_none())
            .collect();

        // Extract authored rationale, proposer, authorizer, recording/effective times without guessing!
        let mut change_reason = ctx
            .edges
            .iter()
            .find(|e| EdgeKind::classify(&e.kind).is_supersession())
            .and_then(|e| e.reason.clone())
            .or_else(|| {
                aux.and_then(|a| a.metadata.get("reason").and_then(|v| v.as_str()).map(str::to_owned))
            })
            .unwrap_or_else(|| "unavailable".into());
        if change_reason.trim().is_empty() {
            change_reason = "unavailable".into();
        }

        let proposed_by = ctx
            .edges
            .iter()
            .find(|e| EdgeKind::classify(&e.kind).is_supersession())
            .and_then(|e| e.asserted_by.clone())
            .or_else(|| {
                aux.and_then(|a| {
                    a.metadata
                        .get("proposed_by")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
            })
            .or_else(|| {
                let p = ctx.provenance.trim();
                (!p.is_empty() && p != "[REDACTED]").then(|| p.to_owned())
            })
            .unwrap_or_else(|| "unavailable".into());

        let authorized_by = ctx
            .edges
            .iter()
            .filter_map(|e| e.evidence_ref.as_deref())
            .find_map(KernelResolutionReceipt::from_evidence_ref)
            .map(|r| r.adjudicator)
            .or_else(|| {
                aux.and_then(|a| {
                    a.metadata
                        .get("authorized_by")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
            })
            .unwrap_or_else(|| "unavailable".into());

        let recorded_at = bt
            .and_then(|b| {
                b.temporal
                    .known_at
                    .as_ref()
                    .and_then(|p| p.raw.clone().or_else(|| p.timestamp.map(|t| t.to_string())))
            })
            .or_else(|| snap.graph.times.get(&rec.time).cloned())
            .unwrap_or_else(|| "unavailable".into());

        let effective_from = bt
            .and_then(|b| {
                b.temporal
                    .valid_from
                    .as_ref()
                    .and_then(|p| p.raw.clone().or_else(|| p.timestamp.map(|t| t.to_string())))
            })
            .unwrap_or_else(|| "unavailable".into());

        let effective_until = bt
            .and_then(|b| {
                b.temporal
                    .valid_until
                    .as_ref()
                    .and_then(|p| p.raw.clone().or_else(|| p.timestamp.map(|t| t.to_string())))
            })
            .unwrap_or_else(|| "unavailable".into());

        let supporting_advice_ids: Vec<u32> = ctx
            .edges
            .iter()
            .filter(|e| {
                matches!(
                    EdgeKind::classify(&e.kind),
                    EdgeKind::InformedBy | EdgeKind::SupportedBy
                ) && visible_permitted(e.target)
                    && !is_decision_node(&snap, e.target)
            })
            .map(|e| e.target)
            .collect();

        // Determine if this decision is displaced by an ACCEPTED, in-scope, effective successor!
        let has_effective_accepted_successor = raw_successors
            .get(&id)
            .into_iter()
            .flatten()
            .any(|&sid| {
                !is_withdrawn(sid)
                    && snap.records.get(&sid).is_some_and(|r| r.payload != "[REDACTED]")
                    && is_non_accepted_proposal_or_rejected(&snap, sid).is_none()
                    && scope_matches_request(&snap, sid, req)
                    && time_exclusion_reason(&snap, sid, req.as_of_valid, req.as_of_known).is_none()
            });

        let proposal_or_rejected = is_non_accepted_proposal_or_rejected(&snap, id);
        let scope_ok = scope_matches_request(&snap, id, req);
        let time_excl = time_exclusion_reason(&snap, id, req.as_of_valid, req.as_of_known);
        let dismissed = matches!(
            snap.graph.attention.get(&id),
            Some(Attention::Dismissed)
        );
        let withdrawn = is_withdrawn(id);

        let excluded_reason = if withdrawn {
            Some("withdrawn".to_owned())
        } else if let Some(r) = proposal_or_rejected {
            Some(r.to_owned())
        } else if !scope_ok {
            Some("unrelated_scope".to_owned())
        } else if let Some(r) = time_excl {
            Some(r.to_owned())
        } else if dismissed {
            Some("suppressed_from_ordinary_recall".to_owned())
        } else if has_effective_accepted_successor {
            Some("superseded".to_owned())
        } else {
            None
        };

        let lifecycle_status = if withdrawn {
            "withdrawn"
        } else if let Some(r) = proposal_or_rejected {
            r
        } else if dismissed {
            "suppressed_from_ordinary_recall"
        } else if has_effective_accepted_successor {
            "superseded"
        } else if time_excl == Some("future_effective_replacement") {
            "future_effective"
        } else if !scope_ok {
            "out_of_scope"
        } else {
            "accepted_applicable"
        }
        .to_owned();

        let digest = record_digest(&snap, id).ok()?;
        let version_identity = format!(
            "decision:node:{id}:sha256:{}",
            &digest[..16.min(digest.len())]
        );

        Some(DecisionChainEntry {
            node_id: id,
            record_sha256: digest,
            payload: rec.payload.clone(),
            version_identity,
            predecessor_ids: visible_preds,
            successor_ids: visible_succs,
            change_reason,
            proposed_by,
            authorized_by,
            recorded_at,
            effective_from,
            effective_until,
            scopes: bt.map(|b| b.scopes.clone()).unwrap_or_default(),
            lifecycle_status,
            is_applicable_at_request: excluded_reason.is_none(),
            excluded_from_current_reason: excluded_reason,
            supporting_advice_ids,
            predecessor_history_incomplete: pred_incomplete,
        })
    };

    let mut history_gap_reasons: Vec<String> = Vec::new();
    let mut incomplete_history = false;

    // Collect relevant decision cluster: either connected supersession component of `start_node_id`,
    // or all visible decision nodes matching the requested scope/topic.
    let mut candidate_ids: BTreeSet<u32> = BTreeSet::new();
    if let Some(start) = req.start_node_id {
        if !visible_permitted(start) {
            return Ok(DecisionChainReport {
                schema_version: DECISION_CHAIN_SCHEMA.into(),
                revision: commit,
                accepted_ancestry_verified,
                status: DecisionApplicabilityStatus::NoApplicableDecision,
                applicable_decisions: Vec::new(),
                unresolved_alternatives: Vec::new(),
                predecessor_chain: Vec::new(),
                successor_chain: Vec::new(),
                non_applicable_candidates: Vec::new(),
                supporting_advice_ids: Vec::new(),
                incomplete_history: false,
                history_gap_reasons: Vec::new(),
                recency_selected: false,
                adopts_proposal: false,
                authority_to_act: false,
            });
        }
        // BFS across both predecessor and successor supersession links.
        let mut q = VecDeque::from([(start, 0usize)]);
        let mut seen = BTreeSet::from([start]);
        while let Some((cur, depth)) = q.pop_front() {
            candidate_ids.insert(cur);
            if depth >= max_depth {
                incomplete_history = true;
                history_gap_reasons.push("max_depth_reached".into());
                continue;
            }
            for &p in raw_predecessors.get(&cur).into_iter().flatten() {
                if !visible_permitted(p) {
                    incomplete_history = true;
                    history_gap_reasons.push("predecessor_hidden_or_removed".into());
                    continue;
                }
                if seen.insert(p) {
                    q.push_back((p, depth + 1));
                }
            }
            for &s in raw_successors.get(&cur).into_iter().flatten() {
                if !visible_permitted(s) {
                    incomplete_history = true;
                    history_gap_reasons.push("successor_hidden_or_removed".into());
                    continue;
                }
                if seen.insert(s) {
                    q.push_back((s, depth + 1));
                }
            }
        }
    } else {
        for &id in snap.records.keys() {
            if is_decision_node(&snap, id) && visible_permitted(id) {
                candidate_ids.insert(id);
            }
        }
    }

    let mut applicable_decisions: Vec<DecisionChainEntry> = Vec::new();
    let mut non_applicable_candidates: Vec<DecisionChainEntry> = Vec::new();
    let mut all_advice_ids: BTreeSet<u32> = BTreeSet::new();

    for id in &candidate_ids {
        let Some(entry) = build_entry(*id) else {
            continue;
        };
        if entry.predecessor_history_incomplete {
            incomplete_history = true;
            history_gap_reasons.push("predecessor_hidden_or_removed".into());
        }
        for &aid in &entry.supporting_advice_ids {
            all_advice_ids.insert(aid);
        }
        if entry.is_applicable_at_request {
            applicable_decisions.push(entry);
        } else {
            non_applicable_candidates.push(entry);
        }
    }

    // Build ordered backward rationale chain (current/start -> predecessors: D3 -> D2 -> D1).
    let backward_seed = req
        .start_node_id
        .or_else(|| applicable_decisions.first().map(|e| e.node_id));
    let mut predecessor_chain: Vec<DecisionChainEntry> = Vec::new();
    if let Some(seed) = backward_seed {
        let mut q = VecDeque::from([(seed, 0usize)]);
        let mut seen = BTreeSet::from([seed]);
        while let Some((cur, depth)) = q.pop_front() {
            if let Some(entry) = build_entry(cur) {
                predecessor_chain.push(entry);
            }
            if depth >= max_depth {
                incomplete_history = true;
                history_gap_reasons.push("predecessor_depth_limit".into());
                break;
            }
            for &p in raw_predecessors.get(&cur).into_iter().flatten() {
                if !visible_permitted(p) {
                    incomplete_history = true;
                    history_gap_reasons.push("predecessor_hidden_or_removed".into());
                    continue;
                }
                if seen.insert(p) {
                    q.push_back((p, depth + 1));
                }
            }
        }
    }

    // Build ordered forward successor chain (start -> successors: D1 -> D2 -> D3).
    let mut successor_chain: Vec<DecisionChainEntry> = Vec::new();
    if let Some(start) = req.start_node_id {
        let mut q = VecDeque::from([(start, 0usize)]);
        let mut seen = BTreeSet::from([start]);
        while let Some((cur, depth)) = q.pop_front() {
            if let Some(entry) = build_entry(cur) {
                successor_chain.push(entry);
            }
            if depth >= max_depth {
                incomplete_history = true;
                history_gap_reasons.push("successor_depth_limit".into());
                break;
            }
            for &s in raw_successors.get(&cur).into_iter().flatten() {
                if is_non_accepted_proposal_or_rejected(&snap, s).is_some() {
                    continue;
                }
                if !visible_permitted(s) {
                    incomplete_history = true;
                    history_gap_reasons.push("successor_hidden_or_removed".into());
                    continue;
                }
                if seen.insert(s) {
                    q.push_back((s, depth + 1));
                }
            }
        }
    }

    history_gap_reasons.sort();
    history_gap_reasons.dedup();

    // Detect unresolved alternatives: >= 2 applicable accepted decisions, OR active `contradicts`
    // between applicable decisions. NEVER pick a winner by timestamp!
    let mut unresolved_alternatives = Vec::new();
    let status = if applicable_decisions.len() > 1 {
        unresolved_alternatives = std::mem::take(&mut applicable_decisions);
        DecisionApplicabilityStatus::UnresolvedAlternatives
    } else if applicable_decisions.len() == 1 {
        let only_id = applicable_decisions[0].node_id;
        let has_active_contradiction = snap.graph.nodes.get(&only_id).is_some_and(|ctx| {
            ctx.edges.iter().any(|e| {
                EdgeKind::classify(&e.kind).is_contradiction()
                    && visible_permitted(e.target)
                    && !is_withdrawn(e.target)
            })
        });
        if has_active_contradiction {
            unresolved_alternatives = std::mem::take(&mut applicable_decisions);
            DecisionApplicabilityStatus::UnresolvedAlternatives
        } else {
            DecisionApplicabilityStatus::Applicable
        }
    } else {
        // Zero applicable accepted decisions: distinguish withdrawn with no successor,
        // superseded with hidden/forgotten terminal, incomplete history, or none.
        let any_withdrawn = non_applicable_candidates
            .iter()
            .any(|c| c.excluded_from_current_reason.as_deref() == Some("withdrawn"));
        let any_suppressed_or_superseded = non_applicable_candidates.iter().any(|c| {
            matches!(
                c.excluded_from_current_reason.as_deref(),
                Some("superseded" | "suppressed_from_ordinary_recall")
            )
        });
        if any_suppressed_or_superseded {
            DecisionApplicabilityStatus::SupersededNoVisibleCurrent
        } else if any_withdrawn {
            DecisionApplicabilityStatus::WithdrawnNoSuccessor
        } else if incomplete_history {
            DecisionApplicabilityStatus::IncompleteHistory
        } else {
            DecisionApplicabilityStatus::NoApplicableDecision
        }
    };

    if !unresolved_alternatives.is_empty() {
        // Only an explicit start may select a history through a fork.
        if req.start_node_id.is_none() {
            predecessor_chain.clear();
        }
        for entry in unresolved_alternatives
            .iter_mut()
            .chain(&mut predecessor_chain)
            .chain(&mut successor_chain)
            .filter(|entry| entry.is_applicable_at_request)
        {
            entry.lifecycle_status = "unresolved_alternatives".into();
            entry.is_applicable_at_request = false;
            entry.excluded_from_current_reason = Some("unresolved_alternatives".into());
        }
    }

    Ok(DecisionChainReport {
        schema_version: DECISION_CHAIN_SCHEMA.into(),
        revision: commit,
        accepted_ancestry_verified,
        status,
        applicable_decisions,
        unresolved_alternatives,
        predecessor_chain,
        successor_chain,
        non_applicable_candidates,
        supporting_advice_ids: all_advice_ids.into_iter().collect(),
        incomplete_history,
        history_gap_reasons,
        recency_selected: false,
        adopts_proposal: false,
        authority_to_act: false,
    })
}

/// Expose visible source name helper for downstream callers without re-reading Git.
#[allow(dead_code)]
pub(crate) fn visible_source_summary(snap: &Snapshot, id: u32) -> String {
    node_source_str(snap, id)
}
