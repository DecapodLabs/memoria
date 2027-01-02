//! Bitemporal recall, scoped exception resolution, independent evidence dimensions,
//! and withdrawn-guidance suppression (#110).
//!
//! Extends #100-#103 through `memoria-core` (#109) without altering the fixed 256-byte
//! v2 wire datagram contract. All bitemporal metadata, scopes, independent evidence
//! dimensions, and withdrawal states live in optional `Graph::bitemporal` sidecar state
//! and optional `note-data/aux/<id>.json` records.

use crate::{
    edges::EdgeKind,
    store::{revision, Attention, Graph, Snapshot},
    Datagram, Field, MaintenanceState, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

/// Granularity of a temporal point. `Unknown` preserves uncertainty explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimePrecision {
    Second,
    Minute,
    Hour,
    Day,
    Month,
    Year,
    #[default]
    Unknown,
}

/// Explicit temporal coordinate preserving precision and unknown values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalPoint {
    /// Unix epoch seconds, or `None` when genuinely unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(default)]
    pub precision: TimePrecision,
    /// Optional human/ISO representation (e.g. `"2026-03"` or `"unknown"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

impl TemporalPoint {
    pub fn exact(ts: i64) -> Self {
        Self {
            timestamp: Some(ts),
            precision: TimePrecision::Second,
            raw: None,
        }
    }

    pub fn with_precision(ts: i64, precision: TimePrecision, raw: Option<String>) -> Self {
        Self {
            timestamp: Some(ts),
            precision,
            raw,
        }
    }

    pub fn unknown(raw: Option<String>) -> Self {
        Self {
            timestamp: None,
            precision: TimePrecision::Unknown,
            raw,
        }
    }
}

/// Bitemporal separation: when an assertion applies (`valid_*`) vs when it became
/// known (`known_at`), plus source, observation, and decision timestamps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalEnvelope {
    /// When the assertion starts applying in the domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<TemporalPoint>,
    /// When the assertion stops applying in the domain (`None` = open-ended or unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<TemporalPoint>,
    /// When the assertion became known to the store (transaction/epistemic time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_at: Option<TemporalPoint>,
    /// When the underlying source was authored or occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_time: Option<TemporalPoint>,
    /// When the agent or human observed the evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_time: Option<TemporalPoint>,
    /// When a decision relying on this assertion was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_time: Option<TemporalPoint>,
}

/// Specificity hierarchy for scoped guidance and exceptions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    #[default]
    Global,
    Domain,
    Repository,
    Path,
}

impl ScopeKind {
    pub const fn specificity(self) -> u8 {
        match self {
            Self::Global => 0,
            Self::Domain => 1,
            Self::Repository => 2,
            Self::Path => 3,
        }
    }
}

/// Applicability rule: positive general preference, domain/repo/path exception,
/// negative applicability (`negative = true`), or time-bounded condition (`expires_at`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicabilityScope {
    #[serde(default)]
    pub kind: ScopeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub negative: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    /// Optional Unix timestamp at which this scoped condition expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl ApplicabilityScope {
    pub fn global() -> Self {
        Self {
            kind: ScopeKind::Global,
            target: None,
            negative: false,
            condition: None,
            expires_at: None,
        }
    }

    pub fn matches_context(
        &self,
        domain: Option<&str>,
        repository: Option<&str>,
        path: Option<&str>,
    ) -> bool {
        match self.kind {
            ScopeKind::Global => true,
            ScopeKind::Domain => match (self.target.as_deref(), domain) {
                (Some(t), Some(d)) => t.eq_ignore_ascii_case(d),
                _ => false,
            },
            ScopeKind::Repository => match (self.target.as_deref(), repository) {
                (Some(t), Some(r)) => t.eq_ignore_ascii_case(r),
                _ => false,
            },
            ScopeKind::Path => match (self.target.as_deref(), path) {
                (Some(t), Some(p)) => p == t || p.starts_with(&format!("{t}/")),
                _ => false,
            },
        }
    }
}

/// Independent epistemic and operational dimensions.
/// Frequency (`repetition_count`) is tracked for telemetry only and NEVER establishes truth.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDimensions {
    /// 0.0..=1.0 authority of the asserting source/owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<f64>,
    /// 0.0..=1.0 epistemic confidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// Independent corroborating evidence count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<u32>,
    /// 0.0..=1.0 freshness score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<f64>,
    /// 0..=3 sensitivity level (aligns with `Field::Sensitivity`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<u8>,
    /// 0.0..=1.0 cross-repo/cross-domain transferability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transferability: Option<f64>,
    /// 0.0..=1.0 observed downstream utility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_utility: Option<f64>,
    /// Mention frequency — strictly 0.0 weight in truth/ranking!
    #[serde(default)]
    pub repetition_count: u32,
}

/// Lifecycle status of a guidance/knowledge assertion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GuidanceStatus {
    #[default]
    Active,
    Withdrawn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withdrawn_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withdrawn_by: Option<String>,
    },
    Superseded {
        by: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ReviewCandidate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Per-node bitemporal, scope, dimension, and withdrawal metadata stored in `Graph::bitemporal`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitemporalRecord {
    #[serde(default)]
    pub temporal: TemporalEnvelope,
    #[serde(default)]
    pub scopes: Vec<ApplicabilityScope>,
    /// Optional logical topic key for scoped exception resolution (e.g. `"rust.unsafe"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_key: Option<String>,
    #[serde(default)]
    pub dimensions: EvidenceDimensions,
    #[serde(default)]
    pub status: GuidanceStatus,
    /// Optional retention deadline (Unix seconds). After this time, even authorized
    /// historical queries must withhold the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_until: Option<i64>,
}

/// Resolve a node ID to its canonical logical-assertion root by walking single
/// unpinned chunk links created by multi-chunk logical capture (`remember`):
/// a node `c` is a chunk of `p` iff `c` has a single bare `derived_from -> p` edge,
/// shares `p`'s provenance and labels, and `p` carries the canonical `long_body`
/// overflow attachment. User-authored `derived_from` dependency decisions remain
/// strictly separate logical assertions and are never conflated with chunks (#171).
pub fn logical_assertion_root(graph: &Graph, node_id: u32) -> u32 {
    let mut current = node_id;
    let mut visited = Set::new();
    visited.insert(current);
    while let Some(ctx) = graph.nodes.get(&current) {
        if ctx.edges.len() == 1
            && ctx.edges[0].kind == "derived_from"
            && ctx.edges[0].source_revision.is_none()
            && ctx.edges[0].reason.is_none()
            && ctx.edges[0].asserted_by.is_none()
            && ctx.edges[0].evidence_ref.is_none()
        {
            let parent = ctx.edges[0].target;
            let parent_has_long_body = graph
                .attachments
                .get(&parent)
                .is_some_and(|atts| atts.iter().any(|a| a.kind == "long_body"));
            if parent_has_long_body
                && graph.nodes.get(&parent).is_some_and(|pctx| {
                    pctx.provenance == ctx.provenance && pctx.labels == ctx.labels
                })
                && visited.insert(parent)
            {
                current = parent;
                continue;
            }
        }
        break;
    }
    current
}

/// Return the exact sorted node IDs comprising one logical assertion: its
/// canonical root followed by every chunk node derived from that root (#171).
/// Never includes unrelated assertions or independent downstream decisions.
pub fn logical_assertion_members(graph: &Graph, node_id: u32) -> Vec<u32> {
    if !graph.nodes.contains_key(&node_id) {
        return Vec::new();
    }
    let root = logical_assertion_root(graph, node_id);
    let mut members = vec![root];
    for &id in graph.nodes.keys() {
        if id != root && logical_assertion_root(graph, id) == root {
            members.push(id);
        }
    }
    members
}

/// Returns true iff `node_id` (or its logical-assertion chunk root) is currently withdrawn in `graph`.
pub fn is_withdrawn_current(graph: &Graph, node_id: u32) -> bool {
    if matches!(
        graph.bitemporal.get(&node_id).map(|r| &r.status),
        Some(GuidanceStatus::Withdrawn { .. })
    ) {
        return true;
    }
    let root = logical_assertion_root(graph, node_id);
    root != node_id
        && matches!(
            graph.bitemporal.get(&root).map(|r| &r.status),
            Some(GuidanceStatus::Withdrawn { .. })
        )
}

/// Query request for bitemporal, scope-aware recall (#110).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BitemporalRecallRequest {
    pub revision: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub topic_key: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Valid-time coordinate: "when does the assertion apply?"
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    /// Known-time coordinate: "when was the assertion known?" (prevents hindsight leaks).
    #[serde(default)]
    pub as_of_known: Option<i64>,
    /// Wall-clock time for retention and freshness checks.
    #[serde(default)]
    pub now: Option<i64>,
    /// Authorize historical recall of withdrawn/expired records that were active at
    /// `(as_of_valid, as_of_known)`, still subject to retention and redaction.
    #[serde(default)]
    pub historical_authorized: bool,
    /// Maximum sensitivity code (0..=3) permitted for this caller.
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    /// Maximum items returned (contradiction visibility is preserved even under tight budgets).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Whether to include explicit dependency review candidates vs invalidation report.
    #[serde(default = "default_true")]
    pub include_review_candidates: bool,
    /// Optional multidimensional classification filter (`Predicate` JSON).
    #[serde(default)]
    pub filter: Option<Value>,
    /// Opt-in strict scope matching (#360): when `true` and any of `domain`/`repository`/`path`
    /// is specified, unscoped records do NOT fall back to `Global`, explicit `Global` entries do
    /// not satisfy non-global probes, and multi-axis probes require joint satisfaction across all
    /// requested and declared non-global axes. Defaults to `false` for backward compatibility.
    #[serde(default)]
    pub strict_scope: bool,
}

impl Default for BitemporalRecallRequest {
    fn default() -> Self {
        Self {
            revision: String::new(),
            query: None,
            topic_key: None,
            domain: None,
            repository: None,
            path: None,
            as_of_valid: None,
            as_of_known: None,
            now: None,
            historical_authorized: false,
            max_sensitivity: None,
            limit: None,
            include_review_candidates: true,
            filter: None,
            strict_scope: false,
        }
    }
}

fn default_true() -> bool {
    true
}

fn clamp01(v: f64) -> f64 {
    if v.is_nan() {
        0.0
    } else {
        v.clamp(0.0, 1.0)
    }
}

fn effective_sensitivity(datagram: &Datagram, rec: Option<&BitemporalRecord>) -> Option<u8> {
    rec.and_then(|r| r.dimensions.sensitivity)
        .or_else(|| datagram.metadata.get(Field::Sensitivity).map(|v| v.code()))
}

fn effective_confidence(datagram: &Datagram, rec: Option<&BitemporalRecord>) -> f64 {
    if let Some(c) = rec.and_then(|r| r.dimensions.confidence) {
        return clamp01(c);
    }
    match datagram.metadata.get(Field::Confidence).map(|v| v.code()) {
        Some(3) => 0.95,
        Some(2) => 0.75,
        Some(1) => 0.45,
        Some(0) => 0.15,
        _ => 0.35,
    }
}

fn effective_authority(datagram: &Datagram, rec: Option<&BitemporalRecord>) -> f64 {
    if let Some(a) = rec.and_then(|r| r.dimensions.authority) {
        return clamp01(a);
    }
    match datagram.metadata.get(Field::SourceValue).map(|v| v.code()) {
        Some(3) => 0.95,
        Some(2) => 0.75,
        Some(1) => 0.50,
        Some(0) => 0.25,
        _ => 0.40,
    }
}

fn lexical_score(payload: &str, query: Option<&str>) -> Option<f64> {
    let Some(raw) = query else {
        return Some(1.0);
    };
    let q = raw.trim();
    if q.is_empty() {
        return Some(1.0);
    }
    let q_terms: Vec<String> = q
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if q_terms.is_empty() {
        return Some(1.0);
    }
    let p_low = payload.to_ascii_lowercase();
    let matched = q_terms.iter().filter(|t| p_low.contains(t.as_str())).count();
    if matched == 0 {
        None
    } else {
        Some(matched as f64 / q_terms.len() as f64)
    }
}

#[derive(Clone, Debug)]
struct CandidateEval {
    node_id: u32,
    payload: String,
    topic_key: Option<String>,
    matched_scope: ApplicabilityScope,
    specificity: u8,
    score: f64,
    historical_note: Option<&'static str>,
    dimensions: EvidenceDimensions,
    temporal: TemporalEnvelope,
    status: GuidanceStatus,
    source_text: Option<String>,
    provenance: String,
    long_body_present: bool,
}

/// Execute a bitemporal, scope-aware, contradiction-preserving recall query (#110).
pub fn bitemporal_recall(req: &BitemporalRecallRequest) -> Result<Value> {
    let commit = revision(&req.revision)?;
    let predicate = req
        .filter
        .as_ref()
        .map(crate::schema::parse_predicate_json)
        .transpose()
        .map_err(|e| e.to_string())?;
    let snap = Snapshot::load(&commit)?;

    let mut blobs_read = 1usize + snap.records.len(); // note-data/graph + node blobs
    let mut bytes_read = snap
        .records
        .values()
        .map(|d| 16usize + d.payload.len())
        .sum::<usize>();

    // Check if derived archive index exists (tracks cross-tier inspection without failing if absent).
    let archive_tier_checked = crate::archive::memoria_derived_dir()
        .map(|d| d.join("state.json").exists())
        .unwrap_or(false);
    if archive_tier_checked {
        blobs_read += 1;
    }

    let as_of_valid = req.as_of_valid.or(req.now);
    let now_ts = req.now.or(req.as_of_known).or(req.as_of_valid);

    let mut suppressed_redacted = Vec::new();
    let mut suppressed_sensitivity = Vec::new();
    let mut suppressed_retention = Vec::new();
    let mut suppressed_withdrawn = Vec::new();
    let mut excluded_late_evidence = Vec::new();
    let mut excluded_unknown_known_time = Vec::new();
    let mut excluded_negative_applicability = Vec::new();
    let mut excluded_expired = Vec::new();
    let mut excluded_not_yet_valid = Vec::new();
    let mut excluded_out_of_scope = Vec::new();
    let mut excluded_superseded = Vec::new();

    // Precompute known-at-query-time supersessors and contradiction adjacency.
    let mut active_contradictions: Map<u32, Set<(u32, Option<String>)>> = Map::new();
    let mut supersessors: Map<u32, Vec<u32>> = Map::new();
    let mut withdrawn_or_invalidated_premises: Set<u32> = Set::new();

    for (&id, ctx) in &snap.graph.nodes {
        let root_id = logical_assertion_root(&snap.graph, id);
        let rec = snap
            .graph
            .bitemporal
            .get(&id)
            .or_else(|| (root_id != id).then(|| snap.graph.bitemporal.get(&root_id)).flatten());
        // Conservative treatment (#317): when `as_of_known` is specified, records missing a
        // reliable `known_at` timestamp are NEVER assumed to have been known before the cutoff.
        let is_known = match (
            req.as_of_known,
            rec.and_then(|r| r.temporal.known_at.as_ref())
                .and_then(|p| p.timestamp),
        ) {
            (Some(k), Some(kt)) => kt <= k,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if !is_known {
            continue;
        }
        let is_withdrawn_now = match rec.map(|r| &r.status) {
            Some(GuidanceStatus::Withdrawn { withdrawn_at, .. }) => match (req.as_of_known, withdrawn_at) {
                (Some(k), Some(w)) => *w <= k,
                _ => true,
            },
            _ => false,
        };
        if is_withdrawn_now {
            withdrawn_or_invalidated_premises.insert(id);
            continue;
        }
        for e in &ctx.edges {
            match EdgeKind::classify(&e.kind) {
                EdgeKind::Supersedes => {
                    supersessors.entry(e.target).or_default().push(id);
                    withdrawn_or_invalidated_premises.insert(e.target);
                }
                EdgeKind::Contradicts => {
                    active_contradictions
                        .entry(id)
                        .or_default()
                        .insert((e.target, e.reason.clone()));
                    active_contradictions
                        .entry(e.target)
                        .or_default()
                        .insert((id, e.reason.clone()));
                }
                _ => {}
            }
        }
    }

    let mut candidates: Vec<CandidateEval> = Vec::new();

    for (&id, datagram) in &snap.records {
        let root_id = logical_assertion_root(&snap.graph, id);
        let rec = snap
            .graph
            .bitemporal
            .get(&id)
            .or_else(|| (root_id != id).then(|| snap.graph.bitemporal.get(&root_id)).flatten());
        let att = snap.graph.attention.get(&id).copied();

        // 1. Unconditional redaction & sensitivity & retention gates (apply even to historical queries!).
        if datagram.payload == "[REDACTED]" || (att == Some(Attention::Dismissed) && datagram.payload.contains("[REDACTED]")) {
            suppressed_redacted.push(id);
            continue;
        }
        if let Some(max_s) = req.max_sensitivity {
            match effective_sensitivity(datagram, rec) {
                Some(s) if s <= max_s => {}
                _ => {
                    suppressed_sensitivity.push(id);
                    continue;
                }
            }
        }
        if let (Some(now), Some(ret_until)) = (now_ts, rec.and_then(|r| r.retention_until)) {
            if now > ret_until {
                suppressed_retention.push(id);
                continue;
            }
        }

        // 2. Known-time gate (bitemporal separation — prevents hindsight leak for late evidence
        //    and excludes legacy records lacking a reliable `known_at` from established historical
        //    facts at `as_of_known` instead of inferring prior knowledge from a missing field, #317).
        if let Some(k) = req.as_of_known {
            match rec
                .and_then(|r| r.temporal.known_at.as_ref())
                .and_then(|p| p.timestamp)
            {
                Some(kt) if kt <= k => {}
                Some(_) => {
                    excluded_late_evidence.push(id);
                    continue;
                }
                None => {
                    excluded_unknown_known_time.push(id);
                    continue;
                }
            }
        }

        // 3. Topic & multidimensional classification filter (if requested).
        if let Some(ref want_topic) = req.topic_key {
            let got_topic = rec.and_then(|r| r.topic_key.as_deref());
            if got_topic != Some(want_topic.as_str()) {
                continue;
            }
        }
        if let Some(ref pred) = predicate {
            if !pred.matches(datagram.metadata) {
                continue;
            }
        }

        // 4. Lexical query match (if requested).
        let lex = match lexical_score(&datagram.payload, req.query.as_deref()) {
            Some(s) => s,
            None => continue,
        };

        // 5. Withdrawn / Superseded gate.
        let mut historical_note: Option<&'static str> = None;
        if let Some(r) = rec {
            match &r.status {
                GuidanceStatus::Withdrawn { withdrawn_at, .. } => {
                    let was_active_at_known = match (req.as_of_known, withdrawn_at) {
                        (Some(k), Some(w)) => k < *w,
                        _ => false,
                    };
                    if req.historical_authorized && was_active_at_known {
                        historical_note = Some("active_at_as_of_known_later_withdrawn");
                    } else {
                        suppressed_withdrawn.push(id);
                        continue;
                    }
                }
                GuidanceStatus::Superseded { .. } => {
                    if req.historical_authorized && req.as_of_known.is_some() {
                        historical_note = Some("historical_superseded_record");
                    } else {
                        excluded_superseded.push(id);
                        continue;
                    }
                }
                GuidanceStatus::Active | GuidanceStatus::ReviewCandidate { .. } => {}
            }
        }
        // Also check graph supersession edges / MaintenanceState::Superseded.
        let edge_superseded = supersessors.contains_key(&id)
            || datagram.metadata.get(Field::MaintenanceState)
                == Some(crate::Value::MaintenanceState(MaintenanceState::Superseded));
        if edge_superseded && historical_note.is_none() {
            if req.historical_authorized && req.as_of_known.is_some() {
                historical_note = Some("historical_superseded_by_edge");
            } else {
                excluded_superseded.push(id);
                continue;
            }
        }

        // 6. Valid-time gate (when assertion applies).
        if let Some(v_ts) = as_of_valid {
            if let Some(vf) = rec
                .and_then(|r| r.temporal.valid_from.as_ref())
                .and_then(|p| p.timestamp)
            {
                if v_ts < vf {
                    excluded_not_yet_valid.push(id);
                    continue;
                }
            }
            if let Some(vu) = rec
                .and_then(|r| r.temporal.valid_until.as_ref())
                .and_then(|p| p.timestamp)
            {
                if v_ts >= vu {
                    if req.historical_authorized && req.as_of_valid.is_none() {
                        historical_note = Some("historical_expired_record");
                    } else {
                        excluded_expired.push(id);
                        continue;
                    }
                }
            }
        }

        // 7. Scoped applicability, negative applicability, and expired conditions.
        let has_requested_axis =
            req.domain.is_some() || req.repository.is_some() || req.path.is_some();
        let scopes: Vec<ApplicabilityScope> = if req.strict_scope && has_requested_axis {
            // Strict scope mode (#360): NEVER silently widen unscoped records to Global!
            rec.map(|r| r.scopes.clone()).unwrap_or_default()
        } else {
            rec.map(|r| r.scopes.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| vec![ApplicabilityScope::global()])
        };

        let mut negative_hit = false;
        let mut positive_matches: Vec<ApplicabilityScope> = Vec::new();
        let mut positive_expired_only = false;
        let mut matched_non_global_kinds: Set<ScopeKind> = Set::new();
        let mut declared_non_global_positive_kinds: Set<ScopeKind> = Set::new();

        for sc in &scopes {
            if !sc.negative && sc.kind != ScopeKind::Global {
                declared_non_global_positive_kinds.insert(sc.kind);
            }
            if !sc.matches_context(
                req.domain.as_deref(),
                req.repository.as_deref(),
                req.path.as_deref(),
            ) {
                continue;
            }
            let is_expired = match (as_of_valid, sc.expires_at) {
                (Some(v_ts), Some(exp)) => v_ts >= exp,
                _ => false,
            };
            if sc.negative {
                if !is_expired {
                    negative_hit = true;
                }
            } else if req.strict_scope && has_requested_axis && sc.kind == ScopeKind::Global {
                // In strict scope mode with an explicit non-global probe, Global scopes do not
                // satisfy the non-global constraint (#360).
                continue;
            } else if is_expired {
                positive_expired_only = true;
            } else {
                if sc.kind != ScopeKind::Global {
                    matched_non_global_kinds.insert(sc.kind);
                }
                positive_matches.push(sc.clone());
            }
        }

        if req.strict_scope && has_requested_axis && !negative_hit {
            let domain_ok =
                req.domain.is_none() || matched_non_global_kinds.contains(&ScopeKind::Domain);
            let repo_ok = req.repository.is_none()
                || matched_non_global_kinds.contains(&ScopeKind::Repository);
            let path_ok =
                req.path.is_none() || matched_non_global_kinds.contains(&ScopeKind::Path);
            let declared_ok = declared_non_global_positive_kinds
                .iter()
                .all(|k| matched_non_global_kinds.contains(k));
            if !(domain_ok && repo_ok && path_ok && declared_ok) {
                positive_matches.clear();
            }
        }

        if negative_hit {
            excluded_negative_applicability.push(id);
            continue;
        }
        if positive_matches.is_empty() {
            if positive_expired_only {
                excluded_expired.push(id);
            } else {
                excluded_out_of_scope.push(id);
            }
            continue;
        }

        // Select the most specific matching positive scope.
        positive_matches.sort_by_key(|s| std::cmp::Reverse(s.kind.specificity()));
        let matched_scope = positive_matches.remove(0);
        let specificity = matched_scope.kind.specificity();

        // 8. Independent evidence scoring (frequency / repetition_count has 0.0 weight!).
        let dims = rec.map(|r| r.dimensions.clone()).unwrap_or_default();
        let authority = effective_authority(datagram, rec);
        let confidence = effective_confidence(datagram, rec);
        let utility = clamp01(dims.measured_utility.unwrap_or(0.5));
        let freshness = clamp01(dims.freshness.unwrap_or(0.5));
        let transferability = clamp01(dims.transferability.unwrap_or(0.5));
        let support_factor = ((1.0 + f64::from(dims.support.unwrap_or(0))).ln()) / 11.0_f64.ln();
        let support_norm = clamp01(support_factor);

        let truth_evidence_score = 0.35 * authority
            + 0.25 * confidence
            + 0.15 * utility
            + 0.10 * freshness
            + 0.10 * transferability
            + 0.05 * support_norm;
        // NOTE: dims.repetition_count is intentionally multiplied by 0.0.
        let score = truth_evidence_score + f64::from(specificity) * 0.25 + lex * 0.15;

        let ctx = snap.graph.nodes.get(&id);
        let long_body_present = snap
            .graph
            .attachments
            .get(&id)
            .is_some_and(|atts| atts.iter().any(|a| a.kind == "long_body"));

        candidates.push(CandidateEval {
            node_id: id,
            payload: datagram.payload.clone(),
            topic_key: rec.and_then(|r| r.topic_key.clone()),
            matched_scope,
            specificity,
            score,
            historical_note,
            dimensions: dims,
            temporal: rec.map(|r| r.temporal.clone()).unwrap_or_default(),
            status: rec.map(|r| r.status.clone()).unwrap_or_default(),
            source_text: snap.graph.sources.get(&datagram.source).cloned(),
            provenance: ctx.map(|c| c.provenance.clone()).unwrap_or_default(),
            long_body_present,
        });
    }

    // 9. Scoped exception resolution per topic_key:
    // Higher specificity (Path > Repository > Domain > Global) overrides lower specificity
    // on the same topic_key, while keeping overridden general preferences inspectable.
    let mut max_spec_by_topic: Map<String, u8> = Map::new();
    for c in &candidates {
        if let Some(ref tk) = c.topic_key {
            let entry = max_spec_by_topic.entry(tk.clone()).or_insert(0);
            if c.specificity > *entry {
                *entry = c.specificity;
            }
        }
    }

    let mut active_candidates = Vec::new();
    let mut overridden_preferences = Vec::new();
    for c in candidates {
        if let Some(ref tk) = c.topic_key {
            let max_s = max_spec_by_topic.get(tk).copied().unwrap_or(0);
            if c.specificity < max_s {
                overridden_preferences.push(json!({
                    "node_id": c.node_id,
                    "topic_key": tk,
                    "scope": c.matched_scope,
                    "overridden_by_specificity": max_s,
                    "payload": c.payload,
                }));
                continue;
            }
        }
        active_candidates.push(c);
    }

    // Deterministic ranking: score descending, then node_id ascending.
    active_candidates.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    // 10. Tight-budget contradiction preservation:
    // Ensure contradictions involving top hits are NEVER silently dropped!
    let limit = req.limit.unwrap_or(active_candidates.len().max(1));
    let mut selected: Vec<CandidateEval> = active_candidates.iter().take(limit).cloned().collect();
    let mut selected_ids: Set<u32> = selected.iter().map(|c| c.node_id).collect();

    if limit >= 2 && !selected.is_empty() {
        let mut needed_counter: Option<CandidateEval> = None;
        for hit in &selected {
            if let Some(contras) = active_contradictions.get(&hit.node_id) {
                for (cid, _) in contras {
                    if !selected_ids.contains(cid) {
                        if let Some(found) = active_candidates.iter().find(|c| c.node_id == *cid) {
                            needed_counter = Some(found.clone());
                            break;
                        }
                    }
                }
            }
            if needed_counter.is_some() {
                break;
            }
        }
        if let Some(counter) = needed_counter {
            if selected.len() == limit {
                if let Some(removed) = selected.pop() {
                    selected_ids.remove(&removed.node_id);
                }
            }
            selected_ids.insert(counter.node_id);
            selected.push(counter);
        }
    }

    // Build visible contradiction disclosures (present even when limit == 1!).
    let mut visible_contradictions = Vec::new();
    let mut seen_pairs: Set<(u32, u32)> = Set::new();
    let mut items = Vec::with_capacity(selected.len());

    for c in &selected {
        let mut item_contras = Vec::new();
        if let Some(contras) = active_contradictions.get(&c.node_id) {
            for (other_id, reason) in contras {
                // Respect sensitivity/redaction on contradicting peer too.
                let other_permitted = snap.records.get(other_id).is_some_and(|d| {
                    d.payload != "[REDACTED]"
                        && req.max_sensitivity.is_none_or(|ms| {
                            effective_sensitivity(d, snap.graph.bitemporal.get(other_id))
                                .is_some_and(|s| s <= ms)
                        })
                });
                if !other_permitted {
                    continue;
                }
                let other_payload = snap
                    .records
                    .get(other_id)
                    .map(|d| d.payload.clone())
                    .unwrap_or_default();
                item_contras.push(json!({
                    "contradicting_node_id": other_id,
                    "reason": reason,
                    "in_result_set": selected_ids.contains(other_id),
                    "payload_preview": other_payload,
                }));
                let pair = (c.node_id.min(*other_id), c.node_id.max(*other_id));
                if seen_pairs.insert(pair) {
                    visible_contradictions.push(json!({
                        "node_a": pair.0,
                        "node_b": pair.1,
                        "reason": reason,
                    }));
                }
            }
        }

        items.push(json!({
            "node_id": c.node_id,
            "revision": commit,
            "payload": c.payload,
            "topic_key": c.topic_key,
            "score": (c.score * 10_000.0).round() / 10_000.0,
            "matched_scope": c.matched_scope,
            "specificity": c.specificity,
            "temporal": c.temporal,
            "dimensions": c.dimensions,
            "status": c.status,
            "historical_note": c.historical_note,
            "provenance": {
                "source": c.source_text,
                "context_provenance": c.provenance,
                "long_body_present": c.long_body_present,
            },
            "contradiction_visible": !item_contras.is_empty(),
            "contradictions": item_contras,
        }));
    }

    // 11. Distinguish explicit dependency review candidates from invalidation and citations.
    // Enforce max_sensitivity on both dependent and premise nodes so restricted IDs never leak (#308 Contract 4).
    let mut review_candidates = Vec::new();
    let mut non_propagating_citations = Vec::new();
    let node_permitted = |nid: u32| -> bool {
        let Some(rec) = snap.records.get(&nid) else {
            return false;
        };
        if rec.payload == "[REDACTED]" {
            return false;
        }
        match req.max_sensitivity {
            None => true,
            Some(max_s) => rec
                .metadata
                .get(Field::Sensitivity)
                .map(|v| v.logical())
                .is_some_and(|s| s <= max_s),
        }
    };
    if req.include_review_candidates && !withdrawn_or_invalidated_premises.is_empty() {
        for (&id, ctx) in &snap.graph.nodes {
            if withdrawn_or_invalidated_premises.contains(&id) || !node_permitted(id) {
                continue;
            }
            for e in &ctx.edges {
                if !withdrawn_or_invalidated_premises.contains(&e.target) || !node_permitted(e.target) {
                    continue;
                }
                let kind = EdgeKind::classify(&e.kind);
                if kind.propagates_dependency() {
                    review_candidates.push(json!({
                        "node_id": id,
                        "premise_id": e.target,
                        "edge_kind": kind.canonical_name(),
                        "disposition": "review_candidate",
                        "automatically_invalidated": false,
                    }));
                } else if matches!(kind, EdgeKind::InformedBy | EdgeKind::SupportedBy | EdgeKind::VerifiedBy | EdgeKind::Unknown(_)) {
                    non_propagating_citations.push(json!({
                        "node_id": id,
                        "referenced_id": e.target,
                        "edge_kind": kind.canonical_name(),
                        "propagates_review": false,
                    }));
                }
            }
        }
    }

    bytes_read += serde_json::to_vec(&snap.graph).map(|v| v.len()).unwrap_or(0);

    Ok(json!({
        "schema_version": 1,
        "wire_version": VERSION,
        "revision": commit,
        "query_coordinates": {
            "as_of_valid": as_of_valid,
            "as_of_known": req.as_of_known,
            "now": now_ts,
            "domain": req.domain,
            "repository": req.repository,
            "path": req.path,
            "strict_scope": req.strict_scope,
            "historical_authorized": req.historical_authorized,
            "max_sensitivity": req.max_sensitivity,
            "limit": req.limit,
        },
        "scoring_policy": {
            "frequency_weight": 0.0,
            "frequency_establishes_truth": false,
            "independent_dimensions": [
                "authority",
                "confidence",
                "support",
                "freshness",
                "sensitivity",
                "transferability",
                "measured_utility"
            ],
        },
        "items": items,
        "overridden_general_preferences": overridden_preferences,
        "visible_contradictions": visible_contradictions,
        "invalidated_premises": withdrawn_or_invalidated_premises.iter().copied().collect::<Vec<_>>(),
        "review_candidates": review_candidates,
        "non_propagating_citations": non_propagating_citations,
        "exclusions": {
            "suppressed_redacted": suppressed_redacted,
            "suppressed_sensitivity": suppressed_sensitivity,
            "suppressed_retention": suppressed_retention,
            "suppressed_withdrawn": suppressed_withdrawn,
            "excluded_late_evidence": excluded_late_evidence,
            "excluded_unknown_known_time": excluded_unknown_known_time,
            "excluded_negative_applicability": excluded_negative_applicability,
            "excluded_expired": excluded_expired,
            "excluded_not_yet_valid": excluded_not_yet_valid,
            "excluded_out_of_scope": excluded_out_of_scope,
            "excluded_superseded": excluded_superseded,
        },
        "measured_io": {
            "blobs_read": blobs_read,
            "bytes_read": bytes_read,
            "nodes_scanned": snap.records.len(),
            "archive_tier_checked": archive_tier_checked,
        }
    }))
}
