//! Read-only reverse-dependency review query comparing two explicit Git revisions (#102).
//!
//! Answers: "what changed, which decisions depend on it, and why should I review them?"
//! Strictly read-only: zero writes, zero background scans, zero work creation, zero
//! decision reversal, zero authority changes, zero automatic remediation.

use crate::{
    edges::EdgeKind,
    retrieval::{
        evaluate_evidence_freshness, inspect_untrusted_text, EvidenceFreshnessInput,
        DEFAULT_STALE_AFTER_SECS,
    },
    store::{git, revision, Attention, Edge, Snapshot},
    Datagram, Field, MaintenanceState, NodeKind, VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};

type Result<T> = std::result::Result<T, String>;

const DEFAULT_MAX_DEPTH: usize = 8;
const DEFAULT_MAX_VISITS: usize = 1024;
const DEFAULT_MAX_BYTES: usize = 65_536;
const DEFAULT_LIMIT: usize = 50;
const MAX_SENSITIVITY_CODE: u8 = 3;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceObservationInput {
    pub node_id: u32,
    pub capture_time: u64,
    pub source_identity: String,
    #[serde(default)]
    pub captured_content_sha256: Option<String>,
    #[serde(default)]
    pub captured_passage_sha256: Option<String>,
    #[serde(default)]
    pub observed_source_path: Option<String>,
    #[serde(default)]
    pub observed_content_text: Option<String>,
    #[serde(default)]
    pub observed_passage_text: Option<String>,
    #[serde(default)]
    pub last_observation_time: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    pub from_rev: String,
    pub to_rev: String,
    #[serde(default)]
    pub now: Option<u64>,
    #[serde(default)]
    pub stale_after_secs: Option<u64>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_visits: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub after: Option<u32>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub evidence_observations: Vec<EvidenceObservationInput>,
}

#[derive(Clone, Debug)]
struct ChangedClaim {
    node_id: u32,
    change_kinds: Set<&'static str>,
    correction_reasons: Vec<String>,
    current_successors: Vec<u32>,
    disputed_with: Vec<u32>,
    evidence_detail: Option<Value>,
}

#[derive(Clone, Debug)]
struct WitnessHop {
    from_id: u32,
    to_id: u32,
    edge_kind: String,
    canonical_kind: String,
    reason: Option<String>,
    asserted_by: Option<String>,
    evidence_ref: Option<String>,
    source_revision: Option<String>,
}

#[derive(Clone, Debug)]
struct CandidateHit {
    candidate_id: u32,
    is_decision: bool,
    hop_depth: usize,
    assumption_id: u32,
    witness_path: Vec<WitnessHop>,
    change_kinds: Set<&'static str>,
    correction_reasons: Vec<String>,
    current_successors: Vec<u32>,
    disputed_with: Vec<u32>,
}

fn is_permitted(datagram: &Datagram, max_sensitivity: Option<u8>) -> bool {
    match max_sensitivity {
        None => true,
        Some(max_s) => {
            datagram.payload != "[REDACTED]"
                && datagram
                    .metadata
                    .get(Field::Sensitivity)
                    .is_some_and(|v| v.code() <= max_s)
        }
    }
}

fn is_quarantined_untrusted(snap: &Snapshot, id: u32) -> bool {
    let Some(node) = snap.records.get(&id) else {
        return false;
    };
    let src = snap.graph.sources.get(&node.source).map(String::as_str);
    let prov = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
    let env = inspect_untrusted_text(&node.payload, None, src, prov);
    env["quarantined"].as_bool().unwrap_or(false)
}

fn revision_relation(from_oid: &str, to_oid: &str) -> (String, Option<String>) {
    if from_oid == to_oid {
        return ("equal".into(), Some(from_oid.to_owned()));
    }
    if git(&["merge-base", "--is-ancestor", from_oid, to_oid], &[]).is_ok() {
        return ("ancestor".into(), Some(from_oid.to_owned()));
    }
    if git(&["merge-base", "--is-ancestor", to_oid, from_oid], &[]).is_ok() {
        return ("reverse_ancestor".into(), Some(to_oid.to_owned()));
    }
    let mb = git(&["merge-base", from_oid, to_oid], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    ("divergent".into(), mb)
}

fn collect_supersessors(snap: &Snapshot, max_sensitivity: Option<u8>) -> Map<u32, Vec<u32>> {
    let mut map: Map<u32, Vec<u32>> = Map::new();
    for (&id, ctx) in &snap.graph.nodes {
        let Some(rec) = snap.records.get(&id) else {
            continue;
        };
        if !is_permitted(rec, max_sensitivity) {
            continue;
        }
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind).is_supersession() {
                map.entry(e.target).or_default().push(id);
            }
        }
    }
    for v in map.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    map
}

fn collect_contradictions(snap: &Snapshot, max_sensitivity: Option<u8>) -> Map<u32, Set<u32>> {
    let mut map: Map<u32, Set<u32>> = Map::new();
    for (&id, ctx) in &snap.graph.nodes {
        let Some(rec) = snap.records.get(&id) else {
            continue;
        };
        if !is_permitted(rec, max_sensitivity) {
            continue;
        }
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind).is_contradiction() {
                if snap
                    .records
                    .get(&e.target)
                    .is_some_and(|t| is_permitted(t, max_sensitivity))
                {
                    map.entry(id).or_default().insert(e.target);
                    map.entry(e.target).or_default().insert(id);
                }
            }
        }
    }
    map
}

fn resolve_terminal_successors(
    snap: &Snapshot,
    superseded_by: &Map<u32, Vec<u32>>,
    start: u32,
) -> Vec<u32> {
    let mut terminals = Set::new();
    let mut stack = vec![start];
    let mut visited = Set::new();
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(nexts) = superseded_by.get(&cur) {
            let live: Vec<u32> = nexts
                .iter()
                .copied()
                .filter(|nid| {
                    snap.records
                        .get(nid)
                        .is_some_and(|r| r.payload != "[REDACTED]")
                        && !matches!(
                            snap.graph.attention.get(nid),
                            Some(Attention::Dismissed | Attention::Resolved)
                        )
                })
                .collect();
            if !live.is_empty() {
                for n in live {
                    stack.push(n);
                }
                continue;
            }
        }
        if cur != start {
            terminals.insert(cur);
        }
    }
    terminals.into_iter().collect()
}

/// Compare two explicit Git revisions and return decisions/dependents worth reviewing (#102).
pub fn review_dependencies(req: &ReviewRequest) -> Result<Value> {
    if let Some(max_s) = req.max_sensitivity {
        if max_s > MAX_SENSITIVITY_CODE {
            return Err(format!(
                "invalid max_sensitivity {max_s} (expected 0..={MAX_SENSITIVITY_CODE})"
            ));
        }
    }
    let from_oid = revision(&req.from_rev)?;
    let to_oid = revision(&req.to_rev)?;
    let (rev_rel, merge_base) = revision_relation(&from_oid, &to_oid);

    let from_snap = Snapshot::load(&from_oid)?;
    let to_snap = Snapshot::load(&to_oid)?;

    let max_depth = req.max_depth.unwrap_or(DEFAULT_MAX_DEPTH).max(1);
    let max_visits = req.max_visits.unwrap_or(DEFAULT_MAX_VISITS).max(1);
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_BYTES).max(512);
    let limit = req.limit.unwrap_or(DEFAULT_LIMIT).max(1);
    let stale_after = req.stale_after_secs.unwrap_or(DEFAULT_STALE_AFTER_SECS);

    let from_sup = collect_supersessors(&from_snap, req.max_sensitivity);
    let to_sup = collect_supersessors(&to_snap, req.max_sensitivity);
    let from_con = collect_contradictions(&from_snap, req.max_sensitivity);
    let to_con = collect_contradictions(&to_snap, req.max_sensitivity);

    // Map owner-supplied #85 evidence observations by node_id.
    let mut obs_map: Map<u32, &EvidenceObservationInput> = Map::new();
    for obs in &req.evidence_observations {
        obs_map.insert(obs.node_id, obs);
    }

    let mut all_ids: Set<u32> = Set::new();
    all_ids.extend(from_snap.records.keys().copied());
    all_ids.extend(to_snap.records.keys().copied());

    let mut changed_claims: Map<u32, ChangedClaim> = Map::new();
    let mut age_signals: Vec<Value> = Vec::new();
    let mut untrusted_ignored_count = 0usize;

    for id in all_ids {
        let from_rec = from_snap.records.get(&id);
        let to_rec = to_snap.records.get(&id);

        // Enforce #83/#84 disclosure: if restricted at either revision, do not expose or analyze as visible claim.
        let from_ok = from_rec.is_none_or(|r| is_permitted(r, req.max_sensitivity));
        let to_ok = to_rec.is_none_or(|r| is_permitted(r, req.max_sensitivity));
        if !from_ok || !to_ok {
            continue;
        }

        // Untrusted prompt-injection instructions cannot trigger dependency propagation.
        if is_quarantined_untrusted(&to_snap, id) {
            untrusted_ignored_count += 1;
            continue;
        }

        let mut change_kinds: Set<&'static str> = Set::new();
        let mut correction_reasons: Vec<String> = Vec::new();
        let mut evidence_detail: Option<Value> = None;

        // 1. Missing evidence: deleted or redacted between from_rev and to_rev.
        match (from_rec, to_rec) {
            (Some(_), None) => {
                change_kinds.insert("missing_evidence");
            }
            (Some(fr), Some(tr)) if fr.payload != "[REDACTED]" && tr.payload == "[REDACTED]" => {
                change_kinds.insert("missing_evidence");
            }
            (Some(fr), Some(tr)) => {
                let from_src = from_snap.graph.sources.get(&fr.source);
                let to_src = to_snap.graph.sources.get(&tr.source);
                if fr.payload != tr.payload || from_src != to_src {
                    change_kinds.insert("changed_evidence");
                }
                let was_sup = fr.metadata.get(Field::MaintenanceState)
                    == Some(MaintenanceState::Superseded.into());
                let now_sup = tr.metadata.get(Field::MaintenanceState)
                    == Some(MaintenanceState::Superseded.into());
                if !was_sup && now_sup {
                    change_kinds.insert("explicit_correction");
                }
            }
            (None, Some(_)) => {}
            (None, None) => {}
        }

        // 2. Explicit correction: new supersedes/corrects edge targeting `id` in to_rev.
        let old_sups: Set<u32> = from_sup
            .get(&id)
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();
        let new_sups: Set<u32> = to_sup
            .get(&id)
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();
        if !new_sups.is_subset(&old_sups) {
            change_kinds.insert("explicit_correction");
            for &sup_id in new_sups.difference(&old_sups) {
                if let Some(ctx) = to_snap.graph.nodes.get(&sup_id) {
                    for e in &ctx.edges {
                        if e.target == id && EdgeKind::classify(&e.kind).is_supersession() {
                            if let Some(ref r) = e.reason {
                                correction_reasons.push(r.clone());
                            }
                        }
                    }
                }
            }
        }

        // 3. Unresolved dispute: new contradicts/disputes edge or branching supersession (>=2 live successors).
        let current_successors = resolve_terminal_successors(&to_snap, &to_sup, id);
        let old_cons = from_con.get(&id).cloned().unwrap_or_default();
        let new_cons = to_con.get(&id).cloned().unwrap_or_default();
        let mut disputed_with: Set<u32> = Set::new();
        if !new_cons.is_subset(&old_cons) {
            change_kinds.insert("unresolved_dispute");
            disputed_with.extend(new_cons.iter().copied());
        }
        if current_successors.len() >= 2 {
            change_kinds.insert("unresolved_dispute");
            disputed_with.extend(current_successors.iter().copied());
        }

        // 4. Owner-supplied #85 evidence freshness observation.
        if let Some(obs) = obs_map.get(&id) {
            let now = req.now.unwrap_or(obs.capture_time);
            let eval = evaluate_evidence_freshness(&EvidenceFreshnessInput {
                capture_time: obs.capture_time,
                now,
                stale_after_secs: stale_after,
                source_identity: obs.source_identity.clone(),
                captured_content_sha256: obs.captured_content_sha256.clone(),
                captured_passage_sha256: obs.captured_passage_sha256.clone(),
                observed_source_path: obs.observed_source_path.clone(),
                observed_content_bytes: obs
                    .observed_content_text
                    .as_ref()
                    .map(|s| s.as_bytes().to_vec()),
                observed_passage_bytes: obs
                    .observed_passage_text
                    .as_ref()
                    .map(|s| s.as_bytes().to_vec()),
                last_observation_time: obs.last_observation_time,
            });
            match eval["evidence_status"].as_str() {
                Some("changed_cited_passage") => {
                    change_kinds.insert("changed_evidence");
                }
                Some("unverified_missing") => {
                    change_kinds.insert("missing_evidence");
                }
                // `changed_outside_citation`, `unchanged`, `unchanged_relocated` NEVER invalidate!
                _ => {
                    if eval["age_flagged_stale"].as_bool().unwrap_or(false) {
                        age_signals.push(json!({
                            "node_id": id,
                            "age_secs": eval["age_secs"],
                            "age_freshness": eval["age_freshness"],
                            "triggers_invalidation": false
                        }));
                    }
                }
            }
            evidence_detail = Some(eval);
        }

        if !change_kinds.is_empty() {
            changed_claims.insert(
                id,
                ChangedClaim {
                    node_id: id,
                    change_kinds,
                    correction_reasons,
                    current_successors,
                    disputed_with: disputed_with.into_iter().collect(),
                    evidence_detail,
                },
            );
        }
    }

    // Build reverse declared-dependency adjacency strictly from `depends_on` / `requires` and `derived_from`.
    // Never follow `informed_by`, `cites`, `supported_by`, `verified_by`, or unknown kinds.
    let mut rev_deps: Map<u32, Vec<(u32, Edge)>> = Map::new();
    let mut add_dep_edges = |snap: &Snapshot, only_missing_targets: bool| {
        for (&src_id, ctx) in &snap.graph.nodes {
            // Untrusted quarantined nodes cannot propagate dependency review.
            if is_quarantined_untrusted(snap, src_id) {
                continue;
            }
            for e in &ctx.edges {
                let kind = EdgeKind::classify(&e.kind);
                if !kind.propagates_dependency() {
                    continue;
                }
                if only_missing_targets && to_snap.records.contains_key(&e.target) {
                    continue;
                }
                let list = rev_deps.entry(e.target).or_default();
                if !list.iter().any(|(s, existing)| *s == src_id && existing.kind == e.kind) {
                    list.push((src_id, e.clone()));
                }
            }
        }
    };
    add_dep_edges(&to_snap, false);
    add_dep_edges(&from_snap, true);
    for list in rev_deps.values_mut() {
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.kind.cmp(&b.1.kind)));
    }

    // Reverse BFS from each changed claim, tracking depth, visits, cycles, diamonds, and restricted intermediates.
    let mut depth_bound_hit = false;
    let mut visit_bound_hit = false;
    let mut cycle_detected = false;
    let mut restricted_intermediates_encountered = false;
    let mut total_visits = 0usize;

    // Best candidate hit per (candidate_id, assumption_id) — keeps shortest deterministic witness path for diamonds.
    let mut best_hits: Map<(u32, u32), CandidateHit> = Map::new();

    for (&assumption_id, claim) in &changed_claims {
        let mut visited_for_root: Set<u32> = Set::new();
        visited_for_root.insert(assumption_id);
        let mut queue: VecDeque<(u32, usize, Vec<WitnessHop>)> = VecDeque::new();
        queue.push_back((assumption_id, 0, Vec::new()));

        while let Some((curr, depth, path_rev)) = queue.pop_front() {
            if total_visits >= max_visits {
                visit_bound_hit = true;
                break;
            }
            let Some(dependents) = rev_deps.get(&curr) else {
                continue;
            };
            if depth >= max_depth {
                if !dependents.is_empty() {
                    depth_bound_hit = true;
                }
                continue;
            }

            for (dep_id, edge) in dependents {
                if total_visits >= max_visits {
                    visit_bound_hit = true;
                    break;
                }
                total_visits += 1;

                // Check cycle on current path.
                if *dep_id == assumption_id || path_rev.iter().any(|h| h.from_id == *dep_id) {
                    cycle_detected = true;
                    continue;
                }

                // Check disclosure (#83/#84) on dependent / intermediate node.
                let dep_rec = to_snap
                    .records
                    .get(dep_id)
                    .or_else(|| from_snap.records.get(dep_id));
                let permitted = dep_rec.is_some_and(|r| is_permitted(r, req.max_sensitivity));
                if !permitted {
                    // Fail closed: do NOT traverse through restricted intermediate and do NOT leak its ID or payload.
                    restricted_intermediates_encountered = true;
                    continue;
                }

                let mut next_path = path_rev.clone();
                let kind = EdgeKind::classify(&edge.kind);
                next_path.push(WitnessHop {
                    from_id: *dep_id,
                    to_id: curr,
                    edge_kind: edge.kind.clone(),
                    canonical_kind: kind.canonical_name().to_owned(),
                    reason: edge.reason.clone(),
                    asserted_by: edge.asserted_by.clone(),
                    evidence_ref: edge.evidence_ref.clone(),
                    source_revision: edge.source_revision.clone(),
                });

                let next_depth = depth + 1;
                let is_decision = dep_rec.is_some_and(|r| {
                    r.metadata.get(Field::NodeKind) == Some(NodeKind::Decision.into())
                });

                // Reverse path so witness_path reads: candidate -> ... -> assumption.
                let mut witness_forward = next_path.clone();
                witness_forward.reverse();

                let key = (*dep_id, assumption_id);
                let replace = match best_hits.get(&key) {
                    None => true,
                    Some(existing) => next_depth < existing.hop_depth,
                };
                if replace {
                    best_hits.insert(
                        key,
                        CandidateHit {
                            candidate_id: *dep_id,
                            is_decision,
                            hop_depth: next_depth,
                            assumption_id,
                            witness_path: witness_forward,
                            change_kinds: claim.change_kinds.clone(),
                            correction_reasons: claim.correction_reasons.clone(),
                            current_successors: claim.current_successors.clone(),
                            disputed_with: claim.disputed_with.clone(),
                        },
                    );
                }

                if visited_for_root.insert(*dep_id) {
                    queue.push_back((*dep_id, next_depth, next_path));
                }
            }
        }
    }

    // Stable deterministic ordering: (hop_depth, candidate_id, assumption_id).
    let mut ordered: Vec<CandidateHit> = best_hits.into_values().collect();
    ordered.sort_by(|a, b| {
        a.hop_depth
            .cmp(&b.hop_depth)
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
            .then_with(|| a.assumption_id.cmp(&b.assumption_id))
    });

    // Apply pagination cursor (`after` = last seen candidate_id).
    if let Some(cursor) = req.after {
        ordered.retain(|c| c.candidate_id > cursor);
    }

    let total_candidates_after_cursor = ordered.len();
    let mut page_truncated = false;
    let mut byte_bound_hit = false;
    let mut selected_json: Vec<Value> = Vec::new();
    let mut running_bytes = 512usize; // conservative envelope overhead

    for hit in ordered {
        if selected_json.len() >= limit {
            page_truncated = true;
            break;
        }
        let cand_rec = to_snap
            .records
            .get(&hit.candidate_id)
            .or_else(|| from_snap.records.get(&hit.candidate_id));
        let orig_rec = from_snap.records.get(&hit.assumption_id);
        let new_rec = to_snap.records.get(&hit.assumption_id);
        let kinds_vec: Vec<&str> = hit.change_kinds.iter().copied().collect();

        let witness_json: Vec<Value> = hit
            .witness_path
            .iter()
            .map(|h| {
                json!({
                    "from": h.from_id,
                    "to": h.to_id,
                    "edge_kind": h.edge_kind,
                    "canonical_kind": h.canonical_kind,
                    "reason": h.reason,
                    "asserted_by": h.asserted_by,
                    "evidence_ref": h.evidence_ref,
                    "source_revision": h.source_revision,
                })
            })
            .collect();

        let reason_summary = if !hit.correction_reasons.is_empty() {
            hit.correction_reasons.join("; ")
        } else {
            format!(
                "Declared dependency on node {} affected by {}",
                hit.assumption_id,
                kinds_vec.join(", ")
            )
        };

        let item = json!({
            "candidate_id": hit.candidate_id,
            "is_decision": hit.is_decision,
            "candidate_payload": cand_rec.map(|r| r.payload.as_str()),
            "hop_depth": hit.hop_depth,
            "direct": hit.hop_depth == 1,
            "transitive": hit.hop_depth > 1,
            "assumption_id": hit.assumption_id,
            "original_assumption": {
                "revision": from_oid,
                "payload": orig_rec.map(|r| r.payload.as_str()),
                "source": orig_rec.and_then(|r| from_snap.graph.sources.get(&r.source)),
            },
            "changed_source": {
                "revision": to_oid,
                "payload": new_rec.map(|r| r.payload.as_str()),
                "source": new_rec.and_then(|r| to_snap.graph.sources.get(&r.source)),
                "current_successors": hit.current_successors,
                "disputed_with": hit.disputed_with,
            },
            "change_kinds": kinds_vec,
            "reason": reason_summary,
            "witness_path": witness_json,
            "review_only": true,
            "decision_reversed": false,
            "authority_changed": false,
        });

        let item_bytes = serde_json::to_string(&item)
            .map_err(|_| "encode review item")?
            .len();
        if running_bytes + item_bytes > max_bytes {
            byte_bound_hit = true;
            break;
        }
        running_bytes += item_bytes;
        selected_json.push(item);
    }

    let next_after = if page_truncated || byte_bound_hit {
        selected_json
            .last()
            .and_then(|v| v["candidate_id"].as_u64())
            .map(|x| x as u32)
    } else {
        None
    };

    let changed_assumptions_json: Vec<Value> = changed_claims
        .values()
        .map(|c| {
            let kinds: Vec<&str> = c.change_kinds.iter().copied().collect();
            json!({
                "node_id": c.node_id,
                "change_kinds": kinds,
                "correction_reasons": c.correction_reasons,
                "current_successors": c.current_successors,
                "disputed_with": c.disputed_with,
                "evidence_freshness": c.evidence_detail,
            })
        })
        .collect();

    let mut partial_reasons = Vec::new();
    if depth_bound_hit {
        partial_reasons.push("max_depth_bound_reached");
    }
    if visit_bound_hit {
        partial_reasons.push("max_visits_bound_reached");
    }
    if byte_bound_hit {
        partial_reasons.push("max_bytes_bound_reached");
    }
    if page_truncated {
        partial_reasons.push("page_limit_reached");
    }
    if restricted_intermediates_encountered {
        partial_reasons.push("restricted_intermediates_omitted");
    }
    let partial = !partial_reasons.is_empty();

    Ok(json!({
        "version": VERSION,
        "read_only": true,
        "decision_reversed": false,
        "authority_changed": false,
        "from_revision": from_oid,
        "to_revision": to_oid,
        "revision_relation": rev_rel,
        "merge_base": merge_base,
        "max_sensitivity": req.max_sensitivity,
        "untrusted_ignored_count": untrusted_ignored_count,
        "changed_assumptions": changed_assumptions_json,
        "age_signals": age_signals,
        "review_candidates": selected_json,
        "coverage": {
            "complete": !partial,
            "partial": partial,
            "partial_reasons": partial_reasons,
            "depth_bound_hit": depth_bound_hit,
            "visit_bound_hit": visit_bound_hit,
            "byte_bound_hit": byte_bound_hit,
            "page_truncated": page_truncated,
            "cycle_detected": cycle_detected,
            "restricted_intermediates_encountered": restricted_intermediates_encountered,
            "visits_used": total_visits,
            "max_depth": max_depth,
            "max_visits": max_visits,
            "max_bytes": max_bytes,
            "bytes_estimated": running_bytes,
        },
        "pagination": {
            "limit": limit,
            "after": req.after,
            "next_after": next_after,
            "total_candidates_after_cursor": total_candidates_after_cursor,
        }
    }))
}
