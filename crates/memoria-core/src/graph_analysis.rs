//! Bounded graph structural analysis, strict integrity vs advisory maintenance
//! separation, and report-only maintenance convergence (#223).
//!
//! Operates strictly at pinned accepted revisions over `Snapshot::load` (both
//! v2 flat and Glacier stores), separates exact structural `integrity_errors`
//! from impact-weighted report-only `review_candidates`, excludes non-semantic
//! bookkeeping/navigation/decoy-hub edges from semantic paths by default, and
//! never auto-merges or mutates canonical memory.
#![forbid(unsafe_code)]

use crate::{
    archive::inspect_index,
    bitemporal::is_withdrawn_current,
    codec::sha256_hex,
    derived_views::{resolve_independent_origins, ClaimSourceSpan},
    edges::EdgeKind,
    engine::AuxiliaryRecord,
    epistemic::{
        build_graph_origin_lineage, discover_semantic_contradictions_in_snapshot,
        list_disputes_in_snapshot, node_labels_lower, node_timestamp_i64,
        verify_accepted_ancestry, DisputeQuery, SemanticContradictionRequest,
    },
    glacier_cli::is_glacier_commit,
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    retrieval::{tokenize, DEFAULT_STALE_AFTER_SECS},
    store::{cat_file_batch, git, parse_aux_path, revision, Graph, Snapshot},
    Confidence, Datagram, DerivationKind, Field, NodeKind, References, SourceValue, TemporalKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::{
    cmp::Ordering,
    collections::{BTreeMap as Map, BTreeSet as Set, VecDeque},
    time::Instant,
};

type Result<T> = std::result::Result<T, String>;

pub const GRAPH_ANALYSIS_SCHEMA_VERSION: &str = "memoria.graph_analysis.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSemanticClass {
    Dependency,
    Citation,
    Derivation,
    Membership,
    ConflictRevision,
    Bookkeeping,
    Navigation,
    Aggregate,
}

impl EdgeSemanticClass {
    pub fn is_semantic(self) -> bool {
        matches!(
            self,
            Self::Dependency
                | Self::Citation
                | Self::Derivation
                | Self::Membership
                | Self::ConflictRevision
        )
    }
}

/// Classify an edge string into a semantic or non-semantic bookkeeping/navigation class (#223).
pub fn classify_edge_semantic(kind: &str) -> EdgeSemanticClass {
    let low = kind.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "bookkeeping" | "audit_log" | "index_entry" | "administrative" | "admin_hub" | "heartbeat"
    ) {
        return EdgeSemanticClass::Bookkeeping;
    }
    if matches!(
        low.as_str(),
        "navigation" | "nav" | "next" | "prev" | "toc" | "see_also_nav" | "breadcrumb"
    ) {
        return EdgeSemanticClass::Navigation;
    }
    if matches!(
        low.as_str(),
        "aggregate" | "rollup" | "collection_hub" | "folder_hub" | "tag_hub"
    ) {
        return EdgeSemanticClass::Aggregate;
    }
    if matches!(low.as_str(), "member_of" | "part_of" | "belongs_to" | "contains") {
        return EdgeSemanticClass::Membership;
    }
    match EdgeKind::classify(&low) {
        EdgeKind::DependsOn => EdgeSemanticClass::Dependency,
        EdgeKind::DerivedFrom => EdgeSemanticClass::Derivation,
        EdgeKind::SupportedBy | EdgeKind::InformedBy | EdgeKind::VerifiedBy => {
            EdgeSemanticClass::Citation
        }
        EdgeKind::Supersedes
        | EdgeKind::Contradicts
        | EdgeKind::Challenges
        | EdgeKind::ProposesResolution
        | EdgeKind::Resolves
        | EdgeKind::Reopens
        | EdgeKind::PartialException
        | EdgeKind::Withdraws => EdgeSemanticClass::ConflictRevision,
        EdgeKind::Unknown(_) => EdgeSemanticClass::Citation,
    }
}

/// Detect whether a node is a synthetic bookkeeping/navigation/administrative hub node
/// that should be excluded from semantic paths unless deliberately requested (#223).
pub fn is_administrative_hub_node(snap: &Snapshot, id: u32) -> bool {
    let labels = node_labels_lower(snap, id);
    if labels.iter().any(|l| {
        matches!(
            l.as_str(),
            "meta:hub"
                | "meta:index"
                | "nav:hub"
                | "bookkeeping"
                | "administrative-hub"
                | "decoy-hub"
                | "aggregate-hub"
        )
    }) {
        return true;
    }
    snap.records.get(&id).is_some_and(|r| {
        r.metadata.get(Field::NodeKind) == Some(NodeKind::Collection.into())
            && (labels.contains("navigation") || labels.contains("index"))
    })
}

fn node_visible_fail_closed(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    if is_withdrawn_current(&snap.graph, id) || rec.payload == "[REDACTED]" {
        return false;
    }
    if let Some(max_s) = max_sensitivity {
        if !rec
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() <= max_s)
        {
            return false;
        }
    }
    if let Some(g) = grant {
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
        let sensitivity = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let boundary = SourceAccessBoundary {
            store_id: None,
            root_id: Some(format!("node:{id}")),
            project,
            is_personal,
            allowed_audiences,
            sensitivity,
            ..Default::default()
        };
        if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphAnalysisRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub include_non_semantic: bool,
    #[serde(default)]
    pub allowed_edge_classes: Option<Set<EdgeSemanticClass>>,
    #[serde(default)]
    pub neighborhood_seeds: Vec<u32>,
    #[serde(default = "default_hops")]
    pub max_hops: usize,
    #[serde(default)]
    pub path_from: Option<u32>,
    #[serde(default)]
    pub path_to: Option<u32>,
    #[serde(default = "default_centrality_cap")]
    pub centrality_node_cap: usize,
    #[serde(default = "default_max_nodes")]
    pub max_nodes: usize,
}

impl Default for GraphAnalysisRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            max_sensitivity: None,
            grant: None,
            now_unix: None,
            include_non_semantic: false,
            allowed_edge_classes: None,
            neighborhood_seeds: Vec::new(),
            max_hops: default_hops(),
            path_from: None,
            path_to: None,
            centrality_node_cap: default_centrality_cap(),
            max_nodes: default_max_nodes(),
        }
    }
}

fn default_head() -> String {
    "HEAD".into()
}
fn default_hops() -> usize {
    3
}
fn default_centrality_cap() -> usize {
    256
}
fn default_max_nodes() -> usize {
    10_000
}

/// Run bounded structural graph analysis at a pinned accepted revision (#223):
/// neighborhoods, semantic shortest paths (excluding administrative/decoy hubs by default),
/// connected components, exact Tarjan bridges & articulation points, degree/hubs,
/// bounded harmonic centrality, and label/topic cohesion density.
pub fn analyze_graph(req: &GraphAnalysisRequest) -> Result<JsonValue> {
    let started = Instant::now();
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let glacier = is_glacier_commit(&commit);
    let now = req.now_unix.unwrap_or(0);

    let mut visible: Set<u32> = Set::new();
    let mut truncated = false;
    for &id in snap.records.keys() {
        if visible.len() >= req.max_nodes {
            truncated = true;
            break;
        }
        if node_visible_fail_closed(&snap, id, req.max_sensitivity, req.grant.as_ref(), now) {
            visible.insert(id);
        }
    }

    let mut excluded_admin_hubs: Set<u32> = Set::new();
    for &id in &visible {
        if !req.include_non_semantic && is_administrative_hub_node(&snap, id) {
            excluded_admin_hubs.insert(id);
        }
    }
    let semantic_nodes: Set<u32> = visible
        .iter()
        .copied()
        .filter(|id| !excluded_admin_hubs.contains(id))
        .collect();

    let mut fwd: Map<u32, Vec<(u32, String, EdgeSemanticClass)>> = Map::new();
    let mut rev: Map<u32, Vec<(u32, String, EdgeSemanticClass)>> = Map::new();
    let mut undir: Map<u32, Set<u32>> = Map::new();
    let mut non_semantic_degree: Map<u32, usize> = Map::new();
    let mut edge_class_counts: Map<String, usize> = Map::new();

    for &id in &semantic_nodes {
        fwd.entry(id).or_default();
        rev.entry(id).or_default();
        undir.entry(id).or_default();
    }

    let mut semantic_edge_count = 0usize;
    let mut non_semantic_edge_count = 0usize;
    for &u in &visible {
        let Some(ctx) = snap.graph.nodes.get(&u) else {
            continue;
        };
        for e in &ctx.edges {
            if !visible.contains(&e.target) {
                continue;
            }
            let cls = classify_edge_semantic(&e.kind);
            *edge_class_counts
                .entry(format!("{cls:?}").to_ascii_lowercase())
                .or_insert(0) += 1;

            let class_ok = match &req.allowed_edge_classes {
                Some(allowed) => allowed.contains(&cls),
                None => req.include_non_semantic || cls.is_semantic(),
            };
            let endpoints_semantic =
                semantic_nodes.contains(&u) && semantic_nodes.contains(&e.target);

            if class_ok && endpoints_semantic && u != e.target {
                semantic_edge_count += 1;
                fwd.entry(u)
                    .or_default()
                    .push((e.target, e.kind.clone(), cls));
                rev.entry(e.target)
                    .or_default()
                    .push((u, e.kind.clone(), cls));
                undir.entry(u).or_default().insert(e.target);
                undir.entry(e.target).or_default().insert(u);
            } else {
                non_semantic_edge_count += 1;
                *non_semantic_degree.entry(u).or_insert(0) += 1;
                *non_semantic_degree.entry(e.target).or_insert(0) += 1;
            }
        }
    }

    // 1. Bounded forward & reverse neighborhoods around `neighborhood_seeds`.
    let mut neighborhoods = Map::new();
    for &seed in &req.neighborhood_seeds {
        if !semantic_nodes.contains(&seed) {
            continue;
        }
        let fwd_n = bounded_bfs(&fwd, seed, req.max_hops);
        let rev_n = bounded_bfs(&rev, seed, req.max_hops);
        neighborhoods.insert(
            seed,
            json!({
                "forward": fwd_n,
                "reverse": rev_n,
            }),
        );
    }

    // 2. Constrained semantic shortest path (excluding administrative/decoy hubs unless requested).
    let shortest_path = match (req.path_from, req.path_to) {
        (Some(src), Some(dst)) => Some(compute_shortest_path(
            &fwd,
            &semantic_nodes,
            src,
            dst,
            req.max_hops.max(16),
            &excluded_admin_hubs,
        )),
        _ => None,
    };

    // 3. Connected components (weakly connected over semantic subgraph).
    let mut comp_visited = Set::new();
    let mut components: Vec<Vec<u32>> = Vec::new();
    for &start in &semantic_nodes {
        if !comp_visited.insert(start) {
            continue;
        }
        let mut comp = vec![start];
        let mut q = VecDeque::from([start]);
        while let Some(u) = q.pop_front() {
            if let Some(nbrs) = undir.get(&u) {
                for &v in nbrs {
                    if comp_visited.insert(v) {
                        comp.push(v);
                        q.push_back(v);
                    }
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    // 4. Exact Tarjan bridges & articulation points on undirected semantic projection.
    let (bridges, articulation_points) = tarjan_bridges_and_articulation(&semantic_nodes, &undir);

    // 5. Degree / hub metrics (semantic vs non-semantic).
    let mut degree_metrics: Vec<JsonValue> = semantic_nodes
        .iter()
        .map(|&id| {
            let out_deg = fwd.get(&id).map(Vec::len).unwrap_or(0);
            let in_deg = rev.get(&id).map(Vec::len).unwrap_or(0);
            let ns_deg = non_semantic_degree.get(&id).copied().unwrap_or(0);
            json!({
                "node_id": id,
                "semantic_out_degree": out_deg,
                "semantic_in_degree": in_deg,
                "semantic_total_degree": out_deg + in_deg,
                "non_semantic_degree": ns_deg,
            })
        })
        .collect();
    degree_metrics.sort_by(|a, b| {
        b["semantic_total_degree"]
            .as_u64()
            .cmp(&a["semantic_total_degree"].as_u64())
            .then_with(|| a["node_id"].as_u64().cmp(&b["node_id"].as_u64()))
    });

    // 6. Bounded harmonic centrality (exact if within cap, explicitly labeled approximate if capped).
    let centrality_nodes: Vec<u32> = semantic_nodes
        .iter()
        .copied()
        .take(req.centrality_node_cap)
        .collect();
    let centrality_mode = if centrality_nodes.len() == semantic_nodes.len() {
        "exact"
    } else {
        "approximate_capped"
    };
    let mut centrality: Vec<(f64, u32)> = Vec::with_capacity(centrality_nodes.len());
    for &u in &centrality_nodes {
        let dists = bfs_distances(&undir, u, 8);
        let score: f64 = dists
            .into_iter()
            .filter(|&(v, d)| v != u && d > 0)
            .map(|(_, d)| 1.0 / d as f64)
            .sum();
        centrality.push(((score * 10_000.0).round() / 10_000.0, u));
    }
    centrality.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    let top_centrality: Vec<JsonValue> = centrality
        .into_iter()
        .take(25)
        .map(|(score, id)| json!({"node_id": id, "harmonic_centrality": score}))
        .collect();

    // 7. Topic / label cluster cohesion density.
    let mut label_members: Map<String, Set<u32>> = Map::new();
    for &id in &semantic_nodes {
        for lbl in node_labels_lower(&snap, id) {
            label_members.entry(lbl).or_default().insert(id);
        }
    }
    let mut topic_cohesion: Vec<JsonValue> = Vec::new();
    for (lbl, members) in label_members {
        if members.len() < 2 {
            continue;
        }
        let mut internal_edges = 0usize;
        let mut external_edges = 0usize;
        for &u in &members {
            if let Some(nbrs) = undir.get(&u) {
                for &v in nbrs {
                    if members.contains(&v) {
                        if u < v {
                            internal_edges += 1;
                        }
                    } else {
                        external_edges += 1;
                    }
                }
            }
        }
        let denom = (internal_edges + external_edges).max(1) as f64;
        let cohesion = ((internal_edges as f64 / denom) * 10_000.0).round() / 10_000.0;
        topic_cohesion.push(json!({
            "topic": lbl,
            "node_count": members.len(),
            "internal_edges": internal_edges,
            "external_edges": external_edges,
            "cohesion_ratio": cohesion,
        }));
    }
    topic_cohesion.sort_by(|a, b| {
        b["cohesion_ratio"]
            .as_f64()
            .partial_cmp(&a["cohesion_ratio"].as_f64())
            .unwrap_or(Ordering::Equal)
            .then_with(|| a["topic"].as_str().cmp(&b["topic"].as_str()))
    });

    Ok(json!({
        "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
        "revision": commit,
        "accepted_ancestry_verified": accepted_ancestry_verified,
        "glacier_store": glacier,
        "coverage": if truncated { "partial_capped" } else { "complete" },
        "visible_nodes": visible.len(),
        "semantic_nodes": semantic_nodes.len(),
        "excluded_administrative_hubs": excluded_admin_hubs.into_iter().collect::<Vec<_>>(),
        "semantic_edges": semantic_edge_count,
        "non_semantic_edges": non_semantic_edge_count,
        "edge_class_counts": edge_class_counts,
        "neighborhoods": neighborhoods,
        "shortest_path": shortest_path,
        "connected_components": {
            "count": components.len(),
            "components": components,
        },
        "bridges": bridges.into_iter().map(|(u, v)| json!([u, v])).collect::<Vec<_>>(),
        "articulation_points": articulation_points,
        "top_hubs": degree_metrics.into_iter().take(25).collect::<Vec<_>>(),
        "centrality": {
            "mode": centrality_mode,
            "evaluated_nodes": centrality_nodes.len(),
            "top": top_centrality,
        },
        "topic_cohesion": topic_cohesion,
        "isolated_valid_nodes_are_not_errors": true,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

fn bounded_bfs(
    adj: &Map<u32, Vec<(u32, String, EdgeSemanticClass)>>,
    seed: u32,
    max_hops: usize,
) -> Vec<JsonValue> {
    let mut visited = Set::from([seed]);
    let mut q = VecDeque::from([(seed, 0usize)]);
    let mut out = Vec::new();
    while let Some((u, depth)) = q.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(edges) = adj.get(&u) {
            for (v, kind, cls) in edges {
                if visited.insert(*v) {
                    out.push(json!({
                        "node_id": v,
                        "via_node": u,
                        "hop": depth + 1,
                        "edge_kind": kind,
                        "edge_class": cls,
                    }));
                    q.push_back((*v, depth + 1));
                }
            }
        }
    }
    out
}

fn bfs_distances(undir: &Map<u32, Set<u32>>, start: u32, max_depth: usize) -> Map<u32, usize> {
    let mut dist = Map::from([(start, 0usize)]);
    let mut q = VecDeque::from([start]);
    while let Some(u) = q.pop_front() {
        let d = dist[&u];
        if d >= max_depth {
            continue;
        }
        if let Some(nbrs) = undir.get(&u) {
            for &v in nbrs {
                if !dist.contains_key(&v) {
                    dist.insert(v, d + 1);
                    q.push_back(v);
                }
            }
        }
    }
    dist
}

fn compute_shortest_path(
    fwd: &Map<u32, Vec<(u32, String, EdgeSemanticClass)>>,
    nodes: &Set<u32>,
    src: u32,
    dst: u32,
    max_hops: usize,
    excluded_hubs: &Set<u32>,
) -> JsonValue {
    if !nodes.contains(&src) || !nodes.contains(&dst) {
        return json!({
            "found": false,
            "from": src,
            "to": dst,
            "reason": "endpoint_not_in_visible_semantic_subgraph",
            "excluded_administrative_hubs": excluded_hubs.iter().copied().collect::<Vec<_>>(),
        });
    }
    if src == dst {
        return json!({
            "found": true,
            "from": src,
            "to": dst,
            "hops": 0,
            "nodes": [src],
            "edges": [],
            "excluded_administrative_hubs": excluded_hubs.iter().copied().collect::<Vec<_>>(),
        });
    }
    let mut parent: Map<u32, (u32, String, EdgeSemanticClass)> = Map::new();
    let mut visited = Set::from([src]);
    let mut q = VecDeque::from([(src, 0usize)]);
    let mut reached = false;
    while let Some((u, depth)) = q.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(edges) = fwd.get(&u) {
            let mut sorted = edges.clone();
            sorted.sort_by_key(|(v, _, _)| *v);
            for (v, kind, cls) in sorted {
                if visited.insert(v) {
                    parent.insert(v, (u, kind, cls));
                    if v == dst {
                        reached = true;
                        break;
                    }
                    q.push_back((v, depth + 1));
                }
            }
        }
        if reached {
            break;
        }
    }
    if !reached {
        return json!({
            "found": false,
            "from": src,
            "to": dst,
            "reason": "no_semantic_path_within_bounds",
            "excluded_administrative_hubs": excluded_hubs.iter().copied().collect::<Vec<_>>(),
        });
    }
    let mut path_nodes = vec![dst];
    let mut path_edges = Vec::new();
    let mut cur = dst;
    while let Some((prev, kind, cls)) = parent.get(&cur) {
        path_edges.push(json!({"from": prev, "to": cur, "kind": kind, "class": cls}));
        path_nodes.push(*prev);
        cur = *prev;
    }
    path_nodes.reverse();
    path_edges.reverse();
    json!({
        "found": true,
        "from": src,
        "to": dst,
        "hops": path_edges.len(),
        "nodes": path_nodes,
        "edges": path_edges,
        "excluded_administrative_hubs": excluded_hubs.iter().copied().collect::<Vec<_>>(),
    })
}

/// Exact iterative/recursive Tarjan bridge & articulation point finder on undirected simple graph.
fn tarjan_bridges_and_articulation(
    nodes: &Set<u32>,
    undir: &Map<u32, Set<u32>>,
) -> (Vec<(u32, u32)>, Vec<u32>) {
    struct State {
        timer: usize,
        disc: Map<u32, usize>,
        low: Map<u32, usize>,
        bridges: Vec<(u32, u32)>,
        articulations: Set<u32>,
    }
    fn dfs(u: u32, parent: Option<u32>, undir: &Map<u32, Set<u32>>, st: &mut State) {
        st.timer += 1;
        let t = st.timer;
        st.disc.insert(u, t);
        st.low.insert(u, t);
        let mut children = 0usize;
        if let Some(nbrs) = undir.get(&u) {
            for &v in nbrs {
                if Some(v) == parent {
                    continue;
                }
                if !st.disc.contains_key(&v) {
                    children += 1;
                    dfs(v, Some(u), undir, st);
                    let lv = st.low[&v];
                    let lu = st.low[&u].min(lv);
                    st.low.insert(u, lu);
                    if lv > st.disc[&u] {
                        st.bridges.push((u.min(v), u.max(v)));
                    }
                    if parent.is_some() && lv >= st.disc[&u] {
                        st.articulations.insert(u);
                    }
                } else {
                    let dv = st.disc[&v];
                    let lu = st.low[&u].min(dv);
                    st.low.insert(u, lu);
                }
            }
        }
        if parent.is_none() && children > 1 {
            st.articulations.insert(u);
        }
    }
    let mut st = State {
        timer: 0,
        disc: Map::new(),
        low: Map::new(),
        bridges: Vec::new(),
        articulations: Set::new(),
    };
    for &u in nodes {
        if !st.disc.contains_key(&u) {
            dfs(u, None, undir, &mut st);
        }
    }
    st.bridges.sort_unstable();
    st.bridges.dedup();
    (st.bridges, st.articulations.into_iter().collect())
}

/// Compare two pinned snapshots (flat v2 or Glacier) for structural graph delta (#223).
pub fn diff_graph_snapshots(
    from_rev: &str,
    to_rev: &str,
    max_sensitivity: Option<u8>,
) -> Result<JsonValue> {
    let started = Instant::now();
    let c1 = revision(from_rev)?;
    let c2 = revision(to_rev)?;
    let s1 = Snapshot::load(&c1)?;
    let s2 = Snapshot::load(&c2)?;

    let vis1: Set<u32> = s1
        .records
        .keys()
        .copied()
        .filter(|&id| node_visible_fail_closed(&s1, id, max_sensitivity, None, 0))
        .collect();
    let vis2: Set<u32> = s2
        .records
        .keys()
        .copied()
        .filter(|&id| node_visible_fail_closed(&s2, id, max_sensitivity, None, 0))
        .collect();

    let added_nodes: Vec<u32> = vis2.difference(&vis1).copied().collect();
    let removed_or_redacted_nodes: Vec<u32> = vis1.difference(&vis2).copied().collect();

    let collect_edges = |snap: &Snapshot, vis: &Set<u32>| -> Set<(u32, u32, String)> {
        let mut set = Set::new();
        for &u in vis {
            if let Some(ctx) = snap.graph.nodes.get(&u) {
                for e in &ctx.edges {
                    if vis.contains(&e.target) {
                        set.insert((u, e.target, EdgeKind::classify(&e.kind).canonical_name().to_owned()));
                    }
                }
            }
        }
        set
    };
    let e1 = collect_edges(&s1, &vis1);
    let e2 = collect_edges(&s2, &vis2);

    let added_edges: Vec<JsonValue> = e2
        .difference(&e1)
        .map(|(u, v, k)| json!({"from": u, "to": v, "kind": k}))
        .collect();
    let removed_edges: Vec<JsonValue> = e1
        .difference(&e2)
        .map(|(u, v, k)| json!({"from": u, "to": v, "kind": k}))
        .collect();

    Ok(json!({
        "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
        "from_commit": c1,
        "to_commit": c2,
        "archive_crossing": is_glacier_commit(&c1) || is_glacier_commit(&c2),
        "added_nodes": added_nodes,
        "removed_or_redacted_nodes": removed_or_redacted_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

/// Non-aborting raw structural integrity audit (#223).
/// Collects ALL exact structural corruptions strictly separate from advisory maintenance candidates.
pub fn audit_graph_integrity(rev: &str, check_derived_index: bool) -> Result<JsonValue> {
    let started = Instant::now();
    let commit = revision(rev)?;
    let mut integrity_errors: Vec<JsonValue> = Vec::new();

    if is_glacier_commit(&commit) {
        match Snapshot::load(&commit) {
            Ok(snap) => {
                if let Err(e) = snap.graph.index() {
                    integrity_errors.push(json!({"code": "GRAPH_INDEX_ERROR", "detail": e}));
                }
            }
            Err(e) => {
                integrity_errors.push(json!({"code": "GLACIER_SNAPSHOT_CORRUPT", "detail": e}));
            }
        }
        return Ok(json!({
            "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
            "revision": commit,
            "glacier_store": true,
            "integrity_ok": integrity_errors.is_empty(),
            "integrity_error_count": integrity_errors.len(),
            "integrity_errors": integrity_errors,
            "advisory_review_candidates_mixed": false,
            "measured_cost_ms": started.elapsed().as_millis() as u64,
        }));
    }

    // Raw ls-tree scan of `note-data` so we collect ALL corruptions without aborting on the first.
    let tree_bytes = git(&["ls-tree", "-r", &commit, "note-data"], &[]).unwrap_or_default();
    let mut graph_oid: Option<String> = None;
    let mut node_oids: Vec<(u32, String)> = Vec::new();
    let mut aux_oids: Vec<(u32, String)> = Vec::new();
    let mut seen_node_ids = Set::new();

    for line in String::from_utf8_lossy(&tree_bytes)
        .lines()
        .filter(|l| !l.is_empty())
    {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let oid_str = meta.split_whitespace().nth(2).unwrap_or("").to_owned();
        let Some(rest) = path.strip_prefix("note-data/") else {
            continue;
        };
        if rest == "graph" {
            graph_oid = Some(oid_str);
        } else if let Some(aid) = parse_aux_path(rest) {
            aux_oids.push((aid, oid_str));
        } else if let Ok(nid) = rest.parse::<u32>() {
            if nid == 0 || !seen_node_ids.insert(nid) {
                integrity_errors.push(json!({
                    "code": "INVALID_OR_DUPLICATE_NODE_ID",
                    "node_id": nid,
                    "path": path,
                }));
            } else {
                node_oids.push((nid, oid_str));
            }
        }
    }

    let parsed_graph: Option<Graph> = match graph_oid {
        None => {
            integrity_errors.push(json!({"code": "MISSING_GRAPH_OBJECT", "path": "note-data/graph"}));
            None
        }
        Some(goid) => match cat_file_batch(&[goid]) {
            Ok(mut blobs) if !blobs.is_empty() => match serde_json::from_slice::<Graph>(&blobs.remove(0)) {
                Ok(g) => Some(g),
                Err(e) => {
                    integrity_errors.push(json!({"code": "MALFORMED_GRAPH_JSON", "detail": e.to_string()}));
                    None
                }
            },
            _ => {
                integrity_errors.push(json!({"code": "UNREADABLE_GRAPH_BLOB"}));
                None
            }
        },
    };

    struct StructuralRefs<'a>(Option<&'a Graph>);
    impl References for StructuralRefs<'_> {
        fn source(&self, id: u32) -> bool {
            self.0.map_or(true, |g| g.sources.contains_key(&id))
        }
        fn time(&self, id: u32) -> bool {
            self.0.map_or(true, |g| g.times.contains_key(&id))
        }
    }
    let refs = StructuralRefs(parsed_graph.as_ref());

    // Validate every datagram blob.
    let mut valid_record_ids = Set::new();
    let mut redacted_record_ids = Set::new();
    if !node_oids.is_empty() {
        let oids: Vec<String> = node_oids.iter().map(|(_, o)| o.clone()).collect();
        if let Ok(blobs) = cat_file_batch(&oids) {
            for ((nid, _), blob) in node_oids.iter().zip(blobs.into_iter()) {
                match Datagram::decode(&blob, &refs) {
                    Ok(rec) => {
                        if rec.payload == "[REDACTED]" {
                            redacted_record_ids.insert(*nid);
                        }
                        valid_record_ids.insert(*nid);
                    }
                    Err(e) => {
                        integrity_errors.push(json!({
                            "code": "MALFORMED_DATAGRAM",
                            "node_id": nid,
                            "detail": format!("{e:?}"),
                        }));
                    }
                }
            }
        }
    }

    // Validate auxiliary records.
    if !aux_oids.is_empty() {
        let oids: Vec<String> = aux_oids.iter().map(|(_, o)| o.clone()).collect();
        if let Ok(blobs) = cat_file_batch(&oids) {
            for ((aid, _), blob) in aux_oids.iter().zip(blobs.into_iter()) {
                match serde_json::from_slice::<AuxiliaryRecord>(&blob) {
                    Ok(aux) => {
                        if let Err(e) = aux.verify_integrity(*aid) {
                            integrity_errors.push(json!({
                                "code": "AUX_INTEGRITY_MISMATCH",
                                "node_id": aid,
                                "detail": e,
                            }));
                        }
                    }
                    Err(e) => {
                        integrity_errors.push(json!({
                            "code": "MALFORMED_AUX_JSON",
                            "node_id": aid,
                            "detail": e.to_string(),
                        }));
                    }
                }
            }
        }
    }

    // Check Graph referential integrity, postings consistency, and dangling edges.
    if let Some(ref g) = parsed_graph {
        for (&nid, ctx) in &g.nodes {
            if !valid_record_ids.contains(&nid) {
                integrity_errors.push(json!({
                    "code": "MISSING_NODE_DATAGRAM",
                    "node_id": nid,
                }));
            }
            for e in &ctx.edges {
                if !g.nodes.contains_key(&e.target) {
                    integrity_errors.push(json!({
                        "code": "DANGLING_EDGE_TARGET",
                        "source_node_id": nid,
                        "target_node_id": e.target,
                        "edge_kind": e.kind,
                    }));
                }
            }
        }
        for &nid in &valid_record_ids {
            if !g.nodes.contains_key(&nid) {
                integrity_errors.push(json!({
                    "code": "ORPHAN_DATAGRAM_NOT_IN_GRAPH",
                    "node_id": nid,
                }));
            }
        }
        if let Err(e) = g.index() {
            integrity_errors.push(json!({"code": "GRAPH_POSTINGS_OR_DICT_INCONSISTENT", "detail": e}));
        } else if let Ok(expected_postings) = g.index() {
            if expected_postings != g.postings {
                integrity_errors.push(json!({
                    "code": "POSTINGS_MISMATCH",
                    "detail": "graph.postings does not match recomputed postings",
                }));
            }
        }
    }

    if check_derived_index {
        let index_expected_ids: Set<u32> = valid_record_ids
            .iter()
            .copied()
            .filter(|id| {
                !redacted_record_ids.contains(id)
                    && !parsed_graph
                        .as_ref()
                        .is_some_and(|g| crate::bitemporal::is_withdrawn_current(g, *id))
            })
            .collect();
        match inspect_index(&commit, &index_expected_ids) {
            Ok(status) if matches!(status, "verified" | "absent") => {}
            Ok(status) => {
                integrity_errors.push(json!({
                    "code": "DERIVED_INDEX_CORRUPT_OR_STALE",
                    "detail": status,
                }));
            }
            Err(e) => {
                integrity_errors.push(json!({
                    "code": "DERIVED_INDEX_CORRUPT_OR_STALE",
                    "detail": e,
                }));
            }
        }
    }

    Ok(json!({
        "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
        "revision": commit,
        "glacier_store": false,
        "integrity_ok": integrity_errors.is_empty(),
        "integrity_error_count": integrity_errors.len(),
        "integrity_errors": integrity_errors,
        "advisory_review_candidates_mixed": false,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceReviewRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default = "default_stale_secs")]
    pub stale_after_secs: u64,
}

impl Default for MaintenanceReviewRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            max_sensitivity: None,
            grant: None,
            now_unix: None,
            stale_after_secs: default_stale_secs(),
        }
    }
}

fn default_stale_secs() -> u64 {
    DEFAULT_STALE_AFTER_SECS
}

/// Generate strictly report-only, impact-ranked review candidates (#223).
/// NEVER modifies canonical state, NEVER applies a universal auto-merge threshold,
/// and distinguishes unknown provenance from verified evidence.
pub fn generate_maintenance_review(req: &MaintenanceReviewRequest) -> Result<JsonValue> {
    let started = Instant::now();
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let now = req.now_unix.unwrap_or(0);

    let visible: Set<u32> = snap
        .records
        .keys()
        .copied()
        .filter(|&id| node_visible_fail_closed(&snap, id, req.max_sensitivity, req.grant.as_ref(), now))
        .collect();

    // Reverse dependency impact count per node.
    let mut rev_deps: Map<u32, Set<u32>> = Map::new();
    for &u in &visible {
        if let Some(ctx) = snap.graph.nodes.get(&u) {
            for e in &ctx.edges {
                if visible.contains(&e.target) && EdgeKind::classify(&e.kind).propagates_dependency() {
                    rev_deps.entry(e.target).or_default().insert(u);
                }
            }
        }
    }

    let mut candidates: Vec<(u64, JsonValue)> = Vec::new();

    // 1. Possible duplicate concepts / controlled-vocabulary alias candidates.
    let vis_vec: Vec<u32> = visible.iter().copied().collect();
    let token_sets: Map<u32, Set<String>> = vis_vec
        .iter()
        .map(|&id| {
            (
                id,
                tokenize(&snap.records[&id].payload)
                    .into_iter()
                    .filter(|w| w.len() >= 4)
                    .collect(),
            )
        })
        .collect();

    for i in 0..vis_vec.len() {
        for j in (i + 1)..vis_vec.len() {
            let a = vis_vec[i];
            let b = vis_vec[j];
            let ta = &token_sets[&a];
            let tb = &token_sets[&b];
            if ta.len() < 3 || tb.len() < 3 {
                continue;
            }
            let inter = ta.intersection(tb).count();
            let union = ta.union(tb).count();
            if union > 0 && inter * 10 >= union * 7 {
                let impact = (rev_deps.get(&a).map(Set::len).unwrap_or(0)
                    + rev_deps.get(&b).map(Set::len).unwrap_or(0)
                    + 1) as u64;
                candidates.push((
                    impact * 10,
                    json!({
                        "candidate_id": format!("dup-{a}-{b}"),
                        "category": "possible_duplicate_or_alias",
                        "node_ids": [a, b],
                        "as_of": now,
                        "evidence": format!("token overlap {inter}/{union} without automatic merge"),
                        "confidence": "advisory_heuristic",
                        "coverage": "visible_subgraph",
                        "impact_score": impact * 10,
                        "affected_dependents": rev_deps.get(&a).into_iter().flatten().chain(rev_deps.get(&b).into_iter().flatten()).copied().collect::<Set<_>>(),
                        "owner_suggestion": "Review whether to link via alias or supersede in an admitted transaction.",
                        "reversible_proposal": {"action": "propose_alias_or_supersede", "requires_admitted_transaction": true},
                    }),
                ));
            }
        }
    }

    // 2. Unlinked mentions (node mentions another node's unique multi-char label/alias without an edge).
    let mut label_owners: Map<String, Vec<u32>> = Map::new();
    for &id in &visible {
        for lbl in node_labels_lower(&snap, id) {
            if lbl.len() >= 5 && !lbl.contains(':') {
                label_owners.entry(lbl).or_default().push(id);
            }
        }
    }
    for &u in &visible {
        let low_payload = snap.records[&u].payload.to_ascii_lowercase();
        let existing_targets: Set<u32> = snap
            .graph
            .nodes
            .get(&u)
            .map(|c| c.edges.iter().map(|e| e.target).collect())
            .unwrap_or_default();
        for (lbl, owners) in &label_owners {
            if owners.len() == 1 && owners[0] != u && !existing_targets.contains(&owners[0]) && low_payload.contains(lbl.as_str()) {
                let target = owners[0];
                let impact = (rev_deps.get(&target).map(Set::len).unwrap_or(0) + 1) as u64;
                candidates.push((
                    impact * 8,
                    json!({
                        "candidate_id": format!("unlinked-{u}-{target}"),
                        "category": "unlinked_mention",
                        "node_ids": [u, target],
                        "as_of": now,
                        "evidence": format!("node {u} mentions label '{lbl}' owned by node {target} without an explicit edge"),
                        "confidence": "advisory_lexical",
                        "coverage": "visible_subgraph",
                        "impact_score": impact * 8,
                        "affected_dependents": rev_deps.get(&u).cloned().unwrap_or_default(),
                        "owner_suggestion": "Confirm whether an explicit citation or dependency edge should be recorded.",
                        "reversible_proposal": {"action": "propose_edge", "from": u, "to": target, "requires_admitted_transaction": true},
                    }),
                ));
            }
        }
    }

    // 3. Stale or undated time-sensitive claims.
    for &id in &visible {
        let rec = &snap.records[&id];
        let is_time_sensitive = matches!(
            rec.metadata.get(Field::TemporalKind),
            Some(crate::Value::TemporalKind(TemporalKind::Current | TemporalKind::Prospective))
        );
        if !is_time_sensitive {
            continue;
        }
        let ts = node_timestamp_i64(&snap, id);
        let stale_reason = match ts {
            None => Some("time_sensitive_claim_undated".to_owned()),
            Some(t) if now > 0 && now.saturating_sub(t) > req.stale_after_secs as i64 => {
                Some(format!("exceeded staleness window ({}s > {}s)", now - t, req.stale_after_secs))
            }
            _ => None,
        };
        if let Some(reason) = stale_reason {
            let deps = rev_deps.get(&id).cloned().unwrap_or_default();
            let impact = (deps.len() as u64 + 1) * 15;
            candidates.push((
                impact,
                json!({
                    "candidate_id": format!("stale-{id}"),
                    "category": "stale_or_undated_time_sensitive",
                    "node_ids": [id],
                    "as_of": now,
                    "evidence": reason,
                    "confidence": "deterministic_temporal",
                    "coverage": "visible_subgraph",
                    "impact_score": impact,
                    "affected_dependents": deps,
                    "owner_suggestion": "Re-verify current applicability or attach an explicit valid_until/as_of timestamp.",
                    "reversible_proposal": {"action": "propose_review_flag", "node_id": id, "requires_admitted_transaction": true},
                }),
            ));
        }
    }

    // 4. Contradictory claims (delegating to existing epistemic dispute + semantic contradiction engines!).
    if let Ok(disputes) = list_disputes_in_snapshot(
        &snap,
        &DisputeQuery {
            revision: commit.clone(),
            accepted_tip: req.accepted_tip.clone(),
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: None,
            state: None,
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: req.max_sensitivity,
            grant: req.grant.clone(),
            include_unlinked_semantic: true,
            limit: None,
        },
        &commit,
        accepted_ancestry_verified,
    ) {
        for d in disputes.disputes {
            let claim_ids: Vec<u32> = d.sides.iter().map(|s| s.node_id).collect();
            if claim_ids.iter().all(|nid| visible.contains(nid)) {
                let mut deps = Set::new();
                for &nid in &claim_ids {
                    if let Some(s) = rev_deps.get(&nid) {
                        deps.extend(s.iter().copied());
                    }
                }
                let impact = (deps.len() as u64 + 1) * 30;
                candidates.push((
                    impact,
                    json!({
                        "candidate_id": format!("contradiction-{}", d.dispute_id),
                        "category": "contradictory_claims",
                        "node_ids": claim_ids,
                        "as_of": now,
                        "evidence": format!("dispute {} (state={})", d.dispute_id, d.state),
                        "confidence": "graph_dispute",
                        "coverage": "visible_subgraph",
                        "impact_score": impact,
                        "affected_dependents": deps,
                        "owner_suggestion": "Investigate and adjudicate through governed resolution; never delete dissenting evidence.",
                        "reversible_proposal": {"action": "governed_dispute_review", "dispute_id": d.dispute_id, "requires_admitted_transaction": true},
                    }),
                ));
            }
        }
    }
    if let Ok(sem) = discover_semantic_contradictions_in_snapshot(
        &snap,
        &SemanticContradictionRequest {
            revision: commit.clone(),
            accepted_tip: req.accepted_tip.clone(),
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: req.max_sensitivity,
            project: None,
            subject: None,
            grant: req.grant.clone(),
            include_explicitly_linked: false,
            include_non_conflicts: false,
        },
        &commit,
        accepted_ancestry_verified,
    ) {
        for c in sem.genuine_disagreements {
            let (a, b) = (c.node_a, c.node_b);
            if visible.contains(&a) && visible.contains(&b) {
                let impact = (rev_deps.get(&a).map(Set::len).unwrap_or(0)
                    + rev_deps.get(&b).map(Set::len).unwrap_or(0)
                    + 1) as u64
                    * 25;
                candidates.push((
                    impact,
                    json!({
                        "candidate_id": format!("semantic-conflict-{a}-{b}"),
                        "category": "contradictory_claims",
                        "node_ids": [a, b],
                        "as_of": now,
                        "evidence": c.incompatibility_signals,
                        "confidence": "semantic_discovery",
                        "coverage": "visible_subgraph",
                        "impact_score": impact,
                        "affected_dependents": rev_deps.get(&a).cloned().unwrap_or_default(),
                        "owner_suggestion": "Open a governed dispute or clarify temporal/scope separation.",
                        "reversible_proposal": {"action": "open_dispute", "node_ids": [a, b], "requires_admitted_transaction": true},
                    }),
                ));
            }
        }
    }

    // 5. Weakly sourced high-impact assertions (unknown provenance != verified!).
    for (&id, deps) in &rev_deps {
        if deps.is_empty() {
            continue;
        }
        let rec = &snap.records[&id];
        let weak_source = match rec.metadata.get(Field::SourceValue) {
            None => true,
            Some(crate::Value::SourceValue(SourceValue::Incidental)) => true,
            _ => false,
        };
        let weak_conf = match rec.metadata.get(Field::Confidence) {
            None => true,
            Some(crate::Value::Confidence(Confidence::Unsupported | Confidence::Plausible)) => true,
            _ => false,
        };
        if weak_source || weak_conf {
            let impact = (deps.len() as u64) * 28;
            candidates.push((
                impact,
                json!({
                    "candidate_id": format!("weak-high-impact-{id}"),
                    "category": "weakly_sourced_high_impact",
                    "node_ids": [id],
                    "as_of": now,
                    "evidence": format!("node {id} has {} dependent(s) with weak/unknown provenance or confidence (unknown != verified)", deps.len()),
                    "confidence": "deterministic_metadata",
                    "coverage": "visible_subgraph",
                    "impact_score": impact,
                    "affected_dependents": deps,
                    "owner_suggestion": "Attach independent primary supporting evidence before relying on downstream conclusions.",
                    "reversible_proposal": {"action": "attach_supporting_evidence", "node_id": id, "requires_admitted_transaction": true},
                }),
            ));
        }
    }

    // 6. Unsupported or circular derivations (reusing `#158` origin accounting!).
    let lineage = build_graph_origin_lineage(&snap);
    for &id in &visible {
        let rec = &snap.records[&id];
        let is_derived = matches!(
            rec.metadata.get(Field::DerivationKind),
            Some(crate::Value::DerivationKind(DerivationKind::Synthesized | DerivationKind::Inferred))
        );
        let derived_edges: Vec<u32> = snap
            .graph
            .nodes
            .get(&id)
            .map(|c| {
                c.edges
                    .iter()
                    .filter(|e| EdgeKind::classify(&e.kind) == EdgeKind::DerivedFrom)
                    .map(|e| e.target)
                    .collect()
            })
            .unwrap_or_default();

        if is_derived || !derived_edges.is_empty() {
            let spans = vec![ClaimSourceSpan {
                origin_id: format!("node:{id}"),
                source_id: format!("node:{id}"),
                revision: 1,
                turn_id: format!("node:{id}"),
                char_start: 0,
                char_end: 0,
                timestamp: node_timestamp_i64(&snap, id).unwrap_or(0),
                root_id: None,
            }];
            let empty_w = Set::new();
            let accounting = resolve_independent_origins(&spans, &lineage, &empty_w, &empty_w);
            let circular = !accounting.uncertain_independence_origins.is_empty()
                && !derived_edges.is_empty();
            let unsupported = is_derived && derived_edges.is_empty();
            if circular || unsupported {
                let deps = rev_deps.get(&id).cloned().unwrap_or_default();
                let impact = (deps.len() as u64 + 1) * 24;
                candidates.push((
                    impact,
                    json!({
                        "candidate_id": format!("derivation-{id}"),
                        "category": if circular { "circular_derivation" } else { "unsupported_derivation" },
                        "node_ids": [id],
                        "as_of": now,
                        "evidence": if circular {
                            format!("circular or unresolved derivation lineage detected: {:?}", accounting.uncertain_independence_origins)
                        } else {
                            "inferred/synthesized node has no supporting derived_from origin edges".into()
                        },
                        "confidence": "deterministic_lineage",
                        "coverage": "visible_subgraph",
                        "impact_score": impact,
                        "affected_dependents": deps,
                        "owner_suggestion": "Break circular provenance or link independent primary sources.",
                        "reversible_proposal": {"action": "repair_derivation_lineage", "node_id": id, "requires_admitted_transaction": true},
                    }),
                ));
            }
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    let ranked: Vec<JsonValue> = candidates.into_iter().map(|(_, v)| v).collect();

    Ok(json!({
        "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
        "revision": commit,
        "accepted_ancestry_verified": accepted_ancestry_verified,
        "report_only": true,
        "mutated_store": false,
        "auto_merge_applied": false,
        "unknown_provenance_equals_verified": false,
        "candidate_count": ranked.len(),
        "review_candidates": ranked,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

/// One proposed maintenance recommendation item for convergence evaluation (#223).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceRecommendation {
    pub recommendation_id: String,
    pub target_nodes: Vec<u32>,
    pub action: String,
    pub state_fingerprint: String,
    #[serde(default)]
    pub involves_legitimate_contradiction: bool,
    #[serde(default)]
    pub conflicts_with: Vec<String>,
}

/// Evaluate repeated report-only maintenance passes for convergence, oscillation,
/// legitimate contradictions, conflicting recommendations, and bounded stopping (#223).
pub fn evaluate_maintenance_convergence(
    passes: &[Vec<MaintenanceRecommendation>],
    max_iterations: usize,
) -> JsonValue {
    let limit = max_iterations.max(1);
    let mut seen_states: Map<String, usize> = Map::new();
    let mut trace = Vec::new();
    let mut prev_fp: Option<String> = None;

    for (idx, recs) in passes.iter().enumerate() {
        if idx >= limit {
            return json!({
                "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
                "report_only": true,
                "mutated_store": false,
                "outcome": "bounded_iteration_stop",
                "iterations_evaluated": idx,
                "max_iterations": limit,
                "trace": trace,
            });
        }

        // Check conflicting recommendations within the pass.
        let ids_in_pass: Set<&str> = recs.iter().map(|r| r.recommendation_id.as_str()).collect();
        let has_conflict = recs.iter().any(|r| {
            r.conflicts_with
                .iter()
                .any(|c| ids_in_pass.contains(c.as_str()))
        });
        let has_legit_contradiction = recs.iter().any(|r| r.involves_legitimate_contradiction);

        let mut canonical_items: Vec<String> = recs
            .iter()
            .map(|r| format!("{}:{}:{}", r.recommendation_id, r.action, r.state_fingerprint))
            .collect();
        canonical_items.sort();
        let fp = sha256_hex(canonical_items.join("|").as_bytes());
        trace.push(json!({
            "pass": idx,
            "recommendation_count": recs.len(),
            "state_fingerprint": fp,
            "has_conflict": has_conflict,
            "has_legitimate_contradiction": has_legit_contradiction,
        }));

        if has_conflict {
            return json!({
                "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
                "report_only": true,
                "mutated_store": false,
                "outcome": "conflicting_recommendations",
                "iterations_evaluated": idx + 1,
                "trace": trace,
            });
        }
        if prev_fp.as_deref() == Some(fp.as_str()) {
            let outcome = if has_legit_contradiction {
                "unresolved_legitimate_contradiction"
            } else {
                "stable_no_change"
            };
            return json!({
                "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
                "report_only": true,
                "mutated_store": false,
                "outcome": outcome,
                "evidence_preserved": true,
                "iterations_evaluated": idx + 1,
                "trace": trace,
            });
        }
        if let Some(&first_seen) = seen_states.get(&fp) {
            return json!({
                "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
                "report_only": true,
                "mutated_store": false,
                "outcome": "oscillation_detected",
                "cycle_start_pass": first_seen,
                "cycle_repeat_pass": idx,
                "iterations_evaluated": idx + 1,
                "trace": trace,
            });
        }
        seen_states.insert(fp.clone(), idx);
        prev_fp = Some(fp);
    }

    let last_has_contradiction = passes
        .last()
        .is_some_and(|p| p.iter().any(|r| r.involves_legitimate_contradiction));
    json!({
        "schema_version": GRAPH_ANALYSIS_SCHEMA_VERSION,
        "report_only": true,
        "mutated_store": false,
        "outcome": if last_has_contradiction {
            "unresolved_legitimate_contradiction"
        } else if passes.len() >= limit {
            "bounded_iteration_stop"
        } else {
            "stable_no_change"
        },
        "evidence_preserved": true,
        "iterations_evaluated": passes.len(),
        "trace": trace,
    })
}
