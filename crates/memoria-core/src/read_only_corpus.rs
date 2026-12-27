//! Strictly read-only pinned Memoria corpus engine for installation-level and
//! shared immutable knowledge corpora (`StoreKind::ReadOnlyCorpus`,
//! `DecapodBackendMode::ReadOnlyCorpus`, #288).
//!
//! Guarantees:
//! - Zero disk writes: never creates `rank.bin`, never updates refs, never mutates
//!   index or working tree; operates cleanly on bare repositories and read-only
//!   filesystem mounts (`chmod a-w`).
//! - Zero Decapod dependency: pure Rust + Git object reads (`#![forbid(unsafe_code)]`).
//! - Pinned commit OID verification (`verify_pinned_revision`): verifies Git commit/tree
//!   integrity, v2 datagram wire integrity, auxiliary `body_sha256`, and graph integrity,
//!   failing closed with `UNKNOWN_STORAGE_FORMAT` on incompatible formats/schemas.
//! - Deterministic exact lookup (`get_node_by_id`, `get_by_external_id`), sorted listings,
//!   typed relationship traversal (`Forward`, `Backlinks`, `Both`), historical revision
//!   access (`open_at_revision`), and bounded in-memory lexical/graph search.

use crate::{
    codec::sha256_hex,
    edges::EdgeKind,
    engine::{AuxiliaryRecord, CoreError},
    git_transport::{git_in_dir, is_bare_git_repository, is_git_repository, GitBatchReader},
    shared_domain::StoreKind,
    store::{parse_aux_path, Edge, Graph},
    Datagram, Error as DatagramError, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BTreeMap as Map, BTreeSet as Set, VecDeque},
    path::{Path, PathBuf},
};

/// Direction for deterministic typed edge traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraversalDirection {
    Forward,
    Backlinks,
    Both,
}

/// Deterministic node projection from a pinned Memoria corpus revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusNode {
    pub store_id: String,
    pub revision: String,
    pub node_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub labels: Vec<String>,
    pub provenance: String,
    pub edges: Vec<Edge>,
    pub metadata_bits: u32,
    pub metadata_presence: u16,
}

/// Traversed edge with explicit direction, depth, and provenance metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraversalEdge {
    pub from_node_id: u32,
    pub to_node_id: u32,
    pub kind: String,
    pub canonical_kind: EdgeKind,
    pub direction: TraversalDirection,
    pub depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
}

/// Deterministic result of `traverse_typed_edges`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraversalResult {
    pub store_id: String,
    pub revision: String,
    pub start_node_id: u32,
    pub max_depth: usize,
    pub direction: TraversalDirection,
    pub nodes: Vec<CorpusNode>,
    pub edges: Vec<TraversalEdge>,
}

/// Verification report returned by `ReadOnlyCorpusEngine::verify_pinned_revision`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusVerificationReport {
    pub store_id: String,
    pub pinned_commit_oid: String,
    pub storage_format: String,
    pub node_count: usize,
    pub aux_count: usize,
    pub edge_count: usize,
    pub verified: bool,
}

/// Bounded deterministic lexical/graph search hit (zero disk writes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusSearchHit {
    pub store_id: String,
    pub revision: String,
    pub node_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub score: u64,
    pub snippet: String,
    pub matched_terms: Vec<String>,
    pub labels: Vec<String>,
    pub provenance: String,
}

/// Store-scoped record identity tuple preventing numeric/external ID collisions across stores.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopedRecordRef {
    pub store_id: String,
    pub revision: String,
    pub record_id: String,
    pub store_kind: StoreKind,
}

/// Explicit, non-authoritative cross-store citation preserving exact `(store_id, revision, record_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossStoreCitation {
    pub source: ScopedRecordRef,
    pub target: ScopedRecordRef,
    pub reason: String,
    pub grants_target_authority: bool,
}

/// Authorize a cross-store citation strictly against an explicit set of permitted target store IDs.
///
/// Fails closed if `target.store_id` is not explicitly authorized; never confers authority on the
/// target store (`grants_target_authority == false`).
pub fn authorize_cross_store_citation(
    source: ScopedRecordRef,
    target: ScopedRecordRef,
    reason: impl Into<String>,
    authorized_target_stores: &Set<String>,
) -> Result<CrossStoreCitation, CoreError> {
    if source.store_id.trim().is_empty()
        || target.store_id.trim().is_empty()
        || source.revision.trim().is_empty()
        || target.revision.trim().is_empty()
        || source.record_id.trim().is_empty()
        || target.record_id.trim().is_empty()
    {
        return Err(CoreError::InvalidInput(
            "CROSS_STORE_CITATION_INVALID: store_id, revision, and record_id must be non-empty"
                .into(),
        ));
    }
    if !authorized_target_stores.contains(&target.store_id) {
        return Err(CoreError::InvalidInput(
            "CROSS_STORE_ACCESS_DENIED: target store is not authorized for cross-store citation"
                .into(),
        ));
    }
    Ok(CrossStoreCitation {
        source,
        target,
        reason: reason.into(),
        grants_target_authority: false,
    })
}

/// Strictly read-only, revision-pinned Memoria corpus reader.
///
/// Works on bare and standard Git repositories and read-only filesystem mounts with
/// zero disk writes.
#[derive(Clone, Debug)]
pub struct ReadOnlyCorpusEngine {
    repo_root: PathBuf,
    store_id: String,
    pinned_rev: String,
    pinned_commit_oid: String,
    is_bare: bool,
}

struct LoadedCorpus {
    graph: Graph,
    records: Map<u32, Datagram>,
    aux: Map<u32, AuxiliaryRecord>,
}

impl ReadOnlyCorpusEngine {
    /// Open a bare or standard Git Memoria repository strictly read-only at `pinned_rev`.
    pub fn open(repo_root: impl Into<PathBuf>, pinned_rev: &str) -> Result<Self, CoreError> {
        let root = repo_root.into();
        let store_id = derive_store_id(&root);
        Self::open_with_store_id(root, pinned_rev, store_id)
    }

    /// Open a bare or standard Git Memoria repository strictly read-only at `pinned_rev`
    /// with an explicit `store_id`.
    pub fn open_with_store_id(
        repo_root: impl Into<PathBuf>,
        pinned_rev: &str,
        store_id: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let root = repo_root.into();
        if !is_git_repository(&root) {
            return Err(CoreError::InvalidRepo(format!(
                "{} is neither a Git worktree (.git) nor a bare Git repository",
                root.display()
            )));
        }
        let rev_trimmed = pinned_rev.trim();
        if rev_trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "pinned_rev must be non-empty".into(),
            ));
        }
        let oid = resolve_commit_oid(&root, rev_trimmed)?;
        let is_bare = is_bare_git_repository(&root);
        let store_id_str = store_id.into();
        let store_id = if store_id_str.trim().is_empty() {
            derive_store_id(&root)
        } else {
            store_id_str
        };
        Ok(Self {
            repo_root: root,
            store_id,
            pinned_rev: rev_trimmed.to_owned(),
            pinned_commit_oid: oid,
            is_bare,
        })
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    pub fn pinned_rev(&self) -> &str {
        &self.pinned_rev
    }

    pub fn pinned_commit_oid(&self) -> &str {
        &self.pinned_commit_oid
    }

    pub fn is_bare(&self) -> bool {
        self.is_bare
    }

    /// Open a historical revision of the same corpus repository strictly read-only.
    pub fn open_at_revision(&self, historical_rev: &str) -> Result<Self, CoreError> {
        Self::open_with_store_id(&self.repo_root, historical_rev, self.store_id.clone())
    }

    /// Verify Git commit/tree integrity, storage format compatibility, v2 datagram
    /// integrity, auxiliary `body_sha256`, and graph integrity at the pinned commit.
    pub fn verify_pinned_revision(&self) -> Result<CorpusVerificationReport, CoreError> {
        // 1. Verify commit object integrity and type.
        let kind_raw = git_in_dir(
            &self.repo_root,
            &["cat-file", "-t", &self.pinned_commit_oid],
            &[],
        )
        .map_err(|e| CoreError::Integrity(format!("corrupt or missing commit object: {e}")))?;
        let kind = String::from_utf8_lossy(&kind_raw).trim().to_owned();
        if kind != "commit" {
            return Err(CoreError::Integrity(format!(
                "pinned revision {} is '{kind}', expected 'commit'",
                self.pinned_commit_oid
            )));
        }
        // Verify commit body parses cleanly (also catches loose-object corruption).
        let commit_body = git_in_dir(
            &self.repo_root,
            &["cat-file", "-p", &self.pinned_commit_oid],
            &[],
        )
        .map_err(|e| CoreError::Integrity(format!("corrupt commit payload: {e}")))?;
        let tree_oid = String::from_utf8_lossy(&commit_body)
            .lines()
            .find_map(|line| line.strip_prefix("tree ").map(str::trim))
            .map(str::to_owned)
            .ok_or_else(|| {
                CoreError::Integrity("commit object missing root tree reference".into())
            })?;
        git_in_dir(&self.repo_root, &["cat-file", "-p", &tree_oid], &[])
            .map_err(|e| CoreError::Integrity(format!("corrupt root tree object: {e}")))?;

        // 2. Load and verify schema/format, graph, datagrams, and auxiliary records.
        let loaded = self.load_verified_corpus()?;
        let edge_count: usize = loaded
            .graph
            .nodes
            .iter()
            .map(|(id, ctx)| {
                let extra = loaded
                    .aux
                    .get(id)
                    .map(|a| a.extra_relations.len())
                    .unwrap_or(0);
                ctx.edges.len() + extra
            })
            .sum();

        Ok(CorpusVerificationReport {
            store_id: self.store_id.clone(),
            pinned_commit_oid: self.pinned_commit_oid.clone(),
            storage_format: "memoria.v2".into(),
            node_count: loaded.records.len(),
            aux_count: loaded.aux.len(),
            edge_count,
            verified: true,
        })
    }

    /// Deterministic exact lookup by local numeric `node_id`.
    pub fn get_node_by_id(&self, node_id: u32) -> Result<Option<CorpusNode>, CoreError> {
        let loaded = self.load_verified_corpus()?;
        Ok(self.build_corpus_node(&loaded, node_id))
    }

    /// Deterministic exact lookup by auxiliary `external_id`.
    /// If multiple nodes ever carry the same `external_id`, returns the lowest `node_id`.
    pub fn get_by_external_id(&self, external_id: &str) -> Result<Option<CorpusNode>, CoreError> {
        let trimmed = external_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let loaded = self.load_verified_corpus()?;
        let found_id = loaded
            .aux
            .iter()
            .find(|(_, aux)| aux.external_id.as_deref() == Some(trimmed))
            .map(|(&id, _)| id);
        Ok(found_id.and_then(|id| self.build_corpus_node(&loaded, id)))
    }

    /// Deterministic sorted listing of all nodes in the pinned revision (ascending by `node_id`).
    pub fn list_nodes(&self) -> Result<Vec<CorpusNode>, CoreError> {
        let loaded = self.load_verified_corpus()?;
        let mut out = Vec::with_capacity(loaded.records.len());
        for &id in loaded.records.keys() {
            if let Some(node) = self.build_corpus_node(&loaded, id) {
                out.push(node);
            }
        }
        Ok(out)
    }

    /// Deterministic sorted listing of `(external_id, node_id)` pairs.
    pub fn list_external_ids(&self) -> Result<Vec<(String, u32)>, CoreError> {
        let loaded = self.load_verified_corpus()?;
        let mut out: Vec<(String, u32)> = loaded
            .aux
            .iter()
            .filter_map(|(&id, aux)| aux.external_id.as_ref().map(|ext| (ext.clone(), id)))
            .collect();
        out.sort();
        Ok(out)
    }

    /// Deterministic BFS traversal along typed edges from `start_id` up to `max_depth`.
    ///
    /// - If `allowed_kinds` is empty, all edge kinds are traversed.
    /// - Otherwise an edge matches iff `EdgeKind::classify(&edge.kind)` is in `allowed_kinds`.
    /// - Considers both `graph.nodes[id].edges` and auxiliary `extra_relations`.
    pub fn traverse_typed_edges(
        &self,
        start_id: u32,
        allowed_kinds: &[EdgeKind],
        max_depth: usize,
        direction: TraversalDirection,
    ) -> Result<TraversalResult, CoreError> {
        let loaded = self.load_verified_corpus()?;
        if !loaded.records.contains_key(&start_id) {
            return Err(CoreError::NotFound(format!(
                "unknown start node_id {start_id} at revision {}",
                self.pinned_commit_oid
            )));
        }

        // Build deterministic forward and backlink adjacency lists.
        let mut forward: Map<u32, Vec<Edge>> = Map::new();
        let mut backlinks: Map<u32, Vec<(u32, Edge)>> = Map::new();

        for &id in loaded.records.keys() {
            let edges = merged_node_edges(&loaded, id);
            for edge in edges {
                if !allowed_kinds.is_empty() {
                    let classified = EdgeKind::classify(&edge.kind);
                    if !allowed_kinds.contains(&classified) {
                        continue;
                    }
                }
                forward.entry(id).or_default().push(edge.clone());
                backlinks
                    .entry(edge.target)
                    .or_default()
                    .push((id, edge));
            }
        }
        for list in forward.values_mut() {
            list.sort_by(|a, b| a.target.cmp(&b.target).then_with(|| a.kind.cmp(&b.kind)));
        }
        for list in backlinks.values_mut() {
            list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.kind.cmp(&b.1.kind)));
        }

        let mut visited_depth: Map<u32, usize> = Map::new();
        let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
        visited_depth.insert(start_id, 0);
        queue.push_back((start_id, 0));

        let mut collected_edges: Vec<TraversalEdge> = Vec::new();
        let mut seen_edges: Set<(u32, u32, String, TraversalDirection)> = Set::new();

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let next_depth = depth + 1;

            if matches!(
                direction,
                TraversalDirection::Forward | TraversalDirection::Both
            ) {
                if let Some(edges) = forward.get(&cur) {
                    for e in edges {
                        let key = (cur, e.target, e.kind.clone(), TraversalDirection::Forward);
                        if seen_edges.insert(key) {
                            collected_edges.push(TraversalEdge {
                                from_node_id: cur,
                                to_node_id: e.target,
                                kind: e.kind.clone(),
                                canonical_kind: EdgeKind::classify(&e.kind),
                                direction: TraversalDirection::Forward,
                                depth: next_depth,
                                reason: e.reason.clone(),
                                asserted_by: e.asserted_by.clone(),
                                evidence_ref: e.evidence_ref.clone(),
                                source_revision: e.source_revision.clone(),
                            });
                        }
                        if !visited_depth.contains_key(&e.target)
                            && loaded.records.contains_key(&e.target)
                        {
                            visited_depth.insert(e.target, next_depth);
                            queue.push_back((e.target, next_depth));
                        }
                    }
                }
            }

            if matches!(
                direction,
                TraversalDirection::Backlinks | TraversalDirection::Both
            ) {
                if let Some(incoming) = backlinks.get(&cur) {
                    for (src_id, e) in incoming {
                        let key = (*src_id, cur, e.kind.clone(), TraversalDirection::Backlinks);
                        if seen_edges.insert(key) {
                            collected_edges.push(TraversalEdge {
                                from_node_id: *src_id,
                                to_node_id: cur,
                                kind: e.kind.clone(),
                                canonical_kind: EdgeKind::classify(&e.kind),
                                direction: TraversalDirection::Backlinks,
                                depth: next_depth,
                                reason: e.reason.clone(),
                                asserted_by: e.asserted_by.clone(),
                                evidence_ref: e.evidence_ref.clone(),
                                source_revision: e.source_revision.clone(),
                            });
                        }
                        if !visited_depth.contains_key(src_id)
                            && loaded.records.contains_key(src_id)
                        {
                            visited_depth.insert(*src_id, next_depth);
                            queue.push_back((*src_id, next_depth));
                        }
                    }
                }
            }
        }

        let mut ordered_node_ids: Vec<(usize, u32)> = visited_depth
            .into_iter()
            .map(|(id, d)| (d, id))
            .collect();
        ordered_node_ids.sort();

        let nodes: Vec<CorpusNode> = ordered_node_ids
            .into_iter()
            .filter_map(|(_, id)| self.build_corpus_node(&loaded, id))
            .collect();

        collected_edges.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.from_node_id.cmp(&b.from_node_id))
                .then_with(|| a.to_node_id.cmp(&b.to_node_id))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.direction.cmp(&b.direction))
        });

        Ok(TraversalResult {
            store_id: self.store_id.clone(),
            revision: self.pinned_commit_oid.clone(),
            start_node_id: start_id,
            max_depth,
            direction,
            nodes,
            edges: collected_edges,
        })
    }

    /// Bounded deterministic lexical + 1-hop graph search in memory with zero disk writes.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<CorpusSearchHit>, CoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let terms = tokenize_query(query);
        if terms.is_empty() {
            return Ok(Vec::new());
        }
        let loaded = self.load_verified_corpus()?;

        let mut base_scores: Map<u32, (u64, Vec<String>)> = Map::new();
        for &id in loaded.records.keys() {
            let Some(node) = self.build_corpus_node(&loaded, id) else {
                continue;
            };
            let mut score = 0u64;
            let mut matched = Vec::new();
            let payload_low = node.payload.to_ascii_lowercase();
            let body_low = node
                .long_body
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let ext_low = node
                .external_id
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let labels_low: Vec<String> = node
                .labels
                .iter()
                .map(|l| l.to_ascii_lowercase())
                .collect();
            let prov_low = node.provenance.to_ascii_lowercase();

            for term in &terms {
                let mut hit = false;
                if ext_low == *term {
                    score += 50;
                    hit = true;
                } else if !ext_low.is_empty() && ext_low.contains(term.as_str()) {
                    score += 20;
                    hit = true;
                }
                if payload_low.contains(term.as_str()) {
                    score += 15;
                    hit = true;
                }
                if body_low.contains(term.as_str()) {
                    score += 10;
                    hit = true;
                }
                if labels_low.iter().any(|l| l.contains(term.as_str())) {
                    score += 12;
                    hit = true;
                }
                if prov_low.contains(term.as_str()) {
                    score += 5;
                    hit = true;
                }
                if hit {
                    matched.push(term.clone());
                }
            }
            if score > 0 {
                base_scores.insert(id, (score, matched));
            }
        }

        // Apply deterministic 1-hop graph neighbor boost.
        let mut final_scores: Map<u32, (u64, Vec<String>)> = base_scores.clone();
        for (&id, (score, _)) in &base_scores {
            let boost = (*score / 5).max(1);
            for edge in merged_node_edges(&loaded, id) {
                if let Some((target_score, _)) = final_scores.get_mut(&edge.target) {
                    *target_score += boost;
                }
            }
        }

        let mut ranked: Vec<(u32, u64, Vec<String>)> = final_scores
            .into_iter()
            .map(|(id, (score, matched))| (id, score, matched))
            .collect();
        ranked.sort_by_key(|(id, score, _)| (Reverse(*score), *id));
        ranked.truncate(limit);

        let mut hits = Vec::with_capacity(ranked.len());
        for (id, score, matched_terms) in ranked {
            if let Some(node) = self.build_corpus_node(&loaded, id) {
                let source_text = node.long_body.as_deref().unwrap_or(&node.payload);
                let snippet = truncate_utf8_chars(source_text, 160);
                hits.push(CorpusSearchHit {
                    store_id: self.store_id.clone(),
                    revision: self.pinned_commit_oid.clone(),
                    node_id: node.node_id,
                    external_id: node.external_id,
                    score,
                    snippet,
                    matched_terms,
                    labels: node.labels,
                    provenance: node.provenance,
                });
            }
        }
        Ok(hits)
    }

    fn build_corpus_node(&self, loaded: &LoadedCorpus, node_id: u32) -> Option<CorpusNode> {
        let datagram = loaded.records.get(&node_id)?;
        let ctx = loaded.graph.nodes.get(&node_id)?;
        let aux = loaded.aux.get(&node_id);
        let mut labels: Vec<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| loaded.graph.labels.get(lid).cloned())
            .collect();
        labels.sort();
        let edges = merged_node_edges(loaded, node_id);
        Some(CorpusNode {
            store_id: self.store_id.clone(),
            revision: self.pinned_commit_oid.clone(),
            node_id,
            external_id: aux.and_then(|a| a.external_id.clone()),
            payload: datagram.payload.clone(),
            long_body: aux.and_then(|a| a.long_body.clone()),
            body_sha256: aux.and_then(|a| a.body_sha256.clone()),
            source: loaded.graph.sources.get(&datagram.source).cloned(),
            time: loaded.graph.times.get(&datagram.time).cloned(),
            labels,
            provenance: ctx.provenance.clone(),
            edges,
            metadata_bits: datagram.metadata.bits(),
            metadata_presence: datagram.metadata.presence(),
        })
    }

    fn load_verified_corpus(&self) -> Result<LoadedCorpus, CoreError> {
        let mut reader = GitBatchReader::open(&self.repo_root)
            .map_err(|e| CoreError::InvalidRepo(format!("failed opening batch reader: {e}")))?;

        // Check optional format/schema markers first to reject unknown storage formats early.
        for marker_path in [
            "memoria.json",
            "note-data/format.json",
            "note-data/manifest.json",
        ] {
            if let Some(raw) = reader
                .read_blob(&self.pinned_commit_oid, marker_path)
                .map_err(|e| CoreError::Integrity(format!("corrupt {marker_path}: {e}")))?
            {
                validate_storage_format_marker(marker_path, &raw)?;
            }
        }

        let listing = git_in_dir(
            &self.repo_root,
            &[
                "ls-tree",
                "--full-tree",
                "-rz",
                &self.pinned_commit_oid,
                "--",
                "note-data",
            ],
            &[],
        )
        .map_err(|e| CoreError::Integrity(format!("failed listing note-data tree: {e}")))?;

        if listing.is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "UNKNOWN_STORAGE_FORMAT: revision {} has no note-data tree",
                self.pinned_commit_oid
            )));
        }

        let mut graph_oid: Option<String> = None;
        let mut node_oids: Map<u32, String> = Map::new();
        let mut aux_oids: Map<u32, String> = Map::new();

        for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let (header, path) = std::str::from_utf8(entry)
                .map_err(|_| CoreError::Integrity("invalid UTF-8 path in note-data".into()))?
                .split_once('\t')
                .ok_or_else(|| CoreError::Integrity("malformed ls-tree entry".into()))?;
            let oid = header
                .strip_prefix("100644 blob ")
                .ok_or_else(|| {
                    CoreError::Integrity(format!("unexpected tree mode for {path}: {header}"))
                })?
                .to_owned();

            if path == "note-data/graph" {
                graph_oid = Some(oid);
            } else if path == "note-data/format.json" || path == "note-data/manifest.json" {
                continue;
            } else if let Some(rest) = path.strip_prefix("note-data/") {
                if let Some(aux_id) = parse_aux_path(rest) {
                    aux_oids.insert(aux_id, oid);
                } else {
                    let id: u32 = rest.parse().map_err(|_| {
                        CoreError::Integrity(format!("invalid node path in note-data: {path}"))
                    })?;
                    node_oids.insert(id, oid);
                }
            } else {
                return Err(CoreError::Integrity(format!(
                    "unexpected path in note-data tree: {path}"
                )));
            }
        }

        let graph_oid = graph_oid
            .ok_or_else(|| CoreError::Integrity("missing note-data/graph blob".into()))?;
        let graph_bytes = read_verified_blob(&mut reader, &graph_oid, "note-data/graph")?;
        let graph: Graph = serde_json::from_slice(&graph_bytes)
            .map_err(|e| CoreError::Integrity(format!("corrupt note-data/graph JSON: {e}")))?;
        let computed_postings = graph
            .index()
            .map_err(|e| CoreError::Integrity(format!("invalid graph structure: {e}")))?;
        if computed_postings != graph.postings || node_oids.len() != graph.nodes.len() {
            return Err(CoreError::Integrity(
                "inconsistent graph postings or node count mismatch".into(),
            ));
        }

        let mut records = Map::new();
        for &id in graph.nodes.keys() {
            let oid = node_oids
                .get(&id)
                .ok_or_else(|| CoreError::Integrity(format!("missing node blob note-data/{id}")))?;
            let raw = read_verified_blob(&mut reader, oid, &format!("note-data/{id}"))?;
            let datagram = Datagram::decode(&raw, &graph).map_err(|err| match err {
                DatagramError::Version(v) => CoreError::InvalidInput(format!(
                    "UNKNOWN_STORAGE_FORMAT: unsupported datagram version {v} on node {id} (expected {VERSION})"
                )),
                other => CoreError::Integrity(format!(
                    "invalid datagram on node {id}: {other:?}"
                )),
            })?;
            records.insert(id, datagram);
        }

        let mut aux = Map::new();
        for (id, oid) in aux_oids {
            if !graph.nodes.contains_key(&id) {
                return Err(CoreError::Integrity(format!(
                    "orphan auxiliary record note-data/aux/{id}.json without matching node"
                )));
            }
            let raw = read_verified_blob(&mut reader, &oid, &format!("note-data/aux/{id}.json"))?;
            let rec: AuxiliaryRecord = serde_json::from_slice(&raw).map_err(|e| {
                CoreError::Integrity(format!("corrupt auxiliary record {id}: {e}"))
            })?;
            rec.verify_integrity(id)
                .map_err(|e| CoreError::Integrity(format!("auxiliary integrity failed: {e}")))?;
            for edge in &rec.extra_relations {
                if edge.kind.trim().is_empty() || !graph.nodes.contains_key(&edge.target) {
                    return Err(CoreError::Integrity(format!(
                        "invalid extra_relation on node {id} targeting {}",
                        edge.target
                    )));
                }
            }
            aux.insert(id, rec);
        }

        Ok(LoadedCorpus {
            graph,
            records,
            aux,
        })
    }
}

fn read_verified_blob(
    reader: &mut GitBatchReader,
    oid: &str,
    label: &str,
) -> Result<Vec<u8>, CoreError> {
    match reader
        .read_object(oid)
        .map_err(|e| CoreError::Integrity(format!("corrupt git object for {label}: {e}")))?
    {
        Some((_, kind, bytes)) if kind == "blob" => Ok(bytes),
        Some((_, kind, _)) => Err(CoreError::Integrity(format!(
            "expected blob for {label}, got {kind}"
        ))),
        None => Err(CoreError::Integrity(format!(
            "missing git object {oid} for {label}"
        ))),
    }
}

fn validate_storage_format_marker(path: &str, raw: &[u8]) -> Result<(), CoreError> {
    let val: Value = serde_json::from_slice(raw)
        .map_err(|e| CoreError::Integrity(format!("corrupt {path} JSON: {e}")))?;
    if let Some(fmt) = val.get("storage_format").and_then(Value::as_str) {
        if fmt != "memoria.v2" && fmt != "v2" {
            return Err(CoreError::InvalidInput(format!(
                "UNKNOWN_STORAGE_FORMAT: unsupported storage_format '{fmt}' in {path}"
            )));
        }
    }
    if let Some(ver) = val.get("format_version").and_then(Value::as_u64) {
        if ver != u64::from(VERSION) {
            return Err(CoreError::InvalidInput(format!(
                "UNKNOWN_STORAGE_FORMAT: unsupported format_version {ver} in {path}"
            )));
        }
    }
    if let Some(ver) = val.get("version").and_then(Value::as_u64) {
        if ver != u64::from(VERSION) {
            return Err(CoreError::InvalidInput(format!(
                "UNKNOWN_STORAGE_FORMAT: unsupported version {ver} in {path}"
            )));
        }
    }
    if let Some(schema) = val.get("schema_version").and_then(Value::as_str) {
        if !matches!(schema, "2" | "2.0" | "2.0.0" | "memoria.v2") {
            return Err(CoreError::InvalidInput(format!(
                "UNKNOWN_STORAGE_FORMAT: unsupported schema_version '{schema}' in {path}"
            )));
        }
    }
    Ok(())
}

fn merged_node_edges(loaded: &LoadedCorpus, node_id: u32) -> Vec<Edge> {
    let mut out = Vec::new();
    let mut seen: Set<(String, u32)> = Set::new();
    if let Some(ctx) = loaded.graph.nodes.get(&node_id) {
        for e in &ctx.edges {
            if seen.insert((e.kind.clone(), e.target)) {
                out.push(e.clone());
            }
        }
    }
    if let Some(aux) = loaded.aux.get(&node_id) {
        for e in &aux.extra_relations {
            if seen.insert((e.kind.clone(), e.target)) {
                out.push(e.clone());
            }
        }
    }
    out.sort_by(|a, b| a.target.cmp(&b.target).then_with(|| a.kind.cmp(&b.kind)));
    out
}

fn resolve_commit_oid(repo_root: &Path, rev: &str) -> Result<String, CoreError> {
    let bytes = git_in_dir(
        repo_root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
        &[],
    )
    .map_err(|e| CoreError::NotFound(format!("missing or invalid revision '{rev}': {e}")))?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| CoreError::Integrity("invalid UTF-8 commit OID".into()))?
        .trim();
    if !matches!(s.len(), 40 | 64) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Integrity(format!(
            "invalid resolved commit OID '{s}'"
        )));
    }
    Ok(s.to_owned())
}

fn derive_store_id(repo_root: &Path) -> String {
    if let Ok(bytes) = git_in_dir(repo_root, &["config", "--local", "--get", "memoria.storeId"], &[])
    {
        if let Ok(s) = String::from_utf8(bytes) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    let canonical = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    format!(
        "corpus:{}",
        &sha256_hex(canonical.to_string_lossy().as_bytes())[..16]
    )
}

fn tokenize_query(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut seen = Set::new();
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':' && c != '.') {
        let t = raw.trim().to_ascii_lowercase();
        if t.len() >= 2 && seen.insert(t.clone()) {
            terms.push(t);
        }
    }
    terms
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}
