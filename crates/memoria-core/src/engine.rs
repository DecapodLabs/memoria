//! Standalone embedded Rust engine API for `memoria-core` (#109).
//!
//! Provides a repository-scoped, thread-safe, zero-Decapod library interface for
//! both the `memoria` CLI and external embedded Rust consumers (e.g. Decapod
//! knowledge storage migration `DecapodLabs/decapod#2608`).
//!
//! Guarantees:
//! - Zero dependency on Decapod crates and zero invocation of the `decapod` binary.
//! - Preserves the fixed 256-byte v2 wire datagram contract and immutable archives.
//! - Round-trips long bodies, external identifiers, extra relations, and auxiliary
//!   records in `note-data/aux/<node_id>.json` with SHA-256 integrity verification.
//! - Supports atomic conditional writes via `git update-ref --stdin` CAS.

use crate::{
    archive::{archive_at, build_index},
    assertions::{
        check_draft_grounding, project_assertions, AssertionProjectionRequest,
        DraftGroundingRequest,
    },
    bitemporal::{bitemporal_recall, BitemporalRecallRequest},
    cited_retrieval::{
        extract_authorized_document, recall_cited_passages, retain_cited_content,
        AuthorizedExtractReport, AuthorizedExtractRequest, CitedRecallRequest, CitedTransport,
        RetainCitedRequest,
    },
    codec::sha256_hex,
    conversation_recall::{conversation_recall, ConversationRecallRequest},
    corrections::{
        resolve_decision_chain, resolve_scoped_citation_corrections, CorrectionBatch,
        CorrectionRequest, DecisionChainReport, DecisionChainRequest, ScopedCorrectionRequest,
    },
    derived_views::{handle_derived_view, DerivedViewRequest},
    edges::edge_inventory,
    exchange::{
        export_exchange, export_lossy_projection, import_exchange, verify_exchange_roundtrip,
        ExchangeEnvelope, ExchangeExportRequest, ExchangeFidelityReport, ExchangeImportRequest,
    },
    graph_analysis::{
        analyze_graph, audit_graph_integrity, diff_graph_snapshots,
        evaluate_maintenance_convergence, generate_maintenance_review, GraphAnalysisRequest,
        MaintenanceRecommendation, MaintenanceReviewRequest,
    },
    ibc::{ibc_inbox, IbcInboxRequest},
    intake_profiles::{
        apply_profile_intake, export_intake_profile, import_intake_profile_json,
        list_intake_profiles, preview_profile_intake, select_intake_profile,
        ProfileCaptureRequest, ProfileSelectionRequest, ProfileSelectionResult,
    },
    librarian::{
        librarian_query, os_isolation_boundaries, HostAuthorityProvider, LibrarianQueryRequest,
    },
    lifecycle::{export_rev, redact_node},
    lifecycle_preview::{
        apply_justified_consolidation, apply_reversible_attention, preview_lifecycle,
        prune_disposable_storage, ConsolidationApplyRequest, LifecyclePreviewReport,
        LifecyclePreviewRequest, PruneDisposableRequest, ReversibleAttentionRequest,
    },
    lineage::{note_lineage, LineageRequest},
    local_conversations::{
        index_local_conversations, local_adapter_capabilities, revoke_local_conversation,
        IndexConversationsRequest, RevokeConversationRequest,
    },
    provenance::{
        capture_conversation_notes, client_capabilities, load_all_provenance, provenance_from_aux,
        ConversationCaptureRequest, ConversationProvenance,
    },
    reading_list::{
        save_reading_item, search_reading_list, update_reading_state, ReadingSaveRequest,
        ReadingSearchRequest, ReadingStateUpdate,
    },
    retrieval::{rank_search, RankRequest},
    review::{continuity, review_dependencies, ContinuityRequest, ReviewRequest},
    share_intake::{
        drain_share_queue, enqueue_anchored_share, enqueue_share, get_destination_preference,
        list_share_queue, set_destination_preference, AnchoredShareRequest, DestinationPreference,
        ShareDestination, ShareDrainRequest, ShareEnqueueRequest,
    },
    shared_origins::{analyze_shared_origins, SharedOriginReport, SharedOriginRequest},
    store::{
        capture_local, capture_local_conditional, git, lookup, recover, revision, search, snapshot,
        status, verify, with_repo_root, Capture, Edge, QueryOptions, Selector,
    },
    unified_recall::{
        build_portable_handoff, run_retrieval_ablation, search_turns_and_notes, AblationBudgets,
        PortableHandoffRequest, UnifiedSearchRequest,
    },
    views::{
        build_context_pack, build_scoped_context_pack, build_scoped_context_pack_with_options,
        build_scoped_context_pack_with_payload_budget, evaluate_view, list_view_definitions,
        save_view_definition_json, ContextPackExecutionOptions, ContextPackRequest,
        ScopedContextPackRequest, ViewEvalRequest,
    },
    Predicate, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap as Map,
    fmt,
    path::{Path, PathBuf},
};

/// Semantic version of the `memoria-core` public Rust API.
pub const CORE_API_VERSION: &str = "1.0.0";

/// Structured error type for embedded `memoria-core` callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidRepo(String),
    Conflict(String),
    InvalidInput(String),
    Integrity(String),
    NotFound(String),
    Engine(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepo(m) => write!(f, "invalid repository: {m}"),
            Self::Conflict(m) => write!(f, "write conflict: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Integrity(m) => write!(f, "integrity error: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Engine(m) => write!(f, "engine error: {m}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl CoreError {
    pub fn from_engine_msg(msg: String) -> Self {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("stale base")
            || lower.contains("conflict")
            || lower.contains("different capture")
            || lower.contains("cannot lock ref")
            || lower.contains("cas failed")
        {
            Self::Conflict(msg)
        } else if lower.contains("repository root") || lower.contains("not a git repository") {
            Self::InvalidRepo(msg)
        } else if lower.contains("truncated")
            || lower.contains("corrupt")
            || lower.contains("sha256")
            || lower.contains("inconsistent")
            || lower.contains("invalid datagram")
        {
            Self::Integrity(msg)
        } else if lower.contains("missing") || lower.contains("unknown node") {
            Self::NotFound(msg)
        } else if lower.contains("invalid") || lower.contains("unsupported") {
            Self::InvalidInput(msg)
        } else {
            Self::Engine(msg)
        }
    }
}

/// Auxiliary record stored outside the fixed 256-byte datagram at `note-data/aux/<node_id>.json`.
/// Round-trips long bodies (> 240 bytes), external identifiers, extra relations, and custom fields
/// while preserving the v2 256-byte datagram wire contract.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuxiliaryRecord {
    pub node_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_relations: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
}

impl AuxiliaryRecord {
    /// Construct a validated auxiliary record for a long body, computing its SHA-256 digest.
    pub fn with_long_body(node_id: u32, external_id: Option<String>, long_body: String) -> Self {
        let digest = sha256_hex(long_body.as_bytes());
        Self {
            node_id,
            external_id,
            long_body: Some(long_body),
            body_sha256: Some(digest),
            extra_relations: Vec::new(),
            metadata: Map::new(),
        }
    }

    /// Verify internal integrity (rejects truncation, missing digest, or SHA-256 mismatch).
    pub fn verify_integrity(&self, expected_node_id: u32) -> std::result::Result<(), String> {
        if self.node_id != expected_node_id {
            return Err(format!(
                "auxiliary record node_id {} does not match path node_id {expected_node_id}",
                self.node_id
            ));
        }
        if let Some(ref body) = self.long_body {
            let expected = self
                .body_sha256
                .as_deref()
                .ok_or("auxiliary long_body missing body_sha256")?;
            let actual = sha256_hex(body.as_bytes());
            if actual != expected {
                return Err(format!(
                    "auxiliary long_body sha256 mismatch (truncated or corrupted): expected {expected}, got {actual}"
                ));
            }
        }
        Ok(())
    }
}

/// Atomic conditional write precondition for `MemoriaEngine::capture_conditional`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteCondition {
    /// Require `HEAD` to match `expected_base` (the standard capture CAS).
    ExpectedBase(String),
    /// Require an explicit target ref (e.g. `refs/heads/main` or `refs/heads/memoria/x`)
    /// to equal `expected_oid` (`None` means the ref MUST NOT exist yet).
    /// Atomically updates `ref_name` to the newly created commit via `git update-ref --stdin`.
    ExpectedRef {
        ref_name: String,
        expected_oid: Option<String>,
    },
}

/// Machine-readable compatibility, version policy, and capability descriptor for `memoria-core`.
pub fn core_info() -> Value {
    json!({
        "crate": "memoria-core",
        "crate_version": env!("CARGO_PKG_VERSION"),
        "core_api_version": CORE_API_VERSION,
        "wire_datagram_version": VERSION,
        "datagram_max_bytes": 256,
        "datagram_max_payload_bytes": 240,
        "decapod_dependency": false,
        "decapod_executable_invocation": false,
        "glacier_v2": true,
        "bare_repo_supported": true,
        "partial_clone_supported": true,
        "multi_ref_cas_supported": true,
        "embedded_project_git_store_354": true,
        "composition": crate::composition::composition_capabilities_json(),
        "object_store_backend": true,
        "storage_schema_version": crate::storage_backend::MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
        "supported_storage_backends": ["git_fs", "cloud_object_store", "in_memory"],
        "git_gates_bypassed_for_cloud_object_store": true,
        "datagram_planes": ["advisory_memory", "control_plane"],
        "compatibility_policy": {
            "older_repos_supported": true,
            "optional_graph_fields": ["attention", "aliases", "attachments", "bitemporal"],
            "auxiliary_path_pattern": "note-data/aux/<node_id>.json",
            "unknown_edge_kinds": "preserved_verbatim",
            "fixed_datagram_invariance": "256-byte v2 wire contract preserved without mutation"
        }
    })
}

/// Repository-bound embedded Memoria engine.
///
/// Each instance is pinned to an explicit Git repository or worktree root and never
/// mutates process-global working directory or accesses ambient personal stores.
#[derive(Clone, Debug)]
pub struct MemoriaEngine {
    repo_root: PathBuf,
}

impl MemoriaEngine {
    /// Open an existing Git repository (standard checkout, linked worktree, OR bare Git
    /// repository) at `repo_root` (#181).
    pub fn open(repo_root: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let root = repo_root.into();
        if !crate::git_transport::is_git_repository(&root) {
            return Err(CoreError::InvalidRepo(format!(
                "{} is neither a Git worktree (.git) nor a bare Git repository",
                root.display()
            )));
        }
        Ok(Self { repo_root: root })
    }

    pub fn is_bare(&self) -> bool {
        crate::git_transport::is_bare_git_repository(&self.repo_root)
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn info(&self) -> Value {
        core_info()
    }

    fn run<T>(&self, f: impl FnOnce() -> std::result::Result<T, String>) -> Result<T, CoreError> {
        with_repo_root(&self.repo_root, f).map_err(CoreError::from_engine_msg)
    }

    pub fn head_oid(&self) -> Result<String, CoreError> {
        self.run(|| revision("HEAD"))
    }

    pub fn status(&self, rev: &str) -> Result<Value, CoreError> {
        self.run(|| status(rev))
    }

    pub fn capture(&self, request: Capture) -> Result<Value, CoreError> {
        self.run(|| capture_local(request))
    }

    pub fn capture_conditional(
        &self,
        request: Capture,
        condition: WriteCondition,
    ) -> Result<Value, CoreError> {
        self.run(|| capture_local_conditional(request, condition))
    }

    pub fn verify(&self, base: &str, candidate: &str) -> Result<Value, CoreError> {
        self.run(|| verify(base, candidate))
    }

    /// Read and integrity-verify an auxiliary record (`note-data/aux/<node_id>.json`) at `rev`.
    pub fn read_auxiliary(
        &self,
        rev: &str,
        node_id: u32,
    ) -> Result<Option<AuxiliaryRecord>, CoreError> {
        self.run(|| {
            let commit = revision(rev)?;
            let spec = format!("{commit}:note-data/aux/{node_id}.json");
            let raw = match git(&["cat-file", "blob", &spec], &[]) {
                Ok(b) => b,
                Err(_) => return Ok(None),
            };
            let rec: AuxiliaryRecord = serde_json::from_slice(&raw)
                .map_err(|e| format!("corrupt or truncated auxiliary record {node_id}: {e}"))?;
            rec.verify_integrity(node_id)?;
            Ok(Some(rec))
        })
    }

    pub fn lookup(&self, rev: &str, label: &str, hops: u8) -> Result<Value, CoreError> {
        self.run(|| lookup(rev, label, hops))
    }

    pub fn search(
        &self,
        rev: &str,
        selector: Selector<'_>,
        hops: u8,
        filter: &Predicate,
        time: Option<u32>,
        opts: QueryOptions,
    ) -> Result<Value, CoreError> {
        self.run(|| search(rev, selector, hops, filter, time, opts))
    }

    pub fn rank(&self, req: &RankRequest) -> Result<Value, CoreError> {
        self.run(|| rank_search(req))
    }

    pub fn bitemporal_recall(&self, req: &BitemporalRecallRequest) -> Result<Value, CoreError> {
        self.run(|| bitemporal_recall(req))
    }

    pub fn capture_conversation_notes(
        &self,
        req: &ConversationCaptureRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| capture_conversation_notes(req))
    }

    pub fn read_provenance(
        &self,
        rev: &str,
        node_id: u32,
    ) -> Result<Option<ConversationProvenance>, CoreError> {
        Ok(self
            .read_auxiliary(rev, node_id)?
            .and_then(|aux| provenance_from_aux(&aux)))
    }

    pub fn list_provenance(
        &self,
        rev: &str,
    ) -> Result<Map<u32, ConversationProvenance>, CoreError> {
        self.run(|| {
            let commit = revision(rev)?;
            load_all_provenance(&commit)
        })
    }

    pub fn conversation_recall(&self, req: &ConversationRecallRequest) -> Result<Value, CoreError> {
        self.run(|| conversation_recall(req))
    }

    pub fn client_capabilities(&self) -> Value {
        client_capabilities()
    }

    pub fn enqueue_share(&self, req: &ShareEnqueueRequest) -> Result<Value, CoreError> {
        self.run(|| enqueue_share(req))
    }

    pub fn list_share_queue(&self) -> Result<Value, CoreError> {
        self.run(list_share_queue)
    }

    pub fn drain_share_queue(&self, req: &ShareDrainRequest) -> Result<Value, CoreError> {
        self.run(|| drain_share_queue(req))
    }

    pub fn get_share_destination_preference(
        &self,
    ) -> Result<Option<DestinationPreference>, CoreError> {
        self.run(get_destination_preference)
    }

    pub fn set_share_destination_preference(
        &self,
        destination: ShareDestination,
        updated_at_unix: i64,
    ) -> Result<DestinationPreference, CoreError> {
        self.run(|| set_destination_preference(destination, updated_at_unix))
    }

    pub fn save_reading_item(&self, req: &ReadingSaveRequest) -> Result<Value, CoreError> {
        self.run(|| save_reading_item(req))
    }

    pub fn update_reading_state(&self, req: &ReadingStateUpdate) -> Result<Value, CoreError> {
        self.run(|| update_reading_state(req))
    }

    pub fn search_reading_list(&self, req: &ReadingSearchRequest) -> Result<Value, CoreError> {
        self.run(|| search_reading_list(req))
    }

    pub fn retain_cited_content(
        &self,
        req: &RetainCitedRequest,
        transport: &dyn CitedTransport,
    ) -> Result<Value, CoreError> {
        self.run(|| retain_cited_content(req, transport))
    }

    pub fn recall_cited_passages(&self, req: &CitedRecallRequest) -> Result<Value, CoreError> {
        self.run(|| recall_cited_passages(req))
    }

    pub fn lineage(&self, req: &LineageRequest) -> Result<Value, CoreError> {
        self.run(|| note_lineage(req))
    }

    pub fn review_dependencies(&self, req: &ReviewRequest) -> Result<Value, CoreError> {
        self.run(|| review_dependencies(req))
    }

    /// Resume a review even when a page ended within one candidate.
    pub fn review_dependencies_page(
        &self,
        req: &ReviewRequest<crate::review::ReviewCursor>,
    ) -> Result<Value, CoreError> {
        self.run(|| crate::review::review_dependencies_page(req))
    }

    pub fn edges(&self) -> Value {
        edge_inventory()
    }

    pub fn archive_at(&self, rev: &str, now: u64, cutoff: u64) -> Result<Value, CoreError> {
        self.run(|| archive_at(rev, now, cutoff))
    }

    pub fn build_index(&self, rev: &str, window_secs: u64) -> Result<Value, CoreError> {
        self.run(|| build_index(rev, window_secs))
    }

    pub fn export(
        &self,
        rev: &str,
        fmt: &str,
        out: Option<&str>,
        max_sens: Option<u8>,
    ) -> Result<Value, CoreError> {
        self.run(|| export_rev(rev, fmt, out, max_sens))
    }

    pub fn redact(&self, base: &str, node_id: u32, branch: &str) -> Result<Value, CoreError> {
        self.run(|| redact_node(base, node_id, branch))
    }

    pub fn snapshot(&self, rev: &str, name: &str) -> Result<Value, CoreError> {
        self.run(|| snapshot(rev, name))
    }

    pub fn recover(&self, rev: &str, tree: &str) -> Result<Value, CoreError> {
        self.run(|| recover(rev, tree))
    }

    pub fn index_conversations(&self, req: &IndexConversationsRequest) -> Result<Value, CoreError> {
        self.run(|| {
            let report = index_local_conversations(req)?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        })
    }

    pub fn adapter_capabilities(&self) -> Value {
        local_adapter_capabilities()
    }

    pub fn revoke_conversation(&self, req: &RevokeConversationRequest) -> Result<Value, CoreError> {
        self.run(|| revoke_local_conversation(req))
    }

    pub fn search_history(&self, req: &UnifiedSearchRequest) -> Result<Value, CoreError> {
        self.run(|| {
            let resp = search_turns_and_notes(req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        })
    }

    pub fn portable_handoff(&self, req: &PortableHandoffRequest) -> Result<Value, CoreError> {
        self.run(|| {
            let handoff = build_portable_handoff(req)?;
            serde_json::to_value(handoff).map_err(|e| e.to_string())
        })
    }

    pub fn retrieval_ablation(&self, budgets: Option<AblationBudgets>) -> Result<Value, CoreError> {
        let report = run_retrieval_ablation(budgets);
        serde_json::to_value(report).map_err(|e| CoreError::Engine(e.to_string()))
    }

    pub fn derived_view(&self, req: &DerivedViewRequest) -> Result<Value, CoreError> {
        self.run(|| handle_derived_view(req))
    }

    pub fn librarian_query(&self, req: &LibrarianQueryRequest) -> Result<Value, CoreError> {
        self.run(|| {
            let resp = librarian_query(req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        })
    }

    pub fn librarian_os_boundaries(&self) -> Value {
        os_isolation_boundaries()
    }

    /// Atomically advance or create `ref_name` to `new_oid` iff its current OID equals `expected_old_oid`.
    pub fn advance_ref_cas(
        &self,
        ref_name: &str,
        new_oid: &str,
        expected_old_oid: Option<&str>,
    ) -> Result<(), CoreError> {
        self.atomic_update_refs_local(&[crate::git_transport::RefCasOp::Update {
            ref_name: ref_name.to_owned(),
            new_oid: new_oid.to_owned(),
            expected_old_oid: expected_old_oid.map(str::to_owned),
        }])
    }

    /// Open a scoped persistent `git cat-file --batch` reader against this repository (#181).
    pub fn batch_reader(&self) -> Result<crate::git_transport::GitBatchReader, CoreError> {
        crate::git_transport::GitBatchReader::open(&self.repo_root)
            .map_err(CoreError::from_engine_msg)
    }

    /// Fetch explicit refspecs (optionally with `--filter=blob:none`) from `remote` (#181).
    pub fn fetch_targeted_refs(
        &self,
        remote: &str,
        refspecs: &[&str],
        filter_blobless: bool,
    ) -> Result<(), CoreError> {
        crate::git_transport::fetch_targeted_refs(
            &self.repo_root,
            remote,
            refspecs,
            filter_blobless,
        )
        .map_err(CoreError::from_engine_msg)
    }

    /// Execute an all-or-nothing local multi-ref CAS transaction (`git update-ref --stdin`) (#181).
    pub fn atomic_update_refs_local(
        &self,
        ops: &[crate::git_transport::RefCasOp],
    ) -> Result<(), CoreError> {
        crate::git_transport::atomic_update_refs_local(&self.repo_root, ops)
            .map_err(CoreError::from_engine_msg)
    }

    /// Execute an all-or-nothing remote multi-ref CAS push (`git push --atomic --force-with-lease`) (#181).
    pub fn atomic_push_refs_cas(
        &self,
        remote: &str,
        ops: &[crate::git_transport::RefCasOp],
    ) -> Result<(), CoreError> {
        crate::git_transport::atomic_push_refs_cas(&self.repo_root, remote, ops)
            .map_err(CoreError::from_engine_msg)
    }

    /// Commit files onto a disjoint per-agent writer ref atomically via CAS (#181).
    pub fn commit_files_to_writer_ref(
        &self,
        writer_ref: &str,
        files: &[(String, Vec<u8>)],
        message: &str,
    ) -> Result<String, CoreError> {
        crate::git_transport::commit_files_to_writer_ref(
            &self.repo_root,
            writer_ref,
            files,
            message,
        )
        .map_err(CoreError::from_engine_msg)
    }

    /// Push a disjoint writer ref with bounded jittered retry backoff (#181).
    pub fn push_writer_ref_with_retry(
        &self,
        remote: &str,
        writer_ref: &str,
        max_attempts: usize,
    ) -> Result<usize, CoreError> {
        crate::git_transport::push_writer_ref_with_retry(
            &self.repo_root,
            remote,
            writer_ref,
            max_attempts,
        )
        .map_err(CoreError::from_engine_msg)
    }

    /// Create a true multi-parent rollup merge commit advancing `target_ref` via CAS (#181).
    pub fn rollup_writer_refs_two_parent(
        &self,
        target_ref: &str,
        base_oid: Option<&str>,
        writer_tips: &[&str],
        merged_tree_oid: &str,
        message: &str,
    ) -> Result<String, CoreError> {
        crate::git_transport::rollup_writer_refs_two_parent(
            &self.repo_root,
            target_ref,
            base_oid,
            writer_tips,
            merged_tree_oid,
            message,
        )
        .map_err(CoreError::from_engine_msg)
    }

    /// Capture a full-metadata Glacier v2 record (`memoria.scale.v2`) onto `target_ref` via CAS (#179).
    pub fn capture_glacier_v2_cas(
        &self,
        base_rev: Option<&str>,
        target_ref: &str,
        expected_old_oid: Option<&str>,
        writer_id: &str,
        rec: crate::scale_store::GlacierV2Record,
        overflow_bytes: Option<&[u8]>,
    ) -> Result<Value, CoreError> {
        self.run(|| {
            crate::glacier_cli::glacier_capture_v2_cas(
                base_rev,
                target_ref,
                expected_old_oid,
                writer_id,
                rec,
                overflow_bytes,
            )
        })
    }

    /// Query Glacier v2 records at `rev` using persistent `GitBatchReader` with strict
    /// `DatagramPlane`, `Sensitivity`, `Metadata`, bitemporal, and redaction enforcement (#179).
    pub fn query_glacier_v2(
        &self,
        rev: &str,
        query: &crate::scale_store::GlacierV2Query<'_>,
    ) -> Result<Vec<crate::scale_store::GlacierV2Record>, CoreError> {
        self.run(|| crate::glacier_cli::glacier_query_v2_git(rev, query))
    }

    /// Read and SHA-256-verify a Glacier v2 overflow blob at `rev` (#179).
    pub fn read_glacier_overflow(
        &self,
        rev: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, CoreError> {
        self.run(|| crate::glacier_cli::glacier_read_overflow_git(rev, expected_sha256))
    }

    /// Losslessly migrate a v2 flat repository revision to Glacier v2 (`memoria.scale.v2`) (#179).
    pub fn migrate_to_glacier_v2(
        &self,
        base_rev: &str,
        branch_slug: &str,
    ) -> Result<Value, CoreError> {
        self.run(|| crate::glacier_cli::migrate_v2_to_glacier_v2(base_rev, branch_slug))
    }

    // --- Backlog #120/#122/#223-#227 embedded surfaces ---

    pub fn enqueue_anchored_share(&self, req: &AnchoredShareRequest) -> Result<Value, CoreError> {
        self.run(|| enqueue_anchored_share(req))
    }

    pub fn extract_authorized_document(
        &self,
        req: &AuthorizedExtractRequest,
    ) -> Result<AuthorizedExtractReport, CoreError> {
        extract_authorized_document(req).map_err(CoreError::from_engine_msg)
    }

    pub fn list_intake_profiles(&self) -> Result<Value, CoreError> {
        self.run(list_intake_profiles)
    }

    pub fn select_intake_profile(
        &self,
        req: &ProfileSelectionRequest,
    ) -> Result<ProfileSelectionResult, CoreError> {
        self.run(|| select_intake_profile(req))
    }

    pub fn preview_profile_intake(&self, req: &ProfileCaptureRequest) -> Result<Value, CoreError> {
        self.run(|| preview_profile_intake(req))
    }

    pub fn apply_profile_intake(&self, req: &ProfileCaptureRequest) -> Result<Value, CoreError> {
        self.run(|| apply_profile_intake(req))
    }

    pub fn export_intake_profile(&self, profile_id: &str) -> Result<Value, CoreError> {
        self.run(|| export_intake_profile(profile_id))
    }

    pub fn import_intake_profile_json(&self, raw_json: &str) -> Result<Value, CoreError> {
        self.run(|| import_intake_profile_json(raw_json))
    }

    pub fn export_exchange(
        &self,
        req: &ExchangeExportRequest,
    ) -> Result<ExchangeEnvelope, CoreError> {
        self.run(|| export_exchange(req))
    }

    pub fn export_lossy_projection(
        &self,
        req: &ExchangeExportRequest,
        format: &str,
    ) -> Result<Value, CoreError> {
        self.run(|| export_lossy_projection(req, format))
    }

    pub fn import_exchange(
        &self,
        req: &ExchangeImportRequest,
    ) -> Result<ExchangeFidelityReport, CoreError> {
        self.run(|| import_exchange(req))
    }

    pub fn verify_exchange_roundtrip(
        &self,
        envelope: &ExchangeEnvelope,
        target_rev: &str,
        remapped_ids: &Map<u32, u32>,
    ) -> Result<Value, CoreError> {
        self.run(|| verify_exchange_roundtrip(envelope, target_rev, remapped_ids))
    }

    pub fn list_view_definitions(&self) -> Result<Value, CoreError> {
        self.run(list_view_definitions)
    }

    pub fn save_view_definition_json(&self, raw_json: &str) -> Result<Value, CoreError> {
        self.run(|| save_view_definition_json(raw_json))
    }

    pub fn evaluate_view(&self, req: &ViewEvalRequest) -> Result<Value, CoreError> {
        self.run(|| evaluate_view(req))
    }

    pub fn build_context_pack(&self, req: &ContextPackRequest) -> Result<Value, CoreError> {
        self.run(|| build_context_pack(req))
    }

    pub fn build_scoped_context_pack(
        &self,
        req: &ScopedContextPackRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| build_scoped_context_pack(req))
    }

    pub fn build_scoped_context_pack_with_payload_budget(
        &self,
        req: &ScopedContextPackRequest,
        max_payload_bytes: Option<usize>,
    ) -> Result<Value, CoreError> {
        self.run(|| build_scoped_context_pack_with_payload_budget(req, max_payload_bytes))
    }

    pub fn build_scoped_context_pack_with_options(
        &self,
        req: &ScopedContextPackRequest,
        options: &ContextPackExecutionOptions,
    ) -> Result<Value, CoreError> {
        self.run(|| build_scoped_context_pack_with_options(req, options))
    }

    pub fn continuity(&self, req: &ContinuityRequest, tip: &str) -> Result<Value, CoreError> {
        self.run(|| continuity(req, tip))
    }

    pub fn ibc_inbox(
        &self,
        req: &IbcInboxRequest,
        tip: &str,
        snapshot_source: &str,
        store_binding_hash: Option<String>,
    ) -> Result<Value, CoreError> {
        self.run(|| ibc_inbox(req, tip, snapshot_source, store_binding_hash))
    }

    pub fn analyze_graph(&self, req: &GraphAnalysisRequest) -> Result<Value, CoreError> {
        self.run(|| analyze_graph(req))
    }

    pub fn diff_graph_snapshots(
        &self,
        from_rev: &str,
        to_rev: &str,
        max_sensitivity: Option<u8>,
    ) -> Result<Value, CoreError> {
        self.run(|| diff_graph_snapshots(from_rev, to_rev, max_sensitivity))
    }

    pub fn audit_graph_integrity(
        &self,
        rev: &str,
        check_derived_index: bool,
    ) -> Result<Value, CoreError> {
        self.run(|| audit_graph_integrity(rev, check_derived_index))
    }

    pub fn generate_maintenance_review(
        &self,
        req: &MaintenanceReviewRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| generate_maintenance_review(req))
    }

    pub fn evaluate_maintenance_convergence(
        &self,
        passes: &[Vec<MaintenanceRecommendation>],
        max_iterations: usize,
    ) -> Value {
        evaluate_maintenance_convergence(passes, max_iterations)
    }

    pub fn project_assertions(&self, req: &AssertionProjectionRequest) -> Result<Value, CoreError> {
        self.run(|| project_assertions(req))
    }

    pub fn check_draft_grounding(&self, req: &DraftGroundingRequest) -> Result<Value, CoreError> {
        self.run(|| check_draft_grounding(req))
    }

    // --- #171 Versioned scoped edits, near-match review & single-assertion withdrawal ---

    /// Return the exact sorted node IDs belonging to one logical assertion (root + all
    /// `derived_from` chunks) at `rev`, preserving unrelated assertions strictly separate.
    pub fn logical_assertion_members(
        &self,
        rev: &str,
        node_id: u32,
    ) -> Result<Vec<u32>, CoreError> {
        self.run(|| {
            let commit = revision(rev)?;
            let snap = crate::store::Snapshot::load(&commit)?;
            Ok(crate::bitemporal::logical_assertion_members(
                &snap.graph,
                node_id,
            ))
        })
    }

    /// Evaluate an optimistic-concurrency `ExpectedRecord` pin at `rev` without mutating Git.
    /// Returns `Ok(json!({"status": "ok", "record_sha256": ...}))` or a structured conflict JSON.
    pub fn check_expected_target(
        &self,
        rev: &str,
        expected: &crate::scoped_edits::ExpectedRecord,
        actual_target_id: Option<u32>,
    ) -> Result<Value, CoreError> {
        self.run(|| {
            let commit = revision(rev)?;
            let snap = crate::store::Snapshot::load(&commit)?;
            let binding_ctx = crate::shared_domain::read_local_store_binding_context(
                crate::retrieval::store_binding_from_git(None),
            );
            match crate::scoped_edits::evaluate_expected_target(
                &commit,
                &snap,
                expected,
                actual_target_id,
                binding_ctx.configured_store_binding_hash.as_deref(),
                binding_ctx.configured_store_id_raw.as_deref(),
            ) {
                Ok(digest) => Ok(json!({
                    "status": "ok",
                    "revision": commit,
                    "node_id": expected.node_id,
                    "record_sha256": digest,
                })),
                Err(conflict) => Ok(conflict),
            }
        })
    }

    /// Surface same-scope near-match review candidates at `rev` (`auto_update_permitted: false`).
    pub fn find_near_match_candidates(
        &self,
        rev: &str,
        candidate_text: &str,
        candidate_labels: &std::collections::BTreeSet<String>,
        max_sensitivity: Option<u8>,
        limit: usize,
    ) -> Result<Vec<Value>, CoreError> {
        self.run(|| {
            let commit = revision(rev)?;
            let snap = crate::store::Snapshot::load(&commit)?;
            let store = crate::retrieval::store_binding_from_git(None);
            Ok(crate::scoped_edits::find_near_match_candidates(
                &snap,
                &commit,
                store.as_deref(),
                candidate_text,
                candidate_labels,
                max_sensitivity,
                None,
                limit,
            ))
        })
    }

    /// Withdraw exactly one logical assertion (including all of its chunks) on a pending
    /// branch while preserving original Git bytes, history, and unrelated assertions (#171).
    pub fn withdraw_logical_assertion(
        &self,
        req: &crate::scoped_edits::LocalWithdrawRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| {
            let binding_ctx = crate::shared_domain::read_local_store_binding_context(
                crate::retrieval::store_binding_from_git(None),
            );
            crate::scoped_edits::withdraw_logical_assertion_local(
                req,
                binding_ctx.configured_store_binding_hash.as_deref(),
                binding_ctx.configured_store_id_raw.as_deref(),
            )
        })
    }

    /// Machine-readable report of client paths that enforce vs cannot enforce `#171` write-time policy.
    pub fn edit_policy_enforcement(&self) -> Value {
        crate::scoped_edits::edit_policy_enforcement_report()
    }

    // --- #251 Batch citation corrections & bidirectional decision rationale ---

    /// Resolve a bounded batch of exact cited `(node_id, revision)` pairs to visible
    /// correction paths at a pinned accepted snapshot with live host authority checks (#251).
    pub fn citation_corrections(
        &self,
        req: &CorrectionRequest,
        authority: &dyn HostAuthorityProvider,
    ) -> Result<CorrectionBatch, CoreError> {
        self.run(|| crate::corrections::resolve(req, authority))
    }

    /// Resolve a bounded batch of cited revisions under caller-provided scope/sensitivity bounds (#251).
    pub fn scoped_citation_corrections(
        &self,
        req: &ScopedCorrectionRequest,
    ) -> Result<CorrectionBatch, CoreError> {
        self.run(|| resolve_scoped_citation_corrections(req))
    }

    /// Walk bidirectional decision reversal chains (`D3 -> D2 -> D1` / `D1 -> D2 -> D3`)
    /// and separate "What applies now?" from historical rationale (#251).
    pub fn decision_chain(
        &self,
        req: &DecisionChainRequest,
    ) -> Result<DecisionChainReport, CoreError> {
        self.run(|| resolve_decision_chain(req))
    }

    // --- #252 Multi-assertion shared-origin provenance ---

    /// Analyze shared primary origins across a bounded set of claims with inspectable
    /// permitted witness paths, `all_of`/`any_of` support, and optional in-memory counterfactual exclusion (#252).
    pub fn analyze_shared_origins(
        &self,
        req: &SharedOriginRequest,
    ) -> Result<SharedOriginReport, CoreError> {
        self.run(|| analyze_shared_origins(req))
    }

    // --- #298 Read-only lifecycle preview & separately authorized maintenance ---

    /// Read-only lifecycle preview distinguishing event/recording/correction time, active holds,
    /// dormant exclusions vs withdrawals, unique evidence, consolidation proposals, and net storage (#298).
    pub fn lifecycle_preview(
        &self,
        req: &LifecyclePreviewRequest,
    ) -> Result<LifecyclePreviewReport, CoreError> {
        self.run(|| preview_lifecycle(req))
    }

    /// Separately authorized reversible attention transition (cool/forget/restore) bound to preview (#298).
    pub fn apply_reversible_attention(
        &self,
        req: &ReversibleAttentionRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| apply_reversible_attention(req))
    }

    /// Separately authorized rebuildable-first disposable storage pruning preserving required copies (#298).
    pub fn prune_disposable_storage(
        &self,
        req: &PruneDisposableRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| prune_disposable_storage(req))
    }

    /// Separately authorized justified consolidation (zero novel conclusions -> zero durable writes, #288/#298).
    pub fn apply_justified_consolidation(
        &self,
        req: &ConsolidationApplyRequest,
    ) -> Result<Value, CoreError> {
        self.run(|| apply_justified_consolidation(req))
    }

    // --- #354 Embedded project Git store & DL-RES-007 (#339, #341-#351, #355) composition ---

    /// Open a verified [`crate::git_transport::embedded_store::EmbeddedGitStore`] pinned to this
    /// engine's repository root without disturbing checkout, HEAD, branches, tags, or `FETCH_HEAD` (#354).
    pub fn open_embedded_store(
        &self,
        target: &crate::composition::StoreTargetSpec,
    ) -> Result<crate::git_transport::embedded_store::EmbeddedGitStore, CoreError> {
        target
            .open_in(&self.repo_root)
            .map_err(CoreError::from_engine_msg)
    }

    /// Write an atomic [`crate::composition::ContributionEnvelope`] onto a disjoint writer lane
    /// and return a readback-verified stage-bound [`crate::composition::OperationReceipt`] (#341/#348/#349/#350).
    pub fn compose_write(
        &self,
        target: &crate::composition::StoreTargetSpec,
        req: &crate::composition::ComposeWriteRequest,
    ) -> Result<crate::composition::ComposeWriteResponse, CoreError> {
        let store = self.open_embedded_store(target)?;
        crate::composition::write_contribution_to_lane(&store, req)
            .map_err(CoreError::from_engine_msg)
    }

    /// Roll up disjoint writer lanes into `<ref_prefix>/accepted` with ACI union, atomic conditional
    /// mutation checks, multi-parent Git custody, and CAS readback verification (#350/#349).
    pub fn compose_rollup(
        &self,
        target: &crate::composition::StoreTargetSpec,
        req: &crate::composition::ComposeRollupRequest,
    ) -> Result<crate::composition::ComposeRollupReport, CoreError> {
        let store = self.open_embedded_store(target)?;
        crate::composition::rollup_writers_to_accepted(&store, req)
            .map_err(CoreError::from_engine_msg)
    }

    /// Query exact/indexed common-context witnesses, correlated proof portfolios, context-local
    /// disagreement partitions, and optional `#351` session/receipt read floors (#342/#343/#344/#351/#355).
    pub fn compose_query(
        &self,
        target: &crate::composition::StoreTargetSpec,
        req: &crate::composition::ComposeQueryRequest,
    ) -> Result<crate::composition::ComposeQueryResponse, CoreError> {
        let store = self.open_embedded_store(target)?;
        crate::composition::query_with_session_floor(&store, req)
            .map_err(CoreError::from_engine_msg)
    }

    /// Independently reconcile an operation ID against actual local, writer, remote-tracking, and
    /// accepted Git refs without trusting client caches (#349).
    pub fn compose_reconcile(
        &self,
        target: &crate::composition::StoreTargetSpec,
        op_id: &str,
        expected_body_sha256: Option<&str>,
    ) -> Result<crate::composition::ReconciledOperationReport, CoreError> {
        let store = self.open_embedded_store(target)?;
        crate::composition::reconcile_operation(&store, op_id, expected_body_sha256)
            .map_err(CoreError::from_engine_msg)
    }
}
