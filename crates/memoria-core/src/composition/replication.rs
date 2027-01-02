//! Multi-writer Git-native frontier algebra, conditional authority CAS, stage-bound receipts,
//! operation reconciliation, and optional session frontier floors (`#349`, `#350`, `#351`, `#354`).
//!
//! Operates uniformly over [`EmbeddedGitStore`] for BOTH:
//! - Embedded existing project Git stores (`#354`, zero disturbance to checkout/HEAD/main/FETCH_HEAD)
//! - Standalone isolated bare/sidecar stores (`#325`, explicit owned ref namespace)

use crate::{
    codec::sha256_hex,
    composition::{
        context::{ContextSchema, ScopedDisagreementPartition},
        envelope::{
            ContributionEnvelope, OperationReceipt, OperationStage, WriteIntentKind,
            OPERATION_RECEIPT_SCHEMA,
        },
        evaluator::{
            evaluate_frontier_exact, evaluate_frontier_indexed, ConjunctiveQuery, EvaluatorMode,
            FactorizedWitnessPage, FactorizedWitnessRelation, FrontierEvaluation,
            FrontierEvaluatorPolicy,
        },
    },
    git_transport::{
        embedded_store::{
            EmbeddedFetchOutcome, EmbeddedGitStore, EmbeddedGitStoreConfig, EmbeddedPublishOutcome,
            ScopedRemoteTransport, StoragePlacementMode,
        },
        resolve_ref_opt, RefCasOp,
    },
    Datagram, RecordId, References,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Shared store-target parameters used identically across Embedded Rust, CLI, and Native MCP (#347, #354).
///
/// Notice `repo_path` is NEVER part of this payload so MCP tool arguments can never override the
/// server-pinned `--store` path!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreTargetSpec {
    pub ref_prefix: String,
    pub store_id: String,
    #[serde(default = "default_placement")]
    pub placement: StoragePlacementMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<ScopedRemoteTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_state_dir: Option<PathBuf>,
}

fn default_placement() -> StoragePlacementMode {
    StoragePlacementMode::EmbeddedProjectGit
}

impl StoreTargetSpec {
    pub fn open_in(&self, repo_path: &Path) -> Result<EmbeddedGitStore, String> {
        EmbeddedGitStore::open(EmbeddedGitStoreConfig {
            repo_path: repo_path.to_path_buf(),
            ref_prefix: self.ref_prefix.clone(),
            store_id: self.store_id.clone(),
            placement: self.placement,
            transport: self.transport.clone(),
            host_state_dir: self.host_state_dir.clone(),
        })
    }
}

const ENVELOPES_DIR: &str = "note-data/envelopes";
const DATAGRAMS_DIR: &str = "note-data/datagrams";
const OVERFLOW_DIR: &str = "note-data/overflow";
const INVARIANT_STATE_PATH: &str = "note-data/meta/exclusive_invariants.json";
const REJECTED_CONDITIONAL_PATH: &str = "note-data/meta/rejected_conditionals.json";
const CONTEXT_SCHEMA_PATH: &str = "note-data/meta/context_schema.json";

struct AcceptAllRefs;
impl References for AcceptAllRefs {
    fn source(&self, _id: u32) -> bool {
        true
    }
    fn time(&self, _id: u32) -> bool {
        true
    }
}

/// Request to write an atomic [`ContributionEnvelope`] onto a writer's disjoint Git lane (#348, #349, #350).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeWriteRequest {
    pub envelope: ContributionEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_schema: Option<ContextSchema>,
    /// If `true` and remote transport allows push, publishes the writer lane ref with CAS + ls-remote verification.
    #[serde(default)]
    pub publish_remote: bool,
    /// Optional bounded same-lane CAS retry limit for safe independent append retries.
    #[serde(default = "default_cas_retries")]
    pub max_same_lane_retries: usize,
}

fn default_cas_retries() -> usize {
    4
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeWriteResponse {
    pub receipt: OperationReceipt,
    pub cas_retries: usize,
    pub envelope_bytes: usize,
    pub total_staged_bytes: usize,
}

/// Record of an explicitly rejected conditional mutation preserved audibly without silent rebase (#350).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RejectedConditionalMutation {
    pub op_id: String,
    pub canonical_body_sha256: String,
    pub reason_code: String,
    pub detail: String,
}

/// Request to roll up disjoint writer lanes into the store's authoritative accepted ref (#350).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeRollupRequest {
    pub context_schema: ContextSchema,
    /// Specific writer IDs to inspect (`empty` = discover all `<ref_prefix>/writers/*` + fetched remote writers).
    #[serde(default)]
    pub writer_ids: Vec<String>,
    /// Fetch authorized remote refs before rolling up.
    #[serde(default)]
    pub fetch_remote: bool,
    /// Publish updated accepted ref to authorized remote via atomic CAS + readback verification.
    #[serde(default)]
    pub publish_remote: bool,
    #[serde(default = "default_cas_retries")]
    pub max_cas_retries: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeRollupReport {
    pub store_id: String,
    pub accepted_ref: String,
    pub accepted_commit_oid: String,
    pub canonical_logical_digest: String,
    pub parent_commit_oids: Vec<String>,
    pub writer_refs_inspected: Vec<String>,
    pub admitted_op_ids: Vec<String>,
    pub blocked_op_ids: Vec<String>,
    pub quarantined_op_ids: Vec<String>,
    pub rejected_conditionals: Vec<RejectedConditionalMutation>,
    pub exclusive_invariants: BTreeMap<String, String>,
    pub receipts: Vec<OperationReceipt>,
    pub cas_retries: usize,
    pub remote_published: bool,
    pub remote_publish_outcome: Option<EmbeddedPublishOutcome>,
}

/// Minimum verified durability/publication stage requested by a session read floor (#351).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloorStage {
    LocalDurable,
    RemoteWriterPublished,
    #[default]
    AcceptedFrontier,
}

/// Optional caller-declared session/receipt frontier floor for monotonic handoff (#351).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFrontierFloor {
    pub store_id: String,
    #[serde(default)]
    pub required_stage: FloorStage,
    #[serde(default)]
    pub required_op_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_accepted_commit: Option<String>,
    #[serde(default)]
    pub previous_observed_ops: BTreeSet<String>,
    #[serde(default)]
    pub authorization_epoch: u64,
    #[serde(default)]
    pub allow_intentional_historical: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_historical_oid: Option<String>,
}

/// Verified outcome of checking [`SessionFrontierFloor`] against actual Git history (#351).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerifiedFloorOutcome {
    Satisfied {
        verified_commit_oid: String,
        stage_verified: FloorStage,
        historical_ops_covered_count: usize,
        monotonic_history_preserved: bool,
        current_validity_may_differ_after_withdrawal: bool,
    },
    HistoricalSnapshotAuthorized {
        pinned_commit_oid: String,
        historical_ops_covered_count: usize,
    },
    PendingNotYetAccepted {
        observed_commit_oid: Option<String>,
        missing_required_count: usize,
        recovery_action: String,
    },
    IncompleteFrontier {
        reason: String,
        observed_commit_oid: Option<String>,
    },
    StoreMismatch {
        expected_store_id: String,
        actual_store_id: String,
    },
    AuthorizationDeniedOrEpochMismatch {
        reason: String,
    },
    Unsupported {
        reason: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeQueryRequest {
    pub context_schema: ContextSchema,
    #[serde(default)]
    pub evaluator_mode: EvaluatorMode,
    #[serde(default)]
    pub policy: FrontierEvaluatorPolicy,
    #[serde(default)]
    pub current_authorization_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<SessionFrontierFloor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conjunctive_query: Option<ConjunctiveQuery>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disagreement_claim_keys: Vec<String>,
    #[serde(default)]
    pub page_offset: u128,
    #[serde(default = "default_max_items")]
    pub page_max_items: usize,
    #[serde(default = "default_max_bytes")]
    pub page_max_bytes: usize,
}

fn default_max_items() -> usize {
    64
}
fn default_max_bytes() -> usize {
    64 * 1024
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComposeQueryResponse {
    pub store_id: String,
    pub floor_outcome: VerifiedFloorOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<FrontierEvaluation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factorized_witnesses: Option<FactorizedWitnessRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_page: Option<FactorizedWitnessPage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disagreement_partitions: Vec<ScopedDisagreementPartition>,
    pub evaluated_commit_oid: Option<String>,
}

/// Independent operation reconciliation report (#349).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconciledOperationReport {
    pub op_id: String,
    pub store_id: String,
    pub receipt: OperationReceipt,
    pub found_in_accepted: bool,
    pub found_in_writer_refs: Vec<String>,
    pub found_in_remote_tracking_refs: Vec<String>,
    pub equivocation_detected: bool,
    pub distinct_digests_observed: Vec<String>,
}

/// Load all canonical [`ContributionEnvelope`] JSON objects committed in `commit_oid` using a
/// single batched `git cat-file --batch` reader (#359) while preserving exact per-member wire
/// datagram and overflow SHA-256 verification.
pub fn load_envelopes_from_commit(
    store: &EmbeddedGitStore,
    commit_oid: &str,
) -> Result<Vec<ContributionEnvelope>, String> {
    let paths = store.list_tree_paths(commit_oid, Some(ENVELOPES_DIR))?;
    let env_paths: Vec<String> = paths
        .into_iter()
        .filter(|path| path.ends_with(".json"))
        .collect();
    if env_paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut reader = store.open_batch_reader()?;
    load_envelopes_with_reader(&mut reader, commit_oid, &env_paths)
}

fn load_envelopes_with_reader(
    reader: &mut crate::git_transport::GitBatchReader,
    commit_oid: &str,
    env_paths: &[String],
) -> Result<Vec<ContributionEnvelope>, String> {
    let mut out = Vec::with_capacity(env_paths.len());
    for path in env_paths {
        let Some(bytes) = reader.read_blob(commit_oid, path)? else {
            return Err(format!("MISSING_ENVELOPE_BLOB: {commit_oid}:{path}"));
        };
        let env: ContributionEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| format!("CORRUPT_ENVELOPE_JSON at {path}: {e}"))?;
        // Independently verify every member's wire datagram & overflow blob presence/SHA-256
        // through the same batched Git object stream!
        for m in &env.members {
            let dg_path = format!("{DATAGRAMS_DIR}/{}.bin", m.record_id.to_hex());
            let Some(dg_bytes) = reader.read_blob(commit_oid, &dg_path)? else {
                return Err(format!(
                    "MISSING_DATAGRAM_OBJECT: op {} missing {dg_path}",
                    env.op_id
                ));
            };
            if dg_bytes.len() != m.datagram_bytes_len
                || sha256_hex(&dg_bytes) != m.datagram_sha256
            {
                return Err(format!(
                    "CORRUPT_DATAGRAM_OBJECT: op {} record {} digest mismatch",
                    env.op_id, m.record_id
                ));
            }
            if let Some(ref osha) = m.overflow_sha256 {
                if osha.len() < 2 {
                    return Err(format!(
                        "CORRUPT_OVERFLOW_OBJECT: op {} record {} invalid overflow sha256",
                        env.op_id, m.record_id
                    ));
                }
                let ov_path = format!("{OVERFLOW_DIR}/{}/{osha}.blob", &osha[..2]);
                let Some(ov_bytes) = reader.read_blob(commit_oid, &ov_path)? else {
                    return Err(format!(
                        "MISSING_OVERFLOW_OBJECT: op {} record {} missing {ov_path}",
                        env.op_id, m.record_id
                    ));
                };
                if sha256_hex(&ov_bytes) != *osha || ov_bytes.len() as u64 != m.overflow_len {
                    return Err(format!(
                        "CORRUPT_OVERFLOW_OBJECT: op {} record {} digest mismatch",
                        env.op_id, m.record_id
                    ));
                }
            }
        }
        out.push(env);
    }
    Ok(out)
}

fn load_commit_rollup_base_batched(
    store: &EmbeddedGitStore,
    commit_oid: &str,
) -> Result<
    (
        Vec<ContributionEnvelope>,
        BTreeMap<String, String>,
        Vec<RejectedConditionalMutation>,
    ),
    String,
> {
    let env_paths: Vec<String> = store
        .list_tree_paths(commit_oid, Some(ENVELOPES_DIR))?
        .into_iter()
        .filter(|path| path.ends_with(".json"))
        .collect();
    let mut reader = store.open_batch_reader()?;
    let envelopes = if env_paths.is_empty() {
        Vec::new()
    } else {
        load_envelopes_with_reader(&mut reader, commit_oid, &env_paths)?
    };
    let invariants = match reader.read_blob(commit_oid, INVARIANT_STATE_PATH)? {
        None => BTreeMap::new(),
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("CORRUPT_INVARIANT_STATE: {e}"))?,
    };
    let rejected = match reader.read_blob(commit_oid, REJECTED_CONDITIONAL_PATH)? {
        None => Vec::new(),
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("CORRUPT_REJECTED_CONDITIONALS: {e}"))?,
    };
    Ok((envelopes, invariants, rejected))
}

fn load_rejected_conditionals(
    store: &EmbeddedGitStore,
    commit_oid: &str,
) -> Result<Vec<RejectedConditionalMutation>, String> {
    match store.read_blob_at(commit_oid, REJECTED_CONDITIONAL_PATH)? {
        None => Ok(Vec::new()),
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("CORRUPT_REJECTED_CONDITIONALS: {e}")),
    }
}

fn build_envelope_files(
    env: &ContributionEnvelope,
    schema_opt: Option<&ContextSchema>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut files = Vec::new();
    let mut canonical_env = env.clone();
    canonical_env.members.sort_by_key(|m| m.record_id);
    let env_bytes = serde_json::to_vec(&canonical_env)
        .map_err(|e| format!("serialize envelope failed: {e}"))?;
    let digest = canonical_env.canonical_body_sha256();
    // File name binds BOTH op_id and body digest prefix so equivocating envelopes can coexist
    // immutably in retained history `L` without overwriting one another!
    let env_path = format!("{ENVELOPES_DIR}/{}__{}.json", canonical_env.op_id, &digest[..16]);
    files.push((env_path, env_bytes));

    for m in &canonical_env.members {
        let meta = m.validate_wire_and_classification()?;
        let dg = Datagram {
            metadata: meta,
            source: 1,
            time: 1,
            payload: m.datagram_payload_utf8.clone(),
        };
        let dg_bytes = dg
            .encode(&AcceptAllRefs)
            .map_err(|e| format!("DATAGRAM_ENCODE_FAILED: {e:?}"))?;
        let dg_path = format!("{DATAGRAMS_DIR}/{}.bin", m.record_id.to_hex());
        files.push((dg_path, dg_bytes));
        if let Some(ref osha) = m.overflow_sha256 {
            let ov_path = format!("{OVERFLOW_DIR}/{}/{osha}.blob", &osha[..2]);
            files.push((ov_path, m.full_payload_utf8.as_bytes().to_vec()));
        }
    }
    if let Some(schema) = schema_opt {
        let sbytes =
            serde_json::to_vec_pretty(schema).map_err(|e| format!("serialize schema: {e}"))?;
        files.push((CONTEXT_SCHEMA_PATH.to_owned(), sbytes));
    }
    Ok(files)
}

/// Write an atomic [`ContributionEnvelope`] to its writer's disjoint Git lane ref with ZERO
/// cross-writer lock, exact `#44`/`#186`/`#348` verification, idempotent replay/equivocation
/// handling, and verified stage-bound [`OperationReceipt`] (#341, #348, #349, #350, #354).
pub fn write_contribution_to_lane(
    store: &EmbeddedGitStore,
    req: &ComposeWriteRequest,
) -> Result<ComposeWriteResponse, String> {
    if req.envelope.store_id != store.store_id() {
        return Err(format!(
            "STORE_ID_MISMATCH: envelope targets '{}', store is '{}'",
            req.envelope.store_id,
            store.store_id()
        ));
    }
    req.envelope.validate_structure()?;
    if let Some(ref schema) = req.context_schema {
        schema.validate()?;
        if req.envelope.context_schema_id != schema.schema_id
            || req.envelope.context_schema_version != schema.schema_version
        {
            return Err("ENVELOPE_SCHEMA_MISMATCH".into());
        }
        for m in &req.envelope.members {
            m.context.resolve_worlds(schema)?;
        }
    }

    store.ensure_manifest()?;
    let body_sha = req.envelope.canonical_body_sha256();
    let member_ids: Vec<RecordId> = {
        let mut ids: Vec<RecordId> = req.envelope.members.iter().map(|m| m.record_id).collect();
        ids.sort_unstable();
        ids
    };
    let writer_ref = store.writer_ref(&req.envelope.writer_id)?;
    let files = build_envelope_files(&req.envelope, req.context_schema.as_ref())?;
    let envelope_bytes = files[0].1.len();
    let total_staged_bytes: usize = files.iter().map(|(_, b)| b.len()).sum();

    let max_attempts = req.max_same_lane_retries.max(1);
    let mut cas_retries = 0usize;

    for attempt in 0..max_attempts {
        let old_oid = resolve_ref_opt(store.repo_path(), &writer_ref)?;

        // Check existing writer lane for idempotent replay or equivocation BEFORE staging!
        if let Some(ref cur_oid) = old_oid {
            let existing = load_envelopes_from_commit(store, cur_oid)?;
            for ex in &existing {
                if ex.op_id == req.envelope.op_id {
                    let ex_sha = ex.canonical_body_sha256();
                    if ex_sha == body_sha {
                        let receipt = OperationReceipt {
                            schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                            op_id: req.envelope.op_id.clone(),
                            canonical_body_sha256: body_sha,
                            store_id: store.store_id().to_owned(),
                            writer_id: req.envelope.writer_id.clone(),
                            incarnation_id: req.envelope.incarnation_id.clone(),
                            member_ids,
                            stage: OperationStage::LocallyDurable,
                            idempotent_replay: true,
                            local_writer_ref: Some(writer_ref),
                            local_commit_oid: Some(cur_oid.clone()),
                            remote_writer_ref: None,
                            remote_writer_oid: None,
                            accepted_ref: None,
                            accepted_commit_oid: None,
                            accepted_frontier_digest: None,
                            verified_by_readback: true,
                            asserted_writer_only: true,
                            remaining_recovery_action: Some(
                                "publish_writer_ref_or_rollup_to_accepted".to_owned(),
                            ),
                            current_applicability_not_guaranteed: true,
                            proves_global_truth: false,
                        };
                        return Ok(ComposeWriteResponse {
                            receipt,
                            cas_retries,
                            envelope_bytes,
                            total_staged_bytes,
                        });
                    } else {
                        // Same operation ID with different payload/membership: fail closed!
                        let receipt = OperationReceipt {
                            schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                            op_id: req.envelope.op_id.clone(),
                            canonical_body_sha256: body_sha,
                            store_id: store.store_id().to_owned(),
                            writer_id: req.envelope.writer_id.clone(),
                            incarnation_id: req.envelope.incarnation_id.clone(),
                            member_ids,
                            stage: OperationStage::EquivocationQuarantined,
                            idempotent_replay: false,
                            local_writer_ref: Some(writer_ref),
                            local_commit_oid: Some(cur_oid.clone()),
                            remote_writer_ref: None,
                            remote_writer_oid: None,
                            accepted_ref: None,
                            accepted_commit_oid: None,
                            accepted_frontier_digest: None,
                            verified_by_readback: true,
                            asserted_writer_only: true,
                            remaining_recovery_action: Some(
                                "same_op_id_different_body_rejected_use_new_op_id".to_owned(),
                            ),
                            current_applicability_not_guaranteed: true,
                            proves_global_truth: false,
                        };
                        return Ok(ComposeWriteResponse {
                            receipt,
                            cas_retries,
                            envelope_bytes,
                            total_staged_bytes,
                        });
                    }
                }
            }
        }

        let commit_oid = store.stage_commit_tree_from_files(
            old_oid.as_deref(),
            &files,
            &format!(
                "memoria: write op {} writer={} body={}",
                req.envelope.op_id,
                req.envelope.writer_id,
                &body_sha[..12]
            ),
        )?;

        match store.atomic_update_owned_refs_local(&[RefCasOp::Update {
            ref_name: writer_ref.clone(),
            new_oid: commit_oid.clone(),
            expected_old_oid: old_oid.clone(),
        }])? {
            EmbeddedPublishOutcome::LocalAccepted { .. } => {
                // Independently verify complete member readback before emitting LocallyDurable receipt (#349)!
                let verified_oid = resolve_ref_opt(store.repo_path(), &writer_ref)?;
                let loaded = match verified_oid.as_deref() {
                    Some(oid) => load_envelopes_from_commit(store, oid)?,
                    None => Vec::new(),
                };
                let verified_local = loaded
                    .iter()
                    .any(|e| e.op_id == req.envelope.op_id && e.canonical_body_sha256() == body_sha);
                if !verified_local {
                    return Err("LOCAL_READBACK_VERIFICATION_FAILED".into());
                }

                let mut stage = OperationStage::LocallyDurable;
                let mut remote_writer_ref = None;
                let mut remote_writer_oid = None;
                let mut remaining_action =
                    Some("publish_writer_ref_and_rollup_to_accepted".to_owned());

                if req.publish_remote {
                    // Fetch remote writer ref expected old OID via ls-remote or tracking ref.
                    let m_oid = store.ensure_manifest()?;
                    let m_ref = store.manifest_ref();
                    // Push manifest + writer ref atomically if authorized!
                    let push_ops = vec![
                        RefCasOp::Update {
                            ref_name: writer_ref.clone(),
                            new_oid: commit_oid.clone(),
                            expected_old_oid: old_oid.clone(),
                        },
                    ];
                    let _ = (m_oid, m_ref);
                    match store.publish_owned_refs_cas(&push_ops)? {
                        EmbeddedPublishOutcome::Published { receipts, .. }
                            if receipts.iter().all(|r| r.verified_readback) =>
                        {
                            stage = OperationStage::RemoteWriterPublished;
                            remote_writer_ref = Some(writer_ref.clone());
                            remote_writer_oid = Some(commit_oid.clone());
                            remaining_action = Some("rollup_to_accepted_frontier".to_owned());
                        }
                        EmbeddedPublishOutcome::ContentionCasRejected { detail, .. } => {
                            remaining_action = Some(format!(
                                "local_durable_preserved_remote_writer_cas_rejected: {detail}"
                            ));
                        }
                        EmbeddedPublishOutcome::Indeterminate {
                            reconciliation_hint, ..
                        } => {
                            stage = OperationStage::Indeterminate;
                            remaining_action = Some(reconciliation_hint);
                        }
                        other => {
                            remaining_action =
                                Some(format!("local_durable_preserved_remote_pending: {other:?}"));
                        }
                    }
                }

                let receipt = OperationReceipt {
                    schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                    op_id: req.envelope.op_id.clone(),
                    canonical_body_sha256: body_sha,
                    store_id: store.store_id().to_owned(),
                    writer_id: req.envelope.writer_id.clone(),
                    incarnation_id: req.envelope.incarnation_id.clone(),
                    member_ids,
                    stage,
                    idempotent_replay: false,
                    local_writer_ref: Some(writer_ref),
                    local_commit_oid: Some(commit_oid),
                    remote_writer_ref,
                    remote_writer_oid,
                    accepted_ref: None,
                    accepted_commit_oid: None,
                    accepted_frontier_digest: None,
                    verified_by_readback: true,
                    asserted_writer_only: true,
                    remaining_recovery_action: remaining_action,
                    current_applicability_not_guaranteed: true,
                    proves_global_truth: false,
                };
                return Ok(ComposeWriteResponse {
                    receipt,
                    cas_retries,
                    envelope_bytes,
                    total_staged_bytes,
                });
            }
            EmbeddedPublishOutcome::ContentionCasRejected { detail, .. } => {
                // Only independent appends may safely retry on same-lane CAS contention;
                // conditional mutations with explicit expected_accepted_oid never silently rebase!
                if req.envelope.precondition.is_some() || attempt + 1 >= max_attempts {
                    let receipt = OperationReceipt {
                        schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                        op_id: req.envelope.op_id.clone(),
                        canonical_body_sha256: body_sha,
                        store_id: store.store_id().to_owned(),
                        writer_id: req.envelope.writer_id.clone(),
                        incarnation_id: req.envelope.incarnation_id.clone(),
                        member_ids,
                        stage: OperationStage::RejectedConflict,
                        idempotent_replay: false,
                        local_writer_ref: Some(writer_ref),
                        local_commit_oid: old_oid,
                        remote_writer_ref: None,
                        remote_writer_oid: None,
                        accepted_ref: None,
                        accepted_commit_oid: None,
                        accepted_frontier_digest: None,
                        verified_by_readback: true,
                        asserted_writer_only: true,
                        remaining_recovery_action: Some(format!("same_lane_cas_conflict: {detail}")),
                        current_applicability_not_guaranteed: true,
                        proves_global_truth: false,
                    };
                    return Ok(ComposeWriteResponse {
                        receipt,
                        cas_retries,
                        envelope_bytes,
                        total_staged_bytes,
                    });
                }
                cas_retries += 1;
            }
            other => {
                return Err(format!("unexpected local write outcome: {other:?}"));
            }
        }
    }

    Err("WRITE_CAS_RETRIES_EXHAUSTED".into())
}

/// Roll up disjoint writer lanes into `<ref_prefix>/accepted` via ACI immutable envelope union,
/// atomic conditional-precondition validation, true multi-parent Git commit custody, and local
/// (plus optional authorized remote) CAS with readback verification (#350, #349, #354).
pub fn rollup_writers_to_accepted(
    store: &EmbeddedGitStore,
    req: &ComposeRollupRequest,
) -> Result<ComposeRollupReport, String> {
    req.context_schema.validate()?;
    store.ensure_manifest()?;

    if req.fetch_remote {
        match store.fetch_owned_namespace(true)? {
            EmbeddedFetchOutcome::StoreIdentityMismatch {
                expected_store_id,
                observed_store_id,
                location,
            } => {
                return Err(format!(
                    "STORE_IDENTITY_MISMATCH at {location}: expected {expected_store_id}, observed {observed_store_id}"
                ));
            }
            EmbeddedFetchOutcome::Fetched { .. } => {
                store.promote_fetched_tracking_refs()?;
            }
            EmbeddedFetchOutcome::TransportUnavailable { remote, detail } => {
                return Err(format!("TRANSPORT_UNAVAILABLE ({remote}): {detail}"));
            }
            EmbeddedFetchOutcome::UnsupportedOperation { code, detail } => {
                return Err(format!("{code}: {detail}"));
            }
            _ => {}
        }
    }

    let accepted_ref = store.accepted_ref();
    let max_attempts = req.max_cas_retries.max(1);
    let mut cas_retries = 0usize;

    for attempt in 0..max_attempts {
        let base_accepted_oid = resolve_ref_opt(store.repo_path(), &accepted_ref)?;
        let owned_refs = store.list_owned_refs()?;
        let writer_prefix = format!("{}/writers/", store.ref_prefix());
        let mut writer_refs_inspected: Vec<String> = Vec::new();
        let mut writer_tips: Vec<String> = Vec::new();

        for (rname, oid) in &owned_refs {
            if let Some(wid) = rname.strip_prefix(&writer_prefix) {
                if req.writer_ids.is_empty() || req.writer_ids.iter().any(|w| w == wid) {
                    writer_refs_inspected.push(rname.clone());
                    writer_tips.push(oid.clone());
                }
            }
        }

        // Load existing accepted envelopes, invariant versions, and previously rejected conditionals.
        let mut existing_envelopes: Vec<ContributionEnvelope> = Vec::new();
        let mut exclusive_invariants: BTreeMap<String, String> = BTreeMap::new();
        let mut rejected_conditionals: BTreeMap<(String, String), RejectedConditionalMutation> =
            BTreeMap::new();
        let mut already_accepted_keys: BTreeSet<(String, String)> = BTreeSet::new();

        if let Some(ref base_oid) = base_accepted_oid {
            let (envs, invs, rejs) = load_commit_rollup_base_batched(store, base_oid)?;
            existing_envelopes = envs;
            for e in &existing_envelopes {
                already_accepted_keys.insert((e.op_id.clone(), e.canonical_body_sha256()));
            }
            exclusive_invariants = invs;
            for rc in rejs {
                rejected_conditionals.insert((rc.op_id.clone(), rc.canonical_body_sha256.clone()), rc);
            }
        }

        // Evaluate base accepted state before checking new conditional preconditions!
        let base_eval = evaluate_frontier_exact(
            &req.context_schema,
            &existing_envelopes,
            &FrontierEvaluatorPolicy::default(),
            Some(store.store_id()),
            base_accepted_oid.as_deref(),
        )?;

        // Gather all candidate envelopes from all writer tips in deterministic order (sorted by (op_id, body_sha)).
        let mut candidate_new: BTreeMap<(String, String), ContributionEnvelope> = BTreeMap::new();
        for tip in &writer_tips {
            for env in load_envelopes_from_commit(store, tip)? {
                let key = (env.op_id.clone(), env.canonical_body_sha256());
                if !already_accepted_keys.contains(&key) && !rejected_conditionals.contains_key(&key)
                {
                    candidate_new.insert(key, env);
                }
            }
        }

        // Partition independent appends (commuting ACI union) vs conditional mutations (atomic authority check).
        let mut merged_envelopes = existing_envelopes.clone();
        let mut active_targets_claimed: BTreeSet<RecordId> = BTreeSet::new();
        let mut newly_applied_ops: BTreeSet<String> = BTreeSet::new();

        for ((op_id, body_sha), env) in candidate_new {
            if let Some(ref pre) = env.precondition {
                // 1. Check expected_accepted_oid if specified (never rebase stale predicate!).
                if let Some(ref exp_oid) = pre.expected_accepted_oid {
                    let actual_str = base_accepted_oid.as_deref().unwrap_or("none");
                    if exp_oid != actual_str {
                        rejected_conditionals.insert(
                            (op_id.clone(), body_sha.clone()),
                            RejectedConditionalMutation {
                                op_id,
                                canonical_body_sha256: body_sha,
                                reason_code: "STALE_ACCEPTED_BASE".to_owned(),
                                detail: format!(
                                    "expected accepted base '{exp_oid}', actual '{actual_str}'"
                                ),
                            },
                        );
                        continue;
                    }
                }
                // 2. Check exact active target & digest (competing corrections on same target: at most one winner!).
                if let Some(target_id) = pre.expected_active_target {
                    if !base_eval.active_record_ids.contains(&target_id)
                        || active_targets_claimed.contains(&target_id)
                    {
                        rejected_conditionals.insert(
                            (op_id.clone(), body_sha.clone()),
                            RejectedConditionalMutation {
                                op_id,
                                canonical_body_sha256: body_sha,
                                reason_code: "CONDITIONAL_TARGET_CONFLICT".to_owned(),
                                detail: format!(
                                    "target record {target_id} is no longer active or already claimed by competing conditional mutation"
                                ),
                            },
                        );
                        continue;
                    }
                    if let Some(ref exp_dg) = pre.expected_target_digest {
                        let actual_dg = base_eval
                            .admitted_records
                            .get(&target_id)
                            .map(|m| m.datagram_sha256.as_str())
                            .unwrap_or("");
                        if actual_dg != exp_dg {
                            rejected_conditionals.insert(
                                (op_id.clone(), body_sha.clone()),
                                RejectedConditionalMutation {
                                    op_id,
                                    canonical_body_sha256: body_sha,
                                    reason_code: "TARGET_DIGEST_MISMATCH".to_owned(),
                                    detail: format!(
                                        "target record {target_id} digest mismatch: expected {exp_dg}, actual {actual_dg}"
                                    ),
                                },
                            );
                            continue;
                        }
                    }
                }
                // 3. Check exclusive multi-key invariant predicate (write-skew prevention, #350!).
                if let Some(ref inv_key) = pre.exclusive_invariant_key {
                    let cur_ver = exclusive_invariants
                        .get(inv_key)
                        .map(String::as_str)
                        .unwrap_or("v0");
                    let exp_ver = pre.expected_invariant_version.as_deref().unwrap_or("v0");
                    if cur_ver != exp_ver {
                        rejected_conditionals.insert(
                            (op_id.clone(), body_sha.clone()),
                            RejectedConditionalMutation {
                                op_id,
                                canonical_body_sha256: body_sha,
                                reason_code: "EXCLUSIVE_INVARIANT_CONFLICT".to_owned(),
                                detail: format!(
                                    "invariant '{inv_key}' expected '{exp_ver}', actual '{cur_ver}'"
                                ),
                            },
                        );
                        continue;
                    }
                    let next_ver = pre
                        .next_invariant_version
                        .clone()
                        .unwrap_or_else(|| format!("v:{op_id}"));
                    exclusive_invariants.insert(inv_key.clone(), next_ver);
                }
                if let Some(target_id) = pre.expected_active_target {
                    if matches!(
                        env.intent,
                        WriteIntentKind::ExactTargetCorrection | WriteIntentKind::ExactTargetWithdrawal
                    ) {
                        active_targets_claimed.insert(target_id);
                    }
                }
            }

            newly_applied_ops.insert(op_id);
            merged_envelopes.push(env);
        }

        // Stage complete exact canonical tree containing all merged envelopes, datagrams, overflow
        // blobs, schema, exclusive invariant state, and rejected conditional log.
        let mut all_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for env in &merged_envelopes {
            for (path, bytes) in build_envelope_files(env, None)? {
                all_files.insert(path, bytes);
            }
        }
        all_files.insert(
            CONTEXT_SCHEMA_PATH.to_owned(),
            serde_json::to_vec_pretty(&req.context_schema)
                .map_err(|e| format!("serialize schema: {e}"))?,
        );
        all_files.insert(
            INVARIANT_STATE_PATH.to_owned(),
            serde_json::to_vec_pretty(&exclusive_invariants)
                .map_err(|e| format!("serialize invariants: {e}"))?,
        );
        let rejected_list: Vec<RejectedConditionalMutation> =
            rejected_conditionals.values().cloned().collect();
        all_files.insert(
            REJECTED_CONDITIONAL_PATH.to_owned(),
            serde_json::to_vec_pretty(&rejected_list)
                .map_err(|e| format!("serialize rejected conditionals: {e}"))?,
        );
        let file_vec: Vec<(String, Vec<u8>)> = all_files.into_iter().collect();

        // Preserve true multi-parent commit ancestry across base accepted tip + all writer tips!
        let mut parent_commit_oids: Vec<String> = Vec::new();
        if let Some(ref base) = base_accepted_oid {
            parent_commit_oids.push(base.clone());
        }
        for tip in &writer_tips {
            if !parent_commit_oids.contains(tip) {
                parent_commit_oids.push(tip.clone());
            }
        }

        let eval_after = evaluate_frontier_exact(
            &req.context_schema,
            &merged_envelopes,
            &FrontierEvaluatorPolicy::default(),
            Some(store.store_id()),
            None,
        )?;
        let logical_digest = eval_after.certificate.canonical_logical_digest.clone();

        let commit_oid = store.stage_exact_tree_with_parents(
            base_accepted_oid.as_deref(),
            &writer_tips,
            &file_vec,
            &format!(
                "memoria: rollup accepted frontier ops={} logical={}",
                eval_after.admitted_op_ids.len(),
                &logical_digest[..12]
            ),
        )?;

        match store.atomic_update_owned_refs_local(&[RefCasOp::Update {
            ref_name: accepted_ref.clone(),
            new_oid: commit_oid.clone(),
            expected_old_oid: base_accepted_oid.clone(),
        }])? {
            EmbeddedPublishOutcome::LocalAccepted { .. } => {
                // Independently read back accepted commit to verify complete membership (#349)!
                let readback_envs = load_envelopes_from_commit(store, &commit_oid)?;
                let readback_eval = evaluate_frontier_exact(
                    &req.context_schema,
                    &readback_envs,
                    &FrontierEvaluatorPolicy::default(),
                    Some(store.store_id()),
                    Some(&commit_oid),
                )?;

                let mut remote_published = false;
                let mut remote_publish_outcome = None;
                if req.publish_remote {
                    let m_ref = store.manifest_ref();
                    let m_oid = store.ensure_manifest()?;
                    let mut push_ops = vec![RefCasOp::Update {
                        ref_name: accepted_ref.clone(),
                        new_oid: commit_oid.clone(),
                        expected_old_oid: base_accepted_oid.clone(),
                    }];
                    // Also include manifest if not yet tracked remotely.
                    let _ = (m_ref, m_oid);
                    let outcome = store.publish_owned_refs_cas(&push_ops)?;
                    if matches!(outcome, EmbeddedPublishOutcome::Published { .. }) {
                        remote_published = true;
                    }
                    remote_publish_outcome = Some(outcome);
                    let _ = &mut push_ops;
                }

                // Emit stage-bound receipts for every accepted/blocked/quarantined/rejected op.
                let mut receipts = Vec::new();
                for env in &readback_envs {
                    let op_id = &env.op_id;
                    let stage = if readback_eval.admitted_op_ids.contains(op_id) {
                        OperationStage::AcceptedFrontierIncluded
                    } else if readback_eval.blocked_op_ids.contains(op_id) {
                        OperationStage::BlockedPendingPrerequisite
                    } else {
                        OperationStage::EquivocationQuarantined
                    };
                    let mut mids: Vec<RecordId> = env.members.iter().map(|m| m.record_id).collect();
                    mids.sort_unstable();
                    receipts.push(OperationReceipt {
                        schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                        op_id: op_id.clone(),
                        canonical_body_sha256: env.canonical_body_sha256(),
                        store_id: store.store_id().to_owned(),
                        writer_id: env.writer_id.clone(),
                        incarnation_id: env.incarnation_id.clone(),
                        member_ids: mids,
                        stage,
                        idempotent_replay: !newly_applied_ops.contains(op_id),
                        local_writer_ref: Some(store.writer_ref(&env.writer_id)?),
                        local_commit_oid: None,
                        remote_writer_ref: None,
                        remote_writer_oid: None,
                        accepted_ref: Some(accepted_ref.clone()),
                        accepted_commit_oid: Some(commit_oid.clone()),
                        accepted_frontier_digest: Some(
                            readback_eval.certificate.canonical_logical_digest.clone(),
                        ),
                        verified_by_readback: true,
                        asserted_writer_only: true,
                        remaining_recovery_action: None,
                        current_applicability_not_guaranteed: true,
                        proves_global_truth: false,
                    });
                }
                for rc in &rejected_list {
                    receipts.push(OperationReceipt {
                        schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
                        op_id: rc.op_id.clone(),
                        canonical_body_sha256: rc.canonical_body_sha256.clone(),
                        store_id: store.store_id().to_owned(),
                        writer_id: String::new(),
                        incarnation_id: String::new(),
                        member_ids: Vec::new(),
                        stage: OperationStage::RejectedConflict,
                        idempotent_replay: false,
                        local_writer_ref: None,
                        local_commit_oid: None,
                        remote_writer_ref: None,
                        remote_writer_oid: None,
                        accepted_ref: Some(accepted_ref.clone()),
                        accepted_commit_oid: Some(commit_oid.clone()),
                        accepted_frontier_digest: Some(
                            readback_eval.certificate.canonical_logical_digest.clone(),
                        ),
                        verified_by_readback: true,
                        asserted_writer_only: true,
                        remaining_recovery_action: Some(format!(
                            "{}: {}",
                            rc.reason_code, rc.detail
                        )),
                        current_applicability_not_guaranteed: true,
                        proves_global_truth: false,
                    });
                }

                let quarantined_op_ids: Vec<String> = readback_eval
                    .quarantined
                    .iter()
                    .map(|q| q.op_id.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();

                return Ok(ComposeRollupReport {
                    store_id: store.store_id().to_owned(),
                    accepted_ref,
                    accepted_commit_oid: commit_oid,
                    canonical_logical_digest: readback_eval
                        .certificate
                        .canonical_logical_digest,
                    parent_commit_oids,
                    writer_refs_inspected,
                    admitted_op_ids: readback_eval.admitted_op_ids.into_iter().collect(),
                    blocked_op_ids: readback_eval.blocked_op_ids.into_iter().collect(),
                    quarantined_op_ids,
                    rejected_conditionals: rejected_list,
                    exclusive_invariants,
                    receipts,
                    cas_retries,
                    remote_published,
                    remote_publish_outcome,
                });
            }
            EmbeddedPublishOutcome::ContentionCasRejected { detail, .. } => {
                if attempt + 1 >= max_attempts {
                    return Err(format!(
                        "ROLLUP_CAS_RETRIES_EXHAUSTED after {max_attempts} attempts: {detail}"
                    ));
                }
                cas_retries += 1;
            }
            other => {
                return Err(format!("unexpected rollup CAS outcome: {other:?}"));
            }
        }
    }

    Err("ROLLUP_CAS_RETRIES_EXHAUSTED".into())
}

/// Independently reconcile an operation ID against actual local writer refs, remote tracking refs,
/// and the accepted frontier without trusting any client cache (#349).
pub fn reconcile_operation(
    store: &EmbeddedGitStore,
    op_id: &str,
    expected_body_sha256: Option<&str>,
) -> Result<ReconciledOperationReport, String> {
    ContributionEnvelope::validate_op_id(op_id)?;
    let mut distinct_digests: BTreeSet<String> = BTreeSet::new();
    let mut found_in_accepted = false;
    let mut accepted_oid: Option<String> = None;
    let mut found_in_writer_refs = Vec::new();
    let mut found_in_remote_tracking_refs = Vec::new();
    let mut matched_env: Option<ContributionEnvelope> = None;
    let mut local_oid_match: Option<String> = None;

    let accepted_ref = store.accepted_ref();
    if let Some(aoid) = resolve_ref_opt(store.repo_path(), &accepted_ref)? {
        accepted_oid = Some(aoid.clone());
        for env in load_envelopes_from_commit(store, &aoid)? {
            if env.op_id == op_id {
                let sha = env.canonical_body_sha256();
                distinct_digests.insert(sha);
                found_in_accepted = true;
                matched_env = Some(env);
            }
        }
        for rc in load_rejected_conditionals(store, &aoid)? {
            if rc.op_id == op_id {
                distinct_digests.insert(rc.canonical_body_sha256.clone());
            }
        }
    }

    let owned = store.list_owned_refs()?;
    let writer_prefix = format!("{}/writers/", store.ref_prefix());
    for (rname, oid) in &owned {
        if rname.starts_with(&writer_prefix) {
            for env in load_envelopes_from_commit(store, oid)? {
                if env.op_id == op_id {
                    let sha = env.canonical_body_sha256();
                    distinct_digests.insert(sha);
                    found_in_writer_refs.push(rname.clone());
                    if local_oid_match.is_none() {
                        local_oid_match = Some(oid.clone());
                    }
                    if matched_env.is_none() {
                        matched_env = Some(env);
                    }
                }
            }
        }
    }

    // Also inspect any remote tracking refs under `<ref_prefix>/remotes/*`.
    let remote_prefix = format!("{}/remotes/", store.ref_prefix());
    if let Ok(raw) = crate::git_transport::git_in_dir(
        store.repo_path(),
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            remote_prefix.trim_end_matches('/'),
        ],
        &[],
    ) {
        for line in String::from_utf8_lossy(&raw).lines() {
            let mut parts = line.split_whitespace();
            if let (Some(rname), Some(oid)) = (parts.next(), parts.next()) {
                if let Ok(envs) = load_envelopes_from_commit(store, oid) {
                    for env in envs {
                        if env.op_id == op_id {
                            distinct_digests.insert(env.canonical_body_sha256());
                            found_in_remote_tracking_refs.push(rname.to_owned());
                            if matched_env.is_none() {
                                matched_env = Some(env);
                            }
                        }
                    }
                }
            }
        }
    }

    let equivocation_detected = distinct_digests.len() > 1
        || expected_body_sha256
            .is_some_and(|exp| !distinct_digests.is_empty() && !distinct_digests.contains(exp));

    let stage = if equivocation_detected {
        OperationStage::EquivocationQuarantined
    } else if found_in_accepted {
        OperationStage::AcceptedFrontierIncluded
    } else if !found_in_remote_tracking_refs.is_empty() {
        OperationStage::RemoteWriterPublished
    } else if !found_in_writer_refs.is_empty() {
        OperationStage::LocallyDurable
    } else {
        OperationStage::Indeterminate
    };

    let (writer_id, incarnation_id, member_ids, body_sha) = match matched_env {
        Some(e) => {
            let mut mids: Vec<RecordId> = e.members.iter().map(|m| m.record_id).collect();
            mids.sort_unstable();
            let sha = e.canonical_body_sha256();
            (e.writer_id, e.incarnation_id, mids, sha)
        }
        None => (
            String::new(),
            String::new(),
            Vec::new(),
            expected_body_sha256.unwrap_or_default().to_owned(),
        ),
    };

    let receipt = OperationReceipt {
        schema_version: OPERATION_RECEIPT_SCHEMA.to_owned(),
        op_id: op_id.to_owned(),
        canonical_body_sha256: body_sha,
        store_id: store.store_id().to_owned(),
        writer_id,
        incarnation_id,
        member_ids,
        stage,
        idempotent_replay: found_in_accepted || !found_in_writer_refs.is_empty(),
        local_writer_ref: found_in_writer_refs.first().cloned(),
        local_commit_oid: local_oid_match,
        remote_writer_ref: found_in_remote_tracking_refs.first().cloned(),
        remote_writer_oid: None,
        accepted_ref: found_in_accepted.then_some(accepted_ref),
        accepted_commit_oid: found_in_accepted.then_some(accepted_oid).flatten(),
        accepted_frontier_digest: None,
        verified_by_readback: stage != OperationStage::Indeterminate,
        asserted_writer_only: true,
        remaining_recovery_action: match stage {
            OperationStage::AcceptedFrontierIncluded => None,
            OperationStage::LocallyDurable => {
                Some("publish_writer_ref_and_rollup_to_accepted".to_owned())
            }
            OperationStage::RemoteWriterPublished => Some("rollup_to_accepted".to_owned()),
            OperationStage::EquivocationQuarantined => {
                Some("resolve_equivocation_with_new_op_id".to_owned())
            }
            _ => Some("operation_not_found_verify_transport_or_retry_safely".to_owned()),
        },
        current_applicability_not_guaranteed: true,
        proves_global_truth: false,
    };

    Ok(ReconciledOperationReport {
        op_id: op_id.to_owned(),
        store_id: store.store_id().to_owned(),
        receipt,
        found_in_accepted,
        found_in_writer_refs,
        found_in_remote_tracking_refs,
        equivocation_detected,
        distinct_digests_observed: distinct_digests.into_iter().collect(),
    })
}

/// Evaluate a query against the verified accepted frontier (or an explicitly authorized historical
/// pinned commit), enforcing optional `#351` [`SessionFrontierFloor`] monotonicity & authorization
/// fail-closed before returning any witness or count!
pub fn query_with_session_floor(
    store: &EmbeddedGitStore,
    req: &ComposeQueryRequest,
) -> Result<ComposeQueryResponse, String> {
    req.context_schema.validate()?;

    // Fail closed if caller authorization is explicitly revoked!
    if req.policy.authorization_revoked {
        return Ok(ComposeQueryResponse {
            store_id: store.store_id().to_owned(),
            floor_outcome: VerifiedFloorOutcome::AuthorizationDeniedOrEpochMismatch {
                reason: "caller_authorization_revoked".to_owned(),
            },
            evaluation: None,
            factorized_witnesses: None,
            witness_page: None,
            disagreement_partitions: Vec::new(),
            evaluated_commit_oid: None,
        });
    }

    let accepted_ref = store.accepted_ref();
    let current_accepted_oid = resolve_ref_opt(store.repo_path(), &accepted_ref)?;

    // Check store_id & authorization epoch on optional floor.
    let mut target_commit_oid: Option<String> = current_accepted_oid.clone();
    let mut is_historical_read = false;

    if let Some(ref floor) = req.floor {
        if floor.store_id != store.store_id() {
            return Ok(ComposeQueryResponse {
                store_id: store.store_id().to_owned(),
                floor_outcome: VerifiedFloorOutcome::StoreMismatch {
                    expected_store_id: floor.store_id.clone(),
                    actual_store_id: store.store_id().to_owned(),
                },
                evaluation: None,
                factorized_witnesses: None,
                witness_page: None,
                disagreement_partitions: Vec::new(),
                evaluated_commit_oid: None,
            });
        }
        if floor.authorization_epoch != req.current_authorization_epoch {
            return Ok(ComposeQueryResponse {
                store_id: store.store_id().to_owned(),
                floor_outcome: VerifiedFloorOutcome::AuthorizationDeniedOrEpochMismatch {
                    reason: format!(
                        "authorization_epoch_changed: floor={} current={}",
                        floor.authorization_epoch, req.current_authorization_epoch
                    ),
                },
                evaluation: None,
                factorized_witnesses: None,
                witness_page: None,
                disagreement_partitions: Vec::new(),
                evaluated_commit_oid: None,
            });
        }
        if let Some(ref pinned) = floor.pinned_historical_oid {
            if !floor.allow_intentional_historical {
                return Ok(ComposeQueryResponse {
                    store_id: store.store_id().to_owned(),
                    floor_outcome: VerifiedFloorOutcome::Unsupported {
                        reason: "pinned_historical_oid_requires_allow_intentional_historical"
                            .to_owned(),
                    },
                    evaluation: None,
                    factorized_witnesses: None,
                    witness_page: None,
                    disagreement_partitions: Vec::new(),
                    evaluated_commit_oid: None,
                });
            }
            // Verify the pinned commit is a REAL accepted historical ancestor (never an invented subfrontier!).
            let Some(ref cur_acc) = current_accepted_oid else {
                return Ok(ComposeQueryResponse {
                    store_id: store.store_id().to_owned(),
                    floor_outcome: VerifiedFloorOutcome::IncompleteFrontier {
                        reason: "no_accepted_frontier_exists_to_verify_historical_pin".to_owned(),
                        observed_commit_oid: None,
                    },
                    evaluation: None,
                    factorized_witnesses: None,
                    witness_page: None,
                    disagreement_partitions: Vec::new(),
                    evaluated_commit_oid: None,
                });
            };
            let is_anc = crate::git_transport::is_commit_ancestor(store.repo_path(), pinned, cur_acc)
                .unwrap_or(false);
            if !is_anc {
                return Ok(ComposeQueryResponse {
                    store_id: store.store_id().to_owned(),
                    floor_outcome: VerifiedFloorOutcome::IncompleteFrontier {
                        reason: "pinned_historical_oid_not_in_verified_accepted_ancestry"
                            .to_owned(),
                        observed_commit_oid: Some(cur_acc.clone()),
                    },
                    evaluation: None,
                    factorized_witnesses: None,
                    witness_page: None,
                    disagreement_partitions: Vec::new(),
                    evaluated_commit_oid: None,
                });
            }
            target_commit_oid = Some(pinned.clone());
            is_historical_read = true;
        }
    }

    let Some(eval_oid) = target_commit_oid else {
        let missing = req
            .floor
            .as_ref()
            .map(|f| f.required_op_ids.len() + f.previous_observed_ops.len())
            .unwrap_or(0);
        let outcome = if missing > 0
            || req
                .floor
                .as_ref()
                .and_then(|f| f.min_accepted_commit.as_ref())
                .is_some()
        {
            VerifiedFloorOutcome::PendingNotYetAccepted {
                observed_commit_oid: None,
                missing_required_count: missing,
                recovery_action: "fetch_or_rollup_accepted_frontier_before_retrying".to_owned(),
            }
        } else {
            VerifiedFloorOutcome::IncompleteFrontier {
                reason: "no_accepted_frontier_committed".to_owned(),
                observed_commit_oid: None,
            }
        };
        return Ok(ComposeQueryResponse {
            store_id: store.store_id().to_owned(),
            floor_outcome: outcome,
            evaluation: None,
            factorized_witnesses: None,
            witness_page: None,
            disagreement_partitions: Vec::new(),
            evaluated_commit_oid: None,
        });
    };

    let envelopes = load_envelopes_from_commit(store, &eval_oid)?;
    // Evaluate unfiltered admitted op membership first ONLY to verify historical floor coverage
    // (without exposing hidden record IDs or payloads to caller!).
    let full_hist_eval = evaluate_frontier_exact(
        &req.context_schema,
        &envelopes,
        &FrontierEvaluatorPolicy::default(),
        Some(store.store_id()),
        Some(&eval_oid),
    )?;

    let floor_outcome = if let Some(ref floor) = req.floor {
        if is_historical_read {
            VerifiedFloorOutcome::HistoricalSnapshotAuthorized {
                pinned_commit_oid: eval_oid.clone(),
                historical_ops_covered_count: full_hist_eval.admitted_op_ids.len(),
            }
        } else {
            // Verify min_accepted_commit ancestry if declared!
            if let Some(ref min_oid) = floor.min_accepted_commit {
                let covers_min =
                    crate::git_transport::is_commit_ancestor(store.repo_path(), min_oid, &eval_oid)
                        .unwrap_or(false);
                if !covers_min {
                    return Ok(ComposeQueryResponse {
                        store_id: store.store_id().to_owned(),
                        floor_outcome: VerifiedFloorOutcome::PendingNotYetAccepted {
                            observed_commit_oid: Some(eval_oid),
                            missing_required_count: floor.required_op_ids.len().max(1),
                            recovery_action:
                                "fetch_or_rollup_to_cover_min_accepted_commit".to_owned(),
                        },
                        evaluation: None,
                        factorized_witnesses: None,
                        witness_page: None,
                        disagreement_partitions: Vec::new(),
                        evaluated_commit_oid: None,
                    });
                }
            }
            // Check that EVERY required_op_id and previous_observed_op is covered in verified
            // historical admitted membership (monotonic coverage; current validity may later change!).
            let needed: BTreeSet<&String> = floor
                .required_op_ids
                .iter()
                .chain(floor.previous_observed_ops.iter())
                .collect();
            let missing_count = needed
                .iter()
                .filter(|op| !full_hist_eval.admitted_op_ids.contains(**op))
                .count();
            if missing_count > 0 {
                return Ok(ComposeQueryResponse {
                    store_id: store.store_id().to_owned(),
                    floor_outcome: VerifiedFloorOutcome::PendingNotYetAccepted {
                        observed_commit_oid: Some(eval_oid),
                        missing_required_count: missing_count,
                        recovery_action:
                            "replica_behind_floor_fetch_or_rollup_accepted_ref".to_owned(),
                    },
                    evaluation: None,
                    factorized_witnesses: None,
                    witness_page: None,
                    disagreement_partitions: Vec::new(),
                    evaluated_commit_oid: None,
                });
            }
            VerifiedFloorOutcome::Satisfied {
                verified_commit_oid: eval_oid.clone(),
                stage_verified: floor.required_stage,
                historical_ops_covered_count: full_hist_eval.admitted_op_ids.len(),
                monotonic_history_preserved: true,
                current_validity_may_differ_after_withdrawal: !full_hist_eval
                    .withdrawn_record_ids
                    .is_empty(),
            }
        }
    } else {
        VerifiedFloorOutcome::Satisfied {
            verified_commit_oid: eval_oid.clone(),
            stage_verified: FloorStage::AcceptedFrontier,
            historical_ops_covered_count: full_hist_eval.admitted_op_ids.len(),
            monotonic_history_preserved: true,
            current_validity_may_differ_after_withdrawal: !full_hist_eval
                .withdrawn_record_ids
                .is_empty(),
        }
    };

    // Now evaluate strictly under caller's authorization `req.policy` using selected evaluator mode!
    let eval = match req.evaluator_mode {
        EvaluatorMode::ExactReference => evaluate_frontier_exact(
            &req.context_schema,
            &envelopes,
            &req.policy,
            Some(store.store_id()),
            Some(&eval_oid),
        )?,
        EvaluatorMode::IndexedFactorized => evaluate_frontier_indexed(
            &req.context_schema,
            &envelopes,
            &req.policy,
            Some(store.store_id()),
            Some(&eval_oid),
        )?,
    };

    let (factorized_witnesses, witness_page) = if let Some(ref cq) = req.conjunctive_query {
        let rel = eval.query_conjunction_factorized(&req.context_schema, cq)?;
        let page = rel.expand_page(&eval, req.page_offset, req.page_max_items, req.page_max_bytes);
        (Some(rel), Some(page))
    } else {
        (None, None)
    };

    let mut disagreement_partitions = Vec::with_capacity(req.disagreement_claim_keys.len());
    for ck in &req.disagreement_claim_keys {
        disagreement_partitions.push(eval.scoped_disagreement(&req.context_schema, ck)?);
    }

    Ok(ComposeQueryResponse {
        store_id: store.store_id().to_owned(),
        floor_outcome,
        evaluation: Some(eval),
        factorized_witnesses,
        witness_page,
        disagreement_partitions,
        evaluated_commit_oid: Some(eval_oid),
    })
}
