//! Read-only lifecycle preview (#298), separately authorized reversible cooling/restore,
//! rebuildable-first storage pruning, justified zero-waste consolidation (#288), and
//! pre-removal snapshot recovery reconciliation (#244).
//!
//! Pure offline Rust (`#![forbid(unsafe_code)]`, zero Decapod dependency, zero new crates).
//! Preview NEVER mutates Git history, indexes, archives, or knowledge; age can schedule
//! review/cooling/archival only and NEVER authorizes destruction.
#![forbid(unsafe_code)]

use crate::{
    archive::{
        build_index, memoria_derived_dir, resolve_version_timestamps, verify_sealed_tar_archive,
        ArchiveLock, DEFAULT_PARTITION_WINDOW_SECS,
    },
    bitemporal::is_withdrawn_current,
    codec::sha256_hex,
    edges::EdgeKind,
    engine::AuxiliaryRecord,
    epistemic::{
        content_stems, is_quarantined_node, node_access_boundary, node_is_withdrawn_or_superseded,
        node_labels_lower, verify_accepted_ancestry,
    },
    librarian::{LibrarianAction, LibrarianGrant},
    provenance::load_all_auxiliary,
    retrieval::{parse_timestamp_str, store_binding_from_git},
    schema::explicit_form_from_logical_map,
    shared_origins::{
        analyze_shared_origins_in_snapshot, simulate_origin_exclusion, ClaimSupportState,
        SharedOriginRequest, SupportRequirement,
    },
    store::{
        capture_local, git, parse_note_tree_opt, revision, Attention, Capture, Context, Edge,
        Input, Snapshot,
    },
    DerivationKind, Durability, Field, MaintenanceState, NodeKind, Priority, SourceValue, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub const LIFECYCLE_PREVIEW_SCHEMA: &str = "memoria.lifecycle-preview.v1";
pub const RECOVERY_RECONCILIATION_SCHEMA: &str = "memoria.recovery-reconciliation.v1";

/// Effective retention policy supplied to the read-only lifecycle preview (#298).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicyInput {
    /// 0 means keep forever (no age-based retention window).
    #[serde(default)]
    pub default_days: u64,
    /// `"keep"` | `"preview"` | `"archive"`. Any invalid value keeps all data (fail-safe).
    #[serde(default = "default_keep_mode")]
    pub mode: String,
    /// Configured flag only; preview and age-based maintenance NEVER auto-purge!
    #[serde(default)]
    pub auto_purge: bool,
}

fn default_keep_mode() -> String {
    "keep".into()
}

impl Default for RetentionPolicyInput {
    fn default() -> Self {
        Self {
            default_days: 0,
            mode: default_keep_mode(),
            auto_purge: false,
        }
    }
}

impl RetentionPolicyInput {
    pub fn is_valid_mode(&self) -> bool {
        matches!(self.mode.as_str(), "keep" | "preview" | "archive")
    }

    pub fn policy_keeps_all_data(&self) -> bool {
        !self.is_valid_mode() || self.mode == "keep" || self.default_days == 0
    }

    pub fn digest(&self) -> String {
        let canonical = format!(
            "memoria.retention-policy.v1:{}:{}:{}",
            self.default_days, self.mode, self.auto_purge
        );
        sha256_hex(canonical.as_bytes())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecyclePreviewRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub policy: RetentionPolicyInput,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    /// Optional explicit support requirements (`all_of` vs `any_of`) for `#252` unique-evidence checks.
    #[serde(default)]
    pub support_requirements: BTreeMap<u32, SupportRequirement>,
    /// Optional limit on candidates returned (bounded read).
    #[serde(default)]
    pub max_candidates: Option<usize>,
}

fn default_head() -> String {
    "HEAD".into()
}

impl Default for LifecyclePreviewRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            now_unix: None,
            policy: RetentionPolicyInput::default(),
            max_sensitivity: None,
            grant: None,
            support_requirements: BTreeMap::new(),
            max_candidates: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldKind {
    OpenCommitment,
    UnresolvedDispute,
    ActiveRequirement,
    ExplicitHold,
    UniqueEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgeStatus {
    EligibleByAge,
    WithinWindow,
    UnknownAge,
    ClockSkewFuture,
    PolicyKeepAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedLifecycleAction {
    KeepActive,
    PreserveDormantExclusion,
    CoolReversible,
    ArchiveCold,
    AlreadyWithdrawn,
    AlreadyRedacted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatePreview {
    pub node_id: u32,
    pub action: RecommendedLifecycleAction,
    pub reason: String,
    pub holds: Vec<HoldKind>,
    pub event_time_unix: Option<i64>,
    pub recording_time_unix: Option<i64>,
    pub correction_time_unix: Option<i64>,
    pub retention_anchor_unix: Option<i64>,
    pub age_secs: Option<i64>,
    pub age_status: AgeStatus,
    pub leaves_ordinary_recall: bool,
    pub remains_recoverable: bool,
    pub loses_evidentiary_value: bool,
    pub is_withdrawal: bool,
    pub reversible: bool,
    /// Conclusions/decisions that would lose their last sufficient basis if this candidate were removed (#252).
    pub affected_conclusions: Vec<u32>,
    /// Visible surviving independent origins if this candidate is cooled/removed (#252).
    pub surviving_evidence_origins: Vec<String>,
    /// Older superseded predecessors that MUST NEVER reappear as current if this candidate leaves recall (#251).
    pub superseded_predecessors_blocked_from_reappearance: Vec<u32>,
    pub logical_payload_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationProposal {
    pub cluster_key: String,
    pub observation_node_ids: Vec<u32>,
    pub proposed_conclusion_summary: String,
    pub justified: bool,
    pub reason: String,
    pub disposes_sources: bool,
    pub promotes_without_verification: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedApparentImprovement {
    pub kind: String,
    pub detail: String,
    pub affected_node_ids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAccounting {
    pub logical_visible_payload_bytes: u64,
    pub git_objects_bytes: u64,
    pub derived_archives_bytes: u64,
    pub derived_index_bytes: u64,
    pub total_retained_physical_bytes: u64,
    pub estimated_pruneable_rebuildable_index_bytes: u64,
    pub estimated_pruneable_redundant_archive_bytes: u64,
    pub estimated_bytes_moved_not_reclaimed: u64,
    pub estimated_net_reclaimable_bytes: u64,
    pub prune_rebuildable_first_recommended: bool,
    pub net_storage_improvement_valid: bool,
    pub rejected_apparent_improvements: Vec<RejectedApparentImprovement>,
    pub unverified_external_copies: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecyclePreviewReport {
    pub schema_version: String,
    pub revision: String,
    pub accepted_ancestry_verified: bool,
    pub store_binding: Option<String>,
    pub now_unix: i64,
    pub mode: String,
    pub default_days: u64,
    pub policy_digest: String,
    pub policy_valid: bool,
    pub policy_keeps_all_data: bool,
    pub auto_purge_configured: bool,
    pub auto_purge_executed: bool,
    pub age_authorizes_destruction: bool,
    pub history_retained_in_git: bool,
    pub read_only_no_mutation: bool,
    pub coverage: String,
    pub incomplete_coverage: bool,
    pub total_visible_nodes: usize,
    pub eligible_for_retention_action: Vec<u32>,
    pub retained_count: usize,
    pub protected_by_hold_ids: Vec<u32>,
    pub preserved_dormant_exclusion_ids: Vec<u32>,
    pub recommended_cool_reversible_ids: Vec<u32>,
    pub recommended_archive_cold_ids: Vec<u32>,
    pub older_answers_blocked_from_reappearance: Vec<u32>,
    pub candidates: Vec<CandidatePreview>,
    pub consolidation_proposals: Vec<ConsolidationProposal>,
    pub expected_consolidation_durable_writes: usize,
    pub storage_accounting: StorageAccounting,
    pub preview_digest: String,
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_symlink() {
                continue;
            }
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn measure_local_storage_bytes() -> (u64, u64, u64, u64) {
    let git_common = git(&["rev-parse", "--git-common-dir"], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = std::path::PathBuf::from(s);
            if p.is_absolute() {
                p
            } else {
                crate::store::current_repo_root()
                    .map(|r| r.join(&p))
                    .unwrap_or(p)
            }
        });

    let git_objects_bytes = git_common
        .as_ref()
        .map(|g| dir_size_bytes(&g.join("objects")))
        .unwrap_or(0);

    let derived_dir = memoria_derived_dir().ok();
    let archives_dir = derived_dir.as_ref().map(|d| d.join("archives"));
    let index_dir = derived_dir.as_ref().map(|d| d.join("index"));

    let derived_archives_bytes = archives_dir
        .as_deref()
        .map(dir_size_bytes)
        .unwrap_or(0);
    let derived_index_bytes = index_dir.as_deref().map(dir_size_bytes).unwrap_or(0);

    // Count redundant archive bytes ONLY when >= 2 verified `.tar.gz` archives cover the exact same
    // set of archived (node_id, blob_oid) versions (retaining at least 1 required verified copy!).
    let mut redundant_archive_bytes = 0u64;
    if let Some(adir) = archives_dir.as_deref() {
        if let Ok(entries) = fs::read_dir(adir) {
            let mut archive_files: Vec<(std::path::PathBuf, u64)> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_str()?;
                    if name.ends_with(".tar.gz") && !name.contains(".tmp.") {
                        let len = fs::metadata(&p).ok()?.len();
                        Some((p, len))
                    } else {
                        None
                    }
                })
                .collect();
            archive_files.sort_by(|a, b| a.0.cmp(&b.0));
            // Parse verified manifests; keep the latest verified copy of each version set.
            let mut verified: Vec<(u64, BTreeSet<(u32, String)>)> = Vec::new();
            for (path, len) in &archive_files {
                if let Ok(manifest) = verify_sealed_tar_archive(path) {
                    let keys: BTreeSet<(u32, String)> = manifest
                        .entries
                        .into_iter()
                        .map(|e| (e.id, e.blob_oid))
                        .collect();
                    verified.push((*len, keys));
                }
            }
            if verified.len() >= 2 {
                // Any verified archive whose entire version set is covered by OTHER verified archives
                // (retaining the last required copy!) counts as redundant.
                let mut kept = vec![true; verified.len()];
                for i in 0..verified.len() {
                    let covered_by_remaining = verified[i].1.iter().all(|k| {
                        verified
                            .iter()
                            .enumerate()
                            .any(|(j, (_, other_set))| j != i && kept[j] && other_set.contains(k))
                    });
                    if covered_by_remaining {
                        kept[i] = false;
                        redundant_archive_bytes =
                            redundant_archive_bytes.saturating_add(verified[i].0);
                    }
                }
            }
        }
    }

    (
        git_objects_bytes,
        derived_archives_bytes,
        derived_index_bytes,
        redundant_archive_bytes,
    )
}

fn node_is_open_commitment(snap: &Snapshot, id: u32, visible: &BTreeSet<u32>) -> bool {
    let labels = node_labels_lower(snap, id);
    let is_commitment = labels.contains("commitment")
        || labels.contains("profile:commitment")
        || labels.contains("open-commitment");
    if !is_commitment {
        return false;
    }
    // Check if settled by an active `fulfills` or `cancels` edge from a visible non-withdrawn node.
    for (&src, ctx) in &snap.graph.nodes {
        if !visible.contains(&src) || is_withdrawn_current(&snap.graph, src) {
            continue;
        }
        for e in &ctx.edges {
            if e.target == id {
                let k = e.kind.trim().to_ascii_lowercase();
                if k == "fulfills" || k == "cancels" {
                    return false;
                }
            }
        }
    }
    true
}

fn node_is_active_requirement(snap: &Snapshot, id: u32) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    let labels = node_labels_lower(snap, id);
    if labels.contains("requirement")
        || labels.contains("active-requirement")
        || labels.contains("obligation")
    {
        return !matches!(snap.graph.attention.get(&id), Some(Attention::Resolved));
    }
    if rec.metadata.get(Field::Priority) == Some(Priority::P0.into())
        && !matches!(snap.graph.attention.get(&id), Some(Attention::Resolved))
    {
        return true;
    }
    rec.metadata.get(Field::Durability) == Some(Durability::Enduring.into())
}

fn node_has_explicit_hold(snap: &Snapshot, id: u32, now: i64) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    let labels = node_labels_lower(snap, id);
    if labels.contains("hold")
        || labels.contains("legal-hold")
        || labels.contains("retention-hold")
        || labels.contains("preserve")
    {
        return true;
    }
    if rec.metadata.get(Field::SourceValue) == Some(SourceValue::Irreplaceable.into()) {
        return true;
    }
    snap.graph
        .bitemporal
        .get(&id)
        .and_then(|b| b.retention_until)
        .is_some_and(|until| until > now)
}

fn node_is_resolved_investigation(snap: &Snapshot, id: u32) -> bool {
    let labels = node_labels_lower(snap, id);
    let is_inv = labels.contains("investigation")
        || labels.contains("incident-investigation")
        || labels.contains("resolved-investigation");
    matches!(snap.graph.attention.get(&id), Some(Attention::Resolved))
        || (is_inv && (labels.contains("resolved") || labels.contains("resolved-investigation")))
}

/// Run the extended read-only lifecycle preview (#298) at a pinned revision.
/// Uses `#251` supersession links, `#252` shared-origin unique-evidence checks, and
/// `archive::resolve_version_timestamps` for exact recording/correction age consistency.
pub fn preview_lifecycle(req: &LifecyclePreviewRequest) -> Result<LifecyclePreviewReport, String> {
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let aux_map = load_all_auxiliary(&commit).unwrap_or_default();
    let store_binding = store_binding_from_git(None);

    let now = req.now_unix.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });

    // Resolve Git commit introduction timestamps for every `(node_id, blob_oid)` — identical to `archive.rs`!
    let mut version_ts_cache: BTreeMap<String, u64> = BTreeMap::new();
    let node_blobs: BTreeMap<u32, String> = match parse_note_tree_opt(&commit)? {
        Some((_, blobs)) => {
            resolve_version_timestamps(&commit, &blobs, &mut version_ts_cache)?;
            blobs
        }
        None => BTreeMap::new(),
    };

    // Fail-closed visibility filter BEFORE any counting, holds, or byte estimation (zero hidden leaks!).
    let scope_constrained = req.max_sensitivity.is_some() || req.grant.is_some();
    let mut visible_ids: BTreeSet<u32> = BTreeSet::new();
    let mut any_hidden = false;

    for (&id, rec) in &snap.records {
        let mut allowed = true;
        if is_quarantined_node(&snap, id).is_some() {
            allowed = false;
        }
        if allowed {
            if let Some(max_s) = req.max_sensitivity {
                if rec.payload == "[REDACTED]"
                    || !rec
                        .metadata
                        .get(Field::Sensitivity)
                        .is_some_and(|v| v.code() <= max_s)
                {
                    allowed = false;
                }
            }
        }
        if allowed {
            if let Some(ref g) = req.grant {
                if rec.payload == "[REDACTED]" {
                    allowed = false;
                } else {
                    let boundary = node_access_boundary(&snap, id);
                    if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
                        allowed = false;
                    }
                }
            }
        }
        if allowed {
            visible_ids.insert(id);
        } else {
            any_hidden = true;
        }
    }

    let links = lifecycle_links(&snap,&visible_ids);
    let LifecycleLinks { visible_supersedes, disputed_ids, withdrawn_by_edge, .. } = &links;

    // Identify visible active conclusions/decisions/commitments that depend on other nodes,
    // and analyze their shared origins via #252 to protect unique evidence!
    let dependent_claim_ids: Vec<u32> = visible_ids
        .iter()
        .copied()
        .filter(|&id| {
            !is_withdrawn_current(&snap.graph, id)
                && !withdrawn_by_edge.contains(&id)
                && snap.records.get(&id).is_some_and(|r| r.payload != "[REDACTED]")
                && snap.graph.nodes.get(&id).is_some_and(|ctx| {
                    ctx.edges.iter().any(|e| {
                        visible_ids.contains(&e.target)
                            && matches!(
                                EdgeKind::classify(&e.kind),
                                EdgeKind::DerivedFrom | EdgeKind::DependsOn | EdgeKind::SupportedBy
                            )
                    })
                })
        })
        .take(64)
        .collect();

    let shared_origin_report = if !dependent_claim_ids.is_empty() {
        Some(analyze_shared_origins_in_snapshot(
            &snap,
            &commit,
            accepted_ancestry_verified,
            &aux_map,
            &SharedOriginRequest {
                revision: commit.clone(),
                accepted_tip: req.accepted_tip.clone(),
                claim_ids: dependent_claim_ids.clone(),
                support_requirements: req.support_requirements.clone(),
                max_sensitivity: req.max_sensitivity,
                grant: req.grant.clone(),
                now_unix: Some(now),
                ..Default::default()
            },
        ))
    } else {
        None
    };

    // Map each visible origin_node_id -> origin_ids it supplies in the #252 report.
    let mut node_to_origin_ids: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    if let Some(ref sor) = shared_origin_report {
        for grp in &sor.shared_origins {
            if let Some(oid_node) = grp.origin_node_id {
                node_to_origin_ids
                    .entry(oid_node)
                    .or_default()
                    .insert(grp.origin_id.clone());
            }
        }
    }

    let policy_valid = req.policy.is_valid_mode();
    let policy_keeps_all_data = req.policy.policy_keeps_all_data();
    let window_secs = req.policy.default_days.saturating_mul(86_400) as i64;

    let mut candidates: Vec<CandidatePreview> = Vec::with_capacity(visible_ids.len());
    let mut eligible_for_retention_action: Vec<u32> = Vec::new();
    let mut protected_by_hold_ids: Vec<u32> = Vec::new();
    let mut preserved_dormant_exclusion_ids: Vec<u32> = Vec::new();
    let mut recommended_cool_reversible_ids: Vec<u32> = Vec::new();
    let mut recommended_archive_cold_ids: Vec<u32> = Vec::new();
    let mut older_answers_blocked: BTreeSet<u32> = BTreeSet::new();
    let mut rejected_apparent_improvements: Vec<RejectedApparentImprovement> = Vec::new();
    let mut logical_visible_payload_bytes = 0u64;
    let mut archive_moved_bytes = 0u64;

    let limit_cap = req.max_candidates.unwrap_or(usize::MAX);
    let mut truncated_by_limit = false;

    for &id in &visible_ids {
        let rec = &snap.records[&id];
        logical_visible_payload_bytes =
            logical_visible_payload_bytes.saturating_add(rec.payload.len() as u64);

        if candidates.len() >= limit_cap {
            truncated_by_limit = true;
            continue;
        }

        let bt = snap.graph.bitemporal.get(&id);
        let aux = aux_map.get(&id);

        // 1. Distinguish event_time, recording_time, correction_time, and retention anchor (#298)!
        let event_time_unix = bt
            .and_then(|b| {
                b.temporal
                    .source_time
                    .as_ref()
                    .and_then(|p| p.timestamp)
                    .or_else(|| b.temporal.valid_from.as_ref().and_then(|p| p.timestamp))
            })
            .or_else(|| {
                snap.graph
                    .times
                    .get(&rec.time)
                    .and_then(|t| parse_timestamp_str(t))
                    .and_then(|u| i64::try_from(u).ok())
            });

        let git_intro_ts: Option<i64> = node_blobs
            .get(&id)
            .and_then(|blob| version_ts_cache.get(&format!("{id}:{blob}")))
            .copied()
            .filter(|&t| t > 0)
            .and_then(|t| i64::try_from(t).ok());

        let unknown_age_explicit = aux
            .and_then(|a| a.metadata.get("recording_time_unknown").and_then(Value::as_bool))
            .unwrap_or(false)
            || bt
                .and_then(|b| b.temporal.known_at.as_ref())
                .is_some_and(|p| p.timestamp.is_none());

        let recording_time_unix = if unknown_age_explicit {
            None
        } else {
            bt.and_then(|b| {
                b.temporal
                    .known_at
                    .as_ref()
                    .and_then(|p| p.timestamp)
                    .or_else(|| {
                        b.temporal
                            .observation_time
                            .as_ref()
                            .and_then(|p| p.timestamp)
                    })
            })
            .or(git_intro_ts)
        };

        let is_correction = visible_supersedes.contains_key(&id)
            || node_labels_lower(&snap, id).contains("correction");
        let correction_time_unix = if is_correction {
            bt.and_then(|b| b.temporal.decision_time.as_ref().and_then(|p| p.timestamp))
                .or(recording_time_unix)
        } else {
            bt.and_then(|b| b.temporal.decision_time.as_ref().and_then(|p| p.timestamp))
        };

        let retention_anchor_unix = match (recording_time_unix, correction_time_unix) {
            (Some(r), Some(c)) => Some(r.max(c)),
            (Some(r), None) => Some(r),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };

        let (age_secs, age_status) = if policy_keeps_all_data {
            let age = retention_anchor_unix.map(|a| now.saturating_sub(a));
            (age, AgeStatus::PolicyKeepAll)
        } else {
            match retention_anchor_unix {
                None => (None, AgeStatus::UnknownAge),
                Some(anchor) if anchor > now => (Some(now - anchor), AgeStatus::ClockSkewFuture),
                Some(anchor) => {
                    let age = now - anchor;
                    if age >= window_secs {
                        (Some(age), AgeStatus::EligibleByAge)
                    } else {
                        (Some(age), AgeStatus::WithinWindow)
                    }
                }
            }
        };

        // 2. Check all holds & unique-evidence impact via #252!
        let mut holds: Vec<HoldKind> = Vec::new();
        let mut affected_conclusions: Vec<u32> = Vec::new();
        let mut surviving_evidence_origins: BTreeSet<String> = BTreeSet::new();

        if node_is_open_commitment(&snap, id, &visible_ids) {
            holds.push(HoldKind::OpenCommitment);
        }
        if disputed_ids.contains(&id) {
            holds.push(HoldKind::UnresolvedDispute);
        }
        if node_is_active_requirement(&snap, id) {
            holds.push(HoldKind::ActiveRequirement);
        }
        if node_has_explicit_hold(&snap, id, now) {
            holds.push(HoldKind::ExplicitHold);
        }

        if let (Some(ref sor), Some(orig_set)) = (&shared_origin_report, node_to_origin_ids.get(&id))
        {
            let cf = simulate_origin_exclusion(sor, orig_set);
            for disp in &cf.dispositions {
                let was_supported = sor
                    .claims
                    .iter()
                    .find(|c| c.claim_id == disp.claim_id)
                    .is_some_and(|c| c.state == ClaimSupportState::Supported);
                if was_supported && disp.status == ClaimSupportState::UnsupportedForCurrentUse {
                    affected_conclusions.push(disp.claim_id);
                }
                for surv in &disp.surviving_alternatives {
                    surviving_evidence_origins.insert(surv.clone());
                }
            }
            if !affected_conclusions.is_empty() {
                holds.push(HoldKind::UniqueEvidence);
            }
        }

        // 3. Check older superseded answers that MUST NOT reappear (#251).
        let superseded_preds = visible_supersedes.get(&id).cloned().unwrap_or_default();
        for &p in &superseded_preds {
            older_answers_blocked.insert(p);
        }

        // 4. Classify recommended lifecycle action cleanly without conflating states!
        let is_redacted = rec.payload == "[REDACTED]";
        let is_withdrawn = is_withdrawn_current(&snap.graph, id) || withdrawn_by_edge.contains(&id);
        let att = snap.graph.attention.get(&id).copied().unwrap_or_default();
        let is_dormant_or_dismissed = matches!(att, Attention::Dormant | Attention::Dismissed);
        let is_resolved_inv = node_is_resolved_investigation(&snap, id);

        let (action, reason, leaves_recall, remains_recov, loses_ev, is_w, reversible) =
            if is_redacted {
                (
                    RecommendedLifecycleAction::AlreadyRedacted,
                    "redacted_tombstone_retained_in_git_history".into(),
                    true,
                    false,
                    true,
                    false,
                    false,
                )
            } else if is_withdrawn {
                (
                    RecommendedLifecycleAction::AlreadyWithdrawn,
                    "explicitly_withdrawn_historical_bytes_preserved".into(),
                    true,
                    true,
                    true,
                    true,
                    false,
                )
            } else if is_dormant_or_dismissed {
                // Preserve intentional dormant/dismissed exclusion WITHOUT conflating with withdrawal!
                preserved_dormant_exclusion_ids.push(id);
                (
                    RecommendedLifecycleAction::PreserveDormantExclusion,
                    if att == Attention::Dormant {
                        "intentional_dormant_attention_preserved_not_withdrawn".into()
                    } else {
                        "intentional_dismissed_suppression_preserved_not_withdrawn".into()
                    },
                    true,
                    true,
                    false,
                    false,
                    true,
                )
            } else if !holds.is_empty() {
                protected_by_hold_ids.push(id);
                if age_status == AgeStatus::EligibleByAge && holds.contains(&HoldKind::UniqueEvidence)
                {
                    rejected_apparent_improvements.push(RejectedApparentImprovement {
                        kind: "rejected_would_lose_unique_evidence".into(),
                        detail: format!(
                            "Node {id} passed age cutoff but is unique evidence for conclusions {:?}",
                            affected_conclusions
                        ),
                        affected_node_ids: vec![id],
                    });
                }
                (
                    RecommendedLifecycleAction::KeepActive,
                    format!("protected_by_active_hold:{:?}", holds[0]).to_ascii_lowercase(),
                    false,
                    true,
                    false,
                    false,
                    true,
                )
            } else if age_status == AgeStatus::EligibleByAge {
                eligible_for_retention_action.push(id);
                if is_resolved_inv || req.policy.mode == "preview" {
                    recommended_cool_reversible_ids.push(id);
                    (
                        RecommendedLifecycleAction::CoolReversible,
                        if is_resolved_inv {
                            "resolved_investigation_favors_reversible_cooling".into()
                        } else {
                            "age_cutoff_reached_reversible_cooling_candidate".into()
                        },
                        true,
                        true,
                        false,
                        false,
                        true,
                    )
                } else {
                    // mode == "archive": cold archive keeps revision recoverable without changing evidence!
                    recommended_archive_cold_ids.push(id);
                    archive_moved_bytes = archive_moved_bytes.saturating_add(256);
                    (
                        RecommendedLifecycleAction::ArchiveCold,
                        "age_cutoff_reached_cold_archive_candidate_git_retained".into(),
                        false,
                        true,
                        false,
                        false,
                        true,
                    )
                }
            } else {
                let reason = match age_status {
                    AgeStatus::PolicyKeepAll => "retention_policy_keep_all_or_disabled",
                    AgeStatus::UnknownAge => "unknown_recording_age_kept_fail_safe",
                    AgeStatus::ClockSkewFuture => "clock_skew_future_timestamp_kept_fail_safe",
                    AgeStatus::WithinWindow => "within_retention_window_recent_recording_or_correction",
                    AgeStatus::EligibleByAge => "within_retention_window",
                };
                (
                    RecommendedLifecycleAction::KeepActive,
                    reason.into(),
                    false,
                    true,
                    false,
                    false,
                    true,
                )
            };

        candidates.push(CandidatePreview {
            node_id: id,
            action,
            reason,
            holds,
            event_time_unix,
            recording_time_unix,
            correction_time_unix,
            retention_anchor_unix,
            age_secs,
            age_status,
            leaves_ordinary_recall: leaves_recall,
            remains_recoverable: remains_recov,
            loses_evidentiary_value: loses_ev,
            is_withdrawal: is_w,
            reversible,
            affected_conclusions,
            surviving_evidence_origins: surviving_evidence_origins.into_iter().collect(),
            superseded_predecessors_blocked_from_reappearance: superseded_preds,
            logical_payload_bytes: rec.payload.len(),
        });
    }

    // 5. Evaluate read-only consolidation candidates (zero novel conclusions -> zero writes!).
    let consolidation_proposals = detect_consolidation_proposals(&snap, &visible_ids, &links, now);
    let expected_consolidation_durable_writes = consolidation_proposals
        .iter()
        .filter(|p| p.justified)
        .count();

    // 6. Measure honest physical storage accounting across EVERY retained local copy!
    let (
        git_objects_bytes,
        derived_archives_bytes,
        derived_index_bytes,
        redundant_archive_bytes,
    ) = measure_local_storage_bytes();
    let total_retained_physical_bytes = git_objects_bytes
        .saturating_add(derived_archives_bytes)
        .saturating_add(derived_index_bytes);
    let estimated_net_reclaimable_bytes =
        derived_index_bytes.saturating_add(redundant_archive_bytes);

    if archive_moved_bytes > 0 && estimated_net_reclaimable_bytes == 0 {
        rejected_apparent_improvements.push(RejectedApparentImprovement {
            kind: "rejected_moves_or_copies_bytes_without_reclaiming".into(),
            detail: "Archiving into derived .tar.gz while Git retains canonical blobs moves/copies bytes rather than reclaiming net storage; prune rebuildable indexes or verified redundant copies first.".into(),
            affected_node_ids: recommended_archive_cold_ids.clone(),
        });
    }

    let storage_accounting = StorageAccounting {
        logical_visible_payload_bytes,
        git_objects_bytes,
        derived_archives_bytes,
        derived_index_bytes,
        total_retained_physical_bytes,
        estimated_pruneable_rebuildable_index_bytes: derived_index_bytes,
        estimated_pruneable_redundant_archive_bytes: redundant_archive_bytes,
        estimated_bytes_moved_not_reclaimed: archive_moved_bytes,
        estimated_net_reclaimable_bytes,
        prune_rebuildable_first_recommended: derived_index_bytes > 0,
        net_storage_improvement_valid: estimated_net_reclaimable_bytes > 0,
        rejected_apparent_improvements,
        unverified_external_copies: "external_clones_and_exports_unverifiable_locally".into(),
    };

    let incomplete_coverage = scope_constrained || any_hidden || truncated_by_limit;
    let coverage = if truncated_by_limit {
        "partial_candidate_limit"
    } else if scope_constrained || any_hidden {
        "scope_filtered_incomplete"
    } else {
        "complete"
    }
    .to_owned();

    let policy_digest = req.policy.digest();
    let retained_count = visible_ids
        .len()
        .saturating_sub(eligible_for_retention_action.len());

    let digest_material = json!({
        "commit": commit,
        "policy_digest": policy_digest,
        "now_unix": now,
        "eligible": eligible_for_retention_action,
        "holds": protected_by_hold_ids,
        "cool": recommended_cool_reversible_ids,
        "archive": recommended_archive_cold_ids,
        "incomplete_coverage": incomplete_coverage,
    });
    let preview_digest = sha256_hex(digest_material.to_string().as_bytes());

    Ok(LifecyclePreviewReport {
        schema_version: LIFECYCLE_PREVIEW_SCHEMA.into(),
        revision: commit,
        accepted_ancestry_verified,
        store_binding,
        now_unix: now,
        mode: req.policy.mode.clone(),
        default_days: req.policy.default_days,
        policy_digest,
        policy_valid,
        policy_keeps_all_data,
        auto_purge_configured: req.policy.auto_purge,
        auto_purge_executed: false,
        age_authorizes_destruction: false,
        history_retained_in_git: true,
        read_only_no_mutation: true,
        coverage,
        incomplete_coverage,
        total_visible_nodes: visible_ids.len(),
        eligible_for_retention_action,
        retained_count,
        protected_by_hold_ids,
        preserved_dormant_exclusion_ids,
        recommended_cool_reversible_ids,
        recommended_archive_cold_ids,
        older_answers_blocked_from_reappearance: older_answers_blocked.into_iter().collect(),
        candidates,
        consolidation_proposals,
        expected_consolidation_durable_writes,
        storage_accounting,
        preview_digest,
    })
}

/// Identify clusters of repeated visible observations that justify ONE novel revisable conclusion.
/// Returns ZERO justified proposals when a conclusion already covers the observations or when
/// observations are merely adjacent/insufficient/unrelated (#288, #298).
// Consolidation is only a consumer of the scoped lifecycle facts used by preview.
struct LifecycleLinks {
    visible_supersedes: BTreeMap<u32, Vec<u32>>,
    superseded_ids: BTreeSet<u32>,
    disputed_ids: BTreeSet<u32>,
    withdrawn_by_edge: BTreeSet<u32>,
}

fn lifecycle_links(snap: &Snapshot, visible_ids: &BTreeSet<u32>) -> LifecycleLinks {
    // Build visible supersession & dispute maps (#251).
    let mut visible_superseded_by: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut visible_supersedes: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut disputed_ids: BTreeSet<u32> = BTreeSet::new();
    let mut withdrawn_by_edge: BTreeSet<u32> = BTreeSet::new();

    for &id in visible_ids {
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            continue;
        };
        for e in &ctx.edges {
            if !visible_ids.contains(&e.target) || e.target == id {
                continue;
            }
            match EdgeKind::classify(&e.kind) {
                EdgeKind::Supersedes => {
                    visible_superseded_by.entry(e.target).or_default().push(id);
                    visible_supersedes.entry(id).or_default().push(e.target);
                }
                EdgeKind::Contradicts => {
                    if !is_withdrawn_current(&snap.graph, id)
                        && !is_withdrawn_current(&snap.graph, e.target)
                    {
                        disputed_ids.insert(id);
                        disputed_ids.insert(e.target);
                    }
                }
                EdgeKind::Withdraws => {
                    withdrawn_by_edge.insert(e.target);
                }
                _ => {}
            }
        }
    }
    for (&target, sups) in &visible_superseded_by {
        let active_sups: Vec<u32> = sups
            .iter()
            .copied()
            .filter(|s| !is_withdrawn_current(&snap.graph, *s) && !withdrawn_by_edge.contains(s))
            .collect();
        if active_sups.len() >= 2 {
            disputed_ids.insert(target);
            for s in active_sups {
                disputed_ids.insert(s);
            }
        }
    }

    LifecycleLinks {
        visible_supersedes,
        superseded_ids: visible_superseded_by.into_keys().collect(),
        disputed_ids,
        withdrawn_by_edge,
    }
}

impl LifecycleLinks {
    fn current(&self, snap: &Snapshot, id: u32, now: i64) -> bool {
        snap.graph.nodes.contains_key(&id)
            && !self.disputed_ids.contains(&id)
            && !is_withdrawn_current(&snap.graph, id)
            && !matches!(snap.graph.attention.get(&id), Some(Attention::Dormant))
            && !node_is_withdrawn_or_superseded(
                snap,
                id,
                &self.withdrawn_by_edge,
                &self.superseded_ids,
                Some(now),
                Some(now),
            )
    }
}

fn is_conclusion(labels: &BTreeSet<String>) -> bool {
    labels.contains("conclusion") || labels.contains("consolidated-conclusion")
}

// A synthesized summary cannot turn into an independent observation by relabeling it.
fn is_observation(snap: &Snapshot, id: u32, labels: &BTreeSet<String>) -> bool {
    let metadata = &snap.records[&id].metadata;
    let kind = metadata.get(Field::NodeKind);
    !is_conclusion(labels)
        && !["proposal", "goal", "completion-claim"]
            .iter()
            .any(|label| labels.contains(*label))
        && !matches!(
            kind,
            Some(crate::Value::NodeKind(
                NodeKind::Goal
                    | NodeKind::Task
                    | NodeKind::Instruction
                    | NodeKind::Decision
                    | NodeKind::Obligation
            ))
        )
        && (kind == Some(NodeKind::Observation.into())
            || ["observation", "failure", "profile:observation"]
                .iter()
                .any(|label| labels.contains(*label)))
        && matches!(
            metadata.get(Field::DerivationKind),
            Some(crate::Value::DerivationKind(
                DerivationKind::Original | DerivationKind::Extracted
            ))
        )
        && metadata.get(Field::Sensitivity).is_some()
        && !matches!(
            metadata.get(Field::MaintenanceState),
            Some(crate::Value::MaintenanceState(
                MaintenanceState::ReviewNeeded
            ))
        )
        && !snap.graph.nodes[&id]
            .edges
            .iter()
            .any(|edge| EdgeKind::classify(&edge.kind) == EdgeKind::DerivedFrom)
}

// Keep scope labels intact. A single record cannot represent different project or audience policies.
fn scope_labels(snap: &Snapshot, id: u32) -> BTreeSet<u32> {
    snap.graph.nodes[&id]
        .labels
        .iter()
        .copied()
        .filter(|k| {
            let label = snap.graph.labels[k].trim().to_ascii_lowercase();
            matches!(label.as_str(), "personal" | "scope:personal")
                || ["project:", "audience:", "to:"]
                    .iter()
                    .any(|p| label.starts_with(p))
        })
        .collect()
}

fn topic(labels: &BTreeSet<String>) -> Option<&String> {
    labels
        .iter()
        .find(|l| l.starts_with("topic:") || l.starts_with("failure-pattern:"))
}

fn shared_terms(snap: &Snapshot, ids: &[u32]) -> BTreeSet<String> {
    // Replaying the same observation under another node ID is not corroboration.
    // Equal text from a separate observation retains its independent identity.
    let mut unique = BTreeSet::new();
    for id in ids {
        let rec = &snap.records[id];
        if !unique.insert((
            rec.source,
            rec.time,
            &snap.graph.nodes[id].provenance,
            rec.payload.trim(),
        )) {
            return BTreeSet::new();
        }
    }
    let mut sets = ids
        .iter()
        .map(|id| content_stems(&snap.records[id].payload));
    let mut shared = sets.next().unwrap_or_default();
    for terms in sets {
        shared.retain(|term| terms.contains(term));
        if shared.is_empty() {
            break;
        }
    }
    shared
}

fn conclusion_sources(snap: &Snapshot, id: u32) -> BTreeSet<u32> {
    snap.graph.nodes[&id]
        .edges
        .iter()
        .filter(|e| EdgeKind::classify(&e.kind) == EdgeKind::DerivedFrom)
        .map(|e| e.target)
        .collect()
}

fn detect_consolidation_proposals(
    snap: &Snapshot,
    visible_ids: &BTreeSet<u32>,
    links: &LifecycleLinks,
    now: i64,
) -> Vec<ConsolidationProposal> {
    let mut groups: BTreeMap<(String, BTreeSet<u32>), Vec<u32>> = BTreeMap::new();
    let mut existing = Vec::new();
    for &id in visible_ids {
        if !links.current(snap, id, now) {
            continue;
        }
        let labels = node_labels_lower(snap, id);
        if is_conclusion(&labels) {
            existing.push((scope_labels(snap, id), conclusion_sources(snap, id)));
        } else if is_observation(snap, id, &labels) {
            if let Some(key) = topic(&labels) {
                groups
                    .entry((key.clone(), scope_labels(snap, id)))
                    .or_default()
                    .push(id);
            }
        }
    }
    let mut proposals = Vec::new();
    for ((topic, scope), obs_ids) in groups {
        if obs_ids.len() < 2 {
            continue;
        }
        let shared_terms = shared_terms(snap, &obs_ids);
        if shared_terms.is_empty()
            || existing.iter().any(|(boundary, targets)| {
                scope == *boundary && obs_ids.iter().all(|id| targets.contains(id))
            })
        {
            continue;
        }
        let sample_terms: Vec<String> = shared_terms.into_iter().take(5).collect();
        proposals.push(ConsolidationProposal {
            cluster_key: topic.clone(),
            observation_node_ids: obs_ids,
            proposed_conclusion_summary: format!(
                "Consolidated observation cluster for {topic} (shared terms: {})",
                sample_terms.join(", ")
            ),
            justified: true,
            reason: "repeated_coherent_observations_without_existing_conclusion".into(),
            disposes_sources: false,
            promotes_without_verification: false,
        });
    }
    proposals
}

// ---------------------------------------------------------------------------
// Separately Authorized Maintenance Transitions (#298, #288, #244)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionTransition {
    CoolDormant,
    ForgetDismissed,
    RestoreActive,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReversibleAttentionRequest {
    /// Separate explicit authorization required (NEVER automatic!).
    pub authorized: bool,
    pub expected_base: String,
    pub expected_policy_digest: String,
    pub expected_preview_digest: String,
    pub policy: RetentionPolicyInput,
    pub now_unix: i64,
    pub node_id: u32,
    pub transition: AttentionTransition,
    pub branch: String,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
}

/// Apply a separately authorized reversible attention transition (cool/forget/restore)
/// strictly bound to the previewed base commit, policy digest, preview digest, and active holds (#298).
pub fn apply_reversible_attention(req: &ReversibleAttentionRequest) -> Result<Value, String> {
    if !req.authorized {
        return Err("LIFECYCLE_AUTHORIZATION_REQUIRED: reversible attention transition requires explicit authorized=true".into());
    }
    let current_head = revision("HEAD")?;
    let expected_base = revision(&req.expected_base)?;
    if current_head != expected_base {
        return Err(format!(
            "STALE_BASE_REJECTED: HEAD ({current_head}) != expected_base ({expected_base}); re-run preview before applying"
        ));
    }
    if req.policy.digest() != req.expected_policy_digest {
        return Err("POLICY_CHANGED_REJECTED: retention policy digest changed since preview".into());
    }

    let preview = preview_lifecycle(&LifecyclePreviewRequest {
        revision: current_head.clone(),
        accepted_tip: Some(current_head.clone()),
        now_unix: Some(req.now_unix),
        policy: req.policy.clone(),
        max_sensitivity: req.max_sensitivity,
        ..Default::default()
    })?;
    if preview.incomplete_coverage {
        return Err(
            "INCOMPLETE_COVERAGE_REJECTED: refusing lifecycle mutation under incomplete dependency coverage"
                .into(),
        );
    }
    if preview.preview_digest != req.expected_preview_digest {
        return Err(
            "STALE_PREVIEW_REJECTED: repository state or holds changed since preview_digest".into(),
        );
    }

    let snap = Snapshot::load(&current_head)?;
    let Some(rec) = snap.records.get(&req.node_id) else {
        return Err("TARGET_MISSING: unknown node_id".into());
    };
    if rec.payload == "[REDACTED]" {
        return Err("TARGET_REDACTED: cannot change attention on a redacted tombstone".into());
    }
    if is_withdrawn_current(&snap.graph, req.node_id) {
        return Err("TARGET_WITHDRAWN: cannot restore or cool an explicitly withdrawn record".into());
    }

    let target_att = match req.transition {
        AttentionTransition::CoolDormant => Attention::Dormant,
        AttentionTransition::ForgetDismissed => Attention::Dismissed,
        AttentionTransition::RestoreActive => Attention::Active,
    };

    // Guard holds on cooling/forgetting; guard newer supersession/restrictions on restore!
    if matches!(
        req.transition,
        AttentionTransition::CoolDormant | AttentionTransition::ForgetDismissed
    ) {
        if let Some(cand) = preview.candidates.iter().find(|c| c.node_id == req.node_id) {
            if !cand.holds.is_empty() {
                return Err(format!(
                    "ACTIVE_HOLD_REJECTED: node {} protected by holds {:?}",
                    req.node_id, cand.holds
                ));
            }
        }
    } else if req.transition == AttentionTransition::RestoreActive {
        // Restore ONLY what remains eligible today: check if expired by retention_until!
        if snap
            .graph
            .bitemporal
            .get(&req.node_id)
            .and_then(|b| b.retention_until)
            .is_some_and(|dl| req.now_unix >= dl)
        {
            return Err("RESTORE_INELIGIBLE_EXPIRED: record past retention deadline cannot be restored".into());
        }
    }

    // Idempotent no-op when already in the target attention state!
    let current_att = snap.graph.attention.get(&req.node_id).copied().unwrap_or_default();
    if current_att == target_att {
        return Ok(json!({
            "status": "idempotent_no_op",
            "commit": current_head,
            "node_id": req.node_id,
            "attention": target_att,
            "is_withdrawal": false,
            "history_preserved": true,
            "reversible": true,
        }));
    }

    let mut att_map = BTreeMap::new();
    att_map.insert(req.node_id, target_att);
    let cap = Capture {
        version: VERSION,
        base: current_head.clone(),
        branch: req.branch.clone(),
        sources: BTreeMap::new(),
        times: BTreeMap::new(),
        labels: BTreeMap::new(),
        rename_labels: BTreeMap::new(),
        attention: att_map,
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        auxiliary: BTreeMap::new(),
        nodes: Vec::new(),
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };
    let out = capture_local(cap)?;
    // Note whether restoring a superseded middle version STILL leaves it superseded (never revives it!).
    let has_supersessor = snap.graph.nodes.iter().any(|(&src, ctx)| {
        src != req.node_id
            && !is_withdrawn_current(&snap.graph, src)
            && snap.records.get(&src).is_some_and(|r| r.payload != "[REDACTED]")
            && ctx
                .edges
                .iter()
                .any(|e| e.target == req.node_id && EdgeKind::classify(&e.kind).is_supersession())
    });

    Ok(json!({
        "status": "applied",
        "commit": out["commit"],
        "branch": out["branch"],
        "node_id": req.node_id,
        "attention": target_att,
        "is_withdrawal": false,
        "history_preserved": true,
        "reversible": true,
        "still_superseded_by_newer_revision": has_supersessor,
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneDisposableRequest {
    pub authorized: bool,
    pub expected_base: String,
    #[serde(default = "default_true")]
    pub evict_rebuildable_index: bool,
    #[serde(default)]
    pub prune_redundant_archives: bool,
    /// Require independent recovery verification of surviving archive before deleting any redundant copy.
    #[serde(default = "default_true")]
    pub require_verified_survivor: bool,
}

fn default_true() -> bool {
    true
}

/// Prune ONLY permitted disposable rebuildable indexes and verified redundant archive copies (#298).
/// Retains the last required archive copy, all shared Git objects, and canonical `note-data/` untouched.
pub fn prune_disposable_storage(req: &PruneDisposableRequest) -> Result<Value, String> {
    if !req.authorized {
        return Err("PRUNE_AUTHORIZATION_REQUIRED: pruning requires explicit authorized=true".into());
    }
    let head = revision("HEAD")?;
    let expected = revision(&req.expected_base)?;
    if head != expected {
        return Err(format!(
            "STALE_BASE_REJECTED: HEAD ({head}) != expected_base ({expected})"
        ));
    }

    let dir = memoria_derived_dir()?;
    let _lock = ArchiveLock::acquire(&dir)?;

    let (before_git, before_arch, before_idx, _) = measure_local_storage_bytes();
    let before_total = before_git
        .saturating_add(before_arch)
        .saturating_add(before_idx);

    let mut evicted_index_bytes = 0u64;
    let mut pruned_archive_files: Vec<String> = Vec::new();
    let mut retained_archive_files: Vec<String> = Vec::new();
    let mut corrupt_archives_detected: Vec<String> = Vec::new();

    // 1. Prune rebuildable derived index FIRST (100% reconstructible from canonical Git!).
    if req.evict_rebuildable_index {
        let index_dir = dir.join("index");
        if index_dir.is_dir() {
            evicted_index_bytes = dir_size_bytes(&index_dir);
            fs::remove_dir_all(&index_dir)
                .map_err(|e| format!("failed to evict rebuildable index: {e}"))?;
        }
    }

    // 2. Prune redundant archive copies ONLY after independent archive integrity verification,
    // ALWAYS retaining the last required copy!
    if req.prune_redundant_archives {
        let archives_dir = dir.join("archives");
        if archives_dir.is_dir() {
            let mut files: Vec<std::path::PathBuf> = fs::read_dir(&archives_dir)
                .map_err(|e| format!("read archives dir: {e}"))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".tar.gz") && !n.contains(".tmp."))
                })
                .collect();
            files.sort();

            let mut verified: Vec<(std::path::PathBuf, BTreeSet<(u32, String)>)> = Vec::new();
            for p in &files {
                match verify_sealed_tar_archive(p) {
                    Ok(manifest) => {
                        let keys: BTreeSet<(u32, String)> = manifest
                            .entries
                            .into_iter()
                            .map(|e| (e.id, e.blob_oid))
                            .collect();
                        verified.push((p.clone(), keys));
                    }
                    Err(_) => {
                        corrupt_archives_detected.push(
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("unknown")
                                .to_owned(),
                        );
                    }
                }
            }
            if req.require_verified_survivor && !corrupt_archives_detected.is_empty() && verified.is_empty() {
                return Err(
                    "CORRUPT_ARCHIVE_REFUSED_PRUNE: no verified surviving archive copy; keeping canonical Git intact"
                        .into(),
                );
            }
            let mut kept = vec![true; verified.len()];
            for i in 0..verified.len() {
                let covered_by_other_verified = !verified[i].1.is_empty()
                    && verified[i].1.iter().all(|k| {
                        verified
                            .iter()
                            .enumerate()
                            .any(|(j, (_, other))| j != i && kept[j] && other.contains(k))
                    });
                if covered_by_other_verified {
                    kept[i] = false;
                    fs::remove_file(&verified[i].0)
                        .map_err(|e| format!("remove redundant archive: {e}"))?;
                    pruned_archive_files.push(
                        verified[i]
                            .0
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("unknown")
                            .to_owned(),
                    );
                } else {
                    retained_archive_files.push(
                        verified[i]
                            .0
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("unknown")
                            .to_owned(),
                    );
                }
            }
        }
    }

    let (after_git, after_arch, after_idx, _) = measure_local_storage_bytes();
    let after_total = after_git
        .saturating_add(after_arch)
        .saturating_add(after_idx);

    Ok(json!({
        "status": "pruned",
        "commit": head,
        "git_history_rewritten": false,
        "shared_git_objects_preserved": after_git >= before_git,
        "evicted_rebuildable_index_bytes": evicted_index_bytes,
        "pruned_archive_files": pruned_archive_files,
        "retained_archive_files": retained_archive_files,
        "corrupt_archives_detected": corrupt_archives_detected,
        "before_bytes": {
            "git_objects": before_git,
            "derived_archives": before_arch,
            "derived_index": before_idx,
            "total": before_total,
        },
        "after_bytes": {
            "git_objects": after_git,
            "derived_archives": after_arch,
            "derived_index": after_idx,
            "total": after_total,
        },
        "net_reclaimed_bytes": before_total.saturating_sub(after_total),
        "bytes_moved": 0,
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsolidationApplyRequest {
    pub authorized: bool,
    pub expected_base: String,
    pub branch: String,
    pub observation_node_ids: Vec<u32>,
    pub conclusion_text: String,
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub topic_label: Option<String>,
    #[serde(default)]
    pub supersedes_conclusion_id: Option<u32>,
    #[serde(default)]
    pub sensitivity: u8,
}

/// Consolidate repeated observations into ONE revisable conclusion ONLY when justified (#288, #298).
/// Zero novel conclusions -> ZERO durable writes! Never disposes of source observations.
pub fn apply_justified_consolidation(req: &ConsolidationApplyRequest) -> Result<Value, String> {
    if !req.authorized {
        return Err(
            "CONSOLIDATION_AUTHORIZATION_REQUIRED: requires explicit authorized=true".into(),
        );
    }
    if req.observation_node_ids.len() < 2 {
        return Ok(json!({
            "status": "no_op_zero_novel_conclusions",
            "reason": "insufficient_observations_below_minimum_cluster",
            "durable_writes": 0,
            "sources_disposed": false,
        }));
    }
    let head = revision("HEAD")?;
    let expected = revision(&req.expected_base)?;
    if head != expected {
        return Err(format!(
            "STALE_BASE_REJECTED: HEAD ({head}) != expected_base ({expected})"
        ));
    }
    let snap = Snapshot::load(&head)?;

    // Verify all observations exist, are active (not withdrawn/redacted/quarantined/superseded),
    // and are genuine observations (NOT goals, proposals, or agent self-completion claims!).
    let truth = crate::retrieval::TruthIndex::from_snapshot(&snap);
    let mut max_source_sensitivity: u8 = 0;
    let mut pinned_source_entries: Vec<Value> = Vec::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    let visible = snap.records.keys().copied().collect();
    let links = lifecycle_links(&snap, &visible);
    let obs_set: BTreeSet<_> = req.observation_node_ids.iter().copied().collect();
    let valid_obs: Vec<_> = obs_set.iter().copied().collect();
    for &oid in &valid_obs {
        let rec = snap
            .records
            .get(&oid)
            .ok_or_else(|| format!("MISSING_OBSERVATION: node {oid} not found at {head}"))?;
        if rec.payload == "[REDACTED]" || truth.withdrawn.contains(&oid) {
            return Err(format!(
                "UNUSABLE_OBSERVATION: node {oid} is withdrawn or redacted"
            ));
        }
        if is_quarantined_node(&snap, oid).is_some() {
            return Err(format!("QUARANTINED_OBSERVATION_REJECTED: node {oid} is quarantined as untrusted input"));
        }
        if truth.superseded_by.contains_key(&oid) {
            return Err(format!("SUPERSEDED_OBSERVATION_REJECTED: node {oid} has been superseded and cannot support current consolidation"));
        }
        if !links.current(&snap, oid, now)
            || !is_observation(&snap, oid, &node_labels_lower(&snap, oid))
        {
            return Err(format!("NON_EVIDENCE_OBSERVATION_REJECTED: node {oid} is not a current independent observation"));
        }
        if let Some(s) = rec.metadata.get(Field::Sensitivity).map(|v| v.logical()) {
            max_source_sensitivity = max_source_sensitivity.max(s);
        }
        let rec_sha = crate::retrieval::record_digest(&snap, oid)?;
        pinned_source_entries.push(json!({
            "node_id": oid,
            "source_revision": head,
            "record_sha256": rec_sha,
            "provenance": snap.graph.nodes.get(&oid).map(|c| c.provenance.as_str()).unwrap_or(""),
        }));
    }
    let scope = scope_labels(&snap, valid_obs[0]);
    let first_labels = node_labels_lower(&snap, valid_obs[0]);
    let first_topic = topic(&first_labels);
    for &oid in &valid_obs {
        if scope_labels(&snap, oid) != scope
            || req.sensitivity > 3
            || req.sensitivity < node_access_boundary(&snap, oid).sensitivity
        {
            return Err("CONSOLIDATION_SCOPE_MISMATCH: preserve observation visibility".into());
        }
    }
    if valid_obs.len() < 2
        || valid_obs
            .iter()
            .any(|id| topic(&node_labels_lower(&snap, *id)) != first_topic)
        || shared_terms(&snap, &valid_obs).is_empty()
    {
        return Ok(json!({
            "status":"no_op_zero_novel_conclusions",
            "reason":"observations_unrelated_no_coherent_pattern",
            "durable_writes":0,
            "sources_disposed":false,
        }));
    }
    if let Some(label) = req
        .topic_label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        let key = label.to_ascii_lowercase();
        if !(key.starts_with("topic:") || key.starts_with("failure-pattern:"))
            || first_topic.is_some_and(|t| t != &key)
        {
            return Err("CONSOLIDATION_TOPIC_MISMATCH".into());
        }
    }
    let norm_new = req.conclusion_text.trim().to_ascii_lowercase();
    // A matching successor must never turn a stale correction into a successful replay.
    let eligible_conclusion = |cid| {
        links.current(&snap, cid, now)
            && is_conclusion(&node_labels_lower(&snap, cid))
            && scope_labels(&snap, cid) == scope
            && is_quarantined_node(&snap, cid).is_none()
    };
    if let Some(cid) = req.supersedes_conclusion_id {
        if !eligible_conclusion(cid)
            || conclusion_sources(&snap, cid).is_empty()
            || topic(&node_labels_lower(&snap, cid)).is_some_and(|t| Some(t) != first_topic)
            || req.sensitivity < node_access_boundary(&snap, cid).sensitivity
        {
            return Err("CONSOLIDATION_INVALID_PREDECESSOR".into());
        }
    }
    for (&cid, crec) in &snap.records {
        if !eligible_conclusion(cid) {
            continue;
        }
        let targets = conclusion_sources(&snap, cid);
        let same_text = crec.payload.trim().to_ascii_lowercase() == norm_new;
        if Some(cid) == req.supersedes_conclusion_id && (!same_text || targets != obs_set) {
            continue;
        }
        if obs_set.is_subset(&targets) || same_text {
            return Ok(json!({
                "status": "no_op_zero_novel_conclusions",
                "reason": "existing_conclusion_already_covers_evidence",
                "existing_conclusion_id": cid,
                "durable_writes": 0,
                "sources_disposed": false,
            }));
        }
    }
    // Allocate next node ID, labels, source, and time cleanly.
    let next_id = snap
        .records
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("node ID exhausted")?;
    let max_lbl = snap.graph.labels.keys().copied().max().unwrap_or(0);
    let mut new_labels = BTreeMap::new();
    let mut label_ids: Vec<_> = scope.into_iter().collect();
    let mut find_or_add_label = |name: &str, next_lid: &mut u32| -> Result<u32, String> {
        if let Some((&lid, _)) = snap
            .graph
            .labels
            .iter()
            .find(|(_, v)| v.eq_ignore_ascii_case(name))
        {
            return Ok(lid);
        }
        *next_lid = next_lid.checked_add(1).ok_or("label ID exhausted")?;
        new_labels.insert(*next_lid, name.to_owned());
        Ok(*next_lid)
    };
    let mut next_lid = max_lbl;
    label_ids.push(find_or_add_label("conclusion", &mut next_lid)?);
    // Each input was required to justify this joint observation. A remaining
    // single record can still be read independently after another is withdrawn.
    label_ids.push(find_or_add_label("support:all_of", &mut next_lid)?);
    if let Some(tl) = req.topic_label.as_ref().or(first_topic) {
        if !tl.trim().is_empty() {
            label_ids.push(find_or_add_label(tl.trim(), &mut next_lid)?);
        }
    }
    label_ids.sort_unstable();
    label_ids.dedup();

    let mut new_sources = BTreeMap::new();
    let source_id = match snap
        .graph
        .sources
        .iter()
        .find(|(_, v)| v.as_str() == "consolidation-engine")
    {
        Some((&id, _)) => id,
        None => {
            let id = snap
                .graph
                .sources
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("source ID exhausted")?;
            new_sources.insert(id, "consolidation-engine".into());
            id
        }
    };
    // A synthesis has a Git recording time but no implied event time.
    let time_id = 0;
    let new_times = BTreeMap::new();

    let mut edges: Vec<Edge> = valid_obs
        .iter()
        .map(|&oid| Edge {
            kind: "derived_from".into(),
            target: oid,
            reason: Some("justified_consolidation_evidence".into()),
            asserted_by: Some("consolidation-pass".into()),
            evidence_ref: None,
            source_revision: Some(head.clone()),
        })
        .collect();
    if let Some(prev_cid) = req.supersedes_conclusion_id {
        edges.push(Edge {
            kind: "supersedes".into(),
            target: prev_cid,
            reason: Some("updated_consolidated_conclusion".into()),
            asserted_by: Some("consolidation-pass".into()),
            evidence_ref: None,
            source_revision: Some(head.clone()),
        });
    }

    let mut logical_meta = BTreeMap::new();
    logical_meta.insert("importance".into(), 2u8);
    logical_meta.insert("priority".into(), 1u8);
    logical_meta.insert("source_value".into(), 2u8);
    logical_meta.insert("confidence".into(), 1u8); // Plausible — NOT independently verified!
    logical_meta.insert("durability".into(), 2u8);
    logical_meta.insert(
        "sensitivity".into(),
        req.sensitivity.max(max_source_sensitivity).min(3),
    );
    logical_meta.insert("node_kind".into(), NodeKind::Fact as u8);
    logical_meta.insert("source_kind".into(), crate::SourceKind::System as u8);
    logical_meta.insert("knowledge_kind".into(), 0u8);
    logical_meta.insert("temporal_kind".into(), 2u8);
    logical_meta.insert("derivation_kind".into(), DerivationKind::Synthesized as u8);
    logical_meta.insert("maintenance_state".into(), MaintenanceState::Current as u8);
    let classification =
        explicit_form_from_logical_map(&logical_meta).map_err(|e| format!("{e}"))?;

    let mut aux = AuxiliaryRecord {
        node_id: next_id,
        ..Default::default()
    };
    aux.metadata.insert(
        "consolidation_assumptions".into(),
        json!(req.assumptions),
    );
    aux.metadata.insert(
        "consolidation_evidence_node_ids".into(),
        json!(valid_obs),
    );
    aux.metadata.insert(
        "independently_verified_outcome".into(),
        json!(false),
    );
    aux.metadata.insert(
        "derivation_manifest".into(),
        json!({
            "schema_version": "memoria.derivation.v1",
            "store_binding": store_binding_from_git(None),
            "fenced_base_revision": head,
            "derivation_method": "justified_consolidation",
            "derivation_version": "1",
            "completeness": "complete",
            "candidate_state": "admitted",
            "sources": pinned_source_entries,
        }),
    );
    let mut aux_map = BTreeMap::new();
    aux_map.insert(next_id, aux);

    let cap = Capture {
        version: VERSION,
        base: head.clone(),
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: BTreeMap::new(),
        attention: BTreeMap::new(),
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        auxiliary: aux_map,
        nodes: vec![Input {
            id: next_id,
            payload: req.conclusion_text.clone(),
            source: source_id,
            time: time_id,
            metadata: BTreeMap::new(),
            classification: Some(classification),
            context: Context {
                provenance: "consolidated-conclusion".into(),
                labels: label_ids.into_iter().collect(),
                edges,
            },
            replaces: false,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };

    let out = capture_local(cap)?;
    Ok(json!({
        "status": "consolidated",
        "commit": out["commit"],
        "branch": out["branch"],
        "conclusion_node_id": next_id,
        "bound_observation_ids": valid_obs,
        "assumptions": req.assumptions,
        "durable_writes": 1,
        "sources_disposed": false,
        "adopts_policy_without_authority": false,
        "independently_verified_outcome": false,
    }))
}

/// Exact pinned source descriptor for version-fenced derivation (#308 Contract 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivationSourcePin {
    pub node_id: u32,
    pub expected_revision: String,
    pub expected_record_sha256: String,
    #[serde(default)]
    pub span: Option<String>,
    #[serde(default)]
    pub provenance: Option<String>,
}

/// Policy disposition when a speculative derivation finishes after a source or base change (#308 Contract 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleDerivationDisposition {
    #[default]
    Reject,
    DiscardAndRederive,
    RetainHistorical,
}

/// Version-fenced derivation publication request capturing an explicit bounded source set (#308 Contract 1).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FencedDerivationRequest {
    pub authorized: bool,
    pub expected_base: String,
    pub branch: String,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    pub sources: Vec<DerivationSourcePin>,
    pub derived_text: String,
    pub derivation_method: String,
    pub derivation_version: String,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub completeness: Option<String>,
    #[serde(default)]
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub topic_label: Option<String>,
    #[serde(default)]
    pub sensitivity: u8,
    #[serde(default)]
    pub stale_disposition: StaleDerivationDisposition,
    #[serde(default)]
    pub allow_unrelated_base_rebase: bool,
    #[serde(default)]
    pub now_unix: Option<u64>,
    #[serde(default)]
    pub simulate_interrupted_before_publish: bool,
}

/// Independently recheck bounded source versions, current-use eligibility, authorization/store binding,
/// sensitivity monotonicity, and exact destination base before admitting a derived candidate (#308 Contract 1).
pub fn apply_version_fenced_derivation(req: &FencedDerivationRequest) -> Result<Value, String> {
    if !req.authorized {
        return Err("DERIVATION_AUTHORIZATION_REQUIRED: requires explicit authorized=true".into());
    }
    if req.sources.is_empty() {
        return Err("EMPTY_SOURCE_SET: version-fenced derivation requires at least one pinned source".into());
    }
    if req.derived_text.trim().is_empty() {
        return Ok(json!({
            "schema_version": "memoria.derivation.v1",
            "status": "no_op_empty_candidate",
            "durable_writes": 0,
            "admitted_as_current": false,
        }));
    }
    if req.derivation_method.trim().is_empty() || req.derivation_version.trim().is_empty() {
        return Err("INVALID_DERIVATION_METADATA: derivation_method and derivation_version are required".into());
    }

    let store_ctx =
        crate::shared_domain::read_local_store_binding_context(store_binding_from_git(None));
    if let Some(exp_store) = req.expected_store_id.as_deref() {
        if !crate::scoped_edits::store_binding_matches(
            exp_store,
            store_ctx.configured_store_binding_hash.as_deref(),
            store_ctx.configured_store_id_raw.as_deref(),
        ) {
            return Err("WRONG_STORE_ID: expected_store_id does not match local store binding".into());
        }
    }

    if req.simulate_interrupted_before_publish {
        return Ok(json!({
            "schema_version": "memoria.derivation.v1",
            "status": "candidate_interrupted_not_admitted",
            "durable_writes": 0,
            "admitted_as_current": false,
            "candidate_state": "interrupted",
        }));
    }

    let head = revision("HEAD")?;
    let expected_base = revision(&req.expected_base)?;
    let head_snap = Snapshot::load(&head)?;
    let base_snap = Snapshot::load(&expected_base)?;
    let head_truth = crate::retrieval::TruthIndex::from_snapshot(&head_snap);
    let now = req.now_unix.unwrap_or(0);

    let mut stale_sources: Vec<Value> = Vec::new();
    let mut max_source_sensitivity: u8 = 0;
    let mut verified_sources: Vec<Value> = Vec::new();

    for pin in &req.sources {
        let pinned_rev = revision(&pin.expected_revision)?;
        let pinned_snap = if pinned_rev == expected_base {
            &base_snap
        } else {
            // Verify pinned source revision existed and matched expected digest at derivation time.
            let ps = Snapshot::load(&pinned_rev)?;
            let ps_sha = crate::retrieval::record_digest(&ps, pin.node_id)
                .map_err(|_| format!("PINNED_SOURCE_MISSING: node {} absent at {}", pin.node_id, pinned_rev))?;
            if ps_sha != pin.expected_record_sha256 {
                return Err(format!(
                    "PINNED_SOURCE_DIGEST_MISMATCH: node {} digest at {} does not match expected_record_sha256",
                    pin.node_id, pinned_rev
                ));
            }
            &base_snap
        };
        if pinned_rev == expected_base {
            let base_sha = crate::retrieval::record_digest(pinned_snap, pin.node_id)
                .map_err(|_| format!("PINNED_SOURCE_MISSING: node {} absent at {}", pin.node_id, expected_base))?;
            if base_sha != pin.expected_record_sha256 {
                return Err(format!(
                    "PINNED_SOURCE_DIGEST_MISMATCH: node {} digest at {} does not match expected_record_sha256",
                    pin.node_id, expected_base
                ));
            }
        }

        // Independent publication-time recheck on current HEAD:
        let Some(live_rec) = head_snap.records.get(&pin.node_id) else {
            stale_sources.push(json!({"node_id": pin.node_id, "reason": "source_missing_at_head"}));
            continue;
        };
        if let Some(s) = live_rec.metadata.get(Field::Sensitivity).map(|v| v.logical()) {
            max_source_sensitivity = max_source_sensitivity.max(s);
        }
        let live_sha = crate::retrieval::record_digest(&head_snap, pin.node_id).unwrap_or_default();
        if live_rec.payload == "[REDACTED]" {
            stale_sources.push(json!({"node_id": pin.node_id, "reason": "source_redacted"}));
            continue;
        }
        if is_withdrawn_current(&head_snap.graph, pin.node_id) || head_truth.withdrawn.contains(&pin.node_id) {
            stale_sources.push(json!({"node_id": pin.node_id, "reason": "source_withdrawn"}));
            continue;
        }
        if head_truth.superseded_by.contains_key(&pin.node_id) {
            stale_sources.push(json!({
                "node_id": pin.node_id,
                "reason": "source_superseded",
                "superseded_by": head_truth.superseded_by.get(&pin.node_id),
            }));
            continue;
        }
        if is_quarantined_node(&head_snap, pin.node_id).is_some() {
            stale_sources.push(json!({"node_id": pin.node_id, "reason": "source_quarantined"}));
            continue;
        }
        if now > 0 {
            if let Some(bt) = head_snap.graph.bitemporal.get(&pin.node_id) {
                if bt.retention_until.is_some_and(|ru| ru <= now as i64) {
                    stale_sources.push(json!({"node_id": pin.node_id, "reason": "source_expired_retention"}));
                    continue;
                }
            }
        }
        if live_sha != pin.expected_record_sha256 {
            stale_sources.push(json!({
                "node_id": pin.node_id,
                "reason": "source_digest_changed",
                "expected_record_sha256": pin.expected_record_sha256,
                "current_record_sha256": live_sha,
            }));
            continue;
        }
        // Check if a newer replacement/correction edge targets this source at HEAD.
        let labels = node_labels_lower(&head_snap, pin.node_id);
        if labels.contains("proposal") || labels.contains("goal") || labels.contains("completion-claim") {
            return Err(format!(
                "NON_EVIDENCE_SOURCE_REJECTED: node {} is non-evidence ({:?})",
                pin.node_id, labels
            ));
        }
        verified_sources.push(json!({
            "node_id": pin.node_id,
            "source_revision": pinned_rev,
            "record_sha256": live_sha,
            "span": pin.span,
            "provenance": pin.provenance.clone().or_else(|| head_snap.graph.nodes.get(&pin.node_id).map(|c| c.provenance.clone())),
        }));
    }

    let base_moved = head != expected_base;
    let source_drifted = !stale_sources.is_empty();
    let needs_stale_handling = source_drifted || (base_moved && !req.allow_unrelated_base_rebase);

    if needs_stale_handling {
        match req.stale_disposition {
            StaleDerivationDisposition::Reject => {
                return Err(format!(
                    "STALE_DERIVATION_REJECTED: base_moved={base_moved}, stale_sources={}",
                    serde_json::to_string(&stale_sources).unwrap_or_default()
                ));
            }
            StaleDerivationDisposition::DiscardAndRederive => {
                return Ok(json!({
                    "schema_version": "memoria.derivation.v1",
                    "status": "discarded_for_rederivation",
                    "admitted_as_current": false,
                    "durable_writes": 0,
                    "expected_base": expected_base,
                    "current_head": head,
                    "base_moved": base_moved,
                    "stale_sources": stale_sources,
                    "sources_disposed": false,
                }));
            }
            StaleDerivationDisposition::RetainHistorical => {
                // Explicitly retain ONLY as historical/stale (NEVER current knowledge!).
            }
        }
    }

    let retain_historical = needs_stale_handling
        && req.stale_disposition == StaleDerivationDisposition::RetainHistorical;

    // Enforce monotonic sensitivity: derived output can never downgrade below its highest-sensitivity source.
    let effective_sensitivity = req.sensitivity.max(max_source_sensitivity).min(3);
    if req.sensitivity < max_source_sensitivity && req.audience.as_deref() == Some("public") {
        return Err(format!(
            "SENSITIVITY_DOWNGRADE_REJECTED: source sensitivity {max_source_sensitivity} cannot be downgraded to public"
        ));
    }

    // Allocate node & labels cleanly on current HEAD.
    let next_id = head_snap.records.keys().copied().max().unwrap_or(0) + 1;
    let mut next_lid = head_snap.graph.labels.keys().copied().max().unwrap_or(0);
    let mut new_labels = BTreeMap::new();
    let mut label_ids = BTreeSet::new();
    let mut ensure_label = |name: &str| {
        if let Some((&lid, _)) = head_snap
            .graph
            .labels
            .iter()
            .find(|(_, v)| v.eq_ignore_ascii_case(name))
        {
            label_ids.insert(lid);
        } else {
            next_lid += 1;
            new_labels.insert(next_lid, name.to_owned());
            label_ids.insert(next_lid);
        }
    };
    ensure_label("derived-observation");
    if retain_historical {
        ensure_label("historical-speculative");
    }
    if let Some(ref tl) = req.topic_label {
        if !tl.trim().is_empty() {
            ensure_label(tl.trim());
        }
    }

    let source_id = head_snap.graph.sources.keys().copied().next().unwrap_or(1);
    let mut new_sources = BTreeMap::new();
    if !head_snap.graph.sources.contains_key(&source_id) {
        new_sources.insert(source_id, "derivation-engine".into());
    }
    let time_id = head_snap.graph.times.keys().copied().next().unwrap_or(1);
    let mut new_times = BTreeMap::new();
    if !head_snap.graph.times.contains_key(&time_id) {
        new_times.insert(time_id, "2026-12-30T00:00:00Z".into());
    }

    let mut edges: Vec<Edge> = req
        .sources
        .iter()
        .map(|pin| Edge {
            kind: "derived_from".into(),
            target: pin.node_id,
            reason: Some(if retain_historical {
                "retained_historical_speculative_derivation".into()
            } else {
                "version_fenced_derivation".into()
            }),
            asserted_by: Some(format!("{}@{}", req.derivation_method, req.derivation_version)),
            evidence_ref: None,
            source_revision: Some(pin.expected_revision.clone()),
        })
        .collect();
    edges.sort_by_key(|e| e.target);

    let mut logical_meta = BTreeMap::new();
    logical_meta.insert("importance".into(), 2u8);
    logical_meta.insert("priority".into(), 1u8);
    logical_meta.insert("source_value".into(), 2u8);
    logical_meta.insert("confidence".into(), 1u8); // Plausible — candidate output is not verified truth!
    logical_meta.insert("durability".into(), 2u8);
    logical_meta.insert("sensitivity".into(), effective_sensitivity);
    logical_meta.insert("node_kind".into(), NodeKind::Fact as u8);
    logical_meta.insert("source_kind".into(), 2u8);
    logical_meta.insert("knowledge_kind".into(), 0u8);
    logical_meta.insert(
        "temporal_kind".into(),
        if retain_historical { 1u8 } else { 2u8 }, // Historical vs Current
    );
    logical_meta.insert("derivation_kind".into(), DerivationKind::Synthesized as u8);
    logical_meta.insert(
        "maintenance_state".into(),
        if retain_historical {
            MaintenanceState::Stale as u8
        } else {
            MaintenanceState::Current as u8
        },
    );
    let classification =
        explicit_form_from_logical_map(&logical_meta).map_err(|e| format!("{e}"))?;

    let mut aux = AuxiliaryRecord {
        node_id: next_id,
        ..Default::default()
    };
    aux.metadata.insert(
        "derivation_manifest".into(),
        json!({
            "schema_version": "memoria.derivation.v1",
            "store_binding": store_ctx.configured_store_binding_hash,
            "expected_base_revision": expected_base,
            "exact_destination_base": head,
            "rebased_over_unrelated_commits": base_moved && !retain_historical,
            "derivation_method": req.derivation_method,
            "derivation_version": req.derivation_version,
            "audience": req.audience,
            "completeness": req.completeness.as_deref().unwrap_or("complete"),
            "candidate_state": if retain_historical { "retained_historical" } else { "admitted_current" },
            "stale_sources": stale_sources,
            "assumptions": req.assumptions,
            "sources": if retain_historical {
                req.sources.iter().map(|p| json!({
                    "node_id": p.node_id,
                    "source_revision": p.expected_revision,
                    "record_sha256": p.expected_record_sha256,
                    "span": p.span,
                    "provenance": p.provenance,
                })).collect::<Vec<_>>()
            } else {
                verified_sources
            },
        }),
    );
    let mut aux_map = BTreeMap::new();
    aux_map.insert(next_id, aux);

    let mut bitemporal_map = BTreeMap::new();
    if retain_historical {
        bitemporal_map.insert(
            next_id,
            crate::bitemporal::BitemporalRecord {
                temporal: crate::bitemporal::TemporalEnvelope {
                    valid_until: Some(crate::bitemporal::TemporalPoint::exact(now.max(1) as i64)),
                    known_at: Some(crate::bitemporal::TemporalPoint::exact(now as i64)),
                    ..Default::default()
                },
                status: crate::bitemporal::GuidanceStatus::ReviewCandidate {
                    reason: Some(format!("speculative_derivation_stale_at_base:{expected_base}")),
                },
                ..Default::default()
            },
        );
    }

    let cap = Capture {
        version: VERSION,
        base: head.clone(),
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: BTreeMap::new(),
        attention: BTreeMap::new(),
        attachments: BTreeMap::new(),
        bitemporal: bitemporal_map,
        auxiliary: aux_map,
        nodes: vec![Input {
            id: next_id,
            payload: req.derived_text.clone(),
            source: source_id,
            time: time_id,
            metadata: BTreeMap::new(),
            classification: Some(classification),
            context: Context {
                provenance: format!("derivation:{}@{}", req.derivation_method, req.derivation_version),
                labels: label_ids,
                edges,
            },
            replaces: false,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };

    let out = capture_local(cap)?;
    Ok(json!({
        "schema_version": "memoria.derivation.v1",
        "status": if retain_historical { "retained_historical" } else { "admitted" },
        "admitted_as_current": !retain_historical,
        "commit": out["commit"],
        "branch": out["branch"],
        "derived_node_id": next_id,
        "exact_destination_base": head,
        "rebased_over_unrelated_commits": base_moved && !retain_historical,
        "effective_sensitivity": effective_sensitivity,
        "durable_writes": 1,
        "sources_disposed": false,
        "stale_sources": stale_sources,
    }))
}

// ---------------------------------------------------------------------------
// Pre-Removal Snapshot Recovery Reconciliation (#244, #298)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecoveryRequest {
    /// Snapshot commit restored from an older backup (older than a withdrawal or redaction).
    pub restored_snapshot_rev: String,
    /// Optional known newer authorized commit carrying current restrictions, withdrawals, and redactions.
    /// When `None` or unreachable/non-descendant, recovery reports `incomplete_newer_history_unavailable`!
    #[serde(default)]
    pub current_authorized_tip: Option<String>,
    /// Optional stale offline writer commits (possibly with clocks ahead!) to evaluate against reconciled state.
    #[serde(default)]
    pub offline_writer_commits: Vec<String>,
    #[serde(default = "default_true")]
    pub rebuild_derived_index: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineReplayDisposition {
    pub writer_commit: String,
    pub status: String,
    pub reason: String,
    pub rejected_in_both_orders: bool,
}

/// Reconcile a restored older snapshot against current authorized restrictions/withdrawals/redactions
/// BEFORE serving or accepting offline replay (#244, #298).
/// Reports `incomplete_newer_history_unavailable` whenever required newer history is missing!
pub fn reconcile_snapshot_recovery(
    req: &SnapshotRecoveryRequest,
    reconcile_fn: &dyn Fn(&str, &str, &str) -> Result<String, String>,
) -> Result<Value, String> {
    let restored = revision(&req.restored_snapshot_rev)?;

    let Some(ref tip_raw) = req.current_authorized_tip else {
        return Ok(json!({
            "schema_version": RECOVERY_RECONCILIATION_SCHEMA,
            "recovery_status": "incomplete_newer_history_unavailable",
            "safe_to_serve": false,
            "restored_snapshot_rev": restored,
            "reconciled_tip": Value::Null,
            "reason": "required_newer_restriction_and_removal_history_missing",
            "offline_dispositions": [],
            "index_rebuilt": false,
        }));
    };

    let Ok(authorized_tip) = revision(tip_raw) else {
        return Ok(json!({
            "schema_version": RECOVERY_RECONCILIATION_SCHEMA,
            "recovery_status": "incomplete_newer_history_unavailable",
            "safe_to_serve": false,
            "restored_snapshot_rev": restored,
            "reconciled_tip": Value::Null,
            "reason": "required_newer_authorized_tip_unreachable_in_local_git",
            "offline_dispositions": [],
            "index_rebuilt": false,
        }));
    };

    // Prove restored snapshot is an ancestor of authorized_tip (cannot downgrade or bypass newer removals!).
    if git(
        &["merge-base", "--is-ancestor", &restored, &authorized_tip],
        &[],
    )
    .is_err()
    {
        return Ok(json!({
            "schema_version": RECOVERY_RECONCILIATION_SCHEMA,
            "recovery_status": "incomplete_newer_history_unavailable",
            "safe_to_serve": false,
            "restored_snapshot_rev": restored,
            "reconciled_tip": Value::Null,
            "reason": "restored_snapshot_not_ancestor_of_authorized_tip",
            "offline_dispositions": [],
            "index_rebuilt": false,
        }));
    }

    // Inspect reconciled restrictions, withdrawals, and redactions present at `authorized_tip` vs `restored`.
    let restored_snap = Snapshot::load(&restored)?;
    let auth_snap = Snapshot::load(&authorized_tip)?;

    let mut newly_redacted: Vec<u32> = Vec::new();
    let mut newly_withdrawn: Vec<u32> = Vec::new();
    for (&id, rec) in &auth_snap.records {
        let was_redacted = restored_snap
            .records
            .get(&id)
            .is_some_and(|r| r.payload == "[REDACTED]");
        if !was_redacted && rec.payload == "[REDACTED]" {
            newly_redacted.push(id);
        }
        let was_withdrawn = is_withdrawn_current(&restored_snap.graph, id);
        if !was_withdrawn && is_withdrawn_current(&auth_snap.graph, id) {
            newly_withdrawn.push(id);
        }
    }

    // Evaluate every pending offline writer commit symmetrically in BOTH merge orders!
    let mut dispositions: Vec<OfflineReplayDisposition> = Vec::new();
    for writer_raw in &req.offline_writer_commits {
        let Ok(writer_oid) = revision(writer_raw) else {
            dispositions.push(OfflineReplayDisposition {
                writer_commit: writer_raw.clone(),
                status: "rejected_unreachable".into(),
                reason: "offline_writer_commit_unreachable".into(),
                rejected_in_both_orders: true,
            });
            continue;
        };
        // Find proven common ancestor between authorized_tip and writer_oid.
        let mb = git(&["merge-base", "--all", &authorized_tip, &writer_oid], &[])
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if mb.len() != 1 {
            dispositions.push(OfflineReplayDisposition {
                writer_commit: writer_oid,
                status: "rejected_missing_or_ambiguous_ancestor".into(),
                reason: "requires_unique_common_ancestor".into(),
                rejected_in_both_orders: true,
            });
            continue;
        }
        let base = &mb[0];
        let res_lr = reconcile_fn(base, &authorized_tip, &writer_oid);
        let res_rl = reconcile_fn(base, &writer_oid, &authorized_tip);
        match (res_lr, res_rl) {
            (Ok(_), Ok(_)) => {
                dispositions.push(OfflineReplayDisposition {
                    writer_commit: writer_oid,
                    status: "compatible_reconcilable".into(),
                    reason: "independent_non_conflicting_update_preserving_all_removals".into(),
                    rejected_in_both_orders: false,
                });
            }
            (Err(e1), Err(_e2)) => {
                dispositions.push(OfflineReplayDisposition {
                    writer_commit: writer_oid,
                    status: "rejected_conflict_preserves_accepted_removals".into(),
                    reason: e1,
                    rejected_in_both_orders: true,
                });
            }
            (Err(e), Ok(_)) | (Ok(_), Err(e)) => {
                dispositions.push(OfflineReplayDisposition {
                    writer_commit: writer_oid,
                    status: "rejected_asymmetric_conflict".into(),
                    reason: e,
                    rejected_in_both_orders: false,
                });
            }
        }
    }

    let index_report = if req.rebuild_derived_index {
        Some(build_index(&authorized_tip, DEFAULT_PARTITION_WINDOW_SECS)?)
    } else {
        None
    };

    Ok(json!({
        "schema_version": RECOVERY_RECONCILIATION_SCHEMA,
        "recovery_status": "reconciled_ready",
        "safe_to_serve": true,
        "restored_snapshot_rev": restored,
        "reconciled_tip": authorized_tip,
        "reconciled_redactions": newly_redacted,
        "reconciled_withdrawals": newly_withdrawn,
        "suppressed_or_removed_reappeared": false,
        "offline_dispositions": dispositions,
        "index_rebuilt": index_report.is_some(),
        "index_report": index_report,
    }))
}
