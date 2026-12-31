//! Pure offline lifecycle delivery, bounded prefetch, fail-closed capture exclusions,
//! and atomic host integration helpers (#243, #244).
//!
//! Guarantees:
//! - Zero external dependencies beyond `serde` and `serde_json` (`#![forbid(unsafe_code)]`).
//! - Session-local delivery deduplication suppresses unchanged re-deliveries while
//!   immediately resurfacing content revisions, corrections, withdrawals, disputes,
//!   scope changes, and context-epoch resets.
//! - Optional bounded prefetch cache is strictly pinned to
//!   `(head_revision, scope_digest, query_digest, auth_generation)` with explicit byte/item
//!   ceilings and fail-closed refusal of speculative remote transfer.
//! - Capture-exclusion policy fails closed on malformed/unreadable policies, broken or
//!   escaping symlinks, unresolvable targets, Git worktree `.git` / common-dir pointers,
//!   derived metadata directories, and unauthorized historical imports.
//! - Host integration config patching is opt-in, atomic (temp-file + fsync + rename),
//!   idempotent, duplicate-preventing, cleanly reversible, preserves unrelated settings/
//!   credentials/trust state, and writes an explicit absolute executable path so GUI
//!   hosts with restricted `PATH` remain deterministic.

use crate::codec::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;

fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

static NEXT_DELIVERY_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_delivery_session_id() -> u64 {
    NEXT_DELIVERY_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Default ceiling on outstanding tracked previews retained by `SessionDeliveryLedger`.
pub const DEFAULT_MAX_PENDING_PREVIEWS: usize = 64;

fn default_max_pending_previews() -> usize {
    DEFAULT_MAX_PENDING_PREVIEWS
}

// ---------------------------------------------------------------------------
// 1. Session-local delivery deduplication (`SessionDeliveryLedger`)
// ---------------------------------------------------------------------------

/// Composite key binding a delivered record strictly to its content digest, epistemic/lifecycle
/// status digest, authorization scope digest, and conversation context epoch (#243, #244).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeliveryKey {
    pub record_id: String,
    pub record_content_sha256: String,
    pub status_digest: String,
    pub scope_digest: String,
    pub context_epoch: u64,
}

/// Candidate record considered for delivery into an active session context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryCandidate {
    pub record_id: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_content_sha256: Option<String>,
    pub status_digest: String,
    #[serde(default)]
    pub is_status_or_correction_update: bool,
}

impl DeliveryCandidate {
    pub fn new(
        record_id: impl Into<String>,
        content: impl Into<String>,
        status_digest: impl Into<String>,
    ) -> Self {
        let content_str = content.into();
        let digest = sha256_hex(content_str.as_bytes());
        Self {
            record_id: record_id.into(),
            content: content_str,
            record_content_sha256: Some(digest),
            status_digest: status_digest.into(),
            is_status_or_correction_update: false,
        }
    }

    /// Compute the authoritative SHA-256 digest strictly from `self.content` bytes so
    /// mutating `content` while keeping a stale optional `record_content_sha256` can never
    /// cause silent suppression of changed bytes (#243).
    pub fn effective_content_sha256(&self) -> String {
        sha256_hex(self.content.as_bytes())
    }

    /// Returns true if an optional pre-populated `record_content_sha256` disagrees with the
    /// actual `content` bytes.
    pub fn has_mismatched_digest(&self) -> bool {
        self.record_content_sha256
            .as_deref()
            .is_some_and(|supplied| supplied != self.effective_content_sha256())
    }
}

/// Measured token and deduplication accounting for one delivery pass or cumulative session.
///
/// Records host-accepted insertions and confirmed duplicate suppressions; acceptance does NOT
/// imply the agent read or used the delivered fact.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryMetrics {
    pub delivered_count: usize,
    pub delivered_tokens: usize,
    pub suppressed_duplicate_count: usize,
    pub saved_tokens: usize,
    pub resurfaced_correction_count: usize,
}

/// Distinguishes a read-only preview estimate from measured host acceptance (#326).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryAccountingKind {
    #[default]
    PreviewEstimate,
    AcceptedByHost,
}

/// Explicit usage posture: host insertion/acceptance never proves the agent used the fact (#326).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentFactUsage {
    #[default]
    Unmeasured,
}

/// Read-only estimate produced by `preview_delivery` or `prepare_delivery` (#326).
///
/// Explicitly distinct from measured host acceptance (`DeliveryMetrics`) and from agent usage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryEstimate {
    pub estimated_delivered_count: usize,
    pub estimated_delivered_tokens: usize,
    pub estimated_suppressed_duplicate_count: usize,
    pub estimated_saved_tokens: usize,
    pub estimated_resurfaced_correction_count: usize,
    pub accounting_kind: DeliveryAccountingKind,
    pub agent_usage: AgentFactUsage,
}

impl Default for DeliveryEstimate {
    fn default() -> Self {
        Self {
            estimated_delivered_count: 0,
            estimated_delivered_tokens: 0,
            estimated_suppressed_duplicate_count: 0,
            estimated_saved_tokens: 0,
            estimated_resurfaced_correction_count: 0,
            accounting_kind: DeliveryAccountingKind::PreviewEstimate,
            agent_usage: AgentFactUsage::Unmeasured,
        }
    }
}

/// Per-record offer receipt binding an offered candidate to its authoritative content digest,
/// status/revision digest, token estimate, and expected ledger sequence (#326).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryOfferReceipt {
    pub record_id: String,
    pub record_content_sha256: String,
    pub status_digest: String,
    pub estimated_tokens: usize,
    pub is_resurfaced_correction: bool,
    pub expected_record_seq: u64,
}

/// Explicit host acknowledgement for one record actually inserted into the host context (#326).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedDelivery {
    pub record_id: String,
    pub record_content_sha256: String,
    pub status_digest: String,
}

impl AcceptedDelivery {
    pub fn new(
        record_id: impl Into<String>,
        record_content_sha256: impl Into<String>,
        status_digest: impl Into<String>,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            record_content_sha256: record_content_sha256.into(),
            status_digest: status_digest.into(),
        }
    }

    pub fn from_candidate(candidate: &DeliveryCandidate) -> Self {
        Self {
            record_id: candidate.record_id.clone(),
            record_content_sha256: candidate.effective_content_sha256(),
            status_digest: candidate.status_digest.clone(),
        }
    }
}

/// Read-only prepared delivery batch produced by `preview_delivery` or `prepare_delivery` (#326).
///
/// Dropping or truncating a preview never mutates accepted ledger state or inflates delivered
/// or saved counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryPreview {
    pub preview_id: String,
    pub session_id: u64,
    pub reset_generation: u64,
    pub scope_reset_generation: u64,
    pub scope_digest: String,
    pub context_epoch: u64,
    pub tracked_pending: bool,
    pub offered: Vec<DeliveryCandidate>,
    pub offer_receipts: Vec<DeliveryOfferReceipt>,
    pub suppressed_record_ids: Vec<String>,
    pub resurfaced_record_ids: Vec<String>,
    pub estimate: DeliveryEstimate,
}

impl DeliveryPreview {
    /// Build explicit acknowledgements for every record offered in this preview.
    pub fn accepted_all(&self) -> Vec<AcceptedDelivery> {
        self.offer_receipts
            .iter()
            .map(|r| AcceptedDelivery {
                record_id: r.record_id.clone(),
                record_content_sha256: r.record_content_sha256.clone(),
                status_digest: r.status_digest.clone(),
            })
            .collect()
    }

    /// Build explicit acknowledgements for the subset of offered records matching `record_ids`.
    pub fn accepted_subset(&self, record_ids: &[&str]) -> Vec<AcceptedDelivery> {
        let wanted: BTreeSet<&str> = record_ids.iter().copied().collect();
        self.offer_receipts
            .iter()
            .filter(|r| wanted.contains(r.record_id.as_str()))
            .map(|r| AcceptedDelivery {
                record_id: r.record_id.clone(),
                record_content_sha256: r.record_content_sha256.clone(),
                status_digest: r.status_digest.clone(),
            })
            .collect()
    }
}

/// Typed fail-closed errors returned when recording delivery acceptance (#326).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum DeliveryAckError {
    SessionMismatch {
        expected_session_id: u64,
        actual_session_id: u64,
    },
    ScopeOrLedgerReset {
        scope_digest: String,
    },
    EpochSuperseded {
        scope_digest: String,
        preview_epoch: u64,
        latest_accepted_epoch: u64,
    },
    PendingPreviewNotFound {
        preview_id: String,
    },
    UnknownRecordId {
        record_id: String,
    },
    ContentDigestMismatch {
        record_id: String,
        expected_sha256: String,
        actual_sha256: String,
    },
    RevisionOrStatusMismatch {
        record_id: String,
        expected_status_digest: String,
        actual_status_digest: String,
    },
    StaleResponseSuperseded {
        record_id: String,
        expected_record_seq: u64,
        current_record_seq: u64,
    },
}

/// Measured outcome of recording host acceptance for a subset (or full batch) of a preview (#326).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAckDecision {
    pub preview_id: String,
    pub scope_digest: String,
    pub context_epoch: u64,
    pub accepted: Vec<DeliveryCandidate>,
    pub idempotent_replayed_record_ids: Vec<String>,
    pub omitted_record_ids: Vec<String>,
    pub suppressed_record_ids: Vec<String>,
    pub resurfaced_record_ids: Vec<String>,
    pub metrics: DeliveryMetrics,
    pub accounting_kind: DeliveryAccountingKind,
    pub agent_usage: AgentFactUsage,
}

/// Result of filtering a batch of delivery candidates through `SessionDeliveryLedger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryDecision {
    pub scope_digest: String,
    pub context_epoch: u64,
    pub delivered: Vec<DeliveryCandidate>,
    pub suppressed_record_ids: Vec<String>,
    pub resurfaced_record_ids: Vec<String>,
    pub metrics: DeliveryMetrics,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PendingPreviewRecord {
    preview_id: String,
    scope_digest: String,
    context_epoch: u64,
    suppressed_accounted: bool,
}

/// Session-local delivery deduplication ledger (#243, #244, #326).
///
/// Suppresses exact unchanged re-deliveries within the same `(scope_digest, context_epoch)`
/// while guaranteeing immediate delivery whenever:
/// - record content / revision changes (`record_content_sha256` differs),
/// - epistemic / correction / withdrawal / dispute status changes (`status_digest` differs),
/// - authorization scope changes (`scope_digest` differs), or
/// - context resets (`context_epoch` changes).
///
/// Supports both:
/// - Two-phase preview + explicit host acceptance (`preview_delivery` / `prepare_delivery` +
///   `acknowledge_delivery` / `record_accepted_delivery`) so dropped or truncated previews never
///   suppress unaccepted corrections or inflate delivered/saved metrics (#326).
/// - Synchronous full-batch delivery (`filter_delivery`) for callers that insert the entire
///   batch immediately.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionDeliveryLedger {
    #[serde(default = "next_delivery_session_id")]
    session_id: u64,
    #[serde(default)]
    reset_generation: u64,
    #[serde(default)]
    scope_reset_generations: BTreeMap<String, u64>,
    #[serde(default)]
    max_accepted_epoch: BTreeMap<String, u64>,
    delivered_keys: BTreeSet<DeliveryKey>,
    /// Tracks `(record_id, scope_digest, context_epoch) -> (content_sha256, status_digest)`
    /// to measure exact resurfacing of corrections and status transitions.
    last_delivered_state: BTreeMap<(String, String, u64), (String, String)>,
    /// Monotonic accepted transition counter per `(record_id, scope_digest, context_epoch)`
    /// preventing stale out-of-order responses from overwriting newer corrections.
    #[serde(default)]
    record_revision_seq: BTreeMap<(String, String, u64), u64>,
    cumulative_metrics: DeliveryMetrics,
    #[serde(default = "default_max_pending_previews")]
    max_pending_previews: usize,
    #[serde(default)]
    next_preview_nonce: u64,
    #[serde(default)]
    pending_previews: VecDeque<PendingPreviewRecord>,
    #[serde(default)]
    evicted_pending_previews: usize,
    #[serde(default)]
    accounted_stateless_previews: VecDeque<String>,
}

impl Default for SessionDeliveryLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionDeliveryLedger {
    pub fn new() -> Self {
        Self::with_max_pending_previews(DEFAULT_MAX_PENDING_PREVIEWS)
    }

    /// Create a ledger with an explicit ceiling on outstanding tracked pending previews (#326).
    /// A ceiling of `0` is clamped to `1` so at least one tracked preview can be acknowledged.
    pub fn with_max_pending_previews(max_pending_previews: usize) -> Self {
        Self {
            session_id: next_delivery_session_id(),
            reset_generation: 0,
            scope_reset_generations: BTreeMap::new(),
            max_accepted_epoch: BTreeMap::new(),
            delivered_keys: BTreeSet::new(),
            last_delivered_state: BTreeMap::new(),
            record_revision_seq: BTreeMap::new(),
            cumulative_metrics: DeliveryMetrics::default(),
            max_pending_previews: max_pending_previews.max(1),
            next_preview_nonce: 0,
            pending_previews: VecDeque::new(),
            evicted_pending_previews: 0,
            accounted_stateless_previews: VecDeque::new(),
        }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn max_pending_previews(&self) -> usize {
        self.max_pending_previews
    }

    pub fn pending_preview_count(&self) -> usize {
        self.pending_previews.len()
    }

    pub fn evicted_pending_preview_count(&self) -> usize {
        self.evicted_pending_previews
    }

    fn scope_reset_generation(&self, scope_digest: &str) -> u64 {
        self.scope_reset_generations
            .get(scope_digest)
            .copied()
            .unwrap_or(0)
    }

    fn build_preview(
        &self,
        scope_digest: &str,
        context_epoch: u64,
        candidates: &[DeliveryCandidate],
        tracked_pending: bool,
        nonce: Option<u64>,
    ) -> DeliveryPreview {
        let mut offered = Vec::new();
        let mut offer_receipts = Vec::new();
        let mut suppressed_record_ids = Vec::new();
        let mut resurfaced_record_ids = Vec::new();
        let mut estimate = DeliveryEstimate::default();
        let mut simulated_last_state: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut simulated_seq: BTreeMap<String, u64> = BTreeMap::new();

        for cand in candidates {
            let content_sha = cand.effective_content_sha256();
            let tokens = estimate_tokens(&cand.content);
            let state_key = (
                cand.record_id.clone(),
                scope_digest.to_owned(),
                context_epoch,
            );

            let current_last = simulated_last_state
                .get(&cand.record_id)
                .or_else(|| self.last_delivered_state.get(&state_key));

            if let Some((prev_sha, prev_status)) = current_last {
                if prev_sha == &content_sha && prev_status == &cand.status_digest {
                    suppressed_record_ids.push(cand.record_id.clone());
                    estimate.estimated_suppressed_duplicate_count += 1;
                    estimate.estimated_saved_tokens += tokens;
                    continue;
                }
            }

            let prior_changed = current_last.is_some_and(|(prev_sha, prev_status)| {
                prev_sha != &content_sha || prev_status != &cand.status_digest
            });
            let is_resurfaced = prior_changed || cand.is_status_or_correction_update;
            if is_resurfaced {
                resurfaced_record_ids.push(cand.record_id.clone());
                estimate.estimated_resurfaced_correction_count += 1;
            }

            let expected_record_seq = simulated_seq
                .get(&cand.record_id)
                .copied()
                .unwrap_or_else(|| {
                    self.record_revision_seq
                        .get(&state_key)
                        .copied()
                        .unwrap_or(0)
                });
            simulated_seq.insert(cand.record_id.clone(), expected_record_seq + 1);
            simulated_last_state.insert(
                cand.record_id.clone(),
                (content_sha.clone(), cand.status_digest.clone()),
            );

            let mut emitted = cand.clone();
            emitted.record_content_sha256 = Some(content_sha.clone());
            offered.push(emitted);
            offer_receipts.push(DeliveryOfferReceipt {
                record_id: cand.record_id.clone(),
                record_content_sha256: content_sha,
                status_digest: cand.status_digest.clone(),
                estimated_tokens: tokens,
                is_resurfaced_correction: is_resurfaced,
                expected_record_seq,
            });
            estimate.estimated_delivered_count += 1;
            estimate.estimated_delivered_tokens += tokens;
        }

        let scope_reset_generation = self.scope_reset_generation(scope_digest);
        let mut digest_input = format!(
            "session={}|reset={}|scope_reset={}|scope={}|epoch={}|tracked={}|nonce={:?}",
            self.session_id,
            self.reset_generation,
            scope_reset_generation,
            scope_digest,
            context_epoch,
            tracked_pending,
            nonce
        );
        for receipt in &offer_receipts {
            digest_input.push_str(&format!(
                "|offer:{}:{}:{}:{}",
                receipt.record_id,
                receipt.record_content_sha256,
                receipt.status_digest,
                receipt.expected_record_seq
            ));
        }
        for sup in &suppressed_record_ids {
            digest_input.push_str(&format!("|sup:{sup}"));
        }
        let preview_id = sha256_hex(digest_input.as_bytes());

        DeliveryPreview {
            preview_id,
            session_id: self.session_id,
            reset_generation: self.reset_generation,
            scope_reset_generation,
            scope_digest: scope_digest.to_owned(),
            context_epoch,
            tracked_pending,
            offered,
            offer_receipts,
            suppressed_record_ids,
            resurfaced_record_ids,
            estimate,
        }
    }

    /// Strictly read-only delivery preview (#326).
    ///
    /// Computes which candidates would be offered, resurfaced, or suppressed without mutating
    /// accepted ledger state, pending tracking, or cumulative metrics. Dropping the returned
    /// `DeliveryPreview` leaves every unaccepted correction eligible on retry.
    pub fn preview_delivery(
        &self,
        scope_digest: &str,
        context_epoch: u64,
        candidates: &[DeliveryCandidate],
    ) -> DeliveryPreview {
        self.build_preview(scope_digest, context_epoch, candidates, false, None)
    }

    /// Prepare a tracked delivery batch without mutating accepted delivery state or metrics (#326).
    ///
    /// Outstanding tracked previews are strictly bounded to `max_pending_previews`; when full,
    /// the oldest pending preview is evicted so abandoned previews cannot leak memory.
    pub fn prepare_delivery(
        &mut self,
        scope_digest: &str,
        context_epoch: u64,
        candidates: &[DeliveryCandidate],
    ) -> DeliveryPreview {
        self.next_preview_nonce = self.next_preview_nonce.saturating_add(1);
        let nonce = self.next_preview_nonce;
        let preview = self.build_preview(scope_digest, context_epoch, candidates, true, Some(nonce));
        while self.pending_previews.len() >= self.max_pending_previews {
            if self.pending_previews.pop_front().is_some() {
                self.evicted_pending_previews += 1;
            }
        }
        self.pending_previews.push_back(PendingPreviewRecord {
            preview_id: preview.preview_id.clone(),
            scope_digest: scope_digest.to_owned(),
            context_epoch,
            suppressed_accounted: false,
        });
        preview
    }

    /// Explicitly cancel a tracked pending preview without modifying accepted state or metrics.
    /// Returns `true` if a matching pending preview was removed.
    pub fn cancel_delivery(&mut self, preview_id: &str) -> bool {
        if let Some(pos) = self
            .pending_previews
            .iter()
            .position(|entry| entry.preview_id == preview_id)
        {
            self.pending_previews.remove(pos);
            true
        } else {
            false
        }
    }

    /// Record explicit host acceptance for the subset of records from `preview` actually inserted
    /// into the host context (#326).
    ///
    /// Guarantees:
    /// - Validation is atomic: any error leaves accepted state and metrics completely unchanged.
    /// - Rejects cross-session previews, reset scopes/ledgers, superseded epochs, cancelled or
    ///   evicted tracked previews, unknown record IDs, mismatched content digests or status
    ///   revisions, and stale responses superseded by a newer correction.
    /// - Repeated acknowledgement of the same accepted records is idempotent and does not
    ///   double-count delivered/saved/resurfaced metrics.
    /// - Omitted records remain eligible on subsequent retries.
    pub fn acknowledge_delivery(
        &mut self,
        preview: &DeliveryPreview,
        accepted: &[AcceptedDelivery],
    ) -> std::result::Result<DeliveryAckDecision, DeliveryAckError> {
        if preview.session_id != self.session_id {
            return Err(DeliveryAckError::SessionMismatch {
                expected_session_id: self.session_id,
                actual_session_id: preview.session_id,
            });
        }
        if preview.reset_generation != self.reset_generation
            || preview.scope_reset_generation != self.scope_reset_generation(&preview.scope_digest)
        {
            return Err(DeliveryAckError::ScopeOrLedgerReset {
                scope_digest: preview.scope_digest.clone(),
            });
        }
        if let Some(&latest_epoch) = self.max_accepted_epoch.get(&preview.scope_digest) {
            if preview.context_epoch < latest_epoch {
                return Err(DeliveryAckError::EpochSuperseded {
                    scope_digest: preview.scope_digest.clone(),
                    preview_epoch: preview.context_epoch,
                    latest_accepted_epoch: latest_epoch,
                });
            }
        }
        if preview.tracked_pending
            && !self
                .pending_previews
                .iter()
                .any(|p| p.preview_id == preview.preview_id)
        {
            return Err(DeliveryAckError::PendingPreviewNotFound {
                preview_id: preview.preview_id.clone(),
            });
        }

        // Phase 1: Validate every accepted item before mutating any state.
        struct ResolvedAck {
            receipt_index: usize,
            is_idempotent_replay: bool,
        }

        let mut resolved: Vec<ResolvedAck> = Vec::with_capacity(accepted.len());
        let mut seen_receipt_indices: BTreeSet<usize> = BTreeSet::new();
        let mut planned_seq: BTreeMap<String, u64> = BTreeMap::new();
        let mut planned_last: BTreeMap<String, (String, String)> = BTreeMap::new();

        for ack in accepted {
            let matching_id: Vec<(usize, &DeliveryOfferReceipt)> = preview
                .offer_receipts
                .iter()
                .enumerate()
                .filter(|(_, r)| r.record_id == ack.record_id)
                .collect();
            if matching_id.is_empty() {
                return Err(DeliveryAckError::UnknownRecordId {
                    record_id: ack.record_id.clone(),
                });
            }

            let matching_sha: Vec<(usize, &DeliveryOfferReceipt)> = matching_id
                .iter()
                .copied()
                .filter(|(_, r)| r.record_content_sha256 == ack.record_content_sha256)
                .collect();
            if matching_sha.is_empty() {
                let expected_sha256 = matching_id[0].1.record_content_sha256.clone();
                return Err(DeliveryAckError::ContentDigestMismatch {
                    record_id: ack.record_id.clone(),
                    expected_sha256,
                    actual_sha256: ack.record_content_sha256.clone(),
                });
            }

            let Some((receipt_index, receipt)) = matching_sha
                .into_iter()
                .find(|(_, r)| r.status_digest == ack.status_digest)
            else {
                let expected_status_digest = matching_id[0].1.status_digest.clone();
                return Err(DeliveryAckError::RevisionOrStatusMismatch {
                    record_id: ack.record_id.clone(),
                    expected_status_digest,
                    actual_status_digest: ack.status_digest.clone(),
                });
            };

            // Duplicate identical item in the same `accepted` slice is idempotent.
            if !seen_receipt_indices.insert(receipt_index) {
                resolved.push(ResolvedAck {
                    receipt_index,
                    is_idempotent_replay: true,
                });
                continue;
            }

            let state_key = (
                receipt.record_id.clone(),
                preview.scope_digest.clone(),
                preview.context_epoch,
            );
            let current_seq = planned_seq
                .get(&receipt.record_id)
                .copied()
                .unwrap_or_else(|| {
                    self.record_revision_seq
                        .get(&state_key)
                        .copied()
                        .unwrap_or(0)
                });
            let current_last = planned_last
                .get(&receipt.record_id)
                .or_else(|| self.last_delivered_state.get(&state_key));

            if current_seq == receipt.expected_record_seq {
                planned_seq.insert(receipt.record_id.clone(), current_seq + 1);
                planned_last.insert(
                    receipt.record_id.clone(),
                    (
                        receipt.record_content_sha256.clone(),
                        receipt.status_digest.clone(),
                    ),
                );
                resolved.push(ResolvedAck {
                    receipt_index,
                    is_idempotent_replay: false,
                });
            } else if current_seq == receipt.expected_record_seq + 1
                && current_last.is_some_and(|(sha, status)| {
                    sha == &receipt.record_content_sha256 && status == &receipt.status_digest
                })
            {
                resolved.push(ResolvedAck {
                    receipt_index,
                    is_idempotent_replay: true,
                });
            } else {
                return Err(DeliveryAckError::StaleResponseSuperseded {
                    record_id: receipt.record_id.clone(),
                    expected_record_seq: receipt.expected_record_seq,
                    current_record_seq: current_seq,
                });
            }
        }

        // Phase 2: Commit validated state transitions atomically.
        let mut accepted_candidates = Vec::new();
        let mut idempotent_replayed_record_ids = Vec::new();
        let mut resurfaced_record_ids = Vec::new();
        let mut metrics = DeliveryMetrics::default();

        for item in &resolved {
            let receipt = &preview.offer_receipts[item.receipt_index];
            let candidate = &preview.offered[item.receipt_index];
            if item.is_idempotent_replay {
                idempotent_replayed_record_ids.push(receipt.record_id.clone());
                continue;
            }

            let state_key = (
                receipt.record_id.clone(),
                preview.scope_digest.clone(),
                preview.context_epoch,
            );
            let key = DeliveryKey {
                record_id: receipt.record_id.clone(),
                record_content_sha256: receipt.record_content_sha256.clone(),
                status_digest: receipt.status_digest.clone(),
                scope_digest: preview.scope_digest.clone(),
                context_epoch: preview.context_epoch,
            };

            let prior_changed = self
                .last_delivered_state
                .get(&state_key)
                .is_some_and(|(prev_sha, prev_status)| {
                    prev_sha != &receipt.record_content_sha256
                        || prev_status != &receipt.status_digest
                });
            if prior_changed || candidate.is_status_or_correction_update {
                resurfaced_record_ids.push(receipt.record_id.clone());
                metrics.resurfaced_correction_count += 1;
            }

            self.delivered_keys.insert(key);
            self.last_delivered_state.insert(
                state_key.clone(),
                (
                    receipt.record_content_sha256.clone(),
                    receipt.status_digest.clone(),
                ),
            );
            let seq_entry = self.record_revision_seq.entry(state_key).or_insert(0);
            *seq_entry += 1;

            accepted_candidates.push(candidate.clone());
            metrics.delivered_count += 1;
            metrics.delivered_tokens += receipt.estimated_tokens;
        }

        // Only advance epoch and account suppressed duplicates if the host confirmed at least one
        // offered item OR the preview had nothing to offer (all candidates were duplicates).
        let host_confirmed_batch = !accepted.is_empty() || preview.offered.is_empty();
        let mut accounted_suppressed_now = false;
        if host_confirmed_batch {
            let epoch_entry = self
                .max_accepted_epoch
                .entry(preview.scope_digest.clone())
                .or_insert(preview.context_epoch);
            if preview.context_epoch > *epoch_entry {
                *epoch_entry = preview.context_epoch;
            }

            if preview.tracked_pending {
                if let Some(pending) = self
                    .pending_previews
                    .iter_mut()
                    .find(|p| p.preview_id == preview.preview_id)
                {
                    if !pending.suppressed_accounted {
                        pending.suppressed_accounted = true;
                        accounted_suppressed_now = true;
                    }
                }
            } else if !self
                .accounted_stateless_previews
                .iter()
                .any(|id| id == &preview.preview_id)
            {
                while self.accounted_stateless_previews.len() >= self.max_pending_previews {
                    self.accounted_stateless_previews.pop_front();
                }
                self.accounted_stateless_previews
                    .push_back(preview.preview_id.clone());
                accounted_suppressed_now = true;
            }
        }

        let suppressed_record_ids = if accounted_suppressed_now {
            metrics.suppressed_duplicate_count = preview.estimate.estimated_suppressed_duplicate_count;
            metrics.saved_tokens = preview.estimate.estimated_saved_tokens;
            preview.suppressed_record_ids.clone()
        } else {
            Vec::new()
        };

        self.cumulative_metrics.delivered_count += metrics.delivered_count;
        self.cumulative_metrics.delivered_tokens += metrics.delivered_tokens;
        self.cumulative_metrics.suppressed_duplicate_count += metrics.suppressed_duplicate_count;
        self.cumulative_metrics.saved_tokens += metrics.saved_tokens;
        self.cumulative_metrics.resurfaced_correction_count += metrics.resurfaced_correction_count;

        let omitted_record_ids: Vec<String> = preview
            .offer_receipts
            .iter()
            .enumerate()
            .filter(|(idx, _)| !seen_receipt_indices.contains(idx))
            .map(|(_, r)| r.record_id.clone())
            .collect();

        Ok(DeliveryAckDecision {
            preview_id: preview.preview_id.clone(),
            scope_digest: preview.scope_digest.clone(),
            context_epoch: preview.context_epoch,
            accepted: accepted_candidates,
            idempotent_replayed_record_ids,
            omitted_record_ids,
            suppressed_record_ids,
            resurfaced_record_ids,
            metrics,
            accounting_kind: DeliveryAccountingKind::AcceptedByHost,
            agent_usage: AgentFactUsage::Unmeasured,
        })
    }

    /// Alias for `acknowledge_delivery` for callers preferring explicit recording terminology (#326).
    pub fn record_accepted_delivery(
        &mut self,
        preview: &DeliveryPreview,
        accepted: &[AcceptedDelivery],
    ) -> std::result::Result<DeliveryAckDecision, DeliveryAckError> {
        self.acknowledge_delivery(preview, accepted)
    }

    /// Synchronous delivery path for callers that immediately insert the full returned batch.
    pub fn filter_delivery(
        &mut self,
        scope_digest: &str,
        context_epoch: u64,
        candidates: &[DeliveryCandidate],
    ) -> DeliveryDecision {
        let preview = self.preview_delivery(scope_digest, context_epoch, candidates);
        let mut delivered = Vec::with_capacity(preview.offered.len());
        let mut resurfaced_record_ids = Vec::new();
        let mut metrics = DeliveryMetrics::default();

        for (candidate, receipt) in preview.offered.into_iter().zip(preview.offer_receipts) {
            let state_key = (
                receipt.record_id.clone(),
                scope_digest.to_owned(),
                context_epoch,
            );
            let key = DeliveryKey {
                record_id: receipt.record_id.clone(),
                record_content_sha256: receipt.record_content_sha256.clone(),
                status_digest: receipt.status_digest.clone(),
                scope_digest: scope_digest.to_owned(),
                context_epoch,
            };

            let prior_changed = self
                .last_delivered_state
                .get(&state_key)
                .is_some_and(|(prev_sha, prev_status)| {
                    prev_sha != &receipt.record_content_sha256
                        || prev_status != &receipt.status_digest
                });
            if prior_changed || candidate.is_status_or_correction_update {
                resurfaced_record_ids.push(receipt.record_id.clone());
                metrics.resurfaced_correction_count += 1;
            }

            self.delivered_keys.insert(key);
            self.last_delivered_state.insert(
                state_key.clone(),
                (receipt.record_content_sha256, receipt.status_digest),
            );
            let seq_entry = self.record_revision_seq.entry(state_key).or_insert(0);
            *seq_entry += 1;

            delivered.push(candidate);
            metrics.delivered_count += 1;
            metrics.delivered_tokens += receipt.estimated_tokens;
        }

        let epoch_entry = self
            .max_accepted_epoch
            .entry(scope_digest.to_owned())
            .or_insert(context_epoch);
        if context_epoch > *epoch_entry {
            *epoch_entry = context_epoch;
        }

        metrics.suppressed_duplicate_count = preview.estimate.estimated_suppressed_duplicate_count;
        metrics.saved_tokens = preview.estimate.estimated_saved_tokens;

        self.cumulative_metrics.delivered_count += metrics.delivered_count;
        self.cumulative_metrics.delivered_tokens += metrics.delivered_tokens;
        self.cumulative_metrics.suppressed_duplicate_count += metrics.suppressed_duplicate_count;
        self.cumulative_metrics.saved_tokens += metrics.saved_tokens;
        self.cumulative_metrics.resurfaced_correction_count += metrics.resurfaced_correction_count;

        DeliveryDecision {
            scope_digest: scope_digest.to_owned(),
            context_epoch,
            delivered,
            suppressed_record_ids: preview.suppressed_record_ids,
            resurfaced_record_ids,
            metrics,
        }
    }

    pub fn total_metrics(&self) -> &DeliveryMetrics {
        &self.cumulative_metrics
    }

    pub fn tracked_key_count(&self) -> usize {
        self.delivered_keys.len()
    }

    /// Reset all accepted delivery state and pending previews for a single `scope_digest` (#326).
    /// Existing previews created before the reset can never revive the reset scope.
    pub fn reset_scope(&mut self, scope_digest: &str) {
        self.delivered_keys
            .retain(|key| key.scope_digest != scope_digest);
        self.last_delivered_state
            .retain(|(_, scope, _), _| scope != scope_digest);
        self.record_revision_seq
            .retain(|(_, scope, _), _| scope != scope_digest);
        self.max_accepted_epoch.remove(scope_digest);
        self.pending_previews
            .retain(|pending| pending.scope_digest != scope_digest);
        let gen = self
            .scope_reset_generations
            .entry(scope_digest.to_owned())
            .or_insert(0);
        *gen = gen.saturating_add(1);
    }

    /// Clear all accepted delivery state and pending previews across all scopes (#326).
    /// Existing previews created before `clear()` can never revive cleared state.
    pub fn clear(&mut self) {
        self.delivered_keys.clear();
        self.last_delivered_state.clear();
        self.record_revision_seq.clear();
        self.max_accepted_epoch.clear();
        self.pending_previews.clear();
        self.accounted_stateless_previews.clear();
        self.reset_generation = self.reset_generation.saturating_add(1);
    }
}

// ---------------------------------------------------------------------------
// 2. Optional bounded prefetch cache (`BoundedPrefetchCache`)
// ---------------------------------------------------------------------------

/// Strict cache pin binding every prefetched entry to head revision, authorization scope,
/// query digest, and authorization generation (#243, #244).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrefetchPin {
    pub head_revision: String,
    pub scope_digest: String,
    pub query_digest: String,
    pub auth_generation: u64,
}

impl PrefetchPin {
    pub fn new(
        head_revision: impl Into<String>,
        scope_digest: impl Into<String>,
        query_digest: impl Into<String>,
        auth_generation: u64,
    ) -> Self {
        Self {
            head_revision: head_revision.into(),
            scope_digest: scope_digest.into(),
            query_digest: query_digest.into(),
            auth_generation,
        }
    }
}

/// Hard policy bounds for `BoundedPrefetchCache`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchPolicy {
    pub max_items: usize,
    pub max_bytes: usize,
    /// MUST remain `false` — enforced fail-closed; speculative remote fetch is forbidden.
    pub allow_remote_transfer: bool,
}

impl Default for PrefetchPolicy {
    fn default() -> Self {
        Self {
            max_items: 32,
            max_bytes: 256 * 1024,
            allow_remote_transfer: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum PrefetchError {
    RemoteTransferForbidden,
    BudgetExceeded {
        attempted_bytes: usize,
        max_bytes: usize,
    },
    ItemCeilingZero,
    StaleAuthGeneration {
        entry_generation: u64,
        active_generation: u64,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchStats {
    pub item_count: usize,
    pub current_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub invalidations: u64,
    pub evictions: u64,
    pub remote_transfer_refusals: u64,
}

/// Optional bounded prefetch cache strictly pinned to
/// `(head_revision, scope_digest, query_digest, auth_generation)` with hard byte/item
/// ceilings and fail-closed refusal of speculative remote transfer (#243, #244).
#[derive(Clone, Debug)]
pub struct BoundedPrefetchCache {
    policy: PrefetchPolicy,
    active_auth_generation: u64,
    active_head_revision: Option<String>,
    entries: BTreeMap<PrefetchPin, Vec<u8>>,
    insertion_order: VecDeque<PrefetchPin>,
    current_bytes: usize,
    hits: u64,
    misses: u64,
    invalidations: u64,
    evictions: u64,
    remote_transfer_refusals: u64,
}

impl BoundedPrefetchCache {
    /// Create a bounded prefetch cache. Fails closed if `allow_remote_transfer` is `true`.
    pub fn new(policy: PrefetchPolicy) -> std::result::Result<Self, PrefetchError> {
        if policy.allow_remote_transfer {
            return Err(PrefetchError::RemoteTransferForbidden);
        }
        if policy.max_items == 0 {
            return Err(PrefetchError::ItemCeilingZero);
        }
        Ok(Self {
            policy,
            active_auth_generation: 0,
            active_head_revision: None,
            entries: BTreeMap::new(),
            insertion_order: VecDeque::new(),
            current_bytes: 0,
            hits: 0,
            misses: 0,
            invalidations: 0,
            evictions: 0,
            remote_transfer_refusals: 0,
        })
    }

    pub fn policy(&self) -> &PrefetchPolicy {
        &self.policy
    }

    pub fn stats(&self) -> PrefetchStats {
        PrefetchStats {
            item_count: self.entries.len(),
            current_bytes: self.current_bytes,
            hits: self.hits,
            misses: self.misses,
            invalidations: self.invalidations,
            evictions: self.evictions,
            remote_transfer_refusals: self.remote_transfer_refusals,
        }
    }

    pub fn invalidate_all(&mut self) {
        if !self.entries.is_empty() {
            self.entries.clear();
            self.insertion_order.clear();
            self.current_bytes = 0;
            self.invalidations += 1;
        }
    }

    pub fn invalidate_on_auth_change(&mut self, new_auth_generation: u64) {
        if new_auth_generation != self.active_auth_generation {
            self.invalidate_all();
            self.active_auth_generation = new_auth_generation;
        }
    }

    pub fn invalidate_on_revision_change(&mut self, new_head_revision: &str) {
        if self.active_head_revision.as_deref() != Some(new_head_revision) {
            self.invalidate_all();
            self.active_head_revision = Some(new_head_revision.to_owned());
        }
    }

    /// Insert a locally materialized prefetch payload under `pin`.
    /// Refuses speculative remote transfers fail-closed (`RemoteTransferForbidden`).
    pub fn put(
        &mut self,
        pin: PrefetchPin,
        payload: Vec<u8>,
        requires_remote_transfer: bool,
    ) -> std::result::Result<(), PrefetchError> {
        if self.policy.allow_remote_transfer || requires_remote_transfer {
            self.remote_transfer_refusals += 1;
            return Err(PrefetchError::RemoteTransferForbidden);
        }
        if payload.len() > self.policy.max_bytes {
            return Err(PrefetchError::BudgetExceeded {
                attempted_bytes: payload.len(),
                max_bytes: self.policy.max_bytes,
            });
        }
        if pin.auth_generation < self.active_auth_generation {
            return Err(PrefetchError::StaleAuthGeneration {
                entry_generation: pin.auth_generation,
                active_generation: self.active_auth_generation,
            });
        }
        if pin.auth_generation > self.active_auth_generation {
            self.invalidate_all();
            self.active_auth_generation = pin.auth_generation;
        }
        match self.active_head_revision.as_deref() {
            Some(cur) if cur != pin.head_revision => {
                self.invalidate_all();
                self.active_head_revision = Some(pin.head_revision.clone());
            }
            None => {
                self.active_head_revision = Some(pin.head_revision.clone());
            }
            _ => {}
        }

        // Replace existing entry under same pin without double-counting bytes.
        if let Some(old) = self.entries.remove(&pin) {
            self.current_bytes = self.current_bytes.saturating_sub(old.len());
            self.insertion_order.retain(|p| p != &pin);
        }

        while self.entries.len() >= self.policy.max_items
            || self.current_bytes.saturating_add(payload.len()) > self.policy.max_bytes
        {
            let Some(oldest) = self.insertion_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.len());
                self.evictions += 1;
            }
        }

        self.current_bytes += payload.len();
        self.insertion_order.push_back(pin.clone());
        self.entries.insert(pin, payload);
        Ok(())
    }

    /// Look up a cached prefetch payload strictly matching `(head_revision, scope_digest,
    /// query_digest, auth_generation)`. Automatically invalidates stale entries whenever
    /// `current_auth_generation` or `current_head_revision` changes.
    pub fn get(
        &mut self,
        pin: &PrefetchPin,
        current_auth_generation: u64,
        current_head_revision: &str,
    ) -> Option<&[u8]> {
        if current_auth_generation != self.active_auth_generation {
            self.invalidate_all();
            self.active_auth_generation = current_auth_generation;
            self.misses += 1;
            return None;
        }
        if self.active_head_revision.as_deref() != Some(current_head_revision) {
            self.invalidate_all();
            self.active_head_revision = Some(current_head_revision.to_owned());
            self.misses += 1;
            return None;
        }
        if pin.auth_generation != current_auth_generation
            || pin.head_revision != current_head_revision
        {
            self.misses += 1;
            return None;
        }
        if let Some(bytes) = self.entries.get(pin) {
            self.hits += 1;
            Some(bytes.as_slice())
        } else {
            self.misses += 1;
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Fail-closed capture-exclusion policy (`CaptureExclusionPolicy`)
// ---------------------------------------------------------------------------

/// Strict JSON rule manifest for capture/transfer exclusions (#243, #244).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureExclusionManifest {
    #[serde(default)]
    pub deny_paths: Vec<String>,
    #[serde(default)]
    pub deny_globs: Vec<String>,
    #[serde(default)]
    pub allow_historical_import: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureDenialReason {
    ExcludedPath,
    ExcludedDescendant,
    ExcludedGlob,
    SymlinkEscape,
    BrokenOrAmbiguousSymlink,
    UnresolvableOrRaceTarget,
    GitOrDerivedMetadataPath,
    MalformedOrUnreadablePolicy,
    HistoricalImportRequiresExplicitAuthorization,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CaptureExclusionVerdict {
    Allowed {
        logical_path: String,
        canonical_path: String,
    },
    Denied {
        reason: CaptureDenialReason,
        detail: String,
    },
}

impl CaptureExclusionVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn denial_reason(&self) -> Option<CaptureDenialReason> {
        match self {
            Self::Denied { reason, .. } => Some(*reason),
            Self::Allowed { .. } => None,
        }
    }
}

/// Fail-closed capture exclusion policy evaluating logical paths, `fs::canonicalize` real paths,
/// descendants, symlinks (detecting escapes and broken/ambiguous targets), Git worktree `.git`
/// pointer/common-dir paths, derived metadata dirs, and historical import authorization (#243, #244).
#[derive(Clone, Debug)]
pub struct CaptureExclusionPolicy {
    root_dir: PathBuf,
    canon_root: Option<PathBuf>,
    manifest: CaptureExclusionManifest,
    logical_deny_paths: Vec<PathBuf>,
    canonical_deny_paths: Vec<PathBuf>,
    git_and_derived_roots: Vec<PathBuf>,
    policy_error: Option<String>,
}

fn normalize_logical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_to_slash_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Pure-Rust deterministic glob matcher supporting `*` (non-`/`), `**` (any path chars),
/// and `?` (single non-`/` char) using DP with zero recursion risk.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let m = p.len();
    let n = t.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    let mut i = 1usize;
    while i <= m {
        if i >= 2 && p[i - 2] == '*' && p[i - 1] == '*' {
            dp[i][0] = dp[i - 2][0];
        } else if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
        i += 1;
    }

    for pi in 1..=m {
        let is_double_star = pi >= 2 && p[pi - 2] == '*' && p[pi - 1] == '*';
        for ti in 1..=n {
            if is_double_star {
                // `**` matches zero chars (dp[pi-2][ti]) or consumes any char including '/' (dp[pi][ti-1]).
                dp[pi][ti] = dp[pi - 2][ti] || dp[pi][ti - 1] || dp[pi - 1][ti];
            } else if p[pi - 1] == '*' {
                if t[ti - 1] == '/' {
                    dp[pi][ti] = dp[pi - 1][ti];
                } else {
                    dp[pi][ti] = dp[pi - 1][ti] || dp[pi][ti - 1];
                }
            } else if p[pi - 1] == '?' {
                dp[pi][ti] = t[ti - 1] != '/' && dp[pi - 1][ti - 1];
            } else {
                dp[pi][ti] = p[pi - 1] == t[ti - 1] && dp[pi - 1][ti - 1];
            }
        }
    }
    dp[m][n]
}

fn discover_git_and_derived_roots(root_dir: &Path, canon_root: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let norm = normalize_logical_path(&p);
        if !roots.contains(&norm) {
            roots.push(norm);
        }
        if let Ok(canon) = fs::canonicalize(&p) {
            if !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    };

    let bases: Vec<&Path> = match canon_root {
        Some(cr) if cr != root_dir => vec![root_dir, cr],
        _ => vec![root_dir],
    };

    for base in bases {
        let dot_git = base.join(".git");
        push_unique(dot_git.clone());
        push_unique(base.join(".git").join("memoria"));
        push_unique(base.join(".decapod").join("data"));
        push_unique(base.join(".decapod").join("workspaces"));
        push_unique(base.join(".decapod").join("sessions"));

        // Worktree `.git` pointer file: parse `gitdir: <path>` AND optional `commondir` file.
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_file() {
                if let Ok(content) = fs::read_to_string(&dot_git) {
                    for line in content.lines() {
                        if let Some(rest) = line.trim().strip_prefix("gitdir:") {
                            let raw_gd = rest.trim();
                            if !raw_gd.is_empty() {
                                let gd_path = if Path::new(raw_gd).is_absolute() {
                                    PathBuf::from(raw_gd)
                                } else {
                                    base.join(raw_gd)
                                };
                                push_unique(gd_path.clone());
                                push_unique(gd_path.join("memoria"));
                                if let Ok(common_raw) = fs::read_to_string(gd_path.join("commondir"))
                                {
                                    let common_trimmed = common_raw.trim();
                                    if !common_trimmed.is_empty() {
                                        let common_path = if Path::new(common_trimmed).is_absolute()
                                        {
                                            PathBuf::from(common_trimmed)
                                        } else {
                                            gd_path.join(common_trimmed)
                                        };
                                        push_unique(common_path.clone());
                                        push_unique(common_path.join("memoria"));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    roots
}

fn has_builtin_git_or_derived_component(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    for (i, comp) in comps.iter().enumerate() {
        if comp == ".git" {
            return true;
        }
        if comp == ".decapod" {
            if let Some(next) = comps.get(i + 1) {
                if matches!(next.as_str(), "data" | "workspaces" | "sessions") {
                    return true;
                }
            }
        }
        if comp == "memoria" {
            if let Some(next) = comps.get(i + 1) {
                if matches!(next.as_str(), "index" | "archives") {
                    return true;
                }
            }
        }
    }
    false
}

impl CaptureExclusionPolicy {
    /// Build a policy from an already-parsed manifest scoped to `root_dir`.
    pub fn from_manifest(manifest: CaptureExclusionManifest, root_dir: &Path) -> Self {
        let abs_root = if root_dir.is_absolute() {
            normalize_logical_path(root_dir)
        } else {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            normalize_logical_path(&cwd.join(root_dir))
        };
        let canon_root = fs::canonicalize(&abs_root).ok();

        let mut logical_deny_paths = Vec::new();
        let mut canonical_deny_paths = Vec::new();
        for raw in &manifest.deny_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            let abs_logical = if p.is_absolute() {
                normalize_logical_path(p)
            } else {
                normalize_logical_path(&abs_root.join(p))
            };
            logical_deny_paths.push(abs_logical.clone());

            if let Ok(canon) = fs::canonicalize(&abs_logical) {
                canonical_deny_paths.push(canon);
            } else if let Some(ref cr) = canon_root {
                let fallback_canon = if p.is_absolute() {
                    abs_logical
                } else {
                    normalize_logical_path(&cr.join(p))
                };
                canonical_deny_paths.push(fallback_canon);
            }
        }

        let git_and_derived_roots =
            discover_git_and_derived_roots(&abs_root, canon_root.as_deref());

        Self {
            root_dir: abs_root,
            canon_root,
            manifest,
            logical_deny_paths,
            canonical_deny_paths,
            git_and_derived_roots,
            policy_error: None,
        }
    }

    /// Parse a strict JSON rule manifest. Returns `Err` if malformed or containing unknown fields.
    pub fn from_json_str(raw: &str, root_dir: &Path) -> Result<Self> {
        crate::schema::reject_duplicate_json_keys(raw)
            .map_err(|e| format!("malformed_exclusion_policy: {e}"))?;
        let manifest: CaptureExclusionManifest = serde_json::from_str(raw)
            .map_err(|e| format!("malformed_exclusion_policy: {e}"))?;
        Ok(Self::from_manifest(manifest, root_dir))
    }

    /// Strict loader: returns `Err` on unreadable or malformed policy files.
    pub fn load_strict(policy_path: &Path, root_dir: &Path) -> Result<Self> {
        let raw = fs::read_to_string(policy_path)
            .map_err(|e| format!("unreadable_exclusion_policy: {e}"))?;
        Self::from_json_str(&raw, root_dir)
    }

    /// Fail-closed loader: never falls back to permissive defaults. If `policy_path` is
    /// missing, unreadable, or malformed, every subsequent `evaluate` call denies capture
    /// with `CaptureDenialReason::MalformedOrUnreadablePolicy`.
    pub fn load_fail_closed(policy_path: &Path, root_dir: &Path) -> Self {
        match Self::load_strict(policy_path, root_dir) {
            Ok(policy) => policy,
            Err(err) => Self {
                root_dir: normalize_logical_path(root_dir),
                canon_root: fs::canonicalize(root_dir).ok(),
                manifest: CaptureExclusionManifest::default(),
                logical_deny_paths: Vec::new(),
                canonical_deny_paths: Vec::new(),
                git_and_derived_roots: Vec::new(),
                policy_error: Some(err),
            },
        }
    }

    pub fn is_valid(&self) -> bool {
        self.policy_error.is_none()
    }

    fn matches_deny_list(candidate: &Path, deny_list: &[PathBuf]) -> Option<(bool, String)> {
        for denied in deny_list {
            if candidate == denied {
                return Some((true, path_to_slash_string(denied)));
            }
            if candidate.starts_with(denied) {
                return Some((false, path_to_slash_string(denied)));
            }
        }
        None
    }

    fn matches_git_or_derived(&self, candidate: &Path) -> Option<String> {
        if has_builtin_git_or_derived_component(candidate) {
            return Some(path_to_slash_string(candidate));
        }
        for root in &self.git_and_derived_roots {
            if candidate == root || candidate.starts_with(root) {
                return Some(path_to_slash_string(root));
            }
        }
        None
    }

    fn matches_globs(&self, candidate: &Path, base_root: &Path) -> Option<String> {
        let full_slash = path_to_slash_string(candidate);
        let rel_slash = candidate
            .strip_prefix(base_root)
            .ok()
            .map(path_to_slash_string);
        let file_name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().to_string());

        for pat in &self.manifest.deny_globs {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            if glob_matches(trimmed, &full_slash) {
                return Some(trimmed.to_owned());
            }
            if let Some(ref rel) = rel_slash {
                if glob_matches(trimmed, rel) {
                    return Some(trimmed.to_owned());
                }
            }
            if !trimmed.contains('/') {
                if let Some(ref name) = file_name {
                    if glob_matches(trimmed, name) {
                        return Some(trimmed.to_owned());
                    }
                }
            }
        }
        None
    }

    /// Evaluate whether `target` is permitted for capture or transfer.
    /// When `historical_import == true`, denies with `HistoricalImportRequiresExplicitAuthorization`
    /// unless `allow_historical_import == true` in the policy manifest.
    pub fn evaluate(&self, target: &Path, historical_import: bool) -> CaptureExclusionVerdict {
        if let Some(ref err) = self.policy_error {
            return CaptureExclusionVerdict::Denied {
                reason: CaptureDenialReason::MalformedOrUnreadablePolicy,
                detail: err.clone(),
            };
        }

        if historical_import && !self.manifest.allow_historical_import {
            return CaptureExclusionVerdict::Denied {
                reason: CaptureDenialReason::HistoricalImportRequiresExplicitAuthorization,
                detail: "historical import is disabled unless explicitly authorized in policy"
                    .to_owned(),
            };
        }

        let abs_logical = if target.is_absolute() {
            normalize_logical_path(target)
        } else {
            normalize_logical_path(&self.root_dir.join(target))
        };

        // 1. Check logical path against built-in Git/derived metadata exclusions, deny_paths, and globs.
        if let Some(matched) = self.matches_git_or_derived(&abs_logical) {
            return CaptureExclusionVerdict::Denied {
                reason: CaptureDenialReason::GitOrDerivedMetadataPath,
                detail: format!("logical path hits git/derived metadata exclusion: {matched}"),
            };
        }
        if let Some((exact, matched)) =
            Self::matches_deny_list(&abs_logical, &self.logical_deny_paths)
        {
            return CaptureExclusionVerdict::Denied {
                reason: if exact {
                    CaptureDenialReason::ExcludedPath
                } else {
                    CaptureDenialReason::ExcludedDescendant
                },
                detail: format!("logical path excluded by rule '{matched}'"),
            };
        }
        if let Some(glob) = self.matches_globs(&abs_logical, &self.root_dir) {
            return CaptureExclusionVerdict::Denied {
                reason: CaptureDenialReason::ExcludedGlob,
                detail: format!("logical path matched deny_glob '{glob}'"),
            };
        }

        // 2. Inspect symlink metadata at or below `root_dir` (ignoring OS-level symlinks above
        //    `root_dir`, such as `/var -> /private/var` on macOS).
        let mut saw_symlink = false;
        if let Ok(rel) = abs_logical.strip_prefix(&self.root_dir) {
            let mut probe = self.root_dir.clone();
            for comp in rel.components() {
                probe.push(comp.as_os_str());
                match fs::symlink_metadata(&probe) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            saw_symlink = true;
                        }
                    }
                    Err(e) => {
                        return CaptureExclusionVerdict::Denied {
                            reason: CaptureDenialReason::UnresolvableOrRaceTarget,
                            detail: format!(
                                "target or intermediate component '{}' unresolvable: {e}",
                                probe.display()
                            ),
                        };
                    }
                }
            }
        } else {
            match fs::symlink_metadata(&abs_logical) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        saw_symlink = true;
                    }
                }
                Err(e) => {
                    return CaptureExclusionVerdict::Denied {
                        reason: CaptureDenialReason::UnresolvableOrRaceTarget,
                        detail: format!("target '{}' unresolvable: {e}", abs_logical.display()),
                    };
                }
            }
        }

        // 3. Canonicalize target (with TOCTOU double-check) to resolve all symlinks fail-closed.
        let canon1 = match fs::canonicalize(&abs_logical) {
            Ok(p) => p,
            Err(e) => {
                return CaptureExclusionVerdict::Denied {
                    reason: if saw_symlink {
                        CaptureDenialReason::BrokenOrAmbiguousSymlink
                    } else {
                        CaptureDenialReason::UnresolvableOrRaceTarget
                    },
                    detail: format!(
                        "failed to canonicalize '{}': {e}",
                        abs_logical.display()
                    ),
                };
            }
        };
        let canon2 = match fs::canonicalize(&abs_logical) {
            Ok(p) => p,
            Err(e) => {
                return CaptureExclusionVerdict::Denied {
                    reason: CaptureDenialReason::UnresolvableOrRaceTarget,
                    detail: format!("target vanished during verification: {e}"),
                };
            }
        };
        if canon1 != canon2 {
            return CaptureExclusionVerdict::Denied {
                reason: CaptureDenialReason::UnresolvableOrRaceTarget,
                detail: "canonical path changed between consecutive checks (race detected)"
                    .to_owned(),
            };
        }

        // 4. Evaluate canonicalized real path against Git/derived dirs, deny_paths, and globs.
        let canon_base = self.canon_root.as_deref().unwrap_or(&self.root_dir);
        if let Some(matched) = self.matches_git_or_derived(&canon1) {
            return CaptureExclusionVerdict::Denied {
                reason: if saw_symlink {
                    CaptureDenialReason::SymlinkEscape
                } else {
                    CaptureDenialReason::GitOrDerivedMetadataPath
                },
                detail: format!("canonical path hits git/derived metadata exclusion: {matched}"),
            };
        }
        if let Some((exact, matched)) =
            Self::matches_deny_list(&canon1, &self.canonical_deny_paths)
                .or_else(|| Self::matches_deny_list(&canon1, &self.logical_deny_paths))
        {
            return CaptureExclusionVerdict::Denied {
                reason: if saw_symlink {
                    CaptureDenialReason::SymlinkEscape
                } else if exact {
                    CaptureDenialReason::ExcludedPath
                } else {
                    CaptureDenialReason::ExcludedDescendant
                },
                detail: format!("canonical path excluded by rule '{matched}'"),
            };
        }
        if let Some(glob) = self.matches_globs(&canon1, canon_base) {
            return CaptureExclusionVerdict::Denied {
                reason: if saw_symlink {
                    CaptureDenialReason::SymlinkEscape
                } else {
                    CaptureDenialReason::ExcludedGlob
                },
                detail: format!("canonical path matched deny_glob '{glob}'"),
            };
        }

        CaptureExclusionVerdict::Allowed {
            logical_path: path_to_slash_string(&abs_logical),
            canonical_path: path_to_slash_string(&canon1),
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Opt-in, atomic, idempotent, reversible host integration (`HostIntegrationPatch`)
// ---------------------------------------------------------------------------

/// Specification for opt-in host MCP/CLI registration in a JSON config file (#243, #244).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIntegrationSpec {
    /// Explicit opt-in gate; MUST be `true` to mutate host config.
    pub opt_in: bool,
    pub config_path: PathBuf,
    pub servers_key: String,
    pub entry_name: String,
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Receipt emitted by `HostIntegrationPatch::apply` or `HostIntegrationPatch::revert`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIntegrationPatchResult {
    pub status: String,
    pub config_path: String,
    pub entry_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_executable: Option<String>,
    pub created_config_file: bool,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_patch_sha256: Option<String>,
    pub post_patch_sha256: String,
}

/// Atomic, idempotent, reversible JSON host config patcher preserving unrelated settings,
/// credentials, and trust state, preventing duplicate registrations, and pinning explicit
/// absolute executable paths for restricted-`PATH` GUI environments (#243, #244).
pub struct HostIntegrationPatch;

impl HostIntegrationPatch {
    /// Resolve `executable` to an explicit canonical absolute path.
    /// Searches `path_env_override` (or `PATH` when `None`) ONLY when `executable` is a bare
    /// filename; an explicit absolute path works deterministically even when `PATH` is empty!
    pub fn resolve_absolute_executable(
        executable: &Path,
        path_env_override: Option<&str>,
    ) -> Result<PathBuf> {
        if executable.as_os_str().is_empty() {
            return Err("executable_missing: executable path cannot be empty".to_owned());
        }
        if executable.is_absolute() {
            let meta = fs::metadata(executable).map_err(|e| {
                format!(
                    "executable_not_found: '{}' ({e})",
                    executable.display()
                )
            })?;
            if !meta.is_file() {
                return Err(format!(
                    "executable_invalid: '{}' is not a regular file",
                    executable.display()
                ));
            }
            return fs::canonicalize(executable).map_err(|e| {
                format!(
                    "executable_canonicalize_failed: '{}' ({e})",
                    executable.display()
                )
            });
        }

        // Relative path containing directory separators -> resolve against cwd.
        if executable.components().count() > 1 {
            let cwd = std::env::current_dir()
                .map_err(|e| format!("executable_cwd_failed: {e}"))?;
            let joined = cwd.join(executable);
            let meta = fs::metadata(&joined).map_err(|e| {
                format!("executable_not_found: '{}' ({e})", joined.display())
            })?;
            if !meta.is_file() {
                return Err(format!(
                    "executable_invalid: '{}' is not a regular file",
                    joined.display()
                ));
            }
            return fs::canonicalize(&joined).map_err(|e| {
                format!(
                    "executable_canonicalize_failed: '{}' ({e})",
                    joined.display()
                )
            });
        }

        // Bare command name -> search explicit `path_env_override` or `PATH`.
        let search_path = match path_env_override {
            Some(p) => p.to_owned(),
            None => std::env::var("PATH").unwrap_or_default(),
        };
        for dir in std::env::split_paths(&search_path) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(executable);
            if let Ok(meta) = fs::metadata(&cand) {
                if meta.is_file() {
                    if let Ok(canon) = fs::canonicalize(&cand) {
                        return Ok(canon);
                    }
                }
            }
        }
        Err(format!(
            "executable_not_found_in_path: '{}' could not be resolved to an absolute path",
            executable.display()
        ))
    }

    fn atomic_write_preserving_perms(path: &Path, bytes: &[u8]) -> Result<()> {
        let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create config parent dir failed: {e}"))?;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "host_config.json".to_owned());
        let tmp_path = path.with_file_name(format!(
            ".{file_name}.tmp.{}.{nanos}",
            std::process::id()
        ));
        let mut file =
            File::create(&tmp_path).map_err(|e| format!("create temp host config failed: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp host config failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp host config failed: {e}"))?;
        drop(file);
        if let Some(perms) = existing_perms {
            let _ = fs::set_permissions(&tmp_path, perms);
        }
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("atomic rename host config failed: {e}"))?;
        Ok(())
    }

    fn load_json_object(path: &Path) -> Result<(JsonMap<String, Value>, Option<String>, bool)> {
        if !path.exists() {
            return Ok((JsonMap::new(), None, true));
        }
        let raw_bytes =
            fs::read(path).map_err(|e| format!("read host config '{}' failed: {e}", path.display()))?;
        let pre_sha = sha256_hex(&raw_bytes);
        let raw_str = std::str::from_utf8(&raw_bytes)
            .map_err(|_| "malformed_host_config: config file is not valid UTF-8".to_owned())?;
        crate::schema::reject_duplicate_json_keys(raw_str)
            .map_err(|e| format!("malformed_host_config: {e}"))?;
        let parsed: Value = serde_json::from_str(raw_str)
            .map_err(|e| format!("malformed_host_config: invalid JSON ({e})"))?;
        let obj = parsed
            .as_object()
            .cloned()
            .ok_or_else(|| "malformed_host_config: top-level JSON must be an object".to_owned())?;
        Ok((obj, Some(pre_sha), false))
    }

    /// Apply an opt-in, atomic, idempotent registration preserving all unrelated keys,
    /// credentials, and trust state while preventing duplicate registrations.
    pub fn apply(spec: &HostIntegrationSpec) -> Result<HostIntegrationPatchResult> {
        Self::apply_with_path_env(spec, None)
    }

    /// Apply with an optional explicit `PATH` override (for deterministic restricted-`PATH` tests).
    pub fn apply_with_path_env(
        spec: &HostIntegrationSpec,
        path_env_override: Option<&str>,
    ) -> Result<HostIntegrationPatchResult> {
        if !spec.opt_in {
            return Err(
                "opt_in_required: host configuration mutation requires explicit opt_in=true"
                    .to_owned(),
            );
        }
        if spec.servers_key.trim().is_empty() || spec.entry_name.trim().is_empty() {
            return Err("invalid_spec: servers_key and entry_name must be non-empty".to_owned());
        }

        let resolved_exe = Self::resolve_absolute_executable(&spec.executable, path_env_override)?;
        let resolved_exe_str = resolved_exe.to_string_lossy().to_string();

        let (mut root_obj, pre_sha, created) = Self::load_json_object(&spec.config_path)?;

        let mut desired_entry = JsonMap::new();
        desired_entry.insert("command".to_owned(), json!(resolved_exe_str));
        desired_entry.insert("args".to_owned(), json!(spec.args));
        if !spec.env.is_empty() {
            desired_entry.insert("env".to_owned(), json!(spec.env));
        }
        let desired_val = Value::Object(desired_entry);

        let servers_val = root_obj
            .entry(spec.servers_key.clone())
            .or_insert_with(|| Value::Object(JsonMap::new()));
        let servers_obj = servers_val.as_object_mut().ok_or_else(|| {
            format!(
                "malformed_host_config: '{}' is not a JSON object",
                spec.servers_key
            )
        })?;

        // Idempotency: exact existing entry under `entry_name` -> no-op.
        if let Some(existing) = servers_obj.get(&spec.entry_name) {
            if existing == &desired_val {
                let post_sha = pre_sha.clone().unwrap_or_default();
                return Ok(HostIntegrationPatchResult {
                    status: "already_registered".to_owned(),
                    config_path: spec.config_path.to_string_lossy().to_string(),
                    entry_name: spec.entry_name.clone(),
                    resolved_executable: Some(resolved_exe_str),
                    created_config_file: false,
                    changed: false,
                    pre_patch_sha256: pre_sha,
                    post_patch_sha256: post_sha,
                });
            }
        }

        // Duplicate prevention: reject registering the exact same (command, args) under a second name.
        for (other_name, other_val) in servers_obj.iter() {
            if other_name != &spec.entry_name
                && other_val.get("command").and_then(Value::as_str) == Some(resolved_exe_str.as_str())
                && other_val.get("args") == Some(&json!(spec.args))
            {
                return Err(format!(
                    "duplicate_registration: identical server registration already exists under '{other_name}'"
                ));
            }
        }

        servers_obj.insert(spec.entry_name.clone(), desired_val);
        let encoded = serde_json::to_vec_pretty(&Value::Object(root_obj))
            .map_err(|e| format!("encode host config failed: {e}"))?;
        let post_sha = sha256_hex(&encoded);
        Self::atomic_write_preserving_perms(&spec.config_path, &encoded)?;

        Ok(HostIntegrationPatchResult {
            status: "applied".to_owned(),
            config_path: spec.config_path.to_string_lossy().to_string(),
            entry_name: spec.entry_name.clone(),
            resolved_executable: Some(resolved_exe_str),
            created_config_file: created,
            changed: true,
            pre_patch_sha256: pre_sha,
            post_patch_sha256: post_sha,
        })
    }

    /// Cleanly revert ONLY `entry_name` under `servers_key`, preserving every unrelated setting,
    /// credential, trust state, and sibling server registration atomically.
    pub fn revert(
        config_path: &Path,
        servers_key: &str,
        entry_name: &str,
    ) -> Result<HostIntegrationPatchResult> {
        if !config_path.exists() {
            return Ok(HostIntegrationPatchResult {
                status: "not_registered".to_owned(),
                config_path: config_path.to_string_lossy().to_string(),
                entry_name: entry_name.to_owned(),
                resolved_executable: None,
                created_config_file: false,
                changed: false,
                pre_patch_sha256: None,
                post_patch_sha256: String::new(),
            });
        }

        let (mut root_obj, pre_sha, _) = Self::load_json_object(config_path)?;
        let removed = root_obj
            .get_mut(servers_key)
            .and_then(Value::as_object_mut)
            .and_then(|servers| servers.remove(entry_name))
            .is_some();

        if !removed {
            let post_sha = pre_sha.clone().unwrap_or_default();
            return Ok(HostIntegrationPatchResult {
                status: "not_registered".to_owned(),
                config_path: config_path.to_string_lossy().to_string(),
                entry_name: entry_name.to_owned(),
                resolved_executable: None,
                created_config_file: false,
                changed: false,
                pre_patch_sha256: pre_sha,
                post_patch_sha256: post_sha,
            });
        }

        let encoded = serde_json::to_vec_pretty(&Value::Object(root_obj))
            .map_err(|e| format!("encode host config failed: {e}"))?;
        let post_sha = sha256_hex(&encoded);
        Self::atomic_write_preserving_perms(config_path, &encoded)?;

        Ok(HostIntegrationPatchResult {
            status: "reverted".to_owned(),
            config_path: config_path.to_string_lossy().to_string(),
            entry_name: entry_name.to_owned(),
            resolved_executable: None,
            created_config_file: false,
            changed: true,
            pre_patch_sha256: pre_sha,
            post_patch_sha256: post_sha,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canceled_correction_remains_eligible_via_preview_until_acknowledged() {
        let mut ledger = SessionDeliveryLedger::new();
        let v1 = DeliveryCandidate::new("n", "v1 fact", "status:current:v1");
        let v2 = DeliveryCandidate::new("n", "v2 corrected fact", "status:corrected:v2");

        // Deliver and accept v1.
        let p1 = ledger.preview_delivery("scope:a", 1, &[v1]);
        assert_eq!(p1.offered.len(), 1);
        assert_eq!(p1.estimate.accounting_kind, DeliveryAccountingKind::PreviewEstimate);
        assert_eq!(p1.estimate.agent_usage, AgentFactUsage::Unmeasured);
        let ack1 = ledger
            .acknowledge_delivery(&p1, &p1.accepted_all())
            .expect("v1 ack succeeds");
        assert_eq!(ack1.accepted.len(), 1);
        assert_eq!(ack1.accounting_kind, DeliveryAccountingKind::AcceptedByHost);
        assert_eq!(ack1.agent_usage, AgentFactUsage::Unmeasured);
        let metrics_after_v1 = ledger.total_metrics().clone();

        // Preview v2 correction and drop it without acknowledging.
        let _dropped_preview = ledger.preview_delivery("scope:a", 1, std::slice::from_ref(&v2));
        assert_eq!(
            ledger.total_metrics(),
            &metrics_after_v1,
            "dropped preview must not mutate cumulative metrics"
        );

        // Retry v2 in the same scope and epoch: MUST still offer v2 as a resurfaced correction!
        let retry = ledger.preview_delivery("scope:a", 1, std::slice::from_ref(&v2));
        assert_eq!(retry.offered.len(), 1);
        assert_eq!(retry.offered[0].record_id, "n");
        assert!(retry.suppressed_record_ids.is_empty());
        assert_eq!(retry.resurfaced_record_ids, vec!["n"]);

        // Once v2 is acknowledged, a subsequent retry suppresses it as duplicate.
        let ack2 = ledger
            .record_accepted_delivery(&retry, &retry.accepted_all())
            .expect("v2 ack succeeds");
        assert_eq!(ack2.accepted.len(), 1);
        assert_eq!(ack2.resurfaced_record_ids, vec!["n"]);

        let after_ack = ledger.preview_delivery("scope:a", 1, &[v2]);
        assert!(after_ack.offered.is_empty());
        assert_eq!(after_ack.suppressed_record_ids, vec!["n"]);
    }

    #[test]
    fn glob_matcher_handles_single_and_double_star() {
        assert!(glob_matches("**/*.env", "secrets/prod/.env"));
        assert!(glob_matches("**/*.key", "keys/id.key"));
        assert!(glob_matches("private/*", "private/notes.md"));
        assert!(!glob_matches("private/*", "private/nested/notes.md"));
        assert!(glob_matches("private/**", "private/nested/notes.md"));
        assert!(glob_matches("file_?.txt", "file_1.txt"));
        assert!(!glob_matches("file_?.txt", "file_12.txt"));
    }
}
