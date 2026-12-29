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
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;

fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryMetrics {
    pub delivered_count: usize,
    pub delivered_tokens: usize,
    pub suppressed_duplicate_count: usize,
    pub saved_tokens: usize,
    pub resurfaced_correction_count: usize,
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

/// Session-local delivery deduplication ledger (#243, #244).
///
/// Suppresses exact unchanged re-deliveries within the same `(scope_digest, context_epoch)`
/// while guaranteeing immediate delivery whenever:
/// - record content / revision changes (`record_content_sha256` differs),
/// - epistemic / correction / withdrawal / dispute status changes (`status_digest` differs),
/// - authorization scope changes (`scope_digest` differs), or
/// - context resets (`context_epoch` changes).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SessionDeliveryLedger {
    delivered_keys: BTreeSet<DeliveryKey>,
    /// Tracks `(record_id, scope_digest, context_epoch) -> (content_sha256, status_digest)`
    /// to measure exact resurfacing of corrections and status transitions.
    last_delivered_state: BTreeMap<(String, String, u64), (String, String)>,
    cumulative_metrics: DeliveryMetrics,
}

impl SessionDeliveryLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn filter_delivery(
        &mut self,
        scope_digest: &str,
        context_epoch: u64,
        candidates: &[DeliveryCandidate],
    ) -> DeliveryDecision {
        let mut delivered = Vec::new();
        let mut suppressed_record_ids = Vec::new();
        let mut resurfaced_record_ids = Vec::new();
        let mut metrics = DeliveryMetrics::default();

        for cand in candidates {
            let content_sha = cand.effective_content_sha256();
            let tokens = estimate_tokens(&cand.content);
            let state_key = (
                cand.record_id.clone(),
                scope_digest.to_owned(),
                context_epoch,
            );
            let key = DeliveryKey {
                record_id: cand.record_id.clone(),
                record_content_sha256: content_sha.clone(),
                status_digest: cand.status_digest.clone(),
                scope_digest: scope_digest.to_owned(),
                context_epoch,
            };

            // Compare strictly against the MOST RECENT delivered state for this
            // `(record_id, scope_digest, context_epoch)` so restoring an earlier value
            // (`A -> B -> A`) surfaces once while identical consecutive retries are suppressed (#243).
            if let Some((prev_sha, prev_status)) = self.last_delivered_state.get(&state_key) {
                if prev_sha == &content_sha && prev_status == &cand.status_digest {
                    suppressed_record_ids.push(cand.record_id.clone());
                    metrics.suppressed_duplicate_count += 1;
                    metrics.saved_tokens += tokens;
                    continue;
                }
            }

            let prior_changed = self
                .last_delivered_state
                .get(&state_key)
                .is_some_and(|(prev_sha, prev_status)| {
                    prev_sha != &content_sha || prev_status != &cand.status_digest
                });
            if prior_changed || cand.is_status_or_correction_update {
                resurfaced_record_ids.push(cand.record_id.clone());
                metrics.resurfaced_correction_count += 1;
            }

            self.delivered_keys.insert(key);
            self.last_delivered_state
                .insert(state_key, (content_sha.clone(), cand.status_digest.clone()));

            let mut emitted = cand.clone();
            emitted.record_content_sha256 = Some(content_sha);
            delivered.push(emitted);
            metrics.delivered_count += 1;
            metrics.delivered_tokens += tokens;
        }

        self.cumulative_metrics.delivered_count += metrics.delivered_count;
        self.cumulative_metrics.delivered_tokens += metrics.delivered_tokens;
        self.cumulative_metrics.suppressed_duplicate_count += metrics.suppressed_duplicate_count;
        self.cumulative_metrics.saved_tokens += metrics.saved_tokens;
        self.cumulative_metrics.resurfaced_correction_count += metrics.resurfaced_correction_count;

        DeliveryDecision {
            scope_digest: scope_digest.to_owned(),
            context_epoch,
            delivered,
            suppressed_record_ids,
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

    pub fn clear(&mut self) {
        self.delivered_keys.clear();
        self.last_delivered_state.clear();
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
