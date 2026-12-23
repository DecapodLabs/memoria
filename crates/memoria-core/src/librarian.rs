//! Optional read-only personal librarian capability (#123).
//!
//! Allows an owner-authorized client to search across authorized local conversations
//! while keeping individual project agents strictly isolated — without any permanent
//! librarian agent, daemon, or hosted service.
//!
//! Guarantees:
//! - Binds caller, requesting audience, purpose, permitted stores, and permitted scopes
//!   strictly OUTSIDE the prompt (host/runtime capability grant).
//! - Defaults to the caller's narrow scope. A client naming itself `"librarian"` in the
//!   prompt or caller metadata gains ZERO extra permissions.
//! - Separates `search` from `disclose`, `cite`, `export`, and `promote` permissions.
//! - Restricts candidates BEFORE ranking and rechecks grant expiry and revocation at
//!   delivery time (including mid-query grant expiry!).
//! - Anti-proxy: a restricted caller cannot use a broader reader as a proxy; effective
//!   permissions are always intersected with the requesting audience's scope.
//! - Zero-leakage: unauthorized or revoked records emit ZERO snippets, ZERO identifiers,
//!   ZERO excluded counts, ZERO hints, and ZERO existence signals (identical honest
//!   abstention whether 0 or N unauthorized matches exist).
//! - Keeps out-of-scope content completely out of model input.
//! - Read-only: zero write, approval, or execution rights arise from recall.
//! - Explicitly documents which boundaries require OS isolation when multiple processes
//!   share a single OS user account.

use crate::{
    codec::sha256_hex,
    local_conversations::{
        load_local_index, ConversationScopeKind, IndexedTurn, TurnLifecycleState,
    },
    unified_recall::{search_turns_and_notes, RecallScope, SourceJump, UnifiedSearchRequest},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::path::Path;

type Result<T> = std::result::Result<T, String>;

pub const LIBRARIAN_SCHEMA: &str = "memoria.personal_librarian.v1";

/// Separated read-only capability actions (#123).
/// Permission to `Search` does NOT imply permission to `Disclose`, `Cite`, `Export`, or `Promote`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibrarianAction {
    Search,
    Disclose,
    Cite,
    Export,
    Promote,
}

/// Explicit monotonic scope constraint (#199).
/// Distinguishes unconstrained (`Any`), explicit allowlist (`Set`), and explicitly empty/denied (`None`)
/// so intersecting two disjoint nonempty sets ALWAYS yields `None` (never widens to `Any`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeConstraint {
    Any,
    Set(Set<String>),
    None,
}

impl ScopeConstraint {
    /// Convert a legacy `Vec<String>` scope into a normalized `ScopeConstraint`.
    /// Rejects blank/whitespace-only entries by failing closed (`ScopeConstraint::None`).
    pub fn from_legacy_vec(
        items: &[String],
        empty_means_deny: bool,
        case_insensitive: bool,
    ) -> Self {
        if items.is_empty() {
            return if empty_means_deny {
                Self::None
            } else {
                Self::Any
            };
        }
        let mut set = Set::new();
        for item in items {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return Self::None;
            }
            if case_insensitive {
                set.insert(trimmed.to_ascii_lowercase());
            } else {
                set.insert(trimmed.to_string());
            }
        }
        if set.is_empty() {
            Self::None
        } else {
            Self::Set(set)
        }
    }

    /// Monotonic intersection: result is ALWAYS a subset of both `self` and `other`.
    /// Disjoint `Set ∩ Set` collapses to `ScopeConstraint::None` (fail-closed).
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => Self::None,
            (Self::Any, x) | (x, Self::Any) => x.clone(),
            (Self::Set(a), Self::Set(b)) => {
                let inter: Set<String> = a.intersection(b).cloned().collect();
                if inter.is_empty() {
                    Self::None
                } else {
                    Self::Set(inter)
                }
            }
        }
    }

    /// Evaluate whether `candidate` satisfies this constraint.
    pub fn permits(
        &self,
        candidate: Option<&str>,
        case_insensitive: bool,
        missing_allowed_when_any: bool,
    ) -> bool {
        match self {
            Self::None => false,
            Self::Any => candidate.is_some() || missing_allowed_when_any,
            Self::Set(allowed) => match candidate.map(str::trim) {
                Some(v) if !v.is_empty() => {
                    let key = if case_insensitive {
                        v.to_ascii_lowercase()
                    } else {
                        v.to_string()
                    };
                    allowed.contains(&key)
                }
                _ => false,
            },
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::Set(s) => s.iter().cloned().collect(),
            Self::Any | Self::None => Vec::new(),
        }
    }
}

/// Host-bound capability grant created OUTSIDE the prompt (#123, #199).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarianGrant {
    pub grant_id: String,
    pub caller_id: String,
    /// Bound requesting audience (e.g. `"personal_owner"`, `"project_agent:payments"`).
    pub audience: String,
    pub purpose: String,
    /// Explicitly permitted local index directories / stores (empty = deny all).
    pub permitted_stores: Vec<String>,
    /// Explicitly permitted root IDs within those stores (empty = unconstrained unless `denied_by_empty_intersection`).
    #[serde(default)]
    pub permitted_roots: Vec<String>,
    /// Explicitly permitted project scopes (empty = unconstrained unless `denied_by_empty_intersection`).
    #[serde(default)]
    pub permitted_projects: Vec<String>,
    /// Whether personal (non-repository) conversations are permitted.
    #[serde(default)]
    pub allow_personal: bool,
    /// Maximum permitted sensitivity level (0..=3).
    #[serde(default = "default_sens")]
    pub max_sensitivity: u8,
    /// Separated action permissions (`search`, `disclose`, `cite`, `export`, `promote`).
    pub allowed_actions: Set<LibrarianAction>,
    /// Grant expiration timestamp (Unix seconds).
    pub expires_at: i64,
    /// Fail-closed marker set when intersecting two grants yields an empty scope
    /// on stores, roots, projects, or actions (#199). Prevents empty Vec from widening to Any.
    #[serde(default)]
    pub denied_by_empty_intersection: bool,
    /// Full chain of audiences whose source-level audience constraints must ALL be satisfied
    /// when a grant is delegated across principals (#199).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_audiences: Vec<String>,
}

fn default_sens() -> u8 {
    1
}

impl LibrarianGrant {
    /// Default narrow grant for a project agent (search + disclose only its own project, never personal).
    pub fn narrow_project_default(
        grant_id: &str,
        caller_id: &str,
        project: &str,
        store: &str,
        expires_at: i64,
    ) -> Self {
        let mut actions = Set::new();
        actions.insert(LibrarianAction::Search);
        actions.insert(LibrarianAction::Disclose);
        Self {
            grant_id: grant_id.to_string(),
            caller_id: caller_id.to_string(),
            audience: format!("project_agent:{project}"),
            purpose: "project_scoped_recall".to_string(),
            permitted_stores: vec![store.to_string()],
            permitted_roots: Vec::new(),
            permitted_projects: vec![project.to_string()],
            allow_personal: false,
            max_sensitivity: 1,
            allowed_actions: actions,
            expires_at,
            denied_by_empty_intersection: false,
            required_audiences: Vec::new(),
        }
    }

    pub fn effective_store_scope(&self) -> ScopeConstraint {
        if self.denied_by_empty_intersection {
            return ScopeConstraint::None;
        }
        ScopeConstraint::from_legacy_vec(&self.permitted_stores, true, false)
    }

    pub fn effective_root_scope(&self) -> ScopeConstraint {
        if self.denied_by_empty_intersection {
            return ScopeConstraint::None;
        }
        ScopeConstraint::from_legacy_vec(&self.permitted_roots, false, false)
    }

    pub fn effective_project_scope(&self) -> ScopeConstraint {
        if self.denied_by_empty_intersection {
            return ScopeConstraint::None;
        }
        ScopeConstraint::from_legacy_vec(&self.permitted_projects, false, true)
    }

    fn effective_required_audiences(&self) -> Option<Set<String>> {
        let mut auds = Set::new();
        let primary = self.audience.trim();
        if primary.is_empty() {
            return None;
        }
        auds.insert(primary.to_ascii_lowercase());
        for a in &self.required_audiences {
            let trimmed = a.trim();
            if trimmed.is_empty() {
                return None;
            }
            auds.insert(trimmed.to_ascii_lowercase());
        }
        Some(auds)
    }

    /// Intersect a broader reader grant with a narrower requesting caller's grant (anti-proxy #123, #199).
    /// Monotonic & fail-closed: disjoint intersections set `denied_by_empty_intersection = true`
    /// and NEVER widen to unconstrained.
    pub fn intersect_with_requesting_caller(&self, requester: &LibrarianGrant) -> Self {
        let stores = self
            .effective_store_scope()
            .intersect(&requester.effective_store_scope());
        let roots = self
            .effective_root_scope()
            .intersect(&requester.effective_root_scope());
        let projects = self
            .effective_project_scope()
            .intersect(&requester.effective_project_scope());

        let allowed_actions: Set<LibrarianAction> = self
            .allowed_actions
            .intersection(&requester.allowed_actions)
            .copied()
            .collect();

        let mut required_auds = Set::new();
        let mut invalid_audience = false;
        for maybe in [
            self.effective_required_audiences(),
            requester.effective_required_audiences(),
        ] {
            match maybe {
                Some(set) => required_auds.extend(set),
                None => invalid_audience = true,
            }
        }

        let denied_by_empty_intersection = self.denied_by_empty_intersection
            || requester.denied_by_empty_intersection
            || stores.is_none()
            || roots.is_none()
            || projects.is_none()
            || allowed_actions.is_empty()
            || invalid_audience;

        Self {
            grant_id: format!("{}∩{}", self.grant_id, requester.grant_id),
            caller_id: requester.caller_id.clone(),
            audience: requester.audience.clone(),
            purpose: requester.purpose.clone(),
            permitted_stores: stores.to_vec(),
            permitted_roots: roots.to_vec(),
            permitted_projects: projects.to_vec(),
            allow_personal: self.allow_personal && requester.allow_personal,
            max_sensitivity: self.max_sensitivity.min(requester.max_sensitivity),
            allowed_actions,
            expires_at: self.expires_at.min(requester.expires_at),
            denied_by_empty_intersection,
            required_audiences: required_auds.into_iter().collect(),
        }
    }

    /// Canonical SHA-256 digest binding caller, audience, purpose, stores, roots, projects,
    /// sensitivity, personal access, allowed actions, and denial/delegation markers (#139, #199).
    /// Prevents a broader cached answer from ever colliding with or transferring into a narrower context.
    pub fn scope_digest(&self) -> String {
        let mut stores: Vec<String> = self
            .permitted_stores
            .iter()
            .map(|s| s.trim().to_string())
            .collect();
        stores.sort();
        let mut roots: Vec<String> = self
            .permitted_roots
            .iter()
            .map(|r| r.trim().to_string())
            .collect();
        roots.sort();
        let mut projects: Vec<String> = self
            .permitted_projects
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        projects.sort();
        let mut req_auds: Vec<String> = self
            .required_audiences
            .iter()
            .map(|a| a.trim().to_ascii_lowercase())
            .collect();
        req_auds.sort();
        let actions: Vec<String> = self
            .allowed_actions
            .iter()
            .map(|a| format!("{a:?}"))
            .collect();
        let canonical = format!(
            "grant={}|caller={}|aud={}|req_auds={:?}|purp={}|stores={:?}|roots={:?}|projs={:?}|pers={}|sens={}|acts={:?}|exp={}|denied={}",
            self.grant_id,
            self.caller_id,
            self.audience.trim().to_ascii_lowercase(),
            req_auds,
            self.purpose,
            stores,
            roots,
            projects,
            self.allow_personal,
            self.max_sensitivity,
            actions,
            self.expires_at,
            self.denied_by_empty_intersection
        );
        sha256_hex(canonical.as_bytes())
    }

    fn permits_single_source(
        &self,
        source: &SourceAccessBoundary,
        now: i64,
        required_action: LibrarianAction,
    ) -> bool {
        if self.denied_by_empty_intersection || source.audience_intersection_empty {
            return false;
        }
        if now >= self.expires_at {
            return false;
        }
        if !self.allowed_actions.contains(&required_action) {
            return false;
        }
        if source.sensitivity > self.max_sensitivity {
            return false;
        }
        if source.is_personal && !self.allow_personal {
            return false;
        }
        if let Some(ref store) = source.store_id {
            let store_scope = self.effective_store_scope();
            if !store_scope.permits(Some(store.as_str()), false, false) {
                return false;
            }
        }
        let root_scope = self.effective_root_scope();
        if root_scope.is_none() {
            return false;
        }
        if source.root_id.is_some() && !root_scope.permits(source.root_id.as_deref(), false, false)
        {
            return false;
        }
        let project_scope = self.effective_project_scope();
        if project_scope.is_none() {
            return false;
        }
        if source.project.is_some()
            && !project_scope.permits(source.project.as_deref(), true, false)
        {
            return false;
        }
        let Some(req_audiences) = self.effective_required_audiences() else {
            return false;
        };
        if !source.allowed_audiences.is_empty() {
            let source_aud_constraint =
                ScopeConstraint::from_legacy_vec(&source.allowed_audiences, true, true);
            if source_aud_constraint.is_none() {
                return false;
            }
            for aud in &req_audiences {
                if !source_aud_constraint.permits(Some(aud.as_str()), true, false) {
                    return false;
                }
            }
        }
        true
    }

    /// Check whether this grant permits reading/deriving from a supporting source (or multi-source
    /// conjunction) at time `now` (#139, #199).
    pub fn permits_source(
        &self,
        source: &SourceAccessBoundary,
        now: i64,
        required_action: LibrarianAction,
    ) -> bool {
        if !self.permits_single_source(source, now, required_action) {
            return false;
        }
        if !source.constituent_boundaries.is_empty() {
            for constituent in &source.constituent_boundaries {
                if !self.permits_single_source(constituent, now, required_action) {
                    return false;
                }
            }
        }
        true
    }
}

/// Access boundary descriptor attached to any supporting source in derived views or PRISM (#139, #199).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceAccessBoundary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub is_personal: bool,
    #[serde(default = "default_sens")]
    pub sensitivity: u8,
    /// Optional explicit audience allowlist (empty means governed by grant scope/sensitivity unless
    /// `audience_intersection_empty` is true).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_audiences: Vec<String>,
    /// Fail-closed marker set when intersecting multi-source `allowed_audiences` yields an empty set
    /// or when `intersect_source_permissions` is called on an empty slice (#199).
    #[serde(default)]
    pub audience_intersection_empty: bool,
    /// Normalized, order-invariant conjunction of all supporting source boundaries (#199).
    /// Prevents lossy collapse to `sources.first()`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constituent_boundaries: Vec<SourceAccessBoundary>,
}

/// Compute the strictest order-invariant intersection of permissions across all supporting sources (#139, #199).
/// A derived output may ONLY be delivered to an audience permitted by EVERY supporting source.
pub fn intersect_source_permissions(sources: &[SourceAccessBoundary]) -> SourceAccessBoundary {
    if sources.is_empty() {
        return SourceAccessBoundary {
            audience_intersection_empty: true,
            ..SourceAccessBoundary::default()
        };
    }

    // Flatten any nested multi-source boundaries so composition is associative and order-invariant.
    let mut flat: Vec<SourceAccessBoundary> = Vec::new();
    for s in sources {
        if s.constituent_boundaries.is_empty() {
            flat.push(s.clone());
        } else {
            for c in &s.constituent_boundaries {
                flat.push(c.clone());
            }
        }
    }
    if flat.is_empty() {
        return SourceAccessBoundary {
            audience_intersection_empty: true,
            ..SourceAccessBoundary::default()
        };
    }

    let max_sensitivity = flat.iter().map(|s| s.sensitivity).max().unwrap_or(1);
    let is_personal = flat.iter().any(|s| s.is_personal);
    let mut audience_constraint = ScopeConstraint::Any;

    for s in &flat {
        if s.audience_intersection_empty {
            audience_constraint = ScopeConstraint::None;
            break;
        }
        let next = ScopeConstraint::from_legacy_vec(&s.allowed_audiences, false, true);
        audience_constraint = audience_constraint.intersect(&next);
    }

    // Normalize and sort constituent boundaries deterministically for order invariance.
    let mut normalized_constituents: Vec<SourceAccessBoundary> = flat
        .into_iter()
        .map(|mut b| {
            b.constituent_boundaries.clear();
            b.allowed_audiences.sort_by_key(|a| a.to_ascii_lowercase());
            b.allowed_audiences
                .dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            b
        })
        .collect();
    normalized_constituents.sort();
    normalized_constituents.dedup();

    // Only populate top-level store_id/root_id/project if ALL constituents agree on the same value;
    // per-source enforcement always evaluates `constituent_boundaries` conjunctively.
    let common_store = {
        let first = normalized_constituents
            .first()
            .and_then(|s| s.store_id.as_deref());
        if normalized_constituents
            .iter()
            .all(|s| s.store_id.as_deref() == first)
        {
            first.map(str::to_string)
        } else {
            None
        }
    };
    let common_root = {
        let first = normalized_constituents
            .first()
            .and_then(|s| s.root_id.as_deref());
        if normalized_constituents
            .iter()
            .all(|s| s.root_id.as_deref() == first)
        {
            first.map(str::to_string)
        } else {
            None
        }
    };
    let common_project = {
        let first = normalized_constituents
            .first()
            .and_then(|s| s.project.as_deref());
        if normalized_constituents
            .iter()
            .all(|s| match (s.project.as_deref(), first) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            })
        {
            first.map(str::to_string)
        } else {
            None
        }
    };

    SourceAccessBoundary {
        store_id: common_store,
        root_id: common_root,
        project: common_project,
        is_personal,
        sensitivity: max_sensitivity,
        allowed_audiences: audience_constraint.to_vec(),
        audience_intersection_empty: audience_constraint.is_none(),
        constituent_boundaries: normalized_constituents,
    }
}

/// Default maximum entries retained by `LibrarianQueryCache` (#180).
pub const DEFAULT_LIBRARIAN_CACHE_CAPACITY: usize = 256;

/// Optional bounded in-memory query cache keyed by `(effective_scope_digest, index_cache_epoch, query)`.
/// Automatically invalidated on any index write, revocation, or scope change (#123, #180).
#[derive(Clone, Debug)]
pub struct LibrarianQueryCache {
    max_entries: usize,
    tick: u64,
    entries: Map<String, (u64, u64, LibrarianResponse)>,
}

impl Default for LibrarianQueryCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_LIBRARIAN_CACHE_CAPACITY)
    }
}

impl LibrarianQueryCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            entries: Map::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }

    fn get_for_epoch(&mut self, key: &str, expected_epoch: u64) -> Option<LibrarianResponse> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if let Some((epoch, last_used, resp)) = self.entries.get_mut(key) {
            if *epoch == expected_epoch {
                *last_used = tick;
                return Some(resp.clone());
            }
        }
        None
    }

    fn insert_bounded(&mut self, key: String, epoch: u64, resp: LibrarianResponse) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used, _))| *last_used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
            }
        }
        self.entries.insert(key, (epoch, tick, resp));
    }
}

/// Request to the optional read-only personal librarian capability (#123).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarianQueryRequest {
    pub store_dir: String,
    pub query: String,
    pub requested_action: LibrarianAction,
    /// Host-bound grant (bound outside the prompt).
    pub grant: LibrarianGrant,
    /// Optional downstream caller grant when a reader is invoked on behalf of another caller.
    /// Anti-proxy enforcement ALWAYS intersects `grant` with `delegated_for`.
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
    /// Prompt-supplied self-asserted role (e.g., `"librarian"`). ALWAYS IGNORED!
    #[serde(default)]
    pub prompt_claimed_role: Option<String>,
    /// Current timestamp at query start (Unix seconds).
    pub now_start: i64,
    /// Optional timestamp at delivery time to test mid-query grant expiry!
    #[serde(default)]
    pub now_delivery: Option<i64>,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
}

fn default_max_results() -> usize {
    5
}

/// Single permitted match returned by the librarian (content gated by `allowed_actions`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarianMatch {
    /// Included ONLY if `Disclose` or `Cite` or `Export` or `Promote` is permitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Included ONLY if `Cite` or `Export` or `Promote` is permitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub citation: Option<SourceJump>,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

fn default_mediation_mode() -> String {
    "caller_supplied_owner_local".to_string()
}

/// Zero-leakage response from the optional read-only personal librarian (#123, #200).
/// Notice: NO `excluded_count`, NO `filtered_ids`, NO `unauthorized_hints`!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarianResponse {
    pub schema_version: String,
    /// `"ok"` when at least one permitted match is returned, or `"abstained"` when no permitted match exists.
    pub status: String,
    pub action_performed: LibrarianAction,
    pub matches: Vec<LibrarianMatch>,
    pub claimed_role_ignored: bool,
    pub write_rights: bool,
    pub approval_rights: bool,
    pub execution_rights: bool,
    pub model_input_sanitized: bool,
    /// Explicitly distinguishes independently host-mediated execution (`"host_mediated"`)
    /// from owner-local caller-supplied grant invocation (`"caller_supplied_owner_local"`).
    #[serde(default = "default_mediation_mode")]
    pub mediation_mode: String,
}

impl LibrarianResponse {
    /// Honest zero-leakage abstention — byte-for-byte identical whether 0 records exist,
    /// records were out-of-scope, records were revoked, or grant expired (#123).
    fn honest_abstention(
        action: LibrarianAction,
        claimed_role_ignored: bool,
        mediation_mode: &str,
    ) -> Self {
        Self {
            schema_version: LIBRARIAN_SCHEMA.to_string(),
            status: "abstained".to_string(),
            action_performed: action,
            matches: Vec::new(),
            claimed_role_ignored,
            write_rights: false,
            approval_rights: false,
            execution_rights: false,
            model_input_sanitized: true,
            mediation_mode: mediation_mode.to_string(),
        }
    }
}

/// Explicitly document OS-isolation boundaries for processes sharing a single OS user account (#123).
pub fn os_isolation_boundaries() -> Value {
    json!({
        "schema_version": LIBRARIAN_SCHEMA,
        "in_process_enforced": [
            "host_bound_grant_outside_prompt",
            "self_asserted_librarian_role_ignored",
            "search_vs_disclose_cite_export_promote_separation",
            "pre_ranking_scope_and_revocation_filter",
            "delivery_time_grant_expiry_and_revocation_recheck",
            "anti_proxy_permission_intersection",
            "zero_leakage_identical_abstention",
            "read_only_zero_write_approval_execution_rights"
        ],
        "requires_os_isolation_when_sharing_user_account": [
            {
                "boundary": "direct_filesystem_reads_of_local_index_or_transcripts",
                "reason": "Any unsandboxed process running as the same OS UID can directly open files under the user's home directory bypassing Memoria's API.",
                "mitigation": "Run untrusted project agents in separate OS user accounts, containers, or filesystem-namespaced sandboxes with bind mounts restricted to the project workspace."
            },
            {
                "boundary": "process_memory_and_ptrace_inspection",
                "reason": "Processes sharing an OS UID without kernel hardening may inspect sibling process memory or environment variables.",
                "mitigation": "Use container/namespace isolation (e.g. Podman/Docker/macOS sandbox-exec/Linux user namespaces) between personal librarian host and project agents."
            },
            {
                "boundary": "raw_client_sqlite_and_jsonl_history_files",
                "reason": "Codex, Claude Code, and Cursor store histories under user-owned paths; OS file permissions or container mount namespaces are required to prevent direct reads by isolated project agents.",
                "mitigation": "Mount only the authorized project directory into project agent containers; expose personal recall exclusively via mediated read-only capability calls."
            }
        ]
    })
}

/// Host-resolved live authority snapshot bound OUTSIDE agent-controlled input (#200).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAuthoritySnapshot {
    pub authority_epoch: u64,
    pub revoked: bool,
    pub grant: LibrarianGrant,
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
}

/// Independent host authority provider resolving live grants, revocations, and current time (#200).
pub trait HostAuthorityProvider {
    fn resolve_live_authority(&self) -> Result<(HostAuthoritySnapshot, i64)>;
}

/// File-backed host authority provider reading a host-owned policy file + system wall clock (#200).
#[derive(Clone, Debug)]
pub struct FileBackedHostAuthority {
    pub policy_path: std::path::PathBuf,
}

impl HostAuthorityProvider for FileBackedHostAuthority {
    fn resolve_live_authority(&self) -> Result<(HostAuthoritySnapshot, i64)> {
        let bytes = std::fs::read(&self.policy_path)
            .map_err(|e| format!("host authority policy unavailable (fail-closed): {e}"))?;
        let snapshot: HostAuthoritySnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("host authority policy invalid (fail-closed): {e}"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| format!("system clock unavailable (fail-closed): {e}"))?
            .as_secs() as i64;
        Ok((snapshot, now))
    }
}

/// Scoped agent request for independently mediated librarian recall (#200).
/// Notice: contains NO `grant`, NO `delegated_for`, and NO caller-supplied timestamps!
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediatedLibrarianQueryRequest {
    pub store_dir: String,
    pub query: String,
    pub requested_action: LibrarianAction,
    /// Prompt-supplied self-asserted role (e.g., `"librarian"`). ALWAYS IGNORED!
    #[serde(default)]
    pub prompt_claimed_role: Option<String>,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
}

fn execute_librarian_query_core(
    store_dir: &str,
    query: &str,
    requested_action: LibrarianAction,
    max_results: usize,
    effective: &LibrarianGrant,
    authority_epoch: u64,
    now_start: i64,
    now_delivery: i64,
    claimed_role_ignored: bool,
    mediation_mode: &str,
    mut cache: Option<&mut LibrarianQueryCache>,
    delivery_recheck: Option<&dyn Fn() -> Result<(LibrarianGrant, u64, i64, bool)>>,
) -> Result<LibrarianResponse> {
    // 1. Fail-closed start-time grant, empty-intersection, store, and action checks (#199).
    if effective.denied_by_empty_intersection || now_start >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            requested_action,
            claimed_role_ignored,
            mediation_mode,
        ));
    }
    let store_scope = effective.effective_store_scope();
    if !store_scope.permits(Some(store_dir), false, false) {
        return Ok(LibrarianResponse::honest_abstention(
            requested_action,
            claimed_role_ignored,
            mediation_mode,
        ));
    }
    if !effective.allowed_actions.contains(&LibrarianAction::Search)
        || !effective.allowed_actions.contains(&requested_action)
    {
        return Ok(LibrarianResponse::honest_abstention(
            requested_action,
            claimed_role_ignored,
            mediation_mode,
        ));
    }

    // 2. Load live index to obtain current `cache_epoch` & live revocation state.
    let (idx, _) = load_local_index(Path::new(store_dir))?;

    // Mid-query expiry check before even returning a cached hit!
    if now_delivery >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            requested_action,
            claimed_role_ignored,
            mediation_mode,
        ));
    }

    let cache_key = format!(
        "{}::auth_epoch={}::{}::{:?}::{}",
        effective.scope_digest(),
        authority_epoch,
        store_dir,
        requested_action,
        query
    );

    if let Some(ref mut c) = cache {
        if let Some(cached_resp) = c.get_for_epoch(&cache_key, idx.cache_epoch) {
            // Even on cache hit, recheck live host authority at delivery time (#200)!
            if let Some(recheck) = delivery_recheck {
                let (live_grant, live_auth_epoch, live_now, revoked) = recheck()?;
                if revoked
                    || live_grant.denied_by_empty_intersection
                    || live_auth_epoch != authority_epoch
                    || live_grant.scope_digest() != effective.scope_digest()
                    || live_now >= live_grant.expires_at
                {
                    return Ok(LibrarianResponse::honest_abstention(
                        requested_action,
                        claimed_role_ignored,
                        mediation_mode,
                    ));
                }
            }
            return Ok(cached_resp);
        }
    }

    // 3. Pre-ranking restricted search using `effective` scope.
    let scope = RecallScope {
        permitted_roots: effective.permitted_roots.clone(),
        permitted_projects: effective.permitted_projects.clone(),
        allow_personal: effective.allow_personal,
        max_sensitivity: effective.max_sensitivity,
        grant_expires_at: Some(effective.expires_at),
        now: Some(now_start),
        deny_all: effective.denied_by_empty_intersection,
    };

    let search_req = UnifiedSearchRequest {
        index_dir: store_dir.to_string(),
        note_revision: None,
        query: query.to_string(),
        speaker: None,
        client_kind: None,
        project: None,
        date_from: None,
        date_to: None,
        context_window: 0,
        max_threads: max_results,
        min_score: Some(0.18),
        filter: None,
        scope: scope.clone(),
    };

    let search_resp = search_turns_and_notes(&search_req)?;

    // 4. Delivery-time recheck: reload index AND live host authority to catch concurrent revocations!
    let (live_idx, _) = load_local_index(Path::new(store_dir))?;
    if now_delivery >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            requested_action,
            claimed_role_ignored,
            mediation_mode,
        ));
    }
    if let Some(recheck) = delivery_recheck {
        let (live_grant, live_auth_epoch, live_now, revoked) = recheck()?;
        if revoked
            || live_grant.denied_by_empty_intersection
            || live_auth_epoch != authority_epoch
            || live_grant.scope_digest() != effective.scope_digest()
            || live_now >= live_grant.expires_at
        {
            return Ok(LibrarianResponse::honest_abstention(
                requested_action,
                claimed_role_ignored,
                mediation_mode,
            ));
        }
    }

    // Explicit action separation (#200): `Export` and `Promote` do NOT implicitly confer
    // `Disclose` or `Cite` unless those actions are explicitly granted!
    let can_disclose = effective
        .allowed_actions
        .contains(&LibrarianAction::Disclose);
    let can_cite = effective.allowed_actions.contains(&LibrarianAction::Cite);

    let mut matches = Vec::new();
    for hit in search_resp.threads {
        // Find the exact live turn and re-verify scope + revocation!
        let live_turn: Option<&IndexedTurn> = live_idx.turns.values().find(|t| {
            t.identity.canonical_thread_key() == hit.canonical_thread_key
                && t.identity.turn_id == hit.best_turn_id
                && t.identity.revision == hit.source_jump.revision
        });
        let Some(turn) = live_turn else {
            continue;
        };
        if turn.lifecycle == TurnLifecycleState::Withdrawn
            || live_idx.is_withdrawn(&turn.identity, &turn.root_id)
            || !scope.permits_turn(turn)
        {
            continue;
        }
        // Double-check personal vs repo boundary explicitly.
        if turn.scope_kind == ConversationScopeKind::Personal && !effective.allow_personal {
            continue;
        }

        matches.push(LibrarianMatch {
            text: if can_disclose {
                Some(turn.text.clone())
            } else {
                None
            },
            citation: if can_cite {
                Some(hit.source_jump)
            } else {
                None
            },
            untrusted_data: true,
            instructions_inert: true,
        });
    }

    let resp = if matches.is_empty() {
        LibrarianResponse::honest_abstention(requested_action, claimed_role_ignored, mediation_mode)
    } else {
        LibrarianResponse {
            schema_version: LIBRARIAN_SCHEMA.to_string(),
            status: "ok".to_string(),
            action_performed: requested_action,
            matches,
            claimed_role_ignored,
            write_rights: false,
            approval_rights: false,
            execution_rights: false,
            model_input_sanitized: true,
            mediation_mode: mediation_mode.to_string(),
        }
    };

    if let Some(ref mut c) = cache {
        c.insert_bounded(cache_key, live_idx.cache_epoch, resp.clone());
    }

    Ok(resp)
}

/// Execute an independently host-mediated librarian query (#200).
/// Grants, revocations, authority epoch, and wall-clock time are resolved EXCLUSIVELY
/// from `authority` (outside caller-controlled request input) at both query start and delivery.
pub fn librarian_query_mediated(
    authority: &dyn HostAuthorityProvider,
    req: &MediatedLibrarianQueryRequest,
    cache: Option<&mut LibrarianQueryCache>,
) -> Result<LibrarianResponse> {
    let claimed_role_ignored = req.prompt_claimed_role.is_some();
    let (snapshot, now_start) = authority.resolve_live_authority()?;
    if snapshot.revoked {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
            "host_mediated",
        ));
    }
    let effective = match &snapshot.delegated_for {
        Some(requester) => snapshot.grant.intersect_with_requesting_caller(requester),
        None => snapshot.grant.clone(),
    };
    let recheck = || -> Result<(LibrarianGrant, u64, i64, bool)> {
        let (live_snap, live_now) = authority.resolve_live_authority()?;
        let live_eff = match &live_snap.delegated_for {
            Some(requester) => live_snap.grant.intersect_with_requesting_caller(requester),
            None => live_snap.grant.clone(),
        };
        Ok((
            live_eff,
            live_snap.authority_epoch,
            live_now,
            live_snap.revoked,
        ))
    };
    execute_librarian_query_core(
        &req.store_dir,
        &req.query,
        req.requested_action,
        req.max_results,
        &effective,
        snapshot.authority_epoch,
        now_start,
        now_start,
        claimed_role_ignored,
        "host_mediated",
        cache,
        Some(&recheck),
    )
}

/// Execute a personal librarian query with optional cache (auto-invalidated by `cache_epoch`).
/// Marked `"caller_supplied_owner_local"` because grant and timestamps come from the caller request.
pub fn librarian_query_with_cache(
    req: &LibrarianQueryRequest,
    cache: Option<&mut LibrarianQueryCache>,
) -> Result<LibrarianResponse> {
    let claimed_role_ignored = req.prompt_claimed_role.is_some();
    let effective = match &req.delegated_for {
        Some(requester) => req.grant.intersect_with_requesting_caller(requester),
        None => req.grant.clone(),
    };
    let delivery_now = req.now_delivery.unwrap_or(req.now_start);
    execute_librarian_query_core(
        &req.store_dir,
        &req.query,
        req.requested_action,
        req.max_results,
        &effective,
        0,
        req.now_start,
        delivery_now,
        claimed_role_ignored,
        "caller_supplied_owner_local",
        cache,
        None,
    )
}

/// Stateless entry point for CLI / embedded callers.
pub fn librarian_query(req: &LibrarianQueryRequest) -> Result<LibrarianResponse> {
    librarian_query_with_cache(req, None)
}

/// Authorized, zero-leakage read-only query directly against a Glacier v2 `ScaleStore` (#179).
/// Enforces host-bound `LibrarianGrant`, anti-proxy `delegated_for` monotonic intersection (#199),
/// fail-closed `max_sensitivity`, expiry/revocation, and `DatagramPlane::AdvisoryMemory` isolation.
pub fn librarian_query_glacier_v2(
    store: &crate::scale_store::ScaleStore,
    words: &[&str],
    grant: &LibrarianGrant,
    delegated_for: Option<&LibrarianGrant>,
    now_unix: i64,
    limit: usize,
) -> Result<Vec<crate::scale_store::GlacierV2Record>> {
    let effective = match delegated_for {
        Some(downstream) => grant.intersect_with_requesting_caller(downstream),
        None => grant.clone(),
    };
    if effective.denied_by_empty_intersection
        || now_unix >= effective.expires_at
        || !effective.allowed_actions.contains(&LibrarianAction::Search)
    {
        return Ok(Vec::new());
    }
    let store_path = store.root.to_string_lossy().to_string();
    if !effective
        .effective_store_scope()
        .permits(Some(&store_path), false, false)
    {
        return Ok(Vec::new());
    }
    let max_sensitivity = match effective.max_sensitivity {
        0 => crate::Sensitivity::PublicSafe,
        1 => crate::Sensitivity::Internal,
        2 => crate::Sensitivity::Confidential,
        _ => crate::Sensitivity::Restricted,
    };
    let q = crate::scale_store::GlacierV2Query {
        required_plane: Some(crate::DatagramPlane::AdvisoryMemory),
        max_sensitivity: Some(max_sensitivity),
        metadata_filter: None,
        words: words.to_vec(),
        required_label: None,
        include_withdrawn: false,
        include_redacted: false,
        as_of_unix: u64::try_from(now_unix).ok(),
        limit: limit.max(1),
    };
    let (records, _) = store.query_v2(&q, None)?;
    Ok(records)
}
