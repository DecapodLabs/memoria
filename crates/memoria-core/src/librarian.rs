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

/// Host-bound capability grant created OUTSIDE the prompt (#123).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarianGrant {
    pub grant_id: String,
    pub caller_id: String,
    /// Bound requesting audience (e.g. `"personal_owner"`, `"project_agent:payments"`).
    pub audience: String,
    pub purpose: String,
    /// Explicitly permitted local index directories / stores.
    pub permitted_stores: Vec<String>,
    /// Explicitly permitted root IDs within those stores.
    #[serde(default)]
    pub permitted_roots: Vec<String>,
    /// Explicitly permitted project scopes.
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
        }
    }

    /// Intersect a broader reader grant with a narrower requesting caller's grant (anti-proxy #123).
    pub fn intersect_with_requesting_caller(&self, requester: &LibrarianGrant) -> Self {
        let permitted_stores: Vec<String> = self
            .permitted_stores
            .iter()
            .filter(|s| requester.permitted_stores.contains(s))
            .cloned()
            .collect();

        let permitted_roots = match (
            self.permitted_roots.is_empty(),
            requester.permitted_roots.is_empty(),
        ) {
            (true, true) => Vec::new(),
            (true, false) => requester.permitted_roots.clone(),
            (false, true) => self.permitted_roots.clone(),
            (false, false) => self
                .permitted_roots
                .iter()
                .filter(|r| requester.permitted_roots.contains(r))
                .cloned()
                .collect(),
        };

        let permitted_projects = match (
            self.permitted_projects.is_empty(),
            requester.permitted_projects.is_empty(),
        ) {
            (true, true) => Vec::new(),
            (true, false) => requester.permitted_projects.clone(),
            (false, true) => self.permitted_projects.clone(),
            (false, false) => self
                .permitted_projects
                .iter()
                .filter(|p| {
                    requester
                        .permitted_projects
                        .iter()
                        .any(|rp| rp.eq_ignore_ascii_case(p))
                })
                .cloned()
                .collect(),
        };

        let allowed_actions: Set<LibrarianAction> = self
            .allowed_actions
            .intersection(&requester.allowed_actions)
            .copied()
            .collect();

        Self {
            grant_id: format!("{}∩{}", self.grant_id, requester.grant_id),
            caller_id: requester.caller_id.clone(),
            audience: requester.audience.clone(),
            purpose: requester.purpose.clone(),
            permitted_stores,
            permitted_roots,
            permitted_projects,
            allow_personal: self.allow_personal && requester.allow_personal,
            max_sensitivity: self.max_sensitivity.min(requester.max_sensitivity),
            allowed_actions,
            expires_at: self.expires_at.min(requester.expires_at),
        }
    }

    /// Canonical SHA-256 digest binding caller, audience, purpose, stores, roots, projects,
    /// sensitivity, personal access, and allowed actions (#139).
    /// Prevents a broader cached answer from ever colliding with or transferring into a narrower context.
    pub fn scope_digest(&self) -> String {
        let mut stores = self.permitted_stores.clone();
        stores.sort();
        let mut roots = self.permitted_roots.clone();
        roots.sort();
        let mut projects: Vec<String> = self
            .permitted_projects
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        projects.sort();
        let actions: Vec<String> = self
            .allowed_actions
            .iter()
            .map(|a| format!("{a:?}"))
            .collect();
        let canonical = format!(
            "grant={}|caller={}|aud={}|purp={}|stores={:?}|roots={:?}|projs={:?}|pers={}|sens={}|acts={:?}|exp={}",
            self.grant_id,
            self.caller_id,
            self.audience,
            self.purpose,
            stores,
            roots,
            projects,
            self.allow_personal,
            self.max_sensitivity,
            actions,
            self.expires_at
        );
        sha256_hex(canonical.as_bytes())
    }

    /// Check whether this grant permits reading/deriving from a supporting source at time `now` (#139).
    pub fn permits_source(
        &self,
        source: &SourceAccessBoundary,
        now: i64,
        required_action: LibrarianAction,
    ) -> bool {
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
            if !self.permitted_stores.is_empty() && !self.permitted_stores.contains(store) {
                return false;
            }
        }
        if let Some(ref root) = source.root_id {
            if !self.permitted_roots.is_empty() && !self.permitted_roots.contains(root) {
                return false;
            }
        }
        if let Some(ref proj) = source.project {
            if !self.permitted_projects.is_empty()
                && !self
                    .permitted_projects
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(proj))
            {
                return false;
            }
        }
        if !source.allowed_audiences.is_empty()
            && !source
                .allowed_audiences
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&self.audience))
        {
            return false;
        }
        true
    }
}

/// Access boundary descriptor attached to any supporting source in derived views or PRISM (#139).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional explicit audience allowlist (empty means governed by grant scope/sensitivity).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_audiences: Vec<String>,
}

/// Compute the strictest intersection of permissions across all supporting sources (#139).
/// A derived output may ONLY be delivered to an audience permitted by EVERY supporting source.
pub fn intersect_source_permissions(sources: &[SourceAccessBoundary]) -> SourceAccessBoundary {
    if sources.is_empty() {
        return SourceAccessBoundary::default();
    }
    let max_sensitivity = sources.iter().map(|s| s.sensitivity).max().unwrap_or(1);
    let is_personal = sources.iter().any(|s| s.is_personal);

    let mut allowed_audiences: Option<Vec<String>> = None;
    for s in sources {
        if !s.allowed_audiences.is_empty() {
            allowed_audiences = Some(match allowed_audiences {
                None => s.allowed_audiences.clone(),
                Some(prev) => prev
                    .into_iter()
                    .filter(|a| {
                        s.allowed_audiences
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(a))
                    })
                    .collect(),
            });
        }
    }

    SourceAccessBoundary {
        store_id: sources.first().and_then(|s| s.store_id.clone()),
        root_id: sources.first().and_then(|s| s.root_id.clone()),
        project: sources.first().and_then(|s| s.project.clone()),
        is_personal,
        sensitivity: max_sensitivity,
        allowed_audiences: allowed_audiences.unwrap_or_default(),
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

/// Zero-leakage response from the optional read-only personal librarian (#123).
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
}

impl LibrarianResponse {
    /// Honest zero-leakage abstention — byte-for-byte identical whether 0 records exist,
    /// records were out-of-scope, records were revoked, or grant expired (#123).
    fn honest_abstention(action: LibrarianAction, claimed_role_ignored: bool) -> Self {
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

/// Execute a personal librarian query with optional cache (auto-invalidated by `cache_epoch`).
pub fn librarian_query_with_cache(
    req: &LibrarianQueryRequest,
    mut cache: Option<&mut LibrarianQueryCache>,
) -> Result<LibrarianResponse> {
    let claimed_role_ignored = req.prompt_claimed_role.is_some();

    // 1. Anti-proxy intersection: if invoked on behalf of another caller, intersect grants!
    let effective = match &req.delegated_for {
        Some(requester) => req.grant.intersect_with_requesting_caller(requester),
        None => req.grant.clone(),
    };

    // 2. Check start-time grant expiry, store authorization, and action permission.
    if req.now_start >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
        ));
    }
    if !effective.permitted_stores.contains(&req.store_dir) {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
        ));
    }
    if !effective.allowed_actions.contains(&LibrarianAction::Search)
        || !effective.allowed_actions.contains(&req.requested_action)
    {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
        ));
    }

    // 3. Load live index to obtain current `cache_epoch` & live revocation state.
    let (idx, _) = load_local_index(Path::new(&req.store_dir))?;
    let delivery_now = req.now_delivery.unwrap_or(req.now_start);

    // Mid-query expiry check before even returning a cached hit!
    if delivery_now >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
        ));
    }

    let cache_key = format!(
        "{}::{}::{:?}::{}",
        effective.scope_digest(),
        req.store_dir,
        req.requested_action,
        req.query
    );

    if let Some(ref mut c) = cache {
        if let Some(cached_resp) = c.get_for_epoch(&cache_key, idx.cache_epoch) {
            return Ok(cached_resp);
        }
    }

    // 4. Pre-ranking restricted search using `effective` scope.
    let scope = RecallScope {
        permitted_roots: effective.permitted_roots.clone(),
        permitted_projects: effective.permitted_projects.clone(),
        allow_personal: effective.allow_personal,
        max_sensitivity: effective.max_sensitivity,
        grant_expires_at: Some(effective.expires_at),
        now: Some(req.now_start),
    };

    let search_req = UnifiedSearchRequest {
        index_dir: req.store_dir.clone(),
        note_revision: None,
        query: req.query.clone(),
        speaker: None,
        client_kind: None,
        project: None,
        date_from: None,
        date_to: None,
        context_window: 0,
        max_threads: req.max_results,
        min_score: Some(0.18),
        scope: scope.clone(),
    };

    let search_resp = search_turns_and_notes(&search_req)?;

    // 5. Delivery-time recheck: reload index to catch concurrent revocations & check `delivery_now`!
    let (live_idx, _) = load_local_index(Path::new(&req.store_dir))?;
    if delivery_now >= effective.expires_at {
        return Ok(LibrarianResponse::honest_abstention(
            req.requested_action,
            claimed_role_ignored,
        ));
    }

    let can_disclose = effective
        .allowed_actions
        .contains(&LibrarianAction::Disclose)
        || effective.allowed_actions.contains(&LibrarianAction::Export)
        || effective
            .allowed_actions
            .contains(&LibrarianAction::Promote);
    let can_cite = effective.allowed_actions.contains(&LibrarianAction::Cite)
        || effective.allowed_actions.contains(&LibrarianAction::Export)
        || effective
            .allowed_actions
            .contains(&LibrarianAction::Promote);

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
        LibrarianResponse::honest_abstention(req.requested_action, claimed_role_ignored)
    } else {
        LibrarianResponse {
            schema_version: LIBRARIAN_SCHEMA.to_string(),
            status: "ok".to_string(),
            action_performed: req.requested_action,
            matches,
            claimed_role_ignored,
            write_rights: false,
            approval_rights: false,
            execution_rights: false,
            model_input_sanitized: true,
        }
    };

    if let Some(ref mut c) = cache {
        c.insert_bounded(cache_key, live_idx.cache_epoch, resp.clone());
    }

    Ok(resp)
}

/// Stateless entry point for CLI / embedded callers.
pub fn librarian_query(req: &LibrarianQueryRequest) -> Result<LibrarianResponse> {
    librarian_query_with_cache(req, None)
}

/// Authorized, zero-leakage read-only query directly against a Glacier v2 `ScaleStore` (#179).
/// Enforces host-bound `LibrarianGrant`, anti-proxy `delegated_for` intersection, fail-closed
/// `max_sensitivity`, expiry/revocation, and `DatagramPlane::AdvisoryMemory` isolation.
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
    if now_unix >= effective.expires_at
        || !effective.allowed_actions.contains(&LibrarianAction::Search)
    {
        return Ok(Vec::new());
    }
    let store_path = store.root.to_string_lossy().to_string();
    if !effective.permitted_stores.is_empty() && !effective.permitted_stores.contains(&store_path) {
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
