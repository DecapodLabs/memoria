//! Unified backend-agnostic Decapod operational `<state machine>` layer.
//!
//! Manages all operational state domains identically across:
//! - `GitFsBackend` (`[repo].backend = "local"` / `"state"` -> `<repo>.decapod` sidecar)
//! - `CloudObjectStoreBackend` (`[repo].backend = "cloud"` / `"darkmatter"`)
//! - `InMemoryBackend` (deterministic offline testing)
//!
//! Domains:
//! 1. Todos & Frontier DAG (`refs/decapod/frontier/active` + `FrontierState`)
//! 2. Exclusive Task Leases (`refs/decapod/leases/<task_id>` + `LeaseState`, monotonic generation fencing)
//! 3. Resource Locks (`refs/decapod/resources/<sha256>` + `ResourceLock`, monotonic fencing token)
//! 4. Dual-Plane Knowledge (`GlacierV2Record`: `AdvisoryMemory` vs `ControlPlane`, sensitivity ceiling,
//!    bitemporal validity, overflow blobs, and redaction anti-resurrection)
//! 5. Hash-Chained Governance Audit Ledger (`decapod/governance/audit`)
//! 6. Policy Grants (`refs/decapod/policy/grants`) & Disjoint Agent Presence (`refs/decapod/presence/<agent_id>`)
//! 7. Point-in-Time Verifiable State Snapshot Archives (`memoria_archives`)

use crate::{
    codec::sha256_hex,
    scale_store::{
        GlacierBitemporal, GlacierBitemporalStatus, GlacierV2Query, GlacierV2Record,
        MAX_DATAGRAM_PAYLOAD_BYTES,
    },
    storage_backend::{
        ArchiveFormat, ArchiveListPage, ArchiveListQuery, ArchiveRecord, AtomicCommitRequest,
        BinaryObjectRecord, LedgerAppendRequest, LedgerEntry, LedgerPage, LedgerReadQuery,
        MemoriaStorageBackend, NativeCaptureReceipt, ReadLookupRequest, RecordIndexHints, RefState,
        StorageRefCasOp, StoredObjectKind,
    },
    DatagramPlane, Metadata, RecordId, Sensitivity,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Result<T> = std::result::Result<T, String>;

pub const FRONTIER_SCHEMA_VERSION: &str = "decapod.frontier.v1";
pub const POLICY_GRANTS_SCHEMA_VERSION: &str = "decapod.policy-grants.v1";
pub const STATE_ARCHIVE_SCHEMA_VERSION: &str = "decapod.state-archive.v1";

pub const REF_FRONTIER_ACTIVE: &str = "refs/decapod/frontier/active";
pub const REF_LEASES_PREFIX: &str = "refs/decapod/leases/";
pub const REF_RESOURCES_PREFIX: &str = "refs/decapod/resources/";
pub const REF_POLICY_GRANTS: &str = "refs/decapod/policy/grants";
pub const REF_PRESENCE_PREFIX: &str = "refs/decapod/presence/";

pub const GOVERNANCE_AUDIT_LEDGER: &str = "decapod/governance/audit";

/// Convenience alias for dynamic dispatch over any `MemoriaStorageBackend`.
pub type DynDecapodStateMachine = DecapodStateMachine<Arc<dyn MemoriaStorageBackend>>;

// ============================================================================
// Domain Types
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    #[default]
    Open,
    InProgress,
    Blocked,
    Done,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoItem {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub status: TodoStatus,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub created_by: String,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_ref: Option<String>,
}

fn default_priority() -> u8 {
    2
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierState {
    pub schema_version: String,
    pub revision: u64,
    pub todos: BTreeMap<String, TodoItem>,
}

impl Default for FrontierState {
    fn default() -> Self {
        Self {
            schema_version: FRONTIER_SCHEMA_VERSION.to_owned(),
            revision: 0,
            todos: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoAddInput {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub owner: Option<String>,
    pub now_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoUpdateInput {
    pub title: Option<String>,
    pub description: Option<String>,
    pub status: Option<TodoStatus>,
    pub priority: Option<u8>,
    pub depends_on: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub owner: Option<Option<String>>,
    pub now_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoFilter {
    pub status: Option<TodoStatus>,
    pub owner: Option<String>,
    pub tag: Option<String>,
    /// When true, returns only `Open` todos whose `depends_on` are all `Done`.
    pub ready_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseState {
    pub task_id: String,
    pub holder: String,
    /// Monotonically increasing fencing token across every claim on `task_id`.
    pub lease_generation: u64,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
    pub released: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLock {
    pub resource_key: String,
    pub resource_sha256: String,
    pub holder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Monotonically increasing fencing token across acquisitions of this resource.
    pub fencing_token: u64,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
    pub released: bool,
}

#[derive(Clone, Debug)]
pub struct KnowledgePutRequest {
    pub writer_id: String,
    pub record_id: Option<RecordId>,
    pub plane: DatagramPlane,
    pub sensitivity: Sensitivity,
    pub metadata: Metadata,
    pub payload: String,
    pub overflow_bytes: Option<Vec<u8>>,
    pub provenance: String,
    pub time_unix: u64,
    pub source_id: u32,
    pub labels: Vec<u32>,
    pub bitemporal: Option<GlacierBitemporal>,
    pub hints: RecordIndexHints,
}

#[derive(Clone, Debug, Default)]
pub struct KnowledgeQueryRequest {
    pub required_plane: Option<DatagramPlane>,
    pub max_sensitivity: Option<Sensitivity>,
    pub words: Vec<String>,
    pub scope: Option<String>,
    pub required_label: Option<u32>,
    pub include_withdrawn: bool,
    pub include_redacted: bool,
    pub as_of_unix: Option<u64>,
    pub limit: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnowledgeRecordView {
    pub record: GlacierV2Record,
    pub overflow_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGrantDoc {
    pub schema_version: String,
    pub revision: u64,
    pub grants: BTreeMap<String, Value>,
    pub updated_by: String,
    pub updated_at_unix: u64,
}

impl Default for PolicyGrantDoc {
    fn default() -> Self {
        Self {
            schema_version: POLICY_GRANTS_SCHEMA_VERSION.to_owned(),
            revision: 0,
            grants: BTreeMap::new(),
            updated_by: String::new(),
            updated_at_unix: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPresence {
    pub agent_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_task_id: Option<String>,
    pub heartbeat_at_unix: u64,
    #[serde(default)]
    pub metadata: Value,
}

// ============================================================================
// DecapodStateMachine
// ============================================================================

/// Backend-agnostic operational state machine driving all Decapod operational domains
/// over any `MemoriaStorageBackend` (`GitFsBackend`, `CloudObjectStoreBackend`, `InMemoryBackend`).
pub struct DecapodStateMachine<B: MemoriaStorageBackend> {
    backend: B,
    actor: String,
    repository_scope: Option<String>,
}

impl<B: MemoriaStorageBackend> DecapodStateMachine<B> {
    pub fn new(backend: B, actor: impl Into<String>) -> Self {
        Self {
            backend,
            actor: actor.into(),
            repository_scope: None,
        }
    }

    pub fn with_repository_scope(mut self, scope: impl Into<String>) -> Self {
        self.repository_scope = Some(scope.into());
        self
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    fn load_json_by_ref<T: serde::de::DeserializeOwned>(
        &self,
        ref_name: &str,
    ) -> Result<Option<(T, RefState)>> {
        let Some(rs) = self.backend.get_ref(ref_name)? else {
            return Ok(None);
        };
        let resp = self.backend.read_batch(&ReadLookupRequest {
            object_sha256s: vec![rs.target_oid.clone()],
            ..Default::default()
        })?;
        let obj = resp
            .objects
            .into_iter()
            .find(|o| o.content_sha256 == rs.target_oid)
            .ok_or_else(|| {
                format!(
                    "DECAPOD_STATE_CORRUPT: ref '{}' target '{}' missing from object store",
                    ref_name, rs.target_oid
                )
            })?;
        obj.verify()?;
        let val: T = serde_json::from_slice(&obj.bytes)
            .map_err(|e| format!("DECAPOD_STATE_CORRUPT: invalid JSON for '{ref_name}': {e}"))?;
        Ok(Some((val, rs)))
    }

    fn load_frontier(&self) -> Result<(FrontierState, Option<RefState>)> {
        match self.load_json_by_ref::<FrontierState>(REF_FRONTIER_ACTIVE)? {
            Some((state, rs)) => Ok((state, Some(rs))),
            None => Ok((FrontierState::default(), None)),
        }
    }

    // Read before any lease-dependent decision. The same atomic commit that
    // changes the lease or frontier advances this task's compare-and-swap
    // guard. This also fences the first claim when no lease exists yet.
    // The target reuses an immutable object from the transaction. It is
    // never consulted for lease contents, ownership or frontier state.
    fn task_fence(&self, id: &str) -> Result<impl FnOnce(&str) -> StorageRefCasOp> {
        let ref_name = format!("refs/decapod/task-fences/{id}");
        let previous = self.backend.get_ref(&ref_name)?;
        Ok(move |oid: &str| StorageRefCasOp::Update {
            ref_name,
            new_oid: oid.to_owned(),
            expected_generation: previous.as_ref().map(|r| r.generation),
            expected_oid: previous.map(|r| r.target_oid),
        })
    }

    fn lease_ref(task_id: &str) -> Result<String> {
        validate_safe_id("task_id", task_id)?;
        Ok(format!("{REF_LEASES_PREFIX}{task_id}"))
    }

    fn resource_ref(resource_key: &str) -> Result<(String, String)> {
        let trimmed = resource_key.trim();
        if trimmed.is_empty() || trimmed.len() > 512 {
            return Err("invalid resource_key".into());
        }
        let sha = sha256_hex(trimmed.as_bytes());
        Ok((format!("{REF_RESOURCES_PREFIX}{sha}"), sha))
    }

    fn presence_ref(agent_id: &str) -> Result<String> {
        validate_safe_id("agent_id", agent_id)?;
        Ok(format!("{REF_PRESENCE_PREFIX}{agent_id}"))
    }

    // ------------------------------------------------------------------------
    // 1. Todos & Frontier DAG
    // ------------------------------------------------------------------------

    pub fn todo_add(&self, input: TodoAddInput) -> Result<TodoItem> {
        validate_safe_id("todo_id", &input.id)?;
        if input.title.trim().is_empty() {
            return Err("todo title must not be empty".into());
        }
        let (mut frontier, prev_ref) = self.load_frontier()?;
        if frontier.todos.contains_key(&input.id) {
            return Err(format!(
                "DECAPOD_TODO_EXISTS: todo '{}' already exists",
                input.id
            ));
        }
        for dep in &input.depends_on {
            if dep == &input.id {
                return Err(format!(
                    "DECAPOD_DAG_CYCLE: todo '{}' cannot depend on itself",
                    input.id
                ));
            }
            if !frontier.todos.contains_key(dep) {
                return Err(format!(
                    "DECAPOD_TODO_MISSING_DEP: dependency '{}' does not exist",
                    dep
                ));
            }
        }
        let item = TodoItem {
            id: input.id.clone(),
            title: input.title,
            description: input.description,
            status: TodoStatus::Open,
            priority: input.priority,
            depends_on: input.depends_on,
            tags: input.tags,
            owner: input.owner,
            created_by: self.actor.clone(),
            created_at_unix: input.now_unix,
            updated_at_unix: input.now_unix,
            completed_at_unix: None,
            proof_ref: None,
        };
        frontier.revision += 1;
        frontier.todos.insert(item.id.clone(), item.clone());
        verify_frontier_acyclic(&frontier)?;

        let bytes = serde_json::to_vec(&frontier).map_err(|e| e.to_string())?;
        let obj_key = format!("frontier/rev-{:020}.json", frontier.revision);
        let obj = BinaryObjectRecord::new(&obj_key, StoredObjectKind::FrontierState, bytes)?
            .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "todo.add",
            &json!({
                "todo_id": item.id,
                "title": item.title,
                "depends_on": item.depends_on,
                "frontier_revision": frontier.revision,
            }),
        )?;

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name: REF_FRONTIER_ACTIVE.to_owned(),
                new_oid: oid,
                expected_oid: prev_ref.as_ref().map(|r| r.target_oid.clone()),
                expected_generation: prev_ref.as_ref().map(|r| r.generation),
            }],
            ledger_appends: vec![audit],
            actor: self.actor.clone(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod todo add {}", item.id),
            ..Default::default()
        })?;

        Ok(item)
    }

    pub fn todo_get(&self, todo_id: &str) -> Result<Option<TodoItem>> {
        validate_safe_id("todo_id", todo_id)?;
        let (frontier, _) = self.load_frontier()?;
        Ok(frontier.todos.get(todo_id).cloned())
    }

    pub fn todo_list(&self, filter: &TodoFilter) -> Result<Vec<TodoItem>> {
        let (frontier, _) = self.load_frontier()?;
        let mut out = Vec::new();
        for item in frontier.todos.values() {
            if let Some(st) = filter.status {
                if item.status != st {
                    continue;
                }
            }
            if let Some(ref owner) = filter.owner {
                if item.owner.as_deref() != Some(owner.as_str()) {
                    continue;
                }
            }
            if let Some(ref tag) = filter.tag {
                if !item.tags.iter().any(|t| t == tag) {
                    continue;
                }
            }
            if filter.ready_only {
                if item.status != TodoStatus::Open {
                    continue;
                }
                let deps_done = item.depends_on.iter().all(|dep| {
                    frontier
                        .todos
                        .get(dep)
                        .is_some_and(|d| d.status == TodoStatus::Done)
                });
                if !deps_done {
                    continue;
                }
            }
            out.push(item.clone());
        }
        out.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Atomically update a todo inside `FrontierState` via CAS, enforcing active lease fencing.
    pub fn todo_update(
        &self,
        todo_id: &str,
        update: TodoUpdateInput,
        expected_lease: Option<(&str, u64)>,
    ) -> Result<TodoItem> {
        validate_safe_id("todo_id", todo_id)?;
        let fence = self.task_fence(todo_id)?;
        let (mut frontier, prev_ref) = self.load_frontier()?;
        if !frontier.todos.contains_key(todo_id) {
            return Err(format!(
                "DECAPOD_TODO_NOT_FOUND: todo '{todo_id}' not found"
            ));
        }

        // Enforce exclusive lease fencing if an active lease exists or caller asserted one.
        let lease_ref_name = Self::lease_ref(todo_id)?;
        let active_lease = self.load_json_by_ref::<LeaseState>(&lease_ref_name)?;
        match (expected_lease, &active_lease) {
            (Some((holder, gen)), Some((ls, _))) => {
                if ls.released || ls.holder != holder || ls.lease_generation != gen {
                    return Err(format!(
                        "DECAPOD_LEASE_FENCE: lease mismatch for '{todo_id}': expected ({holder}, gen {gen}), found ({}, gen {}, released={})",
                        ls.holder, ls.lease_generation, ls.released
                    ));
                }
                if ls.expires_at_unix <= update.now_unix {
                    return Err(format!(
                        "DECAPOD_LEASE_EXPIRED: lease for '{todo_id}' expired at {}",
                        ls.expires_at_unix
                    ));
                }
            }
            (Some(_), None) => {
                return Err(format!(
                    "DECAPOD_LEASE_FENCE: no active lease exists for '{todo_id}'"
                ));
            }
            (None, Some((ls, _))) if !ls.released && ls.expires_at_unix > update.now_unix => {
                if ls.holder != self.actor {
                    return Err(format!(
                        "DECAPOD_LEASE_HELD: todo '{todo_id}' is actively leased by '{}' (gen {})",
                        ls.holder, ls.lease_generation
                    ));
                }
            }
            _ => {}
        }

        if let Some(ref deps) = update.depends_on {
            for dep in deps {
                if dep == todo_id {
                    return Err(format!(
                        "DECAPOD_DAG_CYCLE: todo '{todo_id}' cannot depend on itself"
                    ));
                }
                if !frontier.todos.contains_key(dep) {
                    return Err(format!(
                        "DECAPOD_TODO_MISSING_DEP: dependency '{dep}' does not exist"
                    ));
                }
            }
        }

        let item = frontier.todos.get_mut(todo_id).unwrap();
        if let Some(t) = update.title {
            if t.trim().is_empty() {
                return Err("todo title must not be empty".into());
            }
            item.title = t;
        }
        if let Some(d) = update.description {
            item.description = d;
        }
        if let Some(st) = update.status {
            item.status = st;
        }
        if let Some(p) = update.priority {
            item.priority = p;
        }
        if let Some(deps) = update.depends_on {
            item.depends_on = deps;
        }
        if let Some(tags) = update.tags {
            item.tags = tags;
        }
        if let Some(owner) = update.owner {
            item.owner = owner;
        }
        item.updated_at_unix = update.now_unix;
        let updated_item = item.clone();

        frontier.revision += 1;
        verify_frontier_acyclic(&frontier)?;

        let bytes = serde_json::to_vec(&frontier).map_err(|e| e.to_string())?;
        let obj_key = format!("frontier/rev-{:020}.json", frontier.revision);
        let obj = BinaryObjectRecord::new(&obj_key, StoredObjectKind::FrontierState, bytes)?
            .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "todo.update",
            &json!({
                "todo_id": updated_item.id,
                "status": updated_item.status,
                "frontier_revision": frontier.revision,
            }),
        )?;

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![
                fence(&oid),
                StorageRefCasOp::Update {
                    ref_name: REF_FRONTIER_ACTIVE.to_owned(),
                    new_oid: oid,
                    expected_oid: prev_ref.as_ref().map(|r| r.target_oid.clone()),
                    expected_generation: prev_ref.as_ref().map(|r| r.generation),
                },
            ],
            ledger_appends: vec![audit],
            actor: self.actor.clone(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod todo update {}", updated_item.id),
            ..Default::default()
        })?;

        Ok(updated_item)
    }

    /// Atomically verify active exclusive lease + DAG dependency completion, mark todo `Done`,
    /// release the lease (preserving monotonic generation), and append an audit entry in 1 atomic commit.
    pub fn todo_done(
        &self,
        todo_id: &str,
        holder: &str,
        lease_generation: u64,
        proof_ref: Option<String>,
        now_unix: u64,
    ) -> Result<TodoItem> {
        validate_safe_id("todo_id", todo_id)?;
        let fence = self.task_fence(todo_id)?;
        let (mut frontier, prev_frontier_ref) = self.load_frontier()?;
        let Some(existing) = frontier.todos.get(todo_id) else {
            return Err(format!(
                "DECAPOD_TODO_NOT_FOUND: todo '{todo_id}' not found"
            ));
        };
        if existing.status == TodoStatus::Done {
            return Err(format!(
                "DECAPOD_TODO_ALREADY_DONE: todo '{todo_id}' is already done"
            ));
        }
        for dep in &existing.depends_on {
            match frontier.todos.get(dep) {
                Some(d) if d.status == TodoStatus::Done => {}
                _ => {
                    return Err(format!(
                        "DECAPOD_DEPENDENCY_UNMET: todo '{todo_id}' depends on incomplete '{dep}'"
                    ));
                }
            }
        }

        let lease_ref_name = Self::lease_ref(todo_id)?;
        let Some((lease, lease_ref)) = self.load_json_by_ref::<LeaseState>(&lease_ref_name)? else {
            return Err(format!(
                "DECAPOD_LEASE_REQUIRED: todo '{todo_id}' requires an active lease to complete"
            ));
        };
        if lease.released
            || lease.holder != holder
            || lease.lease_generation != lease_generation
            || lease.expires_at_unix <= now_unix
        {
            return Err(format!(
                "DECAPOD_LEASE_FENCE: invalid or expired lease for '{todo_id}' (holder={}, gen={}, released={}, expires={})",
                lease.holder, lease.lease_generation, lease.released, lease.expires_at_unix
            ));
        }

        let item = frontier.todos.get_mut(todo_id).unwrap();
        item.status = TodoStatus::Done;
        item.updated_at_unix = now_unix;
        item.completed_at_unix = Some(now_unix);
        item.proof_ref = proof_ref.clone();
        let done_item = item.clone();
        frontier.revision += 1;

        let frontier_bytes = serde_json::to_vec(&frontier).map_err(|e| e.to_string())?;
        let frontier_obj = BinaryObjectRecord::new(
            format!("frontier/rev-{:020}.json", frontier.revision),
            StoredObjectKind::FrontierState,
            frontier_bytes,
        )?
        .with_content_type("application/json");
        let frontier_oid = frontier_obj.content_sha256.clone();

        let released_lease = LeaseState {
            released: true,
            expires_at_unix: now_unix,
            ..lease
        };
        let lease_bytes = serde_json::to_vec(&released_lease).map_err(|e| e.to_string())?;
        let lease_obj = BinaryObjectRecord::new(
            format!(
                "leases/{todo_id}-gen{}-released-{now_unix}.json",
                released_lease.lease_generation
            ),
            StoredObjectKind::LeaseState,
            lease_bytes,
        )?
        .with_content_type("application/json");
        let lease_oid = lease_obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "todo.done",
            &json!({
                "todo_id": todo_id,
                "holder": holder,
                "lease_generation": lease_generation,
                "proof_ref": proof_ref,
                "frontier_revision": frontier.revision,
            }),
        )?;

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![frontier_obj, lease_obj],
            ref_ops: vec![
                fence(&lease_oid),
                StorageRefCasOp::Update {
                    ref_name: REF_FRONTIER_ACTIVE.to_owned(),
                    new_oid: frontier_oid,
                    expected_oid: prev_frontier_ref.as_ref().map(|r| r.target_oid.clone()),
                    expected_generation: prev_frontier_ref.as_ref().map(|r| r.generation),
                },
                StorageRefCasOp::Update {
                    ref_name: lease_ref_name,
                    new_oid: lease_oid,
                    expected_oid: Some(lease_ref.target_oid),
                    expected_generation: Some(lease_ref.generation),
                },
            ],
            ledger_appends: vec![audit],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod todo done {todo_id}"),
            ..Default::default()
        })?;

        Ok(done_item)
    }

    // ------------------------------------------------------------------------
    // 2. Exclusive Task Leases (Monotonic Generation Fencing)
    // ------------------------------------------------------------------------

    pub fn lease_claim(
        &self,
        task_id: &str,
        holder: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<LeaseState> {
        validate_safe_id("task_id", task_id)?;
        let fence = self.task_fence(task_id)?;
        validate_safe_id("holder", holder)?;
        if ttl_secs == 0 {
            return Err("lease ttl_secs must be > 0".into());
        }
        let ref_name = Self::lease_ref(task_id)?;
        let existing = self.load_json_by_ref::<LeaseState>(&ref_name)?;
        let (next_gen, expected_oid, expected_ref_gen) = match existing {
            None => (1u64, None, None),
            Some((prev, rs)) => {
                if !prev.released && prev.expires_at_unix > now_unix {
                    return Err(format!(
                        "DECAPOD_LEASE_HELD: task '{task_id}' is already leased by '{}' (gen {}, expires {})",
                        prev.holder, prev.lease_generation, prev.expires_at_unix
                    ));
                }
                (
                    prev.lease_generation + 1,
                    Some(rs.target_oid),
                    Some(rs.generation),
                )
            }
        };

        let lease = LeaseState {
            task_id: task_id.to_owned(),
            holder: holder.to_owned(),
            lease_generation: next_gen,
            acquired_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs),
            released: false,
        };
        let bytes = serde_json::to_vec(&lease).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!("leases/{task_id}-gen{next_gen}-claim-{now_unix}.json"),
            StoredObjectKind::LeaseState,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "lease.claim",
            &json!({
                "task_id": task_id,
                "holder": holder,
                "lease_generation": next_gen,
                "expires_at_unix": lease.expires_at_unix,
            }),
        )?;

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![
                fence(&oid),
                StorageRefCasOp::Update {
                    ref_name,
                    new_oid: oid,
                    expected_oid,
                    expected_generation: expected_ref_gen,
                },
            ],
            ledger_appends: vec![audit],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod lease claim {task_id} gen {next_gen}"),
            ..Default::default()
        })?;

        Ok(lease)
    }

    pub fn lease_renew(
        &self,
        task_id: &str,
        holder: &str,
        expected_generation: u64,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<LeaseState> {
        validate_safe_id("task_id", task_id)?;
        let fence = self.task_fence(task_id)?;
        validate_safe_id("holder", holder)?;
        if ttl_secs == 0 {
            return Err("lease ttl_secs must be > 0".into());
        }
        let ref_name = Self::lease_ref(task_id)?;
        let Some((prev, rs)) = self.load_json_by_ref::<LeaseState>(&ref_name)? else {
            return Err(format!(
                "DECAPOD_LEASE_NOT_FOUND: no lease exists for '{task_id}'"
            ));
        };
        if prev.released
            || prev.holder != holder
            || prev.lease_generation != expected_generation
            || prev.expires_at_unix <= now_unix
        {
            return Err(format!(
                "DECAPOD_LEASE_FENCE: cannot renew lease for '{task_id}' (holder={}, gen={}, released={}, expires={})",
                prev.holder, prev.lease_generation, prev.released, prev.expires_at_unix
            ));
        }

        let renewed = LeaseState {
            expires_at_unix: now_unix.saturating_add(ttl_secs),
            ..prev
        };
        let bytes = serde_json::to_vec(&renewed).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!(
                "leases/{task_id}-gen{}-renew-{}.json",
                renewed.lease_generation,
                rs.generation + 1
            ),
            StoredObjectKind::LeaseState,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![
                fence(&oid),
                StorageRefCasOp::Update {
                    ref_name,
                    new_oid: oid,
                    expected_oid: Some(rs.target_oid),
                    expected_generation: Some(rs.generation),
                },
            ],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod lease renew {task_id}"),
            ..Default::default()
        })?;

        Ok(renewed)
    }

    pub fn lease_release(
        &self,
        task_id: &str,
        holder: &str,
        expected_generation: u64,
        now_unix: u64,
    ) -> Result<LeaseState> {
        validate_safe_id("task_id", task_id)?;
        let fence = self.task_fence(task_id)?;
        let ref_name = Self::lease_ref(task_id)?;
        let Some((prev, rs)) = self.load_json_by_ref::<LeaseState>(&ref_name)? else {
            return Err(format!(
                "DECAPOD_LEASE_NOT_FOUND: no lease exists for '{task_id}'"
            ));
        };
        if prev.released || prev.holder != holder || prev.lease_generation != expected_generation {
            return Err(format!(
                "DECAPOD_LEASE_FENCE: cannot release lease for '{task_id}' (holder={}, gen={}, released={})",
                prev.holder, prev.lease_generation, prev.released
            ));
        }

        let released = LeaseState {
            released: true,
            expires_at_unix: now_unix,
            ..prev
        };
        let bytes = serde_json::to_vec(&released).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!(
                "leases/{task_id}-gen{}-released-{}.json",
                released.lease_generation,
                rs.generation + 1
            ),
            StoredObjectKind::LeaseState,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "lease.release",
            &json!({
                "task_id": task_id,
                "holder": holder,
                "lease_generation": expected_generation,
            }),
        )?;

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![
                fence(&oid),
                StorageRefCasOp::Update {
                    ref_name,
                    new_oid: oid,
                    expected_oid: Some(rs.target_oid),
                    expected_generation: Some(rs.generation),
                },
            ],
            ledger_appends: vec![audit],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod lease release {task_id}"),
            ..Default::default()
        })?;

        Ok(released)
    }

    /// Returns the active (non-released) lease for `task_id`, or `None` if absent/released.
    pub fn lease_get(&self, task_id: &str) -> Result<Option<LeaseState>> {
        let ref_name = Self::lease_ref(task_id)?;
        match self.load_json_by_ref::<LeaseState>(&ref_name)? {
            Some((ls, _)) if !ls.released => Ok(Some(ls)),
            _ => Ok(None),
        }
    }

    /// Returns the raw `LeaseState` including released history and monotonic generation.
    pub fn lease_inspect(&self, task_id: &str) -> Result<Option<LeaseState>> {
        let ref_name = Self::lease_ref(task_id)?;
        Ok(self
            .load_json_by_ref::<LeaseState>(&ref_name)?
            .map(|(ls, _)| ls))
    }

    // ------------------------------------------------------------------------
    // 3. Resource Locks (`refs/decapod/resources/<sha256>`)
    // ------------------------------------------------------------------------

    pub fn lock_acquire(
        &self,
        resource_key: &str,
        holder: &str,
        task_id: Option<String>,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<ResourceLock> {
        validate_safe_id("holder", holder)?;
        if ttl_secs == 0 {
            return Err("lock ttl_secs must be > 0".into());
        }
        let (ref_name, resource_sha256) = Self::resource_ref(resource_key)?;
        let existing = self.load_json_by_ref::<ResourceLock>(&ref_name)?;
        let (next_token, expected_oid, expected_ref_gen) = match existing {
            None => (1u64, None, None),
            Some((prev, rs)) => {
                if !prev.released && prev.expires_at_unix > now_unix {
                    return Err(format!(
                        "DECAPOD_RESOURCE_LOCKED: resource '{}' is locked by '{}' (token {}, expires {})",
                        resource_key, prev.holder, prev.fencing_token, prev.expires_at_unix
                    ));
                }
                (
                    prev.fencing_token + 1,
                    Some(rs.target_oid),
                    Some(rs.generation),
                )
            }
        };

        let lock = ResourceLock {
            resource_key: resource_key.trim().to_owned(),
            resource_sha256: resource_sha256.clone(),
            holder: holder.to_owned(),
            task_id,
            fencing_token: next_token,
            acquired_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs),
            released: false,
        };
        let bytes = serde_json::to_vec(&lock).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!("resources/{resource_sha256}-tok{next_token}-acq-{now_unix}.json"),
            StoredObjectKind::ResourceLock,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name,
                new_oid: oid,
                expected_oid,
                expected_generation: expected_ref_gen,
            }],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod lock acquire {resource_sha256}"),
            ..Default::default()
        })?;

        Ok(lock)
    }

    pub fn lock_release(
        &self,
        resource_key: &str,
        holder: &str,
        fencing_token: u64,
        now_unix: u64,
    ) -> Result<ResourceLock> {
        let (ref_name, resource_sha256) = Self::resource_ref(resource_key)?;
        let Some((prev, rs)) = self.load_json_by_ref::<ResourceLock>(&ref_name)? else {
            return Err(format!(
                "DECAPOD_LOCK_NOT_FOUND: no lock exists for '{resource_key}'"
            ));
        };
        if prev.released || prev.holder != holder || prev.fencing_token != fencing_token {
            return Err(format!(
                "DECAPOD_LOCK_FENCE: cannot release lock for '{resource_key}' (holder={}, token={}, released={})",
                prev.holder, prev.fencing_token, prev.released
            ));
        }

        let released = ResourceLock {
            released: true,
            expires_at_unix: now_unix,
            ..prev
        };
        let bytes = serde_json::to_vec(&released).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!(
                "resources/{resource_sha256}-tok{fencing_token}-rel-{}.json",
                rs.generation + 1
            ),
            StoredObjectKind::ResourceLock,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name,
                new_oid: oid,
                expected_oid: Some(rs.target_oid),
                expected_generation: Some(rs.generation),
            }],
            actor: holder.to_owned(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod lock release {resource_sha256}"),
            ..Default::default()
        })?;

        Ok(released)
    }

    /// Returns the active (non-released) lock for `resource_key`, or `None`.
    pub fn lock_inspect(&self, resource_key: &str) -> Result<Option<ResourceLock>> {
        let (ref_name, _) = Self::resource_ref(resource_key)?;
        match self.load_json_by_ref::<ResourceLock>(&ref_name)? {
            Some((lock, _)) if !lock.released => Ok(Some(lock)),
            _ => Ok(None),
        }
    }

    // ------------------------------------------------------------------------
    // 4. Dual-Plane Knowledge (`AdvisoryMemory` vs `ControlPlane`)
    // ------------------------------------------------------------------------

    pub fn knowledge_put(&self, mut req: KnowledgePutRequest) -> Result<NativeCaptureReceipt> {
        if req.payload.trim().is_empty() {
            return Err("knowledge payload must not be empty".into());
        }
        req.metadata.set(req.sensitivity);
        let (inline_payload, overflow_buf) = if let Some(explicit_overflow) = req.overflow_bytes {
            if req.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
                return Err(format!(
                    "knowledge inline payload exceeds {MAX_DATAGRAM_PAYLOAD_BYTES} bytes"
                ));
            }
            (req.payload, Some(explicit_overflow))
        } else if req.payload.len() > MAX_DATAGRAM_PAYLOAD_BYTES {
            let full_bytes = req.payload.as_bytes().to_vec();
            let preview = truncate_utf8_bytes(&req.payload, MAX_DATAGRAM_PAYLOAD_BYTES);
            (preview, Some(full_bytes))
        } else {
            (req.payload, None)
        };

        let record_id = req
            .record_id
            .unwrap_or_else(|| RecordId::generate(&req.writer_id));

        // Fail-closed anti-resurrection check: refuse overwriting an already-redacted record.
        if let Some(existing) = self.backend.get_v2_record(record_id)? {
            if existing.redacted {
                return Err(format!(
                    "DECAPOD_REDACTION_ANTI_RESURRECTION: record '{}' is permanently redacted",
                    record_id.to_hex()
                ));
            }
        }

        let bitemporal = req.bitemporal.or_else(|| {
            Some(GlacierBitemporal {
                valid_from_unix: Some(req.time_unix),
                valid_until_unix: None,
                recorded_at_unix: req.time_unix,
                status: GlacierBitemporalStatus::Active,
                superseded_by: None,
            })
        });

        let rec = GlacierV2Record {
            record_id,
            legacy_id: None,
            plane: req.plane,
            metadata_bits: req.metadata.bits(),
            metadata_present: req.metadata.presence(),
            time_unix: req.time_unix,
            source_id: req.source_id,
            labels: req.labels,
            payload: inline_payload,
            provenance: req.provenance,
            bitemporal,
            overflow_sha256: None,
            overflow_len: 0,
            redacted: false,
        };

        self.backend.put_v2_record(
            &req.writer_id,
            rec,
            overflow_buf.as_deref(),
            &req.hints,
            &self.actor,
        )
    }

    pub fn knowledge_query(&self, req: &KnowledgeQueryRequest) -> Result<Vec<GlacierV2Record>> {
        let word_refs: Vec<&str> = req.words.iter().map(String::as_str).collect();
        let gq = GlacierV2Query {
            required_plane: req.required_plane,
            max_sensitivity: req.max_sensitivity,
            metadata_filter: None,
            words: word_refs,
            required_label: req.required_label,
            include_withdrawn: req.include_withdrawn,
            include_redacted: req.include_redacted,
            as_of_unix: req.as_of_unix,
            limit: if req.limit == 0 { 64 } else { req.limit },
        };
        self.backend.query_v2_records(&gq, req.scope.as_deref())
    }

    pub fn knowledge_get(
        &self,
        id: RecordId,
        fetch_overflow: bool,
    ) -> Result<Option<KnowledgeRecordView>> {
        let Some(rec) = self.backend.get_v2_record(id)? else {
            return Ok(None);
        };
        let overflow_bytes = if fetch_overflow && !rec.redacted {
            match rec.overflow_sha256.as_deref() {
                Some(sha) => Some(self.backend.get_overflow_blob_verified(sha)?),
                None => None,
            }
        } else {
            None
        };
        Ok(Some(KnowledgeRecordView {
            record: rec,
            overflow_bytes,
        }))
    }

    /// Permanently redact a knowledge record with an anti-resurrection tombstone and audit entry.
    pub fn knowledge_redact(
        &self,
        writer_id: &str,
        id: RecordId,
        reason: &str,
        now_unix: u64,
    ) -> Result<NativeCaptureReceipt> {
        let existing = self.backend.get_v2_record(id)?.ok_or_else(|| {
            format!(
                "DECAPOD_KNOWLEDGE_NOT_FOUND: record '{}' not found",
                id.to_hex()
            )
        })?;

        let tombstone = GlacierV2Record {
            record_id: id,
            legacy_id: existing.legacy_id,
            plane: existing.plane,
            metadata_bits: existing.metadata_bits,
            metadata_present: existing.metadata_present,
            time_unix: now_unix,
            source_id: existing.source_id,
            labels: Vec::new(),
            payload: "[REDACTED]".to_owned(),
            provenance: format!("redacted:{}:{reason}", self.actor),
            bitemporal: Some(GlacierBitemporal {
                valid_from_unix: existing.bitemporal.as_ref().and_then(|b| b.valid_from_unix),
                valid_until_unix: Some(now_unix),
                recorded_at_unix: now_unix,
                status: GlacierBitemporalStatus::Withdrawn,
                superseded_by: None,
            }),
            overflow_sha256: None,
            overflow_len: 0,
            redacted: true,
        };

        let receipt = self.backend.put_v2_record(
            writer_id,
            tombstone,
            None,
            &RecordIndexHints::default(),
            &self.actor,
        )?;

        let _ = self.audit_append(
            "knowledge.redact",
            &json!({
                "record_id": id.to_hex(),
                "reason": reason,
                "writer_id": writer_id,
            }),
            Some(&format!("redact:{}:{now_unix}", id.to_hex())),
        )?;

        Ok(receipt)
    }

    // ------------------------------------------------------------------------
    // 5. Hash-Chained Governance Audit Ledger
    // ------------------------------------------------------------------------

    pub fn audit_append(
        &self,
        event_kind: &str,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<LedgerEntry> {
        let mut req = LedgerAppendRequest::from_json(GOVERNANCE_AUDIT_LEDGER, event_kind, payload)?;
        if let Some(k) = idempotency_key {
            req = req.with_idempotency_key(k);
        }
        self.backend.append_ledger(req, &self.actor)
    }

    pub fn audit_stream(
        &self,
        after_seq: u64,
        limit: usize,
        expected_anchor_sha256: Option<String>,
    ) -> Result<LedgerPage> {
        self.backend.stream_ledger(LedgerReadQuery {
            ledger_name: GOVERNANCE_AUDIT_LEDGER.to_owned(),
            after_seq,
            entry_kind: None,
            limit,
            expected_anchor_sha256,
        })
    }

    // ------------------------------------------------------------------------
    // 6. Policy Grants & Disjoint Agent Presence
    // ------------------------------------------------------------------------

    pub fn policy_put_cas(
        &self,
        mut doc: PolicyGrantDoc,
        expected_generation: Option<u64>,
    ) -> Result<RefState> {
        let prev = self.backend.get_ref(REF_POLICY_GRANTS)?;
        match (expected_generation, &prev) {
            (None, Some(rs)) => {
                return Err(format!(
                    "MEMORIA_CAS_CONFLICT: policy grants already exist at generation {}",
                    rs.generation
                ));
            }
            (Some(exp), None) => {
                return Err(format!(
                    "MEMORIA_CAS_CONFLICT: policy grants expected generation {exp}, found absent"
                ));
            }
            (Some(exp), Some(rs)) if rs.generation != exp => {
                return Err(format!(
                    "MEMORIA_CAS_CONFLICT: policy grants expected generation {exp}, found {}",
                    rs.generation
                ));
            }
            _ => {}
        }

        doc.schema_version = POLICY_GRANTS_SCHEMA_VERSION.to_owned();
        doc.revision = prev.as_ref().map(|r| r.generation + 1).unwrap_or(1);
        doc.updated_by = self.actor.clone();

        let bytes = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!("policy/grants-rev-{:020}.json", doc.revision),
            StoredObjectKind::PolicyGrants,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let audit = LedgerAppendRequest::from_json(
            GOVERNANCE_AUDIT_LEDGER,
            "policy.grants.update",
            &json!({
                "revision": doc.revision,
                "grant_keys": doc.grants.keys().collect::<Vec<_>>(),
            }),
        )?;

        let commit = self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name: REF_POLICY_GRANTS.to_owned(),
                new_oid: oid,
                expected_oid: prev.as_ref().map(|r| r.target_oid.clone()),
                expected_generation: prev.as_ref().map(|r| r.generation),
            }],
            ledger_appends: vec![audit],
            actor: self.actor.clone(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod policy grants rev {}", doc.revision),
            ..Default::default()
        })?;

        commit
            .refs
            .into_iter()
            .find(|r| r.ref_name == REF_POLICY_GRANTS)
            .ok_or_else(|| "policy grants ref missing from commit receipt".to_string())
    }

    pub fn policy_get(&self) -> Result<Option<(PolicyGrantDoc, RefState)>> {
        self.load_json_by_ref::<PolicyGrantDoc>(REF_POLICY_GRANTS)
    }

    pub fn presence_heartbeat(&self, presence: AgentPresence) -> Result<RefState> {
        let ref_name = Self::presence_ref(&presence.agent_id)?;
        let prev = self.backend.get_ref(&ref_name)?;
        let next_gen = prev.as_ref().map(|r| r.generation + 1).unwrap_or(1);
        let bytes = serde_json::to_vec(&presence).map_err(|e| e.to_string())?;
        let obj = BinaryObjectRecord::new(
            format!("presence/{}-gen{next_gen}.json", presence.agent_id),
            StoredObjectKind::Presence,
            bytes,
        )?
        .with_content_type("application/json");
        let oid = obj.content_sha256.clone();

        let commit = self.backend.commit_atomic(&AtomicCommitRequest {
            objects: vec![obj],
            ref_ops: vec![StorageRefCasOp::Update {
                ref_name: ref_name.clone(),
                new_oid: oid,
                expected_oid: prev.as_ref().map(|r| r.target_oid.clone()),
                expected_generation: prev.as_ref().map(|r| r.generation),
            }],
            actor: presence.agent_id.clone(),
            repository_scope: self.repository_scope.clone(),
            message: format!("decapod presence heartbeat {}", presence.agent_id),
            ..Default::default()
        })?;

        commit
            .refs
            .into_iter()
            .find(|r| r.ref_name == ref_name)
            .ok_or_else(|| "presence ref missing from commit receipt".to_string())
    }

    pub fn presence_list(&self) -> Result<Vec<AgentPresence>> {
        let refs = self.backend.list_refs(REF_PRESENCE_PREFIX)?;
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let shas: Vec<String> = refs.iter().map(|r| r.target_oid.clone()).collect();
        let resp = self.backend.read_batch(&ReadLookupRequest {
            object_sha256s: shas,
            ..Default::default()
        })?;
        let mut by_sha: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
        for obj in resp.objects {
            obj.verify()?;
            by_sha.insert(obj.content_sha256.clone(), obj);
        }
        let mut out = Vec::new();
        for rs in refs {
            if let Some(obj) = by_sha.get(&rs.target_oid) {
                let p: AgentPresence = serde_json::from_slice(&obj.bytes)
                    .map_err(|e| format!("corrupt presence '{}': {e}", rs.ref_name))?;
                out.push(p);
            }
        }
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // 7. Point-in-Time Snapshot Archives (`memoria_archives`)
    // ------------------------------------------------------------------------

    pub fn seal_state_archive(&self, archive_id: &str, now_unix: u64) -> Result<ArchiveRecord> {
        let (frontier, _) = self.load_frontier()?;
        let policy = self.policy_get()?.map(|(doc, _)| doc);
        let presence = self.presence_list()?;

        let lease_refs = self.backend.list_refs(REF_LEASES_PREFIX)?;
        let lock_refs = self.backend.list_refs(REF_RESOURCES_PREFIX)?;
        let mut shas: Vec<String> = Vec::with_capacity(lease_refs.len() + lock_refs.len());
        for r in lease_refs.iter().chain(lock_refs.iter()) {
            shas.push(r.target_oid.clone());
        }
        let mut leases = Vec::new();
        let mut locks = Vec::new();
        if !shas.is_empty() {
            let resp = self.backend.read_batch(&ReadLookupRequest {
                object_sha256s: shas,
                ..Default::default()
            })?;
            let mut by_sha: BTreeMap<String, BinaryObjectRecord> = BTreeMap::new();
            for obj in resp.objects {
                obj.verify()?;
                by_sha.insert(obj.content_sha256.clone(), obj);
            }
            for r in &lease_refs {
                if let Some(obj) = by_sha.get(&r.target_oid) {
                    if let Ok(ls) = serde_json::from_slice::<LeaseState>(&obj.bytes) {
                        leases.push(ls);
                    }
                }
            }
            for r in &lock_refs {
                if let Some(obj) = by_sha.get(&r.target_oid) {
                    if let Ok(lk) = serde_json::from_slice::<ResourceLock>(&obj.bytes) {
                        locks.push(lk);
                    }
                }
            }
        }

        let audit_page = self.audit_stream(0, 1, None)?;
        let snapshot = json!({
            "schema_version": STATE_ARCHIVE_SCHEMA_VERSION,
            "archive_id": archive_id,
            "sealed_at_unix": now_unix,
            "sealed_by": self.actor,
            "frontier": frontier,
            "leases": leases,
            "locks": locks,
            "policy_grants": policy,
            "presence": presence,
            "audit_head": {
                "ledger_name": GOVERNANCE_AUDIT_LEDGER,
                "head_seq": audit_page.head_seq,
                "head_sha256": audit_page.head_sha256,
            }
        });
        let payload = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
        let record_count = frontier.todos.len() as u64;

        let archive = self.backend.seal_chunked_archive(
            archive_id,
            ArchiveFormat::SnapshotV1,
            &payload,
            record_count,
            None,
            None,
            json!({
                "schema_version": STATE_ARCHIVE_SCHEMA_VERSION,
                "audit_head_seq": audit_page.head_seq,
                "audit_head_sha256": audit_page.head_sha256,
            }),
            &self.actor,
        )?;

        let _ = self.audit_append(
            "archive.seal",
            &json!({
                "archive_id": archive.archive_id,
                "archive_sha256": archive.archive_sha256,
                "total_bytes": archive.total_bytes,
                "chunk_count": archive.chunk_keys.len(),
            }),
            Some(&format!("seal:{archive_id}:{}", archive.archive_sha256)),
        )?;

        Ok(archive)
    }

    pub fn list_state_archives(&self, query: ArchiveListQuery) -> Result<ArchiveListPage> {
        self.backend.list_archives(query)
    }

    pub fn read_state_archive(&self, archive_id: &str) -> Result<(ArchiveRecord, Value)> {
        let (rec, bytes) = self.backend.read_reassembled_archive(archive_id)?;
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("corrupt state archive JSON '{archive_id}': {e}"))?;
        Ok((rec, val))
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn validate_safe_id(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 128 || value == "." || value == ".." {
        return Err(format!("invalid {label} '{value}'"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {label} characters in '{value}'"));
    }
    Ok(())
}

fn verify_frontier_acyclic(frontier: &FrontierState) -> Result<()> {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for id in frontier.todos.keys() {
        if color.get(id.as_str()).copied().unwrap_or(0) == 0 {
            dfs_cycle(id.as_str(), frontier, &mut color)?;
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node: &'a str,
    frontier: &'a FrontierState,
    color: &mut BTreeMap<&'a str, u8>,
) -> Result<()> {
    color.insert(node, 1);
    if let Some(item) = frontier.todos.get(node) {
        let mut seen = BTreeSet::new();
        for dep in &item.depends_on {
            if !seen.insert(dep.as_str()) {
                continue;
            }
            match color.get(dep.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(format!(
                        "DECAPOD_DAG_CYCLE: cycle detected involving '{node}' -> '{dep}'"
                    ));
                }
                0 => dfs_cycle(dep.as_str(), frontier, color)?,
                _ => {}
            }
        }
    }
    color.insert(node, 2);
    Ok(())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
