//! High-level, agent-run Memoria operations (#128, #142, #144).
//!
//! Moves deterministic setup, capture chunking, idempotent retry, recall,
//! revision, provenance inspection, and isolated recovery into the Rust
//! subsystem with consistent machine-readable envelopes.

use crate::{
    archive::{build_index, DEFAULT_PARTITION_WINDOW_SECS},
    codec::sha256_hex,
    config::{is_public_memoria_url, ConfigOverrides},
    ingest::validate_safe_url,
    retrieval::{
        evidence_query_filtered, rank_search, RankRequest, SemanticMode, DEFAULT_STALE_AFTER_SECS,
    },
    store::{capture, git, recover, revision, status, Capture, Context, Edge, Input, Snapshot},
    sync::sync_with_policy,
    VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub const PRIVATE_TEMPLATE_URL: &str =
    "https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me";

type Result<T> = std::result::Result<T, String>;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn tool_available(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn git_in(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("git {:?} failed", args)
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn version_info() -> Value {
    json!({
        "name": "memoria",
        "crate_name": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": VERSION,
        "storage_formats": ["v2_flat", "memoria.scale.v1"],
        "decapod_required_for_core": false,
        "global_flags": ["--store <PATH>", "--repo <PATH>", "--version", "--help"],
        "env_store_var": "MEMORIA_STORE"
    })
}

pub fn help_info() -> Value {
    json!({
        "name": "memoria",
        "crate_name": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "usage": "memoria [--store <PATH>] <command> [args...]",
        "quickstart_commands": [
            "memoria --version",
            "memoria init [PATH]",
            "memoria setup [--provision-private [--name REPO]]",
            "memoria remember   (stdin JSON: {text, source?, url?, title?, labels?, sync?})",
            "memoria recall <QUERY>",
            "memoria revise     (stdin JSON: {target_id?|query?, new_text, reason?, sync?})",
            "memoria provenance <ID_OR_QUERY> [REV]",
            "memoria sync",
            "memoria recover-store [REV]",
            "memoria verify-append <BASE> <CANDIDATE>",
            "memoria publish-preview / publish-apply / publish-withdraw",
            "memoria follow-add / follow-list / follow-remove / follow-refresh / follow-recall / follow-import",
            "memoria discover"
        ],
        "note": "Run `memoria discover` for the complete machine-readable capability manifest."
    })
}

/// Initialize or validate a local-only Memoria Git directory without clobbering existing files.
pub fn init_store(target_path: Option<&str>) -> Result<Value> {
    let dir: PathBuf = match target_path {
        Some(p) => PathBuf::from(p),
        None => std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?,
    };
    let existed = dir.exists();
    if !existed {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create store directory {}: {e}", dir.display()))?;
    }

    let is_git = git_in(&dir, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s == "true")
        .unwrap_or(false);
    let mut created_repo = false;
    if !is_git {
        // Prefer `main` as initial branch; fall back gracefully on older git.
        if git_in(&dir, &["init", "-b", "main"]).is_err() {
            git_in(&dir, &["init"])?;
        }
        created_repo = true;
    }

    // Ensure local git identity exists for commits inside this store if global identity is unset.
    if git_in(&dir, &["config", "user.name"]).is_err() {
        let _ = git_in(&dir, &["config", "user.name", "Memoria"]);
    }
    if git_in(&dir, &["config", "user.email"]).is_err() {
        let _ = git_in(&dir, &["config", "user.email", "memoria@local"]);
    }

    // Ensure HEAD exists with an initial empty commit so capture/recall work immediately.
    let mut created_initial_commit = false;
    if git_in(&dir, &["rev-parse", "--verify", "HEAD"]).is_err() {
        git_in(
            &dir,
            &[
                "commit",
                "--allow-empty",
                "-m",
                "chore(memoria): initialize local knowledge store",
            ],
        )?;
        created_initial_commit = true;
    }

    let head = git_in(&dir, &["rev-parse", "HEAD"])?;
    let remote_url = git_in(&dir, &["remote", "get-url", "origin"]).ok();
    let privacy = match remote_url.as_deref() {
        None => "local_only",
        Some(url) if is_public_memoria_url(url) => "public_template_blocked",
        Some(_) => "remote_configured",
    };

    let canonical = std::fs::canonicalize(&dir).unwrap_or(dir);
    Ok(json!({
        "status": "ok",
        "store": canonical.display().to_string(),
        "store_kind": if remote_url.is_some() { "git_remote" } else { "local_only" },
        "directory_existed": existed,
        "created_git_repo": created_repo,
        "created_initial_commit": created_initial_commit,
        "preserved_existing_files": true,
        "head": head,
        "privacy": privacy,
        "durability_state": "local",
        "retry_safe": true,
        "missing_capability": Value::Null,
        "human_decision_required": false,
        "next_action": "Run `memoria remember` to save your first note."
    }))
}

/// Inspect current/specified store, verify privacy and capabilities, and optionally
/// provision a private GitHub template repository when explicitly requested.
pub fn setup_store(
    provision_private: bool,
    repo_name: Option<&str>,
    owner: Option<&str>,
) -> Result<Value> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    let has_git = tool_available("git", &["--version"]);
    let has_gh = tool_available("gh", &["--version"]);
    let gh_authed = has_gh && tool_available("gh", &["auth", "status"]);
    let has_decapod = tool_available("decapod", &["--help"]);
    let capabilities = json!({
        "git": has_git,
        "gh_cli": has_gh,
        "gh_authenticated": gh_authed,
        "decapod": has_decapod,
        "standalone_core_ready": has_git
    });

    if provision_private {
        if !gh_authed {
            return Ok(json!({
                "status": "blocked",
                "store": cwd.display().to_string(),
                "privacy": "unprovisioned",
                "authorized_scope": "none",
                "capabilities": capabilities,
                "retry_safe": true,
                "missing_capability": "gh_auth",
                "human_decision_required": true,
                "private_template_url": PRIVATE_TEMPLATE_URL,
                "next_action": "Authenticate `gh auth login`, open the private template link, or run `memoria init <path>` for local-only use."
            }));
        }
        let target_name = repo_name.unwrap_or("memoria");
        let full_target = match owner {
            Some(o) if !o.trim().is_empty() => format!("{}/{target_name}", o.trim()),
            _ => target_name.to_string(),
        };
        let out = Command::new("gh")
            .args([
                "repo",
                "create",
                &full_target,
                "--template",
                "DecapodLabs/memoria",
                "--private",
                "--clone",
            ])
            .output()
            .map_err(|e| format!("failed to run gh repo create: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Ok(json!({
                "status": "blocked",
                "store": cwd.display().to_string(),
                "privacy": "unprovisioned",
                "capabilities": capabilities,
                "retry_safe": true,
                "missing_capability": "repo_create_permission",
                "detail": stderr,
                "human_decision_required": true,
                "private_template_url": PRIVATE_TEMPLATE_URL,
                "next_action": "Resolve repository name/permission conflict or create via private_template_url."
            }));
        }
        let cloned = cwd.join(target_name);
        return Ok(json!({
            "status": "ok",
            "provisioned": true,
            "store": cloned.display().to_string(),
            "store_kind": "private_github_template",
            "privacy": "private",
            "authorized_scope": "private_owner",
            "capabilities": capabilities,
            "durability_state": "durable",
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": format!("Run `memoria --store {} remember` to save your first note.", cloned.display())
        }));
    }

    let is_git = git_in(&cwd, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s == "true")
        .unwrap_or(false);
    if !is_git {
        return Ok(json!({
            "status": "needs_setup",
            "store": Value::Null,
            "store_kind": "none",
            "privacy": "none",
            "authorized_scope": "none",
            "capabilities": capabilities,
            "retry_safe": true,
            "missing_capability": "initialized_store",
            "human_decision_required": false,
            "private_template_url": PRIVATE_TEMPLATE_URL,
            "local_init_command": "memoria init ./memoria",
            "next_action": if gh_authed {
                "Run `memoria setup --provision-private` to create a private GitHub Memoria repo, or `memoria init ./memoria` for a local-only store."
            } else {
                "Run `memoria init ./memoria` for a local-only store, or create a private repo at private_template_url."
            }
        }));
    }

    let root = git_in(&cwd, &["rev-parse", "--show-toplevel"])
        .unwrap_or_else(|_| cwd.display().to_string());
    let head = git_in(&cwd, &["rev-parse", "HEAD"]).ok();
    let remote_url = git_in(&cwd, &["remote", "get-url", "origin"]).ok();
    let (store_kind, privacy, human_decision_required, next_action) = match remote_url.as_deref() {
        None => (
            "local_only",
            "local_only",
            false,
            "Store is ready for offline local use. Run `memoria remember` or `memoria recall`.",
        ),
        Some(url) if is_public_memoria_url(url) => (
            "public_upstream_blocked",
            "public_blocked",
            true,
            "Refusing to write personal notes to public DecapodLabs/memoria. Create a private template repo or remove `origin` for local-only use.",
        ),
        Some(_) => {
            let gh_private = if gh_authed {
                Command::new("gh")
                    .args(["repo", "view", "--json", "isPrivate", "--jq", ".isPrivate"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            };
            match gh_private.as_deref() {
                Some("true") => (
                    "private_git_remote",
                    "private",
                    false,
                    "Private Git-backed Memoria store is verified and ready.",
                ),
                Some("false") => (
                    "public_git_remote_blocked",
                    "public_blocked",
                    true,
                    "Remote repository is public. Switch to a private repository before storing personal notes.",
                ),
                _ => (
                    "git_remote",
                    "privacy_unverified",
                    false,
                    "Local capture and recall are ready; authenticate `gh` or confirm remote privacy before syncing to a hosted remote.",
                ),
            }
        }
    };

    let note_count = head
        .as_deref()
        .and_then(|h| status(h).ok())
        .and_then(|v| v.get("nodes").and_then(Value::as_u64))
        .unwrap_or(0);
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(
        store_binding().ok().flatten(),
    );
    let authorized_scope = if privacy == "public_blocked" {
        "denied_public"
    } else {
        match (
            binding_ctx.configured_store_kind,
            binding_ctx.configured_role,
        ) {
            (_, Some(crate::shared_domain::ParticipantRole::ReadOnly)) => "read_only_participant",
            (
                Some(crate::shared_domain::StoreKind::Shared),
                Some(crate::shared_domain::ParticipantRole::Owner),
            ) => "shared_store_owner",
            (Some(crate::shared_domain::StoreKind::Shared), _) => "shared_writer",
            (_, Some(crate::shared_domain::ParticipantRole::Writer)) => "writer",
            _ => "store_owner",
        }
    };
    let principal_roles = crate::shared_domain::principal_roles_observation(
        if matches!(authorized_scope, "store_owner" | "shared_store_owner") {
            "local_configured_store_owner"
        } else {
            "external_store_owner"
        },
        if remote_url.is_some() {
            "git_remote_transport_principal"
        } else {
            "local_only_no_remote_principal"
        },
        None,
        "local_checkout_reader",
        None,
        remote_url.is_none(),
    );

    Ok(json!({
        "status": if privacy == "public_blocked" { "blocked" } else { "ok" },
        "store": root,
        "store_kind": store_kind,
        "bound_store_kind": binding_ctx.configured_store_kind.map(|k| k.as_str()),
        "audience": binding_ctx.configured_audience,
        "participant_role": binding_ctx.configured_role.map(|r| r.as_str()),
        "privacy": privacy,
        "authorized_scope": authorized_scope,
        "principal_roles": principal_roles,
        "store_boundaries": crate::shared_domain::store_boundaries_json(),
        "non_transferable_authority": true,
        "head": head,
        "nodes": note_count,
        "capabilities": capabilities,
        "retry_safe": true,
        "missing_capability": if privacy == "public_blocked" { json!("private_destination") } else { Value::Null },
        "human_decision_required": human_decision_required,
        "private_template_url": PRIVATE_TEMPLATE_URL,
        "next_action": next_action
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RememberRequest {
    pub text: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub time: Option<u64>,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub importance: Option<u8>,
    #[serde(default)]
    pub confidence: Option<u8>,
    #[serde(default)]
    pub durability: Option<u8>,
    #[serde(default)]
    pub sensitivity: Option<u8>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub supersedes: Option<u32>,
    #[serde(default)]
    pub links: Vec<Edge>,
    #[serde(default)]
    pub preview: bool,
    pub approval: Option<String>,
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub no_pr: bool,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
    #[serde(default)]
    pub supersedes_reason: Option<String>,
    #[serde(default)]
    pub asserted_by: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
}

/// Shared UTF-8 chunker re-exported from `memoria-core::store`.
pub use crate::store::chunk_utf8;

fn load_existing_ids_and_dicts(
    snap: &Snapshot,
) -> (
    u32,
    BTreeMap<String, u32>,
    BTreeMap<String, u32>,
    BTreeMap<String, u32>,
    u32,
    u32,
    u32,
) {
    let mut next_node_id = 1u32;
    let mut label_by_name = BTreeMap::new();
    let mut source_by_name = BTreeMap::new();
    let mut time_by_name = BTreeMap::new();
    let mut next_label_id = 1u32;
    let mut next_source_id = 1u32;
    let mut next_time_id = 1u32;

    {
        if let Some((&max_id, _)) = snap.graph.nodes.iter().next_back() {
            next_node_id = max_id.saturating_add(1);
        }
        for (&id, name) in &snap.graph.labels {
            label_by_name.insert(name.to_lowercase(), id);
            next_label_id = next_label_id.max(id.saturating_add(1));
        }
        for (&id, name) in &snap.graph.sources {
            source_by_name.insert(name.clone(), id);
            next_source_id = next_source_id.max(id.saturating_add(1));
        }
        for (&id, name) in &snap.graph.times {
            time_by_name.insert(name.clone(), id);
            next_time_id = next_time_id.max(id.saturating_add(1));
        }
    }
    (
        next_node_id,
        label_by_name,
        source_by_name,
        time_by_name,
        next_label_id,
        next_source_id,
        next_time_id,
    )
}

// A logical note is a root and its ordered derived chunks. Match dictionary
// values, since reconciliation can allocate different numeric identities.
fn matching_note(
    snap: &Snapshot,
    chunks: &[String],
    source: &str,
    provenance: &str,
    labels: &BTreeSet<String>,
    metadata: &BTreeMap<String, u8>,
    links: &[Edge],
) -> Option<Vec<u32>> {
    let mut children = BTreeMap::<u32, Vec<u32>>::new();
    for (&id, ctx) in &snap.graph.nodes {
        for edge in &ctx.edges {
            if edge.kind == "derived_from" {
                children.entry(edge.target).or_default().push(id);
            }
        }
    }
    for (&root, ctx) in &snap.graph.nodes {
        if snap.records[&root].payload != chunks[0] || ctx.edges != links {
            continue;
        }
        let ids: Vec<_> = std::iter::once(root)
            .chain(children.get(&root).into_iter().flatten().copied())
            .collect();
        if ids.len() == chunks.len()
            && ids.iter().zip(chunks).all(|(id, chunk)| {
                let record = &snap.records[id];
                let context = &snap.graph.nodes[id];
                record.payload == *chunk
                    && context.provenance == provenance
                    && record.time == snap.records[&root].time
                    && (*id == root || context.edges.len() == 1)
                    && snap.graph.sources.get(&record.source).map(String::as_str) == Some(source)
                    && context
                        .labels
                        .iter()
                        .map(|l| snap.graph.labels[l].trim().to_lowercase())
                        .collect::<BTreeSet<_>>()
                        == *labels
                    && crate::Field::ALL.iter().all(|f| {
                        record.metadata.get(*f).map(|v| v.logical())
                            == metadata.get(f.name()).copied()
                    })
            })
        {
            return Some(ids);
        }
    }
    None
}

/// High-level, idempotent, agent-run capture with automatic 240-byte chunking,
/// URL safety validation, optional sync, and explicit durability state.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedRecord {
    store: String,
    revision: String,
    node_id: u32,
    record_sha256: String,
}

fn unchanged_target(base: &str, current: &Snapshot, pin: &str, id: u32) -> Result<String> {
    if pin.len() != base.len()
        || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        || git(&["merge-base", "--is-ancestor", pin, base], &[]).is_err()
    {
        return Err("unrelated target revision".into());
    }
    let digest = crate::retrieval::record_digest(current, id)?;
    if (pin != base && crate::retrieval::record_digest(&Snapshot::load(pin)?, id)? != digest)
        || current.graph.nodes.values().any(|n| {
            n.edges.iter().any(|e| {
                e.target == id
                    && (crate::edges::EdgeKind::classify(&e.kind).is_supersession()
                        || e.kind == "withdraws")
            })
        })
    {
        return Err("target changed".into());
    }
    Ok(digest)
}

fn scope(labels: &BTreeSet<String>) -> BTreeSet<&str> {
    labels
        .iter()
        .map(String::as_str)
        .filter(|l| {
            ["project:", "role:", "to:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .collect()
}

pub fn remember(req: RememberRequest) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("remember")? {
        return remember_via_backend(cloud.as_ref(), &req);
    }
    remember_attempt(&req, 2)
}

fn remember_attempt(req: &RememberRequest, retries: usize) -> Result<Value> {
    let body_text = req.text.trim();
    if body_text.is_empty() {
        return Err("cannot remember empty text; provide readable content or abstain".into());
    }
    if let Some(url) = req.url.as_deref() {
        validate_safe_url(url)?;
    }

    // Refuse writes if remote is public DecapodLabs/memoria.
    if let Ok(remote_bytes) = git(&["remote", "get-url", "origin"], &[]) {
        let remote_url = String::from_utf8_lossy(&remote_bytes).trim().to_string();
        if is_public_memoria_url(&remote_url) {
            return Err(
                "refusing to write personal notes in a clone pointing at public DecapodLabs/memoria"
                    .into(),
            );
        }
    }

    // Fail closed on destination, expected_store_id, audience, store_kind, or read_only role
    // BEFORE any Git mutation (#194).
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(store_binding()?);
    let destination_binding = crate::shared_domain::validate_destination_binding(
        &binding_ctx,
        req.destination.as_ref(),
        req.store_kind,
        req.expected_store_id.as_deref(),
        req.audience.as_deref(),
    )?;

    let base = revision("HEAD")?;
    let combined = match req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(title) if !body_text.starts_with(title) => format!("{title}: {body_text}"),
        _ => body_text.to_string(),
    };
    let chunks = chunk_utf8(&combined, 232);
    if chunks.is_empty() {
        return Err("no readable content to save".into());
    }

    let ts = req.time.unwrap_or_else(now_unix);
    let source_label = match (req.source.as_deref(), req.url.as_deref()) {
        (Some(s), Some(u)) if !s.contains(u) => format!("{s} ({u})"),
        (Some(s), _) => s.to_string(),
        (None, Some(u)) => u.to_string(),
        (None, None) => "user-conversation".to_string(),
    };
    let provenance_str = req
        .url
        .clone()
        .or_else(|| req.source.clone())
        .unwrap_or_else(|| "direct-capture".to_string());

    let base_snapshot = Snapshot::load(&base)?;
    let (
        mut next_node_id,
        mut label_by_name,
        source_by_name,
        time_by_name,
        mut next_label_id,
        next_source_id,
        next_time_id,
    ) = load_existing_ids_and_dicts(&base_snapshot);

    let mut new_sources = BTreeMap::new();
    let source_id = if let Some(&id) = source_by_name.get(&source_label) {
        id
    } else {
        new_sources.insert(next_source_id, source_label.clone());
        next_source_id
    };

    let time_label = ts.to_string();
    let mut new_times = BTreeMap::new();
    let time_id = if let Some(&id) = time_by_name.get(&time_label) {
        id
    } else {
        new_times.insert(next_time_id, time_label);
        next_time_id
    };

    let mut new_labels = BTreeMap::new();
    let mut label_ids = BTreeSet::new();
    let requested_labels = if req.labels.is_empty() {
        vec!["note".to_string()]
    } else {
        req.labels.clone()
    };
    for raw_label in &requested_labels {
        let clean = raw_label.trim().to_string();
        if clean.is_empty() {
            continue;
        }
        let key = clean.to_lowercase();
        let lid = if let Some(&id) = label_by_name.get(&key) {
            id
        } else {
            let id = next_label_id;
            next_label_id += 1;
            label_by_name.insert(key, id);
            new_labels.insert(id, clean);
            id
        };
        label_ids.insert(lid);
    }

    // Runtime-enforced mandatory 14-dimension classification contract (#186):
    // reject legacy partial fields, silent defaults, clamping, and omitted dimensions.
    if req.importance.is_some()
        || req.confidence.is_some()
        || req.durability.is_some()
        || req.sensitivity.is_some()
    {
        return Err(
            "CLASSIFICATION_LEGACY_FIELDS_REJECTED: partial importance/confidence/durability/sensitivity fields are rejected; submit a complete 14-field 'classification' form (see `memoria schema`)"
                .into(),
        );
    }
    let classification_raw = req.classification.as_ref().ok_or_else(|| {
        "CLASSIFICATION_OMITTED_FIELDS: complete 14-field 'classification' form is mandatory for `remember` (see `memoria schema` or `memoria discover`)"
            .to_string()
    })?;
    let validated_classification = crate::schema::validate_classification_value(classification_raw)
        .map_err(|e| format!("{}: {}", e.code(), e))?;
    let classification_form = validated_classification.to_form_json();
    let metadata: BTreeMap<String, u8> = crate::Field::ALL
        .into_iter()
        .filter_map(|f| {
            validated_classification
                .metadata
                .get(f)
                .map(|v| (f.name().to_owned(), v.logical()))
        })
        .collect();

    let labels: BTreeSet<_> = requested_labels
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(expected) = &req.expected {
        if req.supersedes != Some(expected.node_id)
            || store_binding()?.as_ref() != Some(&expected.store)
            || unchanged_target(&base, &base_snapshot, &expected.revision, expected.node_id)
                .as_ref()
                .ok()
                != Some(&expected.record_sha256)
        {
            return Ok(
                json!({"status":"conflict","reason":"store_or_target_changed","retry_safe":false}),
            );
        }
    }
    if (req.expected.is_some() || req.preview || req.approval.is_some() || !req.links.is_empty())
        && (crate::retrieval::inspect_untrusted_text(
            &combined,
            None,
            Some(&source_label),
            Some(&provenance_str),
        )["quarantined"]
            == true
            || [&combined, &source_label, &provenance_str]
                .into_iter()
                .chain(requested_labels.iter())
                .any(|value| crate::share_intake::redact_sensitive_text(value).1)
            || req
                .links
                .iter()
                .flat_map(|edge| {
                    [&edge.reason, &edge.asserted_by, &edge.evidence_ref]
                        .into_iter()
                        .flatten()
                })
                .any(|value| crate::share_intake::redact_sensitive_text(value).1))
    {
        return Err("unsafe shared or edited content".into());
    }
    let mut links = req.links.clone();
    if links.len() > 32 {
        return Err("too many linked records".into());
    }
    for edge in &links {
        if crate::edges::EdgeKind::classify(&edge.kind) == crate::edges::EdgeKind::DerivedFrom {
            return Err("reserved chunk relationship".into());
        }
        let pin = edge
            .source_revision
            .as_deref()
            .ok_or("link requires source_revision")?;
        unchanged_target(&base, &base_snapshot, pin, edge.target)?;
        let target = base_snapshot.graph.nodes[&edge.target]
            .labels
            .iter()
            .map(|id| base_snapshot.graph.labels[id].trim().to_lowercase())
            .collect();
        if scope(&target) != scope(&labels)
            || target.contains("preference") != labels.contains("preference")
        {
            return Err("link scope mismatch".into());
        }
    }
    if let Some(target) = req.supersedes {
        if req.expected.is_some() {
            let old = base_snapshot.graph.nodes[&target]
                .labels
                .iter()
                .map(|id| base_snapshot.graph.labels[id].trim().to_lowercase())
                .collect();
            if scope(&old) != scope(&labels)
                || labels.contains("preference") != old.contains("preference")
            {
                return Ok(
                    json!({"status":"conflict","reason":"edit_scope_changed","retry_safe":false}),
                );
            }
        }
        links.push(Edge {
            kind: "supersedes".into(),
            target,
            reason: req.supersedes_reason.clone(),
            asserted_by: req.asserted_by.clone().or_else(|| Some(source_label.clone())),
            evidence_ref: None,
            source_revision: req
                .expected
                .as_ref()
                .map(|v| v.revision.clone())
                .or_else(|| req.source_revision.clone())
                .or_else(|| Some(base.clone())),
        });
    }
    if req.preview || req.approval.is_some() {
        let destination = store_binding()?.ok_or("configure a store identity before sharing")?;
        let projection = json!({"store":destination,"attachments":[],"base":base,"source":source_label,"provenance":provenance_str,
            "labels":requested_labels,"chunks":chunks,"classification":classification_form,"links":links,"time":ts,
            "branch":req.branch,"sync":req.sync.unwrap_or(true),"no_pr":req.no_pr});
        let bytes = projection.to_string();
        if bytes.len() > 16384
            || req.time.is_none()
            || ["to:", "project:"].iter().any(|key| {
                let mut values = labels.iter().filter_map(|l| l.strip_prefix(key));
                values.next().is_none_or(|v| v.trim().is_empty()) || values.next().is_some()
            })
            || crate::share_intake::redact_sensitive_text(&bytes).1
            || crate::retrieval::inspect_untrusted_text(&bytes, None, None, None)["quarantined"]
                == true
        {
            return Err("unsafe, undated, ambiguous or oversized outgoing projection".into());
        }
        let approval = sha256_hex(bytes.as_bytes());
        if req.preview {
            return Ok(json!({"status":"preview","projection":projection,"approval":approval}));
        }
        if req.approval.as_ref() != Some(&approval) {
            return Err("outgoing projection changed".into());
        }
    }
    let digest = sha256_hex(
        &serde_json::to_vec(&(
            &chunks,
            &source_label,
            &provenance_str,
            &labels,
            &metadata,
            req.supersedes,
        ))
        .map_err(|_| "invalid capture identity")?,
    );
    let digest = if req.links.is_empty() && req.expected.is_none() {
        digest
    } else {
        sha256_hex(&serde_json::to_vec(&(digest, &links)).map_err(|_| "invalid links")?)
    };
    let branch = req
        .branch
        .clone()
        .unwrap_or_else(|| format!("remember-{}", &digest[..24]));
    if branch.is_empty()
        || branch.len() > 64
        || !branch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err("invalid pending branch".into());
    }
    let pending_ref = format!("refs/heads/memoria/{branch}");
    let matches = |snapshot: &Snapshot| {
        matching_note(
            snapshot,
            &chunks,
            &source_label,
            &provenance_str,
            &labels,
            &metadata,
            &links,
        )
    };
    let find = |rev: &str| -> Result<Option<Vec<u32>>> { Ok(matches(&Snapshot::load(rev)?)) };
    let prior = matches(&base_snapshot);
    drop(base_snapshot);
    let pending = revision(&pending_ref).ok();
    let resumed = pending.as_deref().map(&find).transpose()?.flatten();
    if pending.is_some() && resumed.is_none() {
        return Err("pending branch contains a different capture".into());
    }
    let deduplicated = prior.is_some() || resumed.is_some();
    let mut nodes = Vec::new();
    let mut node_ids = Vec::new();
    let first_id = next_node_id;
    for (idx, chunk) in chunks.iter().enumerate() {
        let id = next_node_id;
        next_node_id += 1;
        node_ids.push(id);
        let mut edges = Vec::new();
        if idx > 0 {
            edges.push(Edge {
                kind: "derived_from".to_string(),
                target: first_id,
                reason: None,
                asserted_by: None,
                evidence_ref: None,
                source_revision: None,
            });
        }
        if idx == 0 {
            edges.clone_from(&links);
        }
        nodes.push(Input {
            id,
            payload: chunk.clone(),
            source: source_id,
            time: time_id,
            metadata: BTreeMap::new(),
            classification: Some(classification_form.clone()),
            context: Context {
                provenance: provenance_str.clone(),
                labels: label_ids.clone(),
                edges,
            },
            replaces: false,
        });
    }

    let mut auxiliary = BTreeMap::new();
    let overflow_sha256 = if combined.len() > 240 || chunks.len() > 1 {
        let aux = crate::engine::AuxiliaryRecord::with_long_body(first_id, None, combined.clone());
        let sha = aux.body_sha256.clone();
        auxiliary.insert(first_id, aux);
        sha
    } else {
        None
    };

    let do_sync = req.sync.unwrap_or(true);
    let cap = Capture {
        version: VERSION,
        base: base.clone(),
        branch: branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: BTreeMap::new(),
        attention: BTreeMap::new(),
        attachments: BTreeMap::new(),
        bitemporal: BTreeMap::new(),
        auxiliary,
        nodes,
        archive_now: None,
        archive_age_secs: None,
        // `remember` owns the single authoritative outer sync step (#163):
        // always suppress nested automation inside `capture()` so `sync: false`
        // performs zero fetch/merge/push and `sync: true` executes only one sync pass.
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };
    let cap_out = if let Some(ids) = prior.or(resumed) {
        node_ids = ids;
        json!({"commit":pending.as_ref().unwrap_or(&base), "branch":pending_ref})
    } else {
        capture(cap)?
    };

    let pending_commit = cap_out
        .get("commit")
        .and_then(Value::as_str)
        .unwrap_or(&base)
        .to_string();
    let mut sync_out = Value::Null;
    let mut durability_state = if deduplicated && pending.is_none() {
        "local"
    } else {
        "pending"
    };
    let mut accepted_revision = None;
    let mut remote_verified = false;
    let mut head = revision("HEAD").unwrap_or_else(|_| base.clone());

    if do_sync {
        let overrides = match req.sync {
            Some(true) => ConfigOverrides {
                auto_fetch: Some(true),
                auto_merge: Some(true),
                auto_push: Some(true),
                remote: None,
            },
            _ => ConfigOverrides::default(),
        };
        let cfg = crate::config::resolve(&overrides)?;
        sync_out = sync_with_policy(&overrides, !req.no_pr)
            .unwrap_or_else(|e| json!({"status":"deferred","reason":e}));
        head = revision("HEAD")?;
        let shared = cfg.auto_push && crate::config::remote_url(&cfg.remote)?.is_some();
        durability_state = "pending";
        if shared && sync_out["branch"] == "main" {
            if let Some(tip) = sync_out["accepted_revision"]
                .as_str()
                .or_else(|| sync_out["merged_revision"].as_str())
            {
                if let Some(ids) = find(tip)? {
                    node_ids = ids;
                    accepted_revision = Some(tip.to_owned());
                    durability_state = "durable";
                    remote_verified = true;
                }
            }
        } else if !shared && find(&head)?.is_some() {
            durability_state = "local";
        }

        // Two independent writers can allocate identical IDs. Replay only this
        // exact append (or a `supersedes` addition whose target still exists and
        // is unchanged at the remote tip), never rewriting history or detaching
        // unrelated local edits (#194).
        let tip = revision(&format!("refs/remotes/{}/main", cfg.remote)).ok();
        if let Some(tip) = tip {
            if retries > 0
                && shared
                && !remote_verified
                && req.links.is_empty()
                && req.approval.is_none()
                && req.expected.is_none()
                && sync_out["pr"].is_null()
                && (sync_out["conflicts"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
                    || sync_out["reason"]
                        .as_str()
                        .is_some_and(|e| e.contains("conflict") || e.contains("collision")))
                && crate::sync::current_branch_name()? == "main"
                && tip != pending_commit
                && (head == pending_commit || head == tip)
            {
                let parent = revision(&format!("{pending_commit}^1"))?;
                let before = Snapshot::load(&parent)?;
                let after = Snapshot::load(&pending_commit)?;
                let supersedes_safe = match req.supersedes {
                    None => true,
                    Some(sup_id) => Snapshot::load(&tip).ok().is_some_and(|tip_snap| {
                        before.records.contains_key(&sup_id)
                            && tip_snap.records.get(&sup_id) == before.records.get(&sup_id)
                            && tip_snap.graph.nodes.get(&sup_id) == before.graph.nodes.get(&sup_id)
                    }),
                };
                // Never detach another local edit or auto-retry against a changed supersession target.
                if !supersedes_safe
                    || git(&["merge-base", "--is-ancestor", &parent, &tip], &[]).is_err()
                    || crate::sync::verify_data_only(&parent, &pending_commit).is_err()
                    || before.records.len() + node_ids.len() != after.records.len()
                    || node_ids.iter().any(|id| before.records.contains_key(id))
                    || before.records.iter().any(|(id, record)| {
                        after.records.get(id) != Some(record)
                            || after.graph.nodes.get(id) != before.graph.nodes.get(id)
                    })
                {
                    return Err("conflicting history requires explicit reconciliation".into());
                }
                let backup = format!("refs/memoria-retry/{pending_commit}");
                git(&["update-ref", &backup, &pending_commit], &[])?;
                if head == pending_commit {
                    crate::sync::advance_branch("main", &head, &tip)?;
                }
                let _ = git(&["update-ref", "-d", &pending_ref, &pending_commit], &[]);
                let result = remember_attempt(req, retries - 1)?;
                if result["remote_verified"] == true {
                    let _ = git(&["update-ref", "-d", &backup, &pending_commit], &[]);
                }
                return Ok(result);
            }
        }
    }

    Ok(json!({
        "status": "ok",
        "deduplicated": deduplicated,
        "accepted_revision": accepted_revision,
        "durability_state": durability_state,
        "remote_verified": remote_verified,
        "node_ids": node_ids,
        "chunks": chunks.len(),
        "overflow_sha256": overflow_sha256,
        "overflow_len": if overflow_sha256.is_some() { json!(combined.len()) } else { Value::Null },
        "base": base,
        "head": head,
        "pending_commit": pending_commit,
        "branch": branch,
        "source": source_label,
        "provenance": provenance_str,
        "time": ts,
        "classification": validated_classification.summary_json(),
        "destination_binding": destination_binding,
        "non_transferable_authority": true,
        "capture": cap_out,
        "sync": sync_out,
        "retry_safe": true,
        "missing_capability": Value::Null,
        "human_decision_required": sync_out["sync_state"] == "pr_awaiting_review",
        "next_action": match durability_state {
            "durable" => "Saved and verified on remote default branch; fresh readers can recall it now.",
            "local" => "Saved locally on HEAD (no remote push completed). Run `memoria recall` offline or configure a private remote.",
            _ => match sync_out["sync_state"].as_str() {
                Some("pr_awaiting_review") => "Required review is outstanding. Resume the same save after review.",
                Some("pr_awaiting_checks") => "Checks remain outstanding. Resume tracking the recorded PR.",
                Some("pr_closed_or_changed") => "Inspect the recorded PR and reconcile its state before retrying.",
                Some("pr_disabled") => "Main requires a PR and this request forbids one. The note remains local.",
                Some("push_rejected") => "Check write access and remote policy before retrying. No proposal was authorized.",
                Some("main_unavailable") => "Retry remote main readback when access returns.",
                Some("merged_needs_readback") => "The merge did not verify the complete note. Inspect the accepted revision.",
                _ => "Pending remote main verification. Resume this operation after resolving the reported sync blocker."
            }
        }
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallRequest {
    pub query: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub filter: Option<Value>,
}

/// Resolve once. Never consult FETCH_HEAD, which another reader can overwrite.
fn lookup_snapshot(requested: Option<&str>) -> Result<(String, &'static str)> {
    if let Some(rev) = requested {
        return Ok((revision(rev)?, "explicit_unverified"));
    }
    let cfg = crate::config::resolve(&ConfigOverrides::default())?;
    let remotes = git(&["remote"], &[])?;
    if remotes.is_empty() {
        return Ok((
            revision("refs/heads/main").or_else(|_| revision("HEAD"))?,
            "local_only",
        ));
    }
    if !cfg.auto_fetch {
        let cached = format!("refs/remotes/{}/main", cfg.remote);
        return Ok((
            revision(&cached)
                .map_err(|_| "cached main unavailable; specify an offline revision")?,
            "cached_unverified",
        ));
    }
    const UNAVAILABLE: &str =
        "remote main unavailable; specify a revision for unverified offline recall";
    if !remotes
        .split(|b| *b == b'\n')
        .any(|name| name == cfg.remote.as_bytes())
    {
        return Err(UNAVAILABLE.into());
    }
    let tip = crate::sync::pinned_main(&cfg.remote).map_err(|_| UNAVAILABLE)?;
    Ok((tip, "remote_main"))
}

pub fn continuity(req: crate::review::ContinuityRequest) -> Result<Value> {
    let (tip, source) = if req.online {
        lookup_snapshot(None)?
    } else if git(&["remote"], &[])?.is_empty() {
        (revision("refs/heads/main")?, "local_only")
    } else {
        let cfg = crate::config::resolve(&ConfigOverrides::default())?;
        (
            revision(&format!("refs/remotes/{}/main", cfg.remote))?,
            "cached_unverified",
        )
    };
    let mut view = crate::review::continuity(&req, &tip)?;
    view["snapshot"] = json!(source);
    view["store"] = json!(store_binding()?);
    Ok(view)
}

/// Resolve a hit or target node ID to its canonical logical root note and verify any
/// declared `long_body` overflow auxiliary record (`note-data/aux/<root_id>.json`, #182/#179).
/// Fails closed with `MISSING_OVERFLOW_DATA` or `CORRUPT_OVERFLOW_DATA` when overflow is
/// declared on the logical root but missing or tampered at `commit`.
fn resolve_logical_note(
    snap: &Snapshot,
    commit: &str,
    node_id: u32,
) -> Result<(u32, String, Option<String>)> {
    let mut root_id = node_id;
    let mut visited = BTreeSet::new();
    visited.insert(root_id);
    while let Some(ctx) = snap.graph.nodes.get(&root_id) {
        if ctx.edges.len() == 1
            && ctx.edges[0].kind == "derived_from"
            && ctx.edges[0].source_revision.is_none()
            && snap.records.contains_key(&ctx.edges[0].target)
            && visited.insert(ctx.edges[0].target)
        {
            root_id = ctx.edges[0].target;
        } else {
            break;
        }
    }

    if let Some(atts) = snap.graph.attachments.get(&root_id) {
        if let Some(att) = atts.iter().find(|a| a.kind == "long_body") {
            let content_ref = att.content_ref.trim();
            if content_ref.is_empty() || content_ref.contains("..") || !content_ref.starts_with("note-data/") {
                return Err(format!(
                    "CORRUPT_OVERFLOW_DATA: invalid overflow content_ref '{content_ref}' on node {root_id} at {commit}"
                ));
            }
            let spec = format!("{commit}:{content_ref}");
            let raw = git(&["cat-file", "blob", &spec], &[]).map_err(|_| {
                format!(
                    "MISSING_OVERFLOW_DATA: node {root_id} declares long_body overflow at '{content_ref}' which is missing at {commit}"
                )
            })?;
            let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(&raw).map_err(|e| {
                format!(
                    "CORRUPT_OVERFLOW_DATA: malformed auxiliary overflow record at '{content_ref}' for node {root_id} at {commit}: {e}"
                )
            })?;
            aux.verify_integrity(root_id).map_err(|e| {
                format!(
                    "CORRUPT_OVERFLOW_DATA: auxiliary overflow integrity failed for node {root_id} at {commit}: {e}"
                )
            })?;
            if let Some(expected_sha) = att.sha256.as_deref() {
                if aux.body_sha256.as_deref() != Some(expected_sha) {
                    return Err(format!(
                        "CORRUPT_OVERFLOW_DATA: overflow sha256 mismatch for node {root_id} at {commit}: attachment expects {expected_sha}"
                    ));
                }
            }
            let full_body = aux.long_body.ok_or_else(|| {
                format!(
                    "MISSING_OVERFLOW_DATA: auxiliary record '{content_ref}' for node {root_id} has no long_body at {commit}"
                )
            })?;
            return Ok((root_id, full_body, aux.body_sha256));
        }
    }

    let fallback = snap
        .records
        .get(&node_id)
        .map(|r| r.payload.clone())
        .unwrap_or_default();
    Ok((root_id, fallback, None))
}

pub fn recall(req: RecallRequest) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("recall")? {
        return recall_via_backend(cloud.as_ref(), &req);
    }
    let query = req.query.trim();
    if query.is_empty() && req.filter.is_none() {
        return Err(
            "recall query cannot be empty unless a classification filter is provided".into(),
        );
    }
    let (commit, snapshot) = lookup_snapshot(req.revision.as_deref())?;
    let (pending_proposal, proposal_review_label) = classify_proposal_review(&commit, snapshot);
    let offline = snapshot != "remote_main";
    let currency = if offline {
        "unknown"
    } else {
        "current_at_lookup"
    };
    let permission_currency = if offline {
        "unknown"
    } else {
        "current_at_lookup"
    };
    let predicate = req
        .filter
        .as_ref()
        .map(crate::schema::parse_predicate_json)
        .transpose()
        .map_err(|e| e.to_string())?;
    let limit = req.limit.unwrap_or(5).clamp(1, 25);

    let rank_out = rank_search(&RankRequest {
        revision: commit.clone(),
        query: query.to_string(),
        limit,
        mode: SemanticMode::LocalHybrid,
        remote_consent: false,
        provider: None,
        model_version: None,
        time_from: None,
        time_to: None,
        labels: Vec::new(),
        include_graph_hops: 2,
        fuzzy_vocab_budget: None,
        fuzzy_candidate_budget: None,
        denied_sources: Vec::new(),
        min_score: None,
        filter: req.filter.clone(),
    })?;
    let mut hits = rank_out
        .get("hits")
        .or_else(|| rank_out.get("results"))
        .and_then(Value::as_array)
        .cloned()
        .ok_or("missing ranking results")?;
    let snap = if crate::glacier_cli::is_glacier_commit(&commit) {
        None
    } else {
        Some(Snapshot::load(&commit).map_err(|_| "invalid snapshot at pinned revision")?)
    };

    // If lexical/hybrid ranking returned no hits, check label postings for query tokens
    // (e.g., "What was that comic I saved?" when "comic" is a label rather than payload prose).
    if hits.is_empty() {
        if let Some(ref s) = snap {
            let tokens: BTreeSet<String> = query
                .split(|c: char| !c.is_alphanumeric())
                .map(|t| t.to_lowercase())
                .filter(|t| t.len() >= 3)
                .collect();
            let mut matched_ids = BTreeSet::new();
            for (&lid, lname) in &s.graph.labels {
                if tokens.contains(&lname.to_lowercase()) {
                    if let Some(postings) = s.graph.postings.get(&lid) {
                        for &nid in postings {
                            matched_ids.insert(nid);
                        }
                    }
                }
            }
            for nid in matched_ids {
                if hits.len() >= limit {
                    break;
                }
                if let Some(d) = s.records.get(&nid) {
                    if d.payload == "[REDACTED]"
                        || crate::bitemporal::is_withdrawn_current(&s.graph, nid)
                    {
                        continue;
                    }
                    if let Some(ref pred) = predicate {
                        if !pred.matches(d.metadata) {
                            continue;
                        }
                    }
                    hits.push(json!({
                        "id": nid,
                        "payload": d.payload,
                        "score": 1.0,
                        "match_kind": "label_match"
                    }));
                }
            }
        }
    }

    if hits.is_empty() {
        return Ok(json!({
            "status": "abstained",
            "abstention_reason": "no_matching_evidence_in_store",
            "revision": commit,
            "query": query,
            "matches": [],
            "offline": offline,
            "snapshot": snapshot,
            "pending_proposal": pending_proposal,
            "proposal_review_label": proposal_review_label,
            "currency": currency,
            "permission_currency": permission_currency,
            "revocation_status_unverifiable_offline": offline,
            "non_transferable_authority": true,
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": if snapshot == "remote_main" { "not found on main" } else { "No grounded notes matched this query in the current store revision." }
        }));
    }
    let mut matches = Vec::new();
    let mut seen_logical_roots = BTreeSet::new();
    for hit in &hits {
        let id = hit
            .get("id")
            .or_else(|| hit.get("node_id"))
            .and_then(Value::as_u64)
            .map(|x| x as u32);
        let raw_payload = hit
            .get("payload")
            .or_else(|| hit.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if raw_payload == "[REDACTED]" || raw_payload.is_empty() {
            continue;
        }
        let (canonical_id, payload, overflow_sha) = if let (Some(nid), Some(ref s)) = (id, &snap) {
            let (root_id, resolved_text, sha) = resolve_logical_note(s, &commit, nid)?;
            if !seen_logical_roots.insert(root_id) {
                continue;
            }
            (Some(root_id), resolved_text, sha)
        } else {
            if let Some(nid) = id {
                if !seen_logical_roots.insert(nid) {
                    continue;
                }
            }
            (id, raw_payload, None)
        };
        if payload == "[REDACTED]" || payload.is_empty() {
            continue;
        }
        let (source, provenance, time, labels) =
            if let (Some(nid), Some(ref s)) = (canonical_id, &snap) {
                let src = s
                    .records
                    .get(&nid)
                    .and_then(|d| s.graph.sources.get(&d.source))
                    .cloned();
                let tm = s
                    .records
                    .get(&nid)
                    .and_then(|d| s.graph.times.get(&d.time))
                    .cloned();
                let ctx = s.graph.nodes.get(&nid);
                let prov = ctx.map(|c| c.provenance.clone());
                let lbls: Vec<String> = ctx
                    .map(|c| {
                        c.labels
                            .iter()
                            .filter_map(|lid| s.graph.labels.get(lid).cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                (src, prov, tm, lbls)
            } else {
                (None, None, None, Vec::new())
            };
        let inclusion_evidence = match (canonical_id, &snap) {
            (Some(nid), Some(ref s)) => publication_evidence(s, &commit, nid).ok(),
            _ => None,
        };
        let record_sha256 = inclusion_evidence
            .as_ref()
            .and_then(|ev| ev.get("record_sha256").cloned())
            .unwrap_or(Value::Null);
        matches.push(json!({
            "node_id": canonical_id,
            "matched_chunk_id": if canonical_id != id { json!(id) } else { Value::Null },
            "text": payload,
            "overflow_verified": overflow_sha.is_some(),
            "overflow_sha256": overflow_sha,
            "score": hit.get("score").cloned().unwrap_or(Value::Null),
            "source": source,
            "provenance": provenance,
            "time": time,
            "labels": labels,
            "metadata": hit.get("metadata").cloned().unwrap_or(Value::Null),
            "metadata_bits": hit.get("metadata_bits").cloned().unwrap_or(Value::Null),
            "metadata_present": hit.get("metadata_present").cloned().unwrap_or(Value::Null),
            "record_sha256": record_sha256,
            "evidence": inclusion_evidence,
            "revision": commit,
            "snapshot": snapshot,
            "pending_proposal": pending_proposal,
            "proposal_review_label": proposal_review_label,
            "writer_verified": false
        }));
    }

    if matches.is_empty() {
        return Ok(json!({
            "status": "abstained",
            "abstention_reason": "matched_records_redacted_or_unreadable",
            "revision": commit,
            "query": query,
            "matches": [],
            "offline": offline,
            "snapshot": snapshot,
            "pending_proposal": pending_proposal,
            "proposal_review_label": proposal_review_label,
            "currency": currency,
            "permission_currency": permission_currency,
            "revocation_status_unverifiable_offline": offline,
            "non_transferable_authority": true,
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": "Matching records are redacted or unreadable."
        }));
    }

    let evidence = evidence_query_filtered(
        &commit,
        query,
        now_unix(),
        limit,
        DEFAULT_STALE_AFTER_SECS,
        predicate.as_ref(),
    )
    .ok();

    Ok(json!({
        "status": "ok",
        "revision": commit,
        "query": query,
        "matches": matches,
        "evidence": evidence,
        "offline": offline,
        "snapshot": snapshot,
        "pending_proposal": pending_proposal,
        "proposal_review_label": proposal_review_label,
        "currency": currency,
        "permission_currency": permission_currency,
        "revocation_status_unverifiable_offline": offline,
        "non_transferable_authority": true,
        "retry_safe": true,
        "missing_capability": Value::Null,
        "human_decision_required": false,
        "next_action": "Answer strictly from returned matches and citations."
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviseRequest {
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub target_id: Option<u32>,
    #[serde(default)]
    pub query: Option<String>,
    pub new_text: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub no_pr: bool,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
}

/// Handle "Actually that changed": resolve target note, record a superseding revision
/// preserving full lineage and history.
pub fn revise(req: ReviseRequest) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("revise")? {
        return revise_via_backend(cloud.as_ref(), &req);
    }
    // Fail closed on destination binding BEFORE resolving targets or mutating Git (#194).
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(store_binding()?);
    crate::shared_domain::validate_destination_binding(
        &binding_ctx,
        req.destination.as_ref(),
        req.store_kind,
        req.expected_store_id.as_deref(),
        req.audience.as_deref(),
    )?;

    let resolve_rev = if let Some(ref rev) = req.revision {
        Some(rev.clone())
    } else if req.sync == Some(false) {
        Some("HEAD".into())
    } else {
        None
    };

    let (target_id, source_rev) = if let Some(id) = req.target_id {
        let rev = match resolve_rev.as_deref() {
            Some(r) => revision(r)?,
            None => lookup_snapshot(None)
                .map(|(c, _)| c)
                .or_else(|_| revision("HEAD"))?,
        };
        (id, rev)
    } else if let Some(q) = req.query.as_deref() {
        let r = recall(RecallRequest {
            query: q.to_string(),
            revision: resolve_rev.clone(),
            limit: Some(5),
            filter: None,
        })?;
        let resolved_rev = r
            .get("revision")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| revision("HEAD").unwrap_or_default());
        let matches = r
            .get("matches")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if matches.is_empty() {
            return Ok(json!({
                "status": "abstained",
                "abstention_reason": "target_note_not_found",
                "retry_safe": true,
                "human_decision_required": false,
                "next_action": "Provide an explicit target_id or narrower query for the note to revise."
            }));
        }
        if matches.len() > 1 {
            let candidate_ids: Vec<u64> = matches
                .iter()
                .filter_map(|m| m.get("node_id").and_then(Value::as_u64))
                .collect();
            return Err(format!(
                "AMBIGUOUS_TARGET: query matched {} candidate notes (node_ids: {:?}); supply an explicit target_id before revising",
                matches.len(),
                candidate_ids
            ));
        }
        if req.expected.is_none() {
            return Ok(json!({"status":"abstained","abstention_reason":"confirm_target_version"}));
        }
        let id = matches[0]
            .get("node_id")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .ok_or_else(|| "matched note missing node_id".to_string())?;
        (id, resolved_rev)
    } else {
        return Err("revise requires either target_id or query".into());
    };

    // If connected and `source_rev` (e.g. remote_main) is a clean fast-forward ahead of HEAD
    // containing `target_id` that HEAD does not yet have, advance local `main` before capture.
    if req.sync != Some(false) {
        if let Ok(head) = revision("HEAD") {
            if head != source_rev
                && crate::sync::current_branch_name().as_deref() == Ok("main")
                && git(&["merge-base", "--is-ancestor", &head, &source_rev], &[]).is_ok()
            {
                let head_has_target = Snapshot::load(&head)
                    .ok()
                    .is_some_and(|s| s.records.contains_key(&target_id));
                let target_at_source = Snapshot::load(&source_rev)
                    .ok()
                    .is_some_and(|s| s.records.contains_key(&target_id));
                if !head_has_target && target_at_source {
                    crate::sync::advance_branch("main", &head, &source_rev)?;
                }
            }
        }
    }

    let combined = match req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(reason) => format!("{} (revised: {reason})", req.new_text.trim()),
        None => req.new_text.trim().to_string(),
    };
    let asserted_by = req
        .source
        .clone()
        .or_else(|| Some("user-revision".to_string()));
    let saved = remember(RememberRequest {
        text: combined,
        title: None,
        source: asserted_by.clone(),
        url: None,
        labels: req.labels,
        time: None,
        classification: req.classification,
        importance: None,
        confidence: None,
        durability: None,
        sensitivity: None,
        sync: req.sync,
        branch: None,
        supersedes: Some(target_id),
        links: vec![],
        preview: false,
        approval: None,
        expected: req.expected,
        no_pr: req.no_pr,
        destination: req.destination,
        expected_store_id: req.expected_store_id,
        audience: req.audience,
        store_kind: req.store_kind,
        supersedes_reason: req.reason,
        asserted_by,
        source_revision: Some(source_rev),
    })?;

    if saved["status"] == "conflict" {
        return Ok(saved);
    }
    Ok(json!({
        "status": "ok",
        "superseded_node_id": target_id,
        "lineage_preserved": true,
        "durability_state": saved.get("durability_state").cloned().unwrap_or(Value::Null),
        "remote_verified": saved.get("remote_verified").cloned().unwrap_or(Value::Bool(false)),
        "head": saved.get("head").cloned().unwrap_or(Value::Null),
        "pending_commit": saved.get("pending_commit").cloned().unwrap_or(Value::Null),
        "branch": saved.get("branch").cloned().unwrap_or(Value::Null),
        "sync": saved.get("sync").cloned().unwrap_or(Value::Null),
        "accepted_revision": saved["accepted_revision"],
        "result": saved,
        "retry_safe": true,
        "human_decision_required": saved["human_decision_required"]
    }))
}

/// Handle "Where did I see that?" and "Why did I save it?" with strict separation
/// between recorded provenance/reasons and inference (`inferred: false`).
pub fn provenance(target: &str, rev: Option<&str>) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("provenance")? {
        return provenance_via_backend(cloud.as_ref(), target);
    }
    let (commit, snapshot) = lookup_snapshot(rev)?;
    let (pending_proposal, proposal_review_label) = classify_proposal_review(&commit, snapshot);
    let node_id = if let Ok(id) = target.trim().parse::<u32>() {
        id
    } else {
        let r = recall(RecallRequest {
            query: target.to_string(),
            revision: Some(commit.clone()),
            limit: Some(1),
            filter: None,
        })?;
        match r
            .get("matches")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|m| m.get("node_id"))
            .and_then(Value::as_u64)
        {
            Some(id) => id as u32,
            None => {
                return Ok(json!({
                    "status": "abstained",
                    "abstention_reason": "no_matching_note_for_provenance",
                    "revision": commit,
                    "snapshot": snapshot,
                    "pending_proposal": pending_proposal,
                    "proposal_review_label": proposal_review_label,
                    "writer_verified": false,
                    "inferred": false,
                    "recorded_reason_present": false,
                    "retry_safe": true
                }));
            }
        }
    };

    let snap = Snapshot::load(&commit)?;
    let (canonical_id, payload, overflow_sha) = resolve_logical_note(&snap, &commit, node_id)?;
    let d = snap
        .records
        .get(&canonical_id)
        .ok_or_else(|| format!("node {canonical_id} not found at {commit}"))?;
    let ctx = snap
        .graph
        .nodes
        .get(&canonical_id)
        .ok_or_else(|| format!("context for node {canonical_id} not found"))?;
    let source = snap.graph.sources.get(&d.source).cloned();
    let time = snap.graph.times.get(&d.time).cloned();
    let labels: Vec<String> = ctx
        .labels
        .iter()
        .filter_map(|lid| snap.graph.labels.get(lid).cloned())
        .collect();
    let recorded_reason_present = !ctx.provenance.is_empty() && ctx.provenance != "direct-capture";
    let applicability = crate::retrieval::record_applicability_at_snapshot(&snap, canonical_id);

    Ok(json!({
        "status": "ok",
        "node_id": canonical_id,
        "revision": commit,
        "snapshot": snapshot,
        "pending_proposal": pending_proposal,
        "proposal_review_label": proposal_review_label,
        "writer_verified": false,
        "text": payload,
        "overflow_verified": overflow_sha.is_some(),
        "overflow_sha256": overflow_sha,
        "evidence": publication_evidence(&snap, &commit, canonical_id)?,
        "membership": if snapshot == "remote_main" { "remote_main" } else { "unverified" },
        "current_applicability": applicability["current_applicability"],
        "epistemic_status": applicability["epistemic_status"],
        "superseded_by": applicability["superseded_by"],
        "disputed_with": applicability["disputed_with"],
        "recorded_source": source,
        "recorded_provenance": ctx.provenance,
        "recorded_time": time,
        "labels": labels,
        "edges": ctx.edges,
        "inferred": false,
        "recorded_reason_present": recorded_reason_present,
        "retry_safe": true,
        "next_action": if recorded_reason_present {
            "Report recorded_source, recorded_provenance, and recorded_time verbatim without inventing extra reasons."
        } else {
            "No explicit save reason was recorded; state that clearly instead of guessing."
        }
    }))
}

/// Handle "Recover my notes": verify canonical note-data integrity in isolation,
/// rebuild disposable indexes if needed, and never overwrite history.
pub fn recover_store(rev: Option<&str>) -> Result<Value> {
    let commit = revision(rev.unwrap_or("HEAD"))?;
    let st = status(&commit)?;
    let tree_oid = git(&["rev-parse", &format!("{commit}:note-data")], &[])
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string());
    let verified = match tree_oid.as_deref() {
        Some(oid) => recover(&commit, oid).is_ok(),
        None => true,
    };
    let index_rebuilt = if tree_oid.is_some() {
        build_index(&commit, DEFAULT_PARTITION_WINDOW_SECS).is_ok()
    } else {
        false
    };

    Ok(json!({
        "status": if verified { "ok" } else { "corrupted" },
        "revision": commit,
        "note_data_tree_oid": tree_oid,
        "recoverable_nodes": st.get("nodes").cloned().unwrap_or(json!(0)),
        "verified_in_isolation": verified,
        "index_rebuilt": index_rebuilt,
        "history_preserved": true,
        "retry_safe": true,
        "human_decision_required": !verified,
        "next_action": if verified {
            "Canonical notes verified and disposable search index refreshed without mutating Git history."
        } else {
            "Canonical integrity check failed; inspect commit history before replacing any branch."
        }
    }))
}

fn classify_proposal_review(commit: &str, snapshot: &str) -> (Value, Value) {
    if snapshot != "explicit_unverified" {
        return (Value::Bool(false), Value::Null);
    }
    let shallow = git(&["rev-parse", "--is-shallow-repository"], &[])
        .ok()
        .is_some_and(|b| b.trim_ascii() == b"true");
    if shallow {
        return (Value::Null, json!("unverified_explicit_revision"));
    }
    let remote_name = crate::config::resolve(&ConfigOverrides::default())
        .ok()
        .map(|c| c.remote)
        .unwrap_or_else(|| "origin".to_string());
    let main_ref = revision(&format!("refs/remotes/{remote_name}/main"))
        .or_else(|_| revision("refs/heads/main"))
        .ok();
    match main_ref {
        Some(accepted) => {
            if git(&["merge-base", "--is-ancestor", commit, &accepted], &[]).is_ok() {
                (Value::Bool(false), json!("accepted_historical_snapshot"))
            } else {
                (Value::Bool(true), json!("pending_unaccepted_proposal"))
            }
        }
        None => (Value::Null, json!("unverified_explicit_revision")),
    }
}

fn store_binding() -> Result<Option<String>> {
    // A local owner pin allows two readers using different transport URLs
    // to agree on a store. Never return a remote URL or its credentials.
    let local = git(&["config", "--local", "--get", "memoria.storeId"], &[]).ok();
    if let Some(id) = local.filter(|v| !v.trim_ascii().is_empty()) {
        return Ok(Some(sha256_hex(id.trim_ascii())));
    }
    let cfg = crate::config::resolve(&ConfigOverrides::default())?;
    Ok(crate::config::remote_url(&cfg.remote)?.map(|url| {
        let location = url.split(['?', '#']).next().unwrap_or_default();
        let location = location.rsplit('@').next().unwrap_or_default();
        sha256_hex(location.as_bytes())
    }))
}

fn publication_evidence(snap: &Snapshot, commit: &str, id: u32) -> Result<Value> {
    crate::retrieval::build_inclusion_evidence(snap, commit, id, store_binding()?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyProvenance {
    pub evidence: Value,
    /// Supplied by the reader from a previously trusted checkpoint.
    pub trusted_revision: Option<String>,
    pub receipt: Option<crate::schema::AdmissionReceipt>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentIdentityBindingsFile {
    schema_version: u32,
    bindings: BTreeMap<String, AgentIdentityBindingEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentIdentityBindingEntry {
    agent_identity: String,
    dedicated_agent_key: bool,
}

struct SignatureVerification {
    verified_signing_principal: Option<String>,
    agent_identity: Option<String>,
    writer_verified: bool,
    signature_status: &'static str,
    agent_binding_status: &'static str,
    allowed_signers_configured: bool,
    allowed_signers_sha256: Option<String>,
    agent_bindings_configured: bool,
    agent_bindings_sha256: Option<String>,
}

fn verify_introducing_signature(
    introduction: Option<&str>,
    unchanged: bool,
) -> Result<SignatureVerification> {
    let allowed_signers_path =
        crate::upgrade::local_signers_file("memoria.writerAllowedSigners")?;
    let allowed_signers_sha256 = allowed_signers_path
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| sha256_hex(&bytes));
    let agent_bindings_path =
        crate::upgrade::local_signers_file("memoria.agentIdentityBindings")?;
    let agent_bindings_bytes = match agent_bindings_path.as_deref() {
        Some(p) => Some(
            std::fs::read(p)
                .map_err(|_| "unreadable owner agent identity bindings trust file".to_string())?,
        ),
        None => None,
    };
    let agent_bindings_sha256 = agent_bindings_bytes.as_deref().map(sha256_hex);
    let parsed_bindings = match agent_bindings_bytes.as_deref() {
        Some(raw) => {
            let parsed: AgentIdentityBindingsFile = serde_json::from_slice(raw)
                .map_err(|_| "invalid owner agent identity bindings trust file".to_string())?;
            if parsed.schema_version != 1 {
                return Err(format!(
                    "unsupported agent identity bindings schema_version {}",
                    parsed.schema_version
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    let allowed_signers_configured = allowed_signers_path.is_some();
    let agent_bindings_configured = agent_bindings_path.is_some();

    let Some(intro) = introduction else {
        return Ok(SignatureVerification {
            verified_signing_principal: None,
            agent_identity: None,
            writer_verified: false,
            signature_status: "introduction_unavailable",
            agent_binding_status: if agent_bindings_configured {
                "revoked_or_unverified_signer"
            } else {
                "not_configured"
            },
            allowed_signers_configured,
            allowed_signers_sha256,
            agent_bindings_configured,
            agent_bindings_sha256,
        });
    };

    if !unchanged {
        return Ok(SignatureVerification {
            verified_signing_principal: None,
            agent_identity: None,
            writer_verified: false,
            signature_status: "introduction_changed",
            agent_binding_status: if agent_bindings_configured {
                "revoked_or_unverified_signer"
            } else {
                "not_configured"
            },
            allowed_signers_configured,
            allowed_signers_sha256,
            agent_bindings_configured,
            agent_bindings_sha256,
        });
    }

    let has_ssh_sig = git(&["cat-file", "commit", intro], &[])
        .ok()
        .is_some_and(|raw| {
            raw.split(|b| *b == b'\n')
                .take_while(|line| !line.is_empty())
                .any(|line| line == b"gpgsig -----BEGIN SSH SIGNATURE-----")
        });

    if !has_ssh_sig {
        return Ok(SignatureVerification {
            verified_signing_principal: None,
            agent_identity: None,
            writer_verified: false,
            signature_status: "unsigned",
            agent_binding_status: if agent_bindings_configured {
                "revoked_or_unverified_signer"
            } else {
                "not_configured"
            },
            allowed_signers_configured,
            allowed_signers_sha256,
            agent_bindings_configured,
            agent_bindings_sha256,
        });
    }

    let Some(policy) = allowed_signers_path.as_deref() else {
        return Ok(SignatureVerification {
            verified_signing_principal: None,
            agent_identity: None,
            writer_verified: false,
            signature_status: "unverified_no_trust_policy",
            agent_binding_status: if agent_bindings_configured {
                "revoked_or_unverified_signer"
            } else {
                "not_configured"
            },
            allowed_signers_configured,
            allowed_signers_sha256,
            agent_bindings_configured,
            agent_bindings_sha256,
        });
    };

    let principal = git(
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={policy}"),
            "log",
            "-1",
            "--format=%G?%x00%GS",
            intro,
            "--",
        ],
        &[],
    )
    .ok()
    .and_then(|output| {
        let s = std::str::from_utf8(&output).ok()?.trim_end();
        let p = s.strip_prefix("G\0")?;
        (!p.is_empty() && !p.chars().any(char::is_control)).then(|| p.to_owned())
    });

    let Some(principal) = principal else {
        return Ok(SignatureVerification {
            verified_signing_principal: None,
            agent_identity: None,
            writer_verified: false,
            signature_status: "untrusted_or_revoked",
            agent_binding_status: if agent_bindings_configured {
                "revoked_or_unverified_signer"
            } else {
                "not_configured"
            },
            allowed_signers_configured,
            allowed_signers_sha256,
            agent_bindings_configured,
            agent_bindings_sha256,
        });
    };

    let (agent_identity, writer_verified, agent_binding_status) = match parsed_bindings.as_ref() {
        None => (None, false, "not_configured"),
        Some(bindings_file) => match bindings_file.bindings.get(&principal) {
            Some(entry)
                if entry.dedicated_agent_key
                    && !entry.agent_identity.trim().is_empty()
                    && !entry.agent_identity.chars().any(char::is_control) =>
            {
                (
                    Some(entry.agent_identity.trim().to_owned()),
                    true,
                    "explicit_owner_bound",
                )
            }
            _ => (None, false, "shared_or_unbound_signer"),
        },
    };

    Ok(SignatureVerification {
        verified_signing_principal: Some(principal),
        agent_identity,
        writer_verified,
        signature_status: "verified",
        agent_binding_status,
        allowed_signers_configured,
        allowed_signers_sha256,
        agent_bindings_configured,
        agent_bindings_sha256,
    })
}

/// No trust decisions arrive from the writer. Recompute membership, provenance,
/// and the current local signature policy on every invocation.
pub fn verify_provenance(request: VerifyProvenance) -> Result<Value> {
    let (commit, membership, currency) = match request.trusted_revision {
        Some(pin)
            if matches!(pin.len(), 40 | 64)
                && pin.bytes().all(|b| b.is_ascii_hexdigit())
                && revision(&pin)? == pin =>
        {
            (pin, "trusted_snapshot", "unknown")
        }
        Some(_) => return Err("a full independently trusted commit is required".into()),
        None => {
            let (tip, kind) = lookup_snapshot(None)?;
            if kind != "remote_main" {
                return Err(
                    "remote main unavailable; supply an independently trusted revision".into(),
                );
            }
            (tip, "remote_main", "current_at_lookup")
        }
    };
    let evidence = request.evidence;
    if evidence["revision"] != commit
        || !evidence["store"].is_string()
        || evidence["store"].as_str() != store_binding()?.as_deref()
    {
        return Err("store or trusted revision mismatch".into());
    }
    let id = evidence["node_id"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("invalid record")?;
    let snap = Snapshot::load(&commit)?;
    if publication_evidence(&snap, &commit, id)? != evidence {
        return Err("record or graph binding mismatch".into());
    }
    // Follow the accepted first-parent history, including squash integrations.
    // A shallow boundary cannot prove that an entry was first added there.
    let intro = if git(&["rev-parse", "--is-shallow-repository"], &[])?.trim_ascii() == b"false" {
        let raw = git(
            &[
                "log",
                "--first-parent",
                "--diff-merges=first-parent",
                "--no-patch",
                "--no-renames",
                "--diff-filter=A",
                "-1",
                "--format=%H",
                &commit,
                "--",
                &format!("note-data/{id}"),
            ],
            &[],
        )?;
        let value = std::str::from_utf8(raw.trim_ascii()).map_err(|_| "invalid introduction")?;
        if !value.is_empty()
            && (value.len() != commit.len() || !value.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("invalid introduction".into());
        }
        (!value.is_empty()).then(|| value.to_owned())
    } else {
        None
    };
    let unchanged = intro.as_deref().is_some_and(|rev| {
        Snapshot::load(rev)
            .and_then(|s| crate::retrieval::record_digest(&s, id))
            .ok()
            .as_deref()
            == evidence["record_sha256"].as_str()
    });
    let sig = verify_introducing_signature(intro.as_deref(), unchanged)?;
    let admission = if let Some(receipt) = request.receipt {
        let introduction = intro
            .as_deref()
            .filter(|_| unchanged)
            .ok_or("introduction unavailable or changed")?;
        let base = revision(&format!("{introduction}^1"))?;
        if receipt.base != base || !receipt.records.iter().any(|r| r.id == id) {
            return Err("foreign admission receipt".into());
        }
        crate::admission::verify_admission_with_receipt(&base, introduction, &receipt)
            .map_err(|_| "admission receipt mismatch")?;
        "receipt_matches"
    } else {
        "unverified"
    };
    let offline = membership != "remote_main";
    let permission_currency = if offline {
        "unknown"
    } else {
        "current_at_lookup"
    };
    let applicability = crate::retrieval::record_applicability_at_snapshot(&snap, id);
    let principal_roles = crate::shared_domain::principal_roles_observation(
        "external_repository_administrator",
        if offline {
            "unverified_offline"
        } else {
            "transport_and_host_acl_bound_at_lookup"
        },
        sig.agent_identity.as_deref(),
        "local_reader_unauthenticated_by_evidence",
        sig.verified_signing_principal.as_deref(),
        offline,
    );
    Ok(json!({
        "status":"verified_inclusion","revision":commit,"node_id":id,"membership":membership,
        "currency":currency, "permission_currency":permission_currency,
        "revocation_status_unverifiable_offline":offline,
        "prior_copies_non_recallable":true, "non_transferable_authority":true,
        "introduction":intro, "unchanged_since_introduction":unchanged,
        "asserted_source":snap.graph.sources.get(&snap.records[&id].source),
        "asserted_source_proves_writer":false,
        "verified_signing_principal":sig.verified_signing_principal,
        "writer_verified":sig.writer_verified,
        "agent_identity":sig.agent_identity,
        "signature_status":sig.signature_status,
        "agent_binding_status":sig.agent_binding_status,
        "trust_policy":{
            "allowed_signers_configured":sig.allowed_signers_configured,
            "allowed_signers_sha256":sig.allowed_signers_sha256,
            "agent_identity_bindings_configured":sig.agent_bindings_configured,
            "agent_identity_bindings_sha256":sig.agent_bindings_sha256,
            "certificate_service_used":false
        },
        "current_applicability":applicability["current_applicability"],
        "epistemic_status":applicability["epistemic_status"],
        "superseded_by":applicability["superseded_by"],
        "disputed_with":applicability["disputed_with"],
        "principal_roles":principal_roles,
        "store_boundaries":crate::shared_domain::store_boundaries_json(),
        "admission":admission,"complete_input_independently_witnessed":false,
        "encoded_shape_valid":true,"signature_establishes_truth":false
    }))
}

/// CLI entrypoint for verifying forwarded-reference non-authority & isolation against the active store.
pub fn verify_forwarded_reference_cli(
    mut req: crate::shared_domain::ForwardedReferenceRequest,
) -> Result<Value> {
    if req.target_store_binding.is_none() {
        req.target_store_binding = store_binding()?;
    }
    crate::shared_domain::verify_forwarded_reference_isolation(&req)
}

// ============================================================================
// Pluggable S3-Style Storage Backend Operations (`memoria.object-store.v1`)
// ============================================================================

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectPutCliRequest {
    pub object_key: String,
    #[serde(default)]
    pub object_kind: Option<String>,
    #[serde(default)]
    pub data_b64: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub if_none_match: bool,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerAppendCliRequest {
    pub ledger_name: String,
    pub entry_kind: String,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub payload_json: Option<Value>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub expected_prev_seq: Option<u64>,
    #[serde(default)]
    pub expected_prev_sha256: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveSealCliRequest {
    pub archive_id: String,
    pub format: String,
    #[serde(default)]
    pub data_b64: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub record_count: u64,
    #[serde(default)]
    pub min_record_id: Option<String>,
    #[serde(default)]
    pub max_record_id: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub actor: Option<String>,
}

pub fn object_put_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: ObjectPutCliRequest,
) -> Result<Value> {
    let bytes = match (req.data_b64.as_deref(), req.text.as_deref()) {
        (Some(b64), None) => crate::codec::base64_decode(b64)?,
        (None, Some(txt)) => txt.as_bytes().to_vec(),
        _ => return Err("object put requires exactly one of 'data_b64' or 'text'".into()),
    };
    let kind = match req.object_kind.as_deref() {
        Some(k) => crate::storage_backend::StoredObjectKind::parse(k)?,
        None => crate::storage_backend::StoredObjectKind::Raw,
    };
    let mut obj = crate::storage_backend::BinaryObjectRecord::new(req.object_key, kind, bytes)?;
    if let Some(ct) = req.content_type {
        obj = obj.with_content_type(ct);
    } else if req.text.is_some() {
        obj = obj.with_content_type("text/plain; charset=utf-8");
    }
    if let Some(meta) = req.metadata {
        obj = obj.with_metadata(meta);
    }
    obj = obj.with_if_none_match(req.if_none_match);
    let key = obj.object_key.clone();
    let sha = obj.content_sha256.clone();
    let byte_len = obj.byte_len;
    let actor = req.actor.unwrap_or_else(|| "cli".to_owned());
    let resp = backend.put_object(obj, &actor)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "object_key": key,
        "content_sha256": sha,
        "byte_len": byte_len,
        "commit_revision": resp.commit_revision,
        "objects_written": resp.objects_written,
    }))
}

pub fn object_get_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    object_key: &str,
) -> Result<Value> {
    match backend.get_object(object_key)? {
        Some(obj) => {
            let text_utf8 = std::str::from_utf8(&obj.bytes).ok().map(str::to_owned);
            Ok(json!({
                "status": "ok",
                "backend": backend.backend_kind().as_str(),
                "found": true,
                "object": obj.to_wire_json(),
                "text": text_utf8,
            }))
        }
        None => Ok(json!({
            "status": "not_found",
            "backend": backend.backend_kind().as_str(),
            "found": false,
            "object_key": object_key,
        })),
    }
}

pub fn object_head_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    object_keys: &[String],
) -> Result<Value> {
    let key_refs: Vec<&str> = object_keys.iter().map(String::as_str).collect();
    let heads = backend.head_objects(&key_refs)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "object_heads": heads,
    }))
}

pub fn object_list_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    query: crate::storage_backend::ObjectListQuery,
) -> Result<Value> {
    let page = backend.list_objects(query)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "object_heads": page.heads,
        "objects": page.objects.iter().map(|o| o.to_wire_json()).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor,
        "truncated": page.truncated,
    }))
}

pub fn ledger_append_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: LedgerAppendCliRequest,
) -> Result<Value> {
    let mut append = match (req.payload_b64.as_deref(), req.payload_json.as_ref()) {
        (Some(b64), None) => {
            let bytes = crate::codec::base64_decode(b64)?;
            crate::storage_backend::LedgerAppendRequest::new(req.ledger_name, req.entry_kind, bytes)?
        }
        (None, Some(val)) => {
            crate::storage_backend::LedgerAppendRequest::from_json(
                req.ledger_name,
                req.entry_kind,
                val,
            )?
        }
        _ => return Err("ledger append requires exactly one of 'payload_b64' or 'payload_json'".into()),
    };
    if let Some(meta) = req.metadata {
        append = append.with_metadata(meta);
    }
    if let Some(k) = req.idempotency_key {
        append = append.with_idempotency_key(k);
    }
    if let (Some(seq), Some(sha)) = (req.expected_prev_seq, req.expected_prev_sha256) {
        append = append.with_expected_prev(seq, sha);
    }
    let actor = req.actor.unwrap_or_else(|| "cli".to_owned());
    let entry = backend.append_ledger(append, &actor)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "entry": entry.to_wire_json(),
    }))
}

pub fn ledger_stream_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    query: crate::storage_backend::LedgerReadQuery,
) -> Result<Value> {
    let page = backend.stream_ledger(query)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "ledger_page": page.to_wire_json(),
    }))
}

pub fn archive_seal_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: ArchiveSealCliRequest,
) -> Result<Value> {
    let bytes = match (req.data_b64.as_deref(), req.text.as_deref()) {
        (Some(b64), None) => crate::codec::base64_decode(b64)?,
        (None, Some(txt)) => txt.as_bytes().to_vec(),
        _ => return Err("archive seal requires exactly one of 'data_b64' or 'text'".into()),
    };
    let format = crate::storage_backend::ArchiveFormat::parse(&req.format)?;
    let actor = req.actor.unwrap_or_else(|| "cli".to_owned());
    let rec = backend.seal_chunked_archive(
        &req.archive_id,
        format,
        &bytes,
        req.record_count,
        req.min_record_id,
        req.max_record_id,
        req.metadata.unwrap_or_else(|| json!({})),
        &actor,
    )?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "archive": rec,
    }))
}

pub fn archive_list_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    query: crate::storage_backend::ArchiveListQuery,
) -> Result<Value> {
    let page = backend.list_archives(query)?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "archives": page.archives,
        "next_cursor": page.next_cursor,
        "truncated": page.truncated,
    }))
}

pub fn archive_get_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    archive_id: &str,
    include_data: bool,
) -> Result<Value> {
    if include_data {
        let (rec, bytes) = backend.read_reassembled_archive(archive_id)?;
        let text = std::str::from_utf8(&bytes).ok().map(str::to_owned);
        Ok(json!({
            "status": "ok",
            "backend": backend.backend_kind().as_str(),
            "found": true,
            "archive": rec,
            "data_b64": crate::codec::base64_encode(&bytes),
            "text": text,
        }))
    } else {
        match backend.get_archive(archive_id)? {
            Some(rec) => Ok(json!({
                "status": "ok",
                "backend": backend.backend_kind().as_str(),
                "found": true,
                "archive": rec,
            })),
            None => Ok(json!({
                "status": "not_found",
                "backend": backend.backend_kind().as_str(),
                "found": false,
                "archive_id": archive_id,
            })),
        }
    }
}

/// Backend-agnostic `status` implementation for `CloudObjectStoreBackend` and `MemoriaStorageBackend`.
pub fn status_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
) -> Result<Value> {
    let refs = backend.list_refs("refs/")?;
    let obj_page = backend.list_objects(crate::storage_backend::ObjectListQuery {
        limit: crate::storage_backend::MAX_LIST_LIMIT,
        include_data: false,
        ..Default::default()
    })?;
    let arch_page = backend.list_archives(crate::storage_backend::ArchiveListQuery::default())?;
    let records = backend.query_v2_records(
        &crate::scale_store::GlacierV2Query {
            required_plane: None,
            max_sensitivity: None,
            metadata_filter: None,
            words: Vec::new(),
            required_label: None,
            include_withdrawn: true,
            include_redacted: false,
            as_of_unix: None,
            limit: 500,
        },
        None,
    )?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "requires_git_gates": backend.requires_git_gates(),
        "schema_version": crate::storage_backend::MEMORIA_OBJECT_STORE_SCHEMA_VERSION,
        "nodes": records.len(),
        "objects_sampled": obj_page.heads.len(),
        "objects_truncated": obj_page.truncated,
        "refs_count": refs.len(),
        "archives_count": arch_page.archives.len(),
    }))
}

/// Backend-agnostic `remember` implementation persisting Glacier v2 records + overflow blobs.
pub fn remember_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: &RememberRequest,
) -> Result<Value> {
    let body_text = req.text.trim();
    if body_text.is_empty() {
        return Err("cannot remember empty text; provide readable content or abstain".into());
    }
    if let Some(url) = req.url.as_deref() {
        validate_safe_url(url)?;
    }
    let mut meta = crate::Metadata::default();
    let sens = match req.sensitivity {
        Some(0) => crate::Sensitivity::PublicSafe,
        Some(1) => crate::Sensitivity::Internal,
        Some(2) => crate::Sensitivity::Confidential,
        Some(3) => crate::Sensitivity::Restricted,
        _ => crate::Sensitivity::Internal,
    };
    meta.set(sens);
    let ts = req.time.unwrap_or_else(now_unix);
    let writer_id = req.branch.as_deref().unwrap_or("cloud-writer");
    let full_text = match req.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) if !body_text.starts_with(t) => format!("{t}: {body_text}"),
        _ => body_text.to_owned(),
    };
    let (inline_payload, overflow) = if full_text.len() > crate::scale_store::MAX_DATAGRAM_PAYLOAD_BYTES {
        let mut end = crate::scale_store::MAX_DATAGRAM_PAYLOAD_BYTES;
        while end > 0 && !full_text.is_char_boundary(end) {
            end -= 1;
        }
        (full_text[..end].to_owned(), Some(full_text.as_bytes().to_vec()))
    } else {
        (full_text, None)
    };
    let rec = crate::scale_store::GlacierV2Record {
        record_id: crate::RecordId::generate(writer_id),
        legacy_id: None,
        plane: crate::DatagramPlane::AdvisoryMemory,
        metadata_bits: meta.bits(),
        metadata_present: meta.presence(),
        time_unix: ts,
        source_id: 1,
        labels: Vec::new(),
        payload: inline_payload,
        provenance: req.source.clone().unwrap_or_else(|| "agent".to_owned()),
        bitemporal: Some(crate::scale_store::GlacierBitemporal {
            valid_from_unix: Some(ts),
            valid_until_unix: None,
            recorded_at_unix: ts,
            status: crate::scale_store::GlacierBitemporalStatus::Active,
            superseded_by: None,
        }),
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let hints = crate::storage_backend::RecordIndexHints {
        title: req.title.clone(),
        extra_terms: req.labels.clone(),
        ..Default::default()
    };
    let receipt = backend.put_v2_record(writer_id, rec, overflow.as_deref(), &hints, "agent")?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "record_id": receipt.record_id.to_hex(),
        "object_key": receipt.object_key,
        "content_sha256": receipt.content_sha256,
        "overflow_sha256": receipt.overflow_sha256,
        "writer_ref": receipt.writer_ref,
        "ref_generation": receipt.ref_generation,
    }))
}

/// Backend-agnostic `recall` implementation over indexed Glacier v2 records.
pub fn recall_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: &RecallRequest,
) -> Result<Value> {
    let query = req.query.trim();
    if query.is_empty() && req.filter.is_none() {
        return Err("recall query cannot be empty".into());
    }
    let words: Vec<&str> = query.split_whitespace().collect();
    let limit = req.limit.unwrap_or(5).clamp(1, 50);
    let hits = backend.query_v2_records(
        &crate::scale_store::GlacierV2Query {
            required_plane: Some(crate::DatagramPlane::AdvisoryMemory),
            max_sensitivity: None,
            metadata_filter: None,
            words,
            required_label: None,
            include_withdrawn: false,
            include_redacted: false,
            as_of_unix: None,
            limit,
        },
        None,
    )?;
    let matches: Vec<Value> = hits
        .into_iter()
        .map(|r| {
            json!({
                "record_id": r.record_id.to_hex(),
                "payload": r.payload,
                "provenance": r.provenance,
                "time_unix": r.time_unix,
                "overflow_sha256": r.overflow_sha256,
            })
        })
        .collect();
    Ok(json!({
        "status": if matches.is_empty() { "abstained" } else { "ok" },
        "backend": backend.backend_kind().as_str(),
        "matches": matches,
    }))
}

/// Backend-agnostic `revise` implementation writing a superseding Glacier v2 record.
pub fn revise_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: &ReviseRequest,
) -> Result<Value> {
    let target_hex = req
        .query
        .as_deref()
        .ok_or("revise_via_backend requires target record_id hex in query")?;
    let target_id = crate::RecordId::from_hex(target_hex)?;
    let prev = backend
        .get_v2_record(target_id)?
        .ok_or_else(|| format!("target record '{}' not found", target_hex))?;
    let ts = now_unix();
    let new_id = crate::RecordId::generate("cloud-revise");
    let mut next_rec = prev.clone();
    next_rec.record_id = new_id;
    next_rec.time_unix = ts;
    next_rec.payload = req.new_text.chars().take(240).collect();
    next_rec.bitemporal = Some(crate::scale_store::GlacierBitemporal {
        valid_from_unix: Some(ts),
        valid_until_unix: None,
        recorded_at_unix: ts,
        status: crate::scale_store::GlacierBitemporalStatus::Active,
        superseded_by: None,
    });
    let hints = crate::storage_backend::RecordIndexHints {
        supersedes_id: Some(target_id.to_hex()),
        ..Default::default()
    };
    let receipt = backend.put_v2_record("cloud-revise", next_rec, None, &hints, "agent")?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "record_id": receipt.record_id.to_hex(),
        "supersedes_record_id": target_id.to_hex(),
    }))
}

/// Backend-agnostic `provenance` & `get` lookup by 128-bit `RecordId` hex.
pub fn get_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    id_hex: &str,
) -> Result<Value> {
    let id = crate::RecordId::from_hex(id_hex)?;
    match backend.get_v2_record(id)? {
        Some(rec) => {
            let overflow_b64 = match rec.overflow_sha256.as_deref() {
                Some(sha) if !rec.redacted => {
                    let bytes = backend.get_overflow_blob_verified(sha)?;
                    Some(crate::codec::base64_encode(&bytes))
                }
                _ => None,
            };
            Ok(json!({
                "status": "ok",
                "backend": backend.backend_kind().as_str(),
                "found": true,
                "record": rec,
                "overflow_b64": overflow_b64,
            }))
        }
        None => Ok(json!({
            "status": "not_found",
            "backend": backend.backend_kind().as_str(),
            "found": false,
            "record_id": id_hex,
        })),
    }
}

pub fn provenance_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    target: &str,
) -> Result<Value> {
    if let Ok(id) = crate::RecordId::from_hex(target) {
        if let Some(rec) = backend.get_v2_record(id)? {
            return Ok(json!({
                "status": "ok",
                "backend": backend.backend_kind().as_str(),
                "record_id": rec.record_id.to_hex(),
                "provenance": rec.provenance,
                "time_unix": rec.time_unix,
                "plane": rec.plane,
                "inferred": false,
            }));
        }
    }
    Ok(json!({
        "status": "abstained",
        "backend": backend.backend_kind().as_str(),
        "abstention_reason": "no_matching_note_for_provenance",
        "inferred": false,
    }))
}

pub fn query_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    text: Option<&str>,
    label_id: Option<u32>,
    limit: Option<usize>,
) -> Result<Value> {
    let words: Vec<&str> = text
        .map(|t| t.split_whitespace().collect())
        .unwrap_or_default();
    let hits = backend.query_v2_records(
        &crate::scale_store::GlacierV2Query {
            required_plane: None,
            max_sensitivity: None,
            metadata_filter: None,
            words,
            required_label: label_id,
            include_withdrawn: false,
            include_redacted: false,
            as_of_unix: None,
            limit: limit.unwrap_or(64),
        },
        None,
    )?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "nodes": hits,
    }))
}

pub fn cloud_git_refs_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
) -> Result<Value> {
    let snap = crate::git_object_store::list_remote_git_refs(backend)?;
    serde_json::to_value(snap).map_err(|e| format!("serialize cloud-git refs failed: {e}"))
}

pub fn cloud_git_push_op(
    repo_root: &std::path::Path,
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    opts: &crate::git_object_store::GitCloudPushOptions,
) -> Result<Value> {
    let report = crate::git_object_store::push_git_refs(repo_root, backend, opts)?;
    serde_json::to_value(report).map_err(|e| format!("serialize cloud-git push report failed: {e}"))
}

pub fn cloud_git_fetch_op(
    repo_root: &std::path::Path,
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    opts: &crate::git_object_store::GitCloudFetchOptions,
) -> Result<Value> {
    let report = crate::git_object_store::fetch_git_refs(repo_root, backend, opts)?;
    serde_json::to_value(report).map_err(|e| format!("serialize cloud-git fetch report failed: {e}"))
}

pub fn cloud_git_sync_op(
    repo_root: &std::path::Path,
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    remote_name: &str,
    branch: Option<&str>,
    auto_push: bool,
    actor: &str,
) -> Result<Value> {
    crate::sync::sync_git_with_cloud(repo_root, backend, remote_name, branch, auto_push, actor)
}

pub fn cloud_git_clone_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    target_dir: &std::path::Path,
    opts: &crate::git_object_store::GitCloudCloneOptions,
) -> Result<Value> {
    let report = crate::git_object_store::clone_from_cloud(backend, target_dir, opts)?;
    serde_json::to_value(report).map_err(|e| format!("serialize cloud-git clone report failed: {e}"))
}

pub fn cloud_git_verify_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
) -> Result<Value> {
    let report = crate::git_object_store::verify_remote_git_store(backend)?;
    serde_json::to_value(report)
        .map_err(|e| format!("serialize cloud-git verify report failed: {e}"))
}
