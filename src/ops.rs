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
    retrieval::{evidence_query, rank_search, RankRequest, SemanticMode, DEFAULT_STALE_AFTER_SECS},
    store::{
        capture, git, recover, revision, status, Capture, Context, Edge, Input, Snapshot,
    },
    sync::sync_repo,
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

    let root = git_in(&cwd, &["rev-parse", "--show-toplevel"]).unwrap_or_else(|_| cwd.display().to_string());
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

    Ok(json!({
        "status": if privacy == "public_blocked" { "blocked" } else { "ok" },
        "store": root,
        "store_kind": store_kind,
        "privacy": privacy,
        "authorized_scope": if privacy == "public_blocked" { "denied_public" } else { "store_owner" },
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
}

/// Split UTF-8 text into bounded chunks <= `max_bytes` on whitespace/char boundaries.
pub fn chunk_utf8(text: &str, max_bytes: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.len() <= max_bytes {
        return vec![trimmed.to_string()];
    }
    let mut chunks = Vec::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        if rest.len() <= max_bytes {
            chunks.push(rest.trim().to_string());
            break;
        }
        let mut cut = max_bytes;
        while cut > 0 && !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(ws) = rest[..cut].rfind(char::is_whitespace) {
            if ws > max_bytes / 3 {
                cut = ws;
            }
        }
        if cut == 0 {
            cut = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
        chunks.push(rest[..cut].trim().to_string());
        rest = rest[cut..].trim_start();
    }
    chunks.into_iter().filter(|c| !c.is_empty()).collect()
}

fn load_existing_ids_and_dicts(
    base: &str,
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

    if let Ok(snap) = Snapshot::load(base) {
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

/// High-level, idempotent, agent-run capture with automatic 240-byte chunking,
/// URL safety validation, optional sync, and explicit durability state.
pub fn remember(req: RememberRequest) -> Result<Value> {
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

    let base = revision("HEAD")?;
    let combined = match req.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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

    // Deterministic idempotent branch name derived from content + source + base.
    let digest = sha256_hex(format!("{combined}\n{source_label}\n{ts}").as_bytes());
    let branch = req
        .branch
        .clone()
        .unwrap_or_else(|| format!("remember-{}", &digest[..16]));

    // Check if an identical note already exists on HEAD (idempotent retry guard).
    if let Ok(snap) = Snapshot::load(&base) {
        for (&id, ctx) in &snap.graph.nodes {
            if let Some(d) = snap.records.get(&id) {
                if d.payload == chunks[0] && ctx.provenance == provenance_str {
                    return Ok(json!({
                        "status": "ok",
                        "deduplicated": true,
                        "durability_state": "local",
                        "node_ids": [id],
                        "base": base,
                        "head": base,
                        "branch": branch,
                        "source": source_label,
                        "provenance": provenance_str,
                        "time": ts,
                        "retry_safe": true,
                        "missing_capability": Value::Null,
                        "human_decision_required": false,
                        "next_action": "Note already recorded at HEAD; no duplicate created."
                    }));
                }
            }
        }
    }

    let (
        mut next_node_id,
        mut label_by_name,
        source_by_name,
        time_by_name,
        mut next_label_id,
        next_source_id,
        next_time_id,
    ) = load_existing_ids_and_dicts(&base);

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
    for raw_label in requested_labels {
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

    let mut metadata = BTreeMap::new();
    metadata.insert("importance".to_string(), req.importance.unwrap_or(2).clamp(1, 3));
    metadata.insert("confidence".to_string(), req.confidence.unwrap_or(3).min(3));
    metadata.insert("durability".to_string(), req.durability.unwrap_or(3).clamp(1, 4));
    metadata.insert("sensitivity".to_string(), req.sensitivity.unwrap_or(1).min(3));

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
            if let Some(sup_id) = req.supersedes {
                edges.push(Edge {
                    kind: "supersedes".to_string(),
                    target: sup_id,
                    reason: None,
                    asserted_by: None,
                    evidence_ref: None,
                    source_revision: None,
                });
            }
        }
        nodes.push(Input {
            id,
            payload: chunk.clone(),
            source: source_id,
            time: time_id,
            metadata: metadata.clone(),
            context: Context {
                provenance: provenance_str.clone(),
                labels: label_ids.clone(),
                edges,
            },
            replaces: false,
        });
    }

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
        auxiliary: BTreeMap::new(),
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
    let cap_out = capture(cap)?;

    let pending_commit = cap_out
        .get("commit")
        .and_then(Value::as_str)
        .unwrap_or(&base)
        .to_string();
    let mut sync_out = Value::Null;
    let mut durability_state = "pending";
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
        let pending_ref = format!("refs/heads/memoria/{branch}");
        match sync_repo(&overrides) {
            Ok(s) => {
                let remote_ok = s
                    .get("remote_verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let pr_opened = s.get("pr").map(|v| !v.is_null()).unwrap_or(false);
                let drained_this = s
                    .get("drained")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().any(|v| v.as_str() == Some(pending_ref.as_str())))
                    .unwrap_or(false);
                let new_head = revision("HEAD").unwrap_or_else(|_| base.clone());
                let integrated = drained_this || new_head != base;
                if integrated && remote_ok {
                    durability_state = "durable";
                    remote_verified = true;
                } else if pr_opened || !integrated {
                    durability_state = "pending";
                } else {
                    durability_state = "local";
                }
                head = new_head;
                sync_out = s;
            }
            Err(e) => {
                // Keep pending commit safely on refs/heads/memoria/<branch>.
                sync_out = json!({"status": "deferred", "reason": e});
                durability_state = "pending";
                head = revision("HEAD").unwrap_or_else(|_| base.clone());
            }
        }
    }

    Ok(json!({
        "status": "ok",
        "deduplicated": false,
        "durability_state": durability_state,
        "remote_verified": remote_verified,
        "node_ids": node_ids,
        "chunks": chunks.len(),
        "base": base,
        "head": head,
        "pending_commit": pending_commit,
        "branch": branch,
        "source": source_label,
        "provenance": provenance_str,
        "time": ts,
        "capture": cap_out,
        "sync": sync_out,
        "retry_safe": true,
        "missing_capability": Value::Null,
        "human_decision_required": false,
        "next_action": match durability_state {
            "durable" => "Saved and verified on remote default branch; fresh readers can recall it now.",
            "local" => "Saved locally on HEAD (no remote push completed). Run `memoria recall` offline or configure a private remote.",
            _ => "Saved on a pending branch/PR; not yet visible on remote default branch until merged."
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
}

/// Offline grounded recall with provenance, citations, evidence status, and honest abstention.
pub fn recall(req: RecallRequest) -> Result<Value> {
    let query = req.query.trim();
    if query.is_empty() {
        return Err("recall query cannot be empty".into());
    }
    let rev = req.revision.as_deref().unwrap_or("HEAD");
    let commit = revision(rev)?;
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
    });

    let mut hits = match rank_out {
        Ok(ref v) => v
            .get("hits")
            .or_else(|| v.get("results"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    let snap = Snapshot::load(&commit).ok();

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
            for nid in matched_ids.into_iter().take(limit) {
                if let Some(d) = s.records.get(&nid) {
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
            "offline": true,
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": "No grounded notes matched this query in the current store revision."
        }));
    }
    let mut matches = Vec::new();
    for hit in &hits {
        let id = hit
            .get("id")
            .or_else(|| hit.get("node_id"))
            .and_then(Value::as_u64)
            .map(|x| x as u32);
        let payload = hit
            .get("payload")
            .or_else(|| hit.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if payload == "[REDACTED]" || payload.is_empty() {
            continue;
        }
        let (source, provenance, time, labels) = if let (Some(nid), Some(ref s)) = (id, &snap) {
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
        matches.push(json!({
            "node_id": id,
            "text": payload,
            "score": hit.get("score").cloned().unwrap_or(Value::Null),
            "source": source,
            "provenance": provenance,
            "time": time,
            "labels": labels,
            "revision": commit
        }));
    }

    if matches.is_empty() {
        return Ok(json!({
            "status": "abstained",
            "abstention_reason": "matched_records_redacted_or_unreadable",
            "revision": commit,
            "query": query,
            "matches": [],
            "offline": true,
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": "Matching records are redacted or unreadable."
        }));
    }

    let evidence = evidence_query(&commit, query, now_unix(), limit, DEFAULT_STALE_AFTER_SECS).ok();

    Ok(json!({
        "status": "ok",
        "revision": commit,
        "query": query,
        "matches": matches,
        "evidence": evidence,
        "offline": true,
        "retry_safe": true,
        "missing_capability": Value::Null,
        "human_decision_required": false,
        "next_action": "Answer strictly from returned matches and citations."
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviseRequest {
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
    pub sync: Option<bool>,
}

/// Handle "Actually that changed": resolve target note, record a superseding revision
/// preserving full lineage and history.
pub fn revise(req: ReviseRequest) -> Result<Value> {
    let target_id = if let Some(id) = req.target_id {
        id
    } else if let Some(q) = req.query.as_deref() {
        let r = recall(RecallRequest {
            query: q.to_string(),
            revision: None,
            limit: Some(3),
        })?;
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
        matches[0]
            .get("node_id")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .ok_or_else(|| "matched note missing node_id".to_string())?
    } else {
        return Err("revise requires either target_id or query".into());
    };

    let combined = match req.reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(reason) => format!("{} (revised: {reason})", req.new_text.trim()),
        None => req.new_text.trim().to_string(),
    };
    let saved = remember(RememberRequest {
        text: combined,
        title: None,
        source: req.source.or_else(|| Some("user-revision".to_string())),
        url: None,
        labels: req.labels,
        time: None,
        importance: Some(3),
        confidence: Some(3),
        durability: Some(3),
        sensitivity: None,
        sync: req.sync,
        branch: None,
        supersedes: Some(target_id),
    })?;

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
        "result": saved,
        "retry_safe": true,
        "human_decision_required": false
    }))
}

/// Handle "Where did I see that?" and "Why did I save it?" with strict separation
/// between recorded provenance/reasons and inference (`inferred: false`).
pub fn provenance(target: &str, rev: Option<&str>) -> Result<Value> {
    let commit = revision(rev.unwrap_or("HEAD"))?;
    let node_id = if let Ok(id) = target.trim().parse::<u32>() {
        id
    } else {
        let r = recall(RecallRequest {
            query: target.to_string(),
            revision: Some(commit.clone()),
            limit: Some(1),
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
                    "inferred": false,
                    "recorded_reason_present": false,
                    "retry_safe": true
                }));
            }
        }
    };

    let snap = Snapshot::load(&commit)?;
    let d = snap
        .records
        .get(&node_id)
        .ok_or_else(|| format!("node {node_id} not found at {commit}"))?;
    let ctx = snap
        .graph
        .nodes
        .get(&node_id)
        .ok_or_else(|| format!("context for node {node_id} not found"))?;
    let payload = d.payload.as_str();
    let source = snap.graph.sources.get(&d.source).cloned();
    let time = snap.graph.times.get(&d.time).cloned();
    let labels: Vec<String> = ctx
        .labels
        .iter()
        .filter_map(|lid| snap.graph.labels.get(lid).cloned())
        .collect();
    let recorded_reason_present =
        !ctx.provenance.is_empty() && ctx.provenance != "direct-capture";

    Ok(json!({
        "status": "ok",
        "node_id": node_id,
        "revision": commit,
        "text": payload,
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
