//! High-level, agent-run Memoria operations (#128, #142, #144).
//!
//! Moves deterministic setup, capture chunking, idempotent retry, recall,
//! revision, provenance inspection, and isolated recovery into the Rust
//! subsystem with consistent machine-readable envelopes.

pub use crate::scoped_edits::{ExpectedRecord, OwnerAuthorization};
use crate::{
    archive::{build_index, DEFAULT_PARTITION_WINDOW_SECS},
    codec::sha256_hex,
    config::{is_public_memoria_url, ConfigOverrides},
    ingest::validate_safe_url,
    retrieval::{
        evidence_query_filtered, rank_search, RankRequest, SemanticMode, DEFAULT_STALE_AFTER_SECS,
    },
    store::{capture, git, recover, revision, status, Capture, Context, Edge, Input, Snapshot},
    sync::sync_with_policy_pinned,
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

/// Presentation options belong to the adapters. Keep the core history request unchanged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionChainInput {
    #[serde(default)]
    view: DecisionView,
    #[serde(flatten)]
    request: crate::corrections::DecisionChainRequest,
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum DecisionView {
    #[default]
    Full,
    Applicable,
}

pub fn decision_chain(input: DecisionChainInput) -> Result<Value> {
    use crate::corrections::{resolve_decision_chain, DecisionApplicabilityStatus};
    let mut req = input.request;
    if input.view == DecisionView::Full {
        return serde_json::to_value(resolve_decision_chain(&req)?).map_err(|e| e.to_string());
    }

    // Resolve mutable names once. An accepted ancestor may describe a different rule.
    let tip = revision(req.accepted_tip.as_deref().ok_or("ACCEPTED_TIP_REQUIRED")?)?;
    if revision(&req.revision)? != tip {
        return Err("DECISION_REVISION_MISMATCH: revision must match accepted_tip".into());
    }
    req.revision = tip.clone();
    req.accepted_tip = Some(tip);
    let report = resolve_decision_chain(&req)?;
    let [entry] = report.applicable_decisions.as_slice() else {
        return Err(format!("DECISION_UNAVAILABLE: {:?}", report.status));
    };
    if report.status != DecisionApplicabilityStatus::Applicable
        || report.incomplete_history
        || !report.unresolved_alternatives.is_empty()
        || !entry.is_applicable_at_request
        || entry.predecessor_history_incomplete
    {
        return Err("DECISION_UNAVAILABLE: incomplete or ambiguous evidence".into());
    }
    Ok(json!({
        "schema_version": "memoria.applicable_decision.v1",
        "revision": report.revision,
        "accepted_ancestry_verified": report.accepted_ancestry_verified,
        "status": report.status,
        "decision": entry,
        "authority_to_act": report.authority_to_act,
        "adopts_proposal": report.adopts_proposal,
    }))
}

pub const PRIVATE_TEMPLATE_URL: &str =
    "https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me";

/// Direct URL for creating a clean blank private `<github-user>/memoria` repository
/// (binary-first bare ref-native provisioning; zero template fork or `.decapod/` directory).
pub const PRIVATE_BLANK_REPO_URL: &str =
    "https://github.com/new?visibility=private&name=memoria&owner=%40me";

type Result<T> = std::result::Result<T, String>;

fn env_clock_unix() -> Option<u64> {
    std::env::var("MEMORIA_CLOCK_UNIX")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
}

fn now_unix() -> u64 {
    if let Some(ts) = env_clock_unix() {
        return ts;
    }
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
    let out = Command::new(crate::git_transport::git_binary())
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

fn ensure_bare_initial_commit(dir: &Path) -> Result<bool> {
    if git_in(dir, &["rev-parse", "--verify", "HEAD"]).is_ok() {
        return Ok(false);
    }
    let head_ref = git_in(dir, &["symbolic-ref", "-q", "HEAD"])
        .ok()
        .filter(|s| s.starts_with("refs/heads/"))
        .unwrap_or_else(|| "refs/heads/main".to_owned());
    let tree_raw = crate::git_transport::git_in_dir(dir, &["mktree"], &[])?;
    let empty_tree = String::from_utf8_lossy(&tree_raw).trim().to_owned();
    let msg = "chore(memoria): initialize bare ref-native knowledge store";
    let commit_raw =
        if crate::git_transport::git_in_dir(dir, &["var", "GIT_COMMITTER_IDENT"], &[]).is_ok() {
            crate::git_transport::git_in_dir(dir, &["commit-tree", &empty_tree, "-m", msg], &[])?
        } else {
            crate::git_transport::git_in_dir_with_env(
                dir,
                &["commit-tree", &empty_tree, "-m", msg],
                &[],
                &[
                    ("GIT_AUTHOR_NAME", "Memoria"),
                    ("GIT_AUTHOR_EMAIL", "memoria@local"),
                    ("GIT_COMMITTER_NAME", "Memoria"),
                    ("GIT_COMMITTER_EMAIL", "memoria@local"),
                ],
            )?
        };
    let commit_oid = String::from_utf8_lossy(&commit_raw).trim().to_owned();
    crate::git_transport::atomic_update_refs_local(
        dir,
        &[crate::git_transport::RefCasOp::Update {
            ref_name: head_ref.clone(),
            new_oid: commit_oid,
            expected_old_oid: None,
        }],
    )?;
    let _ = git_in(dir, &["symbolic-ref", "HEAD", &head_ref]);
    Ok(true)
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
            "memoria init [PATH] [--bare]",
            "memoria setup [--provision-private [--name REPO] [--owner OWNER]]",
            "memoria remember   (stdin JSON: {text, source?, url?, title?, labels?, expected?, owner_authorization?, sync?})",
            "memoria recall <QUERY>",
            "memoria revise     (stdin JSON: {target_id?|query?, new_text, reason?, expected?, links?, evidence_ref?, owner_authorization?, sync?})",
            "memoria withdraw   (stdin JSON: {target_id, reason, expected?, owner_authorization?, derived_view_path?, sync?})",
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
    init_store_with_options(target_path, false)
}

/// Initialize or validate a bare ref-native Memoria Git store with `<store>/.local/`
/// host-local state directory and zero `.decapod/` directory requirement (#273).
pub fn init_store_bare(target_path: Option<&str>) -> Result<Value> {
    init_store_with_options(target_path, true)
}

/// Initialize or validate a Memoria Git store (standard worktree or bare ref-native).
pub fn init_store_with_options(target_path: Option<&str>, bare: bool) -> Result<Value> {
    let dir: PathBuf = match target_path {
        Some(p) => PathBuf::from(p),
        None => std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?,
    };
    let existed = dir.exists();
    if !existed {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create store directory {}: {e}", dir.display()))?;
    }

    let already_bare = crate::git_transport::is_bare_git_repository(&dir)
        || git_in(&dir, &["rev-parse", "--is-bare-repository"])
            .map(|s| s == "true")
            .unwrap_or(false);
    let inside_worktree = !already_bare
        && git_in(&dir, &["rev-parse", "--is-inside-work-tree"])
            .map(|s| s == "true")
            .unwrap_or(false);

    if bare && inside_worktree {
        return Err(format!(
            "cannot initialize bare store inside existing non-bare Git worktree {}",
            dir.display()
        ));
    }

    let mut created_repo = false;
    if !already_bare && !inside_worktree {
        if bare {
            if git_in(&dir, &["init", "--bare", "-b", "main"]).is_err() {
                git_in(&dir, &["init", "--bare"])?;
            }
        } else {
            // Prefer `main` as initial branch; fall back gracefully on older git.
            if git_in(&dir, &["init", "-b", "main"]).is_err() {
                git_in(&dir, &["init"])?;
            }
        }
        created_repo = true;
    }

    let is_bare = bare || already_bare || crate::git_transport::is_bare_git_repository(&dir);

    // Ensure local git identity exists for commits inside this store if global identity is unset.
    if git_in(&dir, &["config", "user.name"]).is_err() {
        let _ = git_in(&dir, &["config", "user.name", "Memoria"]);
    }
    if git_in(&dir, &["config", "user.email"]).is_err() {
        let _ = git_in(&dir, &["config", "user.email", "memoria@local"]);
    }

    let host_local = if is_bare {
        Some(crate::git_transport::ensure_host_local_dir(&dir)?)
    } else {
        None
    };

    // Ensure HEAD exists with an initial empty commit so capture/recall work immediately.
    let created_initial_commit = if is_bare {
        ensure_bare_initial_commit(&dir)?
    } else if git_in(&dir, &["rev-parse", "--verify", "HEAD"]).is_err() {
        git_in(
            &dir,
            &[
                "commit",
                "--allow-empty",
                "-m",
                "chore(memoria): initialize local knowledge store",
            ],
        )?;
        true
    } else {
        false
    };

    let head = git_in(&dir, &["rev-parse", "HEAD"])?;
    let remote_url = git_in(&dir, &["remote", "get-url", "origin"]).ok();
    let privacy = match remote_url.as_deref() {
        None => "local_only",
        Some(url) if is_public_memoria_url(url) => "public_template_blocked",
        Some(_) => "remote_configured",
    };

    let canonical = std::fs::canonicalize(&dir).unwrap_or(dir);
    let canonical_local = host_local
        .as_ref()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
    let store_kind = match (is_bare, remote_url.is_some()) {
        (true, true) => "bare_git_remote",
        (true, false) => "bare_local",
        (false, true) => "git_remote",
        (false, false) => "local_only",
    };
    Ok(json!({
        "status": "ok",
        "store": canonical.display().to_string(),
        "store_kind": store_kind,
        "bare": is_bare,
        "decapod_dir_required": false,
        "host_local_dir": canonical_local.map(|p| p.display().to_string()),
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
/// provision a clean blank private GitHub repository initialized as a bare ref-native
/// store (zero template fork, zero `.decapod/` directory required).
pub fn setup_store(
    provision_private: bool,
    repo_name: Option<&str>,
    owner: Option<&str>,
) -> Result<Value> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    let has_git = tool_available(&crate::git_transport::git_binary(), &["--version"]);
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
                "private_repo_url": PRIVATE_BLANK_REPO_URL,
                "private_template_url": PRIVATE_TEMPLATE_URL,
                "decapod_dir_required": false,
                "next_action": "Authenticate `gh auth login`, create a blank private repo at private_repo_url, or run `memoria init --bare <path>` for local-only use."
            }));
        }
        let target_name = repo_name.unwrap_or("memoria");
        let local_store_dir = cwd.join(target_name);
        if local_store_dir.exists() {
            let non_empty = std::fs::read_dir(&local_store_dir)
                .map(|mut it| it.next().is_some())
                .unwrap_or(true);
            if non_empty {
                return Err(format!(
                    "target store directory {} already exists and is not empty",
                    local_store_dir.display()
                ));
            }
        }
        let full_target = match owner {
            Some(o) if !o.trim().is_empty() => format!("{}/{target_name}", o.trim()),
            _ => target_name.to_string(),
        };
        let out = Command::new("gh")
            .args(["repo", "create", &full_target, "--private"])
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
                "private_repo_url": PRIVATE_BLANK_REPO_URL,
                "private_template_url": PRIVATE_TEMPLATE_URL,
                "decapod_dir_required": false,
                "next_action": "Resolve repository name/permission conflict or create a blank private repo via private_repo_url."
            }));
        }
        let stdout_url = String::from_utf8_lossy(&out.stdout)
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| {
                line.starts_with("https://")
                    || line.starts_with("http://")
                    || line.starts_with("ssh://")
                    || line.starts_with("git@")
                    || line.starts_with("file://")
                    || line.starts_with('/')
            })
            .map(str::to_owned);
        let remote_url = match stdout_url {
            Some(u) => u,
            None => {
                let view = Command::new("gh")
                    .args([
                        "repo",
                        "view",
                        &full_target,
                        "--json",
                        "url",
                        "--jq",
                        ".url",
                    ])
                    .output()
                    .map_err(|e| format!("failed to resolve created repository URL: {e}"))?;
                if !view.status.success() {
                    return Err(format!(
                        "created private repository '{full_target}' but could not resolve remote URL: {}",
                        String::from_utf8_lossy(&view.stderr).trim()
                    ));
                }
                let u = String::from_utf8_lossy(&view.stdout).trim().to_owned();
                if u.is_empty() {
                    return Err(format!(
                        "created private repository '{full_target}' returned empty remote URL"
                    ));
                }
                u
            }
        };

        let init_v = init_store_with_options(
            Some(
                local_store_dir
                    .to_str()
                    .ok_or("target store path contains non-UTF-8 characters")?,
            ),
            true,
        )?;
        git_in(&local_store_dir, &["remote", "add", "origin", &remote_url])?;
        let head_ref = git_in(&local_store_dir, &["symbolic-ref", "-q", "HEAD"])
            .ok()
            .filter(|s| s.starts_with("refs/heads/"))
            .unwrap_or_else(|| "refs/heads/main".to_owned());
        let push_spec = format!("{head_ref}:{head_ref}");
        let pushed = git_in(&local_store_dir, &["push", "-u", "origin", &push_spec]).is_ok();

        let canonical = std::fs::canonicalize(&local_store_dir).unwrap_or(local_store_dir);
        let local_host = crate::git_transport::host_local_dir(&canonical);
        return Ok(json!({
            "status": "ok",
            "provisioned": true,
            "store": canonical.display().to_string(),
            "store_kind": "private_bare_git_remote",
            "bare": true,
            "template_fork": false,
            "decapod_dir_required": false,
            "remote_url": remote_url,
            "host_local_dir": local_host.display().to_string(),
            "head": init_v["head"],
            "privacy": "private",
            "authorized_scope": "private_owner",
            "capabilities": capabilities,
            "initial_push": if pushed { "pushed" } else { "deferred" },
            "durability_state": if pushed { "durable" } else { "local" },
            "retry_safe": true,
            "missing_capability": Value::Null,
            "human_decision_required": false,
            "next_action": format!("Run `memoria --store {} remember` to save your first note.", canonical.display())
        }));
    }

    let is_bare = crate::git_transport::is_bare_git_repository(&cwd)
        || git_in(&cwd, &["rev-parse", "--is-bare-repository"])
            .map(|s| s == "true")
            .unwrap_or(false);
    let is_worktree = !is_bare
        && git_in(&cwd, &["rev-parse", "--is-inside-work-tree"])
            .map(|s| s == "true")
            .unwrap_or(false);
    let is_git = is_bare || is_worktree;
    if !is_git {
        return Ok(json!({
            "status": "needs_setup",
            "store": Value::Null,
            "store_kind": "none",
            "bare": false,
            "decapod_dir_required": false,
            "privacy": "none",
            "authorized_scope": "none",
            "capabilities": capabilities,
            "retry_safe": true,
            "missing_capability": "initialized_store",
            "human_decision_required": false,
            "private_repo_url": PRIVATE_BLANK_REPO_URL,
            "private_template_url": PRIVATE_TEMPLATE_URL,
            "local_init_command": "memoria init --bare ./memoria",
            "next_action": if gh_authed {
                "Run `memoria setup --provision-private` to create a clean blank private GitHub Memoria store, or `memoria init --bare ./memoria` for a local-only bare store."
            } else {
                "Run `memoria init --bare ./memoria` for a local-only bare store, or create a blank private repo at private_repo_url."
            }
        }));
    }

    let root = if is_bare {
        std::fs::canonicalize(&cwd)
            .unwrap_or_else(|_| cwd.clone())
            .display()
            .to_string()
    } else {
        git_in(&cwd, &["rev-parse", "--show-toplevel"])
            .unwrap_or_else(|_| cwd.display().to_string())
    };
    let head = git_in(&cwd, &["rev-parse", "HEAD"]).ok();
    let remote_url = git_in(&cwd, &["remote", "get-url", "origin"]).ok();
    let (store_kind, privacy, human_decision_required, next_action) = match remote_url.as_deref() {
        None => (
            if is_bare { "bare_local" } else { "local_only" },
            "local_only",
            false,
            "Store is ready for offline local use. Run `memoria remember` or `memoria recall`.",
        ),
        Some(url) if is_public_memoria_url(url) => (
            "public_upstream_blocked",
            "public_blocked",
            true,
            "Refusing to write personal notes to public DecapodLabs/memoria. Create a clean blank private repo or remove `origin` for local-only use.",
        ),
        Some(url) => {
            let gh_private = if gh_authed {
                let mut cmd = Command::new("gh");
                if is_bare {
                    cmd.args(["repo", "view", url, "--json", "isPrivate", "--jq", ".isPrivate"]);
                } else {
                    cmd.args(["repo", "view", "--json", "isPrivate", "--jq", ".isPrivate"]);
                }
                cmd.output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            };
            match gh_private.as_deref() {
                Some("true") => (
                    if is_bare {
                        "private_bare_git_remote"
                    } else {
                        "private_git_remote"
                    },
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
                    if is_bare {
                        "bare_git_remote"
                    } else {
                        "git_remote"
                    },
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
    let binding_ctx =
        crate::shared_domain::read_local_store_binding_context(store_binding().ok().flatten());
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

    let host_local = if is_bare {
        Some(
            crate::git_transport::host_local_dir(Path::new(&root))
                .display()
                .to_string(),
        )
    } else {
        None
    };

    Ok(json!({
        "status": if privacy == "public_blocked" { "blocked" } else { "ok" },
        "store": root,
        "store_kind": store_kind,
        "bare": is_bare,
        "decapod_dir_required": false,
        "host_local_dir": host_local,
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
        "private_repo_url": PRIVATE_BLANK_REPO_URL,
        "private_template_url": PRIVATE_TEMPLATE_URL,
        "next_action": next_action
    }))
}

#[derive(Default, Deserialize)]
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
    #[serde(default)]
    pub approval: Option<String>,
    #[serde(default)]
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

/// Extended `remember` request carrying `#171` versioned scoped-edit pins, linked
/// evidence references, and explicit owner preference-promotion authorization while
/// preserving 100% struct-literal compatibility for `RememberRequest`.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedRememberRequest {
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
    #[serde(default)]
    pub approval: Option<String>,
    #[serde(default)]
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_store: Option<String>,
    #[serde(default)]
    pub expected_record_sha256: Option<String>,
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
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub asserted_by: Option<String>,
    #[serde(default)]
    pub source_revision: Option<String>,
    #[serde(default)]
    pub source_time: Option<i64>,
    #[serde(default)]
    pub owner_authorized: bool,
    #[serde(default)]
    pub owner_authorization: Option<OwnerAuthorization>,
}

impl From<RememberRequest> for ScopedRememberRequest {
    fn from(r: RememberRequest) -> Self {
        Self {
            text: r.text,
            title: r.title,
            source: r.source,
            url: r.url,
            labels: r.labels,
            time: r.time,
            classification: r.classification,
            importance: r.importance,
            confidence: r.confidence,
            durability: r.durability,
            sensitivity: r.sensitivity,
            sync: r.sync,
            branch: r.branch,
            supersedes: r.supersedes,
            links: r.links,
            preview: r.preview,
            approval: r.approval,
            expected: r.expected,
            expected_revision: None,
            expected_version: None,
            expected_store: None,
            expected_record_sha256: None,
            no_pr: r.no_pr,
            destination: r.destination,
            expected_store_id: r.expected_store_id,
            audience: r.audience,
            store_kind: r.store_kind,
            supersedes_reason: r.supersedes_reason,
            evidence_ref: None,
            asserted_by: r.asserted_by,
            source_revision: r.source_revision,
            source_time: None,
            owner_authorized: false,
            owner_authorization: None,
        }
    }
}

impl ScopedRememberRequest {
    fn to_base_request(&self) -> RememberRequest {
        RememberRequest {
            text: self.text.clone(),
            title: self.title.clone(),
            source: self.source.clone(),
            url: self.url.clone(),
            labels: self.labels.clone(),
            time: self.time,
            classification: self.classification.clone(),
            importance: self.importance,
            confidence: self.confidence,
            durability: self.durability,
            sensitivity: self.sensitivity,
            sync: self.sync,
            branch: self.branch.clone(),
            supersedes: self.supersedes,
            links: self.links.clone(),
            preview: self.preview,
            approval: self.approval.clone(),
            expected: self.expected.clone(),
            no_pr: self.no_pr,
            destination: self.destination.clone(),
            expected_store_id: self.expected_store_id.clone(),
            audience: self.audience.clone(),
            store_kind: self.store_kind,
            supersedes_reason: self.supersedes_reason.clone(),
            asserted_by: self.asserted_by.clone(),
            source_revision: self.source_revision.clone(),
        }
    }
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
fn unchanged_target_with_opts(
    base: &str,
    current: &Snapshot,
    pin: &str,
    id: u32,
    allow_superseded: bool,
) -> Result<String> {
    if pin.len() != base.len()
        || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        || git(&["merge-base", "--is-ancestor", pin, base], &[]).is_err()
    {
        return Err("CROSS_STORE_OR_UNRELATED_REVISION: unrelated target revision".into());
    }
    let digest = crate::retrieval::record_digest(current, id)?;
    let root = crate::bitemporal::logical_assertion_root(&current.graph, id);
    let digest_changed =
        pin != base && crate::retrieval::record_digest(&Snapshot::load(pin)?, id)? != digest;
    let withdrawn = crate::bitemporal::is_withdrawn_current(&current.graph, id)
        || current.graph.nodes.values().any(|n| {
            n.edges
                .iter()
                .any(|e| (e.target == id || e.target == root) && e.kind == "withdraws")
        });
    let superseded = current.graph.nodes.values().any(|n| {
        n.edges.iter().any(|e| {
            (e.target == id || e.target == root)
                && crate::edges::EdgeKind::classify(&e.kind).is_supersession()
        })
    });
    if digest_changed || withdrawn || (!allow_superseded && superseded) {
        return Err("target changed".into());
    }
    Ok(digest)
}

#[derive(Clone, Copy, Debug, Default)]
struct RememberLinkOpts {
    allow_superseded_reply_target: bool,
    allow_renamed_entity_link: bool,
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
    remember_scoped(req.into())
}

pub fn remember_scoped(req: ScopedRememberRequest) -> Result<Value> {
    remember_scoped_with_client_context(req, false)
}

pub(crate) fn remember_scoped_with_client_context(
    req: ScopedRememberRequest,
    via_mcp: bool,
) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("remember")? {
        return remember_via_backend(cloud.as_ref(), &req.to_base_request());
    }
    remember_attempt_with_opts(&req, 2, via_mcp, RememberLinkOpts::default())
}

fn try_fast_forward_main_from_remote(sync_opt: Option<bool>) -> Result<()> {
    if sync_opt == Some(false) {
        return Ok(());
    }
    if crate::sync::current_branch_name().as_deref() != Ok("main") {
        return Ok(());
    }
    let overrides = match sync_opt {
        Some(true) => ConfigOverrides {
            auto_fetch: Some(true),
            auto_merge: Some(true),
            auto_push: Some(true),
            remote: None,
        },
        _ => ConfigOverrides::default(),
    };
    let cfg = crate::config::resolve(&overrides)?;
    if !cfg.auto_fetch || crate::config::remote_url(&cfg.remote)?.is_none() {
        return Ok(());
    }
    if git(
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            &cfg.remote,
            &format!("refs/heads/main:refs/remotes/{}/main", cfg.remote),
        ],
        &[],
    )
    .is_err()
    {
        return Ok(());
    }
    let head = revision("HEAD")?;
    let Ok(remote_tip) = revision(&format!("refs/remotes/{}/main", cfg.remote)) else {
        return Ok(());
    };
    if head != remote_tip && git(&["merge-base", "--is-ancestor", &head, &remote_tip], &[]).is_ok()
    {
        crate::sync::advance_branch("main", &head, &remote_tip)?;
    }
    Ok(())
}

fn remember_attempt_with_opts(
    req: &ScopedRememberRequest,
    retries: usize,
    via_mcp: bool,
    link_opts: RememberLinkOpts,
) -> Result<Value> {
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

    let combined = match req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(title) if !body_text.starts_with(title) => format!("{title}: {body_text}"),
        _ => body_text.to_string(),
    };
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
    let requested_labels = if req.labels.is_empty() {
        vec!["note".to_string()]
    } else {
        req.labels.clone()
    };

    // Unconditional pre-publication sensitive-input and untrusted-instruction gate (#171):
    // applies BEFORE any Git mutation or pending ref creation, with zero secret/payload echo.
    {
        let mut authored_values: Vec<&str> = Vec::new();
        authored_values.push(&combined);
        if let Some(u) = req.url.as_deref() {
            authored_values.push(u);
        }
        for lbl in &requested_labels {
            authored_values.push(lbl.as_str());
        }
        if let Some(r) = req.supersedes_reason.as_deref() {
            authored_values.push(r);
        }
        if let Some(ab) = req.asserted_by.as_deref() {
            authored_values.push(ab);
        }
        if let Some(er) = req.evidence_ref.as_deref() {
            authored_values.push(er);
        }
        for edge in &req.links {
            if let Some(r) = edge.reason.as_deref() {
                authored_values.push(r);
            }
            if let Some(ab) = edge.asserted_by.as_deref() {
                authored_values.push(ab);
            }
            if let Some(er) = edge.evidence_ref.as_deref() {
                authored_values.push(er);
            }
        }
        if let Some(grant) = req.owner_authorization.as_ref() {
            authored_values.push(grant.owner_id.as_str());
            if let Some(aref) = grant.approval_ref.as_deref() {
                authored_values.push(aref);
            }
        }
        let has_scoped_label = requested_labels.iter().any(|l| {
            let lower = l.trim().to_ascii_lowercase();
            lower.starts_with("project:")
                || lower.starts_with("to:")
                || lower.starts_with("role:")
                || crate::scoped_edits::is_preference_or_profile_label(&lower)
        });
        let is_imported_or_agent_source = {
            let lower_src = source_label.to_ascii_lowercase();
            let lower_prov = provenance_str.to_ascii_lowercase();
            [
                "import", "agent", "mcp", "chat", "message", "email", "slack", "webhook", "bot",
                "external",
            ]
            .iter()
            .any(|k| lower_src.contains(k) || lower_prov.contains(k))
        };
        let repo_is_shared_or_public = git(&["config", "--get", "memoria.visibility"], &[])
            .ok()
            .map(|b| String::from_utf8_lossy(&b).trim().to_ascii_lowercase())
            .is_some_and(|v| {
                matches!(
                    v.as_str(),
                    "public" | "shared" | "restricted_group" | "team"
                )
            });
        let enforce_untrusted_instructions = via_mcp
            || req.expected.is_some()
            || req.expected_revision.is_some()
            || req.expected_version.is_some()
            || req.expected_store.is_some()
            || req.expected_record_sha256.is_some()
            || req.preview
            || req.approval.is_some()
            || !req.links.is_empty()
            || req.supersedes.is_some()
            || req.destination.is_some()
            || req.expected_store_id.is_some()
            || req.audience.is_some()
            || req.store_kind.is_some()
            || req.owner_authorized
            || req.owner_authorization.is_some()
            || has_scoped_label
            || is_imported_or_agent_source
            || repo_is_shared_or_public;
        crate::scoped_edits::validate_safe_authored_inputs_with_mode(
            &authored_values,
            Some(&source_label),
            Some(&provenance_str),
            enforce_untrusted_instructions,
        )?;
    }

    // Fail closed on destination, expected_store_id, audience, store_kind, or read_only role
    // BEFORE any Git mutation (#194, #171).
    let bound_store = store_binding()?;
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(bound_store.clone());
    let eff_expected_store_id = req
        .expected_store_id
        .as_deref()
        .or(req.expected_store.as_deref());
    let destination_binding = crate::shared_domain::validate_destination_binding(
        &binding_ctx,
        req.destination.as_ref(),
        req.store_kind,
        eff_expected_store_id,
        req.audience.as_deref(),
    )?;

    let eff_expected = crate::scoped_edits::resolve_expected_record(
        req.expected.as_ref(),
        req.supersedes,
        req.expected_revision.as_deref(),
        req.expected_version.as_deref(),
        req.expected_store.as_deref(),
        req.expected_record_sha256.as_deref(),
        bound_store.as_deref(),
    )?;

    // For versioned edits on connected stores, fast-forward clean local `main` to remote
    // `origin/main` first so we immediately detect remote target changes or rebase cleanly
    // over unrelated remote additions.
    if eff_expected.is_some() && retries == 2 {
        let _ = try_fast_forward_main_from_remote(req.sync);
    }

    let base = revision("HEAD")?;
    let chunks = chunk_utf8(&combined, 232);
    if chunks.is_empty() {
        return Err("no readable content to save".into());
    }

    let controlled_clock = env_clock_unix();
    let ts = req.time.unwrap_or_else(now_unix);
    // Store knowledge timestamp (`known_at`) tracks when the store actually ingested the note:
    // under a controlled store clock (`MEMORIA_CLOCK_UNIX`), a backdated `req.time` or
    // `req.source_time` can NEVER move `known_at` earlier than ingestion (#317).
    let known_ts = controlled_clock.unwrap_or(ts);
    let source_time_ts = req.source_time.or_else(|| {
        if controlled_clock.is_some() && req.time.is_some() && req.time != Some(known_ts) {
            Some(ts as i64)
        } else {
            None
        }
    });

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
    if let Some(expected) = eff_expected.as_ref() {
        if let Err(conflict) = crate::scoped_edits::evaluate_expected_target(
            &base,
            &base_snapshot,
            expected,
            req.supersedes,
            bound_store.as_deref(),
            binding_ctx.configured_store_id_raw.as_deref(),
        ) {
            return Ok(conflict);
        }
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
        let allow_superseded = link_opts.allow_superseded_reply_target && edge.kind == "replies";
        unchanged_target_with_opts(&base, &base_snapshot, pin, edge.target, allow_superseded)?;
        let target: BTreeSet<String> = base_snapshot.graph.nodes[&edge.target]
            .labels
            .iter()
            .map(|id| base_snapshot.graph.labels[id].trim().to_lowercase())
            .collect();
        let scope_ok = if link_opts.allow_renamed_entity_link {
            let proj = |ls: &BTreeSet<String>| {
                ls.iter()
                    .filter(|l| l.starts_with("project:") || l.starts_with("role:"))
                    .cloned()
                    .collect::<BTreeSet<_>>()
            };
            proj(&target) == proj(&labels)
        } else {
            scope(&target) == scope(&labels)
        };
        if !scope_ok || target.contains("preference") != labels.contains("preference") {
            return Err("link scope mismatch".into());
        }
    }
    let old_target_labels: Option<BTreeSet<String>> = req.supersedes.and_then(|target| {
        base_snapshot.graph.nodes.get(&target).map(|ctx| {
            ctx.labels
                .iter()
                .filter_map(|id| base_snapshot.graph.labels.get(id))
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty())
                .collect()
        })
    });
    let old_target_rec = req
        .supersedes
        .and_then(|target| base_snapshot.records.get(&target));

    if let (Some(_target), Some(ref old)) = (req.supersedes, &old_target_labels) {
        if eff_expected.is_some() && scope(old) != scope(&labels) {
            let exp = eff_expected.as_ref().unwrap();
            return Ok(json!({
                "status": "conflict",
                "conflict_code": crate::scoped_edits::ConflictCode::EditScopeChanged.as_str(),
                "reason": "edit_scope_changed",
                "target_node_id": exp.node_id,
                "expected_revision": exp.revision,
                "current_revision": base,
                "store_matched": true,
                "history_preserved": true,
                "no_silent_overwrite": true,
                "retry_safe": false
            }));
        }
    }

    // Explicit owner authorization boundary for preference / profile writes & promotions (#171).
    let owner_auth_summary = crate::scoped_edits::evaluate_preference_promotion(
        &crate::scoped_edits::PreferencePromotionCheck {
            new_labels: &labels,
            new_node_kind: validated_classification
                .metadata
                .get(crate::Field::NodeKind),
            new_confidence: validated_classification
                .metadata
                .get(crate::Field::Confidence),
            new_source_kind: validated_classification
                .metadata
                .get(crate::Field::SourceKind),
            new_derivation_kind: validated_classification
                .metadata
                .get(crate::Field::DerivationKind),
            source: &source_label,
            provenance: &provenance_str,
            old_labels: old_target_labels.as_ref(),
            old_node_kind: old_target_rec.and_then(|r| r.metadata.get(crate::Field::NodeKind)),
            old_confidence: old_target_rec.and_then(|r| r.metadata.get(crate::Field::Confidence)),
            owner_authorized: req.owner_authorized,
            owner_authorization: req.owner_authorization.as_ref(),
            via_mcp,
            bound_store_hash: bound_store.as_deref(),
            raw_store_id: binding_ctx.configured_store_id_raw.as_deref(),
        },
    )?;

    if let Some(target) = req.supersedes {
        links.push(Edge {
            kind: "supersedes".into(),
            target,
            reason: req.supersedes_reason.clone(),
            asserted_by: req
                .asserted_by
                .clone()
                .or_else(|| Some(source_label.clone())),
            evidence_ref: req.evidence_ref.clone(),
            source_revision: eff_expected
                .as_ref()
                .map(|v| v.revision.clone())
                .or_else(|| req.source_revision.clone())
                .or_else(|| Some(base.clone())),
        });
    }
    if req.preview || req.approval.is_some() {
        let destination = store_binding()?.ok_or("configure a store identity before sharing")?;
        let candidate_sha256 = sha256_hex(combined.as_bytes());
        let policy_binding = json!({
            "store_kind": destination_binding.get("store_kind").cloned().unwrap_or(Value::Null),
            "role": destination_binding.get("role").cloned().unwrap_or(Value::Null),
            "audience": req.audience,
            "owner_authorized": req.owner_authorized,
            "owner_authorization_owner": req.owner_authorization.as_ref().map(|g| g.owner_id.as_str()),
            "owner_authorization_ref": req.owner_authorization.as_ref().and_then(|g| g.approval_ref.as_deref()),
            "owner_authorization_store": req.owner_authorization.as_ref().and_then(|g| g.store_id.as_deref()),
            "classification_form_sha256": validated_classification.form_sha256,
        });
        let principal_binding = json!({
            "source": source_label,
            "provenance": provenance_str,
            "asserted_by": req.asserted_by,
        });
        let projection = json!({
            "store": destination,
            "destination_spec": req.destination,
            "policy": policy_binding,
            "principal": principal_binding,
            "candidate_sha256": candidate_sha256,
            "attachments": [],
            "base": base,
            "source": source_label,
            "provenance": provenance_str,
            "labels": requested_labels,
            "chunks": chunks,
            "classification": classification_form,
            "links": links,
            "time": ts,
            "branch": req.branch,
            "sync": req.sync.unwrap_or(true),
            "no_pr": req.no_pr
        });
        let bytes = projection.to_string();
        if bytes.len() > 16384
            || req.time.is_none()
            || ["to:", "project:"].iter().any(|key| {
                let mut values = labels.iter().filter_map(|l| l.strip_prefix(key));
                values.next().is_none_or(|v| v.trim().is_empty()) || values.next().is_some()
            })
            || crate::scoped_edits::contains_sensitive_input(&bytes)
            || crate::retrieval::inspect_untrusted_text(&bytes, None, None, None)["quarantined"]
                == true
        {
            return Err("unsafe, undated, ambiguous or oversized outgoing projection".into());
        }
        let approval = sha256_hex(bytes.as_bytes());
        if req.preview {
            return Ok(json!({
                "status": "preview",
                "projection": projection,
                "approval": approval,
                "candidate_sha256": candidate_sha256,
                "policy_bound": true,
                "principal_bound": true,
                "destination_bound": true
            }));
        }
        if req.approval.as_ref() != Some(&approval) {
            return Err("outgoing projection changed".into());
        }
    }

    // Surface same-scope, sensitivity-bounded near-match review candidates without ever
    // silently updating an existing record (#171).
    let req_sensitivity = validated_classification
        .metadata
        .get(crate::Field::Sensitivity)
        .map(|v| v.code());
    let near_match_candidates = crate::scoped_edits::find_near_match_candidates(
        &base_snapshot,
        &base,
        bound_store.as_deref(),
        &combined,
        &labels,
        req_sensitivity,
        req.supersedes,
        5,
    );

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
    let digest = if req.links.is_empty() && eff_expected.is_none() {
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

    let mut bitemporal = BTreeMap::new();
    let known_point = crate::bitemporal::TemporalPoint::exact(known_ts as i64);
    let source_point = source_time_ts.map(crate::bitemporal::TemporalPoint::exact);
    for &nid in &node_ids {
        bitemporal.insert(
            nid,
            crate::bitemporal::BitemporalRecord {
                temporal: crate::bitemporal::TemporalEnvelope {
                    known_at: Some(known_point.clone()),
                    source_time: source_point.clone(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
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
        bitemporal,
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
        let pinned_target = eff_expected.as_ref().map(|e| e.node_id);
        sync_out = sync_with_policy_pinned(&overrides, !req.no_pr, pinned_target)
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

        // Two independent writers can race on `origin/main`.
        // - For unpinned appends, legacy explicit-ID revisions, or linked replies/acks
        //   whose targets remain valid at `tip` (e.g. simultaneous IBC responders),
        //   replay safely on `tip` with fresh node IDs so neither write is dropped.
        // - For versioned (`expected`) edits, cleanly reset to `tip` and re-evaluate
        //   `evaluate_expected_target`: unrelated remote additions rebase cleanly while
        //   changed/superseded/withdrawn targets return a structured conflict (#171, #194).
        let tip = revision(&format!("refs/remotes/{}/main", cfg.remote)).ok();
        if let Some(tip) = tip {
            let links_safe_on_tip = if req.links.is_empty() || eff_expected.is_some() {
                true
            } else {
                Snapshot::load(&tip).ok().is_some_and(|tip_snap| {
                    req.links.iter().all(|edge| {
                        let Some(pin) = edge.source_revision.as_deref() else {
                            return false;
                        };
                        let allow_superseded =
                            link_opts.allow_superseded_reply_target && edge.kind == "replies";
                        unchanged_target_with_opts(
                            &tip,
                            &tip_snap,
                            pin,
                            edge.target,
                            allow_superseded,
                        )
                        .is_ok()
                    })
                })
            };
            if retries > 0
                && shared
                && !remote_verified
                && req.approval.is_none()
                && links_safe_on_tip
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
                let supersedes_safe = if eff_expected.is_some() {
                    // For versioned edits, re-running on `tip` either rebases cleanly over
                    // unrelated additions or returns a structured deterministic conflict!
                    true
                } else {
                    match req.supersedes {
                        None => true,
                        Some(sup_id) => Snapshot::load(&tip).ok().is_some_and(|tip_snap| {
                            before.records.contains_key(&sup_id)
                                && tip_snap.records.get(&sup_id) == before.records.get(&sup_id)
                                && tip_snap.graph.nodes.get(&sup_id)
                                    == before.graph.nodes.get(&sup_id)
                        }),
                    }
                };
                // Never detach another local edit or auto-retry against a changed unpinned target.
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
                let result = remember_attempt_with_opts(req, retries - 1, via_mcp, link_opts)?;
                if result["remote_verified"] == true || result["status"] == "conflict" {
                    let _ = git(&["update-ref", "-d", &backup, &pending_commit], &[]);
                }
                return Ok(result);
            }
        }
    }

    let rebased_from_revision = eff_expected
        .as_ref()
        .filter(|e| e.revision != base)
        .map(|e| e.revision.clone());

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
        "rebased_from_revision": rebased_from_revision,
        "head": head,
        "pending_commit": pending_commit,
        "branch": branch,
        "source": source_label,
        "provenance": provenance_str,
        "time": ts,
        "classification": validated_classification.summary_json(),
        "destination_binding": destination_binding,
        "owner_authorization": owner_auth_summary,
        "near_match_candidates": near_match_candidates,
        "auto_updated_existing": false,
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

// ============================================================================
// Inter-Bot Communications (IBC) CLI & MCP Operations (#169)
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IbcSendRequest {
    pub project: String,
    pub to: String,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    pub text: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub time: Option<u64>,
    #[serde(default)]
    pub ack_requested: bool,
    #[serde(default)]
    pub reply_requested: bool,
    #[serde(default)]
    pub proposed_claim: bool,
    #[serde(default)]
    pub links: Vec<Edge>,
    #[serde(default)]
    pub supersedes: Option<u32>,
    #[serde(default)]
    pub supersedes_reason: Option<String>,
    #[serde(default)]
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub preview: bool,
    #[serde(default)]
    pub approval: Option<String>,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub no_pr: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IbcReplyRequest {
    pub project: String,
    pub to: String,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub target_node_id: u32,
    pub target_revision: String,
    #[serde(default)]
    pub target_record_sha256: Option<String>,
    pub text: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub time: Option<u64>,
    /// When `true`, creates an `answers` edge (settling `reply-requested` on a non-superseded target);
    /// otherwise creates a threaded `replies` edge.
    #[serde(default)]
    pub answers_request: bool,
    /// Defaults to `true`: preserves stale replies targeting a superseded historical revision
    /// on the original thread with `stale_target: true`, `settles_current_revision: false`.
    #[serde(default)]
    pub allow_stale_reply: Option<bool>,
    #[serde(default)]
    pub proposed_claim: bool,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub no_pr: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IbcAckRequest {
    pub project: String,
    pub to: String,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub target_node_id: u32,
    pub target_revision: String,
    pub target_record_sha256: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub time: Option<u64>,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub no_pr: bool,
}

fn resolve_ibc_snapshot(online: bool) -> Result<(String, &'static str)> {
    if online {
        lookup_snapshot(None)
    } else if git(&["remote"], &[])?.is_empty() {
        Ok((revision("refs/heads/main")?, "local_only"))
    } else {
        let cfg = crate::config::resolve(&ConfigOverrides::default())?;
        Ok((
            revision(&format!("refs/remotes/{}/main", cfg.remote))?,
            "cached_unverified",
        ))
    }
}

fn normalize_ibc_token(raw: &str, field_name: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "INVALID_IBC_SCOPE: {field_name} must be a non-empty string without control characters"
        ));
    }
    Ok(trimmed)
}

fn reject_ibc_preference_labels(labels: &[String], classification: Option<&Value>) -> Result<()> {
    let label_set: BTreeSet<String> = labels
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    let is_pref_kind = classification
        .and_then(|c| c.get("fields"))
        .and_then(|f| f.get("node_kind"))
        .is_some_and(|v| {
            v.as_u64() == Some(crate::NodeKind::Preference as u64)
                || v.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("preference"))
        });
    if is_pref_kind
        || label_set
            .iter()
            .any(|l| crate::scoped_edits::is_preference_or_profile_label(l))
    {
        return Err(
            "PREFERENCE_PROMOTION_UNAUTHORIZED: directed IBC messages and addressed suggestions cannot create or mutate owner preferences or profile settings"
                .into(),
        );
    }
    Ok(())
}

fn check_ibc_target_recipient_continuity(
    snap: &Snapshot,
    base: &str,
    project: &str,
    target_id: u32,
    caller_to: &str,
    caller_ref: Option<&str>,
    as_of: u64,
) -> Result<bool> {
    let Some(target_ctx) = snap.graph.nodes.get(&target_id) else {
        return Err(format!(
            "TARGET_NOT_FOUND: target node {target_id} not found"
        ));
    };
    let target_labels: BTreeSet<String> = target_ctx
        .labels
        .iter()
        .filter_map(|lid| snap.graph.labels.get(lid))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    if !target_labels.contains(&format!("project:{project}")) {
        return Err(
            "LINK_RECIPIENT_ENTITY_MISMATCH: target node belongs to a different project".into(),
        );
    }
    if target_labels.contains(&format!("to:{caller_to}")) {
        // Guard against handle reassignment: even if literal `to:` string matches, if an alias
        // table resolves target and caller to DIFFERENT entities, fail closed!
        let aliases = crate::ibc::resolve_project_aliases(snap, base, project, as_of);
        if let Some(intended) =
            crate::ibc::intended_recipient_of_node(snap, base, project, target_id, as_of)
        {
            let caller_id = aliases.resolve_reader_identity(caller_to, caller_ref, as_of);
            if !aliases.matches_reader(&intended, &caller_id) {
                return Err(
                    "LINK_RECIPIENT_ENTITY_MISMATCH: handle was reassigned to a different entity; cannot attach response to prior holder's message"
                        .into(),
                );
            }
        }
        return Ok(false);
    }
    // Literal `to:` differs (e.g. agent renamed `lee` -> `lee-ops`): permit ONLY if BOTH resolve
    // to the exact same confirmed entity in `project`!
    let aliases = crate::ibc::resolve_project_aliases(snap, base, project, as_of);
    let Some(intended) =
        crate::ibc::intended_recipient_of_node(snap, base, project, target_id, as_of)
    else {
        return Err("LINK_RECIPIENT_ENTITY_MISMATCH: target is not a directed message".into());
    };
    let caller_id = aliases.resolve_reader_identity(caller_to, caller_ref, as_of);
    if aliases.matches_reader(&intended, &caller_id) {
        Ok(true)
    } else {
        Err(
            "LINK_RECIPIENT_ENTITY_MISMATCH: caller recipient does not match target message's intended entity"
                .into(),
        )
    }
}

pub fn ibc_send(req: IbcSendRequest) -> Result<Value> {
    ibc_send_with_client_context(req, false)
}

pub(crate) fn ibc_send_with_client_context(req: IbcSendRequest, via_mcp: bool) -> Result<Value> {
    let project = normalize_ibc_token(&req.project, "project")?;
    let to = normalize_ibc_token(&req.to, "to")?;
    reject_ibc_preference_labels(&req.labels, req.classification.as_ref())?;

    let mut labels = vec![
        format!("project:{project}"),
        format!("to:{to}"),
        "ibc:message".to_string(),
    ];
    if let Some(ref rref) = req.recipient_ref {
        let clean = normalize_ibc_token(rref, "recipient_ref")?;
        let clean = clean.strip_prefix("entity:").unwrap_or(&clean);
        labels.push(format!("recipient-ref:{clean}"));
    }
    if let Some(ref role) = req.role {
        let clean = normalize_ibc_token(role, "role")?;
        labels.push(format!("role:{clean}"));
    }
    if let Some(ref tid) = req.thread_id {
        let clean = normalize_ibc_token(tid, "thread_id")?;
        labels.push(format!("thread:{clean}"));
    }
    if req.ack_requested {
        labels.push("ack-requested".to_string());
    }
    if req.reply_requested {
        labels.push("reply-requested".to_string());
    }
    if req.proposed_claim {
        labels.push("claim-proposal".to_string());
    }
    for extra in &req.labels {
        let clean = extra.trim();
        if !clean.is_empty() && !labels.iter().any(|l| l.eq_ignore_ascii_case(clean)) {
            labels.push(clean.to_string());
        }
    }

    let rem = ScopedRememberRequest {
        text: req.text,
        source: req.source,
        labels,
        time: req.time,
        classification: req.classification,
        links: req.links,
        supersedes: req.supersedes,
        supersedes_reason: req.supersedes_reason,
        expected: req.expected,
        preview: req.preview,
        approval: req.approval,
        destination: req.destination,
        expected_store_id: req.expected_store_id,
        audience: req.audience,
        store_kind: req.store_kind,
        sync: req.sync,
        no_pr: req.no_pr,
        ..Default::default()
    };

    let mut out = remember_scoped_with_client_context(rem, via_mcp)?;
    if out["status"] == "preview" || out["status"] == "conflict" {
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "schema_version".into(),
                json!(crate::ibc::IBC_SCHEMA_VERSION),
            );
            obj.insert("record_class".into(), json!("directed_message"));
            obj.insert("durable_knowledge".into(), json!(false));
            obj.insert("grants_authority".into(), json!(false));
            obj.insert("establishes_ownership".into(), json!(false));
        }
        return Ok(out);
    }

    let node_id = out["node_ids"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let rev = out["accepted_revision"]
        .as_str()
        .or_else(|| out["head"].as_str())
        .or_else(|| out["pending_commit"].as_str())
        .map(str::to_owned);
    let (record_sha256, evidence) = match (node_id, rev.as_deref()) {
        (Some(nid), Some(r)) => match Snapshot::load(r) {
            Ok(s) => (
                crate::retrieval::record_digest(&s, nid).ok(),
                publication_evidence(&s, r, nid).ok(),
            ),
            Err(_) => (None, None),
        },
        _ => (None, None),
    };
    let thread_id = req.thread_id.unwrap_or_else(|| {
        node_id
            .map(|id| format!("thread:node:{id}"))
            .unwrap_or_else(|| "thread:unknown".to_string())
    });

    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "schema_version".into(),
            json!(crate::ibc::IBC_SCHEMA_VERSION),
        );
        obj.insert("project".into(), json!(project));
        obj.insert("recipient".into(), json!(to));
        obj.insert("thread_id".into(), json!(thread_id));
        obj.insert("record_sha256".into(), json!(record_sha256));
        obj.insert("evidence".into(), json!(evidence));
        obj.insert("record_class".into(), json!("directed_message"));
        obj.insert("durable_knowledge".into(), json!(false));
        obj.insert("mutates_owner_preferences".into(), json!(false));
        obj.insert("grants_authority".into(), json!(false));
        obj.insert("establishes_ownership".into(), json!(false));
        obj.insert(
            "ownership_authority".into(),
            json!("external_governing_system"),
        );
        obj.insert(
            "proposed_claim_non_authoritative".into(),
            json!(req.proposed_claim),
        );
        obj.insert("recipient_label_is_routing_hint_only".into(), json!(true));
    }
    Ok(out)
}

pub fn ibc_reply(req: IbcReplyRequest) -> Result<Value> {
    ibc_reply_with_client_context(req, false)
}

pub(crate) fn ibc_reply_with_client_context(req: IbcReplyRequest, via_mcp: bool) -> Result<Value> {
    let project = normalize_ibc_token(&req.project, "project")?;
    let to = normalize_ibc_token(&req.to, "to")?;
    reject_ibc_preference_labels(&req.labels, req.classification.as_ref())?;

    // Fast-forward clean local `main` to remote `origin/main` first so we see latest corrections/aliases.
    let _ = try_fast_forward_main_from_remote(req.sync);

    let base = revision("HEAD")?;
    let target_rev = revision(&req.target_revision)?;
    if git(&["merge-base", "--is-ancestor", &target_rev, &base], &[]).is_err() {
        return Err(
            "CROSS_STORE_OR_UNRELATED_REVISION: target_revision is not on accepted history".into(),
        );
    }
    let target_snap_at_pin = Snapshot::load(&target_rev)?;
    let pin_digest = crate::retrieval::record_digest(&target_snap_at_pin, req.target_node_id)?;
    if let Some(ref exp_sha) = req.target_record_sha256 {
        if !exp_sha.trim().eq_ignore_ascii_case(&pin_digest) {
            return Err(
                "TARGET_DIGEST_MISMATCH: target_record_sha256 does not match target_node_id at target_revision"
                    .into(),
            );
        }
    }

    let base_snap = Snapshot::load(&base)?;
    let root = crate::bitemporal::logical_assertion_root(&base_snap.graph, req.target_node_id);
    let target_withdrawn =
        crate::bitemporal::is_withdrawn_current(&base_snap.graph, req.target_node_id)
            || base_snap.graph.nodes.values().any(|n| {
                n.edges.iter().any(|e| {
                    (e.target == req.target_node_id || e.target == root) && e.kind == "withdraws"
                })
            });
    if target_withdrawn {
        return Err("STALE_REPLY_TARGET_WITHDRAWN: cannot reply to a withdrawn message".into());
    }
    let base_digest = crate::retrieval::record_digest(&base_snap, req.target_node_id)?;
    if base_digest != pin_digest {
        return Err(
            "TARGET_DIGEST_MISMATCH: target record bytes changed since target_revision".into(),
        );
    }

    let superseded_by: Vec<u32> = base_snap
        .graph
        .nodes
        .iter()
        .filter(|(_, ctx)| {
            ctx.edges.iter().any(|e| {
                (e.target == req.target_node_id || e.target == root)
                    && crate::edges::EdgeKind::classify(&e.kind).is_supersession()
            })
        })
        .map(|(&nid, _)| nid)
        .collect();
    let target_superseded = !superseded_by.is_empty();
    let allow_stale = req.allow_stale_reply.unwrap_or(true);
    if target_superseded && !allow_stale {
        return Err(
            "STALE_REPLY_TARGET_SUPERSEDED: target message revision was already superseded".into(),
        );
    }

    let ts = req.time.unwrap_or_else(now_unix);
    let renamed_entity_link = check_ibc_target_recipient_continuity(
        &base_snap,
        &base,
        &project,
        req.target_node_id,
        &to,
        req.recipient_ref.as_deref(),
        ts,
    )?;

    // Never allow a stale reply to emit `answers` (which settles a request); keep it as a threaded `replies` edge.
    let edge_kind = if req.answers_request && !target_superseded {
        "answers"
    } else {
        "replies"
    };

    let mut labels = vec![
        format!("project:{project}"),
        format!("to:{to}"),
        "ibc:reply".to_string(),
    ];
    if let Some(ref rref) = req.recipient_ref {
        let clean = normalize_ibc_token(rref, "recipient_ref")?;
        let clean = clean.strip_prefix("entity:").unwrap_or(&clean);
        labels.push(format!("recipient-ref:{clean}"));
    }
    if let Some(ref role) = req.role {
        let clean = normalize_ibc_token(role, "role")?;
        labels.push(format!("role:{clean}"));
    }
    if req.proposed_claim {
        labels.push("claim-proposal".to_string());
    }
    for extra in &req.labels {
        let clean = extra.trim();
        if !clean.is_empty() && !labels.iter().any(|l| l.eq_ignore_ascii_case(clean)) {
            labels.push(clean.to_string());
        }
    }

    let edge = Edge {
        kind: edge_kind.to_string(),
        target: req.target_node_id,
        reason: if target_superseded {
            Some("stale_reply_to_superseded_revision".to_string())
        } else {
            None
        },
        asserted_by: req.source.clone(),
        evidence_ref: Some(format!(
            "ibc-reply:node:{}:sha256:{}",
            req.target_node_id, pin_digest
        )),
        source_revision: Some(target_rev.clone()),
    };

    let rem = ScopedRememberRequest {
        text: req.text,
        source: req.source,
        labels,
        time: Some(ts),
        classification: req.classification,
        links: vec![edge],
        destination: req.destination,
        expected_store_id: req.expected_store_id,
        audience: req.audience,
        store_kind: req.store_kind,
        sync: req.sync,
        no_pr: req.no_pr,
        ..Default::default()
    };

    let mut out = remember_attempt_with_opts(
        &rem,
        3,
        via_mcp,
        RememberLinkOpts {
            allow_superseded_reply_target: allow_stale,
            allow_renamed_entity_link: renamed_entity_link,
        },
    )?;

    let final_rev = out["accepted_revision"]
        .as_str()
        .or_else(|| out["head"].as_str())
        .or_else(|| out["pending_commit"].as_str())
        .map(str::to_owned);
    let final_node_id = out["node_ids"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let (record_sha256, evidence, final_superseded_by) = match (final_node_id, final_rev.as_deref())
    {
        (Some(nid), Some(r)) => match Snapshot::load(r) {
            Ok(s) => {
                let sups: Vec<u32> = s
                    .graph
                    .nodes
                    .iter()
                    .filter(|(_, ctx)| {
                        ctx.edges.iter().any(|e| {
                            (e.target == req.target_node_id || e.target == root)
                                && crate::edges::EdgeKind::classify(&e.kind).is_supersession()
                        })
                    })
                    .map(|(&id, _)| id)
                    .collect();
                (
                    crate::retrieval::record_digest(&s, nid).ok(),
                    publication_evidence(&s, r, nid).ok(),
                    sups,
                )
            }
            Err(_) => (None, None, superseded_by),
        },
        _ => (None, None, superseded_by),
    };
    let final_stale = !final_superseded_by.is_empty();

    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "schema_version".into(),
            json!(crate::ibc::IBC_SCHEMA_VERSION),
        );
        obj.insert("project".into(), json!(project));
        obj.insert("recipient".into(), json!(to));
        obj.insert("reply_kind".into(), json!(edge_kind));
        obj.insert("reply_to_node_id".into(), json!(req.target_node_id));
        obj.insert("reply_to_revision".into(), json!(target_rev));
        obj.insert("reply_to_record_sha256".into(), json!(pin_digest));
        obj.insert("stale_target".into(), json!(final_stale));
        obj.insert("superseded_by".into(), json!(final_superseded_by));
        obj.insert(
            "settles_current_revision".into(),
            json!(!final_stale && edge_kind == "answers"),
        );
        obj.insert("record_sha256".into(), json!(record_sha256));
        obj.insert("evidence".into(), json!(evidence));
        obj.insert("record_class".into(), json!("directed_message"));
        obj.insert("durable_knowledge".into(), json!(false));
        obj.insert("grants_authority".into(), json!(false));
        obj.insert("establishes_ownership".into(), json!(false));
        obj.insert(
            "proposed_claim_non_authoritative".into(),
            json!(req.proposed_claim),
        );
    }
    Ok(out)
}

pub fn ibc_ack(req: IbcAckRequest) -> Result<Value> {
    ibc_ack_with_client_context(req, false)
}

pub(crate) fn ibc_ack_with_client_context(req: IbcAckRequest, via_mcp: bool) -> Result<Value> {
    let project = normalize_ibc_token(&req.project, "project")?;
    let to = normalize_ibc_token(&req.to, "to")?;
    reject_ibc_preference_labels(&req.labels, req.classification.as_ref())?;

    let exp_sha = req.target_record_sha256.trim().to_ascii_lowercase();
    if exp_sha.len() != 64 || !exp_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "TARGET_DIGEST_MISMATCH: ibc ack requires exact 64-hex target_record_sha256".into(),
        );
    }

    let _ = try_fast_forward_main_from_remote(req.sync);

    let base = revision("HEAD")?;
    let target_rev = revision(&req.target_revision)?;
    if git(&["merge-base", "--is-ancestor", &target_rev, &base], &[]).is_err() {
        return Err(
            "CROSS_STORE_OR_UNRELATED_REVISION: target_revision is not on accepted history".into(),
        );
    }
    let target_snap_at_pin = Snapshot::load(&target_rev)?;
    let pin_digest = crate::retrieval::record_digest(&target_snap_at_pin, req.target_node_id)?;
    if pin_digest != exp_sha {
        return Err(
            "TARGET_DIGEST_MISMATCH: target_record_sha256 does not match target_node_id at target_revision"
                .into(),
        );
    }

    let base_snap = Snapshot::load(&base)?;
    let root = crate::bitemporal::logical_assertion_root(&base_snap.graph, req.target_node_id);
    if crate::bitemporal::is_withdrawn_current(&base_snap.graph, req.target_node_id)
        || base_snap.graph.nodes.values().any(|n| {
            n.edges.iter().any(|e| {
                (e.target == req.target_node_id || e.target == root) && e.kind == "withdraws"
            })
        })
    {
        return Err(
            "STALE_ACK_TARGET_WITHDRAWN: cannot acknowledge a withdrawn message revision".into(),
        );
    }
    if base_snap.graph.nodes.values().any(|n| {
        n.edges.iter().any(|e| {
            (e.target == req.target_node_id || e.target == root)
                && crate::edges::EdgeKind::classify(&e.kind).is_supersession()
        })
    }) {
        return Err(
            "STALE_ACK_TARGET_SUPERSEDED: target message revision was superseded; inspect and acknowledge the current revision instead"
                .into(),
        );
    }
    let base_digest = crate::retrieval::record_digest(&base_snap, req.target_node_id)?;
    if base_digest != exp_sha {
        return Err(
            "TARGET_DIGEST_MISMATCH: target record bytes changed since target_revision".into(),
        );
    }

    let ts = req.time.unwrap_or_else(now_unix);
    let renamed_entity_link = check_ibc_target_recipient_continuity(
        &base_snap,
        &base,
        &project,
        req.target_node_id,
        &to,
        req.recipient_ref.as_deref(),
        ts,
    )?;

    let mut labels = vec![
        format!("project:{project}"),
        format!("to:{to}"),
        "ibc:ack".to_string(),
    ];
    if let Some(ref rref) = req.recipient_ref {
        let clean = normalize_ibc_token(rref, "recipient_ref")?;
        let clean = clean.strip_prefix("entity:").unwrap_or(&clean);
        labels.push(format!("recipient-ref:{clean}"));
    }
    if let Some(ref role) = req.role {
        let clean = normalize_ibc_token(role, "role")?;
        labels.push(format!("role:{clean}"));
    }
    for extra in &req.labels {
        let clean = extra.trim();
        if !clean.is_empty() && !labels.iter().any(|l| l.eq_ignore_ascii_case(clean)) {
            labels.push(clean.to_string());
        }
    }

    let ack_text = req
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "Acknowledged receipt of node {} at revision {} (sha256 {}). Receipt only; no authority grant.",
                req.target_node_id,
                &target_rev[..12.min(target_rev.len())],
                &exp_sha[..16]
            )
        });

    let edge = Edge {
        kind: "acknowledges".to_string(),
        target: req.target_node_id,
        reason: Some("exact_revision_receipt_acknowledgment".to_string()),
        asserted_by: req.source.clone(),
        evidence_ref: Some(format!(
            "ibc-ack:node:{}:sha256:{}",
            req.target_node_id, exp_sha
        )),
        source_revision: Some(target_rev.clone()),
    };

    let rem = ScopedRememberRequest {
        text: ack_text,
        source: req.source,
        labels,
        time: Some(ts),
        classification: req.classification,
        links: vec![edge],
        destination: req.destination,
        expected_store_id: req.expected_store_id,
        audience: req.audience,
        store_kind: req.store_kind,
        sync: req.sync,
        no_pr: req.no_pr,
        ..Default::default()
    };

    let mut out = remember_attempt_with_opts(
        &rem,
        3,
        via_mcp,
        RememberLinkOpts {
            allow_superseded_reply_target: false,
            allow_renamed_entity_link: renamed_entity_link,
        },
    )?;

    let final_rev = out["accepted_revision"]
        .as_str()
        .or_else(|| out["head"].as_str())
        .or_else(|| out["pending_commit"].as_str())
        .map(str::to_owned);
    let final_node_id = out["node_ids"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let evidence = match (final_node_id, final_rev.as_deref()) {
        (Some(nid), Some(r)) => Snapshot::load(r)
            .ok()
            .and_then(|s| publication_evidence(&s, r, nid).ok()),
        _ => None,
    };

    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "schema_version".into(),
            json!(crate::ibc::IBC_SCHEMA_VERSION),
        );
        obj.insert("project".into(), json!(project));
        obj.insert("recipient".into(), json!(to));
        obj.insert("acknowledged_node_id".into(), json!(req.target_node_id));
        obj.insert("acknowledged_revision".into(), json!(target_rev));
        obj.insert("acknowledged_record_sha256".into(), json!(exp_sha));
        obj.insert("exact_revision_bound".into(), json!(true));
        obj.insert("means_receipt_only".into(), json!(true));
        obj.insert("implies_agreement".into(), json!(false));
        obj.insert("implies_action".into(), json!(false));
        obj.insert("grants_authority".into(), json!(false));
        obj.insert("establishes_ownership".into(), json!(false));
        obj.insert("evidence".into(), json!(evidence));
    }
    Ok(out)
}

pub fn ibc_inbox(req: crate::ibc::IbcInboxRequest) -> Result<Value> {
    let (tip, source) = resolve_ibc_snapshot(req.online)?;
    crate::ibc::ibc_inbox(&req, &tip, source, store_binding()?)
}

pub fn ibc_thread(req: crate::ibc::IbcThreadRequest) -> Result<Value> {
    let (tip, source) = resolve_ibc_snapshot(req.online)?;
    crate::ibc::ibc_thread(&req, &tip, source, store_binding()?)
}

pub fn ibc_cursor_get(req: crate::ibc::IbcCursorGetRequest) -> Result<Value> {
    crate::ibc::ibc_cursor_get(&req, store_binding()?)
}

pub fn ibc_cursor_set(req: crate::ibc::IbcCursorSetRequest) -> Result<Value> {
    let (tip, _) = resolve_ibc_snapshot(false)?;
    crate::ibc::ibc_cursor_set(&req, &tip, store_binding()?)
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
            if content_ref.is_empty()
                || content_ref.contains("..")
                || !content_ref.starts_with("note-data/")
            {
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
    let applicability = snap
        .as_ref()
        .map(crate::retrieval::record_applicability_reader);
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
            if crate::bitemporal::is_withdrawn_current(&s.graph, root_id) {
                continue;
            }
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
        // Label read-time applicability on raw matches without altering #230 ranking (#170 / #243).
        let (
            match_applicability,
            match_is_superseded,
            match_superseded_by,
            match_disputed_with,
            match_app_uncertain,
        ) = match (canonical_id, &snap, &applicability) {
            (Some(nid), Some(ref s), Some(resolve)) => {
                let raw_app = resolve(nid);
                if matches!(
                    raw_app["current_applicability"].as_str(),
                    Some("withdrawn" | "unsupported_for_current_use")
                ) {
                    continue;
                }
                let raw_sups: Vec<u32> = raw_app["superseded_by"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_u64().map(|x| x as u32))
                            .collect()
                    })
                    .unwrap_or_default();
                let raw_disps: Vec<u32> = raw_app["disputed_with"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_u64().map(|x| x as u32))
                            .collect()
                    })
                    .unwrap_or_default();
                let permitted_in_filter = |id: u32| -> bool {
                    let Some(r) = s.records.get(&id) else {
                        return false;
                    };
                    r.payload != "[REDACTED]"
                        && !crate::bitemporal::is_withdrawn_current(&s.graph, id)
                        && predicate.as_ref().is_none_or(|p| p.matches(r.metadata))
                };
                let permitted_sups: Vec<u32> = raw_sups
                    .iter()
                    .copied()
                    .filter(|&x| permitted_in_filter(x))
                    .collect();
                let hidden_sup = !raw_sups.is_empty() && permitted_sups.is_empty();
                let permitted_disps: Vec<u32> = raw_disps
                    .iter()
                    .copied()
                    .filter(|&x| permitted_in_filter(x))
                    .collect();
                let app_label = if hidden_sup {
                    "uncertain"
                } else if raw_app["current_applicability"] == "superseded" {
                    "historical_superseded"
                } else if !permitted_disps.is_empty() {
                    "disputed"
                } else {
                    match raw_app["current_applicability"].as_str() {
                        Some("redacted") => "redacted",
                        Some("disputed") => "disputed",
                        _ => "current",
                    }
                };
                (
                    app_label,
                    app_label == "historical_superseded",
                    permitted_sups,
                    permitted_disps,
                    hidden_sup,
                )
            }
            _ => ("current", false, Vec::new(), Vec::new(), false),
        };
        matches.push(json!({
            "node_id": canonical_id,
            "matched_chunk_id": if canonical_id != id { json!(id) } else { Value::Null },
            "text": payload,
            "overflow_verified": overflow_sha.is_some(),
            "overflow_sha256": overflow_sha,
            "score": hit.get("score").cloned().unwrap_or(Value::Null),
            "applicability": match_applicability,
            "applicability_uncertain": match_app_uncertain,
            "is_superseded": match_is_superseded,
            "superseded_by": match_superseded_by,
            "disputed_with": match_disputed_with,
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
        "current_answer_source": "evidence.remembered_facts",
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
        "next_action": "Use evidence.remembered_facts for current applicability; raw matches preserve historical relevance and label superseded records."
    }))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviseRequest {
    #[serde(default)]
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

/// Extended `revise` request carrying `#171` versioned expected-pin aliases, `#168`
/// linked evidence, and explicit owner preference-promotion authorization while
/// preserving 100% struct-literal compatibility for `ReviseRequest`.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedReviseRequest {
    #[serde(default)]
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_store: Option<String>,
    #[serde(default)]
    pub expected_record_sha256: Option<String>,
    #[serde(default)]
    pub target_id: Option<u32>,
    #[serde(default)]
    pub query: Option<String>,
    pub new_text: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub links: Vec<Edge>,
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
    #[serde(default)]
    pub owner_authorized: bool,
    #[serde(default)]
    pub owner_authorization: Option<OwnerAuthorization>,
}

impl From<ReviseRequest> for ScopedReviseRequest {
    fn from(r: ReviseRequest) -> Self {
        Self {
            expected: r.expected,
            expected_revision: None,
            expected_version: None,
            expected_store: None,
            expected_record_sha256: None,
            target_id: r.target_id,
            query: r.query,
            new_text: r.new_text,
            reason: r.reason,
            evidence_ref: None,
            links: Vec::new(),
            source: r.source,
            labels: r.labels,
            classification: r.classification,
            sync: r.sync,
            no_pr: r.no_pr,
            revision: r.revision,
            destination: r.destination,
            expected_store_id: r.expected_store_id,
            audience: r.audience,
            store_kind: r.store_kind,
            owner_authorized: false,
            owner_authorization: None,
        }
    }
}

impl ScopedReviseRequest {
    fn to_base_request(&self) -> ReviseRequest {
        ReviseRequest {
            expected: self.expected.clone(),
            target_id: self.target_id,
            query: self.query.clone(),
            new_text: self.new_text.clone(),
            reason: self.reason.clone(),
            source: self.source.clone(),
            labels: self.labels.clone(),
            classification: self.classification.clone(),
            sync: self.sync,
            no_pr: self.no_pr,
            revision: self.revision.clone(),
            destination: self.destination.clone(),
            expected_store_id: self.expected_store_id.clone(),
            audience: self.audience.clone(),
            store_kind: self.store_kind,
        }
    }
}

/// Handle "Actually that changed": resolve target note, record a superseding revision
/// preserving full lineage and history.
pub fn revise(req: ReviseRequest) -> Result<Value> {
    revise_scoped(req.into())
}

pub fn revise_scoped(req: ScopedReviseRequest) -> Result<Value> {
    revise_scoped_with_client_context(req, false)
}

pub(crate) fn revise_scoped_with_client_context(
    req: ScopedReviseRequest,
    via_mcp: bool,
) -> Result<Value> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("revise")? {
        return revise_via_backend(cloud.as_ref(), &req.to_base_request());
    }

    // Unconditional pre-publication sensitive-input & untrusted-instruction gate BEFORE
    // target resolution or any Git mutation (#171).
    {
        let mut authored_values: Vec<&str> = vec![req.new_text.as_str()];
        if let Some(r) = req.reason.as_deref() {
            authored_values.push(r);
        }
        if let Some(er) = req.evidence_ref.as_deref() {
            authored_values.push(er);
        }
        for lbl in &req.labels {
            authored_values.push(lbl.as_str());
        }
        for edge in &req.links {
            if let Some(r) = edge.reason.as_deref() {
                authored_values.push(r);
            }
            if let Some(ab) = edge.asserted_by.as_deref() {
                authored_values.push(ab);
            }
            if let Some(er) = edge.evidence_ref.as_deref() {
                authored_values.push(er);
            }
        }
        if let Some(grant) = req.owner_authorization.as_ref() {
            authored_values.push(grant.owner_id.as_str());
            if let Some(aref) = grant.approval_ref.as_deref() {
                authored_values.push(aref);
            }
        }
        crate::scoped_edits::validate_safe_authored_inputs(
            &authored_values,
            req.source.as_deref(),
            req.evidence_ref.as_deref(),
        )?;
    }

    // Fail closed on destination binding BEFORE resolving targets or mutating Git (#194).
    let bound_store = store_binding()?;
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(bound_store.clone());
    let eff_expected_store_id = req
        .expected_store_id
        .as_deref()
        .or(req.expected_store.as_deref());
    crate::shared_domain::validate_destination_binding(
        &binding_ctx,
        req.destination.as_ref(),
        req.store_kind,
        eff_expected_store_id,
        req.audience.as_deref(),
    )?;

    let has_any_expected_pin = req.expected.is_some()
        || req.expected_revision.is_some()
        || req.expected_version.is_some()
        || req.expected_record_sha256.is_some();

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
                "review_required": false,
                "auto_update_permitted": false,
                "review_candidates": [],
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
        let id = matches[0]
            .get("node_id")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .ok_or_else(|| "matched note missing node_id".to_string())?;
        if !has_any_expected_pin {
            let record_sha256 = matches[0]
                .get("record_sha256")
                .cloned()
                .unwrap_or(Value::Null);
            let expected_pin = bound_store.as_deref().map(|s| {
                json!({
                    "store": s,
                    "revision": resolved_rev,
                    "node_id": id,
                    "record_sha256": record_sha256,
                })
            });
            return Ok(json!({
                "status": "abstained",
                "abstention_reason": "confirm_target_version",
                "review_required": true,
                "auto_update_permitted": false,
                "match_kind": "near_match_review_candidate",
                "review_candidates": [{
                    "node_id": id,
                    "revision": resolved_rev,
                    "store": bound_store,
                    "record_sha256": record_sha256,
                    "score": matches[0].get("score").cloned().unwrap_or(Value::Null),
                    "labels": matches[0].get("labels").cloned().unwrap_or_else(|| json!([])),
                    "source": matches[0].get("source").cloned().unwrap_or(Value::Null),
                    "text": matches[0].get("text").cloned().unwrap_or(Value::Null),
                    "match_kind": "near_match_review_candidate",
                    "auto_update_permitted": false,
                    "expected_pin": expected_pin
                }],
                "retry_safe": true,
                "human_decision_required": true,
                "next_action": "A near match is a review candidate, not permission to update. Review the candidate and resubmit with explicit target_id and expected version pin."
            }));
        }
        (id, resolved_rev)
    } else {
        return Err("revise requires either target_id or query".into());
    };

    // If connected and `source_rev` (e.g. remote_main) is a clean fast-forward ahead of HEAD,
    // advance local `main` when either HEAD does not yet have `target_id` OR this edit carries
    // a versioned `expected` pin (so stale-reader conflict detection sees the live remote tip).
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
                if (has_any_expected_pin || !head_has_target) && target_at_source {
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
    let saved = remember_scoped_with_client_context(
        ScopedRememberRequest {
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
            links: req.links,
            preview: false,
            approval: None,
            expected: req.expected,
            expected_revision: req.expected_revision,
            expected_version: req.expected_version,
            expected_store: req.expected_store,
            expected_record_sha256: req.expected_record_sha256,
            no_pr: req.no_pr,
            destination: req.destination,
            expected_store_id: req.expected_store_id,
            audience: req.audience,
            store_kind: req.store_kind,
            supersedes_reason: req.reason,
            evidence_ref: req.evidence_ref,
            asserted_by,
            source_revision: Some(source_rev),
            source_time: None,
            owner_authorized: req.owner_authorized,
            owner_authorization: req.owner_authorization,
        },
        via_mcp,
    )?;

    if saved["status"] == "conflict" {
        return Ok(saved);
    }
    Ok(json!({
        "status": "ok",
        "lifecycle_operation": "revision_supersession",
        "superseded_node_id": target_id,
        "lineage_preserved": true,
        "durability_state": saved.get("durability_state").cloned().unwrap_or(Value::Null),
        "remote_verified": saved.get("remote_verified").cloned().unwrap_or(Value::Bool(false)),
        "head": saved.get("head").cloned().unwrap_or(Value::Null),
        "rebased_from_revision": saved.get("rebased_from_revision").cloned().unwrap_or(Value::Null),
        "pending_commit": saved.get("pending_commit").cloned().unwrap_or(Value::Null),
        "branch": saved.get("branch").cloned().unwrap_or(Value::Null),
        "sync": saved.get("sync").cloned().unwrap_or(Value::Null),
        "accepted_revision": saved["accepted_revision"],
        "owner_authorization": saved.get("owner_authorization").cloned().unwrap_or(Value::Null),
        "result": saved,
        "retry_safe": true,
        "human_decision_required": saved["human_decision_required"]
    }))
}

/// Request to withdraw exactly one logical assertion (including all of its chunks and
/// derived views) while preserving unrelated assertions and Git history (#171).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawRequest {
    pub target_id: u32,
    pub reason: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub asserted_by: Option<String>,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_store: Option<String>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub expected_record_sha256: Option<String>,
    #[serde(default)]
    pub destination: Option<crate::shared_domain::DestinationSpec>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub store_kind: Option<crate::shared_domain::StoreKind>,
    #[serde(default)]
    pub owner_authorized: bool,
    #[serde(default)]
    pub owner_authorization: Option<OwnerAuthorization>,
    #[serde(default)]
    pub derived_view_path: Option<String>,
    #[serde(default)]
    pub time: Option<u64>,
    #[serde(default)]
    pub sync: Option<bool>,
    #[serde(default)]
    pub no_pr: bool,
}

pub fn withdraw(req: WithdrawRequest) -> Result<Value> {
    withdraw_with_client_context(req, false)
}

pub(crate) fn withdraw_with_client_context(req: WithdrawRequest, via_mcp: bool) -> Result<Value> {
    withdraw_attempt(&req, 2, via_mcp)
}

fn withdraw_attempt(req: &WithdrawRequest, retries: usize, via_mcp: bool) -> Result<Value> {
    // Refuse writes if remote is public DecapodLabs/memoria.
    if let Ok(remote_bytes) = git(&["remote", "get-url", "origin"], &[]) {
        let remote_url = String::from_utf8_lossy(&remote_bytes).trim().to_string();
        if is_public_memoria_url(&remote_url) {
            return Err(
                "refusing to write withdrawal in a clone pointing at public DecapodLabs/memoria"
                    .into(),
            );
        }
    }

    let bound_store = store_binding()?;
    let binding_ctx = crate::shared_domain::read_local_store_binding_context(bound_store.clone());
    let eff_expected_store_id = req
        .expected_store_id
        .as_deref()
        .or(req.expected_store.as_deref());
    let destination_binding = crate::shared_domain::validate_destination_binding(
        &binding_ctx,
        req.destination.as_ref(),
        req.store_kind,
        eff_expected_store_id,
        req.audience.as_deref(),
    )?;

    let eff_expected = crate::scoped_edits::resolve_expected_record(
        req.expected.as_ref(),
        Some(req.target_id),
        req.expected_revision.as_deref(),
        req.expected_version.as_deref(),
        req.expected_store.as_deref(),
        req.expected_record_sha256.as_deref(),
        bound_store.as_deref(),
    )?;

    if eff_expected.is_some() && retries == 2 {
        let _ = try_fast_forward_main_from_remote(req.sync);
    }

    let base = revision("HEAD")?;
    let actor = req
        .asserted_by
        .clone()
        .or_else(|| req.source.clone())
        .unwrap_or_else(|| "owner-withdrawal".to_string());
    let ts = req.time.unwrap_or_else(now_unix);
    let digest = sha256_hex(
        format!(
            "withdraw:{base}:{}:{}:{actor}",
            req.target_id,
            req.reason.trim()
        )
        .as_bytes(),
    );
    let branch = format!("withdraw-{}", &digest[..20]);
    let pending_ref = format!("refs/heads/memoria/{branch}");

    let local_req = crate::scoped_edits::LocalWithdrawRequest {
        base: base.clone(),
        branch: branch.clone(),
        target_id: req.target_id,
        reason: req.reason.clone(),
        actor: Some(actor),
        evidence_ref: req.evidence_ref.clone(),
        expected: eff_expected.clone(),
        owner_authorized: req.owner_authorized,
        owner_authorization: req.owner_authorization.clone(),
        via_mcp,
        time_unix: Some(ts),
    };

    let mut local_out = crate::scoped_edits::withdraw_logical_assertion_local(
        &local_req,
        bound_store.as_deref(),
        binding_ctx.configured_store_id_raw.as_deref(),
    )?;
    if local_out["status"] == "conflict" {
        return Ok(local_out);
    }

    let root_id = local_out["logical_root_id"]
        .as_u64()
        .map(|v| v as u32)
        .unwrap_or(req.target_id);
    let withdrawn_ids: Vec<u32> = local_out["withdrawn_node_ids"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_else(|| vec![root_id]);
    let pending_commit = local_out["commit"].as_str().unwrap_or(&base).to_string();
    let already_withdrawn = local_out["already_withdrawn"].as_bool().unwrap_or(false);

    let do_sync = req.sync.unwrap_or(true);
    let mut sync_out = Value::Null;
    let mut durability_state = if already_withdrawn {
        "local"
    } else {
        "pending"
    };
    let mut accepted_revision = None;
    let mut remote_verified = false;
    let mut head = revision("HEAD").unwrap_or_else(|_| base.clone());

    if do_sync && !already_withdrawn {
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
        let pinned_target = eff_expected.as_ref().map(|e| e.node_id).or(Some(root_id));
        sync_out = sync_with_policy_pinned(&overrides, !req.no_pr, pinned_target)
            .unwrap_or_else(|e| json!({"status":"deferred","reason":e}));
        head = revision("HEAD")?;
        let shared = cfg.auto_push && crate::config::remote_url(&cfg.remote)?.is_some();
        durability_state = "pending";
        if shared && sync_out["branch"] == "main" {
            if let Some(tip) = sync_out["accepted_revision"]
                .as_str()
                .or_else(|| sync_out["merged_revision"].as_str())
            {
                if Snapshot::load(tip)
                    .ok()
                    .is_some_and(|s| crate::bitemporal::is_withdrawn_current(&s.graph, root_id))
                {
                    accepted_revision = Some(tip.to_owned());
                    durability_state = "durable";
                    remote_verified = true;
                }
            }
        } else if !shared
            && Snapshot::load(&head)
                .ok()
                .is_some_and(|s| crate::bitemporal::is_withdrawn_current(&s.graph, root_id))
        {
            durability_state = "local";
        }

        let tip = revision(&format!("refs/remotes/{}/main", cfg.remote)).ok();
        if let Some(tip) = tip {
            if retries > 0
                && shared
                && !remote_verified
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
                if git(&["merge-base", "--is-ancestor", &parent, &tip], &[]).is_ok()
                    && crate::sync::verify_data_only(&parent, &pending_commit).is_ok()
                {
                    let backup = format!("refs/memoria-retry/{pending_commit}");
                    git(&["update-ref", &backup, &pending_commit], &[])?;
                    if head == pending_commit {
                        crate::sync::advance_branch("main", &head, &tip)?;
                    }
                    let _ = git(&["update-ref", "-d", &pending_ref, &pending_commit], &[]);
                    let result = withdraw_attempt(req, retries - 1, via_mcp)?;
                    if result["remote_verified"] == true || result["status"] == "conflict" {
                        let _ = git(&["update-ref", "-d", &backup, &pending_commit], &[]);
                    }
                    return Ok(result);
                }
            }
        }
    }

    // Refresh disposable derived index automatically if one already exists in this store.
    let derived_index_refreshed = if crate::archive::memoria_derived_dir()
        .map(|d| d.join("index").is_dir() || d.join("state.json").exists())
        .unwrap_or(false)
    {
        build_index(&head, DEFAULT_PARTITION_WINDOW_SECS).is_ok()
    } else {
        false
    };

    // Immediately revoke the withdrawn logical assertion + every chunk in any caller-supplied
    // offline derived view store so cached answers cannot resurrect withdrawn assertions (#171).
    let mut derived_view_updated = false;
    if let Some(view_path) = req.derived_view_path.as_deref() {
        for &mid in &withdrawn_ids {
            crate::derived_views::handle_derived_view(
                &crate::derived_views::DerivedViewRequest::RevokeSource {
                    view_path: view_path.to_owned(),
                    source_or_origin: format!("node:{mid}"),
                },
            )?;
            derived_view_updated = true;
        }
    }

    if let Some(obj) = local_out.as_object_mut() {
        obj.insert("head".into(), json!(head));
        obj.insert("pending_commit".into(), json!(pending_commit));
        obj.insert("accepted_revision".into(), json!(accepted_revision));
        obj.insert("durability_state".into(), json!(durability_state));
        obj.insert("remote_verified".into(), json!(remote_verified));
        obj.insert("destination_binding".into(), destination_binding);
        obj.insert(
            "derived_index_refreshed".into(),
            json!(derived_index_refreshed),
        );
        obj.insert("derived_view_updated".into(), json!(derived_view_updated));
        obj.insert("sync".into(), sync_out);
        obj.insert("retry_safe".into(), json!(true));
    }
    Ok(local_out)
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
    let withdrawal_detail = match snap.graph.bitemporal.get(&canonical_id).map(|b| &b.status) {
        Some(crate::bitemporal::GuidanceStatus::Withdrawn {
            withdrawn_at,
            reason,
            withdrawn_by,
        }) => json!({
            "withdrawn": true,
            "withdrawn_at": withdrawn_at,
            "reason": reason,
            "withdrawn_by": withdrawn_by,
            "original_bytes_preserved": d.payload != "[REDACTED]",
            "is_hard_redaction": false
        }),
        _ => Value::Null,
    };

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
        "lifecycle_kind": applicability["current_applicability"],
        "withdrawal": withdrawal_detail,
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
    let allowed_signers_path = crate::upgrade::local_signers_file("memoria.writerAllowedSigners")?;
    let allowed_signers_sha256 = allowed_signers_path
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| sha256_hex(&bytes));
    let agent_bindings_path = crate::upgrade::local_signers_file("memoria.agentIdentityBindings")?;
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
            crate::storage_backend::LedgerAppendRequest::new(
                req.ledger_name,
                req.entry_kind,
                bytes,
            )?
        }
        (None, Some(val)) => crate::storage_backend::LedgerAppendRequest::from_json(
            req.ledger_name,
            req.entry_kind,
            val,
        )?,
        _ => {
            return Err(
                "ledger append requires exactly one of 'payload_b64' or 'payload_json'".into(),
            )
        }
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

/// Shared UTF-8 byte-boundary payload preparation for Glacier v2 backend capture & revision (#311).
fn prepare_v2_payload_and_overflow(full_text: &str) -> Result<(String, Option<(String, Vec<u8>)>)> {
    let decomp = crate::composition::decompose_faithful_payload_utf8(
        full_text,
        crate::composition::DecompositionKind::JointlyNecessaryFragments,
    )?;
    let inline = decomp.datagram_slices[0].clone();
    if decomp.requires_overflow {
        Ok((
            inline,
            Some((decomp.full_payload_sha256, full_text.as_bytes().to_vec())),
        ))
    } else {
        Ok((inline, None))
    }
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
    let mut authored_values: Vec<&str> = vec![body_text];
    if let Some(t) = req.title.as_deref() {
        authored_values.push(t);
    }
    if let Some(u) = req.url.as_deref() {
        authored_values.push(u);
    }
    for lbl in &req.labels {
        authored_values.push(lbl.as_str());
    }
    crate::scoped_edits::validate_safe_authored_inputs(
        &authored_values,
        req.source.as_deref(),
        None,
    )?;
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
    let full_text = match req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(t) if !body_text.starts_with(t) => format!("{t}: {body_text}"),
        _ => body_text.to_owned(),
    };
    let (inline_payload, overflow_prepared) = prepare_v2_payload_and_overflow(&full_text)?;
    let overflow_bytes = overflow_prepared.as_ref().map(|(_, b)| b.as_slice());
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
    let receipt = backend.put_v2_record(writer_id, rec, overflow_bytes, &hints, "agent")?;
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
    let mut matches: Vec<Value> = Vec::with_capacity(hits.len());
    for r in hits {
        let full_text = match r.overflow_sha256.as_deref() {
            Some(sha) if !r.redacted => {
                let bytes = backend.get_overflow_blob_verified(sha)?;
                if bytes.len() as u64 != r.overflow_len {
                    return Err(format!(
                        "MEMORIA_OVERFLOW_CORRUPT: length mismatch for {sha}: expected {}, got {}",
                        r.overflow_len,
                        bytes.len()
                    ));
                }
                String::from_utf8(bytes)
                    .map_err(|e| format!("MEMORIA_OVERFLOW_INVALID_UTF8 ({sha}): {e}"))?
            }
            _ => r.payload.clone(),
        };
        matches.push(json!({
            "record_id": r.record_id.to_hex(),
            "payload": r.payload,
            "full_text": full_text,
            "provenance": r.provenance,
            "time_unix": r.time_unix,
            "overflow_sha256": r.overflow_sha256,
            "overflow_len": r.overflow_len,
        }));
    }
    Ok(json!({
        "status": if matches.is_empty() { "abstained" } else { "ok" },
        "backend": backend.backend_kind().as_str(),
        "matches": matches,
    }))
}

/// Backend-agnostic `revise` implementation atomically superseding a Glacier v2 record while
/// preserving complete UTF-8 replacements, clearing stale overflow on short replacements, and
/// leaving the predecessor immutable for historical lookup (#311).
pub fn revise_via_backend(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
    req: &ReviseRequest,
) -> Result<Value> {
    let mut authored_values: Vec<&str> = vec![req.new_text.as_str()];
    if let Some(r) = req.reason.as_deref() {
        authored_values.push(r);
    }
    for lbl in &req.labels {
        authored_values.push(lbl.as_str());
    }
    crate::scoped_edits::validate_safe_authored_inputs(
        &authored_values,
        req.source.as_deref(),
        None,
    )?;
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
    let (inline_payload, overflow_prepared) = prepare_v2_payload_and_overflow(&req.new_text)?;
    next_rec.record_id = new_id;
    next_rec.time_unix = ts;
    next_rec.payload = inline_payload;
    if let Some(ref src) = req.source {
        next_rec.provenance = src.clone();
    }
    let overflow_bytes = match &overflow_prepared {
        Some((sha, bytes)) => {
            next_rec.overflow_sha256 = Some(sha.clone());
            next_rec.overflow_len = bytes.len() as u64;
            Some(bytes.as_slice())
        }
        None => {
            next_rec.overflow_sha256 = None;
            next_rec.overflow_len = 0;
            None
        }
    };
    next_rec.bitemporal = Some(crate::scale_store::GlacierBitemporal {
        valid_from_unix: Some(ts),
        valid_until_unix: None,
        recorded_at_unix: ts,
        status: crate::scale_store::GlacierBitemporalStatus::Active,
        superseded_by: None,
    });
    let hints = crate::storage_backend::RecordIndexHints {
        supersedes_id: Some(target_id.to_hex()),
        extra_terms: req.labels.clone(),
        ..Default::default()
    };
    let receipt = backend.supersede_v2_record(
        "cloud-revise",
        target_id,
        next_rec,
        overflow_bytes,
        &hints,
        "agent",
    )?;
    Ok(json!({
        "status": "ok",
        "backend": backend.backend_kind().as_str(),
        "record_id": receipt.record_id.to_hex(),
        "supersedes_record_id": target_id.to_hex(),
        "overflow_sha256": receipt.overflow_sha256,
        "overflow_len": overflow_prepared.as_ref().map(|(_, b)| b.len()).unwrap_or(0),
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
            let (overflow_b64, full_text) = match rec.overflow_sha256.as_deref() {
                Some(sha) if !rec.redacted => {
                    let bytes = backend.get_overflow_blob_verified(sha)?;
                    if bytes.len() as u64 != rec.overflow_len {
                        return Err(format!(
                            "MEMORIA_OVERFLOW_CORRUPT: length mismatch for {sha}: expected {}, got {}",
                            rec.overflow_len,
                            bytes.len()
                        ));
                    }
                    let txt = String::from_utf8(bytes.clone()).ok();
                    (Some(crate::codec::base64_encode(&bytes)), txt)
                }
                _ => (None, Some(rec.payload.clone())),
            };
            Ok(json!({
                "status": "ok",
                "backend": backend.backend_kind().as_str(),
                "found": true,
                "record": rec,
                "overflow_b64": overflow_b64,
                "full_text": full_text,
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
    serde_json::to_value(report)
        .map_err(|e| format!("serialize cloud-git fetch report failed: {e}"))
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
    serde_json::to_value(report)
        .map_err(|e| format!("serialize cloud-git clone report failed: {e}"))
}

pub fn cloud_git_verify_op(
    backend: &dyn crate::storage_backend::MemoriaStorageBackend,
) -> Result<Value> {
    let report = crate::git_object_store::verify_remote_git_store(backend)?;
    serde_json::to_value(report)
        .map_err(|e| format!("serialize cloud-git verify report failed: {e}"))
}
