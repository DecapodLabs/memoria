//! Tunable Memoria configuration with deterministic 6-level precedence (#52, #78, #79):
//! `default < memoria.json (legacy) < config.toml (Decapod external config) < git config memoria.* < MEMORIA_* env < per-request JSON`
//! plus verified private-remote safety checks, conflict reporting, reversible migration,
//! redacted effective-settings output, and safe read-only retention previews.

use crate::decapod_kernel;
use crate::store::git;
#[cfg(feature = "cloud-dactyl")]
use memoria_core::{
    dactyl_transport::DactylCloudTransport, storage_backend::CloudObjectStoreBackend,
};
use memoria_core::{
    config_routing::{
        detect_container_signer_socket, resolve_backend_routing, CloudCustodyPaths,
        DecapodBackendMode, ResolvedBackendRouting, DEFAULT_CLOUD_ORIGIN,
    },
    storage_backend::{GitFsBackend, MemoriaStorageBackend},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

type Result<T> = std::result::Result<T, String>;

pub const PRECEDENCE: [&str; 6] = [
    "default",
    "memoria.json",
    "config.toml",
    "git_config",
    "env",
    "request",
];

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigOverrides {
    #[serde(default)]
    pub auto_fetch: Option<bool>,
    #[serde(default)]
    pub auto_merge: Option<bool>,
    #[serde(default)]
    pub auto_push: Option<bool>,
    #[serde(default)]
    pub remote: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RetentionConfig {
    /// 0 means keep forever (no retention window).
    pub default_days: u64,
    /// One of: "keep" (default), "archive", "preview".
    pub mode: String,
    /// Always defaults to false; Memoria never silently purges notes or rewrites Git history.
    pub auto_purge: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            default_days: 0,
            mode: "keep".to_string(),
            auto_purge: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UpdatesConfig {
    /// Automatically check for upstream app updates on session start / flywheel.
    pub check_on_session_start: bool,
    /// When true, `memoria auto-update` (and the post-capture sync flywheel) applies verified
    /// updates on the fly without prompting. Defaults to false (notify-only).
    pub auto_apply: bool,
    /// Upstream channel: "main" (default) or "latest".
    pub channel: String,
    /// Application mode: "ff_only" (default) or "branch_only" (for protected branches).
    pub mode: String,
    /// Minimum hours between automatic update checks (0 = check every time).
    pub check_interval_hours: u64,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            check_on_session_start: true,
            auto_apply: false,
            channel: "main".to_string(),
            mode: "ff_only".to_string(),
            check_interval_hours: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldSources {
    pub auto_fetch: &'static str,
    pub auto_merge: &'static str,
    pub auto_push: &'static str,
    pub remote: &'static str,
    pub retention_default_days: &'static str,
    pub retention_mode: &'static str,
    pub retention_auto_purge: &'static str,
    pub updates_check_on_session_start: &'static str,
    pub updates_auto_apply: &'static str,
    pub updates_channel: &'static str,
    pub updates_mode: &'static str,
    pub updates_check_interval_hours: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfigConflict {
    pub key: String,
    pub legacy_value: Value,
    pub config_toml_value: Value,
    pub winner: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectiveConfig {
    pub auto_fetch: bool,
    pub auto_merge: bool,
    pub auto_push: bool,
    pub remote: String,
    pub retention: RetentionConfig,
    pub updates: UpdatesConfig,
    pub conflicts: Vec<ConfigConflict>,
    pub sources: FieldSources,
}

pub fn validate_remote_name(remote: &str) -> Result<()> {
    if remote.is_empty()
        || remote.len() > 64
        || remote.starts_with('-')
        || remote.contains("..")
        || !remote
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid remote name".into());
    }
    Ok(())
}

/// Hard safety gate: never allow personal note pushes to public `DecapodLabs/memoria`.
pub fn is_public_memoria_url(url: &str) -> bool {
    let norm = url
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned();
    norm.ends_with("github.com/decapodlabs/memoria")
        || norm.ends_with("github.com:decapodlabs/memoria")
}

pub fn remote_url(remote: &str) -> Result<Option<String>> {
    validate_remote_name(remote)?;
    match git(&["remote", "get-url", "--", remote], &[]) {
        Ok(bytes) => {
            let s = std::str::from_utf8(&bytes)
                .map_err(|_| "invalid remote url")?
                .trim()
                .to_owned();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
        Err(_) => Ok(None),
    }
}

fn repo_root() -> Option<PathBuf> {
    let raw = git(&["rev-parse", "--show-toplevel"], &[]).ok()?;
    let s = std::str::from_utf8(&raw).ok()?.trim();
    (!s.is_empty()).then(|| PathBuf::from(s))
}

fn read_memoria_json() -> Result<ConfigOverrides> {
    let Some(root) = repo_root() else {
        return Ok(ConfigOverrides::default());
    };
    let path = root.join("memoria.json");
    if !path.exists() {
        return Ok(ConfigOverrides::default());
    }
    let bytes = fs::read(&path).map_err(|e| format!("failed to read memoria.json: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid memoria.json: {e}"))
}

fn read_external_config_via_decapod(include_values: bool) -> Result<Option<Value>> {
    let Some(root) = repo_root() else {
        return Ok(None);
    };
    let has_decapod_cfg = root.join(".decapod/config.toml").is_file();
    let has_root_cfg = root.join("config.toml").exists();
    if !has_decapod_cfg && !has_root_cfg {
        return Ok(None);
    }
    let report = match decapod_kernel::external_config(include_values, !include_values, None) {
        Ok(val) => val,
        Err(err) if !has_root_cfg && err.starts_with("KERNEL_UNSUPPORTED:") => {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let entry = report["entries"]
        .as_array()
        .and_then(|arr| arr.first())
        .cloned();
    Ok(entry)
}

fn parse_bool_str(val: &str) -> Result<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean config value '{val}'")),
    }
}

fn git_config_bool(key: &str) -> Result<Option<bool>> {
    match git(&["config", "--get", key], &[]) {
        Ok(bytes) => {
            let s = std::str::from_utf8(&bytes).map_err(|_| "invalid git config")?;
            Ok(Some(parse_bool_str(s)?))
        }
        Err(_) => Ok(None),
    }
}

fn git_config_str(key: &str) -> Result<Option<String>> {
    match git(&["config", "--get", key], &[]) {
        Ok(bytes) => {
            let s = std::str::from_utf8(&bytes)
                .map_err(|_| "invalid git config")?
                .trim()
                .to_owned();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
        Err(_) => Ok(None),
    }
}

fn env_bool(name: &str) -> Result<Option<bool>> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(parse_bool_str(&v)?)),
        _ => Ok(None),
    }
}

fn env_str(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub fn resolve(request: &ConfigOverrides) -> Result<EffectiveConfig> {
    let mut cfg = EffectiveConfig {
        auto_fetch: true,
        auto_merge: true,
        auto_push: true,
        remote: "origin".into(),
        retention: RetentionConfig::default(),
        updates: UpdatesConfig::default(),
        conflicts: Vec::new(),
        sources: FieldSources {
            auto_fetch: "default",
            auto_merge: "default",
            auto_push: "default",
            remote: "default",
            retention_default_days: "default",
            retention_mode: "default",
            retention_auto_purge: "default",
            updates_check_on_session_start: "default",
            updates_auto_apply: "default",
            updates_channel: "default",
            updates_mode: "default",
            updates_check_interval_hours: "default",
        },
    };

    // Level 2: legacy memoria.json
    let file_cfg = read_memoria_json()?;
    if let Some(v) = file_cfg.auto_fetch {
        cfg.auto_fetch = v;
        cfg.sources.auto_fetch = "memoria.json";
    }
    if let Some(v) = file_cfg.auto_merge {
        cfg.auto_merge = v;
        cfg.sources.auto_merge = "memoria.json";
    }
    if let Some(v) = file_cfg.auto_push {
        cfg.auto_push = v;
        cfg.sources.auto_push = "memoria.json";
    }
    if let Some(ref v) = file_cfg.remote {
        cfg.remote = v.clone();
        cfg.sources.remote = "memoria.json";
    }

    // Level 3: root config.toml via Decapod external config contract (#2602, #78)
    if let Some(ext_entry) = read_external_config_via_decapod(true)? {
        if ext_entry["status"].as_str() == Some("present") {
            if let Some(values) = ext_entry.get("values") {
                if let Some(sync_tbl) = values.get("sync").and_then(Value::as_object) {
                    if let Some(v) = sync_tbl.get("auto_fetch").and_then(Value::as_bool) {
                        if let Some(legacy) = file_cfg.auto_fetch {
                            if legacy != v {
                                cfg.conflicts.push(ConfigConflict {
                                    key: "sync.auto_fetch".into(),
                                    legacy_value: json!(legacy),
                                    config_toml_value: json!(v),
                                    winner: "config.toml",
                                });
                            }
                        }
                        cfg.auto_fetch = v;
                        cfg.sources.auto_fetch = "config.toml";
                    }
                    if let Some(v) = sync_tbl.get("auto_merge").and_then(Value::as_bool) {
                        if let Some(legacy) = file_cfg.auto_merge {
                            if legacy != v {
                                cfg.conflicts.push(ConfigConflict {
                                    key: "sync.auto_merge".into(),
                                    legacy_value: json!(legacy),
                                    config_toml_value: json!(v),
                                    winner: "config.toml",
                                });
                            }
                        }
                        cfg.auto_merge = v;
                        cfg.sources.auto_merge = "config.toml";
                    }
                    if let Some(v) = sync_tbl.get("auto_push").and_then(Value::as_bool) {
                        if let Some(legacy) = file_cfg.auto_push {
                            if legacy != v {
                                cfg.conflicts.push(ConfigConflict {
                                    key: "sync.auto_push".into(),
                                    legacy_value: json!(legacy),
                                    config_toml_value: json!(v),
                                    winner: "config.toml",
                                });
                            }
                        }
                        cfg.auto_push = v;
                        cfg.sources.auto_push = "config.toml";
                    }
                    if let Some(v) = sync_tbl.get("remote").and_then(Value::as_str) {
                        if let Some(ref legacy) = file_cfg.remote {
                            if legacy != v {
                                cfg.conflicts.push(ConfigConflict {
                                    key: "sync.remote".into(),
                                    legacy_value: json!(legacy),
                                    config_toml_value: json!(v),
                                    winner: "config.toml",
                                });
                            }
                        }
                        cfg.remote = v.to_owned();
                        cfg.sources.remote = "config.toml";
                    }
                }
                if let Some(ret_tbl) = values.get("retention").and_then(Value::as_object) {
                    if let Some(days) = ret_tbl.get("default_days").and_then(Value::as_u64) {
                        cfg.retention.default_days = days;
                        cfg.sources.retention_default_days = "config.toml";
                    }
                    if let Some(mode) = ret_tbl.get("mode").and_then(Value::as_str) {
                        if !matches!(mode, "keep" | "archive" | "preview") {
                            return Err(format!("invalid retention.mode '{mode}'"));
                        }
                        cfg.retention.mode = mode.to_owned();
                        cfg.sources.retention_mode = "config.toml";
                    }
                    if let Some(auto_purge) = ret_tbl.get("auto_purge").and_then(Value::as_bool) {
                        cfg.retention.auto_purge = auto_purge;
                        cfg.sources.retention_auto_purge = "config.toml";
                    }
                }
                if let Some(upd_tbl) = values.get("updates").and_then(Value::as_object) {
                    if let Some(v) = upd_tbl
                        .get("check_on_session_start")
                        .and_then(Value::as_bool)
                    {
                        cfg.updates.check_on_session_start = v;
                        cfg.sources.updates_check_on_session_start = "config.toml";
                    }
                    if let Some(v) = upd_tbl.get("auto_apply").and_then(Value::as_bool) {
                        cfg.updates.auto_apply = v;
                        cfg.sources.updates_auto_apply = "config.toml";
                    }
                    if let Some(ch) = upd_tbl.get("channel").and_then(Value::as_str) {
                        if !matches!(ch, "main" | "latest") {
                            return Err(format!("invalid updates.channel '{ch}'"));
                        }
                        cfg.updates.channel = ch.to_owned();
                        cfg.sources.updates_channel = "config.toml";
                    }
                    if let Some(mode) = upd_tbl.get("mode").and_then(Value::as_str) {
                        if !matches!(mode, "ff_only" | "branch_only") {
                            return Err(format!("invalid updates.mode '{mode}'"));
                        }
                        cfg.updates.mode = mode.to_owned();
                        cfg.sources.updates_mode = "config.toml";
                    }
                    if let Some(hrs) = upd_tbl.get("check_interval_hours").and_then(Value::as_u64) {
                        cfg.updates.check_interval_hours = hrs;
                        cfg.sources.updates_check_interval_hours = "config.toml";
                    }
                }
            }
        }
    }

    // Level 4: git config memoria.*
    if let Some(v) = git_config_bool("memoria.autoFetch")? {
        cfg.auto_fetch = v;
        cfg.sources.auto_fetch = "git_config";
    }
    if let Some(v) = git_config_bool("memoria.autoMerge")? {
        cfg.auto_merge = v;
        cfg.sources.auto_merge = "git_config";
    }
    if let Some(v) = git_config_bool("memoria.autoPush")? {
        cfg.auto_push = v;
        cfg.sources.auto_push = "git_config";
    }
    if let Some(v) = git_config_str("memoria.remote")? {
        cfg.remote = v;
        cfg.sources.remote = "git_config";
    }

    // Level 5: MEMORIA_* env vars
    if let Some(v) = env_bool("MEMORIA_AUTO_FETCH")? {
        cfg.auto_fetch = v;
        cfg.sources.auto_fetch = "env";
    }
    if let Some(v) = env_bool("MEMORIA_AUTO_MERGE")? {
        cfg.auto_merge = v;
        cfg.sources.auto_merge = "env";
    }
    if let Some(v) = env_bool("MEMORIA_AUTO_PUSH")? {
        cfg.auto_push = v;
        cfg.sources.auto_push = "env";
    }
    if let Some(v) = env_str("MEMORIA_REMOTE") {
        cfg.remote = v;
        cfg.sources.remote = "env";
    }

    // Level 6: per-request JSON overrides
    if let Some(v) = request.auto_fetch {
        cfg.auto_fetch = v;
        cfg.sources.auto_fetch = "request";
    }
    if let Some(v) = request.auto_merge {
        cfg.auto_merge = v;
        cfg.sources.auto_merge = "request";
    }
    if let Some(v) = request.auto_push {
        cfg.auto_push = v;
        cfg.sources.auto_push = "request";
    }
    if let Some(ref v) = request.remote {
        cfg.remote = v.clone();
        cfg.sources.remote = "request";
    }

    validate_remote_name(&cfg.remote)?;
    Ok(cfg)
}

pub fn show_config_view(redacted: bool) -> Result<Value> {
    let routing = resolve_backend_routing_for_cwd()?;
    let cfg = resolve(&ConfigOverrides::default())?;
    let url = remote_url(&cfg.remote)?;
    let public_blocked = url.as_deref().is_some_and(is_public_memoria_url);
    let provenance = read_external_config_via_decapod(false)?;
    let display_url = if redacted {
        url.as_ref().map(|_| "[REDACTED]".to_string())
    } else {
        url
    };
    Ok(json!({
        "auto_fetch": cfg.auto_fetch,
        "auto_merge": cfg.auto_merge,
        "auto_push": cfg.auto_push,
        "remote": cfg.remote,
        "remote_url": display_url,
        "public_push_blocked": public_blocked,
        "retention": cfg.retention,
        "updates": cfg.updates,
        "conflicts": cfg.conflicts,
        "sources": cfg.sources,
        "precedence": PRECEDENCE,
        "authority_boundary": "application_only_no_governance_authority",
        "history_retained_in_git": !routing.mode.is_cloud(),
        "backend_routing": {
            "mode": routing.mode.as_str(),
            "configured_backend": routing.configured_backend,
            "requires_git_gates": routing.mode.requires_git_gates(),
            "cloud_origin": routing.cloud_origin,
            "cloud_repository": routing.cloud_repository,
        },
        "redacted": redacted,
        "external_config_provenance": provenance
    }))
}

/// Resolve `.decapod/config.toml` `[repo].backend` routing starting from the current working directory.
pub fn resolve_backend_routing_for_cwd() -> Result<ResolvedBackendRouting> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    resolve_backend_routing(&cwd)
}

/// Fail-closed cloud routing error with strict separation between missing credentials
/// (`CLOUD_AUTH_REQUIRED`) and unbound transport (`CLOUD_TRANSPORT_UNAVAILABLE`).
/// Never silently falls back to local Git or filesystem.
pub fn fail_closed_cloud_error(routing: &ResolvedBackendRouting, operation: &str) -> String {
    let backend_label = routing.configured_backend.as_deref().unwrap_or("cloud");
    let origin = routing
        .cloud_origin
        .as_deref()
        .unwrap_or(DEFAULT_CLOUD_ORIGIN);
    let repo = routing.cloud_repository.as_deref().unwrap_or("default");

    let has_env_token = std::env::var("DECAPOD_CLOUD_ACCESS_TOKEN")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let has_signer_socket = detect_container_signer_socket().is_some();
    let has_custody = CloudCustodyPaths::discover(origin, repo, &routing.repo_root)
        .ok()
        .is_some_and(|paths| paths.has_any_auth_material());

    if !has_env_token && !has_signer_socket && !has_custody {
        return format!(
            "CLOUD_AUTH_REQUIRED: [repo].backend = \"{backend_label}\" requires authenticated cloud credentials or container signer socket for '{operation}'; refusing silent fallback to local Git/filesystem"
        );
    }

    format!(
        "CLOUD_TRANSPORT_UNAVAILABLE: [repo].backend = \"{backend_label}\" has no bound CloudRpcTransport for '{operation}' (origin={origin}); refusing silent fallback to local Git/filesystem"
    )
}

/// When `[repo].backend = "cloud" | "darkmatter"`, open a live `CloudObjectStoreBackend`
/// backed by `DactylCloudTransport` (failing closed with `CLOUD_AUTH_REQUIRED` or
/// `CLOUD_TRANSPORT_UNAVAILABLE` if credentials or strict DPoP signing are absent — never
/// falling back to local Git or filesystem). When `[repo].backend` is `"local"`, `"state"`,
/// `"sidecar"`, or absent, returns `Ok(None)` so existing local/Git Memoria behavior is untouched.
pub fn open_cloud_storage_backend_if_configured(
    operation: &str,
) -> Result<Option<Box<dyn MemoriaStorageBackend>>> {
    let routing = resolve_backend_routing_for_cwd()?;
    if routing.mode != DecapodBackendMode::CloudObjectStore {
        return Ok(None);
    }
    #[cfg(feature = "cloud-dactyl")]
    {
        let transport = DactylCloudTransport::from_env_or_custody(&routing, None)
            .map_err(|err| format!("{err} (operation={operation})"))?;
        let backend = CloudObjectStoreBackend::new(transport);
        Ok(Some(Box::new(backend)))
    }
    #[cfg(not(feature = "cloud-dactyl"))]
    {
        Err(fail_closed_cloud_error(&routing, operation))
    }
}

/// Guard local Git-native CLI operations that have no direct cloud handler so
/// `[repo].backend = "cloud" | "darkmatter"` fails closed with zero silent fallback.
pub fn ensure_local_or_fail_closed_cloud(operation: &str) -> Result<()> {
    let routing = resolve_backend_routing_for_cwd()?;
    if routing.mode == DecapodBackendMode::CloudObjectStore {
        return Err(fail_closed_cloud_error(&routing, operation));
    }
    Ok(())
}

/// Open the configured `MemoriaStorageBackend` for S3-style `object`, `ledger`, and `archive`
/// CLI operations. Cloud mode constructs `CloudObjectStoreBackend<DactylCloudTransport>` when
/// compiled with `--features cloud-dactyl` (failing closed with `CLOUD_AUTH_REQUIRED` /
/// `CLOUD_TRANSPORT_UNAVAILABLE` otherwise); local modes open `GitFsBackend` scoped to the
/// current store directory.
pub fn open_configured_storage_backend(
    operation: &str,
) -> Result<(ResolvedBackendRouting, Box<dyn MemoriaStorageBackend>)> {
    let routing = resolve_backend_routing_for_cwd()?;
    if routing.mode == DecapodBackendMode::CloudObjectStore {
        #[cfg(feature = "cloud-dactyl")]
        {
            let transport = DactylCloudTransport::from_env_or_custody(&routing, None)
                .map_err(|err| format!("{err} (operation={operation})"))?;
            let backend = CloudObjectStoreBackend::new(transport);
            return Ok((routing, Box::new(backend)));
        }
        #[cfg(not(feature = "cloud-dactyl"))]
        {
            return Err(fail_closed_cloud_error(&routing, operation));
        }
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
    let backend = GitFsBackend::open_repo(&cwd)?;
    Ok((routing, Box::new(backend)))
}

pub fn show_config() -> Result<Value> {
    show_config_view(false)
}

/// Reversibly migrate legacy `memoria.json` into root `config.toml` while preserving
/// `memoria.json` intact and reporting any conflicts.
pub fn migrate_config() -> Result<Value> {
    let root = repo_root().ok_or("migrate-config requires a Git repository")?;
    let legacy_path = root.join("memoria.json");
    let target_path = root.join("config.toml");

    if !legacy_path.is_file() {
        return Ok(json!({
            "status": "no_legacy_config",
            "config_toml_exists": target_path.exists(),
            "reversible": true
        }));
    }

    let legacy = read_memoria_json()?;
    if target_path.exists() {
        let effective = resolve(&ConfigOverrides::default())?;
        return Ok(json!({
            "status": "already_exists",
            "config_toml": "config.toml",
            "legacy_preserved": "memoria.json",
            "conflicts": effective.conflicts,
            "reversible": true
        }));
    }

    let mut out = String::from(
        "# Owner-managed Memoria instance configuration (never publish private values upstream).\n",
    );
    out.push_str("[retention]\ndefault_days = 0\nmode = \"keep\"\nauto_purge = false\n\n");
    out.push_str("[sync]\n");
    if let Some(v) = legacy.auto_fetch {
        out.push_str(&format!("auto_fetch = {v}\n"));
    }
    if let Some(v) = legacy.auto_merge {
        out.push_str(&format!("auto_merge = {v}\n"));
    }
    if let Some(v) = legacy.auto_push {
        out.push_str(&format!("auto_push = {v}\n"));
    }
    if let Some(ref v) = legacy.remote {
        validate_remote_name(v)?;
        out.push_str(&format!("remote = \"{v}\"\n"));
    }
    fs::write(&target_path, &out).map_err(|e| format!("failed to write config.toml: {e}"))?;

    // Validate the newly written config.toml through Decapod's kernel contract.
    let provenance = read_external_config_via_decapod(false)?;
    Ok(json!({
        "status": "migrated",
        "config_toml": "config.toml",
        "legacy_preserved": "memoria.json",
        "reversible": true,
        "external_config_provenance": provenance
    }))
}

/// Safe read-only preview of retention and lifecycle policy against a revision (#78, #298).
/// Distinguishes event time, recording time, correction time, active holds, dormant exclusions,
/// unique evidence, older-answer non-reappearance, and net physical storage accounting.
/// Never purges notes or rewrites Git history.
pub fn retention_preview(rev: &str, now_unix: Option<i64>) -> Result<Value> {
    let cfg = resolve(&ConfigOverrides::default())?;
    let report = memoria_core::lifecycle_preview::preview_lifecycle(
        &memoria_core::lifecycle_preview::LifecyclePreviewRequest {
            revision: rev.to_owned(),
            accepted_tip: None,
            now_unix,
            policy: memoria_core::lifecycle_preview::RetentionPolicyInput {
                default_days: cfg.retention.default_days,
                mode: cfg.retention.mode.clone(),
                auto_purge: cfg.retention.auto_purge,
            },
            ..Default::default()
        },
    )?;
    let mut eligible = report.eligible_for_retention_action.clone();
    let mut legacy_semantic_date_fallback_applied = false;
    // Preserve backward compatibility for legacy `#78` callers that invoke `retention-preview`
    // with an explicit synthetic historical `now_unix` earlier than the commit's Git timestamp
    // (producing `ClockSkewFuture` on records lacking `known_at` / `correction_time_unix`).
    // Modern records committed at or before `now_unix` — including recent corrections to old events —
    // NEVER enter this fallback, and `lifecycle-preview` remains strictly fail-safe on clock skew.
    if let Some(explicit_now) = now_unix {
        if cfg.retention.mode != "keep" {
            let window_secs = (cfg.retention.default_days as i64).saturating_mul(86_400);
            for cand in &report.candidates {
                if cand.age_status == memoria_core::lifecycle_preview::AgeStatus::ClockSkewFuture
                    && cand.holds.is_empty()
                    && cand.correction_time_unix.is_none()
                    && !cand.is_withdrawal
                    && !eligible.contains(&cand.node_id)
                {
                    if let Some(ev_ts) = cand.event_time_unix {
                        if explicit_now.saturating_sub(ev_ts) >= window_secs {
                            eligible.push(cand.node_id);
                            legacy_semantic_date_fallback_applied = true;
                        }
                    }
                }
            }
            eligible.sort_unstable();
        }
    }
    let retained_count = report.total_visible_nodes.saturating_sub(eligible.len());
    let mut out = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    if let Some(obj) = out.as_object_mut() {
        // Preserve backward-compatible `#78` fields verbatim alongside `#298` structured fields.
        obj.insert("revision".into(), json!(rev));
        obj.insert("resolved_commit".into(), json!(report.revision));
        obj.insert("total_nodes".into(), json!(report.total_visible_nodes));
        obj.insert("eligible_for_retention_action".into(), json!(eligible));
        obj.insert("retained_count".into(), json!(retained_count));
        obj.insert(
            "legacy_semantic_date_fallback_applied".into(),
            json!(legacy_semantic_date_fallback_applied),
        );
    }
    Ok(out)
}
