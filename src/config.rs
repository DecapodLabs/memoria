//! Tunable Memoria configuration with deterministic 5-level precedence (#52):
//! `built-in defaults < memoria.json < git config memoria.* < MEMORIA_* env < per-request JSON`
//! plus verified private-remote safety checks preventing accidental pushes to public Memoria.

use crate::store::git;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

type Result<T> = std::result::Result<T, String>;

pub const PRECEDENCE: [&str; 5] = [
    "default",
    "memoria.json",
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
pub struct FieldSources {
    pub auto_fetch: &'static str,
    pub auto_merge: &'static str,
    pub auto_push: &'static str,
    pub remote: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectiveConfig {
    pub auto_fetch: bool,
    pub auto_merge: bool,
    pub auto_push: bool,
    pub remote: String,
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
        sources: FieldSources {
            auto_fetch: "default",
            auto_merge: "default",
            auto_push: "default",
            remote: "default",
        },
    };

    // Level 2: memoria.json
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
    if let Some(v) = file_cfg.remote {
        cfg.remote = v;
        cfg.sources.remote = "memoria.json";
    }

    // Level 3: git config memoria.*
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

    // Level 4: MEMORIA_* env vars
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

    // Level 5: per-request JSON overrides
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

pub fn show_config() -> Result<Value> {
    let cfg = resolve(&ConfigOverrides::default())?;
    let url = remote_url(&cfg.remote)?;
    let public_blocked = url.as_deref().is_some_and(is_public_memoria_url);
    Ok(json!({
        "auto_fetch": cfg.auto_fetch,
        "auto_merge": cfg.auto_merge,
        "auto_push": cfg.auto_push,
        "remote": cfg.remote,
        "remote_url": url,
        "public_push_blocked": public_blocked,
        "sources": cfg.sources,
        "precedence": PRECEDENCE
    }))
}
