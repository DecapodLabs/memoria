//! `.decapod/config.toml` `[repo].backend` routing and shared machine-local
//! Cloud custody path discovery (zero extra dependencies, `#![forbid(unsafe_code)]`).
//!
//! Resolves whether a directory/repository operates in:
//! - `DecapodBackendMode::LocalStandalone` (unlimited standalone Memoria stores; no `.decapod/config.toml` or no `[repo].backend`)
//! - `DecapodBackendMode::LocalSidecar` (`[repo].backend = "local" | "state" | "sidecar"` -> one logical `<repo>.decapod` sidecar per governed repo)
//! - `DecapodBackendMode::CloudObjectStore` (`[repo].backend = "cloud" | "darkmatter"` -> cloud object store, fail-closed)
//! - `DecapodBackendMode::ReadOnlyCorpus` (`[repo].backend = "read_only_corpus" | "corpus"` -> installation-level pinned read-only corpus store, zero writes)

use crate::codec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

/// Canonical default first-party Cloud API origin.
pub const DEFAULT_CLOUD_ORIGIN: &str = "https://api.decapodlabs.ai";
/// Cloud session custody record schema version matching Decapod's `SessionStore`.
const CLOUD_SESSION_RECORD_VERSION: u16 = 1;

/// Resolved Memoria / Decapod storage backend mode for a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecapodBackendMode {
    /// Standalone Memoria repository (no `.decapod/config.toml` or no `[repo].backend`).
    LocalStandalone,
    /// Local Decapod-governed repository (`local` | `state` | `sidecar`) with `<repo>.decapod` sidecar.
    LocalSidecar,
    /// Cloud object-store backed repository (`cloud` | `darkmatter`). Fail-closed; never falls back to local Git/FS.
    CloudObjectStore,
    /// Installation-level pinned read-only Memoria corpus (`read_only_corpus` | `corpus`). Zero disk writes.
    ReadOnlyCorpus,
}

impl DecapodBackendMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalStandalone => "local_standalone",
            Self::LocalSidecar => "local_sidecar",
            Self::CloudObjectStore => "cloud_object_store",
            Self::ReadOnlyCorpus => "read_only_corpus",
        }
    }

    pub const fn is_cloud(self) -> bool {
        matches!(self, Self::CloudObjectStore)
    }

    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnlyCorpus)
    }

    pub const fn requires_git_gates(self) -> bool {
        !self.is_cloud() && !self.is_read_only()
    }
}

/// Complete resolved backend routing observation for a repository or working directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBackendRouting {
    pub mode: DecapodBackendMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<PathBuf>,
    pub repo_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_repository: Option<String>,
}

/// Parsed subset of `.decapod/config.toml` relevant to storage routing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedRepoRoutingConfig {
    pub backend: Option<String>,
    pub cloud_origin: Option<String>,
    pub cloud_repository: Option<String>,
}

/// Classify an explicit `[repo].backend` string into `DecapodBackendMode` (fail-closed on unknown values).
pub fn parse_backend_mode(raw: Option<&str>) -> Result<DecapodBackendMode> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DecapodBackendMode::LocalStandalone);
    };
    match val.to_ascii_lowercase().as_str() {
        "local" | "state" | "sidecar" => Ok(DecapodBackendMode::LocalSidecar),
        "cloud" | "darkmatter" => Ok(DecapodBackendMode::CloudObjectStore),
        "read_only_corpus" | "readonly_corpus" | "corpus" | "read-only-corpus"
        | "readonly-corpus" => Ok(DecapodBackendMode::ReadOnlyCorpus),
        other => Err(format!(
            "UNSUPPORTED_REPO_BACKEND: unsupported [repo].backend = '{other}' (expected local, state, sidecar, cloud, darkmatter, or read_only_corpus)"
        )),
    }
}

/// Lightweight zero-dependency TOML parser extracting `[repo].backend` and optional
/// `[cloud]` / `[repo]` origin & repository metadata from `.decapod/config.toml`.
pub fn parse_decapod_config_toml(content: &str) -> Result<ParsedRepoRoutingConfig> {
    let mut out = ParsedRepoRoutingConfig::default();
    let mut section = String::new();

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if line.starts_with("[[") {
                // Array-of-tables header resets active scalar section.
                section.clear();
                continue;
            }
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_ascii_lowercase();
            }
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val_str = parse_toml_string_opt(v_raw.trim());

        match (section.as_str(), key.as_str()) {
            ("repo", "backend") => {
                let s = val_str.ok_or_else(|| {
                    "INVALID_DECAPOD_CONFIG: [repo].backend must be a TOML string".to_string()
                })?;
                out.backend = Some(s);
            }
            ("repo", "cloud_origin") | ("cloud", "origin") => {
                if let Some(s) = val_str.filter(|s| !s.is_empty()) {
                    out.cloud_origin = Some(s);
                }
            }
            ("repo", "cloud_repository") | ("cloud", "repository") => {
                if let Some(s) = val_str.filter(|s| !s.is_empty()) {
                    out.cloud_repository = Some(s);
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_string_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Some(trimmed[1..trimmed.len() - 1].to_owned());
    }
    None
}

/// Resolve the sibling `<repo>.decapod` sidecar directory path for a local repository root.
pub fn resolve_local_sidecar_path(repo_root: &Path) -> Result<PathBuf> {
    let normalized = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let name = normalized
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "cannot derive sidecar path for repo root '{}'",
                normalized.display()
            )
        })?;
    let parent = normalized.parent().ok_or_else(|| {
        format!(
            "cannot derive parent directory for repo root '{}'",
            normalized.display()
        )
    })?;
    Ok(parent.join(format!("{name}.decapod")))
}

/// Walk up from `start_dir` to find `.decapod/config.toml` and resolve `[repo].backend` routing.
///
/// Stops walking upward if a Git repository boundary (`.git` entry) is reached without
/// `.decapod/config.toml`, preventing an unrelated ancestor repository from hijacking a
/// standalone Memoria store.
pub fn resolve_backend_routing(start_dir: &Path) -> Result<ResolvedBackendRouting> {
    let start = fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    let mut found_config: Option<(PathBuf, PathBuf)> = None;

    for ancestor in start.ancestors() {
        let cfg = ancestor.join(".decapod").join("config.toml");
        if cfg.is_file() {
            found_config = Some((ancestor.to_path_buf(), cfg));
            break;
        }
        // Do not escape a standalone Git repo boundary to inherit an unrelated parent config.
        if ancestor.join(".git").exists() {
            break;
        }
    }

    let Some((repo_root, config_path)) = found_config else {
        return Ok(ResolvedBackendRouting {
            mode: DecapodBackendMode::LocalStandalone,
            configured_backend: None,
            config_path: None,
            repo_root: start,
            sidecar_path: None,
            cloud_origin: None,
            cloud_repository: None,
        });
    };

    let content = fs::read_to_string(&config_path)
        .map_err(|e| format!("failed reading {}: {e}", config_path.display()))?;
    let parsed = parse_decapod_config_toml(&content)?;
    let mode = parse_backend_mode(parsed.backend.as_deref())?;

    let sidecar_path = if mode == DecapodBackendMode::LocalSidecar {
        Some(resolve_local_sidecar_path(&repo_root)?)
    } else {
        None
    };

    let env_origin = std::env::var("DECAPOD_CLOUD_ORIGIN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_repo = std::env::var("DECAPOD_CLOUD_REPOSITORY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let cloud_origin = if mode == DecapodBackendMode::CloudObjectStore {
        Some(
            env_origin
                .or(parsed.cloud_origin)
                .unwrap_or_else(|| DEFAULT_CLOUD_ORIGIN.to_owned()),
        )
    } else {
        parsed.cloud_origin
    };
    let cloud_repository = env_repo.or(parsed.cloud_repository);

    Ok(ResolvedBackendRouting {
        mode,
        configured_backend: parsed.backend,
        config_path: Some(config_path),
        repo_root,
        sidecar_path,
        cloud_origin,
        cloud_repository,
    })
}

// ============================================================================
// Shared Machine-Local Cloud Custody Discovery
// ============================================================================

/// Locate Decapod's machine-local private data directory:
/// `<XDG_DATA_HOME>/decapod` or `<HOME>/.local/share/decapod`.
pub fn resolve_machine_data_dir() -> Result<PathBuf> {
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve_machine_data_dir_with_env(xdg.as_deref(), home.as_deref())
}

pub fn resolve_machine_data_dir_with_env(
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> Result<PathBuf> {
    if let Some(xdg) = xdg_data_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(xdg).join("decapod"));
    }
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(h).join(".local").join("share").join("decapod"));
    }
    Err("CLOUD_CUSTODY_UNAVAILABLE: neither XDG_DATA_HOME nor HOME is set".into())
}

#[derive(Serialize)]
struct CloudSessionBinding<'a> {
    origin: &'a str,
    repository: &'a str,
    project: String,
}

/// Compute Decapod's exact cloud session scope directory hash (`cloud-sessions/<hash>`):
/// `sha256(serde_json::to_vec(&(1u16, {origin, repository, project: sha256(main_root)})))`.
pub fn compute_session_scope_hash(origin: &str, repository: &str, main_root: &Path) -> String {
    let project = sha256_hex(main_root.as_os_str().as_encoded_bytes());
    let binding = CloudSessionBinding {
        origin,
        repository,
        project,
    };
    let encoded = serde_json::to_vec(&(CLOUD_SESSION_RECORD_VERSION, &binding))
        .expect("serializing session binding cannot fail");
    sha256_hex(&encoded)
}

/// Compute Decapod's exact machine-wide origin session directory name (`origin-<hash>`):
/// `format!("origin-{}", sha256(serde_json::to_vec(&(1u16, origin))))`.
pub fn compute_origin_session_scope_name(origin: &str) -> String {
    let encoded = serde_json::to_vec(&(CLOUD_SESSION_RECORD_VERSION, origin))
        .expect("serializing origin binding cannot fail");
    format!("origin-{}", sha256_hex(&encoded))
}

/// Compute Decapod's exact Ed25519 DPoP device key scope key (`device-keys/<key>.pkcs8.json`):
/// first 16 bytes (32 lowercase hex chars) of `sha256(origin.trim_end_matches('/') || 0x00 || repository.trim())`.
pub fn compute_device_key_scope_key(origin: &str, repository: &str) -> String {
    let o = origin.trim_end_matches('/').as_bytes();
    let r = repository.trim().as_bytes();
    let mut buf = Vec::with_capacity(o.len() + 1 + r.len());
    buf.extend_from_slice(o);
    buf.push(0u8);
    buf.extend_from_slice(r);
    let full = sha256_hex(&buf);
    full[..32].to_owned()
}

/// Detect a container host-relay signer Unix domain socket (`DECAPOD_CONTAINER_SIGNER_SOCKET`).
pub fn detect_container_signer_socket() -> Option<PathBuf> {
    let raw = std::env::var("DECAPOD_CONTAINER_SIGNER_SOCKET").ok();
    detect_container_signer_socket_from(raw.as_deref())
}

pub fn detect_container_signer_socket_from(raw: Option<&str>) -> Option<PathBuf> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Discovered machine-local Cloud session & Ed25519 device-key custody paths.
///
/// Secrets are never copied into any repository or Git worktree; all resolved paths
/// are validated to lie strictly outside `main_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudCustodyPaths {
    pub machine_data_dir: PathBuf,
    pub session_dir: PathBuf,
    pub session_state_path: PathBuf,
    pub origin_session_dir: PathBuf,
    pub origin_session_path: PathBuf,
    pub device_keys_dir: PathBuf,
    pub device_key_scope_key: String,
    pub device_key_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_signer_socket: Option<PathBuf>,
}

impl CloudCustodyPaths {
    pub fn discover(origin: &str, repository: &str, main_root: &Path) -> Result<Self> {
        let machine_data_dir = resolve_machine_data_dir()?;
        let signer_socket = detect_container_signer_socket();
        Self::discover_in(
            &machine_data_dir,
            origin,
            repository,
            main_root,
            signer_socket,
        )
    }

    pub fn discover_in(
        machine_data_dir: &Path,
        origin: &str,
        repository: &str,
        main_root: &Path,
        container_signer_socket: Option<PathBuf>,
    ) -> Result<Self> {
        if !machine_data_dir.is_absolute()
            || machine_data_dir
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err("CLOUD_CUSTODY_INVALID: machine_data_dir must be a clean absolute path".into());
        }
        if origin.trim().is_empty() || origin.chars().any(char::is_whitespace) {
            return Err("CLOUD_CUSTODY_INVALID: invalid cloud origin".into());
        }
        if repository.trim().is_empty() || repository.chars().any(char::is_whitespace) {
            return Err("CLOUD_CUSTODY_INVALID: invalid cloud repository".into());
        }

        let canonical_main = canonicalize_with_tail(main_root);
        let canonical_data = canonicalize_with_tail(machine_data_dir);
        if machine_data_dir.starts_with(main_root)
            || machine_data_dir.starts_with(&canonical_main)
            || canonical_data.starts_with(main_root)
            || canonical_data.starts_with(&canonical_main)
        {
            return Err(
                "CLOUD_CUSTODY_FORBIDDEN: cloud custody directory must reside outside the repository"
                    .into(),
            );
        }

        let session_hash = compute_session_scope_hash(origin, repository, &canonical_main);
        let origin_scope = compute_origin_session_scope_name(origin);
        let session_dir = machine_data_dir.join("cloud-sessions").join(session_hash);
        let session_state_path = session_dir.join("state.json");
        let origin_session_dir = machine_data_dir.join("cloud-sessions").join(origin_scope);
        let origin_session_path = origin_session_dir.join("session.json");

        let device_keys_dir = machine_data_dir.join("device-keys");
        let device_key_scope_key = compute_device_key_scope_key(origin, repository);
        let device_key_path = device_keys_dir.join(format!("{device_key_scope_key}.pkcs8.json"));

        Ok(Self {
            machine_data_dir: machine_data_dir.to_path_buf(),
            session_dir,
            session_state_path,
            origin_session_dir,
            origin_session_path,
            device_keys_dir,
            device_key_scope_key,
            device_key_path,
            container_signer_socket,
        })
    }

    /// Returns true if any local credential custody file or container signer socket is present.
    pub fn has_any_auth_material(&self) -> bool {
        self.container_signer_socket.is_some()
            || self.session_state_path.is_file()
            || self.origin_session_path.is_file()
            || self.device_key_path.is_file()
    }
}

/// Canonicalize the deepest existing ancestor of `path` and re-attach any not-yet-created suffix,
/// defeating symlink-prefix bypasses such as macOS `/var` -> `/private/var`.
fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut cur = path;
    let mut suffix = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return path.to_path_buf();
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return path.to_path_buf();
        };
        cur = parent;
    }
    let mut resolved = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}
