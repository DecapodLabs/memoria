//! CLI-layer store wrapper delegating local storage operations to `memoria-core::store`
//! while optionally wiring CLI `config.toml` / `sync_repo` hooks.

pub use memoria_core::store::*;

use serde_json::Value;

/// CLI `capture` entrypoint: executes pure local capture in `memoria-core`, then
/// optionally runs `sync_repo` when `auto_merge` is explicitly requested or configured.
pub fn capture(request: Capture) -> std::result::Result<Value, String> {
    let sync_overrides = crate::config::ConfigOverrides {
        auto_fetch: request.auto_fetch,
        auto_merge: request.auto_merge,
        auto_push: request.auto_push,
        remote: request.remote.clone(),
    };
    let sync_requested = match request.auto_merge {
        Some(v) => v,
        None => {
            if std::path::Path::new("config.toml").exists()
                || std::env::var_os("MEMORIA_AUTO_MERGE").is_some()
            {
                match crate::config::resolve(&sync_overrides) {
                    Ok(cfg) => {
                        matches!(cfg.sources.auto_merge, "config.toml" | "git_config" | "env")
                            && cfg.auto_merge
                    }
                    Err(_) => false,
                }
            } else {
                false
            }
        }
    };
    let mut result = memoria_core::store::capture_local(request)?;
    if sync_requested {
        let sync = crate::sync::sync_repo(&sync_overrides)?;
        result["sync"] = sync;
    }
    Ok(result)
}

/// CLI `discover` entrypoint with CLI command inventory and `config::PRECEDENCE`.
pub fn discover() -> Value {
    let mut base = memoria_core::store::discover();
    base["config_precedence"] = serde_json::json!(crate::config::PRECEDENCE);
    if let Some(cmds) = base["commands"].as_array_mut() {
        for extra in ["bitemporal-recall", "core-info"] {
            if !cmds.iter().any(|v| v.as_str() == Some(extra)) {
                cmds.push(serde_json::json!(extra));
            }
        }
    }
    base
}
