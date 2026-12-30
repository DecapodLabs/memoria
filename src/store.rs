//! CLI-layer store wrapper delegating local storage operations to `memoria-core::store`
//! while optionally wiring CLI `config.toml` / `sync_repo` and Glacier CLI hooks.

pub use memoria_core::store::*;

use serde_json::Value;

/// Capture locally in the core, then synchronize if auto-merge was requested.
pub fn capture(request: Capture) -> std::result::Result<Value, String> {
    capture_with_local_ack(request, |_| Ok(()))
}

/// When sync is requested, invoke the callback after local publication and before sync.
/// A callback failure leaves the local capture recoverable for a later sync.
pub fn capture_with_local_ack(
    request: Capture,
    acknowledge: impl FnOnce(&Value) -> std::result::Result<(), String>,
) -> std::result::Result<Value, String> {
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
    // The core already checks HEAD, routes Glacier and atomically publishes
    // the pending branch. Keep only the optional synchronization here.
    let mut result = memoria_core::store::capture_local(request)?;
    if sync_requested {
        acknowledge(&result)?;
        let sync = crate::sync::sync_repo(&sync_overrides)?;
        result["sync"] = sync;
    }
    Ok(result)
}

pub fn status(rev: &str) -> std::result::Result<Value, String> {
    if let Some(cloud) = crate::config::open_cloud_storage_backend_if_configured("status")? {
        return crate::ops::status_via_backend(cloud.as_ref());
    }
    let commit = memoria_core::store::revision(rev)?;
    if crate::glacier_cli::is_glacier_commit(&commit) {
        return crate::glacier_cli::glacier_status(&commit);
    }
    memoria_core::store::status(rev)
}

pub fn lookup(rev: &str, label: &str, hops: u8) -> std::result::Result<Value, String> {
    let commit = memoria_core::store::revision(rev)?;
    if crate::glacier_cli::is_glacier_commit(&commit) {
        return crate::glacier_cli::glacier_lookup(&commit, label, hops);
    }
    memoria_core::store::lookup(rev, label, hops)
}

/// CLI `discover` entrypoint with full standalone CLI command inventory and `config::PRECEDENCE`.
pub fn discover() -> Value {
    let mut base = memoria_core::store::discover();
    base["global_flags"] =
        serde_json::json!(["--store <PATH>", "--repo <PATH>", "--version", "--help"]);
    base["env_store_var"] = serde_json::json!("MEMORIA_STORE");
    base["config_precedence"] = serde_json::json!(crate::config::PRECEDENCE);
    if let Some(cmds) = base["commands"].as_array_mut() {
        for extra in [
            "version",
            "help",
            "init [PATH]",
            "setup [--provision-private [--name REPO] [--owner OWNER]]",
            "remember",
            "recall [QUERY]",
            "revise",
            "provenance ID_OR_QUERY [REV]",
            "recover-store [REV]",
            "verify-append BASE CANDIDATE",
            "verify-staged",
            "get REV ID",
            "migrate-glacier BASE BRANCH",
            "scale-deps REV ID [HOPS] [MAX_RESULTS]",
            "scale-history ID REV1 [REV2...]",
            "save-link",
            "why-then LINK_ID",
            "why-now [LINK_ID REV UNIX_SECONDS]",
            "link-comment",
            "revise-interpretation",
            "inspect-link LINK_ID",
            "bitemporal-recall",
            "reading-set",
            "reading-reveal",
            "core-info",
            "prism-relevance",
            "prism-graph",
            "prism-graph-mediated",
            "semantic-contradictions [REV]",
            "disputes [REV]",
            "dispute-get [REV DISPUTE_ID]",
            "correction-advisories",
            "epistemic-open",
            "epistemic-exchange",
            "epistemic-consume-approval",
            "epistemic-admit",
            "epistemic-reopen",
            "epistemic-verify",
            "store-boundaries",
            "store-boundaries --check",
            "verify-forwarded-reference",
            "object <put|get|head|list>",
            "ledger <append|stream>",
            "archive <seal|list|get>",
            "cloud-git <refs|push|fetch|sync|clone|verify>",
            "git-remote-helper [REMOTE] [URL]",
        ] {
            if !cmds.iter().any(|v| v.as_str() == Some(extra)) {
                cmds.push(serde_json::json!(extra));
            }
        }
    }
    base
}
