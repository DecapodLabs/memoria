//! Decapod kernel contract consumer for Memoria (#77, #78, #79).
//!
//! Memoria delegates external TOML configuration parsing/validation (#2602) and
//! accepted-policy upgrade preservation/planning/verification/application (#2601)
//! strictly to the Decapod kernel CLI. No duplicate TOML parser or independent
//! policy engine lives in Memoria.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

type Result<T> = std::result::Result<T, String>;

fn find_decapod_bin() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("MEMORIA_DECAPOD_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let bin_name = if cfg!(windows) {
        "decapod.exe"
    } else {
        "decapod"
    };
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join(".cargo/bin").join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    for fallback in ["/opt/homebrew/bin/decapod", "/usr/local/bin/decapod"] {
        let candidate = PathBuf::from(fallback);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(
        "KERNEL_UNSUPPORTED: decapod binary not found; install Decapod >= 0.196.4 (or set MEMORIA_DECAPOD_BIN)"
            .to_string(),
    )
}

fn run_decapod_json(args: &[&str]) -> Result<Value> {
    let bin = find_decapod_bin()?;
    let output = Command::new(&bin).args(args).output().map_err(|e| {
        format!(
            "KERNEL_UNSUPPORTED: failed to invoke decapod ({}): {e}",
            bin.display()
        )
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let combined = if stderr.is_empty() { stdout } else { stderr };
        if combined.contains("unrecognized subcommand")
            || combined.contains("unexpected argument")
            || combined.contains("invalid subcommand")
        {
            return Err(format!(
                "KERNEL_UNSUPPORTED: installed decapod does not support `decapod {}`: {combined}",
                args.join(" ")
            ));
        }
        return Err(combined);
    }
    serde_json::from_str(&stdout).map_err(|e| {
        format!(
            "KERNEL_UNSUPPORTED: decapod returned non-JSON output for `{}`: {e}",
            args.join(" ")
        )
    })
}

/// Resolve the effective upgrade preservation set from accepted local `.decapod/config.toml`.
pub fn preservation(rev: Option<&str>) -> Result<Value> {
    let mut args = vec!["config", "preservation", "--json"];
    if let Some(r) = rev {
        args.push("--rev");
        args.push(r);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.preservation.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected preservation schema_version".into());
    }
    Ok(val)
}

/// Resolve Memoria's declared external root `config.toml` through Decapod (#2602).
pub fn external_config(
    include_values: bool,
    redact_sensitive: bool,
    rev: Option<&str>,
) -> Result<Value> {
    let mut args = vec!["config", "external", "--namespace", "memoria", "--json"];
    if include_values {
        args.push("--include-values");
    }
    if redact_sensitive {
        args.push("--redact-sensitive");
    }
    if let Some(r) = rev {
        args.push("--rev");
        args.push(r);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.external-config.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected external-config schema_version".into());
    }
    Ok(val)
}

/// Plan a governed template upgrade via Decapod (#2601).
pub fn upgrade_plan(base: &str, upstream: &str, branch: Option<&str>) -> Result<Value> {
    let mut args = vec![
        "config",
        "upgrade-plan",
        "--base",
        base,
        "--upstream",
        upstream,
        "--json",
    ];
    if let Some(b) = branch {
        args.push("--branch");
        args.push(b);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.plan.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-plan schema_version".into());
    }
    Ok(val)
}

/// Verify a candidate upgrade commit via Decapod (#2601).
pub fn upgrade_verify(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let args = [
        "config",
        "upgrade-verify",
        "--base",
        base,
        "--upstream",
        upstream,
        "--candidate",
        candidate,
        "--json",
    ];
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.verify.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-verify schema_version".into());
    }
    Ok(val)
}

/// Apply a verified upgrade candidate via Decapod (#2601).
pub fn upgrade_apply(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let args = [
        "config",
        "upgrade-apply",
        "--base",
        base,
        "--upstream",
        upstream,
        "--candidate",
        candidate,
        "--json",
    ];
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.apply.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-apply schema_version".into());
    }
    Ok(val)
}
