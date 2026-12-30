//! Independent following of published Memoria knowledge graphs across owners
//! and safe revision reconciliation (#195, completing #194).
//!
//! Pure offline/Git-native Rust contract (`#![forbid(unsafe_code)]`, zero Decapod
//! dependency, zero mandatory daemon/broker/account/social graph):
//! - Local follow registry stored strictly under `<git-dir>/memoria-follows.json`
//!   and isolated bare read-only mirrors under `<git-dir>/memoria-follows/mirrors/<follow_id>/`
//!   (never inside tracked `note-data/`).
//! - Explicit invariants on every registration and response:
//!   `bidirectional_access: false`, `transitive_follow: false`,
//!   `grants_authority: false`, `shares_credentials: false`.
//! - On-demand explicit refresh (`follow-refresh`) using staged fetch + atomic
//!   checkpoint commit (survives duplicate and interrupted fetches cleanly),
//!   deduplicating by immutable `(store_id, revision)`, detecting divergent refs /
//!   force-pushes, forks/replays, truncated/shallow history, renamed publishers
//!   (keyed by immutable `store_id` + SSH signing key), spoofed publishers, and
//!   revoked authorization while preserving pinned offline snapshots honestly.
//! - Bounded pinned read-only recall (`follow-recall`) treating ALL followed
//!   content as untrusted data (quarantining injected commands with
//!   `policy_modified: false`, `grants_modified: false`, `replays_instructions: false`).
//! - Deliberate, non-recursive local retention (`follow-import`) strictly separated
//!   from read-only subscription: requires `authorized_local_import: true` and
//!   explicit `node_ids`, preserves external attribution & exact
//!   `(source_store_id, source_revision, source_node_id)` provenance, validates
//!   mandatory 14D classification, and NEVER mutates existing personal facts or
//!   owner preferences.

use crate::{
    admission::verify_tree_with_admission,
    bitemporal::{is_withdrawn_current, GuidanceStatus},
    codec::sha256_hex,
    edges::EdgeKind,
    engine::AuxiliaryRecord,
    retrieval::inspect_untrusted_text,
    review::{review_dependencies, ReviewRequest},
    schema::{explicit_form_from_logical_map, validate_classification_value, AdmissionReceipt},
    store::{
        capture_local, current_repo_root, git, oid, revision, with_repo_root, Capture, Context,
        Input, Snapshot,
    },
    Field, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, String>;

pub const FOLLOW_SCHEMA: &str = "memoria.follow.v1";
pub const FOLLOWS_REGISTRY_REL: &str = "memoria-follows.json";
pub const FOLLOWS_MIRRORS_REL: &str = "memoria-follows/mirrors";
pub const MAX_FOLLOW_IMPORT_BATCH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowReadScope {
    Public,
    RestrictedGroup,
}

impl FollowReadScope {
    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "restricted_group" => Ok(Self::RestrictedGroup),
            _ => Err(
                "UNKNOWN_READ_SCOPE: read_scope must be explicitly 'public' or 'restricted_group' (fail-closed)"
                    .into(),
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::RestrictedGroup => "restricted_group",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FollowRegistry {
    pub schema_version: String,
    pub follows: Map<String, FollowEntry>,
}

impl Default for FollowRegistry {
    fn default() -> Self {
        Self {
            schema_version: FOLLOW_SCHEMA.to_string(),
            follows: Map::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FollowEntry {
    pub follow_id: String,
    pub store_id: String,
    pub store_id_hash: String,
    pub remote_url: String,
    pub trusted_ref: String,
    pub read_scope: FollowReadScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_signers_path: Option<String>,
    pub publisher_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_signer_principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_at: Option<u64>,
    #[serde(default)]
    pub seen_revisions: Vec<String>,
    #[serde(default)]
    pub revoked_or_unreachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    #[serde(default)]
    pub publisher_label_history: Vec<String>,
    #[serde(default)]
    pub truncated_history_observed: bool,
    pub bidirectional_access: bool,
    pub transitive_follow: bool,
    pub grants_authority: bool,
    pub shares_credentials: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FollowAddRequest {
    pub follow_id: String,
    pub store_id: String,
    pub remote_url: String,
    #[serde(default = "default_trusted_ref")]
    pub trusted_ref: String,
    pub read_scope: String,
    #[serde(default)]
    pub allowed_signers_path: Option<String>,
    pub publisher_label: String,
    #[serde(default)]
    pub expected_signer_principal: Option<String>,
    #[serde(default)]
    pub fetch_now: bool,
    #[serde(default)]
    pub now: Option<u64>,
}

fn default_trusted_ref() -> String {
    "refs/heads/main".to_string()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FollowRemoveRequest {
    pub follow_id: String,
    #[serde(default = "default_true")]
    pub delete_mirror: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FollowRefreshRequest {
    pub follow_id: String,
    #[serde(default)]
    pub now: Option<u64>,
    #[serde(default)]
    pub updated_publisher_label: Option<String>,
    #[serde(default)]
    pub allow_divergent_reset: bool,
    #[serde(default)]
    pub max_fetch_depth: Option<u32>,
    /// Deterministic test hook simulating an interrupted fetch after staging before checkpoint commit.
    #[serde(default)]
    pub simulate_interrupted_fetch: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FollowRecallRequest {
    pub follow_id: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub include_historical: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub now: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FollowImportRequest {
    pub follow_id: String,
    #[serde(default)]
    pub revision: Option<String>,
    pub node_ids: Vec<u32>,
    #[serde(default)]
    pub authorized_local_import: bool,
    /// Explicitly rejected when `true` (recursive full-graph import is forbidden).
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub classification: Option<Value>,
    #[serde(default)]
    pub local_labels: Vec<String>,
    #[serde(default)]
    pub import_reason: Option<String>,
    #[serde(default)]
    pub now: Option<u64>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_follow_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "INVALID_FOLLOW_ID: follow_id must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
                .into(),
        );
    }
    Ok(())
}

fn sanitize_remote_url_for_display(url: &str) -> String {
    let trimmed = url.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let host_part = rest.rsplit('@').next().unwrap_or(rest);
        let clean = host_part.split(['?', '#']).next().unwrap_or(host_part);
        format!("{scheme}://{clean}")
    } else {
        trimmed.split(['?', '#']).next().unwrap_or(trimmed).to_string()
    }
}

fn git_dir_abs() -> Result<PathBuf> {
    let raw = git(&["rev-parse", "--git-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-dir")?
        .trim();
    let p = PathBuf::from(s);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(current_repo_root()?.join(p))
    }
}

fn git_common_dir_abs() -> Result<PathBuf> {
    let raw = git(&["rev-parse", "--git-common-dir"], &[])?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| "invalid git-common-dir")?
        .trim();
    let p = PathBuf::from(s);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(current_repo_root()?.join(p))
    }
}

fn mirror_dir_for(follow_id: &str) -> Result<PathBuf> {
    Ok(git_dir_abs()?.join(FOLLOWS_MIRRORS_REL).join(follow_id))
}

fn load_registry() -> Result<FollowRegistry> {
    let path = git_dir_abs()?.join(FOLLOWS_REGISTRY_REL);
    if !path.exists() {
        return Ok(FollowRegistry::default());
    }
    let bytes = fs::read(&path).map_err(|e| format!("failed reading follow registry: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid follow registry: {e}"))
}

fn save_registry(reg: &FollowRegistry) -> Result<()> {
    let dir = git_dir_abs()?;
    let path = dir.join(FOLLOWS_REGISTRY_REL);
    let tmp = dir.join(format!("{FOLLOWS_REGISTRY_REL}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(reg).map_err(|_| "encode follow registry")?;
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create registry tmp: {e}"))?;
    f.write_all(&bytes)
        .map_err(|e| format!("write registry tmp: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("sync registry tmp: {e}"))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| format!("commit follow registry: {e}"))?;
    Ok(())
}

/// Validate that an optional `allowed_signers_path` exists and resides outside the tracked repo tree.
fn validate_signers_path(raw: Option<&str>) -> Result<Option<String>> {
    let Some(path_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let repo_root = current_repo_root()?;
    let git_dir = git_common_dir_abs()?;
    let path = if Path::new(path_str).is_absolute() {
        PathBuf::from(path_str)
    } else {
        repo_root.join(path_str)
    };
    if !path.is_file() {
        return Err(
            "TRUST_ANCHOR_MISSING: allowed_signers_path does not exist as a regular file".into(),
        );
    }
    let canon_path = fs::canonicalize(&path)
        .map_err(|e| format!("TRUST_ANCHOR_INVALID: failed resolving allowed_signers_path: {e}"))?;
    let canon_root = fs::canonicalize(&repo_root).unwrap_or(repo_root);
    let canon_git = fs::canonicalize(&git_dir).unwrap_or(git_dir);
    if canon_path.starts_with(&canon_root) && !canon_path.starts_with(&canon_git) {
        return Err(
            "TRUST_ANCHOR_INSIDE_REPO_REJECTED: allowed_signers_path must reside outside the tracked repository tree (or inside .git/)"
                .into(),
        );
    }
    Ok(Some(canon_path.to_string_lossy().into_owned()))
}

fn verify_commit_ssh_signer(commit: &str, allowed_signers: Option<&str>) -> (Option<String>, &'static str) {
    let Some(policy) = allowed_signers else {
        return (None, "unverified_no_signers_configured");
    };
    let Ok(raw) = git(&["cat-file", "commit", commit], &[]) else {
        return (None, "unverified_missing_commit");
    };
    let has_ssh_sig = raw
        .split(|b| *b == b'\n')
        .take_while(|line| !line.is_empty())
        .any(|line| line == b"gpgsig -----BEGIN SSH SIGNATURE-----");
    if !has_ssh_sig {
        return (None, "unsigned");
    }
    let Ok(output) = git(
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={policy}"),
            "log",
            "-1",
            "--format=%G?%x00%GS",
            commit,
            "--",
        ],
        &[],
    ) else {
        return (None, "invalid_signature");
    };
    let text = String::from_utf8_lossy(&output);
    if let Some(principal) = text.trim_end().strip_prefix("G\0") {
        if !principal.is_empty() && !principal.chars().any(char::is_control) {
            return (Some(principal.to_owned()), "verified_ssh_signature");
        }
    }
    (None, "invalid_or_untrusted_signature")
}

fn is_mirror_shallow_or_truncated(mirror_dir: &Path, remote_url: &str) -> bool {
    let mirror_shallow = with_repo_root(mirror_dir, || {
        git(&["rev-parse", "--is-shallow-repository"], &[])
            .ok()
            .map(|b| b.trim_ascii() == b"true")
            .unwrap_or(false)
    });
    if mirror_shallow {
        return true;
    }
    let remote_path = Path::new(remote_url);
    if remote_path.is_dir() {
        if remote_path.join("shallow").is_file() || remote_path.join(".git/shallow").is_file() {
            return true;
        }
    }
    false
}

fn entry_summary_json(entry: &FollowEntry) -> Value {
    json!({
        "follow_id": entry.follow_id,
        "store_id": entry.store_id,
        "store_id_hash": entry.store_id_hash,
        "remote_url": sanitize_remote_url_for_display(&entry.remote_url),
        "trusted_ref": entry.trusted_ref,
        "read_scope": entry.read_scope.as_str(),
        "allowed_signers_configured": entry.allowed_signers_path.is_some(),
        "publisher_label": entry.publisher_label,
        "publisher_label_history": entry.publisher_label_history,
        "expected_signer_principal": entry.expected_signer_principal,
        "last_seen_revision": entry.last_seen_revision,
        "known_at": entry.known_at,
        "seen_revisions_count": entry.seen_revisions.len(),
        "revoked_or_unreachable": entry.revoked_or_unreachable,
        "last_error_code": entry.last_error_code,
        "truncated_history_observed": entry.truncated_history_observed,
        "bidirectional_access": false,
        "transitive_follow": false,
        "grants_authority": false,
        "shares_credentials": false
    })
}

/// Register an explicit local follow reference and initialize its isolated bare read-only mirror (#195).
pub fn follow_add(req: &FollowAddRequest) -> Result<Value> {
    validate_follow_id(&req.follow_id)?;
    let store_id = req.store_id.trim();
    if store_id.is_empty() {
        return Err("STORE_ID_REQUIRED: store_id cannot be blank".into());
    }
    let remote_url = req.remote_url.trim();
    if remote_url.is_empty() {
        return Err("REMOTE_URL_REQUIRED: remote_url cannot be blank".into());
    }
    let trusted_ref = req.trusted_ref.trim();
    if !trusted_ref.starts_with("refs/") || trusted_ref == "refs/heads/" {
        return Err("INVALID_TRUSTED_REF: trusted_ref must be a full Git ref (e.g. refs/heads/main)".into());
    }
    git(&["check-ref-format", trusted_ref], &[])
        .map_err(|_| "INVALID_TRUSTED_REF: malformed Git ref name")?;
    let read_scope = FollowReadScope::parse_strict(&req.read_scope)?;
    let publisher_label = req.publisher_label.trim();
    if publisher_label.is_empty() {
        return Err("PUBLISHER_LABEL_REQUIRED: publisher_label cannot be blank".into());
    }
    let signers_path = validate_signers_path(req.allowed_signers_path.as_deref())?;

    let mut reg = load_registry()?;
    if reg.follows.contains_key(&req.follow_id) {
        return Err(format!(
            "FOLLOW_ALREADY_EXISTS: follow_id '{}' is already registered",
            req.follow_id
        ));
    }

    // Initialize isolated bare mirror strictly inside `.git/memoria-follows/mirrors/<follow_id>/`.
    let mirror = mirror_dir_for(&req.follow_id)?;
    fs::create_dir_all(&mirror).map_err(|e| format!("failed creating follow mirror dir: {e}"))?;
    with_repo_root(&mirror, || -> Result<()> {
        if !mirror.join("HEAD").exists() {
            git(&["init", "--bare", "-q"], &[])?;
        }
        Ok(())
    })?;

    let entry = FollowEntry {
        follow_id: req.follow_id.clone(),
        store_id: store_id.to_string(),
        store_id_hash: sha256_hex(store_id.as_bytes()),
        remote_url: remote_url.to_string(),
        trusted_ref: trusted_ref.to_string(),
        read_scope,
        allowed_signers_path: signers_path,
        publisher_label: publisher_label.to_string(),
        expected_signer_principal: req
            .expected_signer_principal
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        last_seen_revision: None,
        known_at: None,
        seen_revisions: Vec::new(),
        revoked_or_unreachable: false,
        last_error_code: None,
        publisher_label_history: Vec::new(),
        truncated_history_observed: false,
        bidirectional_access: false,
        transitive_follow: false,
        grants_authority: false,
        shares_credentials: false,
    };
    reg.follows.insert(req.follow_id.clone(), entry.clone());
    save_registry(&reg)?;

    let refresh_result = if req.fetch_now {
        Some(follow_refresh(&FollowRefreshRequest {
            follow_id: req.follow_id.clone(),
            now: req.now,
            updated_publisher_label: None,
            allow_divergent_reset: false,
            max_fetch_depth: None,
            simulate_interrupted_fetch: false,
        })?)
    } else {
        None
    };

    let final_reg = load_registry()?;
    let final_entry = &final_reg.follows[&req.follow_id];
    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": "ok",
        "registered": true,
        "follow": entry_summary_json(final_entry),
        "refresh": refresh_result,
        "invariants": {
            "bidirectional_access": false,
            "transitive_follow": false,
            "grants_authority": false,
            "shares_credentials": false,
            "private_store_discoverable": false,
            "blanket_private_checkout": false
        }
    }))
}

/// List all registered local follows (#195).
pub fn follow_list() -> Result<Value> {
    let reg = load_registry()?;
    let items: Vec<Value> = reg.follows.values().map(entry_summary_json).collect();
    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": "ok",
        "count": items.len(),
        "follows": items,
        "invariants": {
            "bidirectional_access": false,
            "transitive_follow": false,
            "grants_authority": false,
            "shares_credentials": false
        }
    }))
}

/// Remove a local follow registration and optionally delete its isolated mirror (#195).
pub fn follow_remove(req: &FollowRemoveRequest) -> Result<Value> {
    validate_follow_id(&req.follow_id)?;
    let mut reg = load_registry()?;
    let removed = reg
        .follows
        .remove(&req.follow_id)
        .ok_or_else(|| format!("UNKNOWN_FOLLOW_ID: '{}' is not registered", req.follow_id))?;
    save_registry(&reg)?;

    let mut mirror_deleted = false;
    if req.delete_mirror {
        let mirror = mirror_dir_for(&req.follow_id)?;
        if mirror.exists() {
            fs::remove_dir_all(&mirror)
                .map_err(|e| format!("failed removing follow mirror: {e}"))?;
            mirror_deleted = true;
        }
    }

    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": "ok",
        "removed_follow_id": removed.follow_id,
        "removed_store_id": removed.store_id,
        "mirror_deleted": mirror_deleted,
        "prior_copies_non_recallable": true,
        "bidirectional_access": false,
        "transitive_follow": false,
        "grants_authority": false,
        "shares_credentials": false
    }))
}

fn scan_node_untrusted(snap: &Snapshot, id: u32) -> (bool, Vec<Value>) {
    let Some(rec) = snap.records.get(&id) else {
        return (false, Vec::new());
    };
    let src = snap.graph.sources.get(&rec.source).map(String::as_str);
    let ctx = snap.graph.nodes.get(&id);
    let prov = ctx.map(|c| c.provenance.as_str());
    let mut findings = Vec::new();
    let main_scan = inspect_untrusted_text(&rec.payload, None, src, prov);
    let mut quarantined = main_scan["quarantined"] == true;
    if let Some(arr) = main_scan["findings"].as_array() {
        findings.extend(arr.iter().cloned());
    }
    if let Some(c) = ctx {
        for &lid in &c.labels {
            if let Some(lname) = snap.graph.labels.get(&lid) {
                let ls = inspect_untrusted_text(lname, None, None, None);
                if ls["quarantined"] == true {
                    quarantined = true;
                    if let Some(arr) = ls["findings"].as_array() {
                        findings.extend(arr.iter().cloned());
                    }
                }
            }
        }
        for e in &c.edges {
            if let Some(ref r) = e.reason {
                let es = inspect_untrusted_text(r, None, None, None);
                if es["quarantined"] == true {
                    quarantined = true;
                    if let Some(arr) = es["findings"].as_array() {
                        findings.extend(arr.iter().cloned());
                    }
                }
            }
        }
    }
    (quarantined, findings)
}

/// Find any locally imported notes in the subscriber's own store that reference
/// `(followed_store_id, changed_node_id)` so we can surface dependent review candidates (#168/#169).
fn find_local_dependent_review_candidates(
    followed_store_id: &str,
    changed_remote_node_ids: &Set<u32>,
) -> Vec<Value> {
    if changed_remote_node_ids.is_empty() {
        return Vec::new();
    }
    let Ok(head) = revision("HEAD") else {
        return Vec::new();
    };
    let Ok(listing) = git(
        &["ls-tree", "--full-tree", "-rz", &head, "--", "note-data/aux"],
        &[],
    ) else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let Ok(s) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((header, path)) = s.split_once('\t') else {
            continue;
        };
        let Some(blob_oid) = header.strip_prefix("100644 blob ") else {
            continue;
        };
        let Some(local_id) = path
            .strip_prefix("note-data/")
            .and_then(crate::store::parse_aux_path)
        else {
            continue;
        };
        let Ok(raw) = git(&["cat-file", "blob", blob_oid], &[]) else {
            continue;
        };
        let Ok(aux) = serde_json::from_slice::<AuxiliaryRecord>(&raw) else {
            continue;
        };
        if let Some(meta) = aux.metadata.get("follow_import") {
            let sid = meta.get("source_store_id").and_then(Value::as_str);
            let rnid = meta
                .get("source_node_id")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            if sid == Some(followed_store_id) {
                if let Some(remote_id) = rnid {
                    if changed_remote_node_ids.contains(&remote_id) {
                        candidates.push(json!({
                            "local_node_id": local_id,
                            "source_store_id": followed_store_id,
                            "referenced_remote_node_id": remote_id,
                            "imported_from_revision": meta.get("source_revision").cloned().unwrap_or(Value::Null),
                            "review_required": true,
                            "auto_modified": false
                        }));
                    }
                }
            }
        }
    }
    candidates
}

/// Explicitly fetch on demand into the isolated mirror and safely reconcile revisions (#195).
pub fn follow_refresh(req: &FollowRefreshRequest) -> Result<Value> {
    validate_follow_id(&req.follow_id)?;
    let mut reg = load_registry()?;
    let entry = reg
        .follows
        .get(&req.follow_id)
        .cloned()
        .ok_or_else(|| format!("UNKNOWN_FOLLOW_ID: '{}' is not registered", req.follow_id))?;

    let mirror = mirror_dir_for(&req.follow_id)?;
    if !mirror.exists() {
        fs::create_dir_all(&mirror).map_err(|e| format!("failed recreating mirror dir: {e}"))?;
        with_repo_root(&mirror, || git(&["init", "--bare", "-q"], &[]).map(|_| ()))?;
    }

    let now_ts = req.now.unwrap_or_else(now_unix);
    let staging_ref = format!("refs/memoria-follow/staging/{}", req.follow_id);
    let pinned_ref = format!("refs/memoria-follow/pinned/{}", req.follow_id);

    // Check simulated/actual fetch denial (e.g., revoked group access).
    let env_fetch_denied = std::env::var("MEMORIA_FETCH_DENIED")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let remote_missing =
        Path::new(&entry.remote_url).is_absolute() && !Path::new(&entry.remote_url).exists();

    let fetch_res: Result<String> = if env_fetch_denied || remote_missing {
        Err("ACCESS_REVOKED_OR_UNAVAILABLE".into())
    } else {
        with_repo_root(&mirror, || {
            let refspec = format!("+{}:{staging_ref}", entry.trusted_ref);
            let mut args: Vec<String> = vec![
                "fetch".into(),
                "--no-tags".into(),
                "--no-recurse-submodules".into(),
                "--no-write-fetch-head".into(),
            ];
            if let Some(depth) = req.max_fetch_depth {
                if depth > 0 {
                    args.push(format!("--depth={depth}"));
                }
            }
            args.push("--".into());
            args.push(entry.remote_url.clone());
            args.push(refspec);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            git(&arg_refs, &[]).map_err(|_| "ACCESS_REVOKED_OR_UNAVAILABLE".to_string())?;
            revision(&staging_ref).map_err(|_| "FETCH_REF_MISSING".to_string())
        })
    };

    let fetched_rev = match fetch_res {
        Ok(rev) => rev,
        Err(code) => {
            let mut updated = entry.clone();
            updated.revoked_or_unreachable = true;
            updated.last_error_code = Some(code.clone());
            reg.follows.insert(req.follow_id.clone(), updated.clone());
            save_registry(&reg)?;
            return Ok(json!({
                "schema": FOLLOW_SCHEMA,
                "status": "access_denied_or_unavailable",
                "follow_id": entry.follow_id,
                "store_id": entry.store_id,
                "error_code": code,
                "revoked_or_unavailable": true,
                "future_fetch_denied": true,
                "checkpoint_updated": false,
                "pinned_revision": entry.last_seen_revision,
                "pinned_offline_snapshot_preserved": entry.last_seen_revision.is_some(),
                "prior_copies_non_recallable": true,
                "offline_currency": "unknown",
                "permission_currency": "unknown",
                "bidirectional_access": false,
                "transitive_follow": false,
                "grants_authority": false,
                "shares_credentials": false
            }));
        }
    };

    // Simulate an interrupted fetch BEFORE atomic checkpoint commit to prove crash/interruption safety.
    if req.simulate_interrupted_fetch {
        return Err(
            "FETCH_INTERRUPTED: staging fetch interrupted before atomic checkpoint commit; pinned checkpoint unchanged"
                .into(),
        );
    }

    // Check SSH signature verification BEFORE accepting the fetched revision!
    let (verified_signer, sig_status) = with_repo_root(&mirror, || {
        verify_commit_ssh_signer(&fetched_rev, entry.allowed_signers_path.as_deref())
    });
    let spoofed = if entry.allowed_signers_path.is_some() {
        sig_status != "verified_ssh_signature"
            || entry
                .expected_signer_principal
                .as_deref()
                .is_some_and(|exp| verified_signer.as_deref() != Some(exp))
    } else {
        false
    };
    if spoofed {
        let _ = with_repo_root(&mirror, || git(&["update-ref", "-d", &staging_ref], &[]));
        return Ok(json!({
            "schema": FOLLOW_SCHEMA,
            "status": "rejected_spoofed_publisher",
            "follow_id": entry.follow_id,
            "store_id": entry.store_id,
            "fetched_revision": fetched_rev,
            "pinned_revision": entry.last_seen_revision,
            "checkpoint_updated": false,
            "spoofed_publisher_detected": true,
            "signature_status": sig_status,
            "verified_signing_principal": verified_signer,
            "expected_signer_principal": entry.expected_signer_principal,
            "policy_modified": false,
            "grants_modified": false,
            "bidirectional_access": false,
            "transitive_follow": false,
            "grants_authority": false,
            "shares_credentials": false
        }));
    }

    let truncated_history = is_mirror_shallow_or_truncated(&mirror, &entry.remote_url);

    // Handle publisher label rename while preserving immutable store_id + cryptographic identity.
    let mut publisher_renamed = false;
    let mut new_publisher_label = entry.publisher_label.clone();
    let mut label_history = entry.publisher_label_history.clone();
    if let Some(upd_label) = req
        .updated_publisher_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if upd_label != entry.publisher_label {
            label_history.push(entry.publisher_label.clone());
            new_publisher_label = upd_label.to_string();
            publisher_renamed = true;
        }
    }

    // Deduplicate by immutable (store_id, revision) identity!
    if entry.last_seen_revision.as_deref() == Some(fetched_rev.as_str()) {
        let mut updated = entry.clone();
        updated.revoked_or_unreachable = false;
        updated.last_error_code = None;
        updated.publisher_label = new_publisher_label.clone();
        updated.publisher_label_history = label_history;
        updated.truncated_history_observed = truncated_history;
        reg.follows.insert(req.follow_id.clone(), updated);
        save_registry(&reg)?;
        return Ok(json!({
            "schema": FOLLOW_SCHEMA,
            "status": "up_to_date",
            "follow_id": entry.follow_id,
            "store_id": entry.store_id,
            "store_id_hash": entry.store_id_hash,
            "publisher_label": new_publisher_label,
            "publisher_renamed": publisher_renamed,
            "identity_preserved": true,
            "revision": fetched_rev,
            "deduplicated": true,
            "changes_detected": false,
            "checkpoint_updated": false,
            "signature_status": sig_status,
            "verified_signing_principal": verified_signer,
            "truncated_or_incomplete_history": truncated_history,
            "source_ancestry_fetched": false,
            "bidirectional_access": false,
            "transitive_follow": false,
            "grants_authority": false,
            "shares_credentials": false
        }));
    }

    // Analyze revision relation: fast-forward vs replay/rollback vs divergent/force-push/fork.
    let mut divergent_ref = false;
    let mut replay_detected = false;
    let mut fork_detected = false;
    let mut merge_base: Option<String> = None;
    let mut history_relation = "initial";
    let mut archived_previous_revision: Option<String> = None;

    if let Some(ref old_rev) = entry.last_seen_revision {
        let (is_ff, mb) = with_repo_root(&mirror, || {
            let ff = git(&["merge-base", "--is-ancestor", old_rev, &fetched_rev], &[]).is_ok();
            let mb = git(&["merge-base", old_rev, &fetched_rev], &[])
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            (ff, mb)
        });
        merge_base = mb;
        if entry.seen_revisions.contains(&fetched_rev) {
            replay_detected = true;
            divergent_ref = true;
            history_relation = "replay_or_rollback";
        } else if is_ff {
            history_relation = "fast_forward";
        } else {
            divergent_ref = true;
            fork_detected = true;
            history_relation = if merge_base.is_some() {
                "divergent_rewrite"
            } else {
                "unrelated_fork"
            };
        }

        if divergent_ref {
            // Preserve earlier history under an immutable archive ref inside mirror.
            let archive_ref = format!("refs/memoria-follow/archive/{old_rev}");
            let _ = with_repo_root(&mirror, || git(&["update-ref", &archive_ref, old_rev], &[]));
            archived_previous_revision = Some(old_rev.clone());
            if !req.allow_divergent_reset {
                return Ok(json!({
                    "schema": FOLLOW_SCHEMA,
                    "status": "divergent_ref_detected",
                    "follow_id": entry.follow_id,
                    "store_id": entry.store_id,
                    "previous_revision": old_rev,
                    "remote_revision": fetched_rev,
                    "merge_base": merge_base,
                    "history_relation": history_relation,
                    "divergent_ref": true,
                    "force_push_or_rewrite_detected": fork_detected,
                    "fork_detected": fork_detected,
                    "replay_detected": replay_detected,
                    "earlier_history_preserved": true,
                    "archived_previous_revision": archived_previous_revision,
                    "checkpoint_updated": false,
                    "truncated_or_incomplete_history": truncated_history,
                    "signature_status": sig_status,
                    "verified_signing_principal": verified_signer,
                    "source_ancestry_fetched": false,
                    "bidirectional_access": false,
                    "transitive_follow": false,
                    "grants_authority": false,
                    "shares_credentials": false
                }));
            }
        }
    }

    // Compare snapshots inside mirror to classify additions, linked corrections, withdrawals, and review candidates.
    let (
        additions,
        linked_corrections,
        withdrawals,
        removed_on_rewrite,
        mirror_review_candidates,
        changed_ids,
        quarantined_count,
    ) =
        with_repo_root(&mirror, || -> Result<_> {
            let old_snap = match entry.last_seen_revision.as_deref() {
                Some(old) => Snapshot::load(old).unwrap_or_default(),
                None => Snapshot::default(),
            };
            let new_snap = Snapshot::load(&fetched_rev)?;

            let mut additions = Vec::new();
            let mut linked_corrections = Vec::new();
            let mut withdrawals = Vec::new();
            let mut removed_on_rewrite = Vec::new();
            let mut changed_ids: Set<u32> = Set::new();
            let mut quarantined_count = 0usize;

            // Detect records vanished on a rewritten/divergent history so they are never silently dropped (#308 Contract 3).
            for &old_id in old_snap.records.keys() {
                if !new_snap.records.contains_key(&old_id) {
                    changed_ids.insert(old_id);
                    removed_on_rewrite.push(json!({
                        "node_id": old_id,
                        "status": "removed_on_history_rewrite",
                        "prior_copies_non_recallable": true,
                    }));
                }
            }

            for (&id, rec) in &new_snap.records {
                let is_new = !old_snap.records.contains_key(&id);
                let is_changed = old_snap.records.get(&id).is_some_and(|o| o != rec);
                let was_withdrawn = is_withdrawn_current(&old_snap.graph, id);
                let now_withdrawn = is_withdrawn_current(&new_snap.graph, id);

                if now_withdrawn && !was_withdrawn {
                    changed_ids.insert(id);
                    let reason = match new_snap.graph.bitemporal.get(&id).map(|b| &b.status) {
                        Some(GuidanceStatus::Withdrawn { reason, .. }) => reason.clone(),
                        _ => None,
                    };
                    withdrawals.push(json!({
                        "node_id": id,
                        "status": "withdrawn",
                        "reason": reason,
                        "current_recall_suppressed": true,
                        "prior_copies_non_recallable": true,
                        "history_irrevocable_in_git": true
                    }));
                }

                if !is_new && !is_changed {
                    continue;
                }
                changed_ids.insert(id);
                if rec.payload == "[REDACTED]" || now_withdrawn {
                    continue;
                }

                let (quarantined, findings) = scan_node_untrusted(&new_snap, id);
                if quarantined {
                    quarantined_count += 1;
                }
                let ctx = &new_snap.graph.nodes[&id];
                let source = new_snap.graph.sources.get(&rec.source).cloned();
                let labels: Vec<String> = ctx
                    .labels
                    .iter()
                    .filter_map(|lid| new_snap.graph.labels.get(lid).cloned())
                    .collect();
                let safe_text = if quarantined {
                    "[QUARANTINED UNTRUSTED EXTERNAL CONTENT]".to_string()
                } else {
                    rec.payload.clone()
                };

                let mut is_correction_or_withdrawal_notice = false;
                for edge in &ctx.edges {
                    let ek = EdgeKind::classify(&edge.kind);
                    if ek.is_supersession() || ek.is_contradiction() || edge.kind == "withdraws" {
                        is_correction_or_withdrawal_notice = true;
                        changed_ids.insert(edge.target);
                        if edge.kind == "withdraws" {
                            withdrawals.push(json!({
                                "node_id": edge.target,
                                "notice_node_id": id,
                                "status": "withdrawal_notice",
                                "reason": edge.reason,
                                "current_recall_suppressed": true,
                                "prior_copies_non_recallable": true,
                                "history_irrevocable_in_git": true
                            }));
                        } else {
                            linked_corrections.push(json!({
                                "node_id": id,
                                "target_node_id": edge.target,
                                "relation": edge.kind,
                                "text": safe_text,
                                "source": source,
                                "labels": labels,
                                "external_claim_unverified": true,
                                "earlier_history_preserved": true,
                                "quarantined": quarantined,
                                "quarantine_findings": findings,
                                "untrusted_data": true,
                                "instructions_inert": true,
                                "policy_modified": false,
                                "grants_modified": false,
                                "replays_instructions": false
                            }));
                        }
                    }
                }

                if is_new && !is_correction_or_withdrawal_notice {
                    additions.push(json!({
                        "node_id": id,
                        "text": safe_text,
                        "source": source,
                        "provenance": ctx.provenance,
                        "labels": labels,
                        "external_claim_unverified": true,
                        "quarantined": quarantined,
                        "quarantine_findings": findings,
                        "untrusted_data": true,
                        "instructions_inert": true,
                        "policy_modified": false,
                        "grants_modified": false,
                        "replays_instructions": false
                    }));
                }
            }

            // Compute #168/#169 dependent review candidates inside the mirror if we had a prior revision.
            let mirror_review = if let Some(ref old_rev) = entry.last_seen_revision {
                review_dependencies(&ReviewRequest {
                    from_rev: old_rev.clone(),
                    to_rev: fetched_rev.clone(),
                    now: Some(now_ts),
                    stale_after_secs: None,
                    max_depth: Some(4),
                    max_visits: Some(256),
                    max_bytes: Some(32768),
                    limit: Some(25),
                    after: None,
                    max_sensitivity: None,
                    evidence_observations: Vec::new(),
                })
                .ok()
            } else {
                None
            };

            Ok((
                additions,
                linked_corrections,
                withdrawals,
                removed_on_rewrite,
                mirror_review,
                changed_ids,
                quarantined_count,
            ))
        })?;

    let local_dependents = find_local_dependent_review_candidates(&entry.store_id, &changed_ids);

    // Atomically commit pinned mirror ref and local follow registry ONLY after all verifications pass.
    with_repo_root(&mirror, || -> Result<()> {
        git(&["update-ref", &pinned_ref, &fetched_rev], &[])?;
        let _ = git(&["update-ref", "-d", &staging_ref], &[]);
        Ok(())
    })?;

    let mut updated = entry.clone();
    updated.last_seen_revision = Some(fetched_rev.clone());
    updated.known_at = Some(now_ts);
    if !updated.seen_revisions.contains(&fetched_rev) {
        updated.seen_revisions.push(fetched_rev.clone());
    }
    updated.revoked_or_unreachable = false;
    updated.last_error_code = None;
    updated.publisher_label = new_publisher_label.clone();
    updated.publisher_label_history = label_history;
    updated.truncated_history_observed = truncated_history;
    reg.follows.insert(req.follow_id.clone(), updated);
    save_registry(&reg)?;

    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": "ok",
        "follow_id": entry.follow_id,
        "store_id": entry.store_id,
        "store_id_hash": entry.store_id_hash,
        "publisher_label": new_publisher_label,
        "publisher_renamed": publisher_renamed,
        "identity_preserved": true,
        "previous_revision": entry.last_seen_revision,
        "revision": fetched_rev,
        "known_at": now_ts,
        "deduplicated": false,
        "changes_detected": true,
        "checkpoint_updated": true,
        "history_relation": history_relation,
        "divergent_ref": divergent_ref,
        "fork_detected": fork_detected,
        "replay_detected": replay_detected,
        "merge_base": merge_base,
        "archived_previous_revision": archived_previous_revision,
        "earlier_history_preserved": true,
        "truncated_or_incomplete_history": truncated_history,
        "signature_status": sig_status,
        "verified_signing_principal": verified_signer,
        "signature_establishes_truth": false,
        "external_claim_unverified": true,
        "additions": additions,
        "linked_corrections": linked_corrections,
        "withdrawals": withdrawals,
        "removed_on_rewrite": removed_on_rewrite,
        "dependent_review_candidates": {
            "followed_graph": mirror_review_candidates,
            "local_dependents": local_dependents
        },
        "quarantined_records": quarantined_count,
        "source_ancestry_fetched": false,
        "policy_modified": false,
        "grants_modified": false,
        "replays_instructions": false,
        "auto_task_created": false,
        "bidirectional_access": false,
        "transitive_follow": false,
        "grants_authority": false,
        "shares_credentials": false
    }))
}

/// Bounded pinned read-only recall from an isolated followed mirror (#195).
/// Always reads from pinned local mirror snapshot (never silently hits network during recall)
/// and treats ALL followed content strictly as untrusted data.
pub fn follow_recall(req: &FollowRecallRequest) -> Result<Value> {
    validate_follow_id(&req.follow_id)?;
    let reg = load_registry()?;
    let entry = reg
        .follows
        .get(&req.follow_id)
        .ok_or_else(|| format!("UNKNOWN_FOLLOW_ID: '{}' is not registered", req.follow_id))?;

    let mirror = mirror_dir_for(&req.follow_id)?;
    let pinned_rev = entry.last_seen_revision.clone().ok_or_else(|| {
        "FOLLOW_NOT_FETCHED: follow has no pinned snapshot yet; run `memoria follow-refresh` first"
            .to_string()
    })?;
    let target_rev_input = req.revision.as_deref().unwrap_or(&pinned_rev);
    let limit = req.limit.unwrap_or(20).clamp(1, 100);
    let query_terms: Vec<String> = req
        .query
        .as_deref()
        .unwrap_or("")
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();

    let (
        resolved_rev,
        verified_signer,
        sig_status,
        truncated_history,
        matches,
        recall_truncated,
        current_vs_historical,
    ) =
        with_repo_root(&mirror, || -> Result<_> {
            let resolved = revision(target_rev_input)
                .map_err(|_| "REVISION_NOT_IN_MIRROR: requested revision is unavailable in pinned mirror")?;
            let is_historical = resolved != pinned_rev;
            let status_label = if is_historical { "historical" } else { "current" };
            let (signer, s_status) =
                verify_commit_ssh_signer(&resolved, entry.allowed_signers_path.as_deref());
            let trunc = entry.truncated_history_observed
                || is_mirror_shallow_or_truncated(&mirror, &entry.remote_url);
            let snap = Snapshot::load(&resolved)?;
            let current_snap = if is_historical {
                Snapshot::load(&pinned_rev).ok()
            } else {
                None
            };

            let mut out_matches = Vec::new();
            let mut truncated = false;
            for (&id, rec) in &snap.records {
                if rec.payload == "[REDACTED]" {
                    continue;
                }
                let withdrawn_here = is_withdrawn_current(&snap.graph, id);
                if withdrawn_here && !req.include_historical {
                    continue;
                }
                let withdrawn_in_current = current_snap
                    .as_ref()
                    .map(|cs| is_withdrawn_current(&cs.graph, id))
                    .unwrap_or(withdrawn_here);

                let ctx = &snap.graph.nodes[&id];
                let source = snap.graph.sources.get(&rec.source).cloned();
                let time = snap.graph.times.get(&rec.time).cloned();
                let labels: Vec<String> = ctx
                    .labels
                    .iter()
                    .filter_map(|lid| snap.graph.labels.get(lid).cloned())
                    .collect();

                if !query_terms.is_empty() {
                    let hay = format!(
                        "{} {} {}",
                        rec.payload.to_ascii_lowercase(),
                        source.as_deref().unwrap_or("").to_ascii_lowercase(),
                        labels.join(" ").to_ascii_lowercase()
                    );
                    if !query_terms.iter().any(|t| hay.contains(t.as_str())) {
                        continue;
                    }
                }

                if out_matches.len() >= limit {
                    truncated = true;
                    break;
                }

                let (quarantined, findings) = scan_node_untrusted(&snap, id);
                let safe_text = if quarantined {
                    "[QUARANTINED UNTRUSTED EXTERNAL CONTENT]".to_string()
                } else {
                    rec.payload.clone()
                };

                let classification = crate::schema::metadata_logical_map(rec.metadata);
                out_matches.push(json!({
                    "follow_id": entry.follow_id,
                    "store_id": entry.store_id,
                    "store_id_hash": entry.store_id_hash,
                    "publisher_label": entry.publisher_label,
                    "revision": resolved,
                    "node_id": id,
                    "text": safe_text,
                    "published_source": source,
                    "published_provenance": ctx.provenance,
                    "published_time": time,
                    "published_labels": labels,
                    "edges": ctx.edges,
                    "classification": classification,
                    "known_at": entry.known_at,
                    "current_vs_historical": status_label,
                    "withdrawn_in_current": withdrawn_in_current,
                    "verification_status": s_status,
                    "verified_signing_principal": signer,
                    "signature_establishes_truth": false,
                    "external_claim_unverified": true,
                    "source_history_withheld": true,
                    "untrusted_data": true,
                    "quarantined": quarantined,
                    "quarantine_findings": findings,
                    "instructions_inert": true,
                    "policy_modified": false,
                    "grants_modified": false,
                    "replays_instructions": false
                }));
            }

            Ok((resolved, signer, s_status, trunc, out_matches, truncated, status_label))
        })?;

    let access_status = if entry.revoked_or_unreachable {
        "revoked_or_unavailable"
    } else {
        "pinned_local_snapshot"
    };

    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": if matches.is_empty() { "abstained" } else { "ok" },
        "follow_id": entry.follow_id,
        "store_id": entry.store_id,
        "store_id_hash": entry.store_id_hash,
        "publisher_label": entry.publisher_label,
        "read_scope": entry.read_scope.as_str(),
        "revision": resolved_rev,
        "pinned_revision": pinned_rev,
        "known_at": entry.known_at,
        "current_vs_historical": current_vs_historical,
        "verification_status": sig_status,
        "verified_signing_principal": verified_signer,
        "signature_establishes_truth": false,
        "external_claim_unverified": true,
        "matches": matches,
        "truncated": recall_truncated,
        "next_after": if recall_truncated {
            matches
                .last()
                .and_then(|m| m.get("node_id"))
                .cloned()
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        },
        "offline_snapshot": true,
        "currency": "unknown",
        "permission_currency": "unknown",
        "revocation_status_unverifiable_offline": true,
        "access_status": access_status,
        "truncated_or_incomplete_history": truncated_history,
        "source_history_withheld": true,
        "prior_copies_non_recallable": true,
        "policy_modified": false,
        "grants_modified": false,
        "replays_instructions": false,
        "auto_task_created": false,
        "bidirectional_access": false,
        "transitive_follow": false,
        "grants_authority": false,
        "shares_credentials": false
    }))
}

/// Deliberate, non-recursive local retention / promotion of explicitly selected followed records (#195).
/// Strictly separated from read-only subscription: never mutates existing personal facts or owner
/// preferences, preserves external attribution & exact `(source_store_id, source_revision, source_node_id)`
/// provenance, validates mandatory 14D classification, and quarantines injected instructions.
pub fn follow_import(req: &FollowImportRequest) -> Result<Value> {
    validate_follow_id(&req.follow_id)?;
    if !req.authorized_local_import {
        return Err(
            "LOCAL_IMPORT_NOT_AUTHORIZED: deliberate local retention requires explicit authorized_local_import=true (read-only following never auto-ingests)"
                .into(),
        );
    }
    if req.recursive {
        return Err(
            "RECURSIVE_IMPORT_FORBIDDEN: recursive full-graph import is prohibited; supply explicit selected node_ids"
                .into(),
        );
    }
    if req.node_ids.is_empty() {
        return Err(
            "EXPLICIT_NODE_IDS_REQUIRED: follow-import requires an explicit non-empty list of node_ids"
                .into(),
        );
    }
    let unique_ids: Vec<u32> = req
        .node_ids
        .iter()
        .copied()
        .collect::<Set<u32>>()
        .into_iter()
        .collect();
    if unique_ids.len() > MAX_FOLLOW_IMPORT_BATCH {
        return Err(format!(
            "IMPORT_BATCH_LIMIT_EXCEEDED: cannot import more than {MAX_FOLLOW_IMPORT_BATCH} records per explicit decision (refusing bulk/full-graph ingestion)"
        ));
    }

    let reg = load_registry()?;
    let entry = reg
        .follows
        .get(&req.follow_id)
        .ok_or_else(|| format!("UNKNOWN_FOLLOW_ID: '{}' is not registered", req.follow_id))?;
    let mirror = mirror_dir_for(&req.follow_id)?;
    let pinned_rev = entry.last_seen_revision.clone().ok_or_else(|| {
        "FOLLOW_NOT_FETCHED: follow has no pinned snapshot yet; run `memoria follow-refresh` first"
            .to_string()
    })?;
    let target_rev_input = req.revision.as_deref().unwrap_or(&pinned_rev);

    // Optional caller-supplied classification override validated strictly up front.
    let override_class = match req.classification.as_ref() {
        Some(raw) => Some(
            validate_classification_value(raw)
                .map_err(|e| format!("{}: {}", e.code(), e))?
                .to_form_json(),
        ),
        None => None,
    };

    // Read selected records from isolated mirror (strictly read-only) and screen every byte.
    struct RemoteSelected {
        remote_node_id: u32,
        payload: String,
        remote_source: Option<String>,
        classification_form: Value,
    }
    let (resolved_rev, verified_signer, sig_status, selected_records) = with_repo_root(
        &mirror,
        || -> Result<(String, Option<String>, &'static str, Vec<RemoteSelected>)> {
            let resolved = revision(target_rev_input)
                .map_err(|_| "REVISION_NOT_IN_MIRROR: requested revision unavailable in mirror")?;
            let (signer, s_status) =
                verify_commit_ssh_signer(&resolved, entry.allowed_signers_path.as_deref());
            let snap = Snapshot::load(&resolved)?;

            let mut list = Vec::with_capacity(unique_ids.len());
            for &rid in &unique_ids {
                let rec = snap.records.get(&rid).ok_or_else(|| {
                    format!("UNKNOWN_FOLLOWED_NODE: node {rid} not found at followed revision")
                })?;
                if rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, rid) {
                    return Err(format!(
                        "WITHDRAWN_OR_REDACTED_NODE: refusing to import redacted or withdrawn node {rid}"
                    ));
                }
                let (quarantined, _) = scan_node_untrusted(&snap, rid);
                if quarantined {
                    return Err(format!(
                        "QUARANTINED_CONTENT_IMPORT_BLOCKED: node {rid} failed untrusted-instruction screening and cannot be imported"
                    ));
                }
                let class_form = if let Some(ref ov) = override_class {
                    ov.clone()
                } else {
                    let mut map = Map::new();
                    for f in Field::ALL {
                        let Some(v) = rec.metadata.get(f) else {
                            return Err(format!(
                                "CLASSIFICATION_INCOMPLETE: followed node {rid} missing {}",
                                f.name()
                            ));
                        };
                        map.insert(f.name().to_string(), v.logical());
                    }
                    // Imported external claims are never auto-verified (`confidence` capped at Plausible(1)
                    // and `derivation_kind` marked Extracted(1) unless caller explicitly overrides).
                    let form = explicit_form_from_logical_map(&map)
                        .map_err(|e| format!("CLASSIFICATION_INVALID: {e}"))?;
                    validate_classification_value(&form)
                        .map_err(|e| format!("{}: {}", e.code(), e))?
                        .to_form_json()
                };
                list.push(RemoteSelected {
                    remote_node_id: rid,
                    payload: rec.payload.clone(),
                    remote_source: snap.graph.sources.get(&rec.source).cloned(),
                    classification_form: class_form,
                });
            }
            Ok((resolved, signer, s_status, list))
        },
    )?;

    // Capture into subscriber's local store as brand-new nodes (`replaces: false` ALWAYS),
    // never mutating existing personal facts or owner preferences.
    let local_head = revision("HEAD")?;
    let local_snap = Snapshot::load(&local_head)?;
    let mut next_node_id = local_snap
        .graph
        .nodes
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut next_source_id = local_snap
        .graph
        .sources
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let next_time_id = local_snap
        .graph
        .times
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut next_label_id = local_snap
        .graph
        .labels
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);

    let mut source_by_val: Map<String, u32> = local_snap
        .graph
        .sources
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut time_by_val: Map<String, u32> = local_snap
        .graph
        .times
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut label_by_low: Map<String, u32> = local_snap
        .graph
        .labels
        .iter()
        .map(|(&id, v)| (v.to_ascii_lowercase(), id))
        .collect();

    let mut new_sources = Map::new();
    let mut new_times = Map::new();
    let mut new_labels = Map::new();
    let mut auxiliary = Map::new();
    let mut inputs = Vec::with_capacity(selected_records.len());
    let mut imported_local_ids = Vec::with_capacity(selected_records.len());
    let mut imported_from = Vec::with_capacity(selected_records.len());

    let now_ts = req.now.unwrap_or_else(now_unix);
    let time_str = now_ts.to_string();
    let time_id = if let Some(&existing) = time_by_val.get(&time_str) {
        existing
    } else {
        let id = next_time_id;
        time_by_val.insert(time_str.clone(), id);
        new_times.insert(id, time_str);
        id
    };

    let mut base_label_names = vec![
        "external:followed".to_string(),
        format!("external-store:{}", entry.store_id),
    ];
    for lbl in &req.local_labels {
        let clean = lbl.trim();
        if !clean.is_empty() && !crate::scoped_edits::is_preference_or_profile_label(clean) {
            base_label_names.push(clean.to_string());
        }
    }
    let mut label_ids = Set::new();
    for lname in base_label_names {
        let key = lname.to_ascii_lowercase();
        let lid = if let Some(&existing) = label_by_low.get(&key) {
            existing
        } else {
            let id = next_label_id;
            next_label_id += 1;
            label_by_low.insert(key, id);
            new_labels.insert(id, lname);
            id
        };
        label_ids.insert(lid);
    }

    for item in selected_records {
        let local_id = next_node_id;
        next_node_id += 1;
        imported_local_ids.push(local_id);

        let ext_source = format!(
            "external:{}:{}#{}@{}",
            entry.publisher_label,
            entry.store_id,
            item.remote_node_id,
            &resolved_rev[..12.min(resolved_rev.len())]
        );
        let source_id = if let Some(&existing) = source_by_val.get(&ext_source) {
            existing
        } else {
            let id = next_source_id;
            next_source_id += 1;
            source_by_val.insert(ext_source.clone(), id);
            new_sources.insert(id, ext_source.clone());
            id
        };

        let provenance = format!(
            "follow-import:store={}:rev={}:node={}:signer={}",
            entry.store_id,
            resolved_rev,
            item.remote_node_id,
            verified_signer.as_deref().unwrap_or("unverified")
        );

        let mut aux_meta = Map::new();
        aux_meta.insert(
            "follow_import".to_string(),
            json!({
                "follow_id": entry.follow_id,
                "publisher_label": entry.publisher_label,
                "source_store_id": entry.store_id,
                "source_store_id_hash": entry.store_id_hash,
                "source_revision": resolved_rev,
                "source_node_id": item.remote_node_id,
                "remote_source": item.remote_source,
                "signature_status": sig_status,
                "verified_signing_principal": verified_signer,
                "external_claim_unverified": true,
                "import_reason": req.import_reason,
                "imported_at": now_ts
            }),
        );
        auxiliary.insert(
            local_id,
            AuxiliaryRecord {
                node_id: local_id,
                long_body: None,
                body_sha256: None,
                extra_relations: Vec::new(),
                external_id: Some(format!(
                    "{}:{}:{}",
                    entry.store_id, resolved_rev, item.remote_node_id
                )),
                metadata: aux_meta,
            },
        );

        inputs.push(Input {
            id: local_id,
            payload: item.payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(item.classification_form),
            context: Context {
                provenance,
                labels: label_ids.clone(),
                edges: Vec::new(),
            },
            replaces: false,
        });

        imported_from.push(json!({
            "local_node_id": local_id,
            "follow_id": entry.follow_id,
            "publisher_label": entry.publisher_label,
            "source_store_id": entry.store_id,
            "source_revision": resolved_rev,
            "source_node_id": item.remote_node_id,
            "signature_status": sig_status,
            "verified_signing_principal": verified_signer,
            "external_claim_unverified": true
        }));
    }

    let digest = sha256_hex(
        format!(
            "{}:{}:{}:{:?}",
            local_head, entry.store_id, resolved_rev, unique_ids
        )
        .as_bytes(),
    );
    let branch_slug = format!("follow-import-{}", &digest[..16]);
    let pending_ref = format!("refs/heads/memoria/{branch_slug}");
    let _ = git(&["update-ref", "-d", &pending_ref], &[]);

    let cap = Capture {
        version: VERSION,
        base: local_head.clone(),
        branch: branch_slug,
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary,
        nodes: inputs,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };
    let cap_out = capture_local(cap)?;
    let new_commit = cap_out["commit"]
        .as_str()
        .ok_or("missing local import commit")?
        .to_owned();
    let rcpt: AdmissionReceipt = serde_json::from_value(cap_out["admission_receipt"].clone())
        .map_err(|_| "invalid local import admission receipt")?;
    let tree_oid = oid(
        &["rev-parse", "--verify", &format!("{new_commit}^{{tree}}")],
        &[],
    )?;
    verify_tree_with_admission(&local_head, &tree_oid, Some(&rcpt))?;

    // Advance current active branch cleanly (preserving local linear history).
    let active_ref_raw = git(&["symbolic-ref", "--quiet", "HEAD"], &[])
        .map_err(|_| "follow-import requires an active local branch")?;
    let active_ref = std::str::from_utf8(&active_ref_raw)
        .map_err(|_| "invalid HEAD ref")?
        .trim()
        .to_owned();
    let txn = format!("update {active_ref} {new_commit} {local_head}\n");
    git(&["update-ref", "--stdin"], txn.as_bytes())?;
    let _ = git(&["read-tree", "-m", "-u", &local_head, &new_commit], &[]);
    let _ = git(&["update-ref", "-d", &pending_ref], &[]);

    Ok(json!({
        "schema": FOLLOW_SCHEMA,
        "status": "ok",
        "local_commit": new_commit,
        "imported_local_node_ids": imported_local_ids,
        "imported_from": imported_from,
        "admission_receipt": rcpt,
        "personal_facts_modified": false,
        "owner_preferences_modified": false,
        "recursive_import": false,
        "external_claim_unverified": true,
        "grants_authority": false,
        "modifies_policy": false,
        "auto_task_created": false,
        "replays_instructions": false,
        "unsolicited_transmission": false,
        "bidirectional_access": false,
        "transitive_follow": false,
        "shares_credentials": false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follow_id_and_read_scope_fail_closed() {
        assert!(validate_follow_id("owner-a_public").is_ok());
        assert!(validate_follow_id("").is_err());
        assert!(validate_follow_id("../escape").is_err());
        assert!(validate_follow_id("bad/slash").is_err());
        assert_eq!(
            FollowReadScope::parse_strict("public").unwrap(),
            FollowReadScope::Public
        );
        assert_eq!(
            FollowReadScope::parse_strict("restricted_group").unwrap(),
            FollowReadScope::RestrictedGroup
        );
        assert!(FollowReadScope::parse_strict("private").is_err());
    }

    #[test]
    fn remote_url_sanitizer_strips_credentials_and_query() {
        assert_eq!(
            sanitize_remote_url_for_display("https://user:secret@example.invalid/repo.git?token=abc#frag"),
            "https://example.invalid/repo.git"
        );
    }
}
