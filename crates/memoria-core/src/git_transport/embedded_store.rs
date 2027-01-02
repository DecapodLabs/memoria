//! Embedded existing-project Git store & explicit owned ref-namespace transport (#354).
//!
//! Enables an embedder (such as Decapod or standalone Memoria) to store canonical graph state
//! inside an existing project Git object database (normal checkout, linked worktree, detached
//! HEAD, unborn repo, bare repo, or packed-refs store) with ZERO disturbance to the product
//! working tree, index, `HEAD`, `refs/heads/*`, `refs/tags/*`, `refs/notes/*`, `refs/remotes/*`,
//! `refs/stash`, `FETCH_HEAD`, remote configuration, hooks, or upstream tracking.
//!
//! Design invariants:
//! - Strictly pure-Rust `#![forbid(unsafe_code)]`, zero extra Cargo dependencies, zero Decapod CLI dependency.
//! - Uses Git plumbing only (`rev-parse`, `fast-import`, `commit-tree`, `update-ref --no-deref --stdin`,
//!   `for-each-ref`, `fetch --refmap= --no-tags --no-write-fetch-head`, `push --atomic --porcelain --force-with-lease`,
//!   `ls-remote`). Never assumes `.git` is a directory or reads loose ref files directly.
//! - Validates caller-owned ref prefix and store identity fail-closed before touching Git.
//! - Never infers publish permission from `origin`; local-only operations invoke zero network or
//!   credential helpers even after any debounce interval.
//! - Never creates sibling directories, nested bare repos, or `<repo>/.local/` markers inside the
//!   product working tree.

use crate::git_transport::{
    committer_ident_in, git_in_dir, git_in_dir_with_env, is_commit_ancestor, resolve_ref_opt,
    validate_oid, validate_ref_name, GitBatchReader, RefCasOp, STAGING_SEQ,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{SystemTime, UNIX_EPOCH},
};

pub const EMBEDDED_STORE_MANIFEST_SCHEMA: &str = "memoria.embedded-store.v1";

/// Forbidden Git ref prefixes that an owned Memoria namespace may NEVER target or overlap.
const FORBIDDEN_REF_PREFIXES: &[&str] = &[
    "refs/heads",
    "refs/tags",
    "refs/notes",
    "refs/remotes",
    "refs/stash",
    "refs/replace",
    "refs/bisect",
    "refs/original",
];

/// Storage mode distinguishing embedded project Git storage (#354) from standalone/sidecar (#325).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePlacementMode {
    /// Embedded directly inside an existing project Git repository's object database under an
    /// explicit caller-owned ref namespace (e.g. `refs/memoria/embedded/<ns>`).
    EmbeddedProjectGit,
    /// Standalone or isolated bare/sidecar Git store under a distinct standalone namespace
    /// (e.g. `refs/memoria/standalone/<ns>` or `refs/memoria/graph`).
    StandaloneIsolated,
}

/// Verified Git repository layout discovered purely via `git rev-parse` plumbing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoLayout {
    pub repo_path: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_bare: bool,
    pub is_inside_work_tree: bool,
    pub is_linked_worktree: bool,
}

/// Explicit, opt-in scoped remote transport configuration.
///
/// Presence of an `origin` remote in Git config NEVER grants fetch or publish authority;
/// callers must supply this struct explicitly with `allow_fetch` / `allow_push`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRemoteTransport {
    pub remote_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_remote_url: Option<String>,
    #[serde(default)]
    pub allow_fetch: bool,
    #[serde(default)]
    pub allow_push: bool,
    #[serde(default = "default_true")]
    pub require_atomic_push: bool,
    #[serde(default)]
    pub filter_blobless: bool,
    #[serde(default)]
    pub sync_interval_secs: u64,
}

fn default_true() -> bool {
    true
}

/// Caller-supplied configuration for [`EmbeddedGitStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedGitStoreConfig {
    pub repo_path: PathBuf,
    /// Explicit owned ref namespace prefix without trailing slash, e.g.
    /// `"refs/memoria/embedded/project-alpha"` or `"refs/memoria/standalone/personal"`.
    pub ref_prefix: String,
    /// Stable logical store identity bound into `<ref_prefix>/meta/manifest`.
    pub store_id: String,
    pub placement: StoragePlacementMode,
    /// Optional explicit remote transport policy; `None` enforces strictly local-only mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<ScopedRemoteTransport>,
    /// Optional host-local state directory OUTSIDE the product repository for freshness markers
    /// and scratch locks. When `None`, zero files are written outside the Git object database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_state_dir: Option<PathBuf>,
}

/// Canonical manifest committed under `<ref_prefix>/meta/manifest` (file `manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedStoreManifest {
    pub schema_version: String,
    pub store_id: String,
    pub ref_prefix: String,
    pub placement: StoragePlacementMode,
}

/// Per-ref wire receipt parsed from `git push --porcelain` and verified via `git ls-remote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRefReceipt {
    pub ref_name: String,
    pub expected_old_oid: Option<String>,
    pub new_oid: Option<String>,
    pub observed_oid: Option<String>,
    pub porcelain_flag: String,
    pub summary: String,
    pub verified_readback: bool,
}

/// Typed outcome for local/remote publication in [`EmbeddedGitStore`] (#354, #349).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EmbeddedPublishOutcome {
    LocalAccepted {
        store_id: String,
        ref_prefix: String,
        updated_refs: BTreeMap<String, Option<String>>,
    },
    Published {
        store_id: String,
        ref_prefix: String,
        remote: String,
        receipts: Vec<VerifiedRefReceipt>,
    },
    ContentionCasRejected {
        store_id: String,
        rejected_refs: Vec<String>,
        detail: String,
    },
    StoreIdentityMismatch {
        expected_store_id: String,
        observed_store_id: String,
        location: String,
    },
    TransportUnavailable {
        remote: String,
        detail: String,
    },
    AtomicPushUnsupported {
        remote: String,
        detail: String,
    },
    UnsupportedOperation {
        code: String,
        detail: String,
    },
    Indeterminate {
        remote: String,
        detail: String,
        reconciliation_hint: String,
    },
}

/// Typed result of scoped fetch from an explicitly authorized remote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EmbeddedFetchOutcome {
    LocalOnlySkipped {
        store_id: String,
        reason: String,
    },
    Debounced {
        store_id: String,
        last_fetch_unix: u64,
    },
    Fetched {
        store_id: String,
        remote: String,
        tracking_refs: BTreeMap<String, String>,
        remote_manifest_verified: bool,
        last_fetch_unix: Option<u64>,
    },
    StoreIdentityMismatch {
        expected_store_id: String,
        observed_store_id: String,
        location: String,
    },
    TransportUnavailable {
        remote: String,
        detail: String,
    },
    UnsupportedOperation {
        code: String,
        detail: String,
    },
}

/// Complete before/after snapshot of product Git repository state for `#354` invariance proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductRepoSnapshot {
    pub head_symbolic: Option<String>,
    pub head_oid: Option<String>,
    pub refs_heads: BTreeMap<String, String>,
    pub refs_tags: BTreeMap<String, String>,
    pub refs_notes: BTreeMap<String, String>,
    pub refs_remotes: BTreeMap<String, String>,
    pub stash_oid: Option<String>,
    pub fetch_head_bytes: Option<Vec<u8>>,
    pub index_sha256: Option<String>,
    pub porcelain_status: String,
    pub remotes_config: String,
    pub hooks_config: String,
    pub dot_local_exists: bool,
}

/// Validate that `ref_prefix` is a safe, explicit, caller-owned namespace that NEVER overlaps
/// product branches, tags, notes, remotes, stash, or symbolic heads.
pub fn validate_owned_ref_prefix(
    ref_prefix: &str,
    placement: StoragePlacementMode,
) -> std::result::Result<String, String> {
    let trimmed = ref_prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with("refs/") {
        return Err(format!(
            "INVALID_OWNED_NAMESPACE: ref_prefix must start with 'refs/': '{ref_prefix}'"
        ));
    }
    validate_ref_name(&format!("{trimmed}/probe"))?;
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 3 {
        return Err(format!(
            "INVALID_OWNED_NAMESPACE: ref_prefix must include at least two segments below refs/ (e.g. refs/memoria/embedded/<ns>): '{trimmed}'"
        ));
    }
    for &forbidden in FORBIDDEN_REF_PREFIXES {
        if trimmed == forbidden || trimmed.starts_with(&format!("{forbidden}/")) {
            return Err(format!(
                "FORBIDDEN_PRODUCT_NAMESPACE: owned ref_prefix '{trimmed}' overlaps protected Git namespace '{forbidden}'"
            ));
        }
    }
    // Keep standalone and embedded namespaces strictly distinct (#354).
    match placement {
        StoragePlacementMode::EmbeddedProjectGit => {
            if trimmed == "refs/memoria/graph"
                || trimmed.starts_with("refs/memoria/graph/")
                || trimmed == "refs/memoria/standalone"
                || trimmed.starts_with("refs/memoria/standalone/")
            {
                return Err(format!(
                    "NAMESPACE_MODE_CONFLICT: embedded project Git store cannot reuse standalone namespace '{trimmed}'"
                ));
            }
        }
        StoragePlacementMode::StandaloneIsolated => {
            if trimmed == "refs/memoria/embedded" || trimmed.starts_with("refs/memoria/embedded/") {
                return Err(format!(
                    "NAMESPACE_MODE_CONFLICT: standalone isolated store cannot reuse embedded namespace '{trimmed}'"
                ));
            }
        }
    }
    Ok(trimmed.to_owned())
}

pub fn validate_store_id(store_id: &str) -> std::result::Result<String, String> {
    let trimmed = store_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!("INVALID_STORE_ID: '{store_id}'"));
    }
    Ok(trimmed.to_owned())
}

fn validate_tree_rel_path(rel_path: &str) -> std::result::Result<(), String> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\n')
        || rel_path.contains('\r')
        || rel_path.contains('\0')
        || rel_path.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("UNSAFE_TREE_PATH: '{rel_path}'"));
    }
    Ok(())
}

/// Discover an existing Git store layout purely via Git plumbing (`git rev-parse`).
pub fn resolve_git_layout(repo_path: &Path) -> std::result::Result<GitRepoLayout, String> {
    if !repo_path.exists() {
        return Err(format!(
            "GIT_STORE_NOT_FOUND: '{}' does not exist",
            repo_path.display()
        ));
    }
    let raw = git_in_dir(
        repo_path,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--is-bare-repository",
            "--is-inside-work-tree",
        ],
        &[],
    )
    .map_err(|e| format!("NOT_A_GIT_REPOSITORY: {} ({e})", repo_path.display()))?;
    let lines: Vec<String> = String::from_utf8_lossy(&raw)
        .lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 4 {
        return Err(format!(
            "GIT_LAYOUT_PARSE_FAILED: unexpected rev-parse output for {}",
            repo_path.display()
        ));
    }
    let git_dir = PathBuf::from(&lines[0]);
    let common_dir = PathBuf::from(&lines[1]);
    let is_bare = lines[2] == "true";
    let is_inside_work_tree = lines[3] == "true";
    let is_linked_worktree = !is_bare && git_dir != common_dir;
    Ok(GitRepoLayout {
        repo_path: repo_path.to_path_buf(),
        git_dir,
        common_dir,
        is_bare,
        is_inside_work_tree,
        is_linked_worktree,
    })
}

/// Capture a complete snapshot of all product-owned Git refs, checkout state, `FETCH_HEAD`,
/// index digest, stash, remote config, and hooks config to prove zero disturbance (#354).
pub fn snapshot_product_repo(repo_path: &Path) -> std::result::Result<ProductRepoSnapshot, String> {
    let layout = resolve_git_layout(repo_path)?;
    let head_symbolic = git_in_dir(repo_path, &["symbolic-ref", "--quiet", "HEAD"], &[])
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .filter(|s| !s.is_empty());
    let head_oid = git_in_dir(repo_path, &["rev-parse", "--verify", "--quiet", "HEAD"], &[])
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .filter(|s| !s.is_empty());

    let collect_prefix = |prefix: &str| -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Ok(raw) = git_in_dir(
            repo_path,
            &["for-each-ref", "--format=%(refname) %(objectname)", prefix],
            &[],
        ) {
            for line in String::from_utf8_lossy(&raw).lines() {
                let mut parts = line.split_whitespace();
                if let (Some(r), Some(o)) = (parts.next(), parts.next()) {
                    out.insert(r.to_owned(), o.to_owned());
                }
            }
        }
        out
    };

    let stash_oid = resolve_ref_opt(repo_path, "refs/stash").ok().flatten();
    let fetch_head_bytes = fs::read(layout.git_dir.join("FETCH_HEAD")).ok();
    let index_sha256 = fs::read(layout.git_dir.join("index"))
        .ok()
        .map(|b| crate::codec::sha256_hex(&b));
    let porcelain_status = if layout.is_bare {
        String::new()
    } else {
        git_in_dir(repo_path, &["status", "--porcelain=v1", "-uall"], &[])
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let remotes_config = git_in_dir(
        repo_path,
        &["config", "--local", "--get-regexp", "^(remote\\.|branch\\.)"],
        &[],
    )
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();
    let hooks_config = git_in_dir(
        repo_path,
        &["config", "--local", "--get-regexp", "^core\\.hooksPath$"],
        &[],
    )
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();
    let dot_local_exists = !layout.is_bare && repo_path.join(".local").exists();

    Ok(ProductRepoSnapshot {
        head_symbolic,
        head_oid,
        refs_heads: collect_prefix("refs/heads"),
        refs_tags: collect_prefix("refs/tags"),
        refs_notes: collect_prefix("refs/notes"),
        refs_remotes: collect_prefix("refs/remotes"),
        stash_oid,
        fetch_head_bytes,
        index_sha256,
        porcelain_status,
        remotes_config,
        hooks_config,
        dot_local_exists,
    })
}

/// Verified handle for storing Memoria graph objects and owned custom refs inside any existing
/// Git repository without disturbing product state (#354).
#[derive(Clone, Debug)]
pub struct EmbeddedGitStore {
    layout: GitRepoLayout,
    ref_prefix: String,
    store_id: String,
    placement: StoragePlacementMode,
    transport: Option<ScopedRemoteTransport>,
    host_state_dir: Option<PathBuf>,
}

impl EmbeddedGitStore {
    /// Open and verify an existing Git store (normal checkout, linked worktree, detached HEAD,
    /// unborn repository, bare store, or packed-refs store).
    ///
    /// If `<ref_prefix>/meta/manifest` already exists, verifies `store_id` and `ref_prefix`
    /// fail-closed before admitting any read or write.
    pub fn open(config: EmbeddedGitStoreConfig) -> std::result::Result<Self, String> {
        let ref_prefix = validate_owned_ref_prefix(&config.ref_prefix, config.placement)?;
        let store_id = validate_store_id(&config.store_id)?;
        let layout = resolve_git_layout(&config.repo_path)?;
        if let Some(ref state_dir) = config.host_state_dir {
            // Ensure host_state_dir never silently lands inside a non-bare product working tree.
            if !layout.is_bare && state_dir.starts_with(&layout.repo_path) {
                return Err(format!(
                    "STATE_DIR_INSIDE_PRODUCT_TREE: host_state_dir '{}' must reside outside product checkout '{}'",
                    state_dir.display(),
                    layout.repo_path.display()
                ));
            }
        }
        if let Some(ref tr) = config.transport {
            if tr.remote_name.trim().is_empty()
                || !tr
                    .remote_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!("INVALID_REMOTE_NAME: '{}'", tr.remote_name));
            }
        }
        let store = Self {
            layout,
            ref_prefix,
            store_id,
            placement: config.placement,
            transport: config.transport,
            host_state_dir: config.host_state_dir,
        };
        if let Some(existing) = store.read_local_manifest()? {
            if existing.store_id != store.store_id || existing.ref_prefix != store.ref_prefix {
                return Err(format!(
                    "STORE_IDENTITY_MISMATCH: expected ({}, {}), found ({}, {})",
                    store.store_id, store.ref_prefix, existing.store_id, existing.ref_prefix
                ));
            }
        }
        Ok(store)
    }

    pub fn layout(&self) -> &GitRepoLayout {
        &self.layout
    }

    pub fn repo_path(&self) -> &Path {
        &self.layout.repo_path
    }

    pub fn ref_prefix(&self) -> &str {
        &self.ref_prefix
    }

    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    pub fn placement(&self) -> StoragePlacementMode {
        self.placement
    }

    pub fn manifest_ref(&self) -> String {
        format!("{}/meta/manifest", self.ref_prefix)
    }

    pub fn accepted_ref(&self) -> String {
        format!("{}/accepted", self.ref_prefix)
    }

    pub fn writer_ref(&self, writer_id: &str) -> std::result::Result<String, String> {
        crate::git_transport::writer_ref_name(&format!("{}/writers", self.ref_prefix), writer_id)
    }

    pub fn staging_prefix(&self) -> String {
        format!("{}/staging/", self.ref_prefix)
    }

    pub fn remote_tracking_prefix(&self, remote: &str) -> String {
        format!("{}/remotes/{remote}/", self.ref_prefix)
    }

    /// Validate that `ref_name` resides strictly inside this store's owned namespace and
    /// is not a forbidden product ref.
    pub fn validate_owned_ref(&self, ref_name: &str) -> std::result::Result<(), String> {
        validate_ref_name(ref_name)?;
        let required = format!("{}/", self.ref_prefix);
        if !ref_name.starts_with(&required) {
            return Err(format!(
                "OWNED_NAMESPACE_VIOLATION: ref '{ref_name}' is outside owned prefix '{}'",
                self.ref_prefix
            ));
        }
        Ok(())
    }

    /// Validate that `ref_name` is a durable owned ref eligible for remote publication
    /// (explicitly blocking staging refs and local remote-tracking refs!).
    pub fn validate_publishable_ref(&self, ref_name: &str) -> std::result::Result<(), String> {
        self.validate_owned_ref(ref_name)?;
        if ref_name.starts_with(&self.staging_prefix()) {
            return Err(format!(
                "STAGING_REF_PUBLISH_FORBIDDEN: staging ref '{ref_name}' may never be pushed"
            ));
        }
        if ref_name.starts_with(&format!("{}/remotes/", self.ref_prefix)) {
            return Err(format!(
                "TRACKING_REF_PUBLISH_FORBIDDEN: local tracking ref '{ref_name}' may never be pushed"
            ));
        }
        Ok(())
    }

    /// Read the manifest stored at `<ref_prefix>/meta/manifest`, if initialized.
    pub fn read_local_manifest(&self) -> std::result::Result<Option<EmbeddedStoreManifest>, String> {
        let mref = self.manifest_ref();
        let Some(oid) = resolve_ref_opt(&self.layout.repo_path, &mref)? else {
            return Ok(None);
        };
        let raw = git_in_dir(
            &self.layout.repo_path,
            &["cat-file", "-p", &format!("{oid}:manifest.json")],
            &[],
        )?;
        let parsed: EmbeddedStoreManifest = serde_json::from_slice(&raw)
            .map_err(|e| format!("CORRUPT_STORE_MANIFEST: {e}"))?;
        Ok(Some(parsed))
    }

    /// Initialize `<ref_prefix>/meta/manifest` idempotently using CAS create (never touching HEAD
    /// or working tree). Returns the manifest commit OID.
    pub fn ensure_manifest(&self) -> std::result::Result<String, String> {
        let mref = self.manifest_ref();
        if let Some(oid) = resolve_ref_opt(&self.layout.repo_path, &mref)? {
            let existing = self
                .read_local_manifest()?
                .ok_or_else(|| "CORRUPT_STORE_MANIFEST: manifest commit unreadable".to_owned())?;
            if existing.store_id != self.store_id || existing.ref_prefix != self.ref_prefix {
                return Err(format!(
                    "STORE_IDENTITY_MISMATCH: expected ({}, {}), found ({}, {})",
                    self.store_id, self.ref_prefix, existing.store_id, existing.ref_prefix
                ));
            }
            return Ok(oid);
        }
        let manifest = EmbeddedStoreManifest {
            schema_version: EMBEDDED_STORE_MANIFEST_SCHEMA.to_owned(),
            store_id: self.store_id.clone(),
            ref_prefix: self.ref_prefix.clone(),
            placement: self.placement,
        };
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("serialize manifest failed: {e}"))?;
        let commit_oid = self.stage_commit_tree_from_files(
            None,
            &[("manifest.json".to_owned(), bytes)],
            &format!("memoria: initialize store manifest {}", self.store_id),
        )?;
        match self.atomic_update_owned_refs_local(&[RefCasOp::Update {
            ref_name: mref.clone(),
            new_oid: commit_oid.clone(),
            expected_old_oid: None,
        }]) {
            Ok(_) => Ok(commit_oid),
            Err(_) => {
                // Concurrent init race: re-verify manifest identity fail-closed.
                let oid = resolve_ref_opt(&self.layout.repo_path, &mref)?
                    .ok_or_else(|| "manifest CAS failed and ref still absent".to_owned())?;
                let existing = self
                    .read_local_manifest()?
                    .ok_or_else(|| "CORRUPT_STORE_MANIFEST".to_owned())?;
                if existing.store_id != self.store_id || existing.ref_prefix != self.ref_prefix {
                    return Err(format!(
                        "STORE_IDENTITY_MISMATCH: expected ({}, {}), found ({}, {})",
                        self.store_id, self.ref_prefix, existing.store_id, existing.ref_prefix
                    ));
                }
                Ok(oid)
            }
        }
    }

    /// Stage an immutable commit object containing ONLY the declared files (plus optional base
    /// tree inheritance when `base_parent` is `Some`) using a temporary staging ref STRICTLY
    /// inside `<ref_prefix>/staging/` that is deleted immediately after `fast-import`.
    ///
    /// Never writes to product working tree, index, `HEAD`, or ordinary refs.
    pub fn stage_commit_tree_from_files(
        &self,
        base_parent: Option<&str>,
        files: &[(String, Vec<u8>)],
        message: &str,
    ) -> std::result::Result<String, String> {
        self.stage_commit_with_parents(base_parent, &[], files, message)
    }

    /// Stage a single-parent or multi-parent commit object from exact file entries using
    /// `git fast-import` inside `<ref_prefix>/staging/*`, deleting the temporary staging ref
    /// before returning the commit OID.
    pub fn stage_commit_with_parents(
        &self,
        base_parent: Option<&str>,
        extra_parents: &[String],
        files: &[(String, Vec<u8>)],
        message: &str,
    ) -> std::result::Result<String, String> {
        self.stage_commit_internal(base_parent, extra_parents, files, message, false)
    }

    /// Stage a commit whose tree contains EXACTLY `files` (`deleteall` before writing files)
    /// while preserving `base_parent` + `extra_parents` commit ancestry (for canonical rollups).
    pub fn stage_exact_tree_with_parents(
        &self,
        base_parent: Option<&str>,
        extra_parents: &[String],
        files: &[(String, Vec<u8>)],
        message: &str,
    ) -> std::result::Result<String, String> {
        self.stage_commit_internal(base_parent, extra_parents, files, message, true)
    }

    fn stage_commit_internal(
        &self,
        base_parent: Option<&str>,
        extra_parents: &[String],
        files: &[(String, Vec<u8>)],
        message: &str,
        delete_all_first: bool,
    ) -> std::result::Result<String, String> {
        if files.is_empty() {
            return Err("stage_commit requires at least one file".into());
        }
        if let Some(base) = base_parent {
            validate_oid(base)?;
        }
        for p in extra_parents {
            validate_oid(p)?;
        }
        let ident = committer_ident_in(&self.layout.repo_path)?;
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staging_ref = format!(
            "{}s-{}-{seq}-{nanos}",
            self.staging_prefix(),
            std::process::id()
        );
        self.validate_owned_ref(&staging_ref)?;

        let mut stream = Vec::with_capacity(
            files
                .iter()
                .map(|(p, b)| p.len() + b.len() + 64)
                .sum::<usize>()
                + 256,
        );
        let _ = write!(
            stream,
            "commit {staging_ref}\nmark :1\ncommitter {ident}\ndata {}\n{message}\n",
            message.len()
        );
        if let Some(p) = base_parent {
            let _ = writeln!(stream, "from {p}");
        }
        let mut seen_parents: BTreeSet<&str> = BTreeSet::new();
        if let Some(p) = base_parent {
            seen_parents.insert(p);
        }
        for mp in extra_parents {
            if seen_parents.insert(mp.as_str()) {
                let _ = writeln!(stream, "merge {mp}");
            }
        }
        if delete_all_first {
            stream.extend_from_slice(b"deleteall\n");
        }
        for (rel, bytes) in files {
            let clean = rel.trim_start_matches('/');
            if clean.is_empty() || clean.contains("..") || clean.contains('\n') {
                return Err(format!("unsafe path in staged commit: '{rel}'"));
            }
            let _ = write!(stream, "M 100644 inline {clean}\ndata {}\n", bytes.len());
            stream.extend_from_slice(bytes);
            stream.push(b'\n');
        }
        stream.extend_from_slice(b"get-mark :1\ndone\n");

        let out = git_in_dir(
            &self.layout.repo_path,
            &[
                "-c",
                "pack.compression=1",
                "-c",
                "core.compression=1",
                "fast-import",
                "--quiet",
                "--done",
            ],
            &stream,
        )?;
        let commit_oid = String::from_utf8_lossy(&out).trim().to_owned();
        let _ = git_in_dir(
            &self.layout.repo_path,
            &["update-ref", "--no-deref", "-d", &staging_ref],
            &[],
        );
        validate_oid(&commit_oid)?;
        Ok(commit_oid)
    }

    /// Execute an all-or-nothing local CAS update over refs STRICTLY inside `<ref_prefix>/*`
    /// using `git update-ref --no-deref --stdin` (`start`/`prepare`/`commit`).
    pub fn atomic_update_owned_refs_local(
        &self,
        ops: &[RefCasOp],
    ) -> std::result::Result<EmbeddedPublishOutcome, String> {
        if ops.is_empty() {
            return Ok(EmbeddedPublishOutcome::LocalAccepted {
                store_id: self.store_id.clone(),
                ref_prefix: self.ref_prefix.clone(),
                updated_refs: BTreeMap::new(),
            });
        }
        let mut script = String::from("start\n");
        let mut updated_refs = BTreeMap::new();
        for op in ops {
            match op {
                RefCasOp::Update {
                    ref_name,
                    new_oid,
                    expected_old_oid,
                } => {
                    self.validate_owned_ref(ref_name)?;
                    validate_oid(new_oid)?;
                    if let Some(old) = expected_old_oid {
                        validate_oid(old)?;
                        script.push_str(&format!("update {ref_name} {new_oid} {old}\n"));
                    } else {
                        script.push_str(&format!("create {ref_name} {new_oid}\n"));
                    }
                    updated_refs.insert(ref_name.clone(), Some(new_oid.clone()));
                }
                RefCasOp::Delete {
                    ref_name,
                    expected_old_oid,
                } => {
                    self.validate_owned_ref(ref_name)?;
                    validate_oid(expected_old_oid)?;
                    script.push_str(&format!("delete {ref_name} {expected_old_oid}\n"));
                    updated_refs.insert(ref_name.clone(), None);
                }
            }
        }
        script.push_str("prepare\ncommit\n");
        match git_in_dir(
            &self.layout.repo_path,
            &["update-ref", "--no-deref", "--stdin"],
            script.as_bytes(),
        ) {
            Ok(_) => Ok(EmbeddedPublishOutcome::LocalAccepted {
                store_id: self.store_id.clone(),
                ref_prefix: self.ref_prefix.clone(),
                updated_refs,
            }),
            Err(e) => {
                let rejected: Vec<String> = ops
                    .iter()
                    .map(|o| match o {
                        RefCasOp::Update { ref_name, .. } | RefCasOp::Delete { ref_name, .. } => {
                            ref_name.clone()
                        }
                    })
                    .collect();
                Ok(EmbeddedPublishOutcome::ContentionCasRejected {
                    store_id: self.store_id.clone(),
                    rejected_refs: rejected,
                    detail: e,
                })
            }
        }
    }

    /// List all durable refs strictly under `<ref_prefix>/` (excluding `staging/` and `remotes/`).
    pub fn list_owned_refs(&self) -> std::result::Result<BTreeMap<String, String>, String> {
        let out = git_in_dir(
            &self.layout.repo_path,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                &self.ref_prefix,
            ],
            &[],
        )?;
        let staging = self.staging_prefix();
        let remotes = format!("{}/remotes/", self.ref_prefix);
        let mut map = BTreeMap::new();
        for line in String::from_utf8_lossy(&out).lines() {
            let mut parts = line.split_whitespace();
            if let (Some(r), Some(o)) = (parts.next(), parts.next()) {
                if !r.starts_with(&staging) && !r.starts_with(&remotes) {
                    map.insert(r.to_owned(), o.to_owned());
                }
            }
        }
        Ok(map)
    }

    /// Open a scoped, daemonless `git cat-file --batch` reader against this repository (#359).
    ///
    /// Closing/dropping the reader terminates the child process cleanly and never mutates any
    /// product ref, working tree, or index state.
    pub fn open_batch_reader(&self) -> std::result::Result<GitBatchReader, String> {
        GitBatchReader::open(&self.layout.repo_path)
    }

    /// Read a file blob at `<commit_oid>:<path>` directly from the Git object database.
    pub fn read_blob_at(
        &self,
        commit_oid: &str,
        rel_path: &str,
    ) -> std::result::Result<Option<Vec<u8>>, String> {
        validate_oid(commit_oid)?;
        match git_in_dir(
            &self.layout.repo_path,
            &["cat-file", "-p", &format!("{commit_oid}:{rel_path}")],
            &[],
        ) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(_) => Ok(None),
        }
    }

    /// Read multiple file blobs at `<commit_oid>:<rel_path>` through a single scoped
    /// `git cat-file --batch` subprocess instead of spawning one `git cat-file -p` per blob (#359).
    ///
    /// Preserves fail-closed commit OID validation, safe relative path validation, and zero
    /// product repository disturbance. Missing or non-blob paths are omitted from the returned map.
    pub fn read_blobs_at_commit_batch(
        &self,
        commit_oid: &str,
        rel_paths: &[String],
    ) -> std::result::Result<BTreeMap<String, Vec<u8>>, String> {
        validate_oid(commit_oid)?;
        for rel in rel_paths {
            validate_tree_rel_path(rel)?;
        }
        let mut out = BTreeMap::new();
        if rel_paths.is_empty() {
            return Ok(out);
        }
        let mut reader = self.open_batch_reader()?;
        for rel in rel_paths {
            if out.contains_key(rel) {
                continue;
            }
            if let Some(bytes) = reader.read_blob(commit_oid, rel)? {
                out.insert(rel.clone(), bytes);
            }
        }
        Ok(out)
    }

    /// List all blob paths in a commit tree under optional `subpath` (e.g. `"note-data/envelopes"`).
    pub fn list_tree_paths(
        &self,
        commit_oid: &str,
        subpath: Option<&str>,
    ) -> std::result::Result<Vec<String>, String> {
        validate_oid(commit_oid)?;
        let mut args = vec!["ls-tree", "-r", "--name-only", commit_oid];
        if let Some(sub) = subpath {
            args.push("--");
            args.push(sub);
        }
        let out = match git_in_dir(&self.layout.repo_path, &args, &[]) {
            Ok(b) => b,
            Err(_) => return Ok(Vec::new()),
        };
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect())
    }

    /// Freshness marker path kept strictly inside `host_state_dir` (NEVER inside product repo!),
    /// keyed by SHA-256 of `(store_id, ref_prefix, remote)` (#285).
    fn freshness_marker_path(&self, remote: &str) -> Option<PathBuf> {
        let dir = self.host_state_dir.as_ref()?;
        let key = crate::codec::sha256_hex(
            format!("{}|{}|{}", self.store_id, self.ref_prefix, remote).as_bytes(),
        );
        Some(dir.join(format!("freshness-{key}.ts")))
    }

    pub fn read_state_freshness_unix(&self, remote: &str) -> Option<u64> {
        let path = self.freshness_marker_path(remote)?;
        fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
    }

    fn write_state_freshness_unix(&self, remote: &str, ts: u64) -> std::result::Result<(), String> {
        let Some(path) = self.freshness_marker_path(remote) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create host_state_dir failed: {e}"))?;
        }
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp, format!("{ts}\n"))
            .map_err(|e| format!("write freshness tmp failed: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("rename freshness marker failed: {e}"))?;
        Ok(())
    }

    fn verify_configured_remote_url(
        &self,
        tr: &ScopedRemoteTransport,
    ) -> std::result::Result<(), String> {
        let Some(ref expected) = tr.expected_remote_url else {
            return Ok(());
        };
        let actual = git_in_dir(
            &self.layout.repo_path,
            &["remote", "get-url", &tr.remote_name],
            &[],
        )
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .map_err(|e| format!("REMOTE_NOT_CONFIGURED: '{}' ({e})", tr.remote_name))?;
        if actual != *expected {
            return Err(format!(
                "REMOTE_URL_MISMATCH: remote '{}' expected '{expected}', got '{actual}'",
                tr.remote_name
            ));
        }
        Ok(())
    }

    /// Perform an explicitly authorized, strictly scoped fetch of ONLY `<ref_prefix>/*` into
    /// `<ref_prefix>/remotes/<remote>/*` without touching `FETCH_HEAD`, product `refs/remotes/*`,
    /// tags, submodules, or auto-maintenance (#354, #285).
    ///
    /// When `transport` is `None` or `allow_fetch == false`, invokes ZERO network or credential
    /// commands (even if `force == true` or any debounce interval elapsed).
    pub fn fetch_owned_namespace(
        &self,
        force: bool,
    ) -> std::result::Result<EmbeddedFetchOutcome, String> {
        let Some(ref tr) = self.transport else {
            return Ok(EmbeddedFetchOutcome::LocalOnlySkipped {
                store_id: self.store_id.clone(),
                reason: "local_only_no_transport_configured".to_owned(),
            });
        };
        if !tr.allow_fetch {
            return Ok(EmbeddedFetchOutcome::LocalOnlySkipped {
                store_id: self.store_id.clone(),
                reason: "fetch_not_authorized_in_transport_policy".to_owned(),
            });
        }
        if let Err(e) = self.verify_configured_remote_url(tr) {
            return Ok(EmbeddedFetchOutcome::UnsupportedOperation {
                code: "REMOTE_POLICY_MISMATCH".to_owned(),
                detail: e,
            });
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if !force && tr.sync_interval_secs > 0 {
            if let Some(last) = self.read_state_freshness_unix(&tr.remote_name) {
                if now.saturating_sub(last) < tr.sync_interval_secs {
                    return Ok(EmbeddedFetchOutcome::Debounced {
                        store_id: self.store_id.clone(),
                        last_fetch_unix: last,
                    });
                }
            }
        }

        let track_prefix = self.remote_tracking_prefix(&tr.remote_name);
        // Probe exact remote refs under `<ref_prefix>/*` first so absent `accepted` / `meta/manifest`
        // refs on a fresh remote never break `git fetch`, and staging/tracking refs are excluded
        // before transferring any objects!
        let ls_out = match git_in_dir(
            &self.layout.repo_path,
            &[
                "ls-remote",
                "--refs",
                &tr.remote_name,
                &format!("{}/*", self.ref_prefix),
            ],
            &[],
        ) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                return Ok(EmbeddedFetchOutcome::TransportUnavailable {
                    remote: tr.remote_name.clone(),
                    detail: e,
                });
            }
        };

        let staging_prefix = self.staging_prefix();
        let remotes_prefix = format!("{}/remotes/", self.ref_prefix);
        let owned_prefix_slash = format!("{}/", self.ref_prefix);
        let mut refspecs: Vec<String> = Vec::new();
        for line in ls_out.lines() {
            let mut parts = line.split_whitespace();
            let (Some(_oid), Some(rname)) = (parts.next(), parts.next()) else {
                continue;
            };
            if rname.starts_with(&staging_prefix) || rname.starts_with(&remotes_prefix) {
                continue;
            }
            if let Some(rel) = rname.strip_prefix(&owned_prefix_slash) {
                if !rel.is_empty() {
                    refspecs.push(format!("+{rname}:{track_prefix}{rel}"));
                }
            }
        }

        if refspecs.is_empty() {
            self.write_state_freshness_unix(&tr.remote_name, now)?;
            return Ok(EmbeddedFetchOutcome::Fetched {
                store_id: self.store_id.clone(),
                remote: tr.remote_name.clone(),
                tracking_refs: BTreeMap::new(),
                remote_manifest_verified: false,
                last_fetch_unix: Some(now),
            });
        }

        let mut args: Vec<&str> = vec![
            "fetch",
            "--refmap=",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-recurse-submodules",
        ];
        if tr.filter_blobless {
            args.push("--filter=blob:none");
        }
        args.push(tr.remote_name.as_str());
        for rs in &refspecs {
            args.push(rs.as_str());
        }
        if let Err(e) = git_in_dir(&self.layout.repo_path, &args, &[]) {
            return Ok(EmbeddedFetchOutcome::TransportUnavailable {
                remote: tr.remote_name.clone(),
                detail: e,
            });
        }

        // Verify remote manifest identity if present before admitting fetched refs.
        let mut remote_manifest_verified = false;
        let remote_mref = format!("{track_prefix}meta/manifest");
        if let Some(moid) = resolve_ref_opt(&self.layout.repo_path, &remote_mref)? {
            let raw = git_in_dir(
                &self.layout.repo_path,
                &["cat-file", "-p", &format!("{moid}:manifest.json")],
                &[],
            )?;
            let parsed: EmbeddedStoreManifest = serde_json::from_slice(&raw)
                .map_err(|e| format!("CORRUPT_REMOTE_MANIFEST: {e}"))?;
            if parsed.store_id != self.store_id || parsed.ref_prefix != self.ref_prefix {
                return Ok(EmbeddedFetchOutcome::StoreIdentityMismatch {
                    expected_store_id: self.store_id.clone(),
                    observed_store_id: parsed.store_id,
                    location: format!("remote:{}:{}", tr.remote_name, remote_mref),
                });
            }
            remote_manifest_verified = true;
        }

        let out = git_in_dir(
            &self.layout.repo_path,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                track_prefix.trim_end_matches('/'),
            ],
            &[],
        )?;
        let mut tracking_refs = BTreeMap::new();
        for line in String::from_utf8_lossy(&out).lines() {
            let mut parts = line.split_whitespace();
            if let (Some(r), Some(o)) = (parts.next(), parts.next()) {
                if let Some(rel) = r.strip_prefix(&track_prefix) {
                    tracking_refs.insert(format!("{}/{rel}", self.ref_prefix), o.to_owned());
                }
            }
        }

        self.write_state_freshness_unix(&tr.remote_name, now)?;
        Ok(EmbeddedFetchOutcome::Fetched {
            store_id: self.store_id.clone(),
            remote: tr.remote_name.clone(),
            tracking_refs,
            remote_manifest_verified,
            last_fetch_unix: Some(now),
        })
    }

    /// Publish explicit owned refs atomically via `git push --atomic --porcelain --force-with-lease`
    /// and verify exact remote readback via `git ls-remote` (#354, #274, #349).
    ///
    /// Never pushes staging refs, tracking refs, product refs, or wildcard patterns.
    /// Fails closed if `allow_push` is false, remote lacks atomic support, store identity mismatches,
    /// or any expected-old CAS precondition is stale.
    pub fn publish_owned_refs_cas(
        &self,
        ops: &[RefCasOp],
    ) -> std::result::Result<EmbeddedPublishOutcome, String> {
        let Some(ref tr) = self.transport else {
            return Ok(EmbeddedPublishOutcome::UnsupportedOperation {
                code: "PUBLISH_NOT_CONFIGURED".to_owned(),
                detail: "no scoped remote transport configured; never inferring publish authority from origin".to_owned(),
            });
        };
        if !tr.allow_push {
            return Ok(EmbeddedPublishOutcome::UnsupportedOperation {
                code: "PUBLISH_NOT_AUTHORIZED".to_owned(),
                detail: format!(
                    "remote '{}' is not authorized for state publication (allow_push=false)",
                    tr.remote_name
                ),
            });
        }
        if let Err(e) = self.verify_configured_remote_url(tr) {
            return Ok(EmbeddedPublishOutcome::UnsupportedOperation {
                code: "REMOTE_POLICY_MISMATCH".to_owned(),
                detail: e,
            });
        }
        if ops.is_empty() {
            return Ok(EmbeddedPublishOutcome::Published {
                store_id: self.store_id.clone(),
                ref_prefix: self.ref_prefix.clone(),
                remote: tr.remote_name.clone(),
                receipts: Vec::new(),
            });
        }

        // First validate every single ref before touching remote.
        for op in ops {
            match op {
                RefCasOp::Update {
                    ref_name,
                    new_oid,
                    expected_old_oid,
                } => {
                    self.validate_publishable_ref(ref_name)?;
                    validate_oid(new_oid)?;
                    if let Some(old) = expected_old_oid {
                        validate_oid(old)?;
                    }
                }
                RefCasOp::Delete {
                    ref_name,
                    expected_old_oid,
                } => {
                    self.validate_publishable_ref(ref_name)?;
                    validate_oid(expected_old_oid)?;
                }
            }
        }

        // Check remote store identity if a remote manifest already exists.
        if let Ok(EmbeddedFetchOutcome::StoreIdentityMismatch {
            expected_store_id,
            observed_store_id,
            location,
        }) = self.fetch_owned_namespace(true)
        {
            return Ok(EmbeddedPublishOutcome::StoreIdentityMismatch {
                expected_store_id,
                observed_store_id,
                location,
            });
        }

        let mut owned_args: Vec<String> = vec!["push".into(), "--porcelain".into()];
        if tr.require_atomic_push {
            owned_args.push("--atomic".into());
        }
        let mut refspecs: Vec<String> = Vec::with_capacity(ops.len());
        let mut expected_targets: Vec<(String, Option<String>, Option<String>)> =
            Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                RefCasOp::Update {
                    ref_name,
                    new_oid,
                    expected_old_oid,
                } => {
                    match expected_old_oid {
                        Some(old) => owned_args.push(format!("--force-with-lease={ref_name}:{old}")),
                        None => owned_args.push(format!("--force-with-lease={ref_name}:")),
                    }
                    refspecs.push(format!("{new_oid}:{ref_name}"));
                    expected_targets.push((
                        ref_name.clone(),
                        expected_old_oid.clone(),
                        Some(new_oid.clone()),
                    ));
                }
                RefCasOp::Delete {
                    ref_name,
                    expected_old_oid,
                } => {
                    owned_args.push(format!("--force-with-lease={ref_name}:{expected_old_oid}"));
                    refspecs.push(format!(":{ref_name}"));
                    expected_targets.push((
                        ref_name.clone(),
                        Some(expected_old_oid.clone()),
                        None,
                    ));
                }
            }
        }
        owned_args.push(tr.remote_name.clone());
        owned_args.extend(refspecs);
        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();

        let push_out = match git_in_dir_with_env(&self.layout.repo_path, &arg_refs, &[], &[]) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                let lower = e.to_ascii_lowercase();
                if lower.contains("atomic")
                    && (lower.contains("not support")
                        || lower.contains("unsupported")
                        || lower.contains("does not support"))
                {
                    return Ok(EmbeddedPublishOutcome::AtomicPushUnsupported {
                        remote: tr.remote_name.clone(),
                        detail: e,
                    });
                }
                if lower.contains("stale info")
                    || lower.contains("rejected")
                    || lower.contains("non-fast-forward")
                    || lower.contains("failed to push some refs")
                    || lower.contains("fetch first")
                {
                    let rejected_refs: Vec<String> = expected_targets
                        .iter()
                        .map(|(r, _, _)| r.clone())
                        .collect();
                    return Ok(EmbeddedPublishOutcome::ContentionCasRejected {
                        store_id: self.store_id.clone(),
                        rejected_refs,
                        detail: e,
                    });
                }
                return Ok(EmbeddedPublishOutcome::TransportUnavailable {
                    remote: tr.remote_name.clone(),
                    detail: e,
                });
            }
        };

        // Parse `--porcelain` per-ref lines: `<flag>\t<from>:<to>\t<summary>`.
        let mut porcelain_by_ref: BTreeMap<String, (String, String)> = BTreeMap::new();
        for line in push_out.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 3 {
                let flag = parts[0].trim().to_owned();
                let to_ref = parts[1]
                    .split_once(':')
                    .map(|(_, r)| r.trim().to_owned())
                    .unwrap_or_else(|| parts[1].trim().to_owned());
                let summary = parts[2].trim().to_owned();
                porcelain_by_ref.insert(to_ref, (flag, summary));
            }
        }

        // Independently verify exact remote OIDs via `git ls-remote` readback (#274, #349).
        let mut ls_args: Vec<&str> = vec!["ls-remote", tr.remote_name.as_str()];
        for (r, _, _) in &expected_targets {
            ls_args.push(r.as_str());
        }
        let ls_out = match git_in_dir(&self.layout.repo_path, &ls_args, &[]) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                return Ok(EmbeddedPublishOutcome::Indeterminate {
                    remote: tr.remote_name.clone(),
                    detail: format!("push succeeded locally but ls-remote readback failed: {e}"),
                    reconciliation_hint:
                        "reconcile remote refs by exact operation ID before retrying".to_owned(),
                });
            }
        };
        let mut observed_remote: BTreeMap<String, String> = BTreeMap::new();
        for line in ls_out.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(oid), Some(rname)) = (parts.next(), parts.next()) {
                observed_remote.insert(rname.to_owned(), oid.to_owned());
            }
        }

        let mut receipts = Vec::with_capacity(expected_targets.len());
        for (ref_name, expected_old, desired_new) in expected_targets {
            let observed = observed_remote.get(&ref_name).cloned();
            let (flag, summary) = porcelain_by_ref
                .get(&ref_name)
                .cloned()
                .unwrap_or_else(|| ("?".to_owned(), "missing_porcelain_line".to_owned()));
            // Git's `--force-with-lease` treats pushing an already-matching OID as `=` ("up to date")
            // without checking the lease; reject fail-closed if the caller's explicit expected_old
            // did not match the pre-existing remote state!
            if flag == "=" && expected_old != desired_new {
                return Ok(EmbeddedPublishOutcome::ContentionCasRejected {
                    store_id: self.store_id.clone(),
                    rejected_refs: vec![ref_name],
                    detail: format!(
                        "remote ref already at target OID ({summary}), violating caller expected_old={expected_old:?}"
                    ),
                });
            }
            let verified_readback = observed == desired_new;
            if !verified_readback {
                return Ok(EmbeddedPublishOutcome::Indeterminate {
                    remote: tr.remote_name.clone(),
                    detail: format!(
                        "readback mismatch on '{ref_name}': expected {:?}, observed {:?}",
                        desired_new, observed
                    ),
                    reconciliation_hint:
                        "inspect remote ref history and reconcile by operation ID".to_owned(),
                });
            }
            receipts.push(VerifiedRefReceipt {
                ref_name,
                expected_old_oid: expected_old,
                new_oid: desired_new,
                observed_oid: observed,
                porcelain_flag: flag,
                summary,
                verified_readback,
            });
        }

        Ok(EmbeddedPublishOutcome::Published {
            store_id: self.store_id.clone(),
            ref_prefix: self.ref_prefix.clone(),
            remote: tr.remote_name.clone(),
            receipts,
        })
    }

    /// Promote fetched remote tracking refs into local owned refs using strict monotonic ancestry
    /// checks on `meta/manifest` and `accepted` (never silently rewinding local ahead state).
    pub fn promote_fetched_tracking_refs(&self) -> std::result::Result<Vec<String>, String> {
        let Some(ref tr) = self.transport else {
            return Ok(Vec::new());
        };
        let track_prefix = self.remote_tracking_prefix(&tr.remote_name);
        let out = git_in_dir(
            &self.layout.repo_path,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                track_prefix.trim_end_matches('/'),
            ],
            &[],
        )?;
        let mut ops = Vec::new();
        let mut promoted = Vec::new();
        for line in String::from_utf8_lossy(&out).lines() {
            let mut parts = line.split_whitespace();
            let (Some(track_ref), Some(remote_oid)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Some(rel) = track_ref.strip_prefix(&track_prefix) else {
                continue;
            };
            let local_ref = format!("{}/{rel}", self.ref_prefix);
            let local_oid = resolve_ref_opt(&self.layout.repo_path, &local_ref)?;
            match local_oid {
                None => {
                    ops.push(RefCasOp::Update {
                        ref_name: local_ref.clone(),
                        new_oid: remote_oid.to_owned(),
                        expected_old_oid: None,
                    });
                    promoted.push(local_ref);
                }
                Some(ref loid) if loid == remote_oid => {}
                Some(ref loid) => {
                    if is_commit_ancestor(&self.layout.repo_path, loid, remote_oid)? {
                        ops.push(RefCasOp::Update {
                            ref_name: local_ref.clone(),
                            new_oid: remote_oid.to_owned(),
                            expected_old_oid: Some(loid.clone()),
                        });
                        promoted.push(local_ref);
                    }
                }
            }
        }
        if !ops.is_empty() {
            match self.atomic_update_owned_refs_local(&ops)? {
                EmbeddedPublishOutcome::LocalAccepted { .. } => {}
                other => {
                    return Err(format!("promote_fetched_tracking_refs failed: {other:?}"));
                }
            }
        }
        Ok(promoted)
    }
}

/// Reusable public conformance fixture for embedders (e.g. `DecapodLabs/decapod#2921`) verifying
/// that [`EmbeddedGitStore`] writes state into an existing Git repository without disturbing
/// product `HEAD`, branches, tags, stash, index, worktree, `FETCH_HEAD`, or remote config (#354).
pub fn verify_embedded_store_invariance_fixture(
    repo_path: &Path,
    ref_prefix: &str,
    store_id: &str,
    host_state_dir: Option<PathBuf>,
) -> std::result::Result<(ProductRepoSnapshot, ProductRepoSnapshot, String), String> {
    let before = snapshot_product_repo(repo_path)?;
    let store = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: repo_path.to_path_buf(),
        ref_prefix: ref_prefix.to_owned(),
        store_id: store_id.to_owned(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir,
    })?;
    let _manifest_oid = store.ensure_manifest()?;
    let wref = store.writer_ref("fixture-writer")?;
    let old = resolve_ref_opt(repo_path, &wref)?;
    let commit = store.stage_commit_tree_from_files(
        old.as_deref(),
        &[(
            "note-data/fixture.json".to_owned(),
            br#"{"fixture":"embedded_354","ok":true}"#.to_vec(),
        )],
        "memoria: embedded invariance fixture commit",
    )?;
    match store.atomic_update_owned_refs_local(&[RefCasOp::Update {
        ref_name: wref,
        new_oid: commit.clone(),
        expected_old_oid: old,
    }])? {
        EmbeddedPublishOutcome::LocalAccepted { .. } => {}
        other => return Err(format!("fixture local update failed: {other:?}")),
    }
    let after = snapshot_product_repo(repo_path)?;
    if before != after {
        return Err(format!(
            "PRODUCT_REPO_DISTURBED: before={before:?} after={after:?}"
        ));
    }
    Ok((before, after, commit))
}
