//! Selective publication of private knowledge to independently scoped public or
//! shared Memoria repositories (#196, completing #194).
//!
//! Pure offline Rust contract (`#![forbid(unsafe_code)]`, zero Decapod dependency,
//! zero mandatory daemon/cloud/account) implementing:
//! - Explicit publication request binding actor, exact source revision, selected
//!   records, explicit dependency closure, destination repo/store identity,
//!   visibility (`public` | `restricted_group`), explicit audience, and mandatory
//!   `affirmative_public_intent` for public dissemination.
//! - Monotonic scope composition (#199: `ScopeConstraint`, `LibrarianGrant`,
//!   `intersect_source_permissions`) and independently host-mediated authority
//!   (#200: `HostAuthorityProvider`, `FileBackedHostAuthority`,
//!   `HostAuthoritySnapshot`), while keeping explicitly authorized standalone
//!   owner-local publication usable.
//! - Deterministic `publish-preview` with canonical SHA-256 `approval_digest`,
//!   untrusted-text/secret/canary screening, and zero-leakage `omitted_summary`
//!   with ZERO Git mutations on preview or rejected drafts.
//! - Completely independent destination Git transactions (`note-data/` v2
//!   datagrams + remapped dictionaries, NEVER ancestry transfers from private
//!   source commits), mandatory 14D classification admission (`0x3fff` receipt),
//!   governed `main` readback (`remote_verified`), SSH commit signing when
//!   configured, idempotent replay detection, concurrent destination 3-way
//!   reconciliation, and local-only private mapping (`.git/memoria-publications.json`).
//! - Append-only withdrawal on destination's own history (`publish-withdraw`)
//!   with honest `current_recall_suppressed`, `prior_copies_non_recallable`,
//!   `history_irrevocable_in_git`, and `no_automatic_republication` reporting.

use crate::{
    admission::verify_tree_with_admission,
    bitemporal::{is_withdrawn_current, BitemporalRecord, GuidanceStatus},
    codec::sha256_hex,
    librarian::{
        intersect_source_permissions, FileBackedHostAuthority, HostAuthorityProvider,
        LibrarianAction, LibrarianGrant, SourceAccessBoundary,
    },
    retrieval::inspect_untrusted_text,
    schema::{explicit_form_from_logical_map, validate_classification_value, AdmissionReceipt},
    share_intake::redact_sensitive_text,
    shared_domain::{read_local_store_binding_context, ParticipantRole, StoreKind},
    store::{
        capture_local, current_repo_root, git, oid, revision, with_repo_root, Attachment,
        Attention, Capture, Context, Edge, Graph, Input, Snapshot,
    },
    Datagram, Field, MaintenanceState, Metadata, References, VERSION,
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

pub const SELECTIVE_PUBLISH_SCHEMA: &str = "memoria.selective_publish.v1";
pub const PROJECTION_SCHEMA: &str = "memoria.selective_publish_projection.v1";
pub const PUBLICATIONS_LEDGER_REL: &str = "memoria-publications.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishVisibility {
    Public,
    RestrictedGroup,
}

impl PublishVisibility {
    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "restricted_group" => Ok(Self::RestrictedGroup),
            _ => Err(
                "UNKNOWN_VISIBILITY: visibility must be explicitly 'public' or 'restricted_group' (fail-closed)"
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

/// Explicit selective publication request shared by `publish-preview` and `publish-apply`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectivePublishRequest {
    pub actor: String,
    pub source_revision: String,
    pub selected_node_ids: Vec<u32>,
    #[serde(default)]
    pub included_related_node_ids: Vec<u32>,
    pub destination_repo_path: String,
    pub destination_store_id: String,
    pub visibility: String,
    pub audience: String,
    #[serde(default)]
    pub affirmative_public_intent: bool,
    #[serde(default)]
    pub expected_destination_remote: Option<String>,
    /// Explicitly approved attribution string written into destination provenance.
    #[serde(default)]
    pub approved_attribution: Option<String>,
    /// Optional per-source-node sanitized public source string overrides.
    #[serde(default)]
    pub approved_source_overrides: Map<u32, String>,
    /// Optional explicit allowlist of source strings allowed to cross.
    #[serde(default)]
    pub approved_sources: Option<Vec<String>>,
    /// Optional explicit allowlist of label names allowed to cross.
    #[serde(default)]
    pub approved_labels: Option<Vec<String>>,
    /// Explicit allowlist of attachment `content_ref` values allowed to cross (empty = omit all).
    #[serde(default)]
    pub approved_attachment_refs: Vec<String>,
    /// Whether to preserve source creation timestamps (default false = withhold private timestamps).
    #[serde(default)]
    pub include_timestamps: bool,
    /// Optional publication timestamp label / Unix seconds used when `include_timestamps` is false.
    #[serde(default)]
    pub published_at: Option<u64>,
    /// Optional explicit excluded canary strings to fail-closed screen against outgoing bytes.
    #[serde(default)]
    pub excluded_canary_terms: Vec<String>,
    /// Explicit standalone owner-local authorization (usable only when no host authority policy is active).
    #[serde(default)]
    pub owner_local_authorized: bool,
    /// Optional path to host-owned `HostAuthoritySnapshot` JSON file (#200).
    /// Note: if `MEMORIA_HOST_AUTHORITY_FILE` is set in environment, it is always enforced.
    #[serde(default)]
    pub host_authority_path: Option<String>,
    /// Optional caller-supplied grant (evaluated strictly under #199 monotonic scope composition).
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    /// Optional downstream caller grant for anti-proxy monotonic intersection (#199).
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
    /// Prompt-supplied self-asserted role — ALWAYS IGNORED!
    #[serde(default)]
    pub prompt_claimed_role: Option<String>,
    /// Required on `publish-apply`: must match exact `approval_digest` from `publish-preview`.
    #[serde(default)]
    pub approval_digest: Option<String>,
    /// Whether to fetch/push destination remote `origin` during `publish-apply` (default true).
    #[serde(default)]
    pub sync_destination: Option<bool>,
    /// Optional explicit Unix timestamp for deterministic testing when not using host wall clock.
    #[serde(default)]
    pub now: Option<i64>,
}

/// Request to withdraw previously published records on the destination's own history (#196).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublishWithdrawRequest {
    pub actor: String,
    pub destination_repo_path: String,
    pub destination_store_id: String,
    pub visibility: String,
    pub audience: String,
    pub destination_node_ids: Vec<u32>,
    pub reason: String,
    #[serde(default)]
    pub expected_destination_remote: Option<String>,
    #[serde(default)]
    pub withdrawal_time: Option<i64>,
    #[serde(default)]
    pub owner_local_authorized: bool,
    #[serde(default)]
    pub host_authority_path: Option<String>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
    #[serde(default)]
    pub sync_destination: Option<bool>,
    #[serde(default)]
    pub now: Option<i64>,
}

/// Canonical outgoing node in a publication projection (relative IDs `1..N`, zero private IDs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedNode {
    pub relative_id: u32,
    pub payload: String,
    pub source: String,
    pub provenance: String,
    pub time: String,
    pub classification: Value,
    pub labels: Vec<String>,
    pub edges: Vec<ProjectedEdge>,
    pub attachments: Vec<Attachment>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEdge {
    pub kind: String,
    pub target_relative_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

/// Private-only publication ledger stored strictly in source repo `.git/memoria-publications.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublicationLedger {
    pub schema_version: String,
    pub entries: Vec<PublicationLedgerEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicationLedgerEntry {
    pub publication_id: String,
    pub source_revision: String,
    pub source_node_ids: Vec<u32>,
    pub destination_store_id: String,
    pub visibility: String,
    pub audience: String,
    pub published_revision: String,
    pub destination_node_ids: Vec<u32>,
    pub selection_content_digest: String,
    pub approval_digest: String,
    pub published_at: u64,
    pub withdrawn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawal_revision: Option<String>,
    pub automatic_republication: bool,
}

fn now_unix_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_i64() -> i64 {
    now_unix_u64() as i64
}

fn is_public_memoria_upstream_url(url: &str) -> bool {
    let norm = url
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned();
    norm.ends_with("github.com/decapodlabs/memoria")
        || norm.ends_with("github.com:decapodlabs/memoria")
}

fn is_full_hex_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_private_local_path(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.contains("file://")
        || lower.starts_with('/')
        || lower.contains("/users/")
        || lower.contains("/home/")
        || lower.contains("/var/")
        || lower.contains("/tmp/")
        || lower.contains("/private/")
        || lower.contains("c:\\")
        || lower.contains("..\\")
        || lower.contains("../")
}

fn is_sensitive_private_label(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    [
        "private",
        "private:",
        "secret",
        "secret:",
        "internal:",
        "confidential",
        "confidential:",
        "restricted",
        "restricted:",
        "personal:",
        "hidden:",
        "draft:",
        "pii",
        "canary",
    ]
    .iter()
    .any(|p| l == *p || l.starts_with(p))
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

fn local_git_config(key: &str) -> Option<String> {
    git(&["config", "--local", "--get", key], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn local_store_id_or_hash() -> Option<String> {
    if let Some(raw) = local_git_config("memoria.storeId") {
        return Some(raw);
    }
    git(&["remote", "get-url", "origin"], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|u| {
            let trimmed = u.trim();
            let loc = trimmed.split(['?', '#']).next().unwrap_or_default();
            let loc = loc.rsplit('@').next().unwrap_or_default();
            sha256_hex(loc.as_bytes())
        })
}

fn store_id_matches(configured_raw: Option<&str>, expected: &str) -> bool {
    let exp = expected.trim();
    if exp.is_empty() {
        return false;
    }
    let Some(cfg) = configured_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    cfg == exp || sha256_hex(cfg.as_bytes()) == exp || cfg == sha256_hex(exp.as_bytes())
}

struct VerifiedAuthority {
    mediation_mode: &'static str,
    authority_epoch: u64,
    claimed_role_ignored: bool,
}

/// Enforce #199 monotonic scope composition and #200 independently mediated host authority
/// (while keeping standalone explicitly authorized owner-local publication usable).
/// Never infers publication authority from recall/disclosure/export permissions, sensitivity
/// labels (`PublicSafe`), conversation text, URLs, membership, or remote names.
fn verify_publication_authority(
    source_store_id: &str,
    destination_store_id: &str,
    visibility: PublishVisibility,
    audience: &str,
    source_boundaries: &[SourceAccessBoundary],
    owner_local_authorized: bool,
    host_authority_path: Option<&str>,
    caller_grant: Option<&LibrarianGrant>,
    delegated_for: Option<&LibrarianGrant>,
    prompt_claimed_role: Option<&str>,
    req_now: Option<i64>,
) -> Result<VerifiedAuthority> {
    let claimed_role_ignored = prompt_claimed_role.is_some();
    let env_host_policy = std::env::var("MEMORIA_HOST_AUTHORITY_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_host_policy = env_host_policy
        .as_deref()
        .or(host_authority_path.map(str::trim).filter(|s| !s.is_empty()));

    // Compose all supporting source & dependency boundaries monotonically (#199).
    let composed_source = intersect_source_permissions(source_boundaries);
    if composed_source.audience_intersection_empty {
        return Err(
            "PUBLICATION_SCOPE_EMPTY: monotonic intersection of selected and dependency source permissions is empty (fail-closed)"
                .into(),
        );
    }

    // Enforce visibility ceiling regardless of caller claims: Restricted(3) never crosses to public;
    // Public defaults to PublicSafe(0); RestrictedGroup permits up to Confidential(2) only if explicitly granted.
    let hard_vis_cap = match visibility {
        PublishVisibility::Public => 0u8,
        PublishVisibility::RestrictedGroup => 2u8,
    };
    if composed_source.sensitivity > hard_vis_cap {
        return Err(format!(
            "SENSITIVITY_EXCEEDS_AUDIENCE_POLICY: selected closure max sensitivity ({}) exceeds {} ceiling ({})",
            composed_source.sensitivity,
            visibility.as_str(),
            hard_vis_cap
        ));
    }

    if let Some(policy_path) = effective_host_policy {
        let provider = FileBackedHostAuthority {
            policy_path: PathBuf::from(policy_path),
        };
        let (snapshot, wall_now) = provider
            .resolve_live_authority()
            .map_err(|e| format!("HOST_AUTHORITY_UNAVAILABLE: {e}"))?;
        if snapshot.revoked {
            return Err(
                "HOST_AUTHORITY_REVOKED: host-mediated publication authority has been revoked (fail-closed)"
                    .into(),
            );
        }
        let mut effective = match &snapshot.delegated_for {
            Some(req_g) => snapshot.grant.intersect_with_requesting_caller(req_g),
            None => snapshot.grant.clone(),
        };
        if let Some(extra_delegated) = delegated_for {
            effective = effective.intersect_with_requesting_caller(extra_delegated);
        }
        if effective.denied_by_empty_intersection {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: monotonic grant intersection collapsed to empty scope (fail-closed)"
                    .into(),
            );
        }
        if wall_now >= effective.expires_at {
            return Err(
                "HOST_AUTHORITY_EXPIRED: host-mediated publication grant has expired (fail-closed)"
                    .into(),
            );
        }
        if !effective.allowed_actions.contains(&LibrarianAction::Promote) {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: explicit Promote/Publish action is required; search/disclose/cite/export permissions never imply publication authority"
                    .into(),
            );
        }
        // Require independent authorization on BOTH source store AND destination store.
        let store_scope = effective.effective_store_scope();
        if !store_scope.permits(Some(source_store_id), false, false) {
            return Err(
                "PUBLICATION_SOURCE_UNAUTHORIZED: host grant does not authorize publication from this source store"
                    .into(),
            );
        }
        if !store_scope.permits(Some(destination_store_id), false, false) {
            return Err(
                "PUBLICATION_DESTINATION_UNAUTHORIZED: host grant does not authorize publication to this destination store"
                    .into(),
            );
        }
        if !effective.permits_source(&composed_source, wall_now, LibrarianAction::Promote) {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: host grant does not permit Promote on the composed source/dependency closure and target audience"
                    .into(),
            );
        }
        return Ok(VerifiedAuthority {
            mediation_mode: "host_mediated",
            authority_epoch: snapshot.authority_epoch,
            claimed_role_ignored,
        });
    }

    // Optional caller-supplied grant (evaluated under exact #199 monotonic rules).
    if let Some(grant) = caller_grant {
        let now = req_now.unwrap_or_else(now_unix_i64);
        let effective = match delegated_for {
            Some(req_g) => grant.intersect_with_requesting_caller(req_g),
            None => grant.clone(),
        };
        if effective.denied_by_empty_intersection {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: monotonic grant intersection collapsed to empty scope (fail-closed)"
                    .into(),
            );
        }
        if now >= effective.expires_at {
            return Err("PUBLICATION_AUTHORITY_EXPIRED: grant expired (fail-closed)".into());
        }
        if !effective.allowed_actions.contains(&LibrarianAction::Promote) {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: explicit Promote/Publish action is required; recall/disclosure/export permissions never imply publication authority"
                    .into(),
            );
        }
        let store_scope = effective.effective_store_scope();
        if !store_scope.permits(Some(source_store_id), false, false) {
            return Err(
                "PUBLICATION_SOURCE_UNAUTHORIZED: grant does not authorize this source store"
                    .into(),
            );
        }
        if !store_scope.permits(Some(destination_store_id), false, false) {
            return Err(
                "PUBLICATION_DESTINATION_UNAUTHORIZED: grant does not authorize this destination store"
                    .into(),
            );
        }
        if !effective.permits_source(&composed_source, now, LibrarianAction::Promote) {
            return Err(
                "PUBLICATION_AUTHORITY_DENIED: grant does not permit Promote on composed source closure and audience"
                    .into(),
            );
        }
        return Ok(VerifiedAuthority {
            mediation_mode: "caller_grant_monotonic",
            authority_epoch: 0,
            claimed_role_ignored,
        });
    }

    // Standalone explicitly authorized owner-local publication.
    if !owner_local_authorized {
        return Err(
            "PUBLICATION_AUTHORITY_REQUIRED: publication requires either host-mediated authority (MEMORIA_HOST_AUTHORITY_FILE / host_authority_path), a monotonic Promote grant, or explicit owner_local_authorized=true; never inferred from sensitivity, conversation, URL, or remote name"
                .into(),
        );
    }

    let source_ctx = read_local_store_binding_context(None);
    if source_ctx.configured_role == Some(ParticipantRole::ReadOnly) {
        return Err(
            "READ_ONLY_ROLE_DENIED: read_only checkout cannot authorize selective publication"
                .into(),
        );
    }
    if source_ctx.configured_store_kind == Some(StoreKind::Shared)
        && source_ctx.configured_role != Some(ParticipantRole::Owner)
    {
        return Err(
            "PUBLICATION_AUTHORITY_DENIED: non-owner shared store participant cannot self-authorize standalone publication"
                .into(),
        );
    }
    // In owner-local mode, RestrictedGroup still rejects Confidential/Restricted unless explicitly lower.
    let owner_cap = match visibility {
        PublishVisibility::Public => 0u8,
        PublishVisibility::RestrictedGroup => 1u8,
    };
    if composed_source.sensitivity > owner_cap {
        return Err(format!(
            "SENSITIVITY_EXCEEDS_AUDIENCE_POLICY: owner-local {} publication caps sensitivity at {} (found {})",
            visibility.as_str(),
            owner_cap,
            composed_source.sensitivity
        ));
    }
    if audience.trim().is_empty() {
        return Err("AUDIENCE_REQUIRED: explicit audience identifier is required".into());
    }

    Ok(VerifiedAuthority {
        mediation_mode: "owner_local_explicit",
        authority_epoch: 0,
        claimed_role_ignored,
    })
}

struct DestinationValidation {
    dest_root: PathBuf,
    dest_store_id_configured: String,
    dest_remote_url: Option<String>,
    dest_visibility_configured: Option<PublishVisibility>,
    dest_audience_configured: Option<String>,
}

/// Validate destination repository identity, visibility, audience, and remote strictly READ-ONLY.
fn inspect_destination_readonly(
    source_root: &Path,
    dest_path_str: &str,
    expected_store_id: &str,
    visibility: PublishVisibility,
    audience: &str,
    expected_remote: Option<&str>,
) -> Result<DestinationValidation> {
    let trimmed = dest_path_str.trim();
    if trimmed.is_empty() {
        return Err("DESTINATION_REQUIRED: destination_repo_path cannot be empty".into());
    }
    let dest_path = PathBuf::from(trimmed);
    if !dest_path.exists() {
        return Err("DESTINATION_NOT_FOUND: destination_repo_path does not exist".into());
    }
    let canon_source = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let canon_dest = fs::canonicalize(&dest_path)
        .map_err(|_| "DESTINATION_INVALID: cannot canonicalize destination_repo_path")?;
    if canon_source == canon_dest {
        return Err(
            "DESTINATION_SAME_AS_SOURCE: destination must be an independent repository, never the private source repository"
                .into(),
        );
    }

    with_repo_root(&canon_dest, || {
        let is_wt = git(&["rev-parse", "--is-inside-work-tree"], &[])
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim() == "true")
            .unwrap_or(false);
        if !is_wt {
            return Err(
                "DESTINATION_INVALID: destination_repo_path must be a Git worktree checkout".into(),
            );
        }
        let _dest_head = revision("HEAD")
            .map_err(|_| "DESTINATION_INVALID: destination repository has no HEAD commit")?;
        let dest_remote_url = git(&["remote", "get-url", "origin"], &[])
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(ref url) = dest_remote_url {
            if is_public_memoria_upstream_url(url) {
                return Err(
                    "DESTINATION_BLOCKED_UPSTREAM: refusing to publish notes to public DecapodLabs/memoria template repository"
                        .into(),
                );
            }
        }
        if let Some(exp_rem) = expected_remote.map(str::trim).filter(|s| !s.is_empty()) {
            match dest_remote_url.as_deref() {
                Some(actual) if actual == exp_rem => {}
                _ => {
                    return Err(
                        "WRONG_DESTINATION_REMOTE: destination origin remote does not match expected_destination_remote"
                            .into(),
                    );
                }
            }
        }

        // Verify destination store identity binding (fail-closed: must be explicitly configured!).
        let dest_store_id_configured = local_git_config("memoria.storeId").ok_or_else(|| {
            "DESTINATION_STORE_ID_UNCONFIGURED: destination repository must configure local git config memoria.storeId"
                .to_string()
        })?;
        if !store_id_matches(Some(&dest_store_id_configured), expected_store_id) {
            return Err(
                "WRONG_DESTINATION_STORE_ID: destination_store_id does not match destination repository binding"
                    .into(),
            );
        }

        // Verify destination role is not read_only.
        let dest_ctx = read_local_store_binding_context(None);
        if dest_ctx.configured_role == Some(ParticipantRole::ReadOnly) {
            return Err(
                "READ_ONLY_DESTINATION_DENIED: destination checkout is configured read_only".into(),
            );
        }

        // Verify destination visibility if configured (fail closed on unknown or mismatched!).
        let dest_visibility_configured = match local_git_config("memoria.visibility") {
            Some(raw_vis) => {
                let parsed = PublishVisibility::parse_strict(&raw_vis).map_err(|_| {
                    "UNKNOWN_DESTINATION_VISIBILITY: destination memoria.visibility is invalid"
                        .to_string()
                })?;
                if parsed != visibility {
                    return Err(
                        "DESTINATION_VISIBILITY_MISMATCH: requested visibility does not match destination repository visibility"
                            .into(),
                    );
                }
                Some(parsed)
            }
            None => None,
        };

        // Verify destination audience if configured.
        let dest_audience_configured = dest_ctx.configured_audience.clone();
        if let Some(ref cfg_aud) = dest_audience_configured {
            if !cfg_aud.trim().eq_ignore_ascii_case(audience.trim()) {
                return Err(
                    "AUDIENCE_MISMATCH: requested audience does not match destination repository audience"
                        .into(),
                );
            }
        }

        Ok(DestinationValidation {
            dest_root: canon_dest.clone(),
            dest_store_id_configured,
            dest_remote_url,
            dest_visibility_configured,
            dest_audience_configured,
        })
    })
}

struct BuiltProjection {
    visibility: PublishVisibility,
    authority: VerifiedAuthority,
    dest: DestinationValidation,
    source_store_id: String,
    source_node_ids_ordered: Vec<u32>,
    projected_nodes: Vec<ProjectedNode>,
    omitted_summary: Value,
    approval_digest: String,
    selection_content_digest: String,
    projection_json: Value,
}

fn build_verified_projection(req: &SelectivePublishRequest) -> Result<BuiltProjection> {
    if req.actor.trim().is_empty() {
        return Err("ACTOR_REQUIRED: actor must be non-empty".into());
    }
    let visibility = PublishVisibility::parse_strict(&req.visibility)?;
    let audience = req.audience.trim();
    if audience.is_empty() {
        return Err("AUDIENCE_REQUIRED: explicit audience identifier is required".into());
    }
    if visibility == PublishVisibility::Public && !req.affirmative_public_intent {
        return Err(
            "AFFIRMATIVE_PUBLIC_INTENT_REQUIRED: public dissemination requires explicit affirmative_public_intent=true; never inferred from sensitivity, conversation, URL, or remote name"
                .into(),
        );
    }
    if req.destination_store_id.trim().is_empty() {
        return Err("DESTINATION_STORE_ID_REQUIRED: destination_store_id cannot be blank".into());
    }
    if !is_full_hex_oid(&req.source_revision) {
        return Err(
            "INVALID_SOURCE_REVISION: source_revision must be an exact full commit OID".into(),
        );
    }
    let current_head = revision("HEAD")?;
    if current_head != req.source_revision {
        return Err(
            "STALE_SOURCE_REVISION: source_revision does not match current private repository HEAD"
                .into(),
        );
    }
    if req.selected_node_ids.is_empty() {
        return Err("EMPTY_SELECTION: selected_node_ids must contain at least one node ID".into());
    }

    let source_root = current_repo_root()?;
    let source_store_id = local_store_id_or_hash()
        .unwrap_or_else(|| sha256_hex(source_root.to_string_lossy().as_bytes()));

    // Validate destination repository read-only BEFORE building projection.
    let dest = inspect_destination_readonly(
        &source_root,
        &req.destination_repo_path,
        &req.destination_store_id,
        visibility,
        audience,
        req.expected_destination_remote.as_deref(),
    )?;

    // Ensure source and destination do not share the same store ID.
    if store_id_matches(Some(&source_store_id), &dest.dest_store_id_configured) {
        return Err(
            "DESTINATION_SAME_STORE_ID: destination_store_id must be distinct from private source store"
                .into(),
        );
    }

    // Load exact private source snapshot at `source_revision`.
    let snap = Snapshot::load(&req.source_revision)?;

    // Build explicit closure: selected_node_ids ∪ included_related_node_ids (zero implicit traversal).
    let mut approved_set: Set<u32> = Set::new();
    for &id in &req.selected_node_ids {
        if !snap.records.contains_key(&id) {
            return Err(format!("UNKNOWN_SELECTED_NODE: node {id} not found at source_revision"));
        }
        approved_set.insert(id);
    }
    for &id in &req.included_related_node_ids {
        if !snap.records.contains_key(&id) {
            return Err(format!(
                "UNKNOWN_RELATED_NODE: included related node {id} not found at source_revision"
            ));
        }
        approved_set.insert(id);
    }

    // Verify no selected/related node is redacted or withdrawn, and gather #199 source boundaries.
    let source_ctx_binding = read_local_store_binding_context(None);
    let is_personal_store = source_ctx_binding.configured_store_kind != Some(StoreKind::Shared);
    let mut source_boundaries = Vec::with_capacity(approved_set.len());
    for &id in &approved_set {
        let rec = &snap.records[&id];
        if rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, id) {
            return Err(format!(
                "REDACTED_OR_WITHDRAWN_NODE: cannot publish redacted or withdrawn node {id}"
            ));
        }
        let Some(sens_val) = rec.metadata.get(Field::Sensitivity) else {
            return Err(format!(
                "UNSET_SENSITIVITY_REJECTED: node {id} lacks explicit sensitivity classification"
            ));
        };
        source_boundaries.push(SourceAccessBoundary {
            store_id: Some(source_store_id.clone()),
            root_id: None,
            project: None,
            is_personal: is_personal_store,
            sensitivity: sens_val.code(),
            allowed_audiences: vec![audience.to_string()],
            audience_intersection_empty: false,
            constituent_boundaries: Vec::new(),
        });
    }

    // Enforce #199 monotonic scope composition + #200 host-mediated authority (or owner-local).
    let authority = verify_publication_authority(
        &source_store_id,
        &req.destination_store_id,
        visibility,
        audience,
        &source_boundaries,
        req.owner_local_authorized,
        req.host_authority_path.as_deref(),
        req.grant.as_ref(),
        req.delegated_for.as_ref(),
        req.prompt_claimed_role.as_deref(),
        req.now,
    )?;

    // Map source ID -> deterministic relative ID `1..=N` (zero private node ID leakage).
    let source_node_ids_ordered: Vec<u32> = approved_set.iter().copied().collect();
    let mut src_to_rel: Map<u32, u32> = Map::new();
    for (idx, &src_id) in source_node_ids_ordered.iter().enumerate() {
        src_to_rel.insert(src_id, (idx as u32) + 1);
    }

    let approved_label_set: Option<Set<String>> = req.approved_labels.as_ref().map(|v| {
        v.iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let approved_source_set: Option<Set<String>> = req.approved_sources.as_ref().map(|v| {
        v.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let approved_att_set: Set<String> = req
        .approved_attachment_refs
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let default_time_label = req
        .published_at
        .map(|t| t.to_string())
        .unwrap_or_else(|| "published".to_string());
    let default_provenance = req
        .approved_attribution
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|a| format!("published-by:{a}"))
        .unwrap_or_else(|| "published-selection".to_string());

    let mut private_edges_omitted = false;
    let mut private_labels_omitted = false;
    let mut excluded_attachments_omitted = false;
    let mut unapproved_timestamps_omitted = false;

    let mut projected_nodes = Vec::with_capacity(source_node_ids_ordered.len());
    for &src_id in &source_node_ids_ordered {
        let rel_id = src_to_rel[&src_id];
        let rec = &snap.records[&src_id];
        let ctx = &snap.graph.nodes[&src_id];

        // Preserve exact validated mandatory 14D classification (`assessed_mask: 0x3fff`).
        let mut logical_map = Map::new();
        for f in Field::ALL {
            let Some(v) = rec.metadata.get(f) else {
                return Err(format!(
                    "CLASSIFICATION_INCOMPLETE: source node {src_id} missing dimension {}",
                    f.name()
                ));
            };
            logical_map.insert(f.name().to_string(), v.logical());
        }
        let classification_form = explicit_form_from_logical_map(&logical_map)
            .map_err(|e| format!("CLASSIFICATION_INVALID: {e}"))?;
        // Re-validate through canonical validator and verify in-memory datagram wire framing
        // BEFORE any Git object mutation so failed admission leaves both repos byte-identical.
        let validated = validate_classification_value(&classification_form)
            .map_err(|e| format!("{}: {}", e.code(), e))?;
        if validated.assessed_mask != crate::PRESENCE_MASK {
            return Err("CLASSIFICATION_ASSESSED_MASK_INCOMPLETE".into());
        }
        struct DryRunRefs;
        impl References for DryRunRefs {
            fn source(&self, _: u32) -> bool {
                true
            }
            fn time(&self, _: u32) -> bool {
                true
            }
        }
        let dry_datagram = Datagram {
            metadata: validated.metadata,
            source: 1,
            time: 1,
            payload: rec.payload.clone(),
        };
        dry_datagram
            .encode(&DryRunRefs)
            .map_err(|e| format!("ADMISSION_WIRE_CHECK_FAILED: {e:?}"))?;

        // Source string: explicit override > approved_sources allowlist > screened source string > withheld.
        let raw_source = snap.graph.sources.get(&rec.source).map(String::as_str);
        let projected_source = if let Some(override_src) = req.approved_source_overrides.get(&src_id)
        {
            override_src.trim().to_string()
        } else if let Some(ref allow) = approved_source_set {
            match raw_source {
                Some(s) if allow.contains(s.trim()) => s.trim().to_string(),
                _ => req
                    .approved_attribution
                    .clone()
                    .unwrap_or_else(|| "published-source-withheld".to_string()),
            }
        } else {
            match raw_source {
                Some(s) if !s.trim().is_empty() => {
                    if looks_like_private_local_path(s) {
                        return Err(
                            "PRIVATE_SOURCE_LOCATION_REJECTED: source contains local filesystem path; provide approved_source_overrides or approved_sources"
                                .into(),
                        );
                    }
                    s.trim().to_string()
                }
                _ => "published-source-withheld".to_string(),
            }
        };
        if projected_source.is_empty() || looks_like_private_local_path(&projected_source) {
            return Err(
                "PRIVATE_SOURCE_LOCATION_REJECTED: outgoing source is empty or leaks local path"
                    .into(),
            );
        }

        // Timestamp: withheld by default unless `include_timestamps == true`.
        let projected_time = if req.include_timestamps {
            snap.graph
                .times
                .get(&rec.time)
                .cloned()
                .unwrap_or_else(|| default_time_label.clone())
        } else {
            if snap.graph.times.contains_key(&rec.time) {
                unapproved_timestamps_omitted = true;
            }
            default_time_label.clone()
        };

        // Labels: remap strictly approved non-sensitive labels; never carry aliases.
        let mut projected_labels: Vec<String> = Vec::new();
        for &lid in &ctx.labels {
            if let Some(lname) = snap.graph.labels.get(&lid) {
                let lower = lname.trim().to_ascii_lowercase();
                let permitted = match &approved_label_set {
                    Some(allow) => allow.contains(&lower),
                    None => !is_sensitive_private_label(lname),
                };
                if permitted {
                    projected_labels.push(lname.trim().to_string());
                } else {
                    private_labels_omitted = true;
                }
            }
        }
        projected_labels.sort();
        projected_labels.dedup();
        if projected_labels.is_empty() {
            projected_labels.push("published".to_string());
        }

        // Edges: ONLY edges whose target is inside `approved_set`, remapped to relative IDs;
        // drop private `source_revision` commit OIDs completely!
        let mut projected_edges = Vec::new();
        for e in &ctx.edges {
            if let Some(&target_rel) = src_to_rel.get(&e.target) {
                projected_edges.push(ProjectedEdge {
                    kind: e.kind.clone(),
                    target_relative_id: target_rel,
                    reason: e.reason.clone(),
                    asserted_by: e
                        .asserted_by
                        .as_ref()
                        .and_then(|_| req.approved_attribution.clone()),
                    evidence_ref: e
                        .evidence_ref
                        .as_ref()
                        .filter(|er| {
                            !looks_like_private_local_path(er)
                                && !er.trim().starts_with("note-data/")
                                && !er.contains("/note-data/aux/")
                        })
                        .cloned(),
                });
            } else {
                private_edges_omitted = true;
            }
        }

        // Attachments: ONLY attachments explicitly listed in `approved_attachment_refs`.
        let mut projected_attachments = Vec::new();
        if let Some(atts) = snap.graph.attachments.get(&src_id) {
            for att in atts {
                if approved_att_set.contains(att.content_ref.trim()) {
                    if looks_like_private_local_path(&att.content_ref) {
                        return Err(
                            "PRIVATE_ATTACHMENT_PATH_REJECTED: approved attachment leaks local filesystem path"
                                .into(),
                        );
                    }
                    projected_attachments.push(Attachment {
                        kind: att.kind.clone(),
                        content_ref: att.content_ref.clone(),
                        sha256: att.sha256.clone(),
                        label: att.label.clone(),
                        asserted_by: req.approved_attribution.clone(),
                        verified: false, // private history withheld; never claim absent provenance verified
                    });
                } else {
                    excluded_attachments_omitted = true;
                }
            }
        }

        // Screen outgoing payload, source, provenance, labels, edges, and attachments!
        let untrusted = inspect_untrusted_text(
            &rec.payload,
            None,
            Some(&projected_source),
            Some(&default_provenance),
        );
        if untrusted["quarantined"] == true {
            return Err(
                "UNSAFE_OUTGOING_CONTENT: outgoing projection failed untrusted-instruction screening"
                    .into(),
            );
        }
        if redact_sensitive_text(&rec.payload).1
            || redact_sensitive_text(&projected_source).1
            || redact_sensitive_text(&default_provenance).1
            || projected_labels
                .iter()
                .any(|l| redact_sensitive_text(l).1 || inspect_untrusted_text(l, None, None, None)["quarantined"] == true)
            || projected_edges.iter().any(|e| {
                [&e.reason, &e.asserted_by, &e.evidence_ref]
                    .into_iter()
                    .flatten()
                    .any(|v| redact_sensitive_text(v).1 || inspect_untrusted_text(v, None, None, None)["quarantined"] == true)
            })
            || projected_attachments.iter().any(|a| {
                redact_sensitive_text(&a.content_ref).1
                    || a.label.as_deref().is_some_and(|l| redact_sensitive_text(l).1)
            })
        {
            return Err(
                "SENSITIVE_DATA_DETECTED_IN_PROJECTION: outgoing projection contains sensitive credentials or unsafe content (fail-closed)"
                    .into(),
            );
        }

        projected_nodes.push(ProjectedNode {
            relative_id: rel_id,
            payload: rec.payload.clone(),
            source: projected_source,
            provenance: default_provenance.clone(),
            time: projected_time,
            classification: validated.to_form_json(),
            labels: projected_labels,
            edges: projected_edges,
            attachments: projected_attachments,
        });
    }

    // Check explicit excluded canary terms + verify private source_revision SHA never appears in outgoing nodes.
    let nodes_serialized =
        serde_json::to_string(&projected_nodes).map_err(|_| "projection serialization failed")?;
    if nodes_serialized.contains(&req.source_revision) {
        return Err(
            "PRIVATE_REVISION_LEAK_DETECTED: private source_revision cannot appear inside destination payload/metadata"
                .into(),
        );
    }
    for term in &req.excluded_canary_terms {
        let t = term.trim();
        if !t.is_empty() && nodes_serialized.contains(t) {
            return Err(
                "EXCLUDED_CANARY_DETECTED: outgoing projection contains an excluded canary term (fail-closed)"
                    .into(),
            );
        }
    }

    let unselected_nodes_omitted = snap.records.len() > approved_set.len();
    let private_aliases_omitted = !snap.graph.aliases.is_empty();
    let omitted_summary = json!({
        "unselected_nodes_omitted": unselected_nodes_omitted,
        "private_edges_outside_closure_omitted": private_edges_omitted,
        "private_labels_omitted": private_labels_omitted,
        "private_aliases_omitted": private_aliases_omitted,
        "excluded_attachments_omitted": excluded_attachments_omitted,
        "unapproved_timestamps_omitted": unapproved_timestamps_omitted,
        "private_source_history_omitted": true,
        "private_source_revision_withheld": true,
        "private_counts_withheld": true
    });

    // Content digest used for idempotency checks across retries.
    let content_canonical = json!({
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": visibility.as_str(),
        "audience": audience,
        "nodes": projected_nodes,
    });
    let selection_content_digest = sha256_hex(
        &serde_json::to_vec(&content_canonical).map_err(|_| "content digest encoding")?,
    );

    // Exact approval digest binds source_revision, actor, destination_store_id, visibility,
    // audience, affirmative_public_intent, authority_epoch, and canonical outgoing projection.
    let approval_canonical = json!({
        "schema": PROJECTION_SCHEMA,
        "actor": req.actor.trim(),
        "source_revision": req.source_revision,
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": visibility.as_str(),
        "audience": audience,
        "affirmative_public_intent": req.affirmative_public_intent,
        "authority_epoch": authority.authority_epoch,
        "nodes": projected_nodes,
    });
    let approval_digest = sha256_hex(
        &serde_json::to_vec(&approval_canonical).map_err(|_| "approval digest encoding")?,
    );

    let projection_json = json!({
        "schema": PROJECTION_SCHEMA,
        "actor": req.actor.trim(),
        "source_revision": req.source_revision,
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": visibility.as_str(),
        "audience": audience,
        "affirmative_public_intent": req.affirmative_public_intent,
        "authority_epoch": authority.authority_epoch,
        "approved_attribution": req.approved_attribution,
        "nodes": projected_nodes,
        "omitted_summary": omitted_summary,
    });

    Ok(BuiltProjection {
        visibility,
        authority,
        dest,
        source_store_id,
        source_node_ids_ordered,
        projected_nodes,
        omitted_summary,
        approval_digest,
        selection_content_digest,
        projection_json,
    })
}

/// Preview an explicit selective publication without creating ANY Git objects, commits, or refs (#196).
pub fn publish_preview(req: &SelectivePublishRequest) -> Result<Value> {
    let built = build_verified_projection(req)?;
    Ok(json!({
        "schema": SELECTIVE_PUBLISH_SCHEMA,
        "status": "preview",
        "mutated_source": false,
        "mutated_destination": false,
        "approval_digest": built.approval_digest,
        "selection_content_digest": built.selection_content_digest,
        "mediation_mode": built.authority.mediation_mode,
        "authority_epoch": built.authority.authority_epoch,
        "claimed_role_ignored": built.authority.claimed_role_ignored,
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": built.visibility.as_str(),
        "audience": req.audience.trim(),
        "destination_visibility_verified_locally": built.dest.dest_visibility_configured.is_some(),
        "destination_audience_verified_locally": built.dest.dest_audience_configured.is_some(),
        "forge_visibility_unobservable_locally": true,
        "source_history_withheld": true,
        "automatic_republication": false,
        "projection": built.projection_json,
        "omitted_summary": built.omitted_summary,
        "next_action": "Review the exact outgoing projection and pass `approval_digest` to `memoria publish-apply` to commit into the independent destination repository."
    }))
}

fn find_matching_published_bundle(snap: &Snapshot, nodes: &[ProjectedNode]) -> Option<Vec<u32>> {
    if nodes.is_empty() {
        return None;
    }
    // Find candidate destination IDs matching each relative node's payload/source/provenance/labels/classification.
    let node_matches = |dest_id: u32, p: &ProjectedNode| -> bool {
        let Some(rec) = snap.records.get(&dest_id) else {
            return false;
        };
        let Some(ctx) = snap.graph.nodes.get(&dest_id) else {
            return false;
        };
        if rec.payload != p.payload
            || is_withdrawn_current(&snap.graph, dest_id)
            || ctx.provenance != p.provenance
        {
            return false;
        }
        if snap.graph.sources.get(&rec.source).map(String::as_str) != Some(p.source.as_str()) {
            return false;
        }
        if snap.graph.times.get(&rec.time).map(String::as_str) != Some(p.time.as_str()) {
            return false;
        }
        let dest_labels: Set<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid).map(|s| s.to_ascii_lowercase()))
            .collect();
        let proj_labels: Set<String> = p.labels.iter().map(|s| s.to_ascii_lowercase()).collect();
        if dest_labels != proj_labels {
            return false;
        }
        let Ok(validated) = validate_classification_value(&p.classification) else {
            return false;
        };
        if rec.metadata != validated.metadata {
            return false;
        }
        let dest_atts = snap.graph.attachments.get(&dest_id).cloned().unwrap_or_default();
        if dest_atts != p.attachments {
            return false;
        }
        true
    };

    let mut rel_to_dest: Map<u32, u32> = Map::new();
    let mut used_dest: Set<u32> = Set::new();
    for p in nodes {
        let found = snap
            .records
            .keys()
            .copied()
            .find(|&did| !used_dest.contains(&did) && node_matches(did, p))?;
        rel_to_dest.insert(p.relative_id, found);
        used_dest.insert(found);
    }

    // Verify mapped internal edges match identically.
    for p in nodes {
        let did = rel_to_dest[&p.relative_id];
        let ctx = &snap.graph.nodes[&did];
        let expected_edges: Vec<Edge> = p
            .edges
            .iter()
            .map(|e| Edge {
                kind: e.kind.clone(),
                target: rel_to_dest[&e.target_relative_id],
                reason: e.reason.clone(),
                asserted_by: e.asserted_by.clone(),
                evidence_ref: e.evidence_ref.clone(),
                source_revision: None,
            })
            .collect();
        if ctx.edges != expected_edges {
            return None;
        }
    }

    Some(nodes.iter().map(|p| rel_to_dest[&p.relative_id]).collect())
}

fn merge_dict_3way(
    base: &Map<u32, String>,
    left: &Map<u32, String>,
    right: &Map<u32, String>,
    kind: &str,
) -> Result<Map<u32, String>> {
    let mut out = left.clone();
    for (&id, r_val) in right {
        let b_val = base.get(&id);
        match out.get(&id) {
            None => {
                out.insert(id, r_val.clone());
            }
            Some(l_val) if l_val == r_val => {}
            Some(l_val) if b_val == Some(l_val) => {
                out.insert(id, r_val.clone());
            }
            Some(_) if b_val == Some(r_val) => {}
            Some(_) => return Err(format!("conflict merging destination {kind} dictionary {id}")),
        }
    }
    Ok(out)
}

/// Pure core 3-way semantic reconciliation of v2 destination commits sharing `base`.
fn reconcile_v2_destination_commits(base_rev: &str, left_rev: &str, right_rev: &str) -> Result<String> {
    let b_snap = Snapshot::load(base_rev)?;
    let l_snap = Snapshot::load(left_rev)?;
    let r_snap = Snapshot::load(right_rev)?;

    let mut merged = Graph {
        sources: merge_dict_3way(
            &b_snap.graph.sources,
            &l_snap.graph.sources,
            &r_snap.graph.sources,
            "sources",
        )?,
        times: merge_dict_3way(
            &b_snap.graph.times,
            &l_snap.graph.times,
            &r_snap.graph.times,
            "times",
        )?,
        labels: merge_dict_3way(
            &b_snap.graph.labels,
            &l_snap.graph.labels,
            &r_snap.graph.labels,
            "labels",
        )?,
        aliases: l_snap.graph.aliases.clone(),
        postings: Map::new(),
        nodes: Map::new(),
        attention: l_snap.graph.attention.clone(),
        attachments: l_snap.graph.attachments.clone(),
        bitemporal: l_snap.graph.bitemporal.clone(),
    };
    for (k, &v) in &r_snap.graph.aliases {
        merged.aliases.entry(k.clone()).or_insert(v);
    }
    for (&id, r_atts) in &r_snap.graph.attachments {
        let entry = merged.attachments.entry(id).or_default();
        for att in r_atts {
            if !entry.contains(att) {
                entry.push(att.clone());
            }
        }
    }
    for (&id, &r_att) in &r_snap.graph.attention {
        let b_att = b_snap.graph.attention.get(&id).copied();
        let l_att = merged.attention.get(&id).copied();
        if l_att == Some(r_att) || b_att == Some(r_att) {
            continue;
        }
        if l_att.is_none() || l_att == b_att {
            merged.attention.insert(id, r_att);
        } else {
            return Err(format!("conflict merging destination attention on node {id}"));
        }
    }
    for (&id, r_bt) in &r_snap.graph.bitemporal {
        if !merged.bitemporal.contains_key(&id) || b_snap.graph.bitemporal.get(&id) == merged.bitemporal.get(&id) {
            merged.bitemporal.insert(id, r_bt.clone());
        }
    }

    let mut all_ids: Set<u32> = Set::new();
    all_ids.extend(b_snap.records.keys().copied());
    all_ids.extend(l_snap.records.keys().copied());
    all_ids.extend(r_snap.records.keys().copied());

    let mut records: Map<u32, Datagram> = Map::new();
    for id in all_ids {
        let b_rec = b_snap.records.get(&id);
        let l_rec = l_snap.records.get(&id);
        let r_rec = r_snap.records.get(&id);
        let b_ctx = b_snap.graph.nodes.get(&id);
        let l_ctx = l_snap.graph.nodes.get(&id);
        let r_ctx = r_snap.graph.nodes.get(&id);
        match (b_rec, l_rec, r_rec) {
            (_, Some(l), None) => {
                records.insert(id, l.clone());
                merged.nodes.insert(id, l_ctx.unwrap().clone());
            }
            (_, None, Some(r)) => {
                records.insert(id, r.clone());
                merged.nodes.insert(id, r_ctx.unwrap().clone());
            }
            (None, Some(l), Some(r)) if l == r && l_ctx == r_ctx => {
                records.insert(id, l.clone());
                merged.nodes.insert(id, l_ctx.unwrap().clone());
            }
            (None, Some(_), Some(_)) => {
                return Err(format!("conflict: destination node {id} added with different content"));
            }
            (Some(b), Some(l), Some(r)) => {
                if l == r && l_ctx == r_ctx {
                    records.insert(id, l.clone());
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else if l == b && l_ctx == b_ctx {
                    records.insert(id, r.clone());
                    merged.nodes.insert(id, r_ctx.unwrap().clone());
                } else if r == b && r_ctx == b_ctx {
                    records.insert(id, l.clone());
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else if l.payload == r.payload && l.source == r.source && l.time == r.time && l_ctx == r_ctx {
                    let merged_meta = Metadata::merge(b.metadata, l.metadata, r.metadata)
                        .map_err(|_| format!("conflict merging destination metadata on node {id}"))?;
                    records.insert(
                        id,
                        Datagram {
                            metadata: merged_meta,
                            source: l.source,
                            time: l.time,
                            payload: l.payload.clone(),
                        },
                    );
                    merged.nodes.insert(id, l_ctx.unwrap().clone());
                } else {
                    return Err(format!("conflict: contradictory destination edits on node {id}"));
                }
            }
            _ => return Err(format!("destination node {id} missing during reconciliation")),
        }
    }
    merged.postings = merged.index()?;
    let snap = Snapshot {
        graph: merged,
        records,
    };
    snap.tree(left_rev)
}

fn advance_dest_branch(old_head: &str, new_head: &str) -> Result<()> {
    let txn = format!("update refs/heads/main {new_head} {old_head}\n");
    git(&["update-ref", "--stdin"], txn.as_bytes())?;
    let _ = git(&["read-tree", "-m", "-u", old_head, new_head], &[]);
    Ok(())
}

/// Fetch destination `origin/main` and reconcile local destination `main` (fast-forward or 3-way).
fn fetch_and_reconcile_destination_main() -> Result<bool> {
    if git(&["remote", "get-url", "origin"], &[]).is_err() {
        return Ok(false);
    }
    if git(
        &[
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            "origin",
            "refs/heads/main:refs/remotes/origin/main",
        ],
        &[],
    )
    .is_err()
    {
        return Ok(false);
    }
    let Ok(remote_tip) = revision("refs/remotes/origin/main") else {
        return Ok(false);
    };
    let head = revision("HEAD")?;
    if head == remote_tip || git(&["merge-base", "--is-ancestor", &remote_tip, &head], &[]).is_ok() {
        return Ok(true);
    }
    if git(&["merge-base", "--is-ancestor", &head, &remote_tip], &[]).is_ok() {
        advance_dest_branch(&head, &remote_tip)?;
        return Ok(true);
    }
    // Diverged destination: 3-way semantic reconciliation on top of remote_tip.
    let mb_raw = git(&["merge-base", &head, &remote_tip], &[])
        .map_err(|_| "DESTINATION_CONFLICT: diverged destination histories lack a common ancestor")?;
    let base = std::str::from_utf8(&mb_raw)
        .map_err(|_| "invalid merge-base")?
        .trim()
        .to_owned();
    let merged_tree = reconcile_v2_destination_commits(&base, &remote_tip, &head)?;
    let remote_tree = oid(
        &["rev-parse", "--verify", &format!("{remote_tip}^{{tree}}")],
        &[],
    )?;
    let new_head = if merged_tree == remote_tree {
        remote_tip
    } else {
        let mut args = vec![
            "commit-tree",
            &merged_tree,
            "-p",
            &remote_tip,
            "-m",
            "Reconcile published Memoria datagrams",
        ];
        if git(&["config", "--bool", "--get", "commit.gpgsign"], &[]).as_deref() == Ok(b"true\n") {
            args.push("-S");
        }
        let c = oid(&args, &[])?;
        crate::admission::verify_data_only(&remote_tip, &c)?;
        c
    };
    advance_dest_branch(&head, &new_head)?;
    Ok(true)
}

fn build_destination_capture_on_head(
    dest_head: &str,
    snap: &Snapshot,
    projected_nodes: &[ProjectedNode],
    branch_slug: &str,
) -> Result<(Capture, Vec<u32>)> {
    let mut next_node_id = snap
        .graph
        .nodes
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut next_source_id = snap
        .graph
        .sources
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut next_time_id = snap
        .graph
        .times
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let mut next_label_id = snap
        .graph
        .labels
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);

    let mut source_by_val: Map<String, u32> = snap
        .graph
        .sources
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut time_by_val: Map<String, u32> = snap
        .graph
        .times
        .iter()
        .map(|(&id, v)| (v.clone(), id))
        .collect();
    let mut label_by_low: Map<String, u32> = snap
        .graph
        .labels
        .iter()
        .map(|(&id, v)| (v.to_ascii_lowercase(), id))
        .collect();

    let mut new_sources = Map::new();
    let mut new_times = Map::new();
    let mut new_labels = Map::new();
    let mut attachments: Map<u32, Vec<Attachment>> = Map::new();

    // First allocate deterministic destination node IDs for every relative node.
    let mut rel_to_dest: Map<u32, u32> = Map::new();
    let mut dest_node_ids = Vec::with_capacity(projected_nodes.len());
    for p in projected_nodes {
        let did = next_node_id;
        next_node_id = next_node_id.saturating_add(1);
        rel_to_dest.insert(p.relative_id, did);
        dest_node_ids.push(did);
    }

    let mut inputs = Vec::with_capacity(projected_nodes.len());
    for p in projected_nodes {
        let did = rel_to_dest[&p.relative_id];
        let src_id = if let Some(&existing) = source_by_val.get(&p.source) {
            existing
        } else {
            let id = next_source_id;
            next_source_id = next_source_id.saturating_add(1);
            source_by_val.insert(p.source.clone(), id);
            new_sources.insert(id, p.source.clone());
            id
        };
        let tm_id = if let Some(&existing) = time_by_val.get(&p.time) {
            existing
        } else {
            let id = next_time_id;
            next_time_id = next_time_id.saturating_add(1);
            time_by_val.insert(p.time.clone(), id);
            new_times.insert(id, p.time.clone());
            id
        };
        let mut lbl_ids = Set::new();
        for lname in &p.labels {
            let key = lname.to_ascii_lowercase();
            let lid = if let Some(&existing) = label_by_low.get(&key) {
                existing
            } else {
                let id = next_label_id;
                next_label_id = next_label_id.saturating_add(1);
                label_by_low.insert(key, id);
                new_labels.insert(id, lname.clone());
                id
            };
            lbl_ids.insert(lid);
        }
        let edges: Vec<Edge> = p
            .edges
            .iter()
            .map(|e| Edge {
                kind: e.kind.clone(),
                target: rel_to_dest[&e.target_relative_id],
                reason: e.reason.clone(),
                asserted_by: e.asserted_by.clone(),
                evidence_ref: e.evidence_ref.clone(),
                source_revision: None,
            })
            .collect();
        if !p.attachments.is_empty() {
            attachments.insert(did, p.attachments.clone());
        }
        inputs.push(Input {
            id: did,
            payload: p.payload.clone(),
            source: src_id,
            time: tm_id,
            metadata: Map::new(),
            classification: Some(p.classification.clone()),
            context: Context {
                provenance: p.provenance.clone(),
                labels: lbl_ids,
                edges,
            },
            replaces: false,
        });
    }

    let cap = Capture {
        version: VERSION,
        base: dest_head.to_string(),
        branch: branch_slug.to_string(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments,
        bitemporal: Map::new(),
        auxiliary: Map::new(),
        nodes: inputs,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };
    Ok((cap, dest_node_ids))
}

fn load_source_ledger() -> Result<PublicationLedger> {
    let path = git_dir_abs()?.join(PUBLICATIONS_LEDGER_REL);
    if !path.exists() {
        return Ok(PublicationLedger {
            schema_version: SELECTIVE_PUBLISH_SCHEMA.to_string(),
            entries: Vec::new(),
        });
    }
    let bytes = fs::read(&path).map_err(|e| format!("failed reading publications ledger: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid publications ledger: {e}"))
}

fn save_source_ledger(ledger: &PublicationLedger) -> Result<()> {
    let dir = git_dir_abs()?;
    let path = dir.join(PUBLICATIONS_LEDGER_REL);
    let tmp = dir.join(format!("{PUBLICATIONS_LEDGER_REL}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(ledger).map_err(|_| "encode publications ledger")?;
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create ledger tmp: {e}"))?;
    f.write_all(&bytes)
        .map_err(|e| format!("write ledger tmp: {e}"))?;
    f.sync_all().map_err(|e| format!("sync ledger tmp: {e}"))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| format!("commit publications ledger: {e}"))?;
    Ok(())
}

/// Apply an explicitly approved selective publication into an independent destination repository (#196).
pub fn publish_apply(req: &SelectivePublishRequest) -> Result<Value> {
    let built = build_verified_projection(req)?;
    let supplied_digest = req
        .approval_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "APPROVAL_DIGEST_REQUIRED: publish-apply requires exact approval_digest from publish-preview (fail-closed)"
                .to_string()
        })?;
    if supplied_digest != built.approval_digest {
        return Err(
            "APPROVAL_DIGEST_MISMATCH: outgoing selection, audience, visibility, source_revision, or authority epoch changed since preview; obtain fresh approval"
                .into(),
        );
    }

    let sync_dest = req.sync_destination.unwrap_or(true);
    let source_rev = req.source_revision.clone();
    let dest_root = built.dest.dest_root.clone();
    let has_remote = built.dest.dest_remote_url.is_some();

    // Ledger-bound idempotency (#308 Contract 5): distinguish a true retry of the exact
    // (source_revision, source_node_ids, destination_store_id, approval_digest) publication from
    // a genuinely distinct later same-text source observation!
    let ledger = load_source_ledger().unwrap_or_default();
    let prior_dest_ids_claimed_by_other_sources: Set<u32> = ledger
        .entries
        .iter()
        .filter(|e| {
            e.destination_store_id == req.destination_store_id.trim()
                && !e.withdrawn
                && (e.source_revision != source_rev
                    || e.source_node_ids != built.source_node_ids_ordered)
        })
        .flat_map(|e| e.destination_node_ids.iter().copied())
        .collect();

    let (published_revision, dest_node_ids, idempotent_replay, remote_verified, admission_receipt) =
        with_repo_root(&dest_root, || -> Result<(String, Vec<u32>, bool, bool, Option<AdmissionReceipt>)> {
            let mut last_err = String::new();
            for attempt in 0..3 {
                if sync_dest && has_remote {
                    let _ = fetch_and_reconcile_destination_main()?;
                }
                let dest_head = revision("HEAD")?;
                let dest_snap = Snapshot::load(&dest_head)?;

                // Idempotency check: ONLY treat matching destination bundle as an idempotent replay
                // when those destination IDs are NOT already owned by a different source revision/node selection.
                if let Some(existing_ids) =
                    find_matching_published_bundle(&dest_snap, &built.projected_nodes).filter(|ids| {
                        !ids.iter()
                            .any(|id| prior_dest_ids_claimed_by_other_sources.contains(id))
                    })
                {
                    let mut verified_remote = false;
                    if sync_dest && has_remote {
                        if let Ok(ls) = git(&["ls-remote", "--", "origin", "refs/heads/main"], &[])
                        {
                            let txt = String::from_utf8_lossy(&ls);
                            if txt.split_whitespace().next() == Some(dest_head.as_str()) {
                                verified_remote = true;
                            } else if git(
                                &["push", "--", "origin", &format!("{dest_head}:refs/heads/main")],
                                &[],
                            )
                            .is_ok()
                            {
                                if let Ok(ls2) =
                                    git(&["ls-remote", "--", "origin", "refs/heads/main"], &[])
                                {
                                    let txt2 = String::from_utf8_lossy(&ls2);
                                    verified_remote =
                                        txt2.split_whitespace().next() == Some(dest_head.as_str());
                                }
                            }
                        }
                    }
                    return Ok((dest_head, existing_ids, true, verified_remote, None));
                }

                // Construct completely independent destination datagram/graph transaction.
                let branch_slug = format!("publish-{}", &built.selection_content_digest[..20]);
                let pending_ref = format!("refs/heads/memoria/{branch_slug}");
                // Clean any stale local pending ref from an earlier aborted retry attempt.
                let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                let (cap, allocated_ids) = build_destination_capture_on_head(
                    &dest_head,
                    &dest_snap,
                    &built.projected_nodes,
                    &branch_slug,
                )?;
                let cap_out = capture_local(cap)?;
                let new_commit = cap_out["commit"]
                    .as_str()
                    .ok_or("missing destination commit")?
                    .to_owned();
                let rcpt: AdmissionReceipt =
                    serde_json::from_value(cap_out["admission_receipt"].clone())
                        .map_err(|_| "invalid destination admission receipt")?;

                // Verify exact admission & 14D receipt against destination base.
                let tree_oid = oid(
                    &["rev-parse", "--verify", &format!("{new_commit}^{{tree}}")],
                    &[],
                )?;
                verify_tree_with_admission(&dest_head, &tree_oid, Some(&rcpt))?;

                // Verify ZERO private commit ancestry in destination repository!
                if git(&["merge-base", &source_rev, &new_commit], &[]).is_ok() {
                    let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                    return Err(
                        "ANCESTRY_ISOLATION_VIOLATION: destination shares commit ancestry with private source"
                            .into(),
                    );
                }

                if sync_dest && has_remote {
                    let refspec = format!("{new_commit}:refs/heads/main");
                    match git(&["push", "--", "origin", &refspec], &[]) {
                        Ok(_) => {
                            let ls = git(&["ls-remote", "--", "origin", "refs/heads/main"], &[])?;
                            let text = String::from_utf8_lossy(&ls);
                            if text.split_whitespace().next() != Some(new_commit.as_str()) {
                                let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                                return Err(
                                    "REMOTE_READBACK_MISMATCH: destination remote main did not match pushed commit"
                                        .into(),
                                );
                            }
                            advance_dest_branch(&dest_head, &new_commit)?;
                            let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                            return Ok((new_commit, allocated_ids, false, true, Some(rcpt)));
                        }
                        Err(push_err) => {
                            let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                            last_err = push_err;
                            if attempt < 2 {
                                // Check whether remote raced ahead concurrently (re-fetch & reconcile on next iteration).
                                if git(
                                    &[
                                        "fetch",
                                        "--no-tags",
                                        "--no-recurse-submodules",
                                        "--",
                                        "origin",
                                        "refs/heads/main:refs/remotes/origin/main",
                                    ],
                                    &[],
                                )
                                .is_ok()
                                {
                                    let remote_tip =
                                        revision("refs/remotes/origin/main").unwrap_or_default();
                                    if !remote_tip.is_empty() && remote_tip != dest_head {
                                        continue;
                                    }
                                }
                            }
                            return Err(format!(
                                "DESTINATION_PUSH_REJECTED: failed pushing to destination main ({last_err}); local main unchanged"
                            ));
                        }
                    }
                } else {
                    advance_dest_branch(&dest_head, &new_commit)?;
                    let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                    return Ok((new_commit, allocated_ids, false, false, Some(rcpt)));
                }
            }
            Err(format!("DESTINATION_PUBLISH_FAILED: {last_err}"))
        })?;

    // Persist private-source-to-published-revision mapping ONLY in private source `.git/memoria-publications.json`.
    let pub_ts = req.published_at.unwrap_or_else(now_unix_u64);
    let publication_id = format!(
        "pub-{}",
        &sha256_hex(
            format!(
                "{}:{}:{}:{}",
                req.source_revision,
                req.destination_store_id.trim(),
                built.selection_content_digest,
                published_revision
            )
            .as_bytes()
        )[..16]
    );
    let mut ledger = load_source_ledger()?;
    if !ledger.entries.iter().any(|e| {
        e.destination_store_id == req.destination_store_id.trim()
            && e.selection_content_digest == built.selection_content_digest
            && e.published_revision == published_revision
    }) {
        ledger.entries.push(PublicationLedgerEntry {
            publication_id: publication_id.clone(),
            source_revision: req.source_revision.clone(),
            source_node_ids: built.source_node_ids_ordered.clone(),
            destination_store_id: req.destination_store_id.trim().to_string(),
            visibility: built.visibility.as_str().to_string(),
            audience: req.audience.trim().to_string(),
            published_revision: published_revision.clone(),
            destination_node_ids: dest_node_ids.clone(),
            selection_content_digest: built.selection_content_digest.clone(),
            approval_digest: built.approval_digest.clone(),
            published_at: pub_ts,
            withdrawn: false,
            withdrawal_revision: None,
            automatic_republication: false,
        });
        save_source_ledger(&ledger)?;
    }

    Ok(json!({
        "schema": SELECTIVE_PUBLISH_SCHEMA,
        "status": "ok",
        "publication_id": publication_id,
        "source_store_id": built.source_store_id,
        "source_revision": req.source_revision,
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": built.visibility.as_str(),
        "audience": req.audience.trim(),
        "published_revision": published_revision,
        "destination_node_ids": dest_node_ids,
        "idempotent_replay": idempotent_replay,
        "created_commit": !idempotent_replay,
        "remote_verified": remote_verified,
        "approval_digest": built.approval_digest,
        "selection_content_digest": built.selection_content_digest,
        "mediation_mode": built.authority.mediation_mode,
        "authority_epoch": built.authority.authority_epoch,
        "claimed_role_ignored": built.authority.claimed_role_ignored,
        "source_history_withheld": true,
        "independent_history_verified": true,
        "provenance_status": {
            "published_authorship": req.approved_attribution.as_deref().unwrap_or(req.actor.trim()),
            "destination_membership_verified": remote_verified,
            "source_history_withheld": true,
            "private_history_verifiable_from_destination": false
        },
        "forge_visibility_unobservable_locally": true,
        "prior_copies_non_recallable": true,
        "automatic_republication": false,
        "omitted_summary": built.omitted_summary,
        "admission_receipt": admission_receipt
    }))
}

/// Append a withdrawal / correction entry to the destination's OWN history (#196).
/// Suppresses current recall without rewriting Git history, and explicitly reports that
/// prior copies are non-recallable and subsequent private edits will never auto-republish.
pub fn publish_withdraw(req: &PublishWithdrawRequest) -> Result<Value> {
    if req.actor.trim().is_empty() {
        return Err("ACTOR_REQUIRED: actor must be non-empty".into());
    }
    let visibility = PublishVisibility::parse_strict(&req.visibility)?;
    let audience = req.audience.trim();
    if audience.is_empty() {
        return Err("AUDIENCE_REQUIRED: explicit audience identifier is required".into());
    }
    if req.destination_store_id.trim().is_empty() {
        return Err("DESTINATION_STORE_ID_REQUIRED: destination_store_id cannot be blank".into());
    }
    if req.destination_node_ids.is_empty() {
        return Err("EMPTY_WITHDRAWAL_SELECTION: destination_node_ids cannot be empty".into());
    }
    if req.reason.trim().is_empty() {
        return Err("WITHDRAWAL_REASON_REQUIRED: withdrawal reason cannot be blank".into());
    }
    if redact_sensitive_text(&req.reason).1
        || inspect_untrusted_text(&req.reason, None, None, None)["quarantined"] == true
    {
        return Err("UNSAFE_WITHDRAWAL_REASON: withdrawal reason contains sensitive or unsafe text".into());
    }

    let source_root = current_repo_root()?;
    let source_store_id = local_store_id_or_hash()
        .unwrap_or_else(|| sha256_hex(source_root.to_string_lossy().as_bytes()));

    let dest = inspect_destination_readonly(
        &source_root,
        &req.destination_repo_path,
        &req.destination_store_id,
        visibility,
        audience,
        req.expected_destination_remote.as_deref(),
    )?;

    // Enforce authority using #199 + #200 (sensitivity 0 boundary for withdrawal authorization).
    let withdraw_boundary = vec![SourceAccessBoundary {
        store_id: Some(source_store_id.clone()),
        root_id: None,
        project: None,
        is_personal: false,
        sensitivity: 0,
        allowed_audiences: vec![audience.to_string()],
        audience_intersection_empty: false,
        constituent_boundaries: Vec::new(),
    }];
    let authority = verify_publication_authority(
        &source_store_id,
        &req.destination_store_id,
        visibility,
        audience,
        &withdraw_boundary,
        req.owner_local_authorized,
        req.host_authority_path.as_deref(),
        req.grant.as_ref(),
        req.delegated_for.as_ref(),
        None,
        req.now,
    )?;

    let sync_dest = req.sync_destination.unwrap_or(true);
    let has_remote = dest.dest_remote_url.is_some();
    let withdrawal_ts = req.withdrawal_time.unwrap_or_else(now_unix_i64);
    let unique_targets: Vec<u32> = req
        .destination_node_ids
        .iter()
        .copied()
        .collect::<Set<u32>>()
        .into_iter()
        .collect();

    let (withdrawal_revision, notice_node_ids, remote_verified) = with_repo_root(
        &dest.dest_root,
        || -> Result<(String, Vec<u32>, bool)> {
            if sync_dest && has_remote {
                let _ = fetch_and_reconcile_destination_main()?;
            }
            let dest_head = revision("HEAD")?;
            let snap = Snapshot::load(&dest_head)?;
            for &tid in &unique_targets {
                if !snap.records.contains_key(&tid) {
                    return Err(format!(
                        "UNKNOWN_DESTINATION_NODE: destination node {tid} not found at destination HEAD"
                    ));
                }
            }

            let mut next_node_id = snap
                .graph
                .nodes
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            let mut next_source_id = snap
                .graph
                .sources
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            let mut next_time_id = snap
                .graph
                .times
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            let mut next_label_id = snap
                .graph
                .labels
                .keys()
                .next_back()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);

            let mut new_sources = Map::new();
            let withdraw_source_str = format!("withdrawal-by:{}", req.actor.trim());
            let source_id = snap
                .graph
                .sources
                .iter()
                .find(|(_, v)| v.as_str() == withdraw_source_str)
                .map(|(&id, _)| id)
                .unwrap_or_else(|| {
                    let id = next_source_id;
                    next_source_id += 1;
                    new_sources.insert(id, withdraw_source_str.clone());
                    id
                });

            let mut new_times = Map::new();
            let time_str = withdrawal_ts.to_string();
            let time_id = snap
                .graph
                .times
                .iter()
                .find(|(_, v)| v.as_str() == time_str)
                .map(|(&id, _)| id)
                .unwrap_or_else(|| {
                    let id = next_time_id;
                    next_time_id += 1;
                    new_times.insert(id, time_str.clone());
                    id
                });

            let mut new_labels = Map::new();
            let label_id = snap
                .graph
                .labels
                .iter()
                .find(|(_, v)| v.eq_ignore_ascii_case("withdrawal"))
                .map(|(&id, _)| id)
                .unwrap_or_else(|| {
                    let id = next_label_id;
                    next_label_id += 1;
                    new_labels.insert(id, "withdrawal".to_string());
                    id
                });

            let mut bitemporal = Map::new();
            let mut attention = Map::new();
            let mut inputs = Vec::new();
            let mut created_notices = Vec::new();

            let notice_class = json!({
                "schema_version": 2,
                "fields": {
                    "importance": 2,
                    "priority": 1,
                    "relation_weight": 2,
                    "relation_depth": 1,
                    "source_value": 2,
                    "confidence": 3,
                    "durability": 3,
                    "sensitivity": 0,
                    "node_kind": 0,
                    "source_kind": 0,
                    "knowledge_kind": 0,
                    "temporal_kind": 2,
                    "derivation_kind": 0,
                    "maintenance_state": 0
                }
            });

            for &tid in &unique_targets {
                let mut bt = snap
                    .graph
                    .bitemporal
                    .get(&tid)
                    .cloned()
                    .unwrap_or_else(BitemporalRecord::default);
                bt.status = GuidanceStatus::Withdrawn {
                    withdrawn_at: Some(withdrawal_ts),
                    reason: Some(req.reason.trim().to_string()),
                    withdrawn_by: Some(req.actor.trim().to_string()),
                };
                bitemporal.insert(tid, bt);
                attention.insert(tid, Attention::Dismissed);

                // Append a linked withdrawal notice on destination's own history.
                let notice_id = next_node_id;
                next_node_id += 1;
                created_notices.push(notice_id);
                let mut payload = format!(
                    "Withdrawn published record {tid}: {}",
                    req.reason.trim()
                );
                if payload.len() > 235 {
                    let mut cut = 235;
                    while cut > 0 && !payload.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    payload.truncate(cut);
                }
                let mut lbls = Set::new();
                lbls.insert(label_id);
                inputs.push(Input {
                    id: notice_id,
                    payload,
                    source: source_id,
                    time: time_id,
                    metadata: Map::new(),
                    classification: Some(notice_class.clone()),
                    context: Context {
                        provenance: withdraw_source_str.clone(),
                        labels: lbls,
                        edges: vec![Edge {
                            kind: "withdraws".to_string(),
                            target: tid,
                            reason: Some(req.reason.trim().to_string()),
                            asserted_by: Some(req.actor.trim().to_string()),
                            evidence_ref: None,
                            source_revision: Some(dest_head.clone()),
                        }],
                    },
                    replaces: false,
                });

                // Also mark target node's MaintenanceState as Superseded in its datagram metadata?
                // Keep target's original payload intact in Git history while bitemporal.status=Withdrawn
                // + attention=Dismissed suppress it from current recall cleanly without mutating original bytes!
                let _ = MaintenanceState::Superseded;
            }

            let digest = sha256_hex(
                format!("{dest_head}:{:?}:{}", unique_targets, req.reason.trim()).as_bytes(),
            );
            let branch_slug = format!("withdraw-{}", &digest[..20]);
            let pending_ref = format!("refs/heads/memoria/{branch_slug}");
            let _ = git(&["update-ref", "-d", &pending_ref], &[]);

            let cap = Capture {
                version: VERSION,
                base: dest_head.clone(),
                branch: branch_slug,
                sources: new_sources,
                times: new_times,
                labels: new_labels,
                rename_labels: Map::new(),
                attention,
                attachments: Map::new(),
                bitemporal,
                auxiliary: Map::new(),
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
                .ok_or("missing withdrawal commit")?
                .to_owned();
            let rcpt: AdmissionReceipt =
                serde_json::from_value(cap_out["admission_receipt"].clone())
                    .map_err(|_| "invalid withdrawal admission receipt")?;
            let tree_oid = oid(
                &["rev-parse", "--verify", &format!("{new_commit}^{{tree}}")],
                &[],
            )?;
            verify_tree_with_admission(&dest_head, &tree_oid, Some(&rcpt))?;

            let mut verified_remote = false;
            if sync_dest && has_remote {
                let refspec = format!("{new_commit}:refs/heads/main");
                git(&["push", "--", "origin", &refspec], &[]).map_err(|e| {
                    let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                    format!("DESTINATION_WITHDRAW_PUSH_REJECTED: {e}")
                })?;
                let ls = git(&["ls-remote", "--", "origin", "refs/heads/main"], &[])?;
                let text = String::from_utf8_lossy(&ls);
                verified_remote = text.split_whitespace().next() == Some(new_commit.as_str());
                if !verified_remote {
                    let _ = git(&["update-ref", "-d", &pending_ref], &[]);
                    return Err("REMOTE_READBACK_MISMATCH: withdrawal commit not verified on remote main".into());
                }
            }
            advance_dest_branch(&dest_head, &new_commit)?;
            let _ = git(&["update-ref", "-d", &pending_ref], &[]);
            Ok((new_commit, created_notices, verified_remote))
        },
    )?;

    // Mark matching entries withdrawn in source's local private ledger (never automatically republishing!).
    if let Ok(mut ledger) = load_source_ledger() {
        let mut changed = false;
        for entry in &mut ledger.entries {
            if entry.destination_store_id == req.destination_store_id.trim()
                && entry
                    .destination_node_ids
                    .iter()
                    .any(|id| unique_targets.contains(id))
            {
                entry.withdrawn = true;
                entry.withdrawal_revision = Some(withdrawal_revision.clone());
                entry.automatic_republication = false;
                changed = true;
            }
        }
        if changed {
            let _ = save_source_ledger(&ledger);
        }
    }

    Ok(json!({
        "schema": SELECTIVE_PUBLISH_SCHEMA,
        "status": "ok",
        "destination_store_id": req.destination_store_id.trim(),
        "visibility": visibility.as_str(),
        "audience": audience,
        "withdrawal_revision": withdrawal_revision,
        "withdrawn_node_ids": unique_targets,
        "withdrawal_notice_node_ids": notice_node_ids,
        "remote_verified": remote_verified,
        "mediation_mode": authority.mediation_mode,
        "authority_epoch": authority.authority_epoch,
        "current_recall_suppressed": true,
        "future_disclosure_stopped": true,
        "prior_copies_non_recallable": true,
        "history_irrevocable_in_git": true,
        "no_automatic_republication": true,
        "forge_visibility_unobservable_locally": true
    }))
}

/// Strictly read-only comparison of each published immutable snapshot in the local ledger
/// against current private source `HEAD` (#308 Contract 5).
/// Never mutates source or destination stores, never auto-republishes, and never implies remote erasure.
pub fn publish_status(destination_store_id: Option<&str>) -> Result<Value> {
    let head = revision("HEAD")?;
    let head_snap = Snapshot::load(&head)?;
    let head_truth = crate::retrieval::TruthIndex::from_snapshot(&head_snap);
    let ledger = load_source_ledger().unwrap_or_default();

    let mut entries_report = Vec::new();
    for entry in &ledger.entries {
        if let Some(filter_dest) = destination_store_id {
            if entry.destination_store_id != filter_dest.trim() {
                continue;
            }
        }
        let published_source_snap = Snapshot::load(&entry.source_revision).ok();
        let mut items = Vec::new();
        for &src_id in &entry.source_node_ids {
            let published_sha = published_source_snap
                .as_ref()
                .and_then(|ps| crate::retrieval::record_digest(ps, src_id).ok());
            let published_att_count = published_source_snap
                .as_ref()
                .and_then(|ps| ps.graph.attachments.get(&src_id).map(Vec::len))
                .unwrap_or(0);
            let current_sha = crate::retrieval::record_digest(&head_snap, src_id).ok();
            let current_att_count = head_snap
                .graph
                .attachments
                .get(&src_id)
                .map(Vec::len)
                .unwrap_or(0);
            let current_withdrawn = is_withdrawn_current(&head_snap.graph, src_id)
                || head_truth.withdrawn.contains(&src_id)
                || head_snap
                    .records
                    .get(&src_id)
                    .is_some_and(|r| r.payload == "[REDACTED]");
            let current_superseded = head_truth.superseded_by.contains_key(&src_id);

            let currency = if current_withdrawn {
                "source_withdrawn_locally_snapshot_still_published"
            } else if current_superseded {
                "source_superseded_locally_not_republished"
            } else if current_sha != published_sha {
                "source_amended_locally_not_republished"
            } else if current_att_count > published_att_count {
                "new_source_attachment_not_published"
            } else {
                "unchanged_at_source"
            };
            items.push(json!({
                "source_node_id": src_id,
                "published_source_revision": entry.source_revision,
                "published_record_sha256": published_sha,
                "current_head_revision": head,
                "current_record_sha256": current_sha,
                "source_currency": currency,
                "automatically_joined_shared_view": false,
                "requires_explicit_publication_authorization": currency != "unchanged_at_source",
            }));
        }

        entries_report.push(json!({
            "destination_store_id": entry.destination_store_id,
            "visibility": entry.visibility,
            "audience": entry.audience,
            "source_revision": entry.source_revision,
            "published_revision": entry.published_revision,
            "destination_node_ids": entry.destination_node_ids,
            "withdrawn_at_destination": entry.withdrawn,
            "withdrawal_revision": entry.withdrawal_revision,
            "automatic_republication": false,
            "prior_copies_non_recallable": true,
            "history_irrevocable_in_git": true,
            "items": items,
        }));
    }

    Ok(json!({
        "schema": SELECTIVE_PUBLISH_SCHEMA,
        "status": "ok",
        "current_source_head": head,
        "read_only": true,
        "automatic_republication": false,
        "prior_copies_non_recallable": true,
        "history_irrevocable_in_git": true,
        "entries": entries_report,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_parsing_fails_closed() {
        assert_eq!(
            PublishVisibility::parse_strict("public").unwrap(),
            PublishVisibility::Public
        );
        assert_eq!(
            PublishVisibility::parse_strict("restricted_group").unwrap(),
            PublishVisibility::RestrictedGroup
        );
        assert!(PublishVisibility::parse_strict("team").is_err());
        assert!(PublishVisibility::parse_strict("").is_err());
        assert!(PublishVisibility::parse_strict("unknown").is_err());
    }

    #[test]
    fn sensitive_path_and_label_detection() {
        assert!(looks_like_private_local_path("/Users/alice/private/notes.md"));
        assert!(looks_like_private_local_path("file:///tmp/secret"));
        assert!(!looks_like_private_local_path("https://example.invalid/paper"));
        assert!(is_sensitive_private_label("private:diary"));
        assert!(is_sensitive_private_label("secret"));
        assert!(!is_sensitive_private_label("architecture"));
    }
}
