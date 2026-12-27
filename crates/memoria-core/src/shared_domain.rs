//! Shared second-brain domain contracts across independently owned Git stores
//! and human principals (#194).
//!
//! Pure offline Rust contracts (`#![forbid(unsafe_code)]`, zero Decapod
//! dependency, zero network calls) defining:
//! - The explicit 5-role principal model (`store_owner`, `repository_principal`,
//!   `delegated_agent`, `recipient_identity`, `verified_signing_principal` /
//!   `verified_writer`) and non-transferable authority invariants.
//! - The machine-readable Git clone / reachable-history / enforcement boundary
//!   contract (`store_boundaries_json`) and fail-closed validator rejecting
//!   unsupported per-record ACLs, unenforceable write-limited claims, or
//!   impossible copy recall inside a full Git clone (`UNSUPPORTED_ENFORCEMENT`).
//! - Fail-closed destination & audience binding (`DestinationSpec`,
//!   `validate_destination_binding`) with redacted zero-PII diagnostics.
//! - Forwarded-reference & non-authority isolation
//!   (`verify_forwarded_reference_isolation`) rejecting forwarded evidence
//!   bundles, receipts, store IDs, handles, invitations, or signatures presented
//!   against wrong/revoked/unauthorized targets without leaking existence,
//!   counts, or private content.

use crate::codec::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const STORE_BOUNDARIES_SCHEMA: &str = "memoria.store_boundaries.v1";
pub const PRINCIPAL_ROLES_SCHEMA: &str = "memoria.principal_roles.v1";
pub const FORWARDED_REFERENCE_SCHEMA: &str = "memoria.forwarded_reference.v1";

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    Personal,
    Shared,
    ReadOnlyCorpus,
}

impl StoreKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
            Self::ReadOnlyCorpus => "read_only_corpus",
        }
    }

    pub fn parse_config(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" | "private" => Some(Self::Personal),
            "shared" => Some(Self::Shared),
            "read_only_corpus" | "readonly_corpus" | "corpus" | "read-only-corpus"
            | "readonly-corpus" => Some(Self::ReadOnlyCorpus),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantRole {
    Owner,
    Writer,
    ReadOnly,
}

impl ParticipantRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Writer => "writer",
            Self::ReadOnly => "read_only",
        }
    }

    pub fn parse_config(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" | "store_owner" => Some(Self::Owner),
            "writer" | "shared_writer" => Some(Self::Writer),
            "read_only" | "readonly" | "reader" => Some(Self::ReadOnly),
            _ => None,
        }
    }
}

/// Explicit destination and audience binding for mutating captures and revisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationSpec {
    pub store_kind: StoreKind,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub role: Option<ParticipantRole>,
}

/// Locally configured Git store binding metadata (never trusted from an untrusted writer).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreBindingContext {
    pub configured_store_id_raw: Option<String>,
    pub configured_store_binding_hash: Option<String>,
    pub configured_store_kind: Option<StoreKind>,
    pub configured_audience: Option<String>,
    pub configured_role: Option<ParticipantRole>,
}

fn local_git_config(key: &str) -> Option<String> {
    crate::store::git(&["config", "--local", "--get", key], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Read local Git configuration describing this checkout's store binding and role.
pub fn read_local_store_binding_context(binding_hash: Option<String>) -> StoreBindingContext {
    let configured_store_id_raw = local_git_config("memoria.storeId");
    let configured_store_binding_hash = binding_hash.or_else(|| {
        configured_store_id_raw
            .as_deref()
            .map(|id| sha256_hex(id.as_bytes()))
    });
    let configured_store_kind =
        local_git_config("memoria.storeKind").and_then(|v| StoreKind::parse_config(&v));
    let configured_audience = local_git_config("memoria.audience");
    let configured_role =
        local_git_config("memoria.participantRole").and_then(|v| ParticipantRole::parse_config(&v));
    StoreBindingContext {
        configured_store_id_raw,
        configured_store_binding_hash,
        configured_store_kind,
        configured_audience,
        configured_role,
    }
}

/// Returns `true` when the active repository is explicitly bound as a shared store,
/// a read-only corpus store, or a read-only participant checkout (triggering zero-leakage count redaction).
pub fn is_shared_or_restricted_store() -> bool {
    let ctx = read_local_store_binding_context(None);
    ctx.configured_store_kind == Some(StoreKind::Shared)
        || ctx.configured_store_kind == Some(StoreKind::ReadOnlyCorpus)
        || ctx.configured_role == Some(ParticipantRole::ReadOnly)
}

fn store_id_matches(ctx: &StoreBindingContext, expected: &str) -> bool {
    let trimmed = expected.trim();
    if trimmed.is_empty() {
        return false;
    }
    if ctx
        .configured_store_id_raw
        .as_deref()
        .is_some_and(|raw| raw == trimmed)
    {
        return true;
    }
    let hashed = sha256_hex(trimmed.as_bytes());
    ctx.configured_store_binding_hash
        .as_deref()
        .is_some_and(|bound| bound == trimmed || bound == hashed)
}

/// Fail-closed destination, store ID, audience, and participant-role validator.
///
/// Diagnostics are strictly zero-PII and never echo note bodies, URLs, credentials,
/// or expected/actual store identifiers.
pub fn validate_destination_binding(
    ctx: &StoreBindingContext,
    destination: Option<&DestinationSpec>,
    top_store_kind: Option<StoreKind>,
    top_expected_store_id: Option<&str>,
    top_audience: Option<&str>,
) -> Result<Value> {
    // 1. Refuse conflicting duplicate fields between nested `destination` and top-level fields.
    let eff_store_kind = match (destination.map(|d| d.store_kind), top_store_kind) {
        (Some(a), Some(b)) if a != b => {
            return Err(
                "WRONG_STORE_KIND: conflicting store_kind values between destination and request"
                    .into(),
            );
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };
    let eff_expected_store_id = match (
        destination.and_then(|d| d.expected_store_id.as_deref()),
        top_expected_store_id,
    ) {
        (Some(a), Some(b)) if a.trim() != b.trim() => {
            return Err(
                "WRONG_STORE_ID: conflicting expected_store_id values between destination and request"
                    .into(),
            );
        }
        (Some(a), _) => Some(a.trim()),
        (None, Some(b)) => Some(b.trim()),
        (None, None) => None,
    };
    if eff_expected_store_id.is_some_and(str::is_empty) {
        return Err("WRONG_STORE_ID: expected_store_id cannot be blank".into());
    }
    let eff_audience = match (
        destination.and_then(|d| d.audience.as_deref()),
        top_audience,
    ) {
        (Some(a), Some(b)) if !a.trim().eq_ignore_ascii_case(b.trim()) => {
            return Err(
                "AUDIENCE_MISMATCH: conflicting audience values between destination and request"
                    .into(),
            );
        }
        (Some(a), _) => Some(a.trim()),
        (None, Some(b)) => Some(b.trim()),
        (None, None) => None,
    };
    if eff_audience.is_some_and(str::is_empty) {
        return Err("AUDIENCE_MISMATCH: audience cannot be blank".into());
    }
    let eff_role = destination.and_then(|d| d.role);

    // 2. Fail closed if either local checkout config or request specifies read_only role
    //    or read_only_corpus store kind.
    if ctx.configured_store_kind == Some(StoreKind::ReadOnlyCorpus)
        || eff_store_kind == Some(StoreKind::ReadOnlyCorpus)
    {
        return Err(
            "READ_ONLY_CORPUS_DENIED: write rejected for read_only_corpus store; read-only corpora are strictly immutable"
                .into(),
        );
    }
    if ctx.configured_role == Some(ParticipantRole::ReadOnly)
        || eff_role == Some(ParticipantRole::ReadOnly)
    {
        return Err(
            "READ_ONLY_ROLE_DENIED: write rejected for read_only participant role; non_transferable_authority=true"
                .into(),
        );
    }

    // 3. Enforce explicit destination binding whenever shared binding is active on this store.
    let shared_binding_active =
        ctx.configured_store_kind == Some(StoreKind::Shared) || ctx.configured_audience.is_some();

    if shared_binding_active {
        if eff_store_kind.is_none() {
            return Err(
                "AMBIGUOUS_DESTINATION: shared store requires explicit destination binding (store_kind, expected_store_id, audience)"
                    .into(),
            );
        }
        if ctx.configured_audience.is_some() && eff_audience.is_none() {
            return Err(
                "AMBIGUOUS_DESTINATION: shared store requires explicit audience binding".into(),
            );
        }
        if (ctx.configured_store_id_raw.is_some() || ctx.configured_store_binding_hash.is_some())
            && eff_expected_store_id.is_none()
        {
            return Err(
                "AMBIGUOUS_DESTINATION: shared store requires explicit expected_store_id binding"
                    .into(),
            );
        }
    }

    // 4. Enforce exact store_kind match when both sides are present, or when caller requests
    //    `shared` on a store that is not configured as `shared` without an explicit store_id match.
    if let (Some(cfg_kind), Some(req_kind)) = (ctx.configured_store_kind, eff_store_kind) {
        if cfg_kind != req_kind {
            return Err(
                "WRONG_STORE_KIND: requested store_kind does not match bound store".into(),
            );
        }
    } else if ctx.configured_store_kind.is_none() && eff_store_kind == Some(StoreKind::Shared) {
        // A personal/unconfigured checkout cannot silently accept a write intended for a shared store
        // unless the caller's expected_store_id matches this store's binding.
        if eff_expected_store_id.is_none() {
            return Err(
                "WRONG_STORE_KIND: target store is not configured as shared; provide explicit expected_store_id or switch stores"
                    .into(),
            );
        }
    }

    // 5. Enforce exact store_id match whenever expected_store_id is provided.
    if let Some(expected_id) = eff_expected_store_id {
        if !store_id_matches(ctx, expected_id) {
            return Err(
                "WRONG_STORE_ID: expected_store_id does not match target store binding".into(),
            );
        }
    }

    // 6. Enforce audience match whenever configured or requested.
    if let (Some(cfg_aud), Some(req_aud)) = (ctx.configured_audience.as_deref(), eff_audience) {
        if !cfg_aud.trim().eq_ignore_ascii_case(req_aud) {
            return Err(
                "AUDIENCE_MISMATCH: requested audience does not match bound store audience".into(),
            );
        }
    } else if ctx.configured_audience.is_none()
        && eff_audience.is_some()
        && ctx.configured_store_kind == Some(StoreKind::Personal)
    {
        return Err(
            "AUDIENCE_MISMATCH: personal store does not match requested shared audience".into(),
        );
    }

    // 7. Enforce non-read-only role match after store kind, store ID, and audience checks.
    if let (Some(cfg_role), Some(req_role)) = (ctx.configured_role, eff_role) {
        if cfg_role != req_role {
            return Err(
                "ROLE_MISMATCH: requested participant role does not match local store role".into(),
            );
        }
    }

    let resolved_kind = ctx
        .configured_store_kind
        .or(eff_store_kind)
        .unwrap_or(StoreKind::Personal);
    let resolved_role = ctx.configured_role.or(eff_role).unwrap_or(match resolved_kind {
        StoreKind::Personal => ParticipantRole::Owner,
        StoreKind::Shared => ParticipantRole::Writer,
        StoreKind::ReadOnlyCorpus => ParticipantRole::ReadOnly,
    });

    Ok(json!({
        "store_kind": resolved_kind.as_str(),
        "audience": ctx.configured_audience.as_deref().or(eff_audience),
        "role": resolved_role.as_str(),
        "store_binding_verified": eff_expected_store_id.is_some()
            && ctx.configured_store_binding_hash.is_some(),
        "shared_binding_enforced": shared_binding_active,
        "non_transferable_authority": true
    }))
}

/// Machine-readable 5-role principal model and non-transferable authority invariants.
pub fn principal_roles_contract() -> Value {
    json!({
        "schema": PRINCIPAL_ROLES_SCHEMA,
        "roles": {
            "store_owner": {
                "description": "Human or organization controlling repository hosting, host ACLs, branch protection, signing trust anchors, and retention.",
                "grants_external_authority": false
            },
            "repository_principal": {
                "description": "Authenticated Git transport or hosting identity authorized by the Git host to fetch and/or push commits.",
                "grants_external_authority": false
            },
            "delegated_agent": {
                "description": "Ephemeral AI client or tool operating on a local checkout; never authenticated by Git commit signatures or asserted source fields.",
                "grants_external_authority": false
            },
            "recipient_identity": {
                "description": "Reader or collaborator receiving a share, citation, or forwarded bundle; never authenticated or authorized by forwarded metadata alone.",
                "grants_external_authority": false
            },
            "verified_signing_principal": {
                "alias": "verified_writer",
                "description": "Cryptographic SSH commit signer verified locally against an independent out-of-tree memoria.writerAllowedSigners trust anchor on the introducing commit.",
                "grants_external_authority": false
            }
        },
        "authority_invariants": {
            "handle_grants_authority": false,
            "message_grants_authority": false,
            "signature_alone_grants_authority": false,
            "invitation_reference_grants_authority": false,
            "non_transferable_authority": true,
            "asserted_source_proves_writer": false,
            "signature_establishes_truth": false
        }
    })
}

/// Runtime principal-role observation attached to `setup` and `verify-provenance`.
pub fn principal_roles_observation(
    store_owner: &str,
    repository_principal: &str,
    delegated_agent: Option<&str>,
    recipient_identity: &str,
    verified_signing_principal: Option<&str>,
    offline: bool,
) -> Value {
    json!({
        "schema": PRINCIPAL_ROLES_SCHEMA,
        "store_owner": store_owner,
        "repository_principal": repository_principal,
        "delegated_agent": delegated_agent,
        "recipient_identity": recipient_identity,
        "verified_signing_principal": verified_signing_principal,
        "verified_writer": verified_signing_principal,
        "authority_invariants": {
            "handle_grants_authority": false,
            "message_grants_authority": false,
            "signature_alone_grants_authority": false,
            "invitation_reference_grants_authority": false,
            "non_transferable_authority": true,
            "asserted_source_proves_writer": false,
            "signature_establishes_truth": false,
            "offline_permission_currency_unknown": offline
        }
    })
}

/// Machine-readable Git clone, reachable-history, revocation, and enforcement boundary contract.
pub fn store_boundaries_json() -> Value {
    json!({
        "schema": STORE_BOUNDARIES_SCHEMA,
        "git_clone_reachable_history_visible": true,
        "per_record_acl_in_full_clone": "unsupported",
        "write_limited_in_shared_branch": "unsupported_without_host_or_branch_protection",
        "prior_copies_non_recallable": true,
        "revocation_effect": "stops_future_fetches_and_pushes_only_never_recalls_prior_copies",
        "isolation_recommendation": "Isolate distinct audiences into separate Git repositories (one repository per distinct audience) or an independently mediated scope outside full Git clone access.",
        "non_transferable_authority": true,
        "offline_limitations": {
            "currency": "unknown",
            "permission_currency": "unknown",
            "revocation_status_unverifiable_offline": true
        },
        "principal_roles": principal_roles_contract()
    })
}

/// Request to validate whether an enforcement policy is genuinely supported by Git + Memoria.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementRequest {
    #[serde(default)]
    pub per_record_acl_in_full_clone: Option<bool>,
    #[serde(default, alias = "write_limited_shared_branch")]
    pub write_limited_in_shared_branch: Option<bool>,
    #[serde(default)]
    pub host_or_branch_protection_enforced: Option<bool>,
    #[serde(default)]
    pub require_copy_recall_on_revocation: Option<bool>,
    #[serde(default)]
    pub requested_rule: Option<String>,
}

/// Reject any request asking for unsupported per-record ACLs, unenforceable write-limited
/// rules inside a shared full Git clone, or recall of previously copied Git history.
pub fn validate_enforcement_request(req: &EnforcementRequest) -> Result<Value> {
    let rule = req
        .requested_rule
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());

    if req.per_record_acl_in_full_clone == Some(true)
        || matches!(
            rule.as_deref(),
            Some("per_record_acl" | "per_record_acl_in_full_clone" | "record_level_acl")
        )
    {
        return Err(
            "UNSUPPORTED_ENFORCEMENT: per_record_acl_in_full_clone is unsupported because any full Git clone can read all reachable history; isolate distinct audiences into separate repositories or an independently mediated scope (prior_copies_non_recallable=true)"
                .into(),
        );
    }

    if (req.write_limited_in_shared_branch == Some(true)
        || matches!(
            rule.as_deref(),
            Some("write_limited" | "write_limited_in_shared_branch" | "write_limited_shared_branch")
        ))
        && req.host_or_branch_protection_enforced != Some(true)
    {
        return Err(
            "UNSUPPORTED_ENFORCEMENT: write_limited_in_shared_branch is unsupported_without_host_or_branch_protection; enforce via repository host ACLs, pre-receive hooks, branch protection, or separate repositories (prior_copies_non_recallable=true)"
                .into(),
        );
    }

    if req.require_copy_recall_on_revocation == Some(true)
        || matches!(
            rule.as_deref(),
            Some("recall_prior_copies" | "copy_recall" | "revoke_prior_clones")
        )
    {
        return Err(
            "UNSUPPORTED_ENFORCEMENT: prior_copies_non_recallable=true; revoking repository access stops future fetches and pushes only and cannot recall already cloned, cached, or exported bytes"
                .into(),
        );
    }

    Ok(json!({
        "status": "supported",
        "prior_copies_non_recallable": true,
        "non_transferable_authority": true,
        "boundaries": store_boundaries_json()
    }))
}

/// Request for verifying isolation of forwarded evidence bundles, receipts, handles,
/// invitations, store IDs, or signatures presented to a target store.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardedReferenceRequest {
    #[serde(default)]
    pub evidence: Option<Value>,
    #[serde(default)]
    pub receipt: Option<crate::schema::AdmissionReceipt>,
    #[serde(default)]
    pub forwarded_store_id: Option<String>,
    #[serde(default)]
    pub forwarded_handle: Option<String>,
    #[serde(default)]
    pub forwarded_signature: Option<String>,
    #[serde(default)]
    pub forwarded_invitation: Option<String>,
    #[serde(default)]
    pub target_store_binding: Option<String>,
    #[serde(default)]
    pub target_authorized: bool,
    #[serde(default)]
    pub verified_signing_principal: Option<String>,
    #[serde(default)]
    pub signer_revoked: bool,
}

/// Fail-closed forwarded-reference isolation check.
///
/// Rejects forwarded `memoria.inclusion.v1` bundles, receipts, store IDs, handles,
/// invitations, or signatures presented against an unauthorized target, wrong store,
/// or revoked signer using uniform redacted diagnostics that never leak existence,
/// counts, or private content.
pub fn verify_forwarded_reference_isolation(req: &ForwardedReferenceRequest) -> Result<Value> {
    const UNIFORM_DENIAL: &str =
        "FORWARDED_REFERENCE_DENIED: forwarded reference grants zero authority and cannot authorize access or traversal";

    // Unauthorized caller ALWAYS receives the exact same redacted error regardless of payload.
    if !req.target_authorized {
        return Err(UNIFORM_DENIAL.into());
    }

    if req.signer_revoked {
        return Err(UNIFORM_DENIAL.into());
    }

    let Some(target_binding) = req
        .target_store_binding
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(UNIFORM_DENIAL.into());
    };
    let target_binding_hash = if target_binding.len() == 64
        && target_binding.bytes().all(|b| b.is_ascii_hexdigit())
    {
        target_binding.to_owned()
    } else {
        sha256_hex(target_binding.as_bytes())
    };

    if let Some(fwd_store) = req.forwarded_store_id.as_deref() {
        let trimmed = fwd_store.trim();
        let fwd_hash = sha256_hex(trimmed.as_bytes());
        if trimmed != target_binding && trimmed != target_binding_hash && fwd_hash != target_binding_hash
        {
            return Err(UNIFORM_DENIAL.into());
        }
    }

    // Handles, invitations, signatures, or receipts alone never constitute an authorized
    // verified reference.
    let Some(evidence) = req.evidence.as_ref() else {
        return Err(UNIFORM_DENIAL.into());
    };

    if evidence.get("schema").and_then(Value::as_str) != Some("memoria.inclusion.v1") {
        return Err(UNIFORM_DENIAL.into());
    }
    let Some(ev_store) = evidence.get("store").and_then(Value::as_str) else {
        return Err(UNIFORM_DENIAL.into());
    };
    if ev_store != target_binding && ev_store != target_binding_hash {
        return Err(UNIFORM_DENIAL.into());
    }

    if let Some(receipt) = req.receipt.as_ref() {
        let Some(node_id) = evidence
            .get("node_id")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            return Err(UNIFORM_DENIAL.into());
        };
        if !receipt.records.iter().any(|r| r.id == node_id) {
            return Err(UNIFORM_DENIAL.into());
        }
    }

    Ok(json!({
        "schema": FORWARDED_REFERENCE_SCHEMA,
        "status": "isolated_reference_only",
        "authority_granted": false,
        "non_transferable_authority": true,
        "traversal_permitted": false,
        "handle_or_signature_grants_authority": false,
        "requires_independent_local_verification": true,
        "verified_signing_principal": req.verified_signing_principal,
        "prior_copies_non_recallable": true
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_report_honest_git_clone_limits() {
        let b = store_boundaries_json();
        assert_eq!(b["per_record_acl_in_full_clone"], "unsupported");
        assert_eq!(
            b["write_limited_in_shared_branch"],
            "unsupported_without_host_or_branch_protection"
        );
        assert_eq!(b["prior_copies_non_recallable"], true);
        assert_eq!(b["non_transferable_authority"], true);
        assert_eq!(
            b["principal_roles"]["authority_invariants"]["handle_grants_authority"],
            false
        );
        assert_eq!(
            b["principal_roles"]["authority_invariants"]["signature_alone_grants_authority"],
            false
        );
    }

    #[test]
    fn enforcement_validator_rejects_unsupported_claims() {
        let e1 = validate_enforcement_request(&EnforcementRequest {
            per_record_acl_in_full_clone: Some(true),
            ..Default::default()
        })
        .unwrap_err();
        assert!(e1.contains("UNSUPPORTED_ENFORCEMENT"));
        assert!(e1.contains("prior_copies_non_recallable=true"));

        let e2 = validate_enforcement_request(&EnforcementRequest {
            write_limited_in_shared_branch: Some(true),
            host_or_branch_protection_enforced: Some(false),
            ..Default::default()
        })
        .unwrap_err();
        assert!(e2.contains("UNSUPPORTED_ENFORCEMENT"));

        let ok = validate_enforcement_request(&EnforcementRequest {
            write_limited_in_shared_branch: Some(true),
            host_or_branch_protection_enforced: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ok["status"], "supported");
    }

    #[test]
    fn destination_validator_fails_closed_without_pii() {
        let shared_ctx = StoreBindingContext {
            configured_store_id_raw: Some("shared-s-id".into()),
            configured_store_binding_hash: Some(sha256_hex(b"shared-s-id")),
            configured_store_kind: Some(StoreKind::Shared),
            configured_audience: Some("research-pair".into()),
            configured_role: Some(ParticipantRole::Writer),
        };
        // Omitted destination on shared store fails closed.
        let err = validate_destination_binding(&shared_ctx, None, None, None, None).unwrap_err();
        assert!(err.contains("AMBIGUOUS_DESTINATION"));
        assert!(!err.contains("shared-s-id"));

        // Wrong store ID fails closed without leaking expected/actual values.
        let err = validate_destination_binding(
            &shared_ctx,
            Some(&DestinationSpec {
                store_kind: StoreKind::Shared,
                expected_store_id: Some("personal-a-secret-id".into()),
                audience: Some("research-pair".into()),
                role: Some(ParticipantRole::Writer),
            }),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.contains("WRONG_STORE_ID"));
        assert!(!err.contains("personal-a-secret-id"));
        assert!(!err.contains("shared-s-id"));

        // Read-only role fails closed.
        let ro_ctx = StoreBindingContext {
            configured_role: Some(ParticipantRole::ReadOnly),
            ..shared_ctx.clone()
        };
        let err = validate_destination_binding(
            &ro_ctx,
            Some(&DestinationSpec {
                store_kind: StoreKind::Shared,
                expected_store_id: Some("shared-s-id".into()),
                audience: Some("research-pair".into()),
                role: Some(ParticipantRole::Writer),
            }),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.contains("READ_ONLY_ROLE_DENIED"));

        // Exact matching destination passes.
        let ok = validate_destination_binding(
            &shared_ctx,
            Some(&DestinationSpec {
                store_kind: StoreKind::Shared,
                expected_store_id: Some("shared-s-id".into()),
                audience: Some("research-pair".into()),
                role: Some(ParticipantRole::Writer),
            }),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(ok["store_kind"], "shared");
        assert_eq!(ok["non_transferable_authority"], true);
    }

    #[test]
    fn forwarded_reference_isolation_uniformly_denies_unauthorized_or_wrong_store() {
        let ev = json!({
            "schema": "memoria.inclusion.v1",
            "store": sha256_hex(b"store-s"),
            "node_id": 1
        });
        let unauth_valid = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            evidence: Some(ev.clone()),
            target_store_binding: Some(sha256_hex(b"store-s")),
            target_authorized: false,
            ..Default::default()
        })
        .unwrap_err();
        let unauth_wrong = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            evidence: Some(ev.clone()),
            target_store_binding: Some(sha256_hex(b"store-a")),
            target_authorized: false,
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(unauth_valid, unauth_wrong);
        assert!(unauth_valid.contains("FORWARDED_REFERENCE_DENIED"));

        // Handle/signature/invitation alone never grant authority even when authorized.
        let handle_only = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            forwarded_handle: Some("@alice".into()),
            forwarded_signature: Some("ssh-ed25519 AAAA...".into()),
            forwarded_invitation: Some("invite-123".into()),
            target_store_binding: Some(sha256_hex(b"store-s")),
            target_authorized: true,
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(handle_only, unauth_valid);

        // Wrong store fails closed uniformly.
        let wrong_store = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            evidence: Some(ev.clone()),
            target_store_binding: Some(sha256_hex(b"store-a")),
            target_authorized: true,
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(wrong_store, unauth_valid);

        // Revoked signer fails closed uniformly.
        let revoked = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            evidence: Some(ev.clone()),
            target_store_binding: Some(sha256_hex(b"store-s")),
            target_authorized: true,
            signer_revoked: true,
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(revoked, unauth_valid);

        // Same-store authorized check still explicitly grants zero authority.
        let isolated = verify_forwarded_reference_isolation(&ForwardedReferenceRequest {
            evidence: Some(ev),
            target_store_binding: Some(sha256_hex(b"store-s")),
            target_authorized: true,
            verified_signing_principal: Some("human-a".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(isolated["authority_granted"], false);
        assert_eq!(isolated["non_transferable_authority"], true);
        assert_eq!(isolated["traversal_permitted"], false);
    }
}
