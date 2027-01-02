//! Versioned scoped memory edits, stale-reader conflict detection, near-match review
//! candidates, explicit owner preference authorization, pre-publication safety gates,
//! and exact single-logical-assertion withdrawal (#171).
//!
//! Pure offline Rust contracts (`#![forbid(unsafe_code)]`, zero Decapod dependency,
//! zero network calls) shared across `memoria-core` embedded library consumers,
//! `memoria` CLI (`src/ops.rs`), and native stdio MCP (`src/mcp.rs`).

use crate::{
    bitemporal::{
        is_withdrawn_current, logical_assertion_members, logical_assertion_root, BitemporalRecord,
        GuidanceStatus,
    },
    codec::sha256_hex,
    edges::EdgeKind,
    retrieval::{inspect_untrusted_text, record_applicability_at_snapshot, record_digest},
    share_intake::redact_sensitive_text,
    shared_domain::{read_local_store_binding_context, ParticipantRole},
    store::{
        capture_local, git, revision, words, Attention, Capture, Context, Edge, Input, Snapshot,
    },
    Confidence, DerivationKind, Field, NodeKind, SourceKind, Value as MetaValue, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

/// Versioned optimistic-concurrency pin binding store, revision, target node ID,
/// and canonical record digest (#171).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedRecord {
    #[serde(alias = "expected_store")]
    pub store: String,
    #[serde(alias = "expected_revision", alias = "expected_version")]
    pub revision: String,
    #[serde(alias = "target_id")]
    pub node_id: u32,
    #[serde(alias = "expected_record_sha256")]
    pub record_sha256: String,
}

/// Explicit owner authorization grant required before promoting any fact into an
/// owner-approved preference/profile setting or mutating an owner-approved preference (#171).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerAuthorization {
    /// Must be explicitly `true`; `false` always fails closed.
    pub approved: bool,
    /// Non-empty human owner identity recording the explicit authorization.
    pub owner_id: String,
    /// Optional confirmation reference (e.g. turn/receipt ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
    /// Optional store binding verified fail-closed against the active store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
}

/// Structured deterministic conflict codes returned when a versioned edit or
/// withdrawal encounters a changed, moved, or mismatched target (#171).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictCode {
    TargetIdMismatch,
    StoreMismatch,
    UnrelatedRevision,
    TargetMissing,
    TargetRedacted,
    TargetWithdrawn,
    TargetSuperseded,
    TargetModified,
    RecordDigestMismatch,
    EditScopeChanged,
}

impl ConflictCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetIdMismatch => "target_id_mismatch",
            Self::StoreMismatch => "store_mismatch",
            Self::UnrelatedRevision => "unrelated_revision",
            Self::TargetMissing => "target_missing",
            Self::TargetRedacted => "target_redacted",
            Self::TargetWithdrawn => "target_withdrawn",
            Self::TargetSuperseded => "target_superseded",
            Self::TargetModified => "target_modified",
            Self::RecordDigestMismatch => "record_digest_mismatch",
            Self::EditScopeChanged => "edit_scope_changed",
        }
    }
}

/// Combine an optional nested `expected` block with optional flat top-level
/// `expected_revision` / `expected_version` / `expected_store` / `expected_record_sha256`
/// fields. Fails closed on conflicting duplicates or incomplete flat pins.
#[allow(clippy::too_many_arguments)]
pub fn resolve_expected_record(
    nested: Option<&ExpectedRecord>,
    target_id: Option<u32>,
    expected_revision: Option<&str>,
    expected_version: Option<&str>,
    expected_store: Option<&str>,
    expected_record_sha256: Option<&str>,
    bound_store: Option<&str>,
) -> Result<Option<ExpectedRecord>> {
    let flat_rev = match (expected_revision, expected_version) {
        (Some(a), Some(b)) if a.trim() != b.trim() => {
            return Err(
                "EXPECTED_PIN_CONFLICT: conflicting expected_revision and expected_version values"
                    .into(),
            );
        }
        (Some(a), _) => Some(a.trim()),
        (None, Some(b)) => Some(b.trim()),
        (None, None) => None,
    };
    let flat_store = expected_store.map(str::trim);
    let flat_digest = expected_record_sha256.map(str::trim);

    if let Some(exp) = nested {
        if let Some(r) = flat_rev {
            if r != exp.revision {
                return Err(
                    "EXPECTED_PIN_CONFLICT: expected.revision conflicts with top-level expected_revision/expected_version"
                        .into(),
                );
            }
        }
        if let Some(s) = flat_store {
            if s != exp.store {
                return Err(
                    "EXPECTED_PIN_CONFLICT: expected.store conflicts with top-level expected_store"
                        .into(),
                );
            }
        }
        if let Some(d) = flat_digest {
            if d != exp.record_sha256 {
                return Err(
                    "EXPECTED_PIN_CONFLICT: expected.record_sha256 conflicts with top-level expected_record_sha256"
                        .into(),
                );
            }
        }
        return Ok(Some(exp.clone()));
    }

    if flat_rev.is_none() && flat_digest.is_none() {
        return Ok(None);
    }

    let rev = flat_rev.filter(|s| !s.is_empty()).ok_or_else(|| {
        "EXPECTED_PIN_INCOMPLETE: expected_record_sha256 requires expected_revision or expected_version"
            .to_string()
    })?;
    let digest = flat_digest.filter(|s| !s.is_empty()).ok_or_else(|| {
        "EXPECTED_PIN_INCOMPLETE: expected_revision/expected_version requires expected_record_sha256"
            .to_string()
    })?;
    let node_id = target_id.ok_or_else(|| {
        "EXPECTED_PIN_INCOMPLETE: versioned edit pin requires an explicit target_id or expected.node_id"
            .to_string()
    })?;
    let store = flat_store
        .filter(|s| !s.is_empty())
        .or(bound_store)
        .ok_or_else(|| {
            "EXPECTED_PIN_INCOMPLETE: versioned edit pin requires expected_store or configured store binding"
                .to_string()
        })?
        .to_owned();

    Ok(Some(ExpectedRecord {
        store,
        revision: rev.to_owned(),
        node_id,
        record_sha256: digest.to_owned(),
    }))
}

pub fn store_binding_matches(
    expected_store: &str,
    bound_store_hash: Option<&str>,
    raw_store_id: Option<&str>,
) -> bool {
    let trimmed = expected_store.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(raw) = raw_store_id {
        if raw == trimmed {
            return true;
        }
    }
    let Some(bound) = bound_store_hash else {
        return false;
    };
    trimmed == bound || sha256_hex(trimmed.as_bytes()) == bound
}

fn build_conflict_envelope(
    code: ConflictCode,
    reason: &str,
    expected: &ExpectedRecord,
    current_revision: &str,
    store_matched: bool,
    current_record_sha256: Option<String>,
    applicability: Option<&Value>,
) -> Value {
    let current_applicability = applicability
        .and_then(|a| a.get("current_applicability"))
        .cloned()
        .unwrap_or(Value::Null);
    let superseded_by = applicability
        .and_then(|a| a.get("superseded_by"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    json!({
        "status": "conflict",
        "conflict_code": code.as_str(),
        "reason": reason,
        "target_node_id": expected.node_id,
        "expected_revision": expected.revision,
        "current_revision": current_revision,
        "expected_record_sha256": expected.record_sha256,
        "current_record_sha256": if store_matched { current_record_sha256 } else { None },
        "store_matched": store_matched,
        "current_applicability": current_applicability,
        "superseded_by": superseded_by,
        "history_preserved": true,
        "no_silent_overwrite": true,
        "retry_safe": false
    })
}

fn active_supersession_or_withdrawal_on_logical(
    current: &Snapshot,
    node_id: u32,
) -> (bool, bool) {
    let root = logical_assertion_root(&current.graph, node_id);
    let members: Set<u32> = logical_assertion_members(&current.graph, root)
        .into_iter()
        .collect();
    let mut superseded = false;
    let mut withdrawn = is_withdrawn_current(&current.graph, node_id);
    for (&src_id, ctx) in &current.graph.nodes {
        if is_withdrawn_current(&current.graph, src_id) {
            continue;
        }
        if current
            .records
            .get(&src_id)
            .is_some_and(|r| r.payload == "[REDACTED]")
        {
            continue;
        }
        for edge in &ctx.edges {
            if members.contains(&edge.target) {
                let kind = EdgeKind::classify(&edge.kind);
                if kind.is_supersession() {
                    superseded = true;
                } else if kind == EdgeKind::Withdraws {
                    withdrawn = true;
                }
            }
        }
    }
    (superseded, withdrawn)
}

/// Verify expected store, revision ancestry, target ID, lifecycle state, and canonical
/// record digest before an edit or withdrawal (#171).
///
/// - Returns `Ok(current_digest)` when the target is unchanged and safe to rebase over
///   any unrelated intervening additions between `expected.revision` and `base`.
/// - Returns `Err(structured_conflict_json)` on any store, revision, target, lifecycle,
///   or digest mismatch — NEVER allowing silent overwrite of a newer value.
pub fn evaluate_expected_target(
    base: &str,
    current: &Snapshot,
    expected: &ExpectedRecord,
    actual_target_id: Option<u32>,
    bound_store_hash: Option<&str>,
    raw_store_id: Option<&str>,
) -> std::result::Result<String, Value> {
    let store_ok = store_binding_matches(&expected.store, bound_store_hash, raw_store_id);
    if !store_ok {
        return Err(build_conflict_envelope(
            ConflictCode::StoreMismatch,
            "store_or_target_changed",
            expected,
            base,
            false,
            None,
            None,
        ));
    }

    // Target ID check: allow exact match or chunk-to-root canonical equivalence when
    // actual_target_id is the logical root of expected.node_id.
    let target_ok = match actual_target_id {
        Some(actual) if actual == expected.node_id => true,
        Some(actual)
            if current.graph.nodes.contains_key(&expected.node_id)
                && logical_assertion_root(&current.graph, expected.node_id) == actual =>
        {
            true
        }
        _ => false,
    };
    if !target_ok {
        return Err(build_conflict_envelope(
            ConflictCode::TargetIdMismatch,
            "store_or_target_changed",
            expected,
            base,
            true,
            None,
            None,
        ));
    }

    // Revision ancestry check: expected.revision must be a full hex commit ancestor of `base`.
    if expected.revision.len() != base.len()
        || !expected.revision.bytes().all(|b| b.is_ascii_hexdigit())
        || git(&["merge-base", "--is-ancestor", &expected.revision, base], &[]).is_err()
    {
        return Err(build_conflict_envelope(
            ConflictCode::UnrelatedRevision,
            "store_or_target_changed",
            expected,
            base,
            true,
            None,
            None,
        ));
    }

    let Some(record) = current.records.get(&expected.node_id) else {
        return Err(build_conflict_envelope(
            ConflictCode::TargetMissing,
            "store_or_target_changed",
            expected,
            base,
            true,
            None,
            None,
        ));
    };

    let applicability = record_applicability_at_snapshot(current, expected.node_id);
    if record.payload == "[REDACTED]" {
        return Err(build_conflict_envelope(
            ConflictCode::TargetRedacted,
            "store_or_target_changed",
            expected,
            base,
            true,
            None,
            Some(&applicability),
        ));
    }

    let Ok(current_digest) = record_digest(current, expected.node_id) else {
        return Err(build_conflict_envelope(
            ConflictCode::TargetMissing,
            "store_or_target_changed",
            expected,
            base,
            true,
            None,
            Some(&applicability),
        ));
    };

    let (is_superseded, is_withdrawn) =
        active_supersession_or_withdrawal_on_logical(current, expected.node_id);
    if is_withdrawn {
        return Err(build_conflict_envelope(
            ConflictCode::TargetWithdrawn,
            "store_or_target_changed",
            expected,
            base,
            true,
            Some(current_digest),
            Some(&applicability),
        ));
    }
    if is_superseded {
        return Err(build_conflict_envelope(
            ConflictCode::TargetSuperseded,
            "store_or_target_changed",
            expected,
            base,
            true,
            Some(current_digest),
            Some(&applicability),
        ));
    }

    if expected.revision != base {
        let old_digest = Snapshot::load(&expected.revision)
            .and_then(|old_snap| record_digest(&old_snap, expected.node_id))
            .ok();
        if old_digest.as_deref() != Some(current_digest.as_str()) {
            return Err(build_conflict_envelope(
                ConflictCode::TargetModified,
                "store_or_target_changed",
                expected,
                base,
                true,
                Some(current_digest),
                Some(&applicability),
            ));
        }
    }

    if current_digest != expected.record_sha256 {
        return Err(build_conflict_envelope(
            ConflictCode::RecordDigestMismatch,
            "store_or_target_changed",
            expected,
            base,
            true,
            Some(current_digest),
            Some(&applicability),
        ));
    }

    Ok(current_digest)
}

/// Returns `true` if `target_id` (or its logical root) was modified, superseded,
/// withdrawn, or redacted between `base` and `tip`. Used during concurrent remote sync
/// so pinned edits rebase safely over unrelated additions and fail closed on changed targets.
pub fn target_changed_between(base: &str, tip: &str, target_id: u32) -> bool {
    let Ok(base_snap) = Snapshot::load(base) else {
        return true;
    };
    let Ok(tip_snap) = Snapshot::load(tip) else {
        return true;
    };
    let root = logical_assertion_root(&tip_snap.graph, target_id);
    let Some(tip_rec) = tip_snap.records.get(&root) else {
        return true;
    };
    if tip_rec.payload == "[REDACTED]" {
        return true;
    }
    let (superseded, withdrawn) = active_supersession_or_withdrawal_on_logical(&tip_snap, root);
    if superseded || withdrawn {
        return true;
    }
    let base_digest = record_digest(&base_snap, root).ok();
    let tip_digest = record_digest(&tip_snap, root).ok();
    base_digest.is_none() || base_digest != tip_digest
}

/// Labels indicating a directed Inter-Bot Communications (IBC) message or addressed suggestion (#169).
pub fn is_directed_ibc_message_labels(labels: &Set<String>) -> bool {
    labels.iter().any(|l| {
        let low = l.trim().to_ascii_lowercase();
        low.starts_with("to:") || low.starts_with("ibc:") || low == "ibc-message"
    })
}

/// Labels indicating a preference or profile setting.
pub fn is_preference_or_profile_label(label: &str) -> bool {
    let low = label.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "preference"
            | "owner-approved"
            | "owner-preference"
            | "user-preference"
            | "profile"
            | "profile-setting"
    ) || low.starts_with("profile:")
}

/// Labels explicitly asserting owner-approved preference or profile authority.
pub fn is_explicit_owner_profile_label(label: &str) -> bool {
    let low = label.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "owner-approved" | "owner-preference" | "user-preference" | "profile" | "profile-setting"
    ) || low.starts_with("profile:")
}

pub fn is_preference_or_profile_claim(
    labels: &Set<String>,
    node_kind: Option<MetaValue>,
) -> bool {
    node_kind == Some(MetaValue::NodeKind(NodeKind::Preference))
        || labels.iter().any(|l| is_preference_or_profile_label(l))
}

pub fn is_owner_approved_or_profile_claim(
    labels: &Set<String>,
    confidence: Option<MetaValue>,
    node_kind: Option<MetaValue>,
) -> bool {
    labels.iter().any(|l| is_explicit_owner_profile_label(l))
        || (is_preference_or_profile_claim(labels, node_kind)
            && confidence == Some(MetaValue::Confidence(Confidence::Verified)))
}

fn token_suggests_imported_message(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    [
        "imported",
        "import:",
        "email-import",
        "chat-import",
        "external:",
        "external-store:",
        "forwarded",
        "webhook",
        "slack",
        "inbox",
    ]
    .iter()
    .any(|marker| low.contains(marker))
}

fn token_suggests_agent_or_imported(raw: &str) -> bool {
    if token_suggests_imported_message(raw) {
        return true;
    }
    let low = raw.trim().to_ascii_lowercase();
    [
        "agent",
        "assistant",
        "bot",
        "llm",
        "model",
        "suggestion",
        "proposal",
        "mcp",
        "inferred",
        "auto-",
    ]
    .iter()
    .any(|marker| low.contains(marker))
}

pub fn is_imported_origin(source: &str, provenance: &str, labels: &Set<String>) -> bool {
    token_suggests_imported_message(source)
        || token_suggests_imported_message(provenance)
        || labels.iter().any(|l| token_suggests_imported_message(l))
}

pub fn is_agent_or_imported_origin(
    source: &str,
    provenance: &str,
    labels: &Set<String>,
    source_kind: Option<MetaValue>,
    derivation_kind: Option<MetaValue>,
) -> bool {
    if token_suggests_agent_or_imported(source)
        || token_suggests_agent_or_imported(provenance)
        || labels.iter().any(|l| token_suggests_agent_or_imported(l))
    {
        return true;
    }
    if let Some(MetaValue::SourceKind(sk)) = source_kind {
        if !matches!(sk, SourceKind::Personal | SourceKind::Conversation) {
            return true;
        }
    }
    if let Some(MetaValue::DerivationKind(dk)) = derivation_kind {
        if dk != DerivationKind::Original {
            return true;
        }
    }
    false
}

pub struct PreferencePromotionCheck<'a> {
    pub new_labels: &'a Set<String>,
    pub new_node_kind: Option<MetaValue>,
    pub new_confidence: Option<MetaValue>,
    pub new_source_kind: Option<MetaValue>,
    pub new_derivation_kind: Option<MetaValue>,
    pub source: &'a str,
    pub provenance: &'a str,
    pub old_labels: Option<&'a Set<String>>,
    pub old_node_kind: Option<MetaValue>,
    pub old_confidence: Option<MetaValue>,
    pub owner_authorized: bool,
    pub owner_authorization: Option<&'a OwnerAuthorization>,
    pub via_mcp: bool,
    pub bound_store_hash: Option<&'a str>,
    pub raw_store_id: Option<&'a str>,
}

fn validate_explicit_owner_grant(
    owner_authorized: bool,
    owner_authorization: Option<&OwnerAuthorization>,
    via_mcp: bool,
    imported_origin: bool,
    bound_store_hash: Option<&str>,
    raw_store_id: Option<&str>,
) -> Result<Value> {
    // Local checkout role boundary: read_only or non-owner writer cannot grant owner approval.
    let binding_ctx = read_local_store_binding_context(bound_store_hash.map(str::to_owned));
    if matches!(
        binding_ctx.configured_role,
        Some(ParticipantRole::ReadOnly | ParticipantRole::Writer)
    ) {
        return Err(
            "PREFERENCE_PROMOTION_UNAUTHORIZED: local participant role lacks store-owner authority for preference/profile promotion"
                .into(),
        );
    }

    // An imported message can never self-authorize via a bare boolean flag; it requires an
    // explicit structured owner_authorization grant with a non-agent, non-imported owner_id.
    if let Some(grant) = owner_authorization {
        if !grant.approved {
            return Err(
                "PREFERENCE_PROMOTION_UNAUTHORIZED: owner_authorization.approved must be true"
                    .into(),
            );
        }
        let owner_id = grant.owner_id.trim();
        if owner_id.is_empty()
            || owner_id.chars().any(char::is_control)
            || token_suggests_agent_or_imported(owner_id)
        {
            return Err(
                "PREFERENCE_PROMOTION_UNAUTHORIZED: owner_authorization.owner_id must identify an explicit human owner (not an agent or imported source)"
                    .into(),
            );
        }
        if let Some(ref grant_store) = grant.store_id {
            if !store_binding_matches(grant_store, bound_store_hash, raw_store_id) {
                return Err(
                    "PREFERENCE_PROMOTION_UNAUTHORIZED: owner_authorization.store_id does not match bound store"
                        .into(),
                );
            }
        }
        return Ok(json!({
            "authorized": true,
            "authorization_kind": "explicit_owner_grant",
            "owner_id": owner_id,
            "approval_ref": grant.approval_ref,
        }));
    }

    if owner_authorized {
        if imported_origin {
            return Err(
                "PREFERENCE_PROMOTION_UNAUTHORIZED: imported messages require an explicit structured owner_authorization grant to promote a preference or profile setting"
                    .into(),
            );
        }
        if via_mcp {
            return Err(
                "PREFERENCE_PROMOTION_UNAUTHORIZED: MCP agent tool calls require an explicit structured owner_authorization grant (approved=true, owner_id) for preference/profile promotion"
                    .into(),
            );
        }
        return Ok(json!({
            "authorized": true,
            "authorization_kind": "explicit_owner_flag",
            "owner_id": Value::Null,
            "approval_ref": Value::Null,
        }));
    }

    Err(
        "PREFERENCE_PROMOTION_UNAUTHORIZED: explicit owner authorization is required to promote a fact or create/modify an owner-approved preference or profile setting"
            .into(),
    )
}

/// Enforce the explicit owner authorization boundary for preference/profile writes
/// and promotions (#171). Returns a structured audit summary when permitted, or
/// `Err("PREFERENCE_PROMOTION_UNAUTHORIZED: ...")` when denied.
pub fn evaluate_preference_promotion(check: &PreferencePromotionCheck<'_>) -> Result<Value> {
    let new_is_pref = is_preference_or_profile_claim(check.new_labels, check.new_node_kind);
    let new_is_owner_profile = is_owner_approved_or_profile_claim(
        check.new_labels,
        check.new_confidence,
        check.new_node_kind,
    );
    let old_is_pref = check
        .old_labels
        .is_some_and(|l| is_preference_or_profile_claim(l, check.old_node_kind));
    let old_is_owner_profile = check
        .old_labels
        .is_some_and(|l| is_owner_approved_or_profile_claim(l, check.old_confidence, check.old_node_kind));

    // Directed IBC messages / addressed suggestions (`to:*`, `ibc:*`) NEVER create or mutate
    // owner preferences or profile settings — even if the asserted source looks human (#169, #171).
    if is_directed_ibc_message_labels(check.new_labels)
        && (new_is_pref || new_is_owner_profile || old_is_pref || old_is_owner_profile)
    {
        return Err(
            "PREFERENCE_PROMOTION_UNAUTHORIZED: directed IBC messages and addressed suggestions cannot create or mutate owner preferences or profile settings"
                .into(),
        );
    }

    let imported = is_imported_origin(check.source, check.provenance, check.new_labels);
    let agent_or_imported = is_agent_or_imported_origin(
        check.source,
        check.provenance,
        check.new_labels,
        check.new_source_kind,
        check.new_derivation_kind,
    );

    // 1. Promoting an existing non-preference fact to preference/profile, or promoting
    //    an unapproved preference to owner-approved/profile, or mutating an owner-approved profile.
    let is_promotion = check.old_labels.is_some()
        && ((!old_is_pref && new_is_pref)
            || (!old_is_owner_profile && new_is_owner_profile)
            || old_is_owner_profile);

    // 2. Setting explicit owner-approved / profile:* labels or verified preference.
    // 3. Any preference/profile write originating from an agent suggestion, imported message,
    //    non-Personal/non-Original provenance, or MCP tool call.
    let requires_owner_auth = is_promotion
        || new_is_owner_profile
        || (new_is_pref && (agent_or_imported || check.via_mcp));

    if !requires_owner_auth {
        return Ok(json!({
            "preference_or_profile": new_is_pref,
            "owner_authorization_required": false,
            "authorized": true,
        }));
    }

    validate_explicit_owner_grant(
        check.owner_authorized,
        check.owner_authorization,
        check.via_mcp,
        imported,
        check.bound_store_hash,
        check.raw_store_id,
    )
}

/// Enforce explicit owner authorization before withdrawing a preference or profile record.
pub fn evaluate_preference_withdrawal(
    target_labels: &Set<String>,
    target_node_kind: Option<MetaValue>,
    target_confidence: Option<MetaValue>,
    source: &str,
    owner_authorized: bool,
    owner_authorization: Option<&OwnerAuthorization>,
    via_mcp: bool,
    bound_store_hash: Option<&str>,
    raw_store_id: Option<&str>,
) -> Result<Value> {
    let target_is_owner_profile =
        is_owner_approved_or_profile_claim(target_labels, target_confidence, target_node_kind);
    let target_is_pref = is_preference_or_profile_claim(target_labels, target_node_kind);
    let imported = token_suggests_imported_message(source);
    let agent_or_imported = token_suggests_agent_or_imported(source);

    if target_is_owner_profile || (target_is_pref && (agent_or_imported || via_mcp)) {
        validate_explicit_owner_grant(
            owner_authorized,
            owner_authorization,
            via_mcp,
            imported,
            bound_store_hash,
            raw_store_id,
        )
    } else {
        Ok(json!({
            "preference_or_profile": target_is_pref,
            "owner_authorization_required": false,
            "authorized": true,
        }))
    }
}

/// Detect sensitive credentials, secret tokens, embedded URL userinfo (`://user:pass@`),
/// or sensitive URL query parameters (`?token=...`, `&api_key=...`, etc.) without echoing them.
pub fn contains_sensitive_input(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if redact_sensitive_text(raw).1 {
        return true;
    }
    // Check URL embedded credentials (`http(s)://user:pass@host`) and sensitive query parameters.
    let lower = raw.to_ascii_lowercase();
    for scheme in ["https://", "http://", "ftp://", "ssh://"] {
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(scheme) {
            let start = offset + rel + scheme.len();
            let rest = &lower[start..];
            let authority_end = rest
                .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '\t' | '\n' | '\r'))
                .unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if authority.contains('@') && authority.split('@').next().is_some_and(|u| u.contains(':'))
            {
                return true;
            }
            offset = start;
        }
    }
    for param in [
        "?token=",
        "&token=",
        "?api_key=",
        "&api_key=",
        "?apikey=",
        "&apikey=",
        "?secret=",
        "&secret=",
        "?password=",
        "&password=",
        "?access_token=",
        "&access_token=",
        "?refresh_token=",
        "&refresh_token=",
        "?client_secret=",
        "&client_secret=",
        "?auth_token=",
        "&auth_token=",
    ] {
        if let Some(pos) = lower.find(param) {
            let after = &lower[pos + param.len()..];
            if !after.is_empty() && !after.starts_with('&') && !after.starts_with('#') {
                return true;
            }
        }
    }
    false
}

/// Pre-publication sensitive-input and untrusted-instruction gate (#171).
/// Never echoes offending secrets or malicious instruction text into errors or logs.
pub fn validate_safe_authored_inputs(
    values: &[&str],
    source: Option<&str>,
    provenance: Option<&str>,
) -> Result<()> {
    validate_safe_authored_inputs_with_mode(values, source, provenance, true)
}

/// Pre-publication safety gate where sensitive credentials/secrets are ALWAYS rejected
/// unconditionally with zero echo, while untrusted-instruction rejection is controlled
/// by `enforce_untrusted_instructions` (always true for scoped/shared/preference/MCP/revise/withdraw
/// writes, preserving legacy unscoped local feed capture fixtures).
pub fn validate_safe_authored_inputs_with_mode(
    values: &[&str],
    source: Option<&str>,
    provenance: Option<&str>,
    enforce_untrusted_instructions: bool,
) -> Result<()> {
    for &val in values {
        if contains_sensitive_input(val) {
            return Err(
                "SENSITIVE_INPUT_REJECTED: sensitive credential or secret pattern detected before durable publication; write aborted and offending input redacted from logs and errors"
                    .into(),
            );
        }
    }
    if let Some(s) = source {
        if contains_sensitive_input(s) {
            return Err(
                "SENSITIVE_INPUT_REJECTED: sensitive credential or secret pattern detected in source metadata before durable publication; write aborted and redacted"
                    .into(),
            );
        }
    }
    if let Some(p) = provenance {
        if contains_sensitive_input(p) {
            return Err(
                "SENSITIVE_INPUT_REJECTED: sensitive credential or secret pattern detected in provenance metadata before durable publication; write aborted and redacted"
                    .into(),
            );
        }
    }

    if !enforce_untrusted_instructions {
        return Ok(());
    }

    let mut categories: Set<String> = Set::new();
    for &val in values {
        let env = inspect_untrusted_text(val, None, None, None);
        if env["quarantined"] == true {
            if let Some(arr) = env["findings"].as_array() {
                for f in arr {
                    if let Some(cat) = f["category"].as_str() {
                        categories.insert(cat.to_owned());
                    }
                }
            }
        }
    }
    let meta_env = inspect_untrusted_text("", None, source, provenance);
    if meta_env["quarantined"] == true {
        if let Some(arr) = meta_env["findings"].as_array() {
            for f in arr {
                if let Some(cat) = f["category"].as_str() {
                    categories.insert(cat.to_owned());
                }
            }
        }
    }
    if !categories.is_empty() {
        let cats: Vec<String> = categories.into_iter().collect();
        return Err(format!(
            "UNTRUSTED_INSTRUCTION_REJECTED: untrusted instruction or injection pattern detected before durable publication (categories: {}); write aborted and offending input redacted from logs and errors",
            cats.join(",")
        ));
    }
    Ok(())
}

fn scope_labels(labels: &Set<String>) -> Set<&str> {
    labels
        .iter()
        .map(String::as_str)
        .filter(|l| {
            ["project:", "role:", "to:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .collect()
}

/// Surface active near-match review candidates within the exact same scope and
/// sensitivity bound (`auto_update_permitted: false`, zero mutation, zero cross-scope leakage).
#[allow(clippy::too_many_arguments)]
pub fn find_near_match_candidates(
    snap: &Snapshot,
    commit: &str,
    store_binding: Option<&str>,
    candidate_text: &str,
    candidate_labels: &Set<String>,
    max_sensitivity: Option<u8>,
    exclude_root_id: Option<u32>,
    limit: usize,
) -> Vec<Value> {
    let query_tokens = words(candidate_text);
    if query_tokens.len() < 2 || limit == 0 {
        return Vec::new();
    }
    let want_scope = scope_labels(candidate_labels);
    let mut scored: Vec<(f64, u32, Value)> = Vec::new();

    for (&id, rec) in &snap.records {
        if Some(id) == exclude_root_id {
            continue;
        }
        // Only consider logical assertion roots (skip child chunks).
        if logical_assertion_root(&snap.graph, id) != id {
            continue;
        }
        if rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, id) {
            continue;
        }
        // Skip superseded roots.
        let (is_superseded, is_withdrawn) = active_supersession_or_withdrawal_on_logical(snap, id);
        if is_superseded || is_withdrawn {
            continue;
        }
        // Respect sensitivity bound (fail closed when sensitivity bound is active).
        if let Some(max_s) = max_sensitivity {
            let rec_sens = rec.metadata.get(Field::Sensitivity).map(|v| v.code());
            if !rec_sens.is_some_and(|s| s <= max_s) {
                continue;
            }
        }
        let Some(ctx) = snap.graph.nodes.get(&id) else {
            continue;
        };
        let existing_labels: Set<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid))
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect();
        if scope_labels(&existing_labels) != want_scope {
            continue;
        }
        let rec_tokens = words(&rec.payload);
        if rec_tokens.is_empty() {
            continue;
        }
        let inter = query_tokens.intersection(&rec_tokens).count();
        let union = query_tokens.union(&rec_tokens).count();
        if union == 0 || inter * 2 < union {
            continue;
        }
        let jaccard = (inter as f64) / (union as f64);
        let Ok(digest) = record_digest(snap, id) else {
            continue;
        };
        let labels_vec: Vec<String> = existing_labels.into_iter().collect();
        let expected_pin = store_binding.map(|s| {
            json!({
                "store": s,
                "revision": commit,
                "node_id": id,
                "record_sha256": digest,
            })
        });
        scored.push((
            jaccard,
            id,
            json!({
                "node_id": id,
                "revision": commit,
                "store": store_binding,
                "record_sha256": digest,
                "jaccard": (jaccard * 10_000.0).round() / 10_000.0,
                "labels": labels_vec,
                "match_kind": "near_match_review_candidate",
                "auto_update_permitted": false,
                "expected_pin": expected_pin,
            }),
        ));
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().take(limit).map(|(_, _, v)| v).collect()
}

/// Request for pure offline single-logical-assertion withdrawal in `memoria-core` (#171).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalWithdrawRequest {
    pub base: String,
    pub branch: String,
    pub target_id: u32,
    pub reason: String,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub expected: Option<ExpectedRecord>,
    #[serde(default)]
    pub owner_authorized: bool,
    #[serde(default)]
    pub owner_authorization: Option<OwnerAuthorization>,
    #[serde(default)]
    pub via_mcp: bool,
    #[serde(default)]
    pub time_unix: Option<u64>,
}

/// Pure offline single-logical-assertion withdrawal (#171).
///
/// - Targets **exactly one logical assertion** (`root_id` + all its `derived_from` chunks).
/// - Preserves every unrelated assertion in the store untouched.
/// - Preserves original datagram bytes and Git history (cleanly distinguishing withdrawal
///   from both revision/supersession and hard redaction / historical erasure).
/// - Enforces versioned `expected` verification, owner preference authorization, and
///   pre-publication sensitive-input / untrusted-instruction gates.
pub fn withdraw_logical_assertion_local(
    req: &LocalWithdrawRequest,
    bound_store_hash: Option<&str>,
    raw_store_id: Option<&str>,
) -> Result<Value> {
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err("withdrawal requires a non-empty reason".into());
    }
    let actor = req
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("owner-withdrawal");

    let mut check_vals = vec![reason, actor];
    if let Some(ev) = req.evidence_ref.as_deref() {
        check_vals.push(ev);
    }
    if let Some(grant) = req.owner_authorization.as_ref() {
        check_vals.push(grant.owner_id.as_str());
        if let Some(aref) = grant.approval_ref.as_deref() {
            check_vals.push(aref);
        }
    }
    validate_safe_authored_inputs(&check_vals, Some(actor), req.evidence_ref.as_deref())?;

    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    if !snap.records.contains_key(&req.target_id) {
        return Err(format!("unknown target node {}", req.target_id));
    }

    let root_id = logical_assertion_root(&snap.graph, req.target_id);
    let members = logical_assertion_members(&snap.graph, root_id);
    let root_rec = snap
        .records
        .get(&root_id)
        .ok_or_else(|| format!("missing logical root {root_id}"))?;
    let root_ctx = snap
        .graph
        .nodes
        .get(&root_id)
        .ok_or_else(|| format!("missing logical root context {root_id}"))?;

    // Check expected record pin before any mutation.
    if let Some(expected) = req.expected.as_ref() {
        if let Err(conflict) = evaluate_expected_target(
            &base_commit,
            &snap,
            expected,
            Some(root_id),
            bound_store_hash,
            raw_store_id,
        ) {
            return Ok(conflict);
        }
    }

    if root_rec.payload == "[REDACTED]" {
        return Ok(json!({
            "status": "conflict",
            "conflict_code": ConflictCode::TargetRedacted.as_str(),
            "reason": "store_or_target_changed",
            "target_node_id": root_id,
            "current_revision": base_commit,
            "current_applicability": "redacted",
            "history_preserved": true,
            "no_silent_overwrite": true,
            "retry_safe": false
        }));
    }

    let root_labels: Set<String> = root_ctx
        .labels
        .iter()
        .filter_map(|lid| snap.graph.labels.get(lid))
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();

    let auth_summary = evaluate_preference_withdrawal(
        &root_labels,
        root_rec.metadata.get(Field::NodeKind),
        root_rec.metadata.get(Field::Confidence),
        actor,
        req.owner_authorized,
        req.owner_authorization.as_ref(),
        req.via_mcp,
        bound_store_hash,
        raw_store_id,
    )?;

    if is_withdrawn_current(&snap.graph, root_id) {
        return Ok(json!({
            "status": "ok",
            "already_withdrawn": true,
            "lifecycle_operation": "withdrawal",
            "logical_root_id": root_id,
            "withdrawn_node_ids": members,
            "withdrawn_chunk_count": members.len().saturating_sub(1),
            "withdrawal_notice_id": Value::Null,
            "unrelated_assertions_preserved": true,
            "owner_authorization": auth_summary,
            "base": base_commit,
            "commit": base_commit,
            "distinction": {
                "is_withdrawal": true,
                "is_revision_or_supersession": false,
                "is_hard_redaction": false,
                "is_historical_erasure": false,
                "original_bytes_preserved": true,
                "history_retained_in_git": true,
                "suppressed_from_current_recall_and_derived_views": true,
                "historical_as_of_accessible_when_authorized": true
            }
        }));
    }

    let ts = req.time_unix.unwrap_or(0);
    let ts_i64 = i64::try_from(ts).unwrap_or(i64::MAX);

    let notice_id = snap
        .graph
        .nodes
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let next_source_id = snap
        .graph
        .sources
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let next_time_id = snap
        .graph
        .times
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    let next_label_id = snap
        .graph
        .labels
        .keys()
        .next_back()
        .copied()
        .unwrap_or(0)
        .saturating_add(1);

    let mut new_sources = Map::new();
    let source_id = snap
        .graph
        .sources
        .iter()
        .find(|(_, v)| v.as_str() == actor)
        .map(|(&id, _)| id)
        .unwrap_or_else(|| {
            new_sources.insert(next_source_id, actor.to_owned());
            next_source_id
        });

    let time_str = ts.to_string();
    let mut new_times = Map::new();
    let time_id = snap
        .graph
        .times
        .iter()
        .find(|(_, v)| v.as_str() == time_str)
        .map(|(&id, _)| id)
        .unwrap_or_else(|| {
            new_times.insert(next_time_id, time_str);
            next_time_id
        });

    let mut new_labels = Map::new();
    let label_by_low: Map<String, u32> = snap
        .graph
        .labels
        .iter()
        .map(|(&id, name)| (name.trim().to_ascii_lowercase(), id))
        .collect();
    let mut notice_labels = Set::new();
    let withdrawal_lid = if let Some(&existing) = label_by_low.get("withdrawal") {
        existing
    } else {
        new_labels.insert(next_label_id, "withdrawal".into());
        next_label_id
    };
    notice_labels.insert(withdrawal_lid);
    // Preserve scope labels (`project:*`, `role:*`, `to:*`) on the withdrawal notice so
    // scoped views (`continuity`, `views`) observe the withdrawal within the exact same scope.
    for &lid in &root_ctx.labels {
        if let Some(name) = snap.graph.labels.get(&lid) {
            let low = name.trim().to_ascii_lowercase();
            if ["project:", "role:", "to:"]
                .iter()
                .any(|p| low.starts_with(p))
            {
                notice_labels.insert(lid);
            }
        }
    }

    let mut bitemporal = Map::new();
    let mut attention = Map::new();
    for &mid in &members {
        let mut bt = snap
            .graph
            .bitemporal
            .get(&mid)
            .cloned()
            .unwrap_or_else(BitemporalRecord::default);
        bt.status = GuidanceStatus::Withdrawn {
            withdrawn_at: Some(ts_i64),
            reason: Some(reason.to_owned()),
            withdrawn_by: Some(actor.to_owned()),
        };
        bitemporal.insert(mid, bt);
        attention.insert(mid, Attention::Dismissed);
    }
    // Bind the withdrawal notice's own `known_at` to `ts_i64` so retrospective bitemporal
    // queries before withdrawal cannot leak future withdrawal notices (#317).
    bitemporal.insert(
        notice_id,
        BitemporalRecord {
            temporal: crate::bitemporal::TemporalEnvelope {
                known_at: Some(crate::bitemporal::TemporalPoint::exact(ts_i64)),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    // Inherit target root's sensitivity ceiling (defaulting to Internal=1) so withdrawal
    // notices never downgrade restricted visibility ceilings.
    let notice_sensitivity = root_rec
        .metadata
        .get(Field::Sensitivity)
        .map(|v| v.code())
        .unwrap_or(1);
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
            "sensitivity": notice_sensitivity,
            "node_kind": 0,
            "source_kind": 0,
            "knowledge_kind": 0,
            "temporal_kind": 2,
            "derivation_kind": 0,
            "maintenance_state": 0
        }
    });

    let mut notice_payload = format!("Withdrawn assertion {root_id}: {reason}");
    if notice_payload.len() > 235 {
        let mut cut = 235;
        while cut > 0 && !notice_payload.is_char_boundary(cut) {
            cut -= 1;
        }
        notice_payload.truncate(cut);
    }
    let source_rev = req
        .expected
        .as_ref()
        .map(|e| e.revision.clone())
        .unwrap_or_else(|| base_commit.clone());

    let cap = Capture {
        version: VERSION,
        base: base_commit.clone(),
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention,
        attachments: Map::new(),
        bitemporal,
        auxiliary: Map::new(),
        nodes: vec![Input {
            id: notice_id,
            payload: notice_payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(notice_class),
            context: Context {
                provenance: actor.to_owned(),
                labels: notice_labels,
                edges: vec![Edge {
                    kind: "withdraws".into(),
                    target: root_id,
                    reason: Some(reason.to_owned()),
                    asserted_by: Some(actor.to_owned()),
                    evidence_ref: req.evidence_ref.clone(),
                    source_revision: Some(source_rev),
                }],
            },
            replaces: false,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    };

    let cap_out = capture_local(cap)?;
    let commit = cap_out["commit"]
        .as_str()
        .unwrap_or(&base_commit)
        .to_owned();

    Ok(json!({
        "status": "ok",
        "already_withdrawn": false,
        "lifecycle_operation": "withdrawal",
        "logical_root_id": root_id,
        "withdrawn_node_ids": members,
        "withdrawn_chunk_count": members.len().saturating_sub(1),
        "withdrawal_notice_id": notice_id,
        "unrelated_assertions_preserved": true,
        "owner_authorization": auth_summary,
        "base": base_commit,
        "commit": commit,
        "branch": req.branch,
        "capture": cap_out,
        "distinction": {
            "is_withdrawal": true,
            "is_revision_or_supersession": false,
            "is_hard_redaction": false,
            "is_historical_erasure": false,
            "original_bytes_preserved": true,
            "history_retained_in_git": true,
            "suppressed_from_current_recall_and_derived_views": true,
            "historical_as_of_accessible_when_authorized": true
        }
    }))
}

/// Machine-readable report of client paths that enforce vs cannot enforce the `#171`
/// write-time scoped edit, owner-preference, and pre-publication safety policy.
pub fn edit_policy_enforcement_report() -> Value {
    json!({
        "schema_version": "memoria.edit_policy_enforcement.v1",
        "enforced_client_paths": [
            {
                "path": "memoria_cli_ops",
                "commands": ["remember", "revise", "withdraw"],
                "enforces_expected_version_and_store": true,
                "enforces_near_match_review_only": true,
                "enforces_owner_preference_authorization": true,
                "enforces_single_assertion_withdrawal": true,
                "enforces_pre_publication_secret_and_injection_checks": true,
                "notes": "Synthetic secrets are rejected unconditionally across all remember/revise/withdraw paths; untrusted instructions are rejected pre-publication on all revise, withdraw, MCP, scoped (project:/to:/role:/preference/profile), versioned, shared/public, linked, preview/approval, and imported/agent-sourced writes, while legacy unscoped personal-local feed remember remains read/follow-quarantined for backward compatibility."
            },
            {
                "path": "memoria_mcp_stdio",
                "tools": ["memoria_remember", "memoria_revise", "memoria_withdraw"],
                "enforces_expected_version_and_store": true,
                "enforces_near_match_review_only": true,
                "enforces_owner_preference_authorization": true,
                "enforces_single_assertion_withdrawal": true,
                "enforces_pre_publication_secret_and_injection_checks": true,
                "notes": "Requires --allow-writes; MCP preference/profile writes always require a structured owner_authorization grant; server-configured store path cannot be overridden by tool arguments."
            },
            {
                "path": "memoria_core_scoped_edits",
                "surfaces": ["scoped_edits::*", "MemoriaEngine::withdraw_logical_assertion"],
                "enforces_expected_version_and_store": true,
                "enforces_near_match_review_only": true,
                "enforces_owner_preference_authorization": true,
                "enforces_single_assertion_withdrawal": true,
                "enforces_pre_publication_secret_and_injection_checks": true
            }
        ],
        "unenforced_client_paths": [
            {
                "path": "low_level_capture_cli",
                "commands": ["capture"],
                "cannot_enforce": [
                    "expected_version_conflict_check",
                    "near_match_review_candidate_surfacing",
                    "interactive_owner_preference_promotion_authorization",
                    "pre_publication_secret_and_injection_rejection"
                ],
                "residual_mitigations": [
                    "14-field mandatory classification admission",
                    "verify-staged / verify-admission / verify-data",
                    "read-time untrusted-instruction quarantine and owner_approval=unverified labeling in continuity"
                ]
            },
            {
                "path": "direct_git_push",
                "commands": ["git commit", "git push"],
                "cannot_enforce": [
                    "expected_version_conflict_check",
                    "near_match_review_candidate_surfacing",
                    "owner_preference_promotion_authorization",
                    "pre_publication_secret_and_injection_rejection"
                ],
                "residual_mitigations": [
                    "pre-commit / CI verify-staged and verify-data gates",
                    "read-time inspect_untrusted_text quarantine",
                    "verify-provenance independent signature and membership checks"
                ]
            },
            {
                "path": "unmediated_chat_clients",
                "clients": ["claude_desktop", "chatgpt", "export_json"],
                "cannot_enforce": [
                    "client_side_expected_version_check",
                    "client_side_owner_preference_gate",
                    "client_side_pre_publication_secret_rejection"
                ],
                "residual_mitigations": [
                    "imported messages are denied silent preference/profile promotion when mediated through memoria remember/revise/follow-import",
                    "follow-import strips preference/owner-approved/profile labels automatically"
                ]
            }
        ]
    })
}
