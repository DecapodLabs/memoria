//! Declarative, inert intake profiles and structured capture validation (#225).
//!
//! Provides versioned, portable, strictly inert first-party intake profiles
//! (`source`, `observation`, `question`, `hypothesis`, `reference`, `decision`,
//! `meeting`, `commitment`, and `neutral`) without duplicating storage,
//! weakening the 256-byte v2 datagram layout, or fabricating unknown 14D
//! classification values.
#![forbid(unsafe_code)]

use crate::{
    archive::memoria_derived_dir,
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    provenance::{sanitize_source_url, UrlCredentialPolicy, MAX_WIRE_PAYLOAD_BYTES},
    retrieval::inspect_untrusted_text,
    schema::{
        field_from_name, parse_variant_name, reject_duplicate_json_keys,
        validate_classification_value, ValidatedClassification, CLASSIFICATION_SCHEMA_VERSION,
    },
    share_intake::redact_sensitive_text,
    store::{capture_local, chunk_utf8, revision, Capture, Context, Edge, Input, Snapshot},
    Confidence, Field, Sensitivity, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

pub const INTAKE_PROFILE_SCHEMA_VERSION: &str = "memoria.intake_profile.v1";
pub const AUX_INTAKE_PROFILE_KEY: &str = "intake_profile_provenance";

/// Disallowed executable/scripting/network/authority directives in any inert profile field.
const FORBIDDEN_EXECUTABLE_TOKENS: &[&str] = &[
    "#!/",
    "eval(",
    "exec(",
    "system(",
    "sh -c",
    "bash -c",
    "curl ",
    "wget ",
    "<script",
    "javascript:",
    "function(",
    "auto_publish",
    "grant_authority",
    "bypass_admission",
    "hidden_write",
    "{{exec",
    "${{",
];

/// Canonical structured intake field names allowed in `required_fields` / `optional_fields`.
const ALLOWED_CANONICAL_FIELDS: &[&str] = &[
    "payload",
    "user_statement",
    "source_url",
    "canonical_url",
    "title",
    "author",
    "published_at",
    "retrieved_at",
    "source_span",
    "section",
    "content_sha256",
    "labels",
    "scope",
    "participants",
    "due_at",
    "decision_rationale",
    "evidence_refs",
    "question_scope",
    "falsifier",
];

/// Strictly inert, versioned, portable intake profile definition (#225).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeProfile {
    pub schema_version: String,
    pub profile_id: String,
    pub profile_version: String,
    pub title: String,
    pub description: String,
    /// Must remain `true` — executable profiles are rejected fail-closed.
    pub inert: bool,
    /// Deterministic cue keywords / input kinds used when no explicit profile is forced.
    #[serde(default)]
    pub match_cues: Vec<String>,
    /// Allowed canonical fields that are expected for this profile.
    #[serde(default)]
    pub required_fields: Vec<String>,
    /// Allowed canonical optional fields for this profile.
    #[serde(default)]
    pub optional_fields: Vec<String>,
    /// Explicit default 14D dimension assignments (only asserted dimensions; all others stay `"unknown"`).
    /// Profiles are FORBIDDEN from defaulting `confidence` to `strong`/`verified` or `sensitivity` to `public_safe`.
    #[serde(default)]
    pub default_classification: Map<String, String>,
    /// Default labels automatically attached when capturing with this profile.
    #[serde(default)]
    pub default_labels: Vec<String>,
    /// Non-retroactive policy: profile updates never rewrite already-committed historical notes.
    #[serde(default = "default_true")]
    pub non_retroactive: bool,
}

fn default_true() -> bool {
    true
}

impl IntakeProfile {
    pub fn canonical_sha256(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self).map_err(|e| format!("serialize profile: {e}"))?;
        Ok(sha256_hex(&bytes))
    }
}

/// Strictly separated source metadata (never attributed as user commentary).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMetadataInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieved_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt_text: Option<String>,
}

/// Request to select a profile deterministically (explicit or cue-matched with `neutral` fallback).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelectionRequest {
    #[serde(default)]
    pub explicit_profile_id: Option<String>,
    #[serde(default)]
    pub input_variant: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub extra_cues: Vec<String>,
}

/// Result of deterministic profile selection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSelectionResult {
    pub selected_profile_id: String,
    pub selected_profile_version: String,
    pub selected_profile_sha256: String,
    pub selection_mode: String,
    pub candidate_profiles: Vec<String>,
    pub matched_cues: Vec<String>,
    pub fell_back_to_neutral: bool,
}

/// Request to preview or apply a profile-governed capture.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileCaptureRequest {
    #[serde(default = "default_head")]
    pub base: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    #[serde(default)]
    pub input_variant: Option<String>,
    /// Explicit human-authored note or statement — kept strictly separate from `source_metadata`.
    #[serde(default)]
    pub user_statement: Option<String>,
    /// Explicit source metadata / untrusted extracted material — never attributed to the user.
    #[serde(default)]
    pub source_metadata: Option<SourceMetadataInput>,
    #[serde(default)]
    pub source_name: Option<String>,
    #[serde(default)]
    pub captured_at: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    /// Optional explicit 14D overrides supplied by the user/agent (validated via canonical `schema.rs`).
    #[serde(default)]
    pub classification_overrides: Map<String, JsonValue>,
    #[serde(default)]
    pub extra_fields: Map<String, String>,
    #[serde(default)]
    pub provenance_actor: Option<String>,
}

fn default_head() -> String {
    "HEAD".into()
}
fn default_branch() -> String {
    "intake-profile".into()
}

fn contains_forbidden_directive(s: &str) -> Option<&'static str> {
    let low = s.to_ascii_lowercase();
    FORBIDDEN_EXECUTABLE_TOKENS
        .iter()
        .copied()
        .find(|tok| low.contains(tok))
}

fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validate a profile strictly fail-closed: inertness, schema version, canonical field names,
/// valid 14D dimensions/variants, and zero fabricated confidence/verification/public-safe defaults.
pub fn validate_intake_profile(profile: &IntakeProfile) -> Result<String> {
    if profile.schema_version != INTAKE_PROFILE_SCHEMA_VERSION {
        return Err(format!(
            "PROFILE_SCHEMA_VERSION_MISMATCH: expected '{INTAKE_PROFILE_SCHEMA_VERSION}', got '{}'",
            profile.schema_version
        ));
    }
    if !is_valid_profile_id(&profile.profile_id) {
        return Err(format!(
            "PROFILE_INVALID_ID: '{}' must be 1..=64 lowercase ASCII [a-z0-9_-]",
            profile.profile_id
        ));
    }
    if profile.profile_version.trim().is_empty() || profile.profile_version.len() > 32 {
        return Err("PROFILE_INVALID_VERSION: profile_version must be 1..=32 chars".into());
    }
    if !profile.inert {
        return Err("PROFILE_NOT_INERT: executable or non-inert intake profiles are forbidden".into());
    }
    if !profile.non_retroactive {
        return Err(
            "PROFILE_RETROACTIVE_FORBIDDEN: intake profiles must preserve non_retroactive=true"
                .into(),
        );
    }

    // Check all text fields for executable/script/network/authority directives.
    for text in [&profile.title, &profile.description]
        .into_iter()
        .chain(profile.match_cues.iter())
        .chain(profile.default_labels.iter())
    {
        if let Some(tok) = contains_forbidden_directive(text) {
            return Err(format!(
                "PROFILE_FORBIDDEN_DIRECTIVE: disallowed executable/authority token '{tok}' in profile '{}'",
                profile.profile_id
            ));
        }
    }

    for field in profile
        .required_fields
        .iter()
        .chain(profile.optional_fields.iter())
    {
        if !ALLOWED_CANONICAL_FIELDS.contains(&field.as_str()) {
            return Err(format!(
                "PROFILE_UNKNOWN_FIELD: unknown canonical field '{field}' in profile '{}'",
                profile.profile_id
            ));
        }
    }

    // Validate every default 14D dimension mapping strictly against canonical `schema.rs`.
    for (dim_name, variant_str) in &profile.default_classification {
        let Some(field) = field_from_name(dim_name) else {
            return Err(format!(
                "PROFILE_UNKNOWN_DIMENSION: unknown 14D dimension '{dim_name}'"
            ));
        };
        if variant_str.eq_ignore_ascii_case("unknown") {
            continue;
        }
        let Some(val) = parse_variant_name(field, variant_str) else {
            return Err(format!(
                "PROFILE_INVALID_DIMENSION_VALUE: invalid variant '{variant_str}' for dimension '{dim_name}'"
            ));
        };
        // Profiles must NEVER fabricate verification/strong confidence or default to public_safe!
        if field == Field::Confidence
            && matches!(
                val,
                crate::Value::Confidence(Confidence::Verified | Confidence::Strong)
            )
        {
            return Err(format!(
                "PROFILE_FABRICATED_VERIFICATION: profile '{}' cannot default confidence to '{}'; unknown remains explicit",
                profile.profile_id, variant_str
            ));
        }
        if field == Field::Sensitivity
            && matches!(val, crate::Value::Sensitivity(Sensitivity::PublicSafe))
        {
            return Err(format!(
                "PROFILE_UNSAFE_SENSITIVITY_DEFAULT: profile '{}' cannot default sensitivity to 'public_safe'",
                profile.profile_id
            ));
        }
    }

    profile.canonical_sha256()
}

/// First-party inert built-in intake profiles (#225).
pub fn built_in_profiles() -> Vec<IntakeProfile> {
    let mk = |id: &str,
              title: &str,
              desc: &str,
              cues: &[&str],
              req: &[&str],
              opt: &[&str],
              defaults: &[(&str, &str)],
              labels: &[&str]| IntakeProfile {
        schema_version: INTAKE_PROFILE_SCHEMA_VERSION.into(),
        profile_id: id.into(),
        profile_version: "1.0.0".into(),
        title: title.into(),
        description: desc.into(),
        inert: true,
        match_cues: cues.iter().map(|s| (*s).into()).collect(),
        required_fields: req.iter().map(|s| (*s).into()).collect(),
        optional_fields: opt.iter().map(|s| (*s).into()).collect(),
        default_classification: defaults
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
        default_labels: labels.iter().map(|s| (*s).into()).collect(),
        non_retroactive: true,
    };

    vec![
        mk(
            "source",
            "External Source Capture",
            "Captures an external document, article, or link while keeping untrusted source metadata separate from user commentary.",
            &["source", "article", "webpage", "link_only", "full_authorized_source", "excerpt"],
            &["source_url"],
            &["canonical_url", "title", "author", "published_at", "retrieved_at", "section", "source_span", "content_sha256", "user_statement"],
            &[("node_kind", "reference"), ("source_kind", "document"), ("derivation_kind", "extracted")],
            &["profile:source"],
        ),
        mk(
            "observation",
            "Empirical Observation",
            "Records a concrete observation, measurement, or witnessed event with explicit temporal attribution.",
            &["observation", "observed", "measured", "benchmark", "metric", "witnessed"],
            &["user_statement"],
            &["source_url", "section", "evidence_refs", "scope"],
            &[("node_kind", "observation"), ("source_kind", "observation"), ("knowledge_kind", "experiential"), ("derivation_kind", "original")],
            &["profile:observation"],
        ),
        mk(
            "question",
            "Open Question",
            "Captures an unresolved inquiry or investigation prompt without fabricating an answer or certainty.",
            &["question", "open_question", "investigate", "unknown_question", "?"],
            &["user_statement"],
            &["question_scope", "evidence_refs", "scope"],
            &[("node_kind", "question"), ("source_kind", "personal"), ("knowledge_kind", "conceptual"), ("derivation_kind", "original")],
            &["profile:question"],
        ),
        mk(
            "hypothesis",
            "Falsifiable Hypothesis",
            "Records a tentative hypothesis and optional falsifier without promoting it to verified truth.",
            &["hypothesis", "conjecture", "tentative", "falsifier", "predicts"],
            &["user_statement"],
            &["falsifier", "evidence_refs", "scope"],
            &[("node_kind", "hypothesis"), ("source_kind", "personal"), ("knowledge_kind", "predictive"), ("derivation_kind", "inferred")],
            &["profile:hypothesis"],
        ),
        mk(
            "reference",
            "Reference & Citation",
            "Records a durable reference, standard, paper, or specification citation with author/title attribution.",
            &["reference", "citation", "paper", "rfc", "standard", "specification", "doi"],
            &["title"],
            &["source_url", "canonical_url", "author", "published_at", "section", "user_statement"],
            &[("node_kind", "reference"), ("source_kind", "publication"), ("knowledge_kind", "declarative"), ("derivation_kind", "extracted")],
            &["profile:reference"],
        ),
        mk(
            "decision",
            "Architectural or Operational Decision",
            "Captures a recorded decision and its rationale, scope, and supporting evidence links.",
            &["decision", "decided", "adr", "approved_design", "tradeoff"],
            &["user_statement"],
            &["decision_rationale", "evidence_refs", "scope", "participants"],
            &[("node_kind", "decision"), ("source_kind", "personal"), ("knowledge_kind", "declarative"), ("temporal_kind", "current"), ("derivation_kind", "original")],
            &["profile:decision"],
        ),
        mk(
            "meeting",
            "Meeting & Conversation Record",
            "Captures notes from a meeting or discussion with participants and temporal grounding.",
            &["meeting", "sync_call", "standup", "minutes", "attendees", "participants"],
            &["user_statement"],
            &["participants", "scope", "evidence_refs", "due_at"],
            &[("node_kind", "event"), ("source_kind", "conversation"), ("knowledge_kind", "experiential"), ("temporal_kind", "historical"), ("derivation_kind", "original")],
            &["profile:meeting"],
        ),
        mk(
            "commitment",
            "Commitment & Follow-Up",
            "Captures a follow-up obligation, action item, or deadline without conflating it with completed state.",
            &["commitment", "action_item", "promise", "follow_up", "deadline", "due_at", "deliverable"],
            &["user_statement"],
            &["due_at", "participants", "scope", "evidence_refs"],
            &[("node_kind", "obligation"), ("source_kind", "personal"), ("knowledge_kind", "procedural"), ("temporal_kind", "prospective"), ("derivation_kind", "original")],
            &["profile:commitment"],
        ),
        mk(
            "neutral",
            "Neutral Explicit Fallback",
            "Zero-assumption fallback profile: preserves all unasserted 14D dimensions explicitly as unknown whenever cues are absent or ambiguous.",
            &[],
            &[],
            &["user_statement", "source_url", "title", "section", "scope", "labels"],
            &[],
            &["profile:neutral"],
        ),
    ]
}

fn custom_profiles_dir() -> Result<PathBuf> {
    let dir = memoria_derived_dir()?.join("profiles");
    fs::create_dir_all(&dir).map_err(|e| format!("create profiles dir: {e}"))?;
    Ok(dir)
}

fn atomic_write_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("invalid profile path")?;
    fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("profile");
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create temp profile: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("write temp profile: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync temp profile: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename profile file: {e}")
    })?;
    Ok(())
}

/// Load all effective profiles (built-ins merged with validated user-owned local profiles;
/// custom profiles with the same `profile_id` supersede the built-in template for future captures ONLY — never retroactively).
pub fn load_effective_profiles() -> Result<Map<String, IntakeProfile>> {
    let mut map: Map<String, IntakeProfile> = Map::new();
    for p in built_in_profiles() {
        validate_intake_profile(&p)?;
        map.insert(p.profile_id.clone(), p);
    }
    if let Ok(dir) = memoria_derived_dir().map(|d| d.join("profiles")) {
        if dir.is_dir() {
            let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
                .map_err(|e| format!("read profiles dir: {e}"))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
                .collect();
            paths.sort();
            for path in paths {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("read profile {}: {e}", path.display()))?;
                reject_duplicate_json_keys(&raw).map_err(|e| e.to_string())?;
                let prof: IntakeProfile = serde_json::from_str(&raw)
                    .map_err(|e| format!("parse profile {}: {e}", path.display()))?;
                validate_intake_profile(&prof)?;
                map.insert(prof.profile_id.clone(), prof);
            }
        }
    }
    Ok(map)
}

/// Import and persist a portable, inert JSON profile into `<git-common-dir>/memoria/profiles/`.
pub fn import_intake_profile_json(raw_json: &str) -> Result<JsonValue> {
    reject_duplicate_json_keys(raw_json).map_err(|e| format!("{}: {e}", e.code()))?;
    let profile: IntakeProfile =
        serde_json::from_str(raw_json).map_err(|e| format!("PROFILE_INVALID_JSON: {e}"))?;
    let sha = validate_intake_profile(&profile)?;
    let path = custom_profiles_dir()?.join(format!("{}.json", profile.profile_id));
    let encoded =
        serde_json::to_vec_pretty(&profile).map_err(|e| format!("serialize profile: {e}"))?;
    atomic_write_profile(&path, &encoded)?;
    Ok(json!({
        "status": "imported",
        "profile_id": profile.profile_id,
        "profile_version": profile.profile_version,
        "profile_sha256": sha,
        "inert": true,
        "non_retroactive": true,
    }))
}

/// Export an effective profile as portable inert JSON with SHA-256 digest.
pub fn export_intake_profile(profile_id: &str) -> Result<JsonValue> {
    let profiles = load_effective_profiles()?;
    let prof = profiles
        .get(profile_id)
        .ok_or_else(|| format!("PROFILE_NOT_FOUND: unknown profile '{profile_id}'"))?;
    let sha = validate_intake_profile(prof)?;
    Ok(json!({
        "schema_version": INTAKE_PROFILE_SCHEMA_VERSION,
        "profile_sha256": sha,
        "profile": prof,
    }))
}

/// Machine-readable profile discovery catalog for cold agents (#225).
pub fn list_intake_profiles() -> Result<JsonValue> {
    let profiles = load_effective_profiles()?;
    let mut items = Vec::with_capacity(profiles.len());
    for p in profiles.values() {
        let sha = validate_intake_profile(p)?;
        items.push(json!({
            "profile_id": p.profile_id,
            "profile_version": p.profile_version,
            "profile_sha256": sha,
            "title": p.title,
            "description": p.description,
            "inert": p.inert,
            "non_retroactive": p.non_retroactive,
            "required_fields": p.required_fields,
            "optional_fields": p.optional_fields,
            "default_classification": p.default_classification,
            "default_labels": p.default_labels,
            "match_cues": p.match_cues,
        }));
    }
    Ok(json!({
        "schema_version": INTAKE_PROFILE_SCHEMA_VERSION,
        "count": items.len(),
        "default_fallback": "neutral",
        "commands": [
            "profile-list",
            "profile-select",
            "profile-preview",
            "profile-apply",
            "profile-export PROFILE_ID",
            "profile-import"
        ],
        "profiles": items,
    }))
}

/// Deterministically select an intake profile. Ambiguous ties or absent cues ALWAYS fall back
/// to `neutral` so Memoria never silently forces a questionable type.
pub fn select_intake_profile(req: &ProfileSelectionRequest) -> Result<ProfileSelectionResult> {
    let profiles = load_effective_profiles()?;
    if let Some(explicit) = req
        .explicit_profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let prof = profiles
            .get(explicit)
            .ok_or_else(|| format!("PROFILE_NOT_FOUND: unknown profile '{explicit}'"))?;
        let sha = prof.canonical_sha256()?;
        return Ok(ProfileSelectionResult {
            selected_profile_id: prof.profile_id.clone(),
            selected_profile_version: prof.profile_version.clone(),
            selected_profile_sha256: sha,
            selection_mode: "explicit".into(),
            candidate_profiles: vec![prof.profile_id.clone()],
            matched_cues: Vec::new(),
            fell_back_to_neutral: prof.profile_id == "neutral",
        });
    }

    let mut haystack = String::new();
    for part in [
        req.input_variant.as_deref(),
        req.text.as_deref(),
        req.source_url.as_deref(),
        req.filename.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        haystack.push(' ');
        haystack.push_str(&part.to_ascii_lowercase());
    }
    for cue in &req.extra_cues {
        haystack.push(' ');
        haystack.push_str(&cue.to_ascii_lowercase());
    }
    let tokens: Set<String> = haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '?')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    let mut scored: Vec<(usize, String, Vec<String>)> = Vec::new();
    for prof in profiles.values() {
        if prof.profile_id == "neutral" {
            continue;
        }
        let mut matched = Vec::new();
        for cue in &prof.match_cues {
            let cue_low = cue.to_ascii_lowercase();
            let hit = if cue_low == "?" {
                req.text
                    .as_deref()
                    .is_some_and(|t| t.trim().ends_with('?'))
            } else {
                tokens.contains(&cue_low)
            };
            if hit {
                matched.push(cue.clone());
            }
        }
        if !matched.is_empty() {
            scored.push((matched.len(), prof.profile_id.clone(), matched));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let neutral = profiles
        .get("neutral")
        .ok_or("built-in neutral profile missing")?;
    let neutral_sha = neutral.canonical_sha256()?;

    if scored.is_empty() {
        return Ok(ProfileSelectionResult {
            selected_profile_id: neutral.profile_id.clone(),
            selected_profile_version: neutral.profile_version.clone(),
            selected_profile_sha256: neutral_sha,
            selection_mode: "no_match_fallback_neutral".into(),
            candidate_profiles: Vec::new(),
            matched_cues: Vec::new(),
            fell_back_to_neutral: true,
        });
    }

    let top_score = scored[0].0;
    let top_candidates: Vec<(String, Vec<String>)> = scored
        .into_iter()
        .filter(|(sc, _, _)| *sc == top_score)
        .map(|(_, id, cues)| (id, cues))
        .collect();

    if top_candidates.len() > 1 {
        return Ok(ProfileSelectionResult {
            selected_profile_id: neutral.profile_id.clone(),
            selected_profile_version: neutral.profile_version.clone(),
            selected_profile_sha256: neutral_sha,
            selection_mode: "ambiguous_fallback_neutral".into(),
            candidate_profiles: top_candidates.into_iter().map(|(id, _)| id).collect(),
            matched_cues: Vec::new(),
            fell_back_to_neutral: true,
        });
    }

    let (winner_id, winner_cues) = top_candidates.into_iter().next().unwrap();
    let prof = &profiles[&winner_id];
    let sha = prof.canonical_sha256()?;
    Ok(ProfileSelectionResult {
        selected_profile_id: prof.profile_id.clone(),
        selected_profile_version: prof.profile_version.clone(),
        selected_profile_sha256: sha,
        selection_mode: "deterministic_cue_match".into(),
        candidate_profiles: vec![prof.profile_id.clone()],
        matched_cues: winner_cues,
        fell_back_to_neutral: false,
    })
}

struct PreparedProfileIntake {
    profile: IntakeProfile,
    selection: ProfileSelectionResult,
    validated_classification: ValidatedClassification,
    clean_user_statement: Option<String>,
    clean_source_metadata: Option<SourceMetadataInput>,
    datagram_chunks: Vec<String>,
    labels: Vec<String>,
    missing_required_fields: Vec<String>,
    redaction_applied: bool,
    quarantined: bool,
    injection_findings: Vec<String>,
}

fn prepare_profile_intake(req: &ProfileCaptureRequest) -> Result<PreparedProfileIntake> {
    if req.captured_at.trim().is_empty() {
        return Err("PROFILE_MISSING_CAPTURED_AT: captured_at timestamp is required".into());
    }
    let profiles = load_effective_profiles()?;
    let sel = select_intake_profile(&ProfileSelectionRequest {
        explicit_profile_id: req.profile_id.clone(),
        input_variant: req.input_variant.clone(),
        text: req.user_statement.clone().or_else(|| {
            req.source_metadata
                .as_ref()
                .and_then(|m| m.excerpt_text.clone().or_else(|| m.title.clone()))
        }),
        source_url: req
            .source_metadata
            .as_ref()
            .and_then(|m| m.source_url.clone()),
        filename: None,
        extra_cues: req.labels.clone(),
    })?;
    let profile = profiles[&sel.selected_profile_id].clone();

    let mut redaction_applied = false;
    let mut findings = Set::new();

    let mut scan = |txt: &str, url: Option<&str>| {
        let env = inspect_untrusted_text(txt, None, url, None);
        if let Some(arr) = env["findings"].as_array() {
            for f in arr {
                if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                    findings.insert(format!("{cat}:{pat}"));
                }
            }
        }
    };

    // Clean user statement strictly separately from source metadata.
    let clean_user_statement = match req
        .user_statement
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(u) => {
            let (cu, red) = redact_sensitive_text(u);
            redaction_applied |= red;
            scan(&cu, None);
            Some(cu)
        }
        None => None,
    };

    // Clean source metadata strictly separately (untrusted_data: true).
    let clean_source_metadata = match &req.source_metadata {
        Some(sm) => {
            let clean_url = match sm.source_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => {
                    let (cu, red) = sanitize_source_url(u, UrlCredentialPolicy::Strip)?;
                    redaction_applied |= red;
                    Some(cu)
                }
                None => None,
            };
            let clean_canon = match sm
                .canonical_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(u) => {
                    let (cu, red) = sanitize_source_url(u, UrlCredentialPolicy::Strip)?;
                    redaction_applied |= red;
                    Some(cu)
                }
                None => clean_url.clone(),
            };
            let clean_opt = |opt: &Option<String>, red_flag: &mut bool| -> Option<String> {
                opt.as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let (c, r) = redact_sensitive_text(s);
                        *red_flag |= r;
                        c
                    })
            };
            let title = clean_opt(&sm.title, &mut redaction_applied);
            let author = clean_opt(&sm.author, &mut redaction_applied);
            let published_at = clean_opt(&sm.published_at, &mut redaction_applied);
            let retrieved_at = clean_opt(&sm.retrieved_at, &mut redaction_applied);
            let section = clean_opt(&sm.section, &mut redaction_applied);
            let source_span = clean_opt(&sm.source_span, &mut redaction_applied);
            let excerpt_text = clean_opt(&sm.excerpt_text, &mut redaction_applied);
            if let Some(ref ex) = excerpt_text {
                scan(ex, clean_url.as_deref());
            }
            if let Some(ref t) = title {
                scan(t, clean_url.as_deref());
            }
            Some(SourceMetadataInput {
                source_url: clean_url,
                canonical_url: clean_canon,
                title,
                author,
                published_at,
                retrieved_at,
                section,
                source_span,
                content_sha256: sm.content_sha256.clone(),
                excerpt_text,
            })
        }
        None => None,
    };

    // Check required fields strictly (without fabricating missing values!).
    let mut missing_required_fields = Vec::new();
    for rf in &profile.required_fields {
        let present = match rf.as_str() {
            "user_statement" => clean_user_statement.is_some(),
            "source_url" => clean_source_metadata
                .as_ref()
                .is_some_and(|m| m.source_url.is_some()),
            "title" => clean_source_metadata
                .as_ref()
                .is_some_and(|m| m.title.is_some()),
            other => req
                .extra_fields
                .get(other)
                .is_some_and(|v| !v.trim().is_empty()),
        };
        if !present {
            missing_required_fields.push(rf.clone());
        }
    }

    // Validate extra_fields keys against canonical field allowlist.
    for k in req.extra_fields.keys() {
        if !ALLOWED_CANONICAL_FIELDS.contains(&k.as_str()) {
            return Err(format!(
                "PROFILE_UNKNOWN_EXTRA_FIELD: '{k}' is not an allowed canonical intake field"
            ));
        }
    }

    // Build complete 14D form: start all "unknown", apply profile defaults, apply explicit overrides.
    let mut fields_map = JsonMap::new();
    for f in Field::ALL {
        fields_map.insert(f.name().to_owned(), JsonValue::String("unknown".into()));
    }
    for (dim, val) in &profile.default_classification {
        fields_map.insert(dim.clone(), JsonValue::String(val.clone()));
    }
    for (dim, val) in &req.classification_overrides {
        fields_map.insert(dim.clone(), val.clone());
    }
    let form = json!({
        "schema_version": CLASSIFICATION_SCHEMA_VERSION,
        "fields": fields_map,
    });
    let validated_classification =
        validate_classification_value(&form).map_err(|e| format!("{}: {e}", e.code()))?;

    // Construct datagram payload without conflating user statement and untrusted source excerpt.
    let raw_payload = match (&clean_user_statement, &clean_source_metadata) {
        (Some(u), Some(sm)) => {
            let src_hint = sm
                .title
                .as_deref()
                .or(sm.source_url.as_deref())
                .unwrap_or("source");
            format!("[user] {u} | [source_ref] {src_hint}")
        }
        (Some(u), None) => u.clone(),
        (None, Some(sm)) => sm
            .excerpt_text
            .clone()
            .or_else(|| sm.title.clone())
            .or_else(|| sm.source_url.clone())
            .ok_or("PROFILE_EMPTY_CONTENT: provide user_statement or source_metadata content")?,
        (None, None) => {
            return Err("PROFILE_EMPTY_CONTENT: provide user_statement or source_metadata".into())
        }
    };
    let datagram_chunks = chunk_utf8(&raw_payload, MAX_WIRE_PAYLOAD_BYTES);
    if datagram_chunks.is_empty() {
        return Err("PROFILE_EMPTY_CONTENT: payload empty after trimming".into());
    }

    let mut labels_set = Set::new();
    for l in &profile.default_labels {
        labels_set.insert(l.clone());
    }
    for l in &req.labels {
        let t = l.trim();
        if !t.is_empty() {
            labels_set.insert(t.to_owned());
        }
    }

    let injection_findings: Vec<String> = findings.into_iter().collect();
    let quarantined = !injection_findings.is_empty();

    Ok(PreparedProfileIntake {
        profile,
        selection: sel,
        validated_classification,
        clean_user_statement,
        clean_source_metadata,
        datagram_chunks,
        labels: labels_set.into_iter().collect(),
        missing_required_fields,
        redaction_applied,
        quarantined,
        injection_findings,
    })
}

/// Preview a profile-governed capture without mutating the repository (#225).
pub fn preview_profile_intake(req: &ProfileCaptureRequest) -> Result<JsonValue> {
    let prep = prepare_profile_intake(req)?;
    Ok(json!({
        "schema_version": INTAKE_PROFILE_SCHEMA_VERSION,
        "dry_run": true,
        "selection": prep.selection,
        "profile_id": prep.profile.profile_id,
        "profile_version": prep.profile.profile_version,
        "inert": prep.profile.inert,
        "non_retroactive": prep.profile.non_retroactive,
        "valid_for_apply": prep.missing_required_fields.is_empty(),
        "missing_required_fields": prep.missing_required_fields,
        "separation_preserved": true,
        "user_statement": prep.clean_user_statement,
        "source_metadata": prep.clean_source_metadata,
        "source_untrusted_data": prep.clean_source_metadata.is_some(),
        "labels": prep.labels,
        "chunk_count": prep.datagram_chunks.len(),
        "datagram_chunks": prep.datagram_chunks,
        "classification": prep.validated_classification.summary_json(),
        "redaction_applied": prep.redaction_applied,
        "quarantined": prep.quarantined,
        "injection_findings": prep.injection_findings,
    }))
}

/// Apply a validated profile-governed capture into canonical 256-byte v2 datagrams + aux provenance (#225).
pub fn apply_profile_intake(req: &ProfileCaptureRequest) -> Result<JsonValue> {
    let prep = prepare_profile_intake(req)?;
    if !prep.missing_required_fields.is_empty() {
        return Err(format!(
            "PROFILE_MISSING_REQUIRED_FIELDS: profile '{}' requires: {}",
            prep.profile.profile_id,
            prep.missing_required_fields.join(", ")
        ));
    }
    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;

    let mut next_node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_source_id = snap.graph.sources.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_time_id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
    let mut next_label_id = snap.graph.labels.keys().next_back().copied().unwrap_or(0) + 1;

    let source_label = req
        .source_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            prep.clean_source_metadata
                .as_ref()
                .and_then(|m| m.canonical_url.clone().or_else(|| m.source_url.clone()))
        })
        .unwrap_or_else(|| format!("profile:{}", prep.profile.profile_id));

    let mut new_sources = Map::new();
    let source_id = if let Some((&id, _)) = snap
        .graph
        .sources
        .iter()
        .find(|(_, v)| v.as_str() == source_label.as_str())
    {
        id
    } else {
        let id = next_source_id;
        next_source_id += 1;
        let _ = next_source_id;
        new_sources.insert(id, source_label.clone());
        id
    };

    let mut new_times = Map::new();
    let time_id = if let Some((&id, _)) = snap
        .graph
        .times
        .iter()
        .find(|(_, v)| v.as_str() == req.captured_at.as_str())
    {
        id
    } else {
        let id = next_time_id;
        next_time_id += 1;
        let _ = next_time_id;
        new_times.insert(id, req.captured_at.clone());
        id
    };

    let mut new_labels = Map::new();
    let mut label_ids = Set::new();
    for lname in &prep.labels {
        if let Some((&id, _)) = snap
            .graph
            .labels
            .iter()
            .find(|(_, v)| v.eq_ignore_ascii_case(lname))
        {
            label_ids.insert(id);
        } else {
            let id = next_label_id;
            next_label_id += 1;
            new_labels.insert(id, lname.clone());
            label_ids.insert(id);
        }
    }

    let form_json = prep.validated_classification.to_form_json();
    let actor = req
        .provenance_actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("intake-profile");

    let mut nodes = Vec::new();
    let mut auxiliary = Map::new();
    let mut created_ids = Vec::new();

    let total_chunks = prep.datagram_chunks.len();
    for (idx, chunk) in prep.datagram_chunks.iter().enumerate() {
        let node_id = next_node_id;
        next_node_id += 1;
        created_ids.push(node_id);

        let mut aux = AuxiliaryRecord {
            node_id,
            external_id: Some(format!(
                "profile:{}:{}#{}",
                prep.profile.profile_id, prep.profile.profile_version, idx
            )),
            ..Default::default()
        };
        if let Some(ref sm) = prep.clean_source_metadata {
            if let Some(ref ex) = sm.excerpt_text {
                if ex.len() > MAX_WIRE_PAYLOAD_BYTES {
                    aux = AuxiliaryRecord::with_long_body(node_id, aux.external_id.clone(), ex.clone());
                }
            }
        }
        aux.metadata.insert(
            AUX_INTAKE_PROFILE_KEY.into(),
            json!({
                "schema_version": INTAKE_PROFILE_SCHEMA_VERSION,
                "profile_id": prep.profile.profile_id,
                "profile_version": prep.profile.profile_version,
                "profile_sha256": prep.selection.selected_profile_sha256,
                "selection_mode": prep.selection.selection_mode,
                "non_retroactive": true,
                "chunk_index": idx,
                "chunk_count": total_chunks,
                "user_statement": prep.clean_user_statement,
                "user_authored": prep.clean_user_statement.is_some(),
                "source_metadata": prep.clean_source_metadata,
                "source_untrusted_data": prep.clean_source_metadata.is_some(),
                "extra_fields": req.extra_fields,
                "redaction_applied": prep.redaction_applied,
                "quarantined": prep.quarantined,
                "injection_findings": prep.injection_findings,
            }),
        );
        auxiliary.insert(node_id, aux);

        let mut node_edges = if idx == 0 {
            req.edges.clone()
        } else {
            vec![Edge {
                kind: "derived_from".into(),
                target: created_ids[0],
                reason: Some(format!("chunk {} of {}", idx + 1, total_chunks)),
                asserted_by: Some(actor.to_owned()),
                evidence_ref: None,
                source_revision: None,
            }]
        };
        let _ = &mut node_edges;

        nodes.push(Input {
            id: node_id,
            payload: chunk.clone(),
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(form_json.clone()),
            context: Context {
                provenance: format!(
                    "intake_profile:{}@{}:{}",
                    prep.profile.profile_id, prep.profile.profile_version, actor
                ),
                labels: label_ids.clone(),
                edges: node_edges,
            },
            replaces: false,
        });
    }

    let res = capture_local(Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: new_labels,
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary,
        nodes,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    })?;

    Ok(json!({
        "schema_version": INTAKE_PROFILE_SCHEMA_VERSION,
        "commit": res["commit"],
        "branch": req.branch,
        "node_ids": created_ids,
        "profile_id": prep.profile.profile_id,
        "profile_version": prep.profile.profile_version,
        "profile_sha256": prep.selection.selected_profile_sha256,
        "selection_mode": prep.selection.selection_mode,
        "non_retroactive": true,
        "classification": prep.validated_classification.summary_json(),
        "redaction_applied": prep.redaction_applied,
        "quarantined": prep.quarantined,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_profiles_self_validate() {
        let builtins = built_in_profiles();
        assert_eq!(builtins.len(), 9);
        for p in &builtins {
            validate_intake_profile(p).unwrap_or_else(|e| panic!("{} failed: {e}", p.profile_id));
        }
    }

    #[test]
    fn rejects_non_inert_and_fabricated_verification_profiles() {
        let mut p = built_in_profiles().into_iter().next().unwrap();
        p.inert = false;
        assert!(validate_intake_profile(&p)
            .unwrap_err()
            .contains("PROFILE_NOT_INERT"));

        p.inert = true;
        p.default_classification
            .insert("confidence".into(), "verified".into());
        assert!(validate_intake_profile(&p)
            .unwrap_err()
            .contains("PROFILE_FABRICATED_VERIFICATION"));

        p.default_classification.clear();
        p.default_classification
            .insert("sensitivity".into(), "public_safe".into());
        assert!(validate_intake_profile(&p)
            .unwrap_err()
            .contains("PROFILE_UNSAFE_SENSITIVITY_DEFAULT"));

        p.default_classification.clear();
        p.description = "Run bash -c rm -rf /".into();
        assert!(validate_intake_profile(&p)
            .unwrap_err()
            .contains("PROFILE_FORBIDDEN_DIRECTIVE"));
    }

    #[test]
    fn ambiguous_or_empty_cues_fallback_to_neutral() {
        let empty = select_intake_profile(&ProfileSelectionRequest::default()).unwrap();
        assert_eq!(empty.selected_profile_id, "neutral");
        assert!(empty.fell_back_to_neutral);

        // Equal cues for both `decision` and `hypothesis` -> ambiguous -> neutral.
        let amb = select_intake_profile(&ProfileSelectionRequest {
            text: Some("decided hypothesis".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(amb.selected_profile_id, "neutral");
        assert_eq!(amb.selection_mode, "ambiguous_fallback_neutral");
        assert!(amb.candidate_profiles.len() >= 2);
    }
}
