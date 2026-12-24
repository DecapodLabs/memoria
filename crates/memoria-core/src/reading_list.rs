//! Portable reading list searchable by why links mattered (#121).
//!
//! Unifies native share-sheet intake (#120) and ordinary conversational capture into
//! equivalent reading-list entries persisted in Git-native 256-byte datagrams +
//! `AuxiliaryRecord.metadata["reading_list_entry"]`.
//!
//! Guarantees:
//! - Preserves original source URL, optional reason ("why it mattered"), capture time,
//!   and read state (`unread`, `read`, `archived`, plus `reopen` -> `unread`).
//! - Opening or retrieving a result NEVER mutates `read_state`.
//! - Collapses equivalent links (tracking parameters, case, default ports, trailing slash)
//!   while retaining distinct notes, revisions, and independent saves.
//! - Keeps forks, branches, pinned revisions, and scopes strictly distinct.
//! - Useful immediately before any enrichment (bookmark vs retained content distinction)
//!   and reports `inaccessible`, `changed`, and `deleted` sources honestly.
//! - Offline lexical + reason-intent recall with zero mandatory model, zero GitHub stars,
//!   zero cloned source trees, and zero manual tags.
//! - Enforces #84 redaction and #110 withdrawal suppression before ranking.

use crate::{
    bitemporal::is_withdrawn_current,
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    provenance::{sanitize_source_url, UrlCredentialPolicy, MAX_WIRE_PAYLOAD_BYTES},
    retrieval::inspect_untrusted_text,
    share_intake::redact_sensitive_text,
    store::{capture_local, cat_file_batch, git, parse_aux_path, revision, words, Capture, Context, Input, Snapshot},
    Field, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

type Result<T> = std::result::Result<T, String>;

pub const READING_LIST_SCHEMA_VERSION: &str = "memoria.reading_list.v1";
pub const AUX_READING_LIST_KEY: &str = "reading_list_entry";

/// Tracking query parameters stripped during canonicalization.
const TRACKING_QUERY_PREFIXES: &[&str] = &["utm_"];
const TRACKING_QUERY_EXACT: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "ref",
    "ref_src",
    "ref_url",
    "si",
    "igshid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "spm",
    "feature",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadState {
    #[default]
    Unread,
    Read,
    Archived,
}

impl ReadState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unread => "unread",
            Self::Read => "read",
            Self::Archived => "archived",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadStateAction {
    MarkUnread,
    MarkRead,
    Archive,
    Reopen,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentCoverage {
    #[default]
    BookmarkOnly,
    PartialContent,
    FullRetainedContent,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceHealth {
    #[default]
    Unknown,
    Available,
    Inaccessible {
        reason: String,
    },
    Changed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_digest: Option<String>,
    },
    Deleted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detected_at: Option<String>,
    },
}

/// Canonicalized URL identity preserving forks, branches, and pinned revisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalUrlInfo {
    pub canonical_url: String,
    pub canonical_key: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_or_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_revision: Option<String>,
    pub stripped_tracking_params: bool,
    pub url_redacted: bool,
}

/// Canonicalize a URL for reading-list collapsing:
/// - Strips credentials and sensitive query params (#84).
/// - Strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `si`, `ref`, etc.).
/// - Normalizes scheme/host case, default ports (`:80`, `:443`), and trailing slash on non-root paths.
/// - Sorts remaining meaningful query parameters.
/// - Preserves forks (`owner/repo`), branches (`/tree/<branch>`), pinned revisions (`/commit/<sha>`,
///   `/blob/<rev>/...`, explicit `pinned_revision`), and `scope` as strictly distinct identities!
pub fn canonicalize_reading_url(
    raw_url: &str,
    scope: Option<&str>,
    explicit_pinned_revision: Option<&str>,
) -> Result<CanonicalUrlInfo> {
    let (sanitized, url_redacted) = sanitize_source_url(raw_url, UrlCredentialPolicy::Strip)?;

    // Split off fragment.
    let (without_frag, _frag) = match sanitized.split_once('#') {
        Some((before, f)) => (before, Some(f)),
        None => (sanitized.as_str(), None),
    };
    let (scheme, rest) = without_frag
        .split_once("://")
        .ok_or("URL missing scheme")?;
    let scheme_low = scheme.to_ascii_lowercase();

    let (authority_raw, path_and_query) = match rest.find(['/', '?']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    };
    let mut authority = authority_raw.to_ascii_lowercase();
    if scheme_low == "https" && authority.ends_with(":443") {
        authority.truncate(authority.len() - 4);
    } else if scheme_low == "http" && authority.ends_with(":80") {
        authority.truncate(authority.len() - 3);
    }

    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("").to_owned()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };

    let (path_raw, query_raw) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    // Trim trailing slash on non-root paths; strip `.git` suffix on repo root paths.
    let mut path = if path_raw.is_empty() {
        "/".to_owned()
    } else if path_raw.len() > 1 {
        path_raw.trim_end_matches('/').to_owned()
    } else {
        path_raw.to_owned()
    };
    if path.ends_with(".git") && path.matches('/').count() == 2 {
        path.truncate(path.len() - 4);
    }

    // Parse repository slug / branch / pinned revision for git hosting URLs so forks,
    // branches, and commits are explicitly recognized and never collapsed together.
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (repo_slug, branch_or_ref, detected_pin) = if segs.len() >= 2
        && (host == "github.com" || host == "gitlab.com" || host == "codeberg.org" || host == "bitbucket.org")
    {
        let slug = format!("{}/{}", segs[0].to_ascii_lowercase(), segs[1].to_ascii_lowercase());
        // Normalize owner/repo case for GitHub/GitLab root & subpaths while keeping branch/commit exact.
        let mut rebuilt = format!("/{}/{}", segs[0].to_ascii_lowercase(), segs[1].to_ascii_lowercase());
        for s in &segs[2..] {
            rebuilt.push('/');
            rebuilt.push_str(s);
        }
        let (br, pin) = if segs.len() >= 4 && (segs[2] == "tree" || segs[2] == "blob") {
            let r = segs[3].to_owned();
            if is_hex_commit(&r) {
                (None, Some(r))
            } else {
                (Some(r), None)
            }
        } else if segs.len() >= 4 && segs[2] == "commit" {
            (None, Some(segs[3].to_owned()))
        } else if segs.len() >= 5 && segs[2] == "releases" && segs[3] == "tag" {
            (None, Some(segs[4].to_owned()))
        } else {
            (None, None)
        };
        path = rebuilt;
        (Some(slug), br, pin)
    } else {
        (None, None, None)
    };

    let pinned_revision = explicit_pinned_revision
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(detected_pin);

    // Filter out tracking query parameters and sort remaining meaningful params.
    let mut stripped_tracking = false;
    let mut kept_params: Vec<(String, String)> = Vec::new();
    if let Some(q) = query_raw {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let k_low = k.to_ascii_lowercase();
            let is_tracking = TRACKING_QUERY_PREFIXES
                .iter()
                .any(|p| k_low.starts_with(p))
                || TRACKING_QUERY_EXACT.contains(&k_low.as_str());
            if is_tracking {
                stripped_tracking = true;
            } else {
                kept_params.push((k.to_owned(), v.to_owned()));
            }
        }
    }
    kept_params.sort();

    let mut canonical_url = format!("{scheme_low}://{authority}{path}");
    if !kept_params.is_empty() {
        canonical_url.push('?');
        for (i, (k, v)) in kept_params.iter().enumerate() {
            if i > 0 {
                canonical_url.push('&');
            }
            canonical_url.push_str(k);
            if !v.is_empty() {
                canonical_url.push('=');
                canonical_url.push_str(v);
            }
        }
    }

    let scope_norm = scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_ascii_lowercase();
    let pin_part = pinned_revision.as_deref().unwrap_or("");
    let canonical_key = sha256_hex(
        format!("{scope_norm}|{canonical_url}|{pin_part}").as_bytes(),
    );

    Ok(CanonicalUrlInfo {
        canonical_url,
        canonical_key,
        host,
        repo_slug,
        branch_or_ref,
        pinned_revision,
        stripped_tracking_params: stripped_tracking,
        url_redacted,
    })
}

fn is_hex_commit(s: &str) -> bool {
    (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Stored per-node reading-list entry in `AuxiliaryRecord.metadata["reading_list_entry"]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingListEntry {
    pub schema_version: String,
    pub canonical_key: String,
    pub canonical_url: String,
    pub original_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub captured_at: String,
    pub captured_at_unix: i64,
    pub client_id: String,
    pub entry_point: String,
    pub scope: String,
    #[serde(default)]
    pub private_source: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_or_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_revision: Option<String>,
    pub read_state: ReadState,
    pub state_updated_at_unix: i64,
    #[serde(default)]
    pub reopen_count: u32,
    #[serde(default)]
    pub coverage: ContentCoverage,
    #[serde(default)]
    pub source_health: SourceHealth,
    pub occurrence_key: String,
    pub untrusted_data: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_changed_at_unix: Option<i64>,
    #[serde(default)]
    pub has_open_followup: bool,
}

/// Build a serialized `ReadingListEntry` JSON value (shared by #120 share sheet and #121 save).
#[allow(clippy::too_many_arguments)]
pub fn build_reading_entry_value(
    raw_url: &str,
    title: Option<String>,
    reason: Option<String>,
    captured_at: &str,
    captured_at_unix: i64,
    client_id: &str,
    entry_point: &str,
    scope: Option<String>,
    private_source: bool,
    pinned_revision: Option<String>,
    occurrence_seed: &str,
) -> Result<Value> {
    let info = canonicalize_reading_url(
        raw_url,
        scope.as_deref(),
        pinned_revision.as_deref(),
    )?;
    let (clean_orig, _) = sanitize_source_url(raw_url, UrlCredentialPolicy::Strip)?;
    let clean_reason = reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| redact_sensitive_text(r).0);
    let clean_title = title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| redact_sensitive_text(t).0);

    let scan = inspect_untrusted_text(
        clean_reason.as_deref().unwrap_or(""),
        clean_title.as_deref(),
        Some(&info.canonical_url),
        Some(client_id),
    );
    let quarantined = scan["quarantined"].as_bool().unwrap_or(false);

    let entry = ReadingListEntry {
        schema_version: READING_LIST_SCHEMA_VERSION.to_owned(),
        canonical_key: info.canonical_key,
        canonical_url: info.canonical_url,
        original_url: clean_orig,
        title: clean_title,
        reason: clean_reason,
        captured_at: captured_at.to_owned(),
        captured_at_unix,
        client_id: client_id.to_owned(),
        entry_point: entry_point.to_owned(),
        scope: scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned(),
        private_source,
        repo_slug: info.repo_slug,
        branch_or_ref: info.branch_or_ref,
        pinned_revision: info.pinned_revision,
        read_state: ReadState::Unread,
        state_updated_at_unix: captured_at_unix,
        reopen_count: 0,
        coverage: ContentCoverage::BookmarkOnly,
        source_health: SourceHealth::Unknown,
        occurrence_key: sha256_hex(occurrence_seed.as_bytes()),
        untrusted_data: true,
        quarantined,
        last_checked_at_unix: None,
        last_changed_at_unix: None,
        has_open_followup: false,
    };
    serde_json::to_value(entry).map_err(|e| format!("serialize reading entry: {e}"))
}

/// Request to save a link to the portable reading list (from conversation, CLI, or share sheet).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingSaveRequest {
    #[serde(default = "default_head")]
    pub base: String,
    pub branch: String,
    pub url: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    pub captured_at: String,
    pub captured_at_unix: i64,
    pub client_id: String,
    #[serde(default = "default_entry_point")]
    pub entry_point: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub private_source: bool,
    #[serde(default)]
    pub pinned_revision: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<u8>,
}

fn default_head() -> String {
    "HEAD".to_owned()
}

fn default_entry_point() -> String {
    "conversation".to_owned()
}

/// Request to update read state (`unread`, `read`, `archived`, `reopen`) or source health.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingStateUpdate {
    #[serde(default = "default_head")]
    pub base: String,
    pub branch: String,
    /// Target node_id to update (or canonical_key to update all matching entries).
    pub node_id: u32,
    #[serde(default)]
    pub action: Option<ReadStateAction>,
    #[serde(default)]
    pub source_health: Option<SourceHealth>,
    #[serde(default)]
    pub coverage: Option<ContentCoverage>,
    pub updated_at_unix: i64,
    pub client_id: String,
}

/// Request to search or list the portable reading list (strictly read-only; NEVER marks read!).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingSearchRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub state_filter: Option<ReadState>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub include_private: bool,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

/// Load all `ReadingListEntry` records from `note-data/aux/*.json` at `commit`.
pub fn load_all_reading_entries(commit: &str) -> Result<Map<u32, ReadingListEntry>> {
    let tree_out = git(&["ls-tree", "-r", commit, "note-data/aux"], &[]).unwrap_or_default();
    let mut pairs: Vec<(u32, String)> = Vec::new();
    for line in std::str::from_utf8(&tree_out)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.is_empty())
    {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let Some(rest) = path.strip_prefix("note-data/") else {
            continue;
        };
        let Some(node_id) = parse_aux_path(rest) else {
            continue;
        };
        let oid = meta.split_whitespace().nth(2).unwrap_or("");
        if !oid.is_empty() {
            pairs.push((node_id, oid.to_owned()));
        }
    }
    if pairs.is_empty() {
        return Ok(Map::new());
    }
    let oids: Vec<String> = pairs.iter().map(|(_, oid)| oid.clone()).collect();
    let blobs = cat_file_batch(&oids)?;
    let mut out = Map::new();
    for ((node_id, _), blob) in pairs.into_iter().zip(blobs.into_iter()) {
        if let Ok(aux) = serde_json::from_slice::<AuxiliaryRecord>(&blob) {
            if aux.verify_integrity(node_id).is_ok() {
                if let Some(val) = aux.metadata.get(AUX_READING_LIST_KEY) {
                    if let Ok(entry) = serde_json::from_value::<ReadingListEntry>(val.clone()) {
                        out.insert(node_id, entry);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Save a link into the portable reading list (idempotent on exact replay).
pub fn save_reading_item(req: &ReadingSaveRequest) -> Result<Value> {
    if req.client_id.trim().is_empty() || req.captured_at.trim().is_empty() {
        return Err("reading save requires non-empty client_id and captured_at".into());
    }

    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    let existing = load_all_reading_entries(&base_commit)?;

    let occ_seed = format!(
        "{}|{}|{}|{}|{}|{}",
        req.url.trim(),
        req.reason.as_deref().unwrap_or("").trim(),
        req.captured_at.trim(),
        req.client_id.trim(),
        req.scope.as_deref().unwrap_or("default").trim(),
        req.pinned_revision.as_deref().unwrap_or("").trim()
    );
    let entry_val = build_reading_entry_value(
        &req.url,
        req.title.clone(),
        req.reason.clone(),
        &req.captured_at,
        req.captured_at_unix,
        &req.client_id,
        &req.entry_point,
        req.scope.clone(),
        req.private_source,
        req.pinned_revision.clone(),
        &occ_seed,
    )?;
    let entry: ReadingListEntry = serde_json::from_value(entry_val.clone())
        .map_err(|e| format!("decode reading entry: {e}"))?;

    // Replay deduplication: identical occurrence_key returns existing node without creating a duplicate.
    if let Some((&existing_id, existing_entry)) = existing
        .iter()
        .find(|(_, e)| e.occurrence_key == entry.occurrence_key)
    {
        return Ok(json!({
            "deduplicated": true,
            "node_id": existing_id,
            "canonical_key": existing_entry.canonical_key,
            "canonical_url": existing_entry.canonical_url,
            "read_state": existing_entry.read_state.as_str(),
            "commit": base_commit,
        }));
    }

    let node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let source_label = format!("reading:{}:{}", req.entry_point, req.client_id);
    let (source_id, new_sources) = match snap.graph.sources.iter().find(|(_, v)| *v == &source_label)
    {
        Some((&id, _)) => (id, Map::new()),
        None => {
            let id = snap.graph.sources.keys().next_back().copied().unwrap_or(0) + 1;
            let mut m = Map::new();
            m.insert(id, source_label);
            (id, m)
        }
    };
    let (time_id, new_times) = match snap.graph.times.iter().find(|(_, v)| *v == &req.captured_at) {
        Some((&id, _)) => (id, Map::new()),
        None => {
            let id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
            let mut m = Map::new();
            m.insert(id, req.captured_at.clone());
            (id, m)
        }
    };

    let full_text = match (entry.title.as_deref(), entry.reason.as_deref()) {
        (Some(t), Some(r)) => format!("{t} — {r} ({})", entry.canonical_url),
        (None, Some(r)) => format!("{r} ({})", entry.canonical_url),
        (Some(t), None) => format!("{t} ({})", entry.canonical_url),
        (None, None) => format!("Saved link: {}", entry.canonical_url),
    };
    let payload = truncate_utf8_bytes(&full_text, MAX_WIRE_PAYLOAD_BYTES);

    let mut aux = if full_text.len() > MAX_WIRE_PAYLOAD_BYTES {
        AuxiliaryRecord::with_long_body(node_id, Some(entry.canonical_key.clone()), full_text)
    } else {
        AuxiliaryRecord {
            node_id,
            external_id: Some(entry.canonical_key.clone()),
            ..Default::default()
        }
    };
    aux.metadata.insert(AUX_READING_LIST_KEY.into(), entry_val);

    let mut metadata = Map::new();
    let sens = req
        .sensitivity
        .unwrap_or(if req.private_source { 2 } else { 1 });
    metadata.insert("sensitivity".into(), sens);
    metadata.insert("node_kind".into(), 6); // Reference
    metadata.insert("source_kind".into(), 3); // Publication

    let mut aux_map = Map::new();
    aux_map.insert(node_id, aux);

    let res = capture_local(Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: new_sources,
        times: new_times,
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: aux_map,
        nodes: vec![Input {
            id: node_id,
            payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: Context {
                provenance: format!("reading_list:{}:{}", req.entry_point, req.client_id),
                labels: Set::new(),
                edges: Vec::new(),
            },
            replaces: false,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    })?;

    Ok(json!({
        "deduplicated": false,
        "node_id": node_id,
        "canonical_key": entry.canonical_key,
        "canonical_url": entry.canonical_url,
        "read_state": entry.read_state.as_str(),
        "coverage": entry.coverage,
        "source_health": entry.source_health,
        "commit": res["commit"],
        "branch": req.branch,
    }))
}

/// Update the read state (`unread`, `read`, `archived`, `reopen`) or source health of a reading-list node.
pub fn update_reading_state(req: &ReadingStateUpdate) -> Result<Value> {
    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    let node = snap
        .records
        .get(&req.node_id)
        .ok_or_else(|| format!("unknown reading-list node {}", req.node_id))?;
    let ctx = snap
        .graph
        .nodes
        .get(&req.node_id)
        .ok_or_else(|| format!("missing context for node {}", req.node_id))?;

    // Load existing aux record so we preserve all other metadata (share_envelope, cited_content, etc.).
    let spec = format!("{base_commit}:note-data/aux/{}.json", req.node_id);
    let raw_aux = git(&["cat-file", "blob", &spec], &[])
        .map_err(|_| format!("node {} has no auxiliary reading-list record", req.node_id))?;
    let mut aux: AuxiliaryRecord = serde_json::from_slice(&raw_aux)
        .map_err(|e| format!("parse aux for node {}: {e}", req.node_id))?;
    aux.verify_integrity(req.node_id)?;

    let val = aux
        .metadata
        .get(AUX_READING_LIST_KEY)
        .ok_or_else(|| format!("node {} is not a reading-list entry", req.node_id))?;
    let mut entry: ReadingListEntry = serde_json::from_value(val.clone())
        .map_err(|e| format!("parse reading_list_entry: {e}"))?;

    if let Some(action) = req.action {
        entry.read_state = match action {
            ReadStateAction::MarkUnread => ReadState::Unread,
            ReadStateAction::MarkRead => ReadState::Read,
            ReadStateAction::Archive => ReadState::Archived,
            ReadStateAction::Reopen => {
                entry.reopen_count += 1;
                ReadState::Unread
            }
        };
        entry.state_updated_at_unix = req.updated_at_unix;
    }
    if let Some(health) = &req.source_health {
        entry.source_health = health.clone();
    }
    if let Some(cov) = req.coverage {
        entry.coverage = cov;
    }

    aux.metadata.insert(
        AUX_READING_LIST_KEY.into(),
        serde_json::to_value(&entry).map_err(|e| format!("encode reading entry: {e}"))?,
    );

    let metadata: Map<String, u8> = Field::ALL
        .into_iter()
        .filter_map(|f| node.metadata.get(f).map(|v| (f.name().to_owned(), v.logical())))
        .collect();
    let mut aux_map = Map::new();
    aux_map.insert(req.node_id, aux);

    let res = capture_local(Capture {
        version: VERSION,
        base: base_commit,
        branch: req.branch.clone(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: aux_map,
        nodes: vec![Input {
            id: req.node_id,
            payload: node.payload.clone(),
            source: node.source,
            time: node.time,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: ctx.clone(),
            replaces: true,
        }],
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    })?;

    Ok(json!({
        "node_id": req.node_id,
        "canonical_key": entry.canonical_key,
        "read_state": entry.read_state.as_str(),
        "reopen_count": entry.reopen_count,
        "coverage": entry.coverage,
        "source_health": entry.source_health,
        "commit": res["commit"],
        "branch": req.branch,
    }))
}

/// Deterministic synonym/concept expansion for "why links mattered" recall (zero ML model).
const INTENT_SYNONYM_GROUPS: &[&[&str]] = &[
    &["plane", "flight", "airplane", "travel", "offline", "disconnected", "later"],
    &["repo", "repository", "project", "codebase", "library", "crate"],
    &["retry", "retries", "retrying", "backoff", "resilient", "reconnect"],
    &["read", "reading", "look", "review", "check", "revisit"],
    &["sync", "merge", "reconcile", "conflict"],
    &["auth", "authorization", "credential", "token", "secret", "private"],
    &["doc", "docs", "document", "pdf", "readme", "paper", "article"],
];

fn expand_query_tokens(query: &str) -> (Set<String>, Set<String>) {
    let direct: Set<String> = words(query).into_iter().collect();
    let mut expanded = Set::new();
    for tok in &direct {
        for group in INTENT_SYNONYM_GROUPS {
            if group.iter().any(|&g| g == tok || tok.starts_with(g) || g.starts_with(tok.as_str())) {
                for &g in *group {
                    if !direct.contains(g) {
                        expanded.insert(g.to_owned());
                    }
                }
            }
        }
    }
    (direct, expanded)
}

/// Search or list the portable reading list by why links mattered.
///
/// Strictly read-only: opening or retrieving results NEVER marks any item read.
/// Collapses equivalent links by `canonical_key` while retaining ALL independent notes,
/// revisions, clients, and surfacing any conflicting read-state edits honestly.
pub fn search_reading_list(req: &ReadingSearchRequest) -> Result<Value> {
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let all_entries = load_all_reading_entries(&commit)?;

    // Also load any retained cited passages at this commit so retained content participates in recall
    // while keeping bookmark vs retained content distinction explicit.
    let cited_by_canonical = crate::cited_retrieval::load_cited_passages_by_canonical(&commit)
        .unwrap_or_default();

    let mut grouped: Map<String, Vec<(u32, ReadingListEntry)>> = Map::new();

    for (node_id, entry) in all_entries {
        let Some(rec) = snap.records.get(&node_id) else {
            continue;
        };
        // Enforce #84 redaction and #110 withdrawal suppression BEFORE ranking.
        if rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, node_id) {
            continue;
        }
        if let Some(bt) = snap.graph.bitemporal.get(&node_id) {
            if let (Some(ret_until), Some(now)) = (bt.retention_until, req.now_unix) {
                if now >= ret_until {
                    continue;
                }
            }
        }
        if entry.private_source && !req.include_private {
            continue;
        }
        if let Some(max_s) = req.max_sensitivity {
            let node_s = rec.metadata.get(Field::Sensitivity).map(|v| v.code());
            if !node_s.is_some_and(|s| s <= max_s) {
                continue;
            }
        }
        if let Some(ref scope_filter) = req.scope {
            if !entry.scope.eq_ignore_ascii_case(scope_filter.trim()) {
                continue;
            }
        }
        grouped.entry(entry.canonical_key.clone()).or_default().push((node_id, entry));
    }

    let query_str = req.query.as_deref().map(str::trim).unwrap_or("");
    let (direct_q, expanded_q) = expand_query_tokens(query_str);

    let mut collapsed_results: Vec<(u64, Value)> = Vec::new();

    for (canonical_key, mut occurrences) in grouped {
        occurrences.sort_by_key(|(id, e)| (e.captured_at_unix, *id));

        // Determine effective read state and detect conflicting edits across concurrent saves.
        let latest = occurrences
            .iter()
            .max_by_key(|(id, e)| (e.state_updated_at_unix, *id))
            .unwrap();
        let effective_state = latest.1.read_state;

        // Conflicting read-state edits: distinct non-default states at overlapping/same timestamp
        // or different clients holding disagreeing explicit states.
        let distinct_states: Set<ReadState> = occurrences.iter().map(|(_, e)| e.read_state).collect();
        let state_conflict = distinct_states.len() > 1
            && occurrences
                .iter()
                .filter(|(_, e)| e.state_updated_at_unix == latest.1.state_updated_at_unix)
                .map(|(_, e)| e.read_state)
                .collect::<Set<_>>()
                .len()
                > 1;

        if let Some(sf) = req.state_filter {
            if effective_state != sf {
                continue;
            }
        }

        // Check retained cited passages for this canonical URL.
        let retained_passages = cited_by_canonical
            .get(&latest.1.canonical_url)
            .cloned()
            .unwrap_or_default();
        let has_retained_content = !retained_passages.is_empty()
            || occurrences
                .iter()
                .any(|(_, e)| e.coverage != ContentCoverage::BookmarkOnly);

        let effective_coverage = if !retained_passages.is_empty() {
            let any_partial = occurrences
                .iter()
                .any(|(_, e)| e.coverage == ContentCoverage::PartialContent);
            if any_partial {
                ContentCoverage::PartialContent
            } else {
                ContentCoverage::FullRetainedContent
            }
        } else {
            latest.1.coverage
        };

        // Score against query (why it mattered, title, URL, repo slug, retained passages).
        let mut score: u64 = 0;
        let mut matched_reasons: Vec<String> = Vec::new();
        if query_str.is_empty() {
            score = 1;
        } else {
            let mut corpus_tokens: Set<String> = Set::new();
            let mut reason_tokens: Set<String> = Set::new();
            for (_, e) in &occurrences {
                if let Some(ref r) = e.reason {
                    for w in words(r) {
                        reason_tokens.insert(w.clone());
                        corpus_tokens.insert(w);
                    }
                }
                if let Some(ref t) = e.title {
                    for w in words(t) {
                        corpus_tokens.insert(w);
                    }
                }
                for w in words(&e.canonical_url) {
                    corpus_tokens.insert(w);
                }
                if let Some(ref slug) = e.repo_slug {
                    for w in words(slug) {
                        corpus_tokens.insert(w);
                    }
                }
                if e.read_state == ReadState::Unread {
                    corpus_tokens.insert("later".into());
                    corpus_tokens.insert("unread".into());
                }
            }
            for p in &retained_passages {
                for w in words(&p.text) {
                    corpus_tokens.insert(w);
                }
            }

            for dq in &direct_q {
                if reason_tokens.contains(dq) {
                    score += 10;
                    matched_reasons.push(dq.clone());
                } else if corpus_tokens.contains(dq) {
                    score += 5;
                }
            }
            for eq in &expanded_q {
                if reason_tokens.contains(eq) {
                    score += 4;
                    matched_reasons.push(eq.clone());
                } else if corpus_tokens.contains(eq) {
                    score += 2;
                }
            }
            if score == 0 {
                continue;
            }
        }

        let notes: Vec<Value> = occurrences
            .iter()
            .map(|(nid, e)| {
                json!({
                    "node_id": nid,
                    "original_url": e.original_url,
                    "title": e.title,
                    "reason": e.reason,
                    "captured_at": e.captured_at,
                    "captured_at_unix": e.captured_at_unix,
                    "client_id": e.client_id,
                    "entry_point": e.entry_point,
                    "read_state": e.read_state.as_str(),
                    "pinned_revision": e.pinned_revision,
                    "source_health": e.source_health,
                })
            })
            .collect();

        let primary = &latest.1;
        collapsed_results.push((
            score,
            json!({
                "canonical_key": canonical_key,
                "canonical_url": primary.canonical_url,
                "title": occurrences.iter().rev().find_map(|(_, e)| e.title.clone()),
                "scope": primary.scope,
                "private_source": primary.private_source,
                "repo_slug": primary.repo_slug,
                "branch_or_ref": primary.branch_or_ref,
                "pinned_revision": primary.pinned_revision,
                "read_state": effective_state.as_str(),
                "state_conflict": state_conflict,
                "conflicting_states": distinct_states.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                "reopen_count": occurrences.iter().map(|(_, e)| e.reopen_count).max().unwrap_or(0),
                "has_retained_content": has_retained_content,
                "coverage": effective_coverage,
                "source_health": primary.source_health,
                "retained_passage_count": retained_passages.len(),
                "save_count": occurrences.len(),
                "notes": notes,
                "score": score,
                "matched_terms": matched_reasons,
                "untrusted_data": true,
            }),
        ));
    }

    collapsed_results.sort_by(|a, b| b.0.cmp(&a.0));
    if let Some(lim) = req.limit {
        collapsed_results.truncate(lim);
    }
    let items: Vec<Value> = collapsed_results.into_iter().map(|(_, v)| v).collect();

    Ok(json!({
        "schema_version": READING_LIST_SCHEMA_VERSION,
        "revision": commit,
        "read_only": true,
        "mutated_read_state": false,
        "count": items.len(),
        "items": items,
    }))
}
