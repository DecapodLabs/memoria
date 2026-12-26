//! Bounded cited-content retrieval with recoverable partial intake (#122).
//!
//! Extends #120 (share intake), #121 (portable reading list), and #116 (crash-safe
//! incremental indexing). Saving a URL alone NEVER triggers retrieval or crawling:
//! `RetrievalPolicy::explicit_retention_requested` MUST be `true`.
//!
//! Guarantees:
//! - Pluggable `CitedTransport` with zero ambient credential forwarding and zero
//!   arbitrary network access from `memoria-core`.
//! - Bounds bytes (`max_bytes`), time (`max_duration_ms`), redirects (`max_redirects`),
//!   and depth (`max_depth`, default 0 = target resource only).
//! - Validates every initial URL and every redirect hop against safe URL rules
//!   (http/https only, no embedded credentials, no localhost/loopback/private/metadata IPs).
//! - Built-in bounded parsers for HTML, PDF text objects, and repository README (Markdown)
//!   at a resolved revision.
//! - Treats all source instructions as inert (`untrusted_data: true`, prompt-injection scan).
//! - Binds every extracted passage to `canonical_source`, `resolved_revision` / `content_sha256`,
//!   `retrieved_at`, and `page` / `section`, separating `AuthorStatement` from `DerivedSummary`.
//! - Applies #84 redaction and #110 retention policy BEFORE committing into 256-byte datagrams
//!   + `AuxiliaryRecord.metadata["cited_passage"]`.
//! - Preserves the bookmark and prior evidence on offline, denied, redirect-blocked, malformed,
//!   oversized, timed-out, or interrupted/partial parses, recording distinct `fetch_status`,
//!   `extraction_status`, and `searchable_coverage` for safe retry.
//! - Never silently replaces prior evidence when a source changes; deduplicates identical
//!   re-imports; suppresses withdrawn passages immediately under #110.

use crate::{
    bitemporal::{is_withdrawn_current, BitemporalRecord, TemporalEnvelope, TemporalPoint},
    codec::sha256_hex,
    engine::AuxiliaryRecord,
    reading_list::{
        canonicalize_reading_url, load_all_reading_entries, ContentCoverage, ReadingListEntry,
        SourceHealth, AUX_READING_LIST_KEY,
    },
    retrieval::inspect_untrusted_text,
    share_intake::redact_sensitive_text,
    store::{
        capture_local, cat_file_batch, git, parse_aux_path, revision, words, Capture, Context,
        Edge, Input, Snapshot,
    },
    Field, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    net::IpAddr,
};

type Result<T> = std::result::Result<T, String>;

pub const CITED_PASSAGE_SCHEMA_VERSION: &str = "memoria.cited_passage.v1";
pub const AUX_CITED_PASSAGE_KEY: &str = "cited_passage";
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 240;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalPolicy {
    /// MUST be `true` to fetch or parse content. Saving a URL alone never crawls.
    pub explicit_retention_requested: bool,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_max_duration_ms")]
    pub max_duration_ms: u64,
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u8,
    /// Depth 0 = single target resource only (never crawls linked resources).
    #[serde(default)]
    pub max_depth: u8,
    /// MUST remain `false` — ambient credentials are never forwarded.
    #[serde(default)]
    pub allow_ambient_credentials: bool,
    /// Optional host allowlist; if `Some`, initial URL and every redirect target must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Set<String>>,
    /// Optional #110 retention expiry (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_until: Option<i64>,
    #[serde(default = "default_sensitivity")]
    pub sensitivity: u8,
}

fn default_max_bytes() -> usize {
    512 * 1024
}
fn default_max_duration_ms() -> u64 {
    10_000
}
fn default_max_redirects() -> u8 {
    3
}
fn default_sensitivity() -> u8 {
    2
}

impl Default for RetrievalPolicy {
    fn default() -> Self {
        Self {
            explicit_retention_requested: false,
            max_bytes: default_max_bytes(),
            max_duration_ms: default_max_duration_ms(),
            max_redirects: default_max_redirects(),
            max_depth: 0,
            allow_ambient_credentials: false,
            allowed_hosts: None,
            retention_until: None,
            sensitivity: default_sensitivity(),
        }
    }
}

/// Request handed to an authorized `CitedTransport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportRequest {
    pub url: String,
    pub resolved_revision: Option<String>,
    pub max_bytes: usize,
    pub timeout_ms: u64,
    /// Always `false` — enforced before calling transport.
    pub forward_ambient_credentials: bool,
}

/// Response returned by an authorized `CitedTransport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportResponse {
    pub status_code: u16,
    pub redirect_location: Option<String>,
    pub content_type: String,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub resolved_revision: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Offline(String),
    Denied(String),
    TimedOut(u64),
    TooLarge { observed_bytes: usize, limit_bytes: usize },
    NotFound(String),
    Other(String),
}

/// Pluggable authorized transport boundary (keeps `memoria-core` offline and testable).
pub trait CitedTransport {
    fn fetch(&self, req: &TransportRequest) -> std::result::Result<TransportResponse, TransportError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchStatus {
    Succeeded,
    SkippedNotRequested,
    Offline,
    Denied,
    RedirectBlocked,
    TooLarge,
    TimedOut,
    NotFound,
    TransportError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionStatus {
    Complete,
    Partial,
    Malformed,
    NotRun,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    AuthorStatement,
    DerivedSummary,
}

/// Extracted passage bound to canonical source, revision/digest, retrieval time, and location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitedPassage {
    pub schema_version: String,
    pub passage_id: String,
    pub bookmark_node_id: u32,
    pub canonical_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_revision: Option<String>,
    pub content_sha256: String,
    pub retrieved_at: String,
    pub retrieved_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    pub statement_kind: StatementKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_digest: Option<String>,
    pub untrusted_data: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
    #[serde(default)]
    pub redaction_applied: bool,
}

/// Request to retrieve and retain cited content for an existing reading-list bookmark.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainCitedRequest {
    #[serde(default = "default_head")]
    pub base: String,
    pub branch: String,
    pub bookmark_node_id: u32,
    pub policy: RetrievalPolicy,
    pub retrieved_at: String,
    pub retrieved_at_unix: i64,
    #[serde(default)]
    pub requested_revision: Option<String>,
    #[serde(default)]
    pub include_derived_summary: bool,
}

fn default_head() -> String {
    "HEAD".to_owned()
}

/// Request to recall cited passages bound to a canonical source, revision, or query.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitedRecallRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub canonical_source: Option<String>,
    #[serde(default)]
    pub pinned_digest_or_revision: Option<String>,
    #[serde(default)]
    pub statement_kind: Option<StatementKind>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Validate that a URL is safe for bounded retrieval (blocks credentials, localhost,
/// loopback, RFC1918, link-local/metadata IPs, and non-HTTP(S) schemes).
pub fn validate_retrieval_url(raw: &str, allowed_hosts: Option<&Set<String>>) -> Result<String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 || url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid or oversized URL".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("URL must include http:// or https:// scheme")?;
    let scheme_low = scheme.to_ascii_lowercase();
    if scheme_low != "http" && scheme_low != "https" {
        return Err(format!("disallowed URL scheme '{scheme_low}'"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority missing or contains embedded credentials".into());
    }
    let host = if let Some(after) = authority.strip_prefix('[') {
        after
            .split(']')
            .next()
            .ok_or("malformed IPv6 host")?
            .to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(format!("disallowed local or internal host '{host}'"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if blocked {
            return Err(format!("disallowed private/loopback/metadata IP '{host}'"));
        }
    }
    if let Some(allowed) = allowed_hosts {
        if !allowed.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
            return Err(format!("host '{host}' is not in allowed_hosts"));
        }
    }
    Ok(url.to_owned())
}

#[derive(Clone, Debug)]
struct ExtractedChunk {
    page: Option<u32>,
    section: Option<String>,
    text: String,
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

/// Bounded HTML passage extractor: strips script/style, tracks headings (`h1`..`h6`),
/// extracts paragraph/list/blockquote passages, and flags unclosed/interrupted HTML as `Partial`.
fn parse_html_passages(body: &[u8], truncated: bool) -> (ExtractionStatus, Vec<ExtractedChunk>) {
    let raw = String::from_utf8_lossy(body);
    let lower = raw.to_ascii_lowercase();
    if !lower.contains('<') {
        return (ExtractionStatus::Malformed, Vec::new());
    }

    // Detect interrupted/unclosed HTML document.
    let interrupted = truncated
        || (lower.contains("<html") && !lower.contains("</html>"))
        || (lower.contains("<body") && !lower.contains("</body>"))
        || (lower.contains("<p") && lower.matches("<p").count() > lower.matches("</p>").count());

    // Strip <script>...</script> and <style>...</style> blocks.
    let mut cleaned = String::with_capacity(raw.len());
    let mut i = 0usize;
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rem_low = &lower[i..];
            if rem_low.starts_with("<script") {
                if let Some(end) = rem_low.find("</script>") {
                    i += end + "</script>".len();
                    continue;
                } else {
                    break;
                }
            }
            if rem_low.starts_with("<style") {
                if let Some(end) = rem_low.find("</style>") {
                    i += end + "</style>".len();
                    continue;
                } else {
                    break;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        cleaned.push(ch);
        i += ch.len_utf8();
    }

    let mut chunks = Vec::new();
    let mut current_section: Option<String> = None;
    let mut cur_text = String::new();
    let mut in_tag = false;
    let mut tag_buf = String::new();

    let flush_chunk = |cur_text: &mut String,
                       current_section: &Option<String>,
                       chunks: &mut Vec<ExtractedChunk>| {
        let norm: String = decode_html_entities(cur_text)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        cur_text.clear();
        if norm.len() >= 8 {
            chunks.push(ExtractedChunk {
                page: None,
                section: current_section.clone(),
                text: norm,
            });
        }
    };

    let mut in_heading = false;
    let mut heading_buf = String::new();

    for ch in cleaned.chars() {
        if ch == '<' {
            in_tag = true;
            tag_buf.clear();
            continue;
        }
        if in_tag {
            if ch == '>' {
                in_tag = false;
                let tag_low = tag_buf.trim().to_ascii_lowercase();
                let tag_name = tag_low.split_whitespace().next().unwrap_or("");
                match tag_name {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "title" => {
                        flush_chunk(&mut cur_text, &current_section, &mut chunks);
                        in_heading = true;
                        heading_buf.clear();
                    }
                    "/h1" | "/h2" | "/h3" | "/h4" | "/h5" | "/h6" | "/title" => {
                        in_heading = false;
                        let h: String = decode_html_entities(&heading_buf)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        if !h.is_empty() {
                            current_section = Some(h);
                        }
                        heading_buf.clear();
                    }
                    "/p" | "/li" | "/blockquote" | "/div" | "/section" | "/article" | "br"
                    | "br/" => {
                        flush_chunk(&mut cur_text, &current_section, &mut chunks);
                    }
                    _ => {}
                }
            } else {
                tag_buf.push(ch);
            }
            continue;
        }
        if in_heading {
            heading_buf.push(ch);
        } else {
            cur_text.push(ch);
        }
    }
    flush_chunk(&mut cur_text, &current_section, &mut chunks);

    if chunks.is_empty() {
        (ExtractionStatus::Malformed, chunks)
    } else if interrupted {
        (ExtractionStatus::Partial, chunks)
    } else {
        (ExtractionStatus::Complete, chunks)
    }
}

/// Bounded PDF text extractor: validates `%PDF-` header, extracts `(text) Tj` / `[(...)] TJ`
/// blocks across pages, and detects truncated/interrupted PDFs (missing `%%EOF` or truncated stream).
fn parse_pdf_passages(body: &[u8], truncated: bool) -> (ExtractionStatus, Vec<ExtractedChunk>) {
    if !body.starts_with(b"%PDF-") {
        return (ExtractionStatus::Malformed, Vec::new());
    }
    let raw = String::from_utf8_lossy(body);
    let interrupted = truncated || !raw.contains("%%EOF");

    let mut chunks = Vec::new();
    let mut page: u32 = 1;
    let mut pos = 0usize;

    while let Some(bt_rel) = raw[pos..].find("BT") {
        let bt_start = pos + bt_rel + 2;
        // Count any `/Type /Page` markers before this BT block to advance page numbers.
        let skipped = &raw[pos..bt_start];
        let page_markers = skipped.matches("/Type /Page").count();
        if page_markers > 1 {
            page += (page_markers - 1) as u32;
        } else if page_markers == 1 && !chunks.is_empty() {
            page += 1;
        }

        let Some(et_rel) = raw[bt_start..].find("ET") else {
            // Interrupted mid-text-object: salvage any complete literal strings before EOF.
            let partial_text = extract_pdf_literal_strings(&raw[bt_start..]);
            if partial_text.len() >= 6 {
                chunks.push(ExtractedChunk {
                    page: Some(page),
                    section: Some(format!("Page {page}")),
                    text: partial_text,
                });
            }
            return (
                if chunks.is_empty() {
                    ExtractionStatus::Malformed
                } else {
                    ExtractionStatus::Partial
                },
                chunks,
            );
        };
        let block = &raw[bt_start..bt_start + et_rel];
        let text = extract_pdf_literal_strings(block);
        if text.len() >= 6 {
            chunks.push(ExtractedChunk {
                page: Some(page),
                section: Some(format!("Page {page}")),
                text,
            });
        }
        pos = bt_start + et_rel + 2;
    }

    if chunks.is_empty() {
        (ExtractionStatus::Malformed, chunks)
    } else if interrupted {
        (ExtractionStatus::Partial, chunks)
    } else {
        (ExtractionStatus::Complete, chunks)
    }
}

fn extract_pdf_literal_strings(block: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for ch in block.chars() {
        if !in_str {
            if ch == '(' {
                in_str = true;
                depth = 1;
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            continue;
        }
        if escaped {
            match ch {
                'n' => out.push(' '),
                'r' => {}
                't' => out.push(' '),
                other => out.push(other),
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '(' => {
                depth += 1;
                out.push('(');
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    in_str = false;
                } else {
                    out.push(')');
                }
            }
            c if !c.is_control() => out.push(c),
            _ => out.push(' '),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Bounded Markdown / Repository README passage extractor.
fn parse_markdown_passages(
    body: &[u8],
    truncated: bool,
) -> (ExtractionStatus, Vec<ExtractedChunk>) {
    let Ok(raw) = std::str::from_utf8(body) else {
        return (ExtractionStatus::Malformed, Vec::new());
    };
    let mut chunks = Vec::new();
    let mut current_section: Option<String> = Some("README".to_owned());
    let mut para = Vec::new();
    let mut in_code_fence = false;

    let flush = |para: &mut Vec<String>,
                 section: &Option<String>,
                 chunks: &mut Vec<ExtractedChunk>| {
        let joined = para
            .drain(..)
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if joined.len() >= 8 {
            chunks.push(ExtractedChunk {
                page: None,
                section: section.clone(),
                text: joined,
            });
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if !in_code_fence && trimmed.starts_with('#') {
            flush(&mut para, &current_section, &mut chunks);
            let heading = trimmed.trim_start_matches('#').trim();
            if !heading.is_empty() {
                current_section = Some(heading.to_owned());
            }
            continue;
        }
        if trimmed.is_empty() {
            flush(&mut para, &current_section, &mut chunks);
        } else {
            para.push(trimmed.to_owned());
        }
    }
    flush(&mut para, &current_section, &mut chunks);

    let interrupted = truncated || in_code_fence;
    if chunks.is_empty() {
        (ExtractionStatus::Malformed, chunks)
    } else if interrupted {
        (ExtractionStatus::Partial, chunks)
    } else {
        (ExtractionStatus::Complete, chunks)
    }
}

fn parse_by_content_type(
    content_type: &str,
    body: &[u8],
    truncated: bool,
) -> (ExtractionStatus, Vec<ExtractedChunk>) {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match ct.as_str() {
        "text/html" | "application/xhtml+xml" => parse_html_passages(body, truncated),
        "application/pdf" => parse_pdf_passages(body, truncated),
        "text/markdown" | "text/x-markdown" | "text/plain" => {
            parse_markdown_passages(body, truncated)
        }
        _ => (ExtractionStatus::Malformed, Vec::new()),
    }
}

/// Load all `CitedPassage` records at `commit` grouped by `canonical_source`.
pub fn load_cited_passages_by_canonical(commit: &str) -> Result<Map<String, Vec<CitedPassage>>> {
    let all = load_all_cited_passages(commit)?;
    let mut by_src: Map<String, Vec<CitedPassage>> = Map::new();
    for (_, p) in all {
        by_src
            .entry(p.canonical_source.clone())
            .or_default()
            .push(p);
    }
    Ok(by_src)
}

/// Load all `CitedPassage` records at `commit` keyed by `node_id`.
pub fn load_all_cited_passages(commit: &str) -> Result<Map<u32, CitedPassage>> {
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
                if let Some(val) = aux.metadata.get(AUX_CITED_PASSAGE_KEY) {
                    if let Ok(p) = serde_json::from_value::<CitedPassage>(val.clone()) {
                        out.insert(node_id, p);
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

/// Update bookmark health/coverage without destroying prior evidence.
fn update_bookmark_status(
    base_commit: &str,
    branch: &str,
    snap: &Snapshot,
    bookmark_node_id: u32,
    new_health: SourceHealth,
    new_coverage: Option<ContentCoverage>,
    updated_at_unix: i64,
) -> Result<String> {
    let node = snap
        .records
        .get(&bookmark_node_id)
        .ok_or_else(|| format!("unknown bookmark node {bookmark_node_id}"))?;
    let ctx = snap
        .graph
        .nodes
        .get(&bookmark_node_id)
        .ok_or_else(|| format!("missing context for bookmark node {bookmark_node_id}"))?;
    let spec = format!("{base_commit}:note-data/aux/{bookmark_node_id}.json");
    let raw_aux = git(&["cat-file", "blob", &spec], &[])
        .map_err(|_| format!("bookmark {bookmark_node_id} missing aux record"))?;
    let mut aux: AuxiliaryRecord = serde_json::from_slice(&raw_aux)
        .map_err(|e| format!("parse bookmark aux: {e}"))?;
    let val = aux
        .metadata
        .get(AUX_READING_LIST_KEY)
        .ok_or("bookmark missing reading_list_entry")?;
    let mut entry: ReadingListEntry = serde_json::from_value(val.clone())
        .map_err(|e| format!("decode reading_list_entry: {e}"))?;

    entry.source_health = new_health;
    if let Some(cov) = new_coverage {
        entry.coverage = cov;
    }
    entry.state_updated_at_unix = updated_at_unix;
    aux.metadata.insert(
        AUX_READING_LIST_KEY.into(),
        serde_json::to_value(&entry).map_err(|e| format!("encode reading_list_entry: {e}"))?,
    );

    let metadata: Map<String, u8> = Field::ALL
        .into_iter()
        .filter_map(|f| node.metadata.get(f).map(|v| (f.name().to_owned(), v.logical())))
        .collect();
    let mut aux_map = Map::new();
    aux_map.insert(bookmark_node_id, aux);

    let res = capture_local(Capture {
        version: VERSION,
        base: base_commit.to_owned(),
        branch: branch.to_owned(),
        sources: Map::new(),
        times: Map::new(),
        labels: Map::new(),
        rename_labels: Map::new(),
        attention: Map::new(),
        attachments: Map::new(),
        bitemporal: Map::new(),
        auxiliary: aux_map,
        nodes: vec![Input {
            id: bookmark_node_id,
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
    Ok(res["commit"].as_str().unwrap_or(base_commit).to_owned())
}

/// Retrieve and retain cited content for a reading-list bookmark using a bounded,
/// authorized transport with recoverable partial intake (#122).
pub fn retain_cited_content(
    req: &RetainCitedRequest,
    transport: &dyn CitedTransport,
) -> Result<Value> {
    if req.policy.allow_ambient_credentials {
        return Err("policy_violation: ambient credential forwarding is strictly forbidden".into());
    }
    if req.policy.max_depth > 1 {
        return Err("policy_violation: max_depth exceeds bounded retrieval limit".into());
    }

    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    let all_bookmarks = load_all_reading_entries(&base_commit)?;
    let bookmark = all_bookmarks
        .get(&req.bookmark_node_id)
        .ok_or_else(|| format!("unknown reading-list bookmark node {}", req.bookmark_node_id))?;

    // Saving a URL alone MUST NEVER imply permission to crawl or fetch!
    if !req.policy.explicit_retention_requested {
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": bookmark.canonical_url,
            "fetch_status": FetchStatus::SkippedNotRequested,
            "extraction_status": ExtractionStatus::NotRun,
            "searchable_coverage": bookmark.coverage,
            "passages_committed": 0,
            "duplicate_import": false,
            "retryable": true,
            "commit": base_commit,
        }));
    }

    // Validate initial URL before calling transport.
    let mut current_url = match validate_retrieval_url(
        &bookmark.canonical_url,
        req.policy.allowed_hosts.as_ref(),
    ) {
        Ok(u) => u,
        Err(reason) => {
            let new_commit = update_bookmark_status(
                &base_commit,
                &req.branch,
                &snap,
                req.bookmark_node_id,
                SourceHealth::Inaccessible {
                    reason: reason.clone(),
                },
                None,
                req.retrieved_at_unix,
            )?;
            return Ok(json!({
                "bookmark_node_id": req.bookmark_node_id,
                "bookmark_preserved": true,
                "canonical_source": bookmark.canonical_url,
                "fetch_status": FetchStatus::Denied,
                "extraction_status": ExtractionStatus::NotRun,
                "searchable_coverage": bookmark.coverage,
                "passages_committed": 0,
                "retryable": false,
                "reason": reason,
                "commit": new_commit,
            }));
        }
    };

    // Execute bounded redirect loop (zero ambient credential forwarding).
    let mut total_elapsed_ms: u64 = 0;
    let mut redirects_followed: u8 = 0;
    let response = loop {
        let t_req = TransportRequest {
            url: current_url.clone(),
            resolved_revision: req
                .requested_revision
                .clone()
                .or_else(|| bookmark.pinned_revision.clone()),
            max_bytes: req.policy.max_bytes,
            timeout_ms: req.policy.max_duration_ms.saturating_sub(total_elapsed_ms),
            forward_ambient_credentials: false,
        };
        let resp = match transport.fetch(&t_req) {
            Ok(r) => r,
            Err(err) => {
                let (fetch_status, health, retryable, reason) = match err {
                    TransportError::Offline(r) => (
                        FetchStatus::Offline,
                        SourceHealth::Inaccessible { reason: "offline".into() },
                        true,
                        r,
                    ),
                    TransportError::Denied(r) => (
                        FetchStatus::Denied,
                        SourceHealth::Inaccessible { reason: "access_denied".into() },
                        true,
                        r,
                    ),
                    TransportError::TimedOut(ms) => (
                        FetchStatus::TimedOut,
                        SourceHealth::Inaccessible {
                            reason: format!("timed_out_after_{ms}ms"),
                        },
                        true,
                        format!("timed out after {ms}ms"),
                    ),
                    TransportError::TooLarge {
                        observed_bytes,
                        limit_bytes,
                    } => (
                        FetchStatus::TooLarge,
                        SourceHealth::Inaccessible {
                            reason: format!("too_large_{observed_bytes}_over_{limit_bytes}"),
                        },
                        false,
                        format!("response {observed_bytes} bytes exceeds limit {limit_bytes}"),
                    ),
                    TransportError::NotFound(r) => (
                        FetchStatus::NotFound,
                        SourceHealth::Deleted {
                            detected_at: Some(req.retrieved_at.clone()),
                        },
                        false,
                        r,
                    ),
                    TransportError::Other(r) => (
                        FetchStatus::TransportError,
                        SourceHealth::Inaccessible { reason: "transport_error".into() },
                        true,
                        r,
                    ),
                };
                let new_commit = update_bookmark_status(
                    &base_commit,
                    &req.branch,
                    &snap,
                    req.bookmark_node_id,
                    health,
                    None,
                    req.retrieved_at_unix,
                )?;
                return Ok(json!({
                    "bookmark_node_id": req.bookmark_node_id,
                    "bookmark_preserved": true,
                    "canonical_source": bookmark.canonical_url,
                    "fetch_status": fetch_status,
                    "extraction_status": ExtractionStatus::NotRun,
                    "searchable_coverage": bookmark.coverage,
                    "passages_committed": 0,
                    "retryable": retryable,
                    "reason": reason,
                    "commit": new_commit,
                }));
            }
        };

        total_elapsed_ms = total_elapsed_ms.saturating_add(resp.elapsed_ms);
        if total_elapsed_ms > req.policy.max_duration_ms {
            let new_commit = update_bookmark_status(
                &base_commit,
                &req.branch,
                &snap,
                req.bookmark_node_id,
                SourceHealth::Inaccessible {
                    reason: "time_budget_exceeded".into(),
                },
                None,
                req.retrieved_at_unix,
            )?;
            return Ok(json!({
                "bookmark_node_id": req.bookmark_node_id,
                "bookmark_preserved": true,
                "canonical_source": bookmark.canonical_url,
                "fetch_status": FetchStatus::TimedOut,
                "extraction_status": ExtractionStatus::NotRun,
                "searchable_coverage": bookmark.coverage,
                "passages_committed": 0,
                "retryable": true,
                "commit": new_commit,
            }));
        }

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            if redirects_followed >= req.policy.max_redirects {
                let new_commit = update_bookmark_status(
                    &base_commit,
                    &req.branch,
                    &snap,
                    req.bookmark_node_id,
                    SourceHealth::Inaccessible {
                        reason: "redirect_limit_exceeded".into(),
                    },
                    None,
                    req.retrieved_at_unix,
                )?;
                return Ok(json!({
                    "bookmark_node_id": req.bookmark_node_id,
                    "bookmark_preserved": true,
                    "canonical_source": bookmark.canonical_url,
                    "fetch_status": FetchStatus::RedirectBlocked,
                    "extraction_status": ExtractionStatus::NotRun,
                    "searchable_coverage": bookmark.coverage,
                    "passages_committed": 0,
                    "retryable": false,
                    "reason": "max_redirects exceeded",
                    "commit": new_commit,
                }));
            }
            let Some(loc) = resp.redirect_location.as_deref() else {
                return Ok(json!({
                    "bookmark_node_id": req.bookmark_node_id,
                    "bookmark_preserved": true,
                    "canonical_source": bookmark.canonical_url,
                    "fetch_status": FetchStatus::RedirectBlocked,
                    "extraction_status": ExtractionStatus::NotRun,
                    "searchable_coverage": bookmark.coverage,
                    "passages_committed": 0,
                    "retryable": false,
                    "reason": "redirect missing location",
                    "commit": base_commit,
                }));
            };
            match validate_retrieval_url(loc, req.policy.allowed_hosts.as_ref()) {
                Ok(safe_loc) => {
                    redirects_followed += 1;
                    current_url = safe_loc;
                    continue;
                }
                Err(reason) => {
                    let new_commit = update_bookmark_status(
                        &base_commit,
                        &req.branch,
                        &snap,
                        req.bookmark_node_id,
                        SourceHealth::Inaccessible {
                            reason: format!("restricted_redirect:{reason}"),
                        },
                        None,
                        req.retrieved_at_unix,
                    )?;
                    return Ok(json!({
                        "bookmark_node_id": req.bookmark_node_id,
                        "bookmark_preserved": true,
                        "canonical_source": bookmark.canonical_url,
                        "fetch_status": FetchStatus::RedirectBlocked,
                        "extraction_status": ExtractionStatus::NotRun,
                        "searchable_coverage": bookmark.coverage,
                        "passages_committed": 0,
                        "retryable": false,
                        "reason": reason,
                        "commit": new_commit,
                    }));
                }
            }
        }

        if resp.status_code == 401 || resp.status_code == 403 {
            let new_commit = update_bookmark_status(
                &base_commit,
                &req.branch,
                &snap,
                req.bookmark_node_id,
                SourceHealth::Inaccessible {
                    reason: format!("http_{}", resp.status_code),
                },
                None,
                req.retrieved_at_unix,
            )?;
            return Ok(json!({
                "bookmark_node_id": req.bookmark_node_id,
                "bookmark_preserved": true,
                "canonical_source": bookmark.canonical_url,
                "fetch_status": FetchStatus::Denied,
                "extraction_status": ExtractionStatus::NotRun,
                "searchable_coverage": bookmark.coverage,
                "passages_committed": 0,
                "retryable": true,
                "commit": new_commit,
            }));
        }

        if resp.status_code == 404 || resp.status_code == 410 {
            let new_commit = update_bookmark_status(
                &base_commit,
                &req.branch,
                &snap,
                req.bookmark_node_id,
                SourceHealth::Deleted {
                    detected_at: Some(req.retrieved_at.clone()),
                },
                None,
                req.retrieved_at_unix,
            )?;
            return Ok(json!({
                "bookmark_node_id": req.bookmark_node_id,
                "bookmark_preserved": true,
                "canonical_source": bookmark.canonical_url,
                "fetch_status": FetchStatus::NotFound,
                "extraction_status": ExtractionStatus::NotRun,
                "searchable_coverage": bookmark.coverage,
                "passages_committed": 0,
                "retryable": false,
                "commit": new_commit,
            }));
        }

        break resp;
    };

    // Enforce byte cap even if transport returned more than requested.
    if response.body.len() > req.policy.max_bytes {
        let new_commit = update_bookmark_status(
            &base_commit,
            &req.branch,
            &snap,
            req.bookmark_node_id,
            SourceHealth::Inaccessible {
                reason: "response_exceeds_max_bytes".into(),
            },
            None,
            req.retrieved_at_unix,
        )?;
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": bookmark.canonical_url,
            "fetch_status": FetchStatus::TooLarge,
            "extraction_status": ExtractionStatus::NotRun,
            "searchable_coverage": bookmark.coverage,
            "passages_committed": 0,
            "retryable": false,
            "commit": new_commit,
        }));
    }

    let content_sha256 = sha256_hex(&response.body);
    let canonical_source = canonicalize_reading_url(
        &bookmark.canonical_url,
        Some(&bookmark.scope),
        response
            .resolved_revision
            .as_deref()
            .or(bookmark.pinned_revision.as_deref()),
    )
    .map(|i| i.canonical_url)
    .unwrap_or_else(|_| bookmark.canonical_url.clone());

    // Check existing passages for duplicate import or changed content (NEVER silently replace!).
    let existing_passages = load_all_cited_passages(&base_commit)?;
    let prior_for_source: Vec<&CitedPassage> = existing_passages
        .values()
        .filter(|p| p.canonical_source == canonical_source)
        .collect();
    if prior_for_source
        .iter()
        .any(|p| p.content_sha256 == content_sha256)
    {
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": canonical_source,
            "content_sha256": content_sha256,
            "resolved_revision": response.resolved_revision,
            "fetch_status": FetchStatus::Succeeded,
            "extraction_status": ExtractionStatus::Complete,
            "searchable_coverage": bookmark.coverage,
            "passages_committed": 0,
            "duplicate_import": true,
            "retryable": false,
            "commit": base_commit,
        }));
    }

    let previous_digest = prior_for_source
        .iter()
        .max_by_key(|p| p.retrieved_at_unix)
        .map(|p| p.content_sha256.clone());

    let (extraction_status, raw_chunks) =
        parse_by_content_type(&response.content_type, &response.body, response.truncated);

    if raw_chunks.is_empty() {
        let new_commit = update_bookmark_status(
            &base_commit,
            &req.branch,
            &snap,
            req.bookmark_node_id,
            SourceHealth::Inaccessible {
                reason: "malformed_or_unparseable_content".into(),
            },
            None,
            req.retrieved_at_unix,
        )?;
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": canonical_source,
            "content_sha256": content_sha256,
            "fetch_status": FetchStatus::Succeeded,
            "extraction_status": extraction_status,
            "searchable_coverage": bookmark.coverage,
            "passages_committed": 0,
            "duplicate_import": false,
            "retryable": true,
            "commit": new_commit,
        }));
    }

    let searchable_coverage = match extraction_status {
        ExtractionStatus::Complete => ContentCoverage::FullRetainedContent,
        ExtractionStatus::Partial => ContentCoverage::PartialContent,
        ExtractionStatus::Malformed | ExtractionStatus::NotRun => ContentCoverage::BookmarkOnly,
    };

    let new_health = if let Some(ref prev_dig) = previous_digest {
        SourceHealth::Changed {
            previous_digest: Some(prev_dig.clone()),
            current_digest: Some(content_sha256.clone()),
        }
    } else {
        SourceHealth::Available
    };

    // Build passage nodes + optional separate DerivedSummary node + updated bookmark node in ONE commit.
    let mut next_node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let source_label = format!("cited:{canonical_source}");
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
    let (time_id, new_times) = match snap.graph.times.iter().find(|(_, v)| *v == &req.retrieved_at) {
        Some((&id, _)) => (id, Map::new()),
        None => {
            let id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
            let mut m = Map::new();
            m.insert(id, req.retrieved_at.clone());
            (id, m)
        }
    };

    let mut nodes_to_commit = Vec::new();
    let mut auxiliary_map = Map::new();
    let mut bitemporal_map = Map::new();
    let mut passage_node_ids = Vec::new();

    for chunk in &raw_chunks {
        let node_id = next_node_id;
        next_node_id += 1;

        let (clean_text, was_redacted) = redact_sensitive_text(&chunk.text);
        let scan = inspect_untrusted_text(
            &clean_text,
            chunk.section.as_deref(),
            Some(&canonical_source),
            None,
        );
        let mut findings = Vec::new();
        if let Some(arr) = scan["findings"].as_array() {
            for f in arr {
                if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                    findings.push(format!("{cat}:{pat}"));
                }
            }
        }
        let quarantined = !findings.is_empty();

        let passage_id = sha256_hex(
            format!(
                "{}|{}|{}|{}|{}",
                canonical_source,
                response
                    .resolved_revision
                    .as_deref()
                    .unwrap_or(&content_sha256),
                chunk.page.unwrap_or(0),
                chunk.section.as_deref().unwrap_or(""),
                clean_text
            )
            .as_bytes(),
        );

        let passage = CitedPassage {
            schema_version: CITED_PASSAGE_SCHEMA_VERSION.to_owned(),
            passage_id: passage_id.clone(),
            bookmark_node_id: req.bookmark_node_id,
            canonical_source: canonical_source.clone(),
            resolved_revision: response.resolved_revision.clone(),
            content_sha256: content_sha256.clone(),
            retrieved_at: req.retrieved_at.clone(),
            retrieved_at_unix: req.retrieved_at_unix,
            page: chunk.page,
            section: chunk.section.clone(),
            statement_kind: StatementKind::AuthorStatement,
            text: clean_text.clone(),
            supersedes_digest: previous_digest.clone(),
            untrusted_data: true,
            quarantined,
            injection_findings: findings,
            redaction_applied: was_redacted,
        };

        let wire_payload = truncate_utf8_bytes(&clean_text, MAX_WIRE_PAYLOAD_BYTES);
        let mut aux = if clean_text.len() > MAX_WIRE_PAYLOAD_BYTES {
            AuxiliaryRecord::with_long_body(node_id, Some(passage_id), clean_text)
        } else {
            AuxiliaryRecord {
                node_id,
                external_id: Some(passage_id),
                ..Default::default()
            }
        };
        aux.metadata.insert(
            AUX_CITED_PASSAGE_KEY.into(),
            serde_json::to_value(&passage).map_err(|e| format!("encode cited passage: {e}"))?,
        );
        auxiliary_map.insert(node_id, aux);

        let mut metadata = Map::new();
        metadata.insert("sensitivity".into(), req.policy.sensitivity);
        metadata.insert("node_kind".into(), 6); // Reference
        metadata.insert("source_kind".into(), 2); // Document
        metadata.insert("derivation_kind".into(), 1); // Extracted

        nodes_to_commit.push(Input {
            id: node_id,
            payload: wire_payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: Context {
                provenance: format!("cited_passage:{}", &content_sha256[..16]),
                labels: Set::new(),
                edges: vec![Edge {
                    kind: "derived_from".into(),
                    target: req.bookmark_node_id,
                    reason: Some("bounded_cited_retrieval".into()),
                    asserted_by: Some("memoria-cited-retrieval".into()),
                    evidence_ref: Some(content_sha256.clone()),
                    source_revision: response.resolved_revision.clone(),
                }],
            },
            replaces: false,
        });

        let mut bt = BitemporalRecord {
            temporal: TemporalEnvelope {
                known_at: Some(TemporalPoint::exact(req.retrieved_at_unix)),
                observation_time: Some(TemporalPoint::exact(req.retrieved_at_unix)),
                ..Default::default()
            },
            retention_until: req.policy.retention_until,
            ..Default::default()
        };
        bt.dimensions.sensitivity = Some(req.policy.sensitivity);
        bitemporal_map.insert(node_id, bt);
        passage_node_ids.push(node_id);
    }

    // Optional strictly separated DerivedSummary node (never mixed with AuthorStatement!).
    let mut summary_node_id = None;
    if req.include_derived_summary && !raw_chunks.is_empty() {
        let node_id = next_node_id;
        let summary_text = format!(
            "Derived summary of {} ({} extracted passages, digest {}).",
            canonical_source,
            raw_chunks.len(),
            &content_sha256[..12]
        );
        let summary_passage = CitedPassage {
            schema_version: CITED_PASSAGE_SCHEMA_VERSION.to_owned(),
            passage_id: sha256_hex(format!("summary|{canonical_source}|{content_sha256}").as_bytes()),
            bookmark_node_id: req.bookmark_node_id,
            canonical_source: canonical_source.clone(),
            resolved_revision: response.resolved_revision.clone(),
            content_sha256: content_sha256.clone(),
            retrieved_at: req.retrieved_at.clone(),
            retrieved_at_unix: req.retrieved_at_unix,
            page: None,
            section: Some("Derived Summary".into()),
            statement_kind: StatementKind::DerivedSummary,
            text: summary_text.clone(),
            supersedes_digest: previous_digest.clone(),
            untrusted_data: true,
            quarantined: false,
            injection_findings: Vec::new(),
            redaction_applied: false,
        };
        let mut aux = AuxiliaryRecord {
            node_id,
            external_id: Some(summary_passage.passage_id.clone()),
            ..Default::default()
        };
        aux.metadata.insert(
            AUX_CITED_PASSAGE_KEY.into(),
            serde_json::to_value(&summary_passage)
                .map_err(|e| format!("encode summary passage: {e}"))?,
        );
        auxiliary_map.insert(node_id, aux);
        let mut metadata = Map::new();
        metadata.insert("sensitivity".into(), req.policy.sensitivity);
        metadata.insert("node_kind".into(), 0); // Note
        metadata.insert("derivation_kind".into(), 2); // Synthesized
        nodes_to_commit.push(Input {
            id: node_id,
            payload: truncate_utf8_bytes(&summary_text, MAX_WIRE_PAYLOAD_BYTES),
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: Context {
                provenance: format!("cited_summary:{}", &content_sha256[..16]),
                labels: Set::new(),
                edges: vec![Edge {
                    kind: "derived_from".into(),
                    target: req.bookmark_node_id,
                    reason: Some("derived_summary".into()),
                    asserted_by: Some("memoria-cited-retrieval".into()),
                    evidence_ref: Some(content_sha256.clone()),
                    source_revision: response.resolved_revision.clone(),
                }],
            },
            replaces: false,
        });
        bitemporal_map.insert(
            node_id,
            BitemporalRecord {
                temporal: TemporalEnvelope {
                    known_at: Some(TemporalPoint::exact(req.retrieved_at_unix)),
                    ..Default::default()
                },
                retention_until: req.policy.retention_until,
                ..Default::default()
            },
        );
        summary_node_id = Some(node_id);
    }

    // Update the bookmark's source_health & searchable_coverage in the same atomic commit.
    let bm_node = &snap.records[&req.bookmark_node_id];
    let bm_ctx = &snap.graph.nodes[&req.bookmark_node_id];
    let bm_spec = format!("{base_commit}:note-data/aux/{}.json", req.bookmark_node_id);
    let raw_bm_aux = git(&["cat-file", "blob", &bm_spec], &[])
        .map_err(|_| format!("bookmark {} missing aux", req.bookmark_node_id))?;
    let mut bm_aux: AuxiliaryRecord =
        serde_json::from_slice(&raw_bm_aux).map_err(|e| format!("parse bm aux: {e}"))?;
    let mut bm_entry: ReadingListEntry = serde_json::from_value(
        bm_aux
            .metadata
            .get(AUX_READING_LIST_KEY)
            .cloned()
            .ok_or("bookmark missing reading_list_entry")?,
    )
    .map_err(|e| format!("decode bm reading entry: {e}"))?;
    bm_entry.source_health = new_health.clone();
    bm_entry.coverage = searchable_coverage;
    bm_entry.state_updated_at_unix = req.retrieved_at_unix;
    bm_aux.metadata.insert(
        AUX_READING_LIST_KEY.into(),
        serde_json::to_value(&bm_entry).map_err(|e| format!("encode bm reading entry: {e}"))?,
    );
    auxiliary_map.insert(req.bookmark_node_id, bm_aux);

    let bm_meta: Map<String, u8> = Field::ALL
        .into_iter()
        .filter_map(|f| bm_node.metadata.get(f).map(|v| (f.name().to_owned(), v.logical())))
        .collect();
    nodes_to_commit.push(Input {
        id: req.bookmark_node_id,
        payload: bm_node.payload.clone(),
        source: bm_node.source,
        time: bm_node.time,
        metadata: Map::new(),
        classification: Some(
            crate::schema::explicit_form_from_logical_map(&bm_meta).map_err(|e| e.to_string())?,
        ),
        context: bm_ctx.clone(),
        replaces: true,
    });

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
        bitemporal: bitemporal_map,
        auxiliary: auxiliary_map,
        nodes: nodes_to_commit,
        archive_now: None,
        archive_age_secs: None,
        auto_fetch: Some(false),
        auto_merge: Some(false),
        auto_push: Some(false),
        remote: None,
    })?;

    Ok(json!({
        "bookmark_node_id": req.bookmark_node_id,
        "bookmark_preserved": true,
        "canonical_source": canonical_source,
        "resolved_revision": response.resolved_revision,
        "content_sha256": content_sha256,
        "previous_digest": previous_digest,
        "fetch_status": FetchStatus::Succeeded,
        "extraction_status": extraction_status,
        "searchable_coverage": searchable_coverage,
        "source_health": new_health,
        "passages_committed": passage_node_ids.len(),
        "passage_node_ids": passage_node_ids,
        "summary_node_id": summary_node_id,
        "duplicate_import": false,
        "retryable": extraction_status == ExtractionStatus::Partial,
        "commit": res["commit"],
        "branch": req.branch,
    }))
}

/// Recall exact cited passages bound to canonical source, revision/digest, and page/section.
///
/// Enforces #110 withdrawal suppression (withdrawn passage OR withdrawn parent bookmark),
/// #84 redaction, retention expiry, and sensitivity BEFORE ranking.
pub fn recall_cited_passages(req: &CitedRecallRequest) -> Result<Value> {
    let commit = revision(&req.revision)?;
    let snap = Snapshot::load(&commit)?;
    let all = load_all_cited_passages(&commit)?;

    let query_tokens: Set<String> = req
        .query
        .as_deref()
        .map(|q| words(q).into_iter().collect())
        .unwrap_or_default();

    let mut matches: Vec<(u64, Value)> = Vec::new();
    let mut suppressed_withdrawn = 0usize;

    for (node_id, passage) in all {
        let Some(rec) = snap.records.get(&node_id) else {
            continue;
        };
        // #110 withdrawal suppression on either the passage OR its parent bookmark.
        if is_withdrawn_current(&snap.graph, node_id)
            || is_withdrawn_current(&snap.graph, passage.bookmark_node_id)
        {
            suppressed_withdrawn += 1;
            continue;
        }
        // #84 redaction suppression.
        if rec.payload == "[REDACTED]" {
            continue;
        }
        if let Some(bm_rec) = snap.records.get(&passage.bookmark_node_id) {
            if bm_rec.payload == "[REDACTED]" {
                continue;
            }
        }
        // Retention policy gate.
        if let Some(bt) = snap.graph.bitemporal.get(&node_id) {
            if let (Some(ret_until), Some(now)) = (bt.retention_until, req.now_unix) {
                if now >= ret_until {
                    continue;
                }
            }
        }
        if let Some(max_s) = req.max_sensitivity {
            let node_s = rec.metadata.get(Field::Sensitivity).map(|v| v.code());
            if !node_s.is_some_and(|s| s <= max_s) {
                continue;
            }
        }
        if let Some(ref src) = req.canonical_source {
            if !passage.canonical_source.eq_ignore_ascii_case(src.trim()) {
                continue;
            }
        }
        if let Some(ref pin) = req.pinned_digest_or_revision {
            let matches_rev = passage
                .resolved_revision
                .as_deref()
                .is_some_and(|r| r == pin.trim());
            let matches_dig = passage.content_sha256.starts_with(pin.trim());
            if !matches_rev && !matches_dig {
                continue;
            }
        }
        if let Some(kind) = req.statement_kind {
            if passage.statement_kind != kind {
                continue;
            }
        }

        let score = if query_tokens.is_empty() {
            1u64
        } else {
            let text_tokens: Set<String> = words(&passage.text).into_iter().collect();
            let sec_tokens: Set<String> = passage
                .section
                .as_deref()
                .map(|s| words(s).into_iter().collect())
                .unwrap_or_default();
            let mut sc = 0u64;
            for qt in &query_tokens {
                if text_tokens.contains(qt) {
                    sc += 10;
                } else if sec_tokens.contains(qt) {
                    sc += 4;
                }
            }
            if sc == 0 {
                continue;
            }
            sc
        };

        matches.push((
            score,
            json!({
                "node_id": node_id,
                "bookmark_node_id": passage.bookmark_node_id,
                "passage_id": passage.passage_id,
                "canonical_source": passage.canonical_source,
                "resolved_revision": passage.resolved_revision,
                "content_sha256": passage.content_sha256,
                "retrieved_at": passage.retrieved_at,
                "page": passage.page,
                "section": passage.section,
                "statement_kind": passage.statement_kind,
                "text": passage.text,
                "supersedes_digest": passage.supersedes_digest,
                "untrusted_data": passage.untrusted_data,
                "quarantined": passage.quarantined,
                "injection_findings": passage.injection_findings,
                "score": score,
            }),
        ));
    }

    matches.sort_by(|a, b| b.0.cmp(&a.0));
    if let Some(lim) = req.limit {
        matches.truncate(lim);
    }
    let items: Vec<Value> = matches.into_iter().map(|(_, v)| v).collect();

    Ok(json!({
        "schema_version": CITED_PASSAGE_SCHEMA_VERSION,
        "revision": commit,
        "count": items.len(),
        "suppressed_withdrawn": suppressed_withdrawn,
        "items": items,
    }))
}

// ---------------------------------------------------------------------------
// Decoupled local/authorized structured document extractor (#122, #225)
// ---------------------------------------------------------------------------

pub const AUTHORIZED_EXTRACT_SCHEMA_VERSION: &str = "memoria.authorized_extract.v1";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedDocumentMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    pub element_kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedSegment {
    pub segment_index: usize,
    pub element_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    pub text: String,
    pub source_span: SourceSpan,
    pub segment_sha256: String,
    pub untrusted_data: bool,
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_findings: Vec<String>,
    #[serde(default)]
    pub redaction_applied: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedElementRecord {
    pub element_kind: String,
    pub reason: String,
    pub count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInventoryEntry {
    pub segment_index: usize,
    pub element_kind: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub segment_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedExtractRequest {
    /// Content type: `text/html`, `text/markdown`, `text/plain`, or `selection`.
    pub content_type: String,
    pub body: String,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    /// Optional explicit byte cap (defaults to 512 KiB).
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedExtractReport {
    pub schema_version: String,
    pub content_type: String,
    pub content_sha256: String,
    pub byte_len: usize,
    pub extraction_status: ExtractionStatus,
    pub metadata: ExtractedDocumentMetadata,
    pub segments: Vec<ExtractedSegment>,
    pub preserved_links: Vec<Value>,
    pub preserved_alt_texts: Vec<String>,
    pub dropped_elements: Vec<DroppedElementRecord>,
    pub source_to_record_inventory: Vec<SourceInventoryEntry>,
    pub untrusted_data: bool,
    pub quarantined_segments: usize,
    pub redaction_applied: bool,
}

fn extract_html_attr(tag: &str, attr_name: &str) -> Option<String> {
    let low = tag.to_ascii_lowercase();
    let needle_eq = format!("{}=", attr_name.to_ascii_lowercase());
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find(&needle_eq) {
        let start = pos + rel;
        let prev_ok = start == 0 || low.as_bytes()[start - 1].is_ascii_whitespace();
        let val_start = start + needle_eq.len();
        if prev_ok && val_start < tag.len() {
            let rest = &tag[val_start..];
            if let Some(quoted) = rest.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    return Some(decode_html_entities(&quoted[..end]).trim().to_owned());
                }
            } else if let Some(quoted) = rest.strip_prefix('\'') {
                if let Some(end) = quoted.find('\'') {
                    return Some(decode_html_entities(&quoted[..end]).trim().to_owned());
                }
            } else {
                let end = rest
                    .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                    .unwrap_or(rest.len());
                return Some(decode_html_entities(&rest[..end]).trim().to_owned());
            }
        }
        pos = val_start;
    }
    None
}

fn build_extracted_segment(
    index: usize,
    element_kind: &str,
    section: Option<String>,
    raw_text: &str,
    byte_start: usize,
    byte_end: usize,
    source_url: Option<&str>,
) -> ExtractedSegment {
    let (clean, redacted) = redact_sensitive_text(raw_text);
    let scan = inspect_untrusted_text(&clean, None, source_url, None);
    let mut findings = Vec::new();
    if let Some(arr) = scan["findings"].as_array() {
        for f in arr {
            if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                findings.push(format!("{cat}:{pat}"));
            }
        }
    }
    let quarantined = scan["quarantined"].as_bool().unwrap_or(!findings.is_empty());
    let segment_sha256 = sha256_hex(clean.as_bytes());
    ExtractedSegment {
        segment_index: index,
        element_kind: element_kind.to_owned(),
        section: section.clone(),
        text: clean,
        source_span: SourceSpan {
            byte_start,
            byte_end,
            section,
            element_kind: element_kind.to_owned(),
        },
        segment_sha256,
        untrusted_data: true,
        quarantined,
        injection_findings: findings,
        redaction_applied: redacted,
    }
}

/// Decoupled, bounded structured extraction for locally supplied / authorized HTML, Markdown,
/// plain text, or selection inputs (#122, #225) with metadata extraction, chrome stripping,
/// code/table/link/quote/math/alt preservation, exact source spans, and dropped-element reporting.
pub fn extract_authorized_document(req: &AuthorizedExtractRequest) -> Result<AuthorizedExtractReport> {
    let max_bytes = req.max_bytes.unwrap_or(default_max_bytes());
    let ct = req
        .content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let full_len = req.body.len();
    let (raw, capped) = if full_len > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !req.body.is_char_boundary(end) {
            end -= 1;
        }
        (&req.body[..end], true)
    } else {
        (req.body.as_str(), false)
    };
    let effective_truncated = req.truncated || capped;
    let content_sha256 = sha256_hex(raw.as_bytes());
    let mut metadata = ExtractedDocumentMetadata::default();
    let mut segments: Vec<ExtractedSegment> = Vec::new();
    let mut preserved_links: Vec<Value> = Vec::new();
    let mut preserved_alt_texts: Vec<String> = Vec::new();
    let mut dropped_counts: Map<(String, String), usize> = Map::new();

    let mut bump_dropped = |kind: &str, reason: &str| {
        *dropped_counts
            .entry((kind.to_owned(), reason.to_owned()))
            .or_insert(0) += 1;
    };

    let status = match ct.as_str() {
        "text/html" | "application/xhtml+xml" => {
            let low = raw.to_ascii_lowercase();
            if !low.contains('<') {
                ExtractionStatus::Malformed
            } else {
                let mut current_section: Option<String> = None;
                let mut skip_stack: Vec<String> = Vec::new();
                let mut active_block_kind = "paragraph".to_owned();
                let mut active_block_start = 0usize;
                let mut buf = String::new();
                let mut in_title = false;
                let mut title_buf = String::new();
                let mut in_heading = false;
                let mut heading_buf = String::new();
                let mut active_link_href: Option<String> = None;
                let mut active_link_text = String::new();
                let mut table_row_cells: Vec<String> = Vec::new();
                let mut in_table_cell = false;
                let mut cell_buf = String::new();
                let mut table_start = 0usize;
                let mut table_lines: Vec<String> = Vec::new();

                let flush_seg = |buf: &mut String,
                                 kind: &str,
                                 start: usize,
                                 end: usize,
                                 section: &Option<String>,
                                 segments: &mut Vec<ExtractedSegment>| {
                    let norm = if kind == "code_block" {
                        decode_html_entities(buf).trim().to_owned()
                    } else {
                        decode_html_entities(buf)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    buf.clear();
                    if !norm.is_empty() {
                        let idx = segments.len();
                        segments.push(build_extracted_segment(
                            idx,
                            kind,
                            section.clone(),
                            &norm,
                            start,
                            end,
                            req.source_url.as_deref(),
                        ));
                    }
                };

                let mut i = 0usize;
                let bytes = raw.as_bytes();
                while i < bytes.len() {
                    if bytes[i] == b'<' {
                        let tag_start = i;
                        let Some(close_rel) = raw[i..].find('>') else {
                            break;
                        };
                        let tag_end = i + close_rel + 1;
                        let tag_inner = &raw[i + 1..i + close_rel];
                        let tag_trim = tag_inner.trim();
                        let tag_low = tag_trim.to_ascii_lowercase();
                        let tag_name = tag_low
                            .split(|c: char| c.is_ascii_whitespace() || c == '/')
                            .next()
                            .unwrap_or("");
                        let is_closing = tag_trim.starts_with('/');
                        let close_name = if is_closing {
                            tag_low[1..]
                                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                                .next()
                                .unwrap_or("")
                        } else {
                            ""
                        };

                        if !skip_stack.is_empty() {
                            if is_closing && skip_stack.last().map(String::as_str) == Some(close_name) {
                                skip_stack.pop();
                            } else if !is_closing
                                && !tag_trim.ends_with('/')
                                && skip_stack.last().map(String::as_str) == Some(tag_name)
                            {
                                skip_stack.push(tag_name.to_owned());
                            }
                            i = tag_end;
                            continue;
                        }

                        if !is_closing {
                            let is_hidden = tag_low.contains(" hidden")
                                || extract_html_attr(tag_trim, "aria-hidden")
                                    .as_deref()
                                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                            if matches!(
                                tag_name,
                                "script" | "style" | "nav" | "header" | "footer" | "aside" | "noscript"
                            ) || is_hidden
                            {
                                let reason = if matches!(tag_name, "script" | "style" | "noscript") {
                                    "non_content_executable_or_style"
                                } else if is_hidden {
                                    "hidden_element"
                                } else {
                                    "page_chrome"
                                };
                                bump_dropped(tag_name, reason);
                                if !tag_trim.ends_with('/') {
                                    skip_stack.push(tag_name.to_owned());
                                }
                                i = tag_end;
                                continue;
                            }

                            match tag_name {
                                "html" => {
                                    if let Some(lang) = extract_html_attr(tag_trim, "lang") {
                                        metadata.language = Some(lang);
                                    }
                                }
                                "meta" => {
                                    let name = extract_html_attr(tag_trim, "name")
                                        .or_else(|| extract_html_attr(tag_trim, "property"))
                                        .unwrap_or_default()
                                        .to_ascii_lowercase();
                                    if let Some(content) = extract_html_attr(tag_trim, "content") {
                                        let (clean_c, _) = redact_sensitive_text(&content);
                                        match name.as_str() {
                                            "author" | "article:author" => {
                                                metadata.author = Some(clean_c);
                                            }
                                            "description" | "og:description" => {
                                                if metadata.description.is_none() {
                                                    metadata.description = Some(clean_c);
                                                }
                                            }
                                            "published_time"
                                            | "article:published_time"
                                            | "date"
                                            | "dc.date" => {
                                                metadata.published_at = Some(clean_c);
                                            }
                                            "og:title" => {
                                                if metadata.title.is_none() {
                                                    metadata.title = Some(clean_c);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                "link" => {
                                    if extract_html_attr(tag_trim, "rel")
                                        .as_deref()
                                        .is_some_and(|r| r.eq_ignore_ascii_case("canonical"))
                                    {
                                        if let Some(href) = extract_html_attr(tag_trim, "href") {
                                            if let Ok((clean_u, _)) =
                                                crate::provenance::sanitize_source_url(
                                                    &href,
                                                    crate::provenance::UrlCredentialPolicy::Strip,
                                                )
                                            {
                                                metadata.canonical_url = Some(clean_u);
                                            }
                                        }
                                    }
                                }
                                "title" => {
                                    in_title = true;
                                    title_buf.clear();
                                }
                                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    in_heading = true;
                                    heading_buf.clear();
                                }
                                "pre" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    active_block_kind = "code_block".into();
                                    active_block_start = tag_end;
                                }
                                "blockquote" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    active_block_kind = "blockquote".into();
                                    active_block_start = tag_end;
                                }
                                "math" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    active_block_kind = "math".into();
                                    active_block_start = tag_end;
                                }
                                "table" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    table_lines.clear();
                                    table_start = tag_start;
                                }
                                "tr" => {
                                    table_row_cells.clear();
                                }
                                "th" | "td" => {
                                    in_table_cell = true;
                                    cell_buf.clear();
                                }
                                "a" => {
                                    active_link_href = extract_html_attr(tag_trim, "href");
                                    active_link_text.clear();
                                }
                                "img" => {
                                    if let Some(alt) = extract_html_attr(tag_trim, "alt") {
                                        let trimmed = alt.trim();
                                        if !trimmed.is_empty() {
                                            let (clean_alt, _) = redact_sensitive_text(trimmed);
                                            preserved_alt_texts.push(clean_alt.clone());
                                            let idx = segments.len();
                                            segments.push(build_extracted_segment(
                                                idx,
                                                "image_alt",
                                                current_section.clone(),
                                                &clean_alt,
                                                tag_start,
                                                tag_end,
                                                req.source_url.as_deref(),
                                            ));
                                        }
                                    }
                                }
                                "p" | "li" => {
                                    if buf.is_empty() {
                                        active_block_kind = if tag_name == "li" {
                                            "list_item".into()
                                        } else {
                                            "paragraph".into()
                                        };
                                        active_block_start = tag_end;
                                    }
                                }
                                _ => {}
                            }
                        } else {
                            match close_name {
                                "title" => {
                                    in_title = false;
                                    let t = decode_html_entities(&title_buf)
                                        .split_whitespace()
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    if !t.is_empty() {
                                        let (clean_t, _) = redact_sensitive_text(&t);
                                        metadata.title = Some(clean_t);
                                    }
                                }
                                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                                    in_heading = false;
                                    let h = decode_html_entities(&heading_buf)
                                        .split_whitespace()
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    if !h.is_empty() {
                                        current_section = Some(h.clone());
                                        let idx = segments.len();
                                        segments.push(build_extracted_segment(
                                            idx,
                                            "heading",
                                            current_section.clone(),
                                            &h,
                                            tag_start.saturating_sub(heading_buf.len()),
                                            tag_end,
                                            req.source_url.as_deref(),
                                        ));
                                    }
                                }
                                "pre" | "blockquote" | "math" | "p" | "li" => {
                                    flush_seg(
                                        &mut buf,
                                        &active_block_kind,
                                        active_block_start,
                                        tag_start,
                                        &current_section,
                                        &mut segments,
                                    );
                                    active_block_kind = "paragraph".into();
                                    active_block_start = tag_end;
                                }
                                "th" | "td" => {
                                    in_table_cell = false;
                                    let c = decode_html_entities(&cell_buf)
                                        .split_whitespace()
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    table_row_cells.push(c);
                                }
                                "tr" => {
                                    if !table_row_cells.is_empty() {
                                        table_lines.push(format!("| {} |", table_row_cells.join(" | ")));
                                        table_row_cells.clear();
                                    }
                                }
                                "table" => {
                                    if !table_lines.is_empty() {
                                        let tbl = table_lines.join("\n");
                                        let idx = segments.len();
                                        segments.push(build_extracted_segment(
                                            idx,
                                            "table",
                                            current_section.clone(),
                                            &tbl,
                                            table_start,
                                            tag_end,
                                            req.source_url.as_deref(),
                                        ));
                                        table_lines.clear();
                                    }
                                }
                                "a" => {
                                    if let Some(href) = active_link_href.take() {
                                        let label = decode_html_entities(&active_link_text)
                                            .split_whitespace()
                                            .collect::<Vec<_>>()
                                            .join(" ");
                                        let safe_href = crate::provenance::sanitize_source_url(
                                            &href,
                                            crate::provenance::UrlCredentialPolicy::Strip,
                                        )
                                        .map(|(u, _)| u)
                                        .unwrap_or(href);
                                        preserved_links.push(json!({
                                            "href": safe_href,
                                            "text": label,
                                            "section": current_section,
                                        }));
                                    }
                                    active_link_text.clear();
                                }
                                _ => {}
                            }
                        }
                        i = tag_end;
                        continue;
                    }

                    let ch = raw[i..].chars().next().unwrap();
                    if skip_stack.is_empty() {
                        if in_title {
                            title_buf.push(ch);
                        } else if in_heading {
                            heading_buf.push(ch);
                        } else if in_table_cell {
                            cell_buf.push(ch);
                        } else {
                            if buf.is_empty() && !ch.is_whitespace() {
                                active_block_start = i;
                            }
                            buf.push(ch);
                        }
                        if active_link_href.is_some() {
                            active_link_text.push(ch);
                        }
                    }
                    i += ch.len_utf8();
                }

                flush_seg(
                    &mut buf,
                    &active_block_kind,
                    active_block_start,
                    raw.len(),
                    &current_section,
                    &mut segments,
                );
                let interrupted = effective_truncated
                    || !skip_stack.is_empty()
                    || (low.contains("<html") && !low.contains("</html>"))
                    || (low.contains("<body") && !low.contains("</body>"));
                if segments.is_empty() {
                    ExtractionStatus::Malformed
                } else if interrupted {
                    ExtractionStatus::Partial
                } else {
                    ExtractionStatus::Complete
                }
            }
        }
        "text/markdown" | "text/x-markdown" | "text/plain" | "selection" => {
            let mut current_section: Option<String> = None;
            let mut in_code = false;
            let mut code_start = 0usize;
            let mut code_lines: Vec<&str> = Vec::new();
            let mut table_start = 0usize;
            let mut table_lines: Vec<&str> = Vec::new();
            let mut para_start = 0usize;
            let mut para_lines: Vec<&str> = Vec::new();
            let mut byte_cursor = 0usize;

            let flush_para = |lines: &mut Vec<&str>,
                              start: usize,
                              end: usize,
                              section: &Option<String>,
                              segments: &mut Vec<ExtractedSegment>| {
                if lines.is_empty() {
                    return;
                }
                let joined = lines.drain(..).collect::<Vec<_>>().join(" ");
                let trimmed = joined.trim();
                if !trimmed.is_empty() {
                    let kind = if trimmed.starts_with('>') {
                        "blockquote"
                    } else if trimmed.contains("$$") || (trimmed.starts_with('$') && trimmed.ends_with('$')) {
                        "math"
                    } else if ct == "selection" {
                        "selection"
                    } else {
                        "paragraph"
                    };
                    let idx = segments.len();
                    segments.push(build_extracted_segment(
                        idx,
                        kind,
                        section.clone(),
                        trimmed,
                        start,
                        end,
                        req.source_url.as_deref(),
                    ));
                }
            };

            let flush_table = |lines: &mut Vec<&str>,
                               start: usize,
                               end: usize,
                               section: &Option<String>,
                               segments: &mut Vec<ExtractedSegment>| {
                if lines.is_empty() {
                    return;
                }
                let joined = lines.drain(..).collect::<Vec<_>>().join("\n");
                let idx = segments.len();
                segments.push(build_extracted_segment(
                    idx,
                    "table",
                    section.clone(),
                    &joined,
                    start,
                    end,
                    req.source_url.as_deref(),
                ));
            };

            for line in raw.split_inclusive('\n') {
                let line_start = byte_cursor;
                let line_end = byte_cursor + line.len();
                byte_cursor = line_end;
                let trimmed = line.trim();

                // Extract inline markdown images `![alt](url)` and links `[text](url)`.
                if !in_code {
                    let mut scan_pos = 0usize;
                    while let Some(img_rel) = trimmed[scan_pos..].find("![") {
                        let start_idx = scan_pos + img_rel;
                        if let Some(close_br) = trimmed[start_idx + 2..].find("](") {
                            let alt = &trimmed[start_idx + 2..start_idx + 2 + close_br];
                            if !alt.trim().is_empty() {
                                let (clean_alt, _) = redact_sensitive_text(alt.trim());
                                preserved_alt_texts.push(clean_alt);
                            }
                            scan_pos = start_idx + 2 + close_br + 2;
                        } else {
                            break;
                        }
                    }
                    let mut link_pos = 0usize;
                    while let Some(br_rel) = trimmed[link_pos..].find('[') {
                        let start_idx = link_pos + br_rel;
                        let is_img = start_idx > 0 && trimmed.as_bytes()[start_idx - 1] == b'!';
                        if let Some(mid_rel) = trimmed[start_idx + 1..].find("](") {
                            let label = &trimmed[start_idx + 1..start_idx + 1 + mid_rel];
                            let url_start = start_idx + 1 + mid_rel + 2;
                            if let Some(end_paren) = trimmed[url_start..].find(')') {
                                let href = &trimmed[url_start..url_start + end_paren];
                                if !is_img && !href.trim().is_empty() {
                                    let safe_href = crate::provenance::sanitize_source_url(
                                        href.trim(),
                                        crate::provenance::UrlCredentialPolicy::Strip,
                                    )
                                    .map(|(u, _)| u)
                                    .unwrap_or_else(|_| href.trim().to_owned());
                                    preserved_links.push(json!({
                                        "href": safe_href,
                                        "text": label.trim(),
                                        "section": current_section,
                                    }));
                                }
                                link_pos = url_start + end_paren + 1;
                                continue;
                            }
                        }
                        link_pos = start_idx + 1;
                    }
                }

                if trimmed.starts_with("```") {
                    flush_para(&mut para_lines, para_start, line_start, &current_section, &mut segments);
                    flush_table(&mut table_lines, table_start, line_start, &current_section, &mut segments);
                    if !in_code {
                        in_code = true;
                        code_start = line_start;
                        code_lines.clear();
                    } else {
                        in_code = false;
                        let joined = code_lines.drain(..).collect::<Vec<_>>().join("\n");
                        if !joined.trim().is_empty() {
                            let idx = segments.len();
                            segments.push(build_extracted_segment(
                                idx,
                                "code_block",
                                current_section.clone(),
                                &joined,
                                code_start,
                                line_end,
                                req.source_url.as_deref(),
                            ));
                        }
                    }
                    continue;
                }
                if in_code {
                    code_lines.push(line.trim_end_matches(['\r', '\n']));
                    continue;
                }
                if trimmed.starts_with('#') {
                    flush_para(&mut para_lines, para_start, line_start, &current_section, &mut segments);
                    flush_table(&mut table_lines, table_start, line_start, &current_section, &mut segments);
                    let heading = trimmed.trim_start_matches('#').trim();
                    if !heading.is_empty() {
                        if metadata.title.is_none() && trimmed.starts_with("# ") {
                            metadata.title = Some(heading.to_owned());
                        }
                        current_section = Some(heading.to_owned());
                        let idx = segments.len();
                        segments.push(build_extracted_segment(
                            idx,
                            "heading",
                            current_section.clone(),
                            heading,
                            line_start,
                            line_end,
                            req.source_url.as_deref(),
                        ));
                    }
                    continue;
                }
                if trimmed.starts_with('|') && trimmed.ends_with('|') {
                    flush_para(&mut para_lines, para_start, line_start, &current_section, &mut segments);
                    if table_lines.is_empty() {
                        table_start = line_start;
                    }
                    table_lines.push(trimmed);
                    continue;
                } else {
                    flush_table(&mut table_lines, table_start, line_start, &current_section, &mut segments);
                }
                if trimmed.is_empty() {
                    flush_para(&mut para_lines, para_start, line_start, &current_section, &mut segments);
                } else {
                    if para_lines.is_empty() {
                        para_start = line_start;
                    }
                    para_lines.push(trimmed);
                }
            }
            flush_para(&mut para_lines, para_start, raw.len(), &current_section, &mut segments);
            flush_table(&mut table_lines, table_start, raw.len(), &current_section, &mut segments);
            if in_code && !code_lines.is_empty() {
                let joined = code_lines.drain(..).collect::<Vec<_>>().join("\n");
                let idx = segments.len();
                segments.push(build_extracted_segment(
                    idx,
                    "code_block",
                    current_section.clone(),
                    &joined,
                    code_start,
                    raw.len(),
                    req.source_url.as_deref(),
                ));
            }
            if segments.is_empty() {
                ExtractionStatus::Malformed
            } else if effective_truncated || in_code {
                ExtractionStatus::Partial
            } else {
                ExtractionStatus::Complete
            }
        }
        _ => {
            bump_dropped(&ct, "unsupported_content_type");
            ExtractionStatus::Malformed
        }
    };

    if capped {
        bump_dropped("trailing_bytes", "max_bytes_limit_exceeded");
    }

    let dropped_elements: Vec<DroppedElementRecord> = dropped_counts
        .into_iter()
        .map(|((element_kind, reason), count)| DroppedElementRecord {
            element_kind,
            reason,
            count,
        })
        .collect();
    let source_to_record_inventory: Vec<SourceInventoryEntry> = segments
        .iter()
        .map(|s| SourceInventoryEntry {
            segment_index: s.segment_index,
            element_kind: s.element_kind.clone(),
            byte_start: s.source_span.byte_start,
            byte_end: s.source_span.byte_end,
            segment_sha256: s.segment_sha256.clone(),
            section: s.section.clone(),
        })
        .collect();
    let quarantined_segments = segments.iter().filter(|s| s.quarantined).count();
    let redaction_applied = segments.iter().any(|s| s.redaction_applied);

    Ok(AuthorizedExtractReport {
        schema_version: AUTHORIZED_EXTRACT_SCHEMA_VERSION.to_owned(),
        content_type: ct,
        content_sha256,
        byte_len: raw.len(),
        extraction_status: status,
        metadata,
        segments,
        preserved_links,
        preserved_alt_texts,
        dropped_elements,
        source_to_record_inventory,
        untrusted_data: true,
        quarantined_segments,
        redaction_applied,
    })
}

// ---------------------------------------------------------------------------
// Content-keyed per-record intake receipts & bounded transient retry (#122, #244)
// ---------------------------------------------------------------------------

/// Per-record intake receipt outcome distinguishing direct admission, content-keyed
/// deduplication across resumed partial batches, recovery after bounded transient retries,
/// permanent failures (never retried), and missing expected semantic relationships.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeReceiptStatus {
    Admitted,
    Deduplicated,
    RetriedTransient,
    PermanentFailure,
    MissingExpectedLink,
}

/// Content-keyed per-record intake receipt (#122, #244).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeRecordReceipt {
    pub source_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_revision: Option<String>,
    pub segment_index: usize,
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<u32>,
    pub status: IntakeReceiptStatus,
    pub attempts: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

enum AttemptFetchOutcome {
    Succeeded(TransportResponse),
    Transient {
        fetch_status: FetchStatus,
        health: SourceHealth,
        error_code: String,
        reason: String,
    },
    Permanent {
        fetch_status: FetchStatus,
        health: SourceHealth,
        error_code: String,
        reason: String,
    },
}

fn execute_single_fetch_attempt(
    initial_url: &str,
    req: &RetainCitedRequest,
    bookmark: &ReadingListEntry,
    transport: &dyn CitedTransport,
) -> AttemptFetchOutcome {
    let mut current_url = initial_url.to_owned();
    let mut total_elapsed_ms: u64 = 0;
    let mut redirects_followed: u8 = 0;

    loop {
        let t_req = TransportRequest {
            url: current_url.clone(),
            resolved_revision: req
                .requested_revision
                .clone()
                .or_else(|| bookmark.pinned_revision.clone()),
            max_bytes: req.policy.max_bytes,
            timeout_ms: req.policy.max_duration_ms.saturating_sub(total_elapsed_ms),
            forward_ambient_credentials: false,
        };
        let resp = match transport.fetch(&t_req) {
            Ok(r) => r,
            Err(TransportError::Offline(reason)) => {
                return AttemptFetchOutcome::Transient {
                    fetch_status: FetchStatus::Offline,
                    health: SourceHealth::Inaccessible {
                        reason: "offline".into(),
                    },
                    error_code: "offline".into(),
                    reason,
                };
            }
            Err(TransportError::TimedOut(ms)) => {
                return AttemptFetchOutcome::Transient {
                    fetch_status: FetchStatus::TimedOut,
                    health: SourceHealth::Inaccessible {
                        reason: format!("timed_out_after_{ms}ms"),
                    },
                    error_code: "timed_out".into(),
                    reason: format!("timed out after {ms}ms"),
                };
            }
            Err(TransportError::Denied(reason)) => {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::Denied,
                    health: SourceHealth::Inaccessible {
                        reason: "access_denied".into(),
                    },
                    error_code: "denied".into(),
                    reason,
                };
            }
            Err(TransportError::TooLarge {
                observed_bytes,
                limit_bytes,
            }) => {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::TooLarge,
                    health: SourceHealth::Inaccessible {
                        reason: format!("too_large_{observed_bytes}_over_{limit_bytes}"),
                    },
                    error_code: "too_large".into(),
                    reason: format!("response {observed_bytes} bytes exceeds limit {limit_bytes}"),
                };
            }
            Err(TransportError::NotFound(reason)) => {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::NotFound,
                    health: SourceHealth::Deleted {
                        detected_at: Some(req.retrieved_at.clone()),
                    },
                    error_code: "not_found".into(),
                    reason,
                };
            }
            Err(TransportError::Other(reason)) => {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::TransportError,
                    health: SourceHealth::Inaccessible {
                        reason: "transport_error".into(),
                    },
                    error_code: "transport_error".into(),
                    reason,
                };
            }
        };

        total_elapsed_ms = total_elapsed_ms.saturating_add(resp.elapsed_ms);
        if total_elapsed_ms > req.policy.max_duration_ms {
            return AttemptFetchOutcome::Transient {
                fetch_status: FetchStatus::TimedOut,
                health: SourceHealth::Inaccessible {
                    reason: "time_budget_exceeded".into(),
                },
                error_code: "timed_out".into(),
                reason: format!("elapsed {total_elapsed_ms}ms exceeded budget"),
            };
        }

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            if redirects_followed >= req.policy.max_redirects {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::RedirectBlocked,
                    health: SourceHealth::Inaccessible {
                        reason: "redirect_limit_exceeded".into(),
                    },
                    error_code: "redirect_blocked".into(),
                    reason: "max_redirects exceeded".into(),
                };
            }
            let Some(loc) = resp.redirect_location.as_deref() else {
                return AttemptFetchOutcome::Permanent {
                    fetch_status: FetchStatus::RedirectBlocked,
                    health: SourceHealth::Inaccessible {
                        reason: "redirect_missing_location".into(),
                    },
                    error_code: "redirect_blocked".into(),
                    reason: "redirect missing location".into(),
                };
            };
            match validate_retrieval_url(loc, req.policy.allowed_hosts.as_ref()) {
                Ok(safe_loc) => {
                    redirects_followed += 1;
                    current_url = safe_loc;
                    continue;
                }
                Err(reason) => {
                    return AttemptFetchOutcome::Permanent {
                        fetch_status: FetchStatus::RedirectBlocked,
                        health: SourceHealth::Inaccessible {
                            reason: format!("restricted_redirect:{reason}"),
                        },
                        error_code: "unsafe_url".into(),
                        reason,
                    };
                }
            }
        }

        if resp.status_code == 401 || resp.status_code == 403 {
            return AttemptFetchOutcome::Permanent {
                fetch_status: FetchStatus::Denied,
                health: SourceHealth::Inaccessible {
                    reason: format!("http_{}", resp.status_code),
                },
                error_code: "denied".into(),
                reason: format!("http {}", resp.status_code),
            };
        }

        if resp.status_code == 404 || resp.status_code == 410 {
            return AttemptFetchOutcome::Permanent {
                fetch_status: FetchStatus::NotFound,
                health: SourceHealth::Deleted {
                    detected_at: Some(req.retrieved_at.clone()),
                },
                error_code: "not_found".into(),
                reason: format!("http {}", resp.status_code),
            };
        }

        if resp.body.len() > req.policy.max_bytes {
            return AttemptFetchOutcome::Permanent {
                fetch_status: FetchStatus::TooLarge,
                health: SourceHealth::Inaccessible {
                    reason: "response_exceeds_max_bytes".into(),
                },
                error_code: "too_large".into(),
                reason: format!(
                    "response {} bytes exceeds max_bytes {}",
                    resp.body.len(),
                    req.policy.max_bytes
                ),
            };
        }

        return AttemptFetchOutcome::Succeeded(resp);
    }
}

/// Bounded transient-retry cited intake emitting content-keyed per-record receipts,
/// idempotent partial-batch continuation (zero duplicate already-admitted segments),
/// permanent-error fail-fast (zero retries on Denied/TooLarge/Malformed/UnsafeUrl),
/// and explicit reporting of `missing_relationships` (#122, #244).
pub fn retain_cited_content_with_retries(
    req: &RetainCitedRequest,
    transport: &dyn CitedTransport,
    max_retries: u8,
    expected_relationships: &[String],
) -> Result<Value> {
    if req.policy.allow_ambient_credentials {
        return Err("policy_violation: ambient credential forwarding is strictly forbidden".into());
    }
    if req.policy.max_depth > 1 {
        return Err("policy_violation: max_depth exceeds bounded retrieval limit".into());
    }

    let base_commit = revision(&req.base)?;
    let snap = Snapshot::load(&base_commit)?;
    let all_bookmarks = load_all_reading_entries(&base_commit)?;
    let bookmark = all_bookmarks
        .get(&req.bookmark_node_id)
        .ok_or_else(|| format!("unknown reading-list bookmark node {}", req.bookmark_node_id))?;

    if !req.policy.explicit_retention_requested {
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": bookmark.canonical_url,
            "fetch_status": FetchStatus::SkippedNotRequested,
            "extraction_status": ExtractionStatus::NotRun,
            "searchable_coverage": bookmark.coverage,
            "attempts": 0,
            "max_retries": max_retries,
            "passages_committed": 0,
            "admitted_count": 0,
            "deduplicated_count": 0,
            "receipts": [],
            "missing_relationships": expected_relationships,
            "semantic_capture_complete": false,
            "retryable": true,
            "commit": base_commit,
        }));
    }

    let initial_url = match validate_retrieval_url(
        &bookmark.canonical_url,
        req.policy.allowed_hosts.as_ref(),
    ) {
        Ok(u) => u,
        Err(reason) => {
            let new_commit = update_bookmark_status(
                &base_commit,
                &req.branch,
                &snap,
                req.bookmark_node_id,
                SourceHealth::Inaccessible {
                    reason: reason.clone(),
                },
                None,
                req.retrieved_at_unix,
            )?;
            let receipt = IntakeRecordReceipt {
                source_url: bookmark.canonical_url.clone(),
                resolved_revision: req
                    .requested_revision
                    .clone()
                    .or_else(|| bookmark.pinned_revision.clone()),
                segment_index: 0,
                content_sha256: sha256_hex(bookmark.canonical_url.as_bytes()),
                record_id: None,
                status: IntakeReceiptStatus::PermanentFailure,
                attempts: 1,
                error_code: Some("unsafe_url".into()),
            };
            return Ok(json!({
                "bookmark_node_id": req.bookmark_node_id,
                "bookmark_preserved": true,
                "canonical_source": bookmark.canonical_url,
                "fetch_status": FetchStatus::Denied,
                "extraction_status": ExtractionStatus::NotRun,
                "searchable_coverage": bookmark.coverage,
                "attempts": 1,
                "max_retries": max_retries,
                "passages_committed": 0,
                "admitted_count": 0,
                "deduplicated_count": 0,
                "receipts": [receipt],
                "missing_relationships": expected_relationships,
                "semantic_capture_complete": false,
                "retryable": false,
                "reason": reason,
                "commit": new_commit,
            }));
        }
    };

    let max_attempts = 1u8.saturating_add(max_retries);
    let mut attempts: u8 = 0;
    let response = loop {
        attempts = attempts.saturating_add(1);
        match execute_single_fetch_attempt(&initial_url, req, bookmark, transport) {
            AttemptFetchOutcome::Succeeded(resp) => break resp,
            AttemptFetchOutcome::Transient {
                fetch_status,
                health,
                error_code,
                reason,
            } => {
                if attempts < max_attempts {
                    continue;
                }
                let new_commit = update_bookmark_status(
                    &base_commit,
                    &req.branch,
                    &snap,
                    req.bookmark_node_id,
                    health,
                    None,
                    req.retrieved_at_unix,
                )?;
                let receipt = IntakeRecordReceipt {
                    source_url: bookmark.canonical_url.clone(),
                    resolved_revision: req
                        .requested_revision
                        .clone()
                        .or_else(|| bookmark.pinned_revision.clone()),
                    segment_index: 0,
                    content_sha256: sha256_hex(bookmark.canonical_url.as_bytes()),
                    record_id: None,
                    status: IntakeReceiptStatus::PermanentFailure,
                    attempts,
                    error_code: Some(format!("transient_retries_exhausted:{error_code}")),
                };
                return Ok(json!({
                    "bookmark_node_id": req.bookmark_node_id,
                    "bookmark_preserved": true,
                    "canonical_source": bookmark.canonical_url,
                    "fetch_status": fetch_status,
                    "extraction_status": ExtractionStatus::NotRun,
                    "searchable_coverage": bookmark.coverage,
                    "attempts": attempts,
                    "max_retries": max_retries,
                    "passages_committed": 0,
                    "admitted_count": 0,
                    "deduplicated_count": 0,
                    "receipts": [receipt],
                    "missing_relationships": expected_relationships,
                    "semantic_capture_complete": false,
                    "retryable": true,
                    "reason": reason,
                    "commit": new_commit,
                }));
            }
            AttemptFetchOutcome::Permanent {
                fetch_status,
                health,
                error_code,
                reason,
            } => {
                let new_commit = update_bookmark_status(
                    &base_commit,
                    &req.branch,
                    &snap,
                    req.bookmark_node_id,
                    health,
                    None,
                    req.retrieved_at_unix,
                )?;
                let receipt = IntakeRecordReceipt {
                    source_url: bookmark.canonical_url.clone(),
                    resolved_revision: req
                        .requested_revision
                        .clone()
                        .or_else(|| bookmark.pinned_revision.clone()),
                    segment_index: 0,
                    content_sha256: sha256_hex(bookmark.canonical_url.as_bytes()),
                    record_id: None,
                    status: IntakeReceiptStatus::PermanentFailure,
                    attempts,
                    error_code: Some(error_code),
                };
                return Ok(json!({
                    "bookmark_node_id": req.bookmark_node_id,
                    "bookmark_preserved": true,
                    "canonical_source": bookmark.canonical_url,
                    "fetch_status": fetch_status,
                    "extraction_status": ExtractionStatus::NotRun,
                    "searchable_coverage": bookmark.coverage,
                    "attempts": attempts,
                    "max_retries": max_retries,
                    "passages_committed": 0,
                    "admitted_count": 0,
                    "deduplicated_count": 0,
                    "receipts": [receipt],
                    "missing_relationships": expected_relationships,
                    "semantic_capture_complete": false,
                    "retryable": false,
                    "reason": reason,
                    "commit": new_commit,
                }));
            }
        }
    };

    let doc_content_sha256 = sha256_hex(&response.body);
    let canonical_source = canonicalize_reading_url(
        &bookmark.canonical_url,
        Some(&bookmark.scope),
        response
            .resolved_revision
            .as_deref()
            .or(bookmark.pinned_revision.as_deref()),
    )
    .map(|i| i.canonical_url)
    .unwrap_or_else(|_| bookmark.canonical_url.clone());

    let (extraction_status, raw_chunks) =
        parse_by_content_type(&response.content_type, &response.body, response.truncated);

    if raw_chunks.is_empty() {
        let new_commit = update_bookmark_status(
            &base_commit,
            &req.branch,
            &snap,
            req.bookmark_node_id,
            SourceHealth::Inaccessible {
                reason: "malformed_or_unparseable_content".into(),
            },
            None,
            req.retrieved_at_unix,
        )?;
        let receipt = IntakeRecordReceipt {
            source_url: canonical_source.clone(),
            resolved_revision: response.resolved_revision.clone(),
            segment_index: 0,
            content_sha256: doc_content_sha256.clone(),
            record_id: None,
            status: IntakeReceiptStatus::PermanentFailure,
            attempts,
            error_code: Some("malformed".into()),
        };
        return Ok(json!({
            "bookmark_node_id": req.bookmark_node_id,
            "bookmark_preserved": true,
            "canonical_source": canonical_source,
            "resolved_revision": response.resolved_revision,
            "content_sha256": doc_content_sha256,
            "fetch_status": FetchStatus::Succeeded,
            "extraction_status": extraction_status,
            "searchable_coverage": bookmark.coverage,
            "attempts": attempts,
            "max_retries": max_retries,
            "passages_committed": 0,
            "admitted_count": 0,
            "deduplicated_count": 0,
            "receipts": [receipt],
            "missing_relationships": expected_relationships,
            "semantic_capture_complete": false,
            "retryable": false,
            "commit": new_commit,
        }));
    }

    // Index already-admitted passages for `canonical_source` by content-keyed segment SHA-256
    // so interrupted partial batches resume cleanly without duplicating committed segments!
    let existing_passages = load_all_cited_passages(&base_commit)?;
    let mut existing_by_seg_sha: Map<String, u32> = Map::new();
    let mut previous_digest: Option<String> = None;
    let mut latest_prev_ts = i64::MIN;
    for (&nid, p) in &existing_passages {
        if p.canonical_source == canonical_source && p.statement_kind == StatementKind::AuthorStatement
        {
            existing_by_seg_sha.insert(sha256_hex(p.text.as_bytes()), nid);
            if p.content_sha256 != doc_content_sha256 && p.retrieved_at_unix >= latest_prev_ts {
                latest_prev_ts = p.retrieved_at_unix;
                previous_digest = Some(p.content_sha256.clone());
            }
        }
    }

    let searchable_coverage = match extraction_status {
        ExtractionStatus::Complete => ContentCoverage::FullRetainedContent,
        ExtractionStatus::Partial => ContentCoverage::PartialContent,
        ExtractionStatus::Malformed | ExtractionStatus::NotRun => ContentCoverage::BookmarkOnly,
    };
    let new_health = if let Some(ref prev_dig) = previous_digest {
        SourceHealth::Changed {
            previous_digest: Some(prev_dig.clone()),
            current_digest: Some(doc_content_sha256.clone()),
        }
    } else {
        SourceHealth::Available
    };

    let mut next_node_id = snap.records.keys().next_back().copied().unwrap_or(0) + 1;
    let source_label = format!("cited:{canonical_source}");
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
    let (time_id, new_times) = match snap.graph.times.iter().find(|(_, v)| *v == &req.retrieved_at) {
        Some((&id, _)) => (id, Map::new()),
        None => {
            let id = snap.graph.times.keys().next_back().copied().unwrap_or(0) + 1;
            let mut m = Map::new();
            m.insert(id, req.retrieved_at.clone());
            (id, m)
        }
    };

    let mut nodes_to_commit = Vec::new();
    let mut auxiliary_map = Map::new();
    let mut bitemporal_map = Map::new();
    let mut passage_node_ids = Vec::new();
    let mut receipts: Vec<IntakeRecordReceipt> = Vec::new();
    let mut admitted_count = 0usize;
    let mut deduplicated_count = 0usize;
    let mut extracted_text_corpus = String::new();

    for (seg_idx, chunk) in raw_chunks.iter().enumerate() {
        let (clean_text, was_redacted) = redact_sensitive_text(&chunk.text);
        extracted_text_corpus.push_str(&clean_text);
        extracted_text_corpus.push('\n');
        let seg_sha = sha256_hex(clean_text.as_bytes());

        if let Some(&existing_nid) = existing_by_seg_sha.get(&seg_sha) {
            deduplicated_count += 1;
            receipts.push(IntakeRecordReceipt {
                source_url: canonical_source.clone(),
                resolved_revision: response.resolved_revision.clone(),
                segment_index: seg_idx,
                content_sha256: seg_sha,
                record_id: Some(existing_nid),
                status: IntakeReceiptStatus::Deduplicated,
                attempts,
                error_code: None,
            });
            continue;
        }

        let node_id = next_node_id;
        next_node_id += 1;
        existing_by_seg_sha.insert(seg_sha.clone(), node_id);

        let scan = inspect_untrusted_text(
            &clean_text,
            chunk.section.as_deref(),
            Some(&canonical_source),
            None,
        );
        let mut findings = Vec::new();
        if let Some(arr) = scan["findings"].as_array() {
            for f in arr {
                if let (Some(cat), Some(pat)) = (f["category"].as_str(), f["pattern"].as_str()) {
                    findings.push(format!("{cat}:{pat}"));
                }
            }
        }
        let quarantined = !findings.is_empty();

        let passage_id = sha256_hex(
            format!(
                "{}|{}|{}|{}|{}",
                canonical_source,
                response
                    .resolved_revision
                    .as_deref()
                    .unwrap_or(&doc_content_sha256),
                chunk.page.unwrap_or(0),
                chunk.section.as_deref().unwrap_or(""),
                clean_text
            )
            .as_bytes(),
        );

        let passage = CitedPassage {
            schema_version: CITED_PASSAGE_SCHEMA_VERSION.to_owned(),
            passage_id: passage_id.clone(),
            bookmark_node_id: req.bookmark_node_id,
            canonical_source: canonical_source.clone(),
            resolved_revision: response.resolved_revision.clone(),
            content_sha256: doc_content_sha256.clone(),
            retrieved_at: req.retrieved_at.clone(),
            retrieved_at_unix: req.retrieved_at_unix,
            page: chunk.page,
            section: chunk.section.clone(),
            statement_kind: StatementKind::AuthorStatement,
            text: clean_text.clone(),
            supersedes_digest: previous_digest.clone(),
            untrusted_data: true,
            quarantined,
            injection_findings: findings,
            redaction_applied: was_redacted,
        };

        let wire_payload = truncate_utf8_bytes(&clean_text, MAX_WIRE_PAYLOAD_BYTES);
        let mut aux = if clean_text.len() > MAX_WIRE_PAYLOAD_BYTES {
            AuxiliaryRecord::with_long_body(node_id, Some(passage_id), clean_text)
        } else {
            AuxiliaryRecord {
                node_id,
                external_id: Some(passage_id),
                ..Default::default()
            }
        };
        aux.metadata.insert(
            AUX_CITED_PASSAGE_KEY.into(),
            serde_json::to_value(&passage).map_err(|e| format!("encode cited passage: {e}"))?,
        );
        auxiliary_map.insert(node_id, aux);

        let mut metadata = Map::new();
        metadata.insert("sensitivity".into(), req.policy.sensitivity);
        metadata.insert("node_kind".into(), 6);
        metadata.insert("source_kind".into(), 2);
        metadata.insert("derivation_kind".into(), 1);

        nodes_to_commit.push(Input {
            id: node_id,
            payload: wire_payload,
            source: source_id,
            time: time_id,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&metadata)
                    .map_err(|e| e.to_string())?,
            ),
            context: Context {
                provenance: format!("cited_passage:{}", &doc_content_sha256[..16]),
                labels: Set::new(),
                edges: vec![Edge {
                    kind: "derived_from".into(),
                    target: req.bookmark_node_id,
                    reason: Some("bounded_cited_retrieval".into()),
                    asserted_by: Some("memoria-cited-retrieval".into()),
                    evidence_ref: Some(doc_content_sha256.clone()),
                    source_revision: response.resolved_revision.clone(),
                }],
            },
            replaces: false,
        });

        let mut bt = BitemporalRecord {
            temporal: TemporalEnvelope {
                known_at: Some(TemporalPoint::exact(req.retrieved_at_unix)),
                observation_time: Some(TemporalPoint::exact(req.retrieved_at_unix)),
                ..Default::default()
            },
            retention_until: req.policy.retention_until,
            ..Default::default()
        };
        bt.dimensions.sensitivity = Some(req.policy.sensitivity);
        bitemporal_map.insert(node_id, bt);
        passage_node_ids.push(node_id);
        admitted_count += 1;

        receipts.push(IntakeRecordReceipt {
            source_url: canonical_source.clone(),
            resolved_revision: response.resolved_revision.clone(),
            segment_index: seg_idx,
            content_sha256: seg_sha,
            record_id: Some(node_id),
            status: if attempts > 1 {
                IntakeReceiptStatus::RetriedTransient
            } else {
                IntakeReceiptStatus::Admitted
            },
            attempts,
            error_code: None,
        });
    }

    // Check expected semantic relationships explicitly (never infer complete semantic capture
    // from fetch/extraction success alone!).
    let mut extracted_links: Vec<String> = Vec::new();
    if let Ok(body_str) = std::str::from_utf8(&response.body) {
        if let Ok(ext) = extract_authorized_document(&AuthorizedExtractRequest {
            content_type: response.content_type.clone(),
            body: body_str.to_owned(),
            source_url: Some(canonical_source.clone()),
            truncated: response.truncated,
            max_bytes: Some(req.policy.max_bytes),
        }) {
            for link in &ext.preserved_links {
                if let Some(href) = link.get("href").and_then(Value::as_str) {
                    extracted_links.push(href.to_ascii_lowercase());
                }
                if let Some(text) = link.get("text").and_then(Value::as_str) {
                    extracted_links.push(text.to_ascii_lowercase());
                }
            }
        }
    }
    let corpus_low = extracted_text_corpus.to_ascii_lowercase();
    let mut missing_relationships: Vec<String> = Vec::new();
    for (miss_offset, expected) in expected_relationships.iter().enumerate() {
        let needle = expected.trim();
        if needle.is_empty() {
            continue;
        }
        let needle_low = needle.to_ascii_lowercase();
        let found = corpus_low.contains(&needle_low)
            || extracted_links.iter().any(|l| l.contains(&needle_low));
        if !found {
            missing_relationships.push(needle.to_owned());
            receipts.push(IntakeRecordReceipt {
                source_url: canonical_source.clone(),
                resolved_revision: response.resolved_revision.clone(),
                segment_index: raw_chunks.len() + miss_offset,
                content_sha256: sha256_hex(needle.as_bytes()),
                record_id: None,
                status: IntakeReceiptStatus::MissingExpectedLink,
                attempts,
                error_code: Some("missing_expected_link".into()),
            });
        }
    }

    let final_commit = if !nodes_to_commit.is_empty() || bookmark.coverage != searchable_coverage {
        let bm_node = &snap.records[&req.bookmark_node_id];
        let bm_ctx = &snap.graph.nodes[&req.bookmark_node_id];
        let bm_spec = format!("{base_commit}:note-data/aux/{}.json", req.bookmark_node_id);
        let raw_bm_aux = git(&["cat-file", "blob", &bm_spec], &[])
            .map_err(|_| format!("bookmark {} missing aux", req.bookmark_node_id))?;
        let mut bm_aux: AuxiliaryRecord =
            serde_json::from_slice(&raw_bm_aux).map_err(|e| format!("parse bm aux: {e}"))?;
        let mut bm_entry: ReadingListEntry = serde_json::from_value(
            bm_aux
                .metadata
                .get(AUX_READING_LIST_KEY)
                .cloned()
                .ok_or("bookmark missing reading_list_entry")?,
        )
        .map_err(|e| format!("decode bm reading entry: {e}"))?;
        bm_entry.source_health = new_health.clone();
        bm_entry.coverage = searchable_coverage;
        bm_entry.state_updated_at_unix = req.retrieved_at_unix;
        bm_aux.metadata.insert(
            AUX_READING_LIST_KEY.into(),
            serde_json::to_value(&bm_entry)
                .map_err(|e| format!("encode bm reading entry: {e}"))?,
        );
        auxiliary_map.insert(req.bookmark_node_id, bm_aux);

        let bm_meta: Map<String, u8> = Field::ALL
            .into_iter()
            .filter_map(|f| {
                bm_node
                    .metadata
                    .get(f)
                    .map(|v| (f.name().to_owned(), v.logical()))
            })
            .collect();
        nodes_to_commit.push(Input {
            id: req.bookmark_node_id,
            payload: bm_node.payload.clone(),
            source: bm_node.source,
            time: bm_node.time,
            metadata: Map::new(),
            classification: Some(
                crate::schema::explicit_form_from_logical_map(&bm_meta)
                    .map_err(|e| e.to_string())?,
            ),
            context: bm_ctx.clone(),
            replaces: true,
        });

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
            bitemporal: bitemporal_map,
            auxiliary: auxiliary_map,
            nodes: nodes_to_commit,
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        })?;
        res["commit"].as_str().unwrap_or("").to_owned()
    } else {
        base_commit
    };

    let semantic_capture_complete =
        extraction_status == ExtractionStatus::Complete && missing_relationships.is_empty();

    Ok(json!({
        "bookmark_node_id": req.bookmark_node_id,
        "bookmark_preserved": true,
        "canonical_source": canonical_source,
        "resolved_revision": response.resolved_revision,
        "content_sha256": doc_content_sha256,
        "previous_digest": previous_digest,
        "fetch_status": FetchStatus::Succeeded,
        "extraction_status": extraction_status,
        "searchable_coverage": searchable_coverage,
        "source_health": new_health,
        "attempts": attempts,
        "max_retries": max_retries,
        "passages_committed": admitted_count,
        "admitted_count": admitted_count,
        "deduplicated_count": deduplicated_count,
        "passage_node_ids": passage_node_ids,
        "receipts": receipts,
        "missing_relationships": missing_relationships,
        "semantic_capture_complete": semantic_capture_complete,
        "duplicate_import": admitted_count == 0 && deduplicated_count > 0,
        "retryable": extraction_status == ExtractionStatus::Partial,
        "commit": final_commit,
        "branch": req.branch,
    }))
}
