//! Offline intake, import, safe URL validation, and large-artifact blob custody (#9-#14).
//!
//! All staged inbox items and large artifact blobs live under `<git-common-dir>/memoria/`
//! — completely outside canonical `note-data/` — preserving Git speed, v2 datagram limits,
//! and strict separation between untrusted raw intake and verified canonical notes.

use crate::{archive::memoria_derived_dir, codec::sha256_hex, store::words};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    net::IpAddr,
    path::Path,
};

type Result<T> = std::result::Result<T, String>;

pub const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024; // 64 MiB default safety cap

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub kind: String,
    pub source_ref: String,
    pub title: Option<String>,
    pub raw_text: String,
    pub sha256: String,
    pub bytes: usize,
}

/// #12 Safe URL validator: enforces `http://` or `https://` only, rejects credentials,
/// localhost/loopback, RFC 1918 private networks, and link-local/cloud-metadata IPs.
pub fn validate_safe_url(raw: &str) -> Result<Value> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 || url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid or oversized URL".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "URL must include http:// or https:// scheme".to_string())?;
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
        return Err("disallowed local or internal host".into());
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
            return Err("disallowed private, loopback, or metadata IP address".into());
        }
    }
    Ok(json!({
        "safe": true,
        "scheme": scheme_low,
        "host": host,
        "url": url,
        "fetched": false
    }))
}

/// #9 Universal inbox: stage an untrusted intake item content-addressed by SHA-256 outside `note-data/`.
pub fn inbox_stage(
    kind: &str,
    source_ref: &str,
    title: Option<&str>,
    raw_text: &str,
) -> Result<Value> {
    if kind.trim().is_empty() || raw_text.trim().is_empty() {
        return Err("inbox item requires non-empty kind and raw_text".into());
    }
    let digest = sha256_hex(raw_text.as_bytes());
    let id = digest[..16].to_owned();
    let item = InboxItem {
        id: id.clone(),
        kind: kind.trim().to_owned(),
        source_ref: source_ref.trim().to_owned(),
        title: title.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
        raw_text: raw_text.to_owned(),
        sha256: digest.clone(),
        bytes: raw_text.len(),
    };
    let dir = memoria_derived_dir()?.join("inbox");
    fs::create_dir_all(&dir).map_err(|e| format!("create inbox dir: {e}"))?;
    let path = dir.join(format!("{id}.json"));
    let duplicate = path.exists();
    if !duplicate {
        let encoded = serde_json::to_vec_pretty(&item).map_err(|_| "encode inbox item")?;
        fs::write(&path, encoded).map_err(|e| format!("write inbox item: {e}"))?;
    }
    Ok(json!({
        "id": id,
        "sha256": digest,
        "duplicate": duplicate,
        "bytes": raw_text.len(),
        "path": path.to_string_lossy()
    }))
}

pub fn inbox_list() -> Result<Value> {
    let dir = memoria_derived_dir()?.join("inbox");
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if let Ok(bytes) = fs::read(&p) {
                if let Ok(item) = serde_json::from_slice::<InboxItem>(&bytes) {
                    items.push(json!({
                        "id": item.id,
                        "kind": item.kind,
                        "source_ref": item.source_ref,
                        "title": item.title,
                        "sha256": item.sha256,
                        "bytes": item.bytes
                    }));
                }
            }
        }
    }
    Ok(json!({"count": items.len(), "items": items}))
}

fn collect_chrome_bookmarks(v: &Value, out: &mut Vec<(String, String)>) {
    if let Some(obj) = v.as_object() {
        if let (Some(url), Some(name)) = (
            obj.get("url").and_then(Value::as_str),
            obj.get("name").and_then(Value::as_str),
        ) {
            out.push((url.to_owned(), name.to_owned()));
        }
        if let Some(children) = obj.get("children").and_then(Value::as_array) {
            for c in children {
                collect_chrome_bookmarks(c, out);
            }
        }
        for (_, val) in obj {
            if val.is_object() {
                collect_chrome_bookmarks(val, out);
            }
        }
    }
}

/// #10 Import Netscape HTML bookmarks or Chrome JSON bookmarks into the universal inbox,
/// validating every URL through #12 and deduplicating by URL.
pub fn import_bookmarks(path: &str) -> Result<Value> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read bookmarks: {e}"))?;
    let mut extracted: Vec<(String, String)> = Vec::new();

    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        collect_chrome_bookmarks(&val, &mut extracted);
    } else {
        // Parse Netscape HTML `<A HREF="...">Title</A>` entries.
        let lower = raw.to_ascii_lowercase();
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find("href=\"") {
            let start = pos + rel + 6;
            let Some(end_rel) = raw[start..].find('"') else {
                break;
            };
            let url = raw[start..start + end_rel].to_owned();
            let after_quote = start + end_rel + 1;
            let title = if let Some(gt) = raw[after_quote..].find('>') {
                let t_start = after_quote + gt + 1;
                if let Some(lt) = lower[t_start..].find("</a>") {
                    raw[t_start..t_start + lt].trim().to_owned()
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            extracted.push((url, title));
            pos = after_quote;
        }
    }

    let mut seen_urls = Set::new();
    let mut staged = 0usize;
    let mut rejected = Vec::new();
    for (url, title) in extracted {
        if !seen_urls.insert(url.clone()) {
            continue;
        }
        match validate_safe_url(&url) {
            Ok(_) => {
                let body = if title.is_empty() {
                    url.clone()
                } else {
                    format!("{title} — {url}")
                };
                inbox_stage("bookmark", &url, Some(&title), &body)?;
                staged += 1;
            }
            Err(reason) => {
                rejected.push(json!({"url": url, "reason": reason}));
            }
        }
    }
    Ok(json!({
        "staged": staged,
        "rejected": rejected
    }))
}

/// #11 Import RFC 5322/mbox email messages or JSON chat/saved-post exports into the universal inbox.
pub fn import_messages(path: &str) -> Result<Value> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read messages: {e}"))?;
    let mut staged = 0usize;
    if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&raw) {
        for entry in arr {
            let author = entry
                .get("author")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let text = entry
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if text.is_empty() {
                continue;
            }
            let url = entry.get("url").and_then(Value::as_str).unwrap_or(author);
            let title = entry.get("title").and_then(Value::as_str);
            inbox_stage("message", url, title, &format!("{author}: {text}"))?;
            staged += 1;
        }
    } else {
        // Parse mbox / RFC 5322 message blocks separated by `From ` lines.
        let mut blocks: Vec<String> = Vec::new();
        let mut cur = String::new();
        for line in raw.lines() {
            if line.starts_with("From ") && !cur.trim().is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
            cur.push_str(line);
            cur.push('\n');
        }
        if !cur.trim().is_empty() {
            blocks.push(cur);
        }
        for block in blocks {
            let mut from = String::new();
            let mut subject = String::new();
            let mut body_lines = Vec::new();
            let mut in_body = false;
            for line in block.lines() {
                if !in_body {
                    if line.trim().is_empty() {
                        in_body = true;
                    } else if let Some(v) = line.strip_prefix("From:") {
                        from = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("Subject:") {
                        subject = v.trim().to_owned();
                    }
                } else {
                    body_lines.push(line);
                }
            }
            let body = body_lines.join("\n").trim().to_owned();
            if !body.is_empty() || !subject.is_empty() {
                let text = if subject.is_empty() {
                    body
                } else {
                    format!("{subject}: {body}")
                };
                inbox_stage("email", &from, Some(&subject), &text)?;
                staged += 1;
            }
        }
    }
    Ok(json!({"staged": staged}))
}

/// #13 Store a large binary/document artifact content-addressed by SHA-256 outside `note-data/`.
pub fn blob_put(path: &str) -> Result<Value> {
    let p = Path::new(path);
    let meta = fs::metadata(p).map_err(|e| format!("stat artifact: {e}"))?;
    if !meta.is_file() {
        return Err("artifact path must be a regular file".into());
    }
    if meta.len() as usize > MAX_BLOB_BYTES {
        return Err("artifact exceeds 64 MiB custody limit".into());
    }
    let bytes = fs::read(p).map_err(|e| format!("read artifact: {e}"))?;
    let digest = sha256_hex(&bytes);
    let dir = memoria_derived_dir()?.join("blobs");
    fs::create_dir_all(&dir).map_err(|e| format!("create blobs dir: {e}"))?;
    let dest = dir.join(&digest);
    let deduplicated = dest.exists();
    if !deduplicated {
        fs::write(&dest, &bytes).map_err(|e| format!("write blob: {e}"))?;
    }
    Ok(json!({
        "sha256": digest,
        "bytes": bytes.len(),
        "deduplicated": deduplicated,
        "pointer": format!("memoria-blob:sha256:{digest}"),
        "path": dest.to_string_lossy()
    }))
}

pub fn blob_verify(expected_sha256: &str) -> Result<Value> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid sha256 digest".into());
    }
    let path = memoria_derived_dir()?.join("blobs").join(expected_sha256);
    let bytes = fs::read(&path).map_err(|_| "blob not found".to_string())?;
    let actual = sha256_hex(&bytes);
    if actual != expected_sha256 {
        return Err("blob checksum mismatch".into());
    }
    Ok(json!({
        "verified": true,
        "sha256": actual,
        "bytes": bytes.len()
    }))
}

/// #14 Deterministic source-grounded cataloguing hint (keywords + datagram byte budget check).
pub fn catalogue_hint(text: &str) -> Value {
    let trimmed = text.trim();
    let bytes = trimmed.len();
    let mut freq: Map<String, usize> = Map::new();
    for w in words(trimmed) {
        if w.len() >= 4 {
            *freq.entry(w).or_default() += 1;
        }
    }
    let mut terms: Vec<(String, usize)> = freq.into_iter().collect();
    terms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let keywords: Vec<String> = terms.into_iter().take(8).map(|(k, _)| k).collect();
    json!({
        "bytes": bytes,
        "fits_single_datagram": bytes > 0 && bytes <= 240,
        "suggested_keywords": keywords
    })
}
