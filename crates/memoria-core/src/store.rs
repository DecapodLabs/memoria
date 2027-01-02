//! Git object storage. Only a new pending branch becomes visible on capture.
use crate::{Datagram, Field, MaintenanceState, Predicate, References, VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::{BTreeMap as Map, BTreeSet as Set},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

thread_local! {
    static REPO_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

struct RepoRootGuard(Option<PathBuf>);
impl Drop for RepoRootGuard {
    fn drop(&mut self) {
        REPO_ROOT.with(|cell| {
            *cell.borrow_mut() = self.0.take();
        });
    }
}

/// Run `f` with all `memoria-core` Git and filesystem operations scoped to `root`.
/// Thread-local and panic-safe; never mutates process-global current working directory.
pub fn with_repo_root<T>(root: &Path, f: impl FnOnce() -> T) -> T {
    let prev = REPO_ROOT.with(|cell| cell.borrow_mut().replace(root.to_path_buf()));
    let _guard = RepoRootGuard(prev);
    f()
}

/// Return the active repository root (scoped `MemoriaEngine` root if set, else current dir).
pub fn current_repo_root() -> Result<PathBuf> {
    REPO_ROOT.with(|cell| {
        if let Some(ref p) = *cell.borrow() {
            Ok(p.clone())
        } else {
            std::env::current_dir().map_err(|e| e.to_string())
        }
    })
}

/// Resolve a relative path against the active repository root.
pub fn repo_path(rel: &str) -> PathBuf {
    REPO_ROOT.with(|cell| match &*cell.borrow() {
        Some(root) => root.join(rel),
        None => PathBuf::from(rel),
    })
}

/// Returns `Some(node_id)` iff `rest` (path after `note-data/`) is a valid auxiliary record path
/// `aux/<u32>.json`.
/// Split UTF-8 text into bounded chunks <= `max_bytes` on whitespace/char boundaries.
pub fn chunk_utf8(text: &str, max_bytes: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return Vec::new();
    }
    if trimmed.len() <= max_bytes {
        return vec![trimmed.to_string()];
    }
    let mut chunks = Vec::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        if rest.len() <= max_bytes {
            chunks.push(rest.trim().to_string());
            break;
        }
        let mut cut = max_bytes;
        while cut > 0 && !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(ws) = rest[..cut].rfind(char::is_whitespace) {
            if ws > max_bytes / 3 {
                cut = ws;
            }
        }
        if cut == 0 {
            cut = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
        chunks.push(rest[..cut].trim().to_string());
        rest = rest[cut..].trim_start();
    }
    chunks.into_iter().filter(|c| !c.is_empty()).collect()
}

pub fn parse_aux_path(rest: &str) -> Option<u32> {
    let id_str = rest.strip_prefix("aux/")?.strip_suffix(".json")?;
    let id: u32 = id_str.parse().ok()?;
    (id > 0 && id.to_string() == id_str).then_some(id)
}

type Result<T> = std::result::Result<T, String>;
type Dict = Map<u32, String>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attention {
    #[default]
    Active,
    Deferred(u64),
    Dormant,
    Dismissed,
    Resolved,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub kind: String,
    pub target: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
}

/// Optional attachment kept completely separate from fixed 256-byte datagrams (#101).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub kind: String,
    pub content_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asserted_by: Option<String>,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub provenance: String,
    #[serde(default)]
    pub labels: Set<u32>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    pub sources: Dict,
    pub times: Dict,
    pub labels: Dict,
    pub postings: Map<u32, Set<u32>>,
    pub nodes: Map<u32, Context>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub attention: Map<u32, Attention>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub aliases: Map<String, u32>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub attachments: Map<u32, Vec<Attachment>>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub bitemporal: Map<u32, crate::bitemporal::BitemporalRecord>,
}
impl References for Graph {
    fn source(&self, id: u32) -> bool {
        self.sources.contains_key(&id)
    }
    fn time(&self, id: u32) -> bool {
        self.times.contains_key(&id)
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub id: u32,
    pub payload: String,
    #[serde(default)]
    pub source: u32,
    #[serde(default)]
    pub time: u32,
    #[serde(default)]
    pub metadata: Map<String, u8>,
    #[serde(default)]
    pub classification: Option<serde_json::Value>,
    pub context: Context,
    #[serde(default)]
    pub replaces: bool,
}

/// Canonical runtime-enforced 14-dimension classification check for every datagram write (#186).
pub fn resolve_input_classification(
    input: &Input,
) -> Result<crate::schema::ValidatedClassification> {
    if !input.metadata.is_empty() {
        return Err(
            "CLASSIFICATION_LEGACY_METADATA_REJECTED: legacy partial 'metadata' map is not accepted; submit a complete 14-field 'classification' form (see `memoria schema`)"
                .into(),
        );
    }
    let Some(raw) = input.classification.as_ref() else {
        return Err(
            "CLASSIFICATION_OMITTED_FIELDS: complete 14-field 'classification' form is mandatory for every admitted datagram (see `memoria schema` or `memoria discover`)"
                .into(),
        );
    };
    crate::schema::validate_classification_value(raw).map_err(|e| format!("{}: {}", e.code(), e))
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub version: u8,
    pub base: String,
    pub branch: String,
    #[serde(default)]
    pub sources: Dict,
    #[serde(default)]
    pub times: Dict,
    #[serde(default)]
    pub labels: Dict,
    #[serde(default)]
    pub rename_labels: Dict,
    #[serde(default)]
    pub attention: Map<u32, Attention>,
    #[serde(default)]
    pub attachments: Map<u32, Vec<Attachment>>,
    #[serde(default)]
    pub bitemporal: Map<u32, crate::bitemporal::BitemporalRecord>,
    #[serde(default)]
    pub auxiliary: Map<u32, crate::engine::AuxiliaryRecord>,
    #[serde(default)]
    pub nodes: Vec<Input>,
    #[serde(default)]
    pub archive_now: Option<u64>,
    #[serde(default)]
    pub archive_age_secs: Option<u64>,
    #[serde(default)]
    pub auto_fetch: Option<bool>,
    #[serde(default)]
    pub auto_merge: Option<bool>,
    #[serde(default)]
    pub auto_push: Option<bool>,
    #[serde(default)]
    pub remote: Option<String>,
}

pub fn git(args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    git_indexed(None, args, input)
}

fn git_indexed(index: Option<&Path>, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let git_bin = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let mut cmd = Command::new(git_bin);
    if let Some(index) = index {
        cmd.env("GIT_INDEX_FILE", index);
    }
    if let Some(root) = REPO_ROOT.with(|cell| cell.borrow().clone()) {
        cmd.current_dir(root);
    }
    let mut child = cmd
        .arg("--no-replace-objects")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().unwrap();
    // Always write non-empty stdin on a concurrent scoped thread while draining stdout/stderr
    // so batched commands like `git cat-file --batch` can never deadlock on OS pipe buffers (#299).
    let (sent, out) = if input.is_empty() {
        drop(stdin);
        let o = child.wait_with_output().map_err(|e| e.to_string());
        (Ok(()), o)
    } else {
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let res = stdin.write_all(input);
                drop(stdin);
                res
            });
            let out = child.wait_with_output().map_err(|e| e.to_string());
            let sent = writer
                .join()
                .map_err(|_| std::io::Error::other("git stdin writer thread panicked"))
                .and_then(|r| r);
            (sent, out)
        })
    };
    let out = out?;
    if !out.status.success() || sent.is_err() {
        // Classify the rejection without returning remote diagnostics, which can contain private data.
        if args.first() == Some(&"push") {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.lines().any(|line| {
                line.starts_with("remote:")
                    && (line.contains("GH006: Protected branch update failed")
                        || line.contains("Changes must be made through a pull request"))
            }) {
                return Err("git push requires pull request".into());
            }
        }
        return Err(format!("git {} failed", args[0]));
    }
    Ok(out.stdout)
}

/// Read an exact list of Git blob OIDs in a single `git cat-file --batch` subprocess.
pub fn cat_file_batch(oids: &[String]) -> Result<Vec<Vec<u8>>> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = Vec::with_capacity(oids.len() * 42);
    for id in oids {
        input.extend_from_slice(id.as_bytes());
        input.push(b'\n');
    }
    let out = git(&["cat-file", "--batch"], &input)?;
    let mut pos = 0usize;
    let mut blobs = Vec::with_capacity(oids.len());
    for _ in oids {
        let nl = out[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("truncated git cat-file --batch header")?;
        let header = std::str::from_utf8(&out[pos..pos + nl])
            .map_err(|_| "invalid git cat-file --batch header")?;
        pos += nl + 1;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            return Err("missing or non-blob git object".into());
        }
        let size: usize = parts[2]
            .parse()
            .map_err(|_| "invalid blob size in git cat-file --batch")?;
        if pos + size + 1 > out.len() {
            return Err("truncated git cat-file --batch body".into());
        }
        blobs.push(out[pos..pos + size].to_vec());
        pos += size + 1; // trailing newline
    }
    Ok(blobs)
}

/// Parse `note-data/` tree at `commit` into `Option<(graph_blob_oid, Map<node_id, blob_oid>)>`.
pub(crate) fn parse_note_tree_opt(commit: &str) -> Result<Option<(String, Map<u32, String>)>> {
    let mut nodes = Map::new();
    let graph = visit_note_tree(commit, |id, hash| {
        nodes.insert(id, hash.to_owned());
    })?;
    Ok(graph.map(|graph| (graph, nodes)))
}

/// Validate every entry even when only the graph object is needed.
fn visit_note_tree(commit: &str, mut node: impl FnMut(u32, &str)) -> Result<Option<String>> {
    let listing = git(
        &["ls-tree", "--full-tree", "-rz", commit, "--", "note-data"],
        &[],
    )?;
    if listing.is_empty() {
        return Ok(None);
    }
    let mut graph_oid = None;
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let (header, path) = std::str::from_utf8(entry)
            .map_err(|_| "invalid path")?
            .split_once('\t')
            .ok_or("invalid tree")?;
        let hash = header
            .strip_prefix("100644 blob ")
            .ok_or("unexpected mode")?;
        if path == "note-data/graph" {
            graph_oid = Some(hash.to_owned());
        } else if let Some(rest) = path.strip_prefix("note-data/") {
            if parse_aux_path(rest).is_some() {
                continue;
            }
            let id: u32 = rest.parse().map_err(|_| "invalid node path")?;
            if id.to_string() != rest {
                return Err("noncanonical node path".into());
            }
            node(id, hash);
        } else {
            return Err("unexpected path in note-data".into());
        }
    }
    Ok(Some(graph_oid.ok_or("missing graph")?))
}

/// Parse `note-data/` tree at `commit` into `(graph_blob_oid, Map<node_id, blob_oid>)`.
pub(crate) fn parse_note_tree(commit: &str) -> Result<(String, Map<u32, String>)> {
    parse_note_tree_opt(commit)?.ok_or_else(|| "empty note-data tree".into())
}

pub fn oid(args: &[&str], input: &[u8]) -> Result<String> {
    let bytes = git(args, input)?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| "invalid git output")?
        .trim();
    if !matches!(s.len(), 40 | 64) || !s.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err("invalid object id".into());
    }
    Ok(s.to_owned())
}
pub fn revision(rev: &str) -> Result<String> {
    oid(
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
        &[],
    )
}
fn extend(dict: &mut Dict, entries: Dict) -> Result<()> {
    for (id, value) in entries {
        if id == 0 || value.trim().is_empty() || dict.get(&id).is_some_and(|v| v != &value) {
            return Err("dictionary collision or invalid entry".into());
        }
        dict.insert(id, value);
    }
    Ok(())
}
fn normalize(s: &str) -> String {
    s.trim().to_lowercase()
}
impl Graph {
    pub(crate) fn label_id(&self, name: &str) -> Result<u32> {
        let key = normalize(name);
        self.aliases
            .get(&key)
            .copied()
            .or_else(|| {
                self.labels
                    .iter()
                    .find(|(_, s)| normalize(s) == key)
                    .map(|(&id, _)| id)
            })
            .ok_or_else(|| "unknown label".into())
    }

    pub fn index(&self) -> Result<Map<u32, Set<u32>>> {
        let mut postings = Map::<u32, Set<u32>>::new();
        for d in [&self.labels, &self.sources, &self.times] {
            if d.iter().any(|(&id, v)| id == 0 || v.trim().is_empty()) {
                return Err("invalid dictionary".into());
            }
        }
        if self
            .bitemporal
            .keys()
            .any(|id| !self.nodes.contains_key(id))
        {
            return Err("unknown bitemporal target".into());
        }
        if self.attention.keys().any(|id| !self.nodes.contains_key(id)) {
            return Err("unknown attention target".into());
        }
        for (id, list) in &self.attachments {
            if !self.nodes.contains_key(id) {
                return Err("unknown attachment target".into());
            }
            for att in list {
                if att.kind.trim().is_empty() || att.content_ref.trim().is_empty() {
                    return Err("invalid attachment".into());
                }
            }
        }
        let mut names = Set::new();
        for name in self.labels.values() {
            if !names.insert(normalize(name)) {
                return Err("ambiguous label".into());
            }
        }
        for (alias, id) in &self.aliases {
            if alias.is_empty()
                || *alias != normalize(alias)
                || !self.labels.contains_key(id)
                || !names.insert(alias.clone())
            {
                return Err("invalid or ambiguous alias".into());
            }
        }
        for (&id, ctx) in &self.nodes {
            if id == 0 || ctx.provenance.trim().is_empty() {
                return Err("missing identity or provenance".into());
            }
            for &label in &ctx.labels {
                if !self.labels.contains_key(&label) {
                    return Err("unknown label".into());
                }
                postings.entry(label).or_default().insert(id);
            }
            let mut edges = Set::new();
            for e in &ctx.edges {
                if !edges.insert((&e.kind, e.target)) {
                    return Err("duplicate edge".into());
                }
                if e.kind.trim().is_empty() || !self.nodes.contains_key(&e.target) {
                    return Err("invalid edge".into());
                }
            }
        }
        Ok(postings)
    }
}
#[derive(Default)]
pub struct Snapshot {
    pub graph: Graph,
    pub records: Map<u32, Datagram>,
}
impl Snapshot {
    pub fn load(commit: &str) -> Result<Self> {
        let (snap, _, _) = Self::load_with_counts(commit)?;
        Ok(snap)
    }

    pub fn load_with_counts(commit: &str) -> Result<(Self, usize, usize)> {
        if crate::glacier_cli::is_glacier_commit(commit) {
            let (snap, stats) = crate::glacier_cli::load_glacier_snapshot(commit)?;
            return Ok((
                snap,
                stats.blocks_inflated + stats.ledgers_opened + stats.adjacency_shards_opened + 1,
                stats.bytes_read as usize,
            ));
        }
        let listing = git(
            &["ls-tree", "--full-tree", "-rz", commit, "--", "note-data"],
            &[],
        )?;
        if listing.is_empty() {
            return Ok((Self::default(), 0, 0));
        }
        let mut files = Map::new();
        for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let (header, path) = std::str::from_utf8(entry)
                .map_err(|_| "invalid path")?
                .split_once('\t')
                .ok_or("invalid tree")?;
            let hash = header
                .strip_prefix("100644 blob ")
                .ok_or("unexpected mode")?;
            if path
                .strip_prefix("note-data/")
                .and_then(parse_aux_path)
                .is_some()
            {
                continue;
            }
            files.insert(path, hash);
        }
        let sidecar = files.remove("note-data/graph").ok_or("missing graph")?;
        let graph_raw = git(&["cat-file", "blob", sidecar], &[])?;
        let mut blobs_read = 1usize;
        let mut bytes_read = graph_raw.len();
        let graph: Graph = serde_json::from_slice(&graph_raw).map_err(|_| "invalid graph")?;
        if graph.index()? != graph.postings || files.len() != graph.nodes.len() {
            return Err("inconsistent graph".into());
        }
        let mut records = Map::new();
        let ordered_ids: Vec<u32> = graph.nodes.keys().copied().collect();
        let mut node_oids = Vec::with_capacity(ordered_ids.len());
        for &id in &ordered_ids {
            let path = format!("note-data/{id}");
            let hash = files.get(path.as_str()).ok_or("missing node")?;
            node_oids.push((*hash).to_owned());
        }
        let raw_nodes = cat_file_batch(&node_oids)?;
        blobs_read += raw_nodes.len();
        for (id, raw) in ordered_ids.into_iter().zip(raw_nodes) {
            bytes_read += raw.len();
            let node = Datagram::decode(&raw, &graph).map_err(|e| format!("{e:?}"))?;
            records.insert(id, node);
        }
        Ok((Self { graph, records }, blobs_read, bytes_read))
    }

    fn apply_delta_bytes(
        graph: &mut Graph,
        request: Capture,
    ) -> Result<(
        Vec<(u32, Vec<u8>)>,
        Vec<(u32, Vec<u8>)>,
        Vec<crate::schema::AdmittedRecordBinding>,
    )> {
        if request.version != VERSION
            || (request.nodes.is_empty()
                && request.attention.is_empty()
                && request.attachments.is_empty()
                && request.bitemporal.is_empty()
                && request.auxiliary.is_empty()
                && request.rename_labels.is_empty())
        {
            return Err("invalid version or empty batch".into());
        }
        for (id, name) in request.rename_labels {
            let old = graph.labels.get_mut(&id).ok_or("unknown label to rename")?;
            let key = normalize(&name);
            if key != normalize(old) {
                if graph.aliases.get(&key) == Some(&id) {
                    graph.aliases.remove(&key);
                }
                graph.aliases.insert(normalize(old), id);
            }
            *old = name;
        }
        graph.attention.extend(request.attention);
        for (id, list) in request.attachments {
            for att in &list {
                if att.kind.trim().is_empty() || att.content_ref.trim().is_empty() {
                    return Err("invalid attachment".into());
                }
            }
            graph.attachments.entry(id).or_default().extend(list);
        }
        graph.bitemporal.extend(request.bitemporal);
        let mut encoded_aux: Vec<(u32, Vec<u8>)> = Vec::with_capacity(request.auxiliary.len());
        for (id, aux) in request.auxiliary {
            aux.verify_integrity(id)?;
            if aux.long_body.is_some() {
                let att = Attachment {
                    kind: "long_body".into(),
                    content_ref: format!("note-data/aux/{id}.json"),
                    sha256: aux.body_sha256.clone(),
                    label: aux.external_id.clone(),
                    asserted_by: None,
                    verified: true,
                };
                let entry = graph.attachments.entry(id).or_default();
                if !entry.iter().any(|a| a.content_ref == att.content_ref) {
                    entry.push(att);
                }
            }
            let bytes = serde_json::to_vec(&aux).map_err(|_| "auxiliary encoding")?;
            encoded_aux.push((id, bytes));
        }
        extend(&mut graph.sources, request.sources)?;
        extend(&mut graph.times, request.times)?;
        extend(&mut graph.labels, request.labels)?;
        let mut seen = Set::new();
        let mut encoded_nodes: Vec<(u32, Vec<u8>)> = Vec::with_capacity(request.nodes.len());
        let mut bindings: Vec<crate::schema::AdmittedRecordBinding> =
            Vec::with_capacity(request.nodes.len());
        let mut touched_ids = Vec::with_capacity(request.nodes.len());
        for n in request.nodes {
            if !seen.insert(n.id) || graph.nodes.contains_key(&n.id) != n.replaces {
                return Err("duplicate node or missing correction target".into());
            }
            if n.replaces && n.payload != "[REDACTED]" {
                if let Ok(raw_old) = git(
                    &[
                        "cat-file",
                        "blob",
                        &format!("{}:note-data/{}", request.base, n.id),
                    ],
                    &[],
                ) {
                    if let Ok(old_rec) = Datagram::decode(&raw_old, graph) {
                        let old_superseded = old_rec.metadata.get(Field::MaintenanceState)
                            == Some(MaintenanceState::Superseded.into());
                        let old_dismissed =
                            graph.attention.get(&n.id) == Some(&Attention::Dismissed);
                        if old_rec.payload == "[REDACTED]" && old_superseded && old_dismissed {
                            return Err(format!(
                                "cannot silently resurrect redacted node {}",
                                n.id
                            ));
                        }
                    }
                }
            }
            if n.id == 0 || n.context.provenance.trim().is_empty() {
                return Err("missing identity or provenance".into());
            }
            let validated = resolve_input_classification(&n)?;
            let metadata = validated.metadata;
            let payload_sha256 = crate::schema::payload_sha256_hex(n.payload.as_bytes());
            let record = Datagram {
                metadata,
                source: n.source,
                time: n.time,
                payload: n.payload,
            };
            let bytes = record.encode(graph).map_err(|e| format!("{e:?}"))?;
            bindings.push(crate::schema::AdmittedRecordBinding {
                id: n.id,
                metadata_bits: metadata.bits(),
                metadata_present: metadata.presence(),
                assessed_mask: validated.assessed_mask,
                form_sha256: validated.form_sha256,
                payload_sha256,
            });
            // Remove old label postings if replacing an existing node.
            if let Some(old_ctx) = graph.nodes.get(&n.id) {
                for &old_lbl in &old_ctx.labels {
                    if let Some(set) = graph.postings.get_mut(&old_lbl) {
                        set.remove(&n.id);
                        if set.is_empty() {
                            graph.postings.remove(&old_lbl);
                        }
                    }
                }
            }
            for &lbl in &n.context.labels {
                if !graph.labels.contains_key(&lbl) {
                    return Err("unknown label".into());
                }
                graph.postings.entry(lbl).or_default().insert(n.id);
            }
            if n.replaces && record.payload == "[REDACTED]" {
                graph.attachments.remove(&n.id);
            }
            graph.nodes.insert(n.id, n.context);
            touched_ids.push(n.id);
            encoded_nodes.push((n.id, bytes));
        }
        // Validate edges on newly added/replaced nodes (after all batch node IDs are inserted)
        // plus dictionary/label/alias/attention invariants in O(delta + labels).
        for id in touched_ids {
            let mut edges = Set::new();
            for e in &graph.nodes[&id].edges {
                if !edges.insert((&e.kind, e.target)) {
                    return Err("duplicate edge".into());
                }
                if e.kind.trim().is_empty() || !graph.nodes.contains_key(&e.target) {
                    return Err("invalid edge".into());
                }
            }
        }
        if graph
            .attention
            .keys()
            .any(|id| !graph.nodes.contains_key(id))
        {
            return Err("unknown attention target".into());
        }
        if graph
            .attachments
            .keys()
            .any(|id| !graph.nodes.contains_key(id))
        {
            return Err("unknown attachment target".into());
        }
        if graph
            .bitemporal
            .keys()
            .any(|id| !graph.nodes.contains_key(id))
        {
            return Err("unknown bitemporal target".into());
        }
        for &(id, _) in &encoded_aux {
            if !graph.nodes.contains_key(&id) {
                return Err("unknown auxiliary target".into());
            }
        }
        let mut names = Set::new();
        for name in graph.labels.values() {
            if !names.insert(normalize(name)) {
                return Err("ambiguous label".into());
            }
        }
        for (alias, id) in &graph.aliases {
            if alias.is_empty()
                || *alias != normalize(alias)
                || !graph.labels.contains_key(id)
                || !names.insert(alias.clone())
            {
                return Err("invalid or ambiguous alias".into());
            }
        }
        Ok((encoded_nodes, encoded_aux, bindings))
    }

    fn build_tree_from_blobs(
        base: &str,
        graph: &Graph,
        node_blobs: &Map<u32, String>,
        aux_blobs: &Map<u32, String>,
    ) -> Result<String> {
        let graph_bytes = serde_json::to_vec(graph).map_err(|_| "graph encoding")?;
        let graph_hash = oid(&["hash-object", "-w", "--stdin"], &graph_bytes)?;
        let mut files = Vec::with_capacity((node_blobs.len() + 2) * 64);
        files.extend(format!("100644 blob {graph_hash}\tgraph\0").bytes());
        for (id, hash) in node_blobs {
            files.extend(format!("100644 blob {hash}\t{id}\0").bytes());
        }
        if !aux_blobs.is_empty() {
            let mut aux_entries = Vec::with_capacity(aux_blobs.len() * 64);
            for (id, hash) in aux_blobs {
                aux_entries.extend(format!("100644 blob {hash}\t{id}.json\0").bytes());
            }
            let aux_tree = oid(&["mktree", "-z"], &aux_entries)?;
            files.extend(format!("040000 tree {aux_tree}\taux\0").bytes());
        }
        let data = oid(&["mktree", "-z"], &files)?;
        let mut root = Vec::new();
        for entry in git(&["ls-tree", "--full-tree", "-z", base], &[])?.split(|&b| b == 0) {
            if !entry.is_empty()
                && entry.splitn(2, |&b| b == b'\t').nth(1) != Some(b"note-data".as_slice())
            {
                root.extend_from_slice(entry);
                root.push(0);
            }
        }
        root.extend(format!("040000 tree {data}\tnote-data\0").bytes());
        oid(&["mktree", "-z"], &root)
    }

    pub fn tree(&self, base: &str) -> Result<String> {
        self.tree_with_aux(base, &Map::new())
    }

    pub fn tree_with_aux(&self, base: &str, aux_blobs: &Map<u32, String>) -> Result<String> {
        let mut node_blobs = Map::new();
        for (id, n) in &self.records {
            let bytes = n.encode(&self.graph).map_err(|e| format!("{e:?}"))?;
            let hash = oid(&["hash-object", "-w", "--stdin"], &bytes)?;
            node_blobs.insert(*id, hash);
        }
        Self::build_tree_from_blobs(base, &self.graph, &node_blobs, aux_blobs)
    }
}

/// Import blobs in one stream. Neither a commit nor a ref is created by fast-import.
pub(crate) fn prepare_tree(
    base: &str,
    files: &[(String, Vec<u8>)],
    replace: bool,
) -> Result<String> {
    let mut stream = Vec::new();
    for (i, (_, data)) in files.iter().enumerate() {
        let mark = i + 1;
        let _ = writeln!(stream, "blob\nmark :{mark}\ndata {}", data.len());
        stream.extend_from_slice(data);
        let _ = writeln!(stream, "\nget-mark :{mark}");
    }
    stream.extend_from_slice(b"done\n");
    let marks = git(
        &[
            "-c",
            "pack.compression=1",
            "fast-import",
            "--quiet",
            "--done",
        ],
        &stream,
    )?;
    let ids = std::str::from_utf8(&marks)
        .map_err(|_| "invalid import output")?
        .lines();
    if ids.clone().count() != files.len() {
        return Err("incomplete blob import".into());
    }
    let mut info = Vec::new();
    for ((path, _), id) in files.iter().zip(ids) {
        if id.len() != base.len()
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || path.contains('\0')
        {
            return Err("invalid imported object".into());
        }
        let _ = write!(info, "100644 blob {id}\tnote-data/{path}\0");
    }
    indexed_tree(base, &info, replace)
}

/// Use a private index so preexisting staged changes cannot enter or be displaced by a capture.
pub(crate) fn indexed_tree(base: &str, info: &[u8], replace: bool) -> Result<String> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "memoria-index-{}-{seq}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).map_err(|_| "cannot create private index directory")?;
    let index = dir.join("index");
    let run = |args: &[&str], input: &[u8]| git_indexed(Some(&index), args, input);
    let result = (|| {
        run(&["read-tree", base], &[])?;
        if replace {
            let names = git(
                &["ls-tree", "-rz", "--name-only", base, "--", "note-data"],
                &[],
            )?;
            run(&["update-index", "--force-remove", "-z", "--stdin"], &names)?;
        }
        run(&["update-index", "-z", "--index-info"], info)?;
        let raw = run(&["write-tree"], &[])?;
        Ok(String::from_utf8(raw)
            .map_err(|_| "invalid tree id")?
            .trim()
            .to_owned())
    })();
    let _ = std::fs::remove_dir_all(dir);
    result
}

pub(crate) fn commit_prepared(base: &str, tree: &str, message: &str) -> Result<String> {
    if revision("HEAD")? != base {
        return Err("stale base".into());
    }
    let mut args = vec!["commit-tree", tree, "-p", base, "-m", message];
    if git(&["config", "--bool", "--get", "commit.gpgsign"], &[]).as_deref() == Ok(b"true\n") {
        args.push("-S");
    }
    oid(&args, &[])
}

/// Publish only if the write base and the destination are still as observed.
pub(crate) fn publish_pending(
    base: &str,
    branch: &str,
    commit: &str,
    old: Option<&str>,
) -> Result<()> {
    if !branch.starts_with("refs/") || branch == "refs/heads/" {
        return Err("invalid destination ref".into());
    }
    git(&["check-ref-format", branch], &[])?;
    let op = match old {
        Some(id) if id.len() == base.len() && id.bytes().all(|c| c.is_ascii_hexdigit()) => {
            format!("update {branch} {commit} {id}")
        }
        Some(_) => return Err("invalid expected revision".into()),
        None => format!("create {branch} {commit}"),
    };
    git(
        &["update-ref", "--stdin"],
        format!("verify HEAD {base}\n{op}\n").as_bytes(),
    )
    .map_err(|_| "cas failed: stale base or concurrent modification")?;
    Ok(())
}

struct DictRefs<'a> {
    sources: &'a Dict,
    times: &'a Dict,
}
impl References for DictRefs<'_> {
    fn source(&self, id: u32) -> bool {
        self.sources.contains_key(&id)
    }
    fn time(&self, id: u32) -> bool {
        self.times.contains_key(&id)
    }
}

/// Scan a JSON object starting at `start` (`raw[start] == b'{'`).
/// Returns `(end_exclusive, max_u32_top_level_key)`.
fn scan_json_object_max_key(raw: &[u8], start: usize) -> Option<(usize, u32)> {
    if raw.get(start) != Some(&b'{') {
        return None;
    }
    let mut i = start;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut expect_key = false;
    let mut max_key = 0u32;
    let mut cur_str_start = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
                if depth == 1 && expect_key {
                    let mut val = 0u32;
                    let mut ok = i > cur_str_start;
                    for &d in &raw[cur_str_start..i] {
                        if d.is_ascii_digit() {
                            val = val.saturating_mul(10).saturating_add((d - b'0') as u32);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok && val > max_key {
                        max_key = val;
                    }
                    expect_key = false;
                }
            }
        } else {
            match b {
                b'"' => {
                    in_str = true;
                    cur_str_start = i + 1;
                }
                b'{' => {
                    depth += 1;
                    if depth == 1 {
                        expect_key = true;
                    }
                }
                b'}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some((i + 1, max_key));
                    }
                }
                b',' if depth == 1 => {
                    expect_key = true;
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Fast-path append splice for `note-data/graph` JSON (any top-level key order).
/// Avoids 52k-node DOM deserialization and re-serialization while enforcing every v2 invariant.
/// Returns `None` to fall back to full `serde_json` `Graph` round-trip when not a pure append.
fn try_fast_append_graph(
    raw: &[u8],
    request: &Capture,
) -> Option<
    Result<(
        Vec<u8>,
        Vec<(u32, Vec<u8>)>,
        Vec<crate::schema::AdmittedRecordBinding>,
    )>,
> {
    if raw.len() < 2
        || raw[0] != b'{'
        || request.version != VERSION
        || request.nodes.is_empty()
        || !request.attention.is_empty()
        || !request.attachments.is_empty()
        || !request.bitemporal.is_empty()
        || !request.auxiliary.is_empty()
        || !request.rename_labels.is_empty()
    {
        return None;
    }
    let mut prev_req_id = 0u32;
    for n in &request.nodes {
        if n.replaces || n.id == 0 || n.id <= prev_req_id || !n.context.edges.is_empty() {
            return None;
        }
        prev_req_id = n.id;
    }

    // Locate all top-level sections in a single pass regardless of key order.
    let mut pos = 1usize;
    let mut src_range = None;
    let mut times_range = None;
    let mut labels_range = None;
    let mut postings_range = None;
    let mut nodes_range = None;
    let mut max_existing_id = 0u32;
    let mut has_aliases = false;

    while pos < raw.len() {
        while pos < raw.len() && raw[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if raw.get(pos) == Some(&b'}') {
            break;
        }
        if raw.get(pos) == Some(&b',') {
            pos += 1;
            while pos < raw.len() && raw[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
        if raw.get(pos) != Some(&b'"') {
            return None;
        }
        let ks = pos + 1;
        let ke = ks + raw[ks..].iter().position(|&b| b == b'"')?;
        let key = &raw[ks..ke];
        pos = ke + 1;
        while pos < raw.len() && (raw[pos].is_ascii_whitespace() || raw[pos] == b':') {
            pos += 1;
        }
        let (end, max_k) = scan_json_object_max_key(raw, pos)?;
        match key {
            b"sources" => src_range = Some((pos, end)),
            b"times" => times_range = Some((pos, end)),
            b"labels" => labels_range = Some((pos, end)),
            b"postings" => postings_range = Some((pos, end)),
            b"nodes" => {
                nodes_range = Some((pos, end));
                max_existing_id = max_k;
            }
            b"attention" => {}
            b"aliases" => has_aliases = true,
            b"attachments" => {}
            _ => return None,
        }
        pos = end;
    }

    let (src_start, src_end) = src_range?;
    let (times_start, times_end) = times_range?;
    let (labels_start, labels_end) = labels_range?;
    let (postings_start, postings_end) = postings_range?;
    let (nodes_start, nodes_end) = nodes_range?;

    if has_aliases && !request.labels.is_empty() {
        return None;
    }
    if request.nodes[0].id <= max_existing_id {
        return None;
    }

    // Parse only the tiny dictionaries (`sources`, `times`, `labels`).
    let mut sources: Dict = serde_json::from_slice(&raw[src_start..src_end]).ok()?;
    let mut times: Dict = serde_json::from_slice(&raw[times_start..times_end]).ok()?;
    let mut labels: Dict = serde_json::from_slice(&raw[labels_start..labels_end]).ok()?;

    if let Err(e) = extend(&mut sources, request.sources.clone()) {
        return Some(Err(e));
    }
    if let Err(e) = extend(&mut times, request.times.clone()) {
        return Some(Err(e));
    }
    if let Err(e) = extend(&mut labels, request.labels.clone()) {
        return Some(Err(e));
    }
    if !request.labels.is_empty() {
        let mut names = Set::new();
        for name in labels.values() {
            if !names.insert(normalize(name)) {
                return Some(Err("ambiguous label".into()));
            }
        }
    }

    // Encode datagrams and collect posting additions.
    let refs = DictRefs {
        sources: &sources,
        times: &times,
    };
    let mut encoded_nodes: Vec<(u32, Vec<u8>)> = Vec::with_capacity(request.nodes.len());
    let mut bindings: Vec<crate::schema::AdmittedRecordBinding> =
        Vec::with_capacity(request.nodes.len());
    let mut postings_add: Map<u32, Vec<u32>> = Map::new();
    for n in &request.nodes {
        if n.context.provenance.trim().is_empty() {
            return Some(Err("missing identity or provenance".into()));
        }
        let validated = match resolve_input_classification(n) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let metadata = validated.metadata;
        let payload_sha256 = crate::schema::payload_sha256_hex(n.payload.as_bytes());
        let record = Datagram {
            metadata,
            source: n.source,
            time: n.time,
            payload: n.payload.clone(),
        };
        let bytes = match record.encode(&refs) {
            Ok(b) => b,
            Err(e) => return Some(Err(format!("{e:?}"))),
        };
        for &lbl in &n.context.labels {
            if !labels.contains_key(&lbl) {
                return Some(Err("unknown label".into()));
            }
            postings_add.entry(lbl).or_default().push(n.id);
        }
        bindings.push(crate::schema::AdmittedRecordBinding {
            id: n.id,
            metadata_bits: metadata.bits(),
            metadata_present: metadata.presence(),
            assessed_mask: validated.assessed_mask,
            form_sha256: validated.form_sha256,
            payload_sha256,
        });
        encoded_nodes.push((n.id, bytes));
    }

    // Build sorted byte-range replacements `(start, end, replacement_bytes)`.
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::with_capacity(postings_add.len() + 4);
    if !request.sources.is_empty() {
        edits.push((src_start, src_end, serde_json::to_vec(&sources).ok()?));
    }
    if !request.times.is_empty() {
        edits.push((times_start, times_end, serde_json::to_vec(&times).ok()?));
    }
    if !request.labels.is_empty() {
        edits.push((labels_start, labels_end, serde_json::to_vec(&labels).ok()?));
    }

    if !postings_add.is_empty() {
        let pbytes = &raw[postings_start..postings_end];
        let mut i = 1usize; // skip '{'
        let mut found = 0usize;
        while i < pbytes.len() && pbytes[i] != b'}' {
            if pbytes[i] == b',' {
                i += 1;
            }
            if pbytes.get(i) != Some(&b'"') {
                return None;
            }
            let ks = i + 1;
            let ke = ks + pbytes[ks..].iter().position(|&b| b == b'"')?;
            let lid: u32 = std::str::from_utf8(&pbytes[ks..ke]).ok()?.parse().ok()?;
            if pbytes.get(ke + 1..ke + 3) != Some(b":[") {
                return None;
            }
            let arr_start = ke + 3;
            let arr_end = arr_start + pbytes[arr_start..].iter().position(|&b| b == b']')?;
            if let Some(new_ids) = postings_add.get(&lid) {
                let arr_slice = &pbytes[arr_start..arr_end];
                if !arr_slice.is_empty() {
                    let last_num_start = arr_slice
                        .iter()
                        .rposition(|&b| b == b',')
                        .map(|p| p + 1)
                        .unwrap_or(0);
                    let last_id: u32 = std::str::from_utf8(&arr_slice[last_num_start..])
                        .ok()?
                        .parse()
                        .ok()?;
                    if new_ids[0] <= last_id {
                        return None;
                    }
                }
                let mut ins = Vec::with_capacity(new_ids.len() * 10);
                for (idx, nid) in new_ids.iter().enumerate() {
                    if !arr_slice.is_empty() || idx > 0 {
                        ins.push(b',');
                    }
                    let _ = write!(ins, "{nid}");
                }
                edits.push((postings_start + arr_end, postings_start + arr_end, ins));
                found += 1;
            }
            i = arr_end + 1;
        }
        if found != postings_add.len() {
            return None;
        }
    }

    let mut nodes_ins = Vec::with_capacity(request.nodes.len() * 160);
    let mut need_comma = nodes_end - nodes_start > 2;
    for n in &request.nodes {
        if need_comma {
            nodes_ins.push(b',');
        }
        let _ = write!(nodes_ins, "\"{}\":", n.id);
        nodes_ins.extend_from_slice(&serde_json::to_vec(&n.context).ok()?);
        need_comma = true;
    }
    edits.push((nodes_end - 1, nodes_end - 1, nodes_ins));
    edits.sort_by_key(|(s, _, _)| *s);

    let mut out = Vec::with_capacity(raw.len() + request.nodes.len() * 160 + 256);
    let mut cursor = 0usize;
    for (s, e, rep) in edits {
        out.extend_from_slice(&raw[cursor..s]);
        out.extend_from_slice(&rep);
        cursor = e;
    }
    out.extend_from_slice(&raw[cursor..]);

    Some(Ok((out, encoded_nodes, bindings)))
}

pub fn capture_local(request: Capture) -> Result<Value> {
    let base = request.base.clone();
    capture_local_conditional(request, crate::engine::WriteCondition::ExpectedBase(base))
}

/// Pure local Git-backed capture with atomic conditional write semantics (#109).
/// Zero dependency on CLI config, network sync, or Decapod.
pub fn capture_local_conditional(
    request: Capture,
    condition: crate::engine::WriteCondition,
) -> Result<Value> {
    let root = current_repo_root()?;
    if !crate::git_transport::is_git_repository(&root) {
        return Err("capture requires repository root (worktree or bare git repo)".into());
    }
    if request.branch.is_empty()
        || request.branch.len() > 64
        || !request
            .branch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err("invalid pending branch".into());
    }
    let branch = format!("refs/heads/memoria/{}", request.branch);

    // 1st git call: resolve HEAD commit, read HEAD:note-data/graph, and check if `branch` exists.
    let batch_req = format!("HEAD\nHEAD:note-data/graph\n{branch}\n");
    let out = git(&["cat-file", "--batch"], batch_req.as_bytes())?;
    let mut pos = 0usize;
    let next_item = |pos: &mut usize| -> Result<Option<(String, String, Vec<u8>)>> {
        let nl = out[*pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or("truncated git cat-file --batch")?;
        let hdr =
            std::str::from_utf8(&out[*pos..*pos + nl]).map_err(|_| "invalid cat-file header")?;
        *pos += nl + 1;
        let parts: Vec<&str> = hdr.split_whitespace().collect();
        if parts.last() == Some(&"missing") {
            return Ok(None);
        }
        if parts.len() != 3 {
            return Err("malformed cat-file header".into());
        }
        let size: usize = parts[2].parse().map_err(|_| "invalid object size")?;
        if *pos + size + 1 > out.len() {
            return Err("truncated cat-file body".into());
        }
        let body = out[*pos..*pos + size].to_vec();
        *pos += size + 1;
        Ok(Some((parts[0].to_owned(), parts[1].to_owned(), body)))
    };

    let (base, head_kind, _) = next_item(&mut pos)?.ok_or("invalid HEAD commit")?;
    if head_kind != "commit" {
        return Err("HEAD is not a commit".into());
    }
    match &condition {
        crate::engine::WriteCondition::ExpectedBase(exp) => {
            if request.base != base || exp != &base {
                return Err("stale base".into());
            }
        }
        crate::engine::WriteCondition::ExpectedRef { .. } => {
            if request.base != base {
                return Err("stale base".into());
            }
        }
    }
    let raw_graph = match next_item(&mut pos)? {
        Some((_, kind, raw)) if kind == "blob" => Some(raw),
        _ => None,
    };
    let existing_branch = next_item(&mut pos)?.map(|(oid, _, _)| oid);

    if raw_graph.is_none() && crate::glacier_cli::is_glacier_commit(&base) {
        let target_branch = match &condition {
            crate::engine::WriteCondition::ExpectedRef { ref_name, .. } => ref_name.clone(),
            crate::engine::WriteCondition::ExpectedBase(_) => branch.clone(),
        };
        return crate::glacier_cli::glacier_capture(&base, &target_branch, request);
    }

    if let (Some(now), Some(cutoff)) = (request.archive_now, request.archive_age_secs) {
        crate::archive::maybe_archive_before_capture(&base, now, cutoff)?;
        if revision("HEAD")? != base {
            return Err("stale base".into());
        }
    }

    let (graph_bytes, encoded_nodes, encoded_aux, bindings) = match raw_graph
        .as_deref()
        .and_then(|raw| try_fast_append_graph(raw, &request))
    {
        Some(res) => {
            let (gb, en, bd) = res?;
            (gb, en, Vec::new(), bd)
        }
        None => {
            let mut graph: Graph = match raw_graph {
                Some(raw) => serde_json::from_slice(&raw).map_err(|_| "invalid graph")?,
                None => Graph::default(),
            };
            let (encoded, aux, bd) = Snapshot::apply_delta_bytes(&mut graph, request)?;
            let bytes = serde_json::to_vec(&graph).map_err(|_| "graph encoding")?;
            (bytes, encoded, aux, bd)
        }
    };

    let mut files = vec![("graph".to_owned(), graph_bytes)];
    files.extend(
        encoded_nodes
            .into_iter()
            .map(|(id, bytes)| (id.to_string(), bytes)),
    );
    files.extend(
        encoded_aux
            .into_iter()
            .map(|(id, bytes)| (format!("aux/{id}.json"), bytes)),
    );
    let tree = prepare_tree(&base, &files, false)?;
    let receipt = crate::schema::AdmissionReceipt::new(base.clone(), tree.clone(), bindings);
    crate::admission::verify_tree_with_admission(&base, &tree, Some(&receipt))?;
    let (final_branch, expected) = match condition {
        crate::engine::WriteCondition::ExpectedRef {
            ref_name,
            expected_oid,
        } => (ref_name, expected_oid),
        crate::engine::WriteCondition::ExpectedBase(_) => {
            if let Some(prior) = existing_branch {
                if oid(
                    &["rev-parse", "--verify", &format!("{prior}^{{tree}}")],
                    &[],
                )? != tree
                {
                    return Err("pending branch contains a different capture".into());
                }
                crate::admission::verify_data_only(&base, &prior)?;
                let check = format!("verify HEAD {base}\nverify {branch} {prior}\n");
                git(&["update-ref", "--stdin"], check.as_bytes())?;
                return Ok(json!({
                    "status": "pending",
                    "commit": prior,
                    "branch": branch,
                    "base": base,
                    "admission_receipt": receipt
                }));
            }
            (branch, None)
        }
    };
    let commit = commit_prepared(&base, &tree, "Capture Memoria datagrams")?;
    publish_pending(&base, &final_branch, &commit, expected.as_deref())?;
    Ok(json!({
        "status": "pending",
        "commit": commit,
        "branch": final_branch,
        "base": base,
        "admission_receipt": receipt
    }))
}

/// Verify a single pending data commit without trusting the checkout or advancing any ref.
/// Uses O(delta) verification: loads graphs + only the changed/added datagrams in `base..candidate`.
pub fn verify(base: &str, candidate: &str) -> Result<Value> {
    let base = revision(base)?;
    let commit = revision(candidate)?;
    let parents = git(&["rev-list", "--parents", "-n", "1", &commit], &[])?;
    if parents != format!("{commit} {base}\n").as_bytes() {
        return Err("expected a single capture based on the specified revision".into());
    }
    let delta = git(
        &[
            "diff-tree",
            "--no-commit-id",
            "--no-renames",
            "--ignore-submodules=none",
            "-r",
            "--name-only",
            "-z",
            &base,
            &commit,
        ],
        &[],
    )?;
    if delta.is_empty()
        || delta
            .split(|&b| b == 0)
            .any(|p| !p.is_empty() && !p.starts_with(b"note-data/"))
    {
        return Err("invalid data diff".into());
    }
    let paths = delta.split(|&b| b == 0).filter(|p| !p.is_empty());
    verify_v2_tree(&base, &commit, None, paths)
}

/// Both callers supply all changed paths from the immutable Git tree pair.
pub(crate) fn verify_v2_tree<'a>(
    base: &str,
    commit: &str,
    receipt: Option<&crate::schema::AdmissionReceipt>,
    paths: impl Iterator<Item = &'a [u8]>,
) -> Result<Value> {
    let before_graph_oid = visit_note_tree(base, |_, _| {})?;

    let mut record_ids = Set::new();
    let mut changed_aux_ids = Vec::new();
    for p in paths {
        if let Some(rest) = p.strip_prefix(b"note-data/") {
            if rest != b"graph" {
                let s = std::str::from_utf8(rest).map_err(|_| "invalid path")?;
                if let Some(aux_id) = parse_aux_path(s) {
                    changed_aux_ids.push(aux_id);
                } else {
                    let id: u32 = s.parse().map_err(|_| "invalid node path")?;
                    record_ids.insert(id);
                }
            }
        }
    }

    // A byte-identical replacement can have a binding but no datagram diff.
    // Keep every changed ID too, so an incomplete receipt cannot omit a write.
    if let Some(receipt) = receipt {
        record_ids.extend(receipt.records.iter().map(|binding| binding.id));
    }
    // Validate the entire candidate namespace, but retain object IDs only for
    // records that will actually be read. Git orders paths lexically, not by ID.
    let mut candidate_ids = Vec::new();
    let mut after_blobs = Map::new();
    let after_graph_oid = visit_note_tree(commit, |id, hash| {
        candidate_ids.push(id);
        if record_ids.contains(&id) {
            after_blobs.insert(id, hash.to_owned());
        }
    })?
    .ok_or("empty note-data tree")?;
    candidate_ids.sort_unstable();
    let mut batch_oids = Vec::with_capacity(2 + record_ids.len());
    if let Some(bg_oid) = &before_graph_oid {
        batch_oids.push(bg_oid.clone());
    }
    batch_oids.push(after_graph_oid);
    for &id in &record_ids {
        let blob = after_blobs.get(&id).ok_or("missing node")?;
        batch_oids.push(blob.clone());
    }
    let blobs = cat_file_batch(&batch_oids)?;
    let mut cursor = 0usize;
    let before_graph = if before_graph_oid.is_some() {
        let g: Graph = serde_json::from_slice(&blobs[cursor]).map_err(|_| "invalid graph")?;
        cursor += 1;
        g
    } else {
        Graph::default()
    };
    let after_graph: Graph = serde_json::from_slice(&blobs[cursor]).map_err(|_| "invalid graph")?;
    cursor += 1;
    if after_graph.index()? != after_graph.postings
        || candidate_ids.iter().ne(after_graph.nodes.keys())
    {
        return Err("inconsistent graph".into());
    }
    let mut bindings = Map::new();
    for (id, raw) in record_ids.into_iter().zip(&blobs[cursor..]) {
        let record = Datagram::decode(raw, &after_graph)
            .map_err(|e| format!("invalid datagram {id}: {e:?}"))?;
        if receipt.is_some() {
            let digest = crate::schema::payload_sha256_hex(record.payload.as_bytes());
            bindings.insert(id, (record.metadata, digest));
        }
    }
    for aux_id in changed_aux_ids {
        if !after_graph.nodes.contains_key(&aux_id) {
            return Err(format!("auxiliary record {aux_id} has no corresponding node"));
        }
        let raw = git(
            &["cat-file", "blob", &format!("{commit}:note-data/aux/{aux_id}.json")],
            &[],
        )
        .map_err(|_| format!("missing auxiliary blob {aux_id}"))?;
        let aux: crate::engine::AuxiliaryRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("corrupt or truncated auxiliary record {aux_id}: {e}"))?;
        aux.verify_integrity(aux_id)?;
    }
    for (&id, name) in &before_graph.labels {
        if after_graph.label_id(name)? != id {
            return Err("lost label identity".into());
        }
    }
    for (alias, &id) in &before_graph.aliases {
        if after_graph.label_id(alias)? != id {
            return Err("lost label alias".into());
        }
    }
    if after_graph.nodes.is_empty()
        || before_graph
            .nodes
            .keys()
            .any(|id| !after_graph.nodes.contains_key(id))
    {
        return Err("capture must retain node identities".into());
    }
    for (old, new) in [
        (&before_graph.sources, &after_graph.sources),
        (&before_graph.times, &after_graph.times),
    ] {
        if old.iter().any(|(id, value)| new.get(id) != Some(value)) {
            return Err("capture changed existing evidence or temporal context".into());
        }
    }
    if let Some(receipt) = receipt {
        let tree = oid(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")], &[])?;
        receipt.verify_against(base, &tree, &bindings)?;
    }
    Ok(json!({"base": base, "commit": commit, "nodes": after_graph.nodes.len()}))
}

pub const MAX_PAGE: usize = 256;

pub fn discover() -> Value {
    const COMMANDS: &[&str] = &[
        "discover", "schema", "continuity", "ibc send", "ibc reply", "ibc ack", "ibc inbox", "ibc thread", "ibc cursor-get", "ibc cursor-set", "store-boundaries", "store-boundaries --check", "verify-forwarded-reference", "verify-provenance", "verify-classification", "verify-staged", "verify-admission", "auto-update", "update-check", "update [--approve COMMIT] [--allow-rollback] [--branch SLUG]", "status REV", "capture", "query", "lookup REV LABEL HOPS",
        "verify BASE CANDIDATE", "verify-data BASE CANDIDATE", "check-ci-diff BASE CANDIDATE", "config", "config --redacted", "migrate-config",
        "retention-preview REV [UNIX_SECONDS]", "lifecycle-preview", "citation-corrections", "decision-chain", "shared-origins", "sync",
        "upgrade BASE UPSTREAM BRANCH", "upgrade-dry-run BASE UPSTREAM", "verify-upgrade BASE UPSTREAM CANDIDATE",
        "resurface REV LABEL UNIX_SECONDS", "snapshot REV NAME", "recover REV TREE",
        "export REV FORMAT [OUT_PATH]", "privacy-audit REV", "redact BASE NODE_ID BRANCH", "withdraw",
        "dedupe REV", "contradictions REV",
        "inbox-list", "import-bookmarks PATH", "import-messages PATH", "check-url URL",
        "blob-put PATH", "blob-verify SHA256",
        "rank", "resurface-context", "evidence REV QUERY UNIX_SECONDS [LIMIT]", "evidence-v2",
        "lineage", "edges", "review-dependencies", "bitemporal-recall",
        "capture-provenance", "conversation-recall", "client-capabilities",
        "index-conversations", "adapter-capabilities", "revoke-conversation",
        "search-history", "handoff", "ablation-bench", "derived-view",
        "librarian", "librarian-mediated", "librarian-boundaries",
        "publish-preview", "publish-apply", "publish-withdraw",
        "follow-add", "follow-list", "follow-remove", "follow-refresh", "follow-recall", "follow-import",
        "share-enqueue", "share-queue", "share-drain",
        "reading-save", "reading-state", "reading-search",
        "cited-recall", "extract-document",
        "profile-list", "profile-select", "profile-preview", "profile-apply", "profile-export PROFILE_ID", "profile-import",
        "exchange-export", "exchange-lossy FORMAT", "exchange-import",
        "view-list", "view-save", "view-eval", "context-pack",
        "graph-analyze", "graph-diff FROM_REV TO_REV", "graph-integrity REV", "graph-maintenance-review",
        "assertions", "ground-draft",
        "compose-write", "compose-rollup", "compose-query", "compose-reconcile", "embedded-store-status",
        "scan-injection REV [NODE_ID]",
        "mascot MODE [OUT_PATH]",
        "archive REV UNIX_SECONDS CUTOFF_SECONDS", "archive-status REV UNIX_SECONDS CUTOFF_SECONDS", "index REV",
    ];
    json!({
        "version": VERSION, "package": env!("CARGO_PKG_VERSION"),
        "commands": COMMANDS,
        "classification_schema": crate::schema::schema_contract_json(),
        "composition": crate::composition::composition_capabilities_json(),
        "store_boundaries": crate::shared_domain::store_boundaries_json(),
        "edit_policy_enforcement": crate::scoped_edits::edit_policy_enforcement_report(),
        "config_precedence": ["defaults", "config.toml", "git_config", "env", "cli_flags"],
        "upgrade": {
            "upstream": "https://github.com/DecapodLabs/memoria.git",
            "ref": "main",
            "channel": "main",
            "channels": ["main", "latest"],
            "ref_namespace": "refs/heads/memoria-upgrade/",
            "submodules": false,
            "preserves": ["note-data/", "memoria.json", "config.toml"],
            "auto_update_command": "cargo run --locked -- auto-update",
            "check_command": "cargo run --locked -- update-check",
            "apply_command": "cargo run --locked -- update --approve <commit>",
            "signed_policy_config": "git config --local memoria.updateAllowedSigners <path>",
            "steps": ["cargo run --locked -- auto-update", "cargo run --locked -- update-check", "cargo run --locked -- update --approve <commit>"]
        },
        "stdin": {"capture": ["version","base","branch"], "query": ["revision","hops","filter"]},
        "query_select_one":{"label":"Name, alias or integer label ID","text":"All words in the node payload"},
        "query_example": {"version":VERSION,"revision":"HEAD","label":"Atlas","hops":0,"filter":{"all":[]},"limit":20},
        "pagination": {"max_limit":MAX_PAGE, "continuation":"Use commit as revision and next_after as after until null"},
        "backlinks":"Set backlinks to true to follow incoming edges instead of outgoing edges",
        "max_hops":3, "max_datagram_bytes":256, "error_exit":1
    })
}

pub fn status(rev: &str) -> Result<Value> {
    let commit = revision(rev)?;
    let snapshot = Snapshot::load(&commit)?;
    Ok(
        json!({"version":VERSION, "commit":commit,"nodes":snapshot.records.len(),
        "labels":snapshot.graph.labels.len(), "empty":snapshot.records.is_empty()}),
    )
}

pub fn lookup(rev: &str, label: &str, hops: u8) -> Result<Value> {
    query(rev, label, hops, &Predicate::All(vec![]), None)
}

/// Apply metadata and time constraints to the reachable set, including the starting nodes.
pub fn query(
    rev: &str,
    label: &str,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
) -> Result<Value> {
    query_page(rev, label, hops, filter, time, QueryOptions::default())
}

pub enum Selector<'a> {
    Name(&'a str),
    Id(u32),
    Text(&'a str),
}

pub fn words(text: &str) -> Set<String> {
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

#[derive(Default)]
pub struct QueryOptions {
    pub limit: Option<usize>,
    pub after: Option<u32>,
    pub backlinks: bool,
}

pub fn query_page(
    rev: &str,
    label: &str,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    options: QueryOptions,
) -> Result<Value> {
    search(rev, Selector::Name(label), hops, filter, time, options)
}

pub fn search(
    rev: &str,
    selector: Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    options: QueryOptions,
) -> Result<Value> {
    let page = match (options.limit, options.after) {
        (None, None) => Request::All,
        (Some(limit @ 1..=MAX_PAGE), after) => Request::Page { limit, after },
        _ => return Err("pagination requires a limit of 1 to 256".into()),
    };
    retrieve(rev, selector, hops, filter, time, page, options.backlinks)
}

pub(crate) enum Request {
    All,
    Page { limit: usize, after: Option<u32> },
    Due(u64),
}

/// A caller-supplied clock makes replay deterministic. No background scheduling.
pub fn resurface(rev: &str, label: &str, now: u64) -> Result<Value> {
    retrieve(
        rev,
        Selector::Name(label),
        0,
        &Predicate::All(vec![]),
        None,
        Request::Due(now),
        false,
    )
}

fn retrieve(
    rev: &str,
    selector: Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    request: Request,
    backlinks: bool,
) -> Result<Value> {
    if hops > 3 {
        return Err("hop limit".into());
    }
    let commit = revision(rev)?;
    if let Some((val, _)) = crate::archive::try_indexed_retrieve(
        rev, &commit, &selector, hops, filter, time, &request, backlinks,
    )? {
        return Ok(val);
    }
    let (val, _, _) =
        retrieve_canonical_with_counts(rev, selector, hops, filter, time, request, backlinks)?;
    Ok(val)
}

pub(crate) fn retrieve_canonical_with_counts(
    rev: &str,
    selector: Selector<'_>,
    hops: u8,
    filter: &Predicate,
    time: Option<u32>,
    request: Request,
    backlinks: bool,
) -> Result<(Value, usize, usize)> {
    if hops > 3 {
        return Err("hop limit".into());
    }
    let commit = revision(rev)?;
    let (snapshot, blobs_read, bytes_read) = Snapshot::load_with_counts(&commit)?;
    let g = &snapshot.graph;
    let by_id = |id| (Some(id), g.postings.get(&id).cloned().unwrap_or_default());
    let (label_id, direct) = match selector {
        Selector::Name(name) => by_id(g.label_id(name)?),
        Selector::Id(id) if g.labels.contains_key(&id) => by_id(id),
        Selector::Id(_) => return Err("unknown label ID".into()),
        Selector::Text(text) => {
            let terms = words(text);
            if terms.is_empty() {
                return Err("missing search terms".into());
            }
            let hits = snapshot
                .records
                .iter()
                .filter_map(|(&id, node)| terms.is_subset(&words(&node.payload)).then_some(id))
                .collect();
            (None, hits)
        }
    };
    let mut ids = direct.clone();
    let mut frontier = direct.clone();
    for _ in 0..hops {
        let mut next = Set::new();
        if backlinks {
            for (&id, ctx) in &g.nodes {
                if ctx.edges.iter().any(|e| frontier.contains(&e.target)) {
                    next.insert(id);
                }
            }
        } else {
            for id in &frontier {
                next.extend(g.nodes[id].edges.iter().map(|e| e.target));
            }
        }
        next.retain(|id| ids.insert(*id));
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    ids.retain(|id| {
        let n = &snapshot.records[id];
        filter.matches(n.metadata) && time.is_none_or(|t| n.time == t)
    });
    let mut next_after = None;
    let now = match request {
        Request::All if ids.len() > MAX_PAGE => {
            return Err("result limit exceeded, use paginated query".into())
        }
        Request::All => None,
        Request::Due(clock) => Some(clock),
        Request::Page { limit, after } => {
            if let Some(cursor) = after {
                if rev != commit || !ids.contains(&cursor) {
                    return Err("continuation requires a full commit ID and matching node".into());
                }
                ids.retain(|id| *id > cursor);
            }
            if ids.len() > limit {
                ids = ids.into_iter().take(limit).collect();
                next_after = ids.last().copied();
            }
            None
        }
    };
    let mut nodes = Vec::new();
    for id in ids {
        let ctx = &g.nodes[&id];
        let n = &snapshot.records[&id];
        let attention = g.attention.get(&id).copied().unwrap_or_default();
        let reason = if let Some(clock) = now {
            let state = n.metadata.get(Field::MaintenanceState);
            if state == Some(MaintenanceState::Stale.into())
                || state == Some(MaintenanceState::Superseded.into())
            {
                continue;
            }
            match attention {
                Attention::Dormant => Some("dormant_label_match"),
                Attention::Deferred(due) if due <= clock => Some("due_label_match"),
                _ => continue,
            }
        } else {
            None
        };
        let metadata: Map<_, _> = Field::ALL
            .into_iter()
            .filter_map(|f| n.metadata.get(f).map(|v| (f.name(), v.logical())))
            .collect();
        let labels: Map<_, _> = ctx.labels.iter().map(|id| (*id, &g.labels[id])).collect();
        nodes.push(json!({
            "attention": attention, "resurface_reason": reason,
            "id": id, "direct": direct.contains(&id), "payload": n.payload,
            "bytes": 16 + n.payload.len(), "metadata": metadata,
            "descriptor": n.metadata.bits(), "presence": n.metadata.presence(),
            "labels": labels, "edges": ctx.edges, "provenance": ctx.provenance,
            "source_id": n.source, "source": g.sources.get(&n.source),
            "time_id": n.time, "time": g.times.get(&n.time)
        }));
        if now.is_some() && nodes.len() == 10 {
            break;
        }
    }
    let mut result = json!({"version":VERSION,"commit":commit,"label_id":label_id,"nodes":nodes});
    if matches!(request, Request::Page { .. }) {
        result["next_after"] = json!(next_after);
    }
    Ok((result, blobs_read, bytes_read))
}

fn checked_snapshot(rev: &str) -> Result<(String, String, usize)> {
    let commit = revision(rev)?;
    let data = Snapshot::load(&commit)?;
    if data.records.is_empty() {
        return Err("empty graph".into());
    }
    let tree = oid(
        &["rev-parse", "--verify", &format!("{commit}:note-data")],
        &[],
    )?;
    Ok((commit, tree, data.records.len()))
}

/// Create-only local checkpoint. Never overwrite a tag or contact a remote.
pub fn snapshot(rev: &str, name: &str) -> Result<Value> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid snapshot name".into());
    }
    let (commit, tree, nodes) = checked_snapshot(rev)?;
    let tag = format!("refs/tags/memoria/{name}");
    git(
        &["update-ref", "--stdin"],
        format!("create {tag} {commit}\n").as_bytes(),
    )
    .map_err(|_| "snapshot exists or cannot be written")?;
    Ok(json!({"tag":tag,"commit":commit,"tree":tree,"nodes":nodes,"runtime_backup":false}))
}

/// Verify recovered objects against an independently retained tree ID.
pub fn recover(rev: &str, expected: &str) -> Result<Value> {
    let (commit, tree, nodes) = checked_snapshot(rev)?;
    if expected != tree {
        return Err("snapshot tree mismatch".into());
    }
    Ok(json!({"commit":commit,"tree":tree,"nodes":nodes,"runtime_backup":false}))
}
