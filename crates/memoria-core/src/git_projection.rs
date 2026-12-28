//! A projection is a disposable cache. Its only root of trust is the Git OID
//! selected by the caller. No ref or mutable global index is consulted on replay.
use super::*;
use crate::store::{parse_aux_path, Graph, Snapshot};
use crate::Datagram;

#[path = "git_projection_glacier.rs"]
mod glacier;
pub use glacier::GlacierGraph;
enum Knowledge {
    Classic(Box<Snapshot>),
    V2(Box<GlacierGraph>),
}

const PREFIX: &str = "git/knowledge/v1";
const SCHEMA: &str = "memoria.git-knowledge.v1";

/// Fully reconstructed knowledge for a single Git commit, including provenance,
/// temporal and attention state. Historical results do not confer current access.
pub struct RevisionGraph {
    pub commit_oid: String,
    pub tree_oid: String,
    pub note_data_oid: String,
    knowledge: Knowledge,
}

type Batch = BTreeMap<String, (GitObjectType, Vec<u8>)>;
type ReadObjects<'a> = dyn FnMut(&[String]) -> Result<Batch> + 'a;

fn read_one(read: &mut ReadObjects<'_>, oid: &str, kind: GitObjectType) -> Result<Vec<u8>> {
    match read(&[oid.to_owned()])?.remove(oid) {
        Some((actual, bytes)) if actual == kind => Ok(bytes),
        _ => Err(format!(
            "GIT_PROJECTION_INVALID: expected {} at {oid}",
            kind.as_str()
        )),
    }
}

fn canonical(read: &mut ReadObjects<'_>, commit: &str) -> Result<Option<RevisionGraph>> {
    let algo = validate_git_oid(commit)?;
    let (tree, _) = parse_git_commit_refs(&read_one(read, commit, GitObjectType::Commit)?)?;
    let root = read_one(read, &tree, GitObjectType::Tree)?;
    let mut data = None;
    for (mode, name, oid) in parse_tree_entries(&root, algo)? {
        if name == b"note-data" && (mode != "40000" || data.replace(oid).is_some()) {
            return Err("GIT_PROJECTION_INVALID: ambiguous note-data tree".into());
        }
    }
    let Some(note_data) = data else {
        return Ok(None);
    };
    let mut trees = VecDeque::from([(String::new(), note_data.clone())]);
    let mut paths = BTreeMap::new();
    // Read independent subtrees together. Two directories can have the
    // same tree OID. Fetch it once and still visit every path.
    while !trees.is_empty() {
        let batch: Vec<_> = trees
            .drain(..trees.len().min(MAX_GIT_READ_BATCH_OBJECTS))
            .collect();
        let unique: BTreeSet<_> = batch.iter().map(|(_, id)| id.clone()).collect();
        let entries = read(&unique.into_iter().collect::<Vec<_>>())?;
        for (parent, oid) in batch {
            let Some((GitObjectType::Tree, raw)) = entries.get(&oid) else {
                return Err(format!("GIT_PROJECTION_INVALID: missing tree {oid}"));
            };
            for (mode, name, oid) in parse_tree_entries(raw, algo)? {
                let name = std::str::from_utf8(name).map_err(|_| "invalid knowledge path")?;
                if name.contains('/')
                    || matches!(name, "." | "..")
                    || parent.len() + name.len() > 4096
                {
                    return Err("invalid knowledge path".into());
                }
                let path = format!("{parent}{name}");
                match mode {
                    "40000" => trees.push_back((format!("{path}/"), oid)),
                    "100644" => {
                        if paths.insert(path, oid).is_some() {
                            return Err("duplicate knowledge path".into());
                        }
                    }
                    _ => return Err("invalid knowledge entry mode".into()),
                }
            }
        }
    }
    let glacier =
        paths.contains_key("active/segment.bin") || paths.contains_key("routing/id_directory.bin");
    let v2 = paths.contains_key("routing/v2_directory.bin")
        || paths
            .keys()
            .any(|p| p.starts_with("active/writers/") && p.ends_with(".seg"));
    // Classify before filtering auxiliary files. A partial migration can
    // leave numbered records behind even after removing the classic graph.
    let graph = paths.contains_key("graph");
    let classic = graph || paths.keys().any(|path| path.parse::<u32>().is_ok());
    if v2 && (glacier || classic) {
        return Err("ambiguous Glacier v2 layout".into());
    }
    if glacier && classic {
        return Err(if graph {
            "ambiguous Glacier and graph layout"
        } else {
            "ambiguous Glacier and classic layout"
        }
        .into());
    }
    // Git also serves repositories with unrelated note-data files.
    if !glacier && !v2 && !classic {
        return Ok(None);
    }
    paths.retain(|path, _| {
        if v2 {
            true
        } else if glacier {
            matches!(
                path.as_str(),
                "active/segment.bin" | "routing/id_directory.bin" | "meta/dictionaries.json"
            ) || (path.starts_with("archives/") && path.ends_with(".mba"))
                || (path.starts_with("edges/") && path.ends_with(".adj"))
        } else {
            parse_aux_path(path).is_none()
        }
    });
    let mut files = BTreeMap::new();
    let entries: Vec<_> = paths.into_iter().collect();
    for batch in entries.chunks(MAX_GIT_READ_BATCH_OBJECTS) {
        let blobs = read(&batch.iter().map(|(_, id)| id.clone()).collect::<Vec<_>>())?;
        for (path, oid) in batch {
            let Some((GitObjectType::Blob, raw)) = blobs.get(oid) else {
                return Err(format!("GIT_PROJECTION_INVALID: missing blob {oid}"));
            };
            files.insert(path.clone(), raw.clone());
        }
    }
    let knowledge = if v2 {
        Knowledge::V2(Box::new(GlacierGraph::decode(&files)?))
    } else {
        let snapshot = if glacier {
            crate::glacier_cli::snapshot_from_blobs(files)?
        } else {
            let raw = files.remove("graph").ok_or("missing canonical graph")?;
            let graph: Graph =
                serde_json::from_slice(&raw).map_err(|_| "invalid canonical graph")?;
            if files.len() != graph.nodes.len() || graph.index()? != graph.postings {
                return Err("inconsistent canonical graph".into());
            }
            let mut records = BTreeMap::new();
            for &id in graph.nodes.keys() {
                let bytes = files.remove(&id.to_string()).ok_or("missing node")?;
                let record = Datagram::decode(&bytes, &graph).map_err(|e| format!("{e:?}"))?;
                records.insert(id, record);
            }
            Snapshot { graph, records }
        };
        Knowledge::Classic(Box::new(snapshot))
    };
    Ok(Some(RevisionGraph {
        commit_oid: commit.to_owned(),
        tree_oid: tree,
        note_data_oid: note_data,
        knowledge,
    }))
}

pub(super) fn from_git(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
) -> Result<Option<RevisionGraph>> {
    load_canonical(backend, commit, None)
}

fn load_canonical(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
    mut required_manifest: Option<&str>,
) -> Result<Option<RevisionGraph>> {
    canonical(
        &mut |oids| {
            Ok(fetch_git_batch(backend, oids, required_manifest.take())?
                .into_iter()
                .map(|o| (o.oid, (o.kind, o.body)))
                .collect())
        },
        commit,
    )
}

fn encode(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}

fn emit_block(rows: &[Value], out: &mut Vec<BinaryObjectRecord>) -> Result<()> {
    let bytes = serde_json::to_vec(rows).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_GIT_COMMIT_BATCH_BYTES {
        if rows.len() == 1 {
            return Err("GIT_PROJECTION_LIMIT: oversized row".into());
        }
        let (a, b) = rows.split_at(rows.len() / 2);
        emit_block(a, out)?;
        return emit_block(b, out);
    }
    out.push(
        BinaryObjectRecord::new(
            format!("{PREFIX}/blocks/{}", sha256_hex(&bytes)),
            StoredObjectKind::Raw,
            bytes,
        )?
        .with_content_type("application/json")
        .with_if_none_match(true),
    );
    Ok(())
}

impl RevisionGraph {
    pub fn snapshot(&self) -> Result<&Snapshot> {
        match &self.knowledge {
            Knowledge::Classic(v) => Ok(v),
            Knowledge::V2(_) => Err("wide Glacier records require glacier_v2()".into()),
        }
    }
    pub fn glacier_v2(&self) -> Result<&GlacierGraph> {
        match &self.knowledge {
            Knowledge::V2(v) => Ok(v),
            Knowledge::Classic(_) => Err("legacy records require snapshot()".into()),
        }
    }
    pub(super) fn materialize(&self) -> Result<Vec<BinaryObjectRecord>> {
        let (buckets, count) = match &self.knowledge {
            Knowledge::V2(v) => (v.rows()?, v.records.len()),
            Knowledge::Classic(snapshot) => {
                let graph = &snapshot.graph;
                let mut buckets: BTreeMap<u128, Vec<Value>> = BTreeMap::new();
                for (&id, node) in &snapshot.records {
                    let ctx = graph.nodes.get(&id).ok_or("missing graph context")?;
                    let rows = buckets.entry(u128::from(id) / 128).or_default();
                    // Payloads, human annotations and attachment bytes stay in Git.
                    // Block identity also binds metadata, evidence and provenance.
                    let bytes = node.encode(graph).map_err(|e| format!("{e:?}"))?;
                    rows.push(json!({"id":id, "datagram":sha256_hex(&bytes),
                "context":sha256_hex(&encode(&json!([ctx, graph.attachments.get(&id),graph.bitemporal.get(&id)]))?),
                "source":node.source, "time":node.time, "labels":ctx.labels,
                "metadata":node.metadata.encode(), "attention":graph.attention.get(&id).copied().unwrap_or_default()}));
                    for edge in &ctx.edges {
                        if !snapshot.records.contains_key(&edge.target) {
                            return Err("dangling knowledge edge".into());
                        }
                        rows.push(json!({"src":id,"dst":edge.target,"kind":edge.kind,
                    "evidence":sha256_hex(&encode(&json!(edge))?)}));
                    }
                }
                (buckets, snapshot.records.len())
            }
        };
        let mut objects = Vec::new();
        for rows in buckets.values() {
            emit_block(rows, &mut objects)?;
        }
        let manifest = encode(
            &json!({"schema":SCHEMA, "commit":self.commit_oid, "tree":self.tree_oid,
            "note_data":self.note_data_oid, "records":count,
            "blocks":objects.iter().map(|o| &o.content_sha256).collect::<Vec<_>>()}),
        )?;
        if manifest.len() > MAX_GIT_COMMIT_BATCH_BYTES {
            return Err("GIT_PROJECTION_LIMIT: oversized manifest".into());
        }
        objects.push(
            BinaryObjectRecord::new(
                format!("{PREFIX}/commits/{}", self.commit_oid),
                StoredObjectKind::Manifest,
                manifest,
            )?
            .with_content_type("application/json")
            .with_if_none_match(true),
        );
        Ok(objects)
    }
}

/// Validate every projected byte independently of the writer and the current ref.
/// A missing, stale or inconsistent cache is never a valid empty answer.
pub fn verify_git_projection(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
) -> Result<RevisionGraph> {
    // Missing projections are common during recovery. Reject them on the
    // first read, before walking any trees. Re-read and compare the entire
    // projection after reconstruction, even when this early check passed.
    let key = format!("{PREFIX}/commits/{commit}");
    let graph = load_canonical(backend, commit, Some(&key))?
        .ok_or_else(|| "GIT_PROJECTION_ABSENT: no knowledge tree".to_owned())?;
    verify_materialized(backend, &graph)?;
    Ok(graph)
}

// An unchanged tip can predate graph support or have lost derived objects.
// Do not bless such a tip by creating another branch or reporting success.
// Repairs are an explicit operation and never move a Git ref.
pub(super) fn verify_reused_tip(backend: &dyn MemoriaStorageBackend, commit: &str) -> Result<()> {
    if let Some(graph) = from_git(backend, commit)? {
        verify_materialized(backend, &graph)?;
    }
    Ok(())
}

fn verify_materialized(backend: &dyn MemoriaStorageBackend, graph: &RevisionGraph) -> Result<()> {
    for chunk in graph.materialize()?.chunks(MAX_GIT_READ_BATCH_OBJECTS) {
        let response = backend.read_batch(&ReadLookupRequest {
            object_keys: chunk.iter().map(|o| o.object_key.clone()).collect(),
            ..Default::default()
        })?;
        let mut actual = BTreeMap::new();
        for object in response.objects {
            object.verify()?;
            if actual
                .insert(
                    object.object_key,
                    (object.object_kind, object.content_type, object.bytes),
                )
                .is_some()
            {
                return Err("GIT_PROJECTION_INVALID: duplicate object".into());
            }
        }
        if actual.len() != chunk.len()
            || chunk.iter().any(|o| {
                actual.get(&o.object_key).is_none_or(|(kind, mime, bytes)| {
                    kind != &o.object_kind || mime != &o.content_type || bytes != &o.bytes
                })
            })
        {
            return Err("GIT_PROJECTION_INVALID: missing or mismatched revision data".into());
        }
    }
    Ok(())
}

/// Explicitly repair derived rows from verified remote Git objects, never from
/// another index. This operation cannot create or move a Git reference.
pub fn rebuild_git_projection(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
    actor: &str,
) -> Result<RevisionGraph> {
    let graph = from_git(backend, commit)?
        .ok_or_else(|| "GIT_PROJECTION_ABSENT: no knowledge tree".to_owned())?;
    // Force rewrites even on a cache hit. A matching object digest cannot
    // prove that the provider still has its disposable relational rows.
    upload_git_records(
        backend,
        actor,
        "reconstruct Git knowledge projection",
        graph
            .materialize()?
            .into_iter()
            .map(|o| o.with_if_none_match(false)),
    )?;
    verify_git_projection(backend, commit)
}

pub(super) fn stage(
    root: &Path,
    backend: &dyn MemoriaStorageBackend,
    commits: &[String],
    upload: &mut Vec<BinaryObjectRecord>,
) -> Result<()> {
    if commits.is_empty() {
        return Ok(());
    }
    let mut reader = GitBatchReader::open(root)?;
    let mut blocks = BTreeMap::new();
    let mut manifests = Vec::new();
    for commit in commits {
        let Some(graph) = canonical(
            &mut |oids| {
                let mut objects = BTreeMap::new();
                for oid in oids {
                    let (actual, kind, raw) = reader
                        .read_object(oid)?
                        .ok_or("missing local knowledge object")?;
                    let kind = GitObjectType::parse(&kind)?;
                    if actual != *oid
                        || validate_git_oid(oid)?.hash_framed(&encode_git_object(kind, &raw))
                            != *oid
                    {
                        return Err("invalid local knowledge object identity".into());
                    }
                    objects.insert(oid.clone(), (kind, raw));
                }
                Ok(objects)
            },
            commit,
        )?
        else {
            continue;
        };
        let mut objects = graph.materialize()?;
        manifests.push(objects.pop().ok_or("missing graph manifest")?);
        for object in objects {
            blocks.insert(object.object_key.clone(), object);
        }
    }
    // Stable ID ranges allow small edits to reuse unchanged blocks, even
    // across divergent histories. A mismatched existing digest is an error.
    let keys = blocks.keys().cloned().collect::<Vec<_>>();
    for batch in keys.chunks(MAX_GIT_READ_BATCH_OBJECTS) {
        let heads = backend
            .read_batch(&ReadLookupRequest {
                object_keys: batch.to_vec(),
                head_only: true,
                ..Default::default()
            })?
            .object_heads;
        for head in heads {
            if !batch.contains(&head.object_key)
                || blocks
                    .remove(&head.object_key)
                    .is_none_or(|block| block.content_sha256 != head.content_sha256)
            {
                return Err("GIT_PROJECTION_INVALID: incompatible existing block".into());
            }
        }
    }
    upload.extend(blocks.into_values());
    upload.extend(manifests);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_backend::InMemoryBackend;

    #[test]
    fn missing_projection_stops_with_the_commit_lookup() {
        use crate::storage_backend::{
            AtomicCommitResponse, MemoriaBackendKind, ReadLookupResponse,
        };
        struct NoManifest;
        impl MemoriaStorageBackend for NoManifest {
            fn backend_kind(&self) -> MemoriaBackendKind {
                InMemoryBackend::new().backend_kind()
            }
            fn commit_atomic(&self, _: &AtomicCommitRequest) -> Result<AtomicCommitResponse> {
                panic!("verification must not write");
            }
            fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse> {
                let commit = "a".repeat(40);
                assert_eq!(
                    req.object_keys,
                    [
                        git_object_key(&commit)?,
                        format!("{PREFIX}/commits/{commit}")
                    ]
                );
                Ok(ReadLookupResponse::default())
            }
        }
        let err = verify_git_projection(&NoManifest, &"a".repeat(40))
            .err()
            .unwrap();
        assert!(err.starts_with("GIT_PROJECTION_INVALID:"), "{err}");
    }

    #[test]
    fn repair_batches_obey_count_and_byte_limits() {
        let backend = InMemoryBackend::new();
        let record = |i, n| {
            BinaryObjectRecord::new(
                format!("test/repair/{i}"),
                StoredObjectKind::Raw,
                vec![42; n],
            )
            .unwrap()
        };
        let mut objects: Vec<_> = (0..MAX_GIT_COMMIT_BATCH_OBJECTS)
            .map(|i| record(i, 1))
            .collect();
        objects.push(record(100, MAX_GIT_COMMIT_BATCH_BYTES / 2));
        objects.push(record(101, MAX_GIT_COMMIT_BATCH_BYTES / 2 + 1));
        assert_eq!(
            upload_git_records(&backend, "repair", "test", objects).unwrap(),
            3
        );
        for id in [0, MAX_GIT_COMMIT_BATCH_OBJECTS - 1, 100, 101] {
            assert!(backend
                .get_object(&format!("test/repair/{id}"))
                .unwrap()
                .is_some());
        }
    }

    #[test]
    fn recovery_reads_sibling_trees_in_bounded_batches() {
        // A Git tree can be shared by more than one subdirectory. Resolve
        // duplicate references once per batch without skipping a directory.
        let algo = GitHashAlgo::Sha1;
        let mut objects = Batch::new();
        let mut put = |kind, raw: Vec<u8>| {
            let id = algo.hash_framed(&encode_git_object(kind, &raw));
            objects.insert(id.clone(), (kind, raw));
            id
        };
        let entry = |name: &str, oid: &str| {
            let mut bytes = format!("40000 {name}\0").into_bytes();
            for i in (0..oid.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&oid[i..i + 2], 16).unwrap());
            }
            bytes
        };
        let empty = put(GitObjectType::Tree, vec![]);
        let mut siblings = Vec::new();
        for i in 0..=MAX_GIT_READ_BATCH_OBJECTS {
            siblings.extend(entry(&format!("dir-{i:03}"), &empty));
        }
        let notes = put(GitObjectType::Tree, siblings);
        let root = put(GitObjectType::Tree, entry("note-data", &notes));
        let commit = put(
            GitObjectType::Commit,
            format!("tree {root}\n\nfixture\n").into_bytes(),
        );
        let mut calls = 0;
        let result = canonical(
            &mut |keys| {
                calls += 1;
                assert_eq!(keys.len(), 1);
                Ok(keys
                    .iter()
                    .map(|id| (id.clone(), objects[id].clone()))
                    .collect())
            },
            &commit,
        )
        .unwrap();
        assert!(result.is_none());
        assert_eq!(calls, 5); // commit, root, note-data, two sibling batches
    }
}
