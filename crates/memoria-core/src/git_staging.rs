//! Checkout-free staging. The caller supplies the exact history and identity
//! headers and remains responsible for ref admission and publication.
use super::*;

/// A change to a regular file. Unchanged entries keep their original modes.
pub enum GitFileEdit<'a> {
    Put {
        path: &'a str,
        bytes: &'a [u8],
        executable: bool,
    },
    Delete {
        path: &'a str,
    },
}

/// The first parent supplies the base. A merge caller must explicitly resolve
/// content before staging. Ident headers include timestamp and numeric offset.
pub struct GitCommitDraft<'a> {
    pub hash: GitHashAlgo,
    pub parents: &'a [&'a str],
    pub author: &'a str,
    pub committer: &'a str,
    pub message: &'a str,
    pub edits: &'a [GitFileEdit<'a>],
}

fn valid_ident(s: &str) -> bool {
    let Some((name, rest)) = s.split_once(" <") else {
        return false;
    };
    let Some((email, time)) = rest.split_once("> ") else {
        return false;
    };
    let Some((seconds, zone)) = time.split_once(' ') else {
        return false;
    };
    !s.chars().any(char::is_control)
        && !name.trim().is_empty()
        && !name.contains(['<', '>'])
        && !email.is_empty()
        && !email.contains(['<', '>', ' '])
        && seconds.bytes().all(|b| b.is_ascii_digit())
        && seconds.parse::<u64>().is_ok()
        && zone.len() == 5
        && matches!(zone.as_bytes()[0], b'+' | b'-')
        && zone[1..].bytes().all(|b| b.is_ascii_digit())
        && zone[1..3].parse::<u8>().is_ok_and(|v| v < 24)
        && zone[3..].parse::<u8>().is_ok_and(|v| v < 60)
}

fn path_parts(path: &str) -> Result<Vec<&str>> {
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() > 64
        || path.len() > 4096
        || parts.iter().any(|p| {
            matches!(*p, "" | "." | "..")
                || p.eq_ignore_ascii_case(".git")
                || p.contains(['\0', '\\'])
        })
    {
        return Err("GIT_EDIT_INVALID: unsafe path".into());
    }
    Ok(parts)
}

fn object(backend: &dyn MemoriaStorageBackend, oid: &str, kind: GitObjectType) -> Result<Vec<u8>> {
    let batch = fetch_and_verify_git_object_batch(backend, &[oid.to_owned()])?;
    batch
        .into_iter()
        .find(|o| o.oid == oid && o.kind == kind)
        .map(|o| o.body)
        .ok_or_else(|| format!("GIT_EDIT_INVALID: expected {} at {oid}", kind.as_str()))
}

fn root(backend: &dyn MemoriaStorageBackend, commit: &str) -> Result<String> {
    let hash = validate_git_oid(commit)?;
    let body = object(backend, commit, GitObjectType::Commit)?;
    let (tree, parents) = parse_git_commit_refs(&body)?;
    if tree.len() != hash.hex_len()
        || parents.iter().any(|id| id.len() != hash.hex_len())
        || !body.starts_with(format!("tree {tree}\n").as_bytes())
    {
        return Err("GIT_EDIT_INVALID: inconsistent commit".into());
    }
    Ok(tree)
}

type Entries = BTreeMap<Vec<u8>, (String, String)>;

fn tree(backend: &dyn MemoriaStorageBackend, oid: &str) -> Result<Entries> {
    let hash = validate_git_oid(oid)?;
    let raw = object(backend, oid, GitObjectType::Tree)?;
    let mut entries = Entries::new();
    for (mode, name, id) in parse_tree_entries(&raw, hash)? {
        if !matches!(mode, "40000" | "100644" | "100755" | "120000" | "160000")
            || name.contains(&b'/')
            || matches!(name, b"." | b"..")
            || name.eq_ignore_ascii_case(b".git")
            || entries
                .insert(name.to_vec(), (mode.to_string(), id))
                .is_some()
        {
            return Err("GIT_TREE_CORRUPT: invalid or duplicate tree entry".into());
        }
    }
    Ok(entries)
}

/// Read one regular file from a pinned commit. Never follow links or turn a
/// missing parent or corrupt object into an absent file.
pub fn read_git_file(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    let parts = path_parts(path)?;
    let mut current = root(backend, commit)?;
    for (i, part) in parts.iter().enumerate() {
        let Some((mode, id)) = tree(backend, &current)?.remove(part.as_bytes()) else {
            return Ok(None);
        };
        match (mode.as_str(), i + 1 == parts.len()) {
            ("40000", false) => current = id,
            ("100644" | "100755", true) => {
                return object(backend, &id, GitObjectType::Blob).map(Some)
            }
            _ => return Err("GIT_EDIT_INVALID: unsupported path traversal".into()),
        }
    }
    Err("GIT_EDIT_INVALID: missing path".into())
}

/// Enumerate regular files at a pinned directory or return the exact path if
/// it names a regular file. Paths are repository relative. Links and gitlinks
/// are never followed. Reject paths that cannot round-trip through this API.
pub fn list_git_files(
    backend: &dyn MemoriaStorageBackend,
    commit: &str,
    prefix: &str,
) -> Result<Vec<String>> {
    let mut current = root(backend, commit)?;
    if !prefix.is_empty() {
        let parts = path_parts(prefix)?;
        for (i, part) in parts.iter().enumerate() {
            let Some((mode, id)) = tree(backend, &current)?.remove(part.as_bytes()) else {
                return Ok(Vec::new());
            };
            match (mode.as_str(), i + 1 == parts.len()) {
                ("40000", _) => current = id,
                ("100644" | "100755", true) => return Ok(vec![prefix.to_owned()]),
                _ => return Err("GIT_EDIT_INVALID: unsupported path traversal".into()),
            }
        }
    }
    let mut pending = vec![(prefix.to_owned(), current)];
    let mut paths = Vec::new();
    while let Some((base, id)) = pending.pop() {
        for (name, (mode, oid)) in tree(backend, &id)? {
            let name = String::from_utf8(name).map_err(|_| "GIT_EDIT_INVALID: non-UTF-8 path")?;
            let path = if base.is_empty() {
                name
            } else {
                format!("{base}/{name}")
            };
            path_parts(&path)?;
            match mode.as_str() {
                "40000" => pending.push((path, oid)),
                "100644" | "100755" => paths.push(path),
                _ => return Err("GIT_EDIT_INVALID: unsupported non-regular entry".into()),
            }
        }
    }
    paths.sort();
    Ok(paths)
}

#[derive(Default)]
struct Changes<'a> {
    files: BTreeMap<&'a str, Option<(&'a [u8], bool)>>,
    dirs: BTreeMap<&'a str, Changes<'a>>,
}

impl<'a> Changes<'a> {
    fn add(&mut self, edit: &GitFileEdit<'a>) -> Result<()> {
        let (path, value) = match edit {
            GitFileEdit::Put {
                path,
                bytes,
                executable,
            } => (*path, Some((*bytes, *executable))),
            GitFileEdit::Delete { path } => (*path, None),
        };
        let mut parts = path_parts(path)?;
        let name = parts.pop().ok_or("GIT_EDIT_INVALID: missing path")?;
        let mut node = self;
        for part in parts {
            if node.files.contains_key(part) {
                return Err("GIT_EDIT_INVALID: path collision".into());
            }
            node = node.dirs.entry(part).or_default();
        }
        if node.dirs.contains_key(name) || node.files.insert(name, value).is_some() {
            return Err("GIT_EDIT_INVALID: repeated or conflicting path".into());
        }
        Ok(())
    }
}

struct Writer<'a> {
    backend: &'a dyn MemoriaStorageBackend,
    hash: GitHashAlgo,
    seen: BTreeSet<String>,
    pending: Vec<StagedGitObject>,
}

impl Writer<'_> {
    fn push(&mut self, kind: GitObjectType, body: &[u8]) -> String {
        let framed = encode_git_object(kind, body);
        let oid = self.hash.hash_framed(&framed);
        if self.seen.insert(oid.clone()) {
            self.pending.push(StagedGitObject {
                oid: oid.clone(),
                kind,
                framed,
                body_len: body.len(),
            });
        }
        oid
    }

    fn apply(
        &mut self,
        base: Option<&str>,
        changes: Changes<'_>,
        is_root: bool,
    ) -> Result<Option<String>> {
        let mut entries = match base {
            Some(id) => tree(self.backend, id)?,
            None => Entries::new(),
        };
        for (name, value) in changes.files {
            let prior = entries.remove(name.as_bytes());
            if prior
                .as_ref()
                .is_some_and(|(mode, _)| !matches!(mode.as_str(), "100644" | "100755"))
            {
                return Err("GIT_EDIT_INVALID: cannot replace non-regular file".into());
            }
            if let Some((bytes, executable)) = value {
                let mode = if executable { "100755" } else { "100644" };
                entries.insert(
                    name.as_bytes().to_vec(),
                    (mode.into(), self.push(GitObjectType::Blob, bytes)),
                );
            } else if prior.is_none() {
                return Err("GIT_EDIT_INVALID: cannot delete absent file".into());
            }
        }
        for (name, subtree) in changes.dirs {
            let base = match entries.remove(name.as_bytes()) {
                Some((mode, oid)) if mode == "40000" => Some(oid),
                Some(_) => return Err("GIT_EDIT_INVALID: expected directory".into()),
                None => None,
            };
            if let Some(id) = self.apply(base.as_deref(), subtree, false)? {
                entries.insert(name.as_bytes().to_vec(), ("40000".into(), id));
            }
        }
        if !is_root && entries.is_empty() {
            return Ok(None);
        }
        let mut ordered: Vec<_> = entries.into_iter().collect();
        // Git compares a tree as though its name ends in a slash.
        ordered.sort_by_cached_key(|(name, (mode, _))| {
            let mut key = name.clone();
            if mode == "40000" {
                key.push(b'/');
            }
            key
        });
        let mut body = Vec::new();
        for (name, (mode, id)) in ordered {
            body.extend(mode.as_bytes());
            body.push(b' ');
            body.extend(name);
            body.push(0);
            for i in (0..id.len()).step_by(2) {
                body.push(
                    u8::from_str_radix(&id[i..i + 2], 16).map_err(|_| "invalid tree entry OID")?,
                );
            }
        }
        Ok(Some(self.push(GitObjectType::Tree, &body)))
    }
}

/// Store native objects without moving a ref. An interrupted stage leaves only
/// unreachable content. The caller must publish by CAS with the observed lease.
pub fn stage_git_commit(
    backend: &dyn MemoriaStorageBackend,
    draft: &GitCommitDraft<'_>,
    actor: &str,
) -> Result<String> {
    if actor.trim().is_empty()
        || !valid_ident(draft.author)
        || !valid_ident(draft.committer)
        || draft.message.contains('\0')
    {
        return Err("GIT_EDIT_INVALID: identity or message".into());
    }
    if read_remote_git_head(backend)?.is_some_and(|head| head.git_hash != draft.hash) {
        return Err("GIT_EDIT_INVALID: object format differs from remote HEAD".into());
    }
    let mut changes = Changes::default();
    for edit in draft.edits {
        changes.add(edit)?;
    }
    let mut seen = BTreeSet::new();
    let mut base = None;
    for parent in draft.parents {
        if validate_git_oid(parent)? != draft.hash || !seen.insert(parent) {
            return Err("GIT_EDIT_INVALID: mixed or repeated parent".into());
        }
        let root_oid = root(backend, parent)?;
        if base.is_none() {
            base = Some(root_oid);
        } else {
            tree(backend, &root_oid)?;
        }
    }
    let mut writer = Writer {
        backend,
        hash: draft.hash,
        seen: BTreeSet::new(),
        pending: Vec::new(),
    };
    let tree = writer
        .apply(base.as_deref(), changes, true)?
        .ok_or("missing root tree")?;
    let mut commit = format!("tree {tree}\n");
    for id in draft.parents {
        commit.push_str(&format!("parent {id}\n"));
    }
    commit.push_str(&format!(
        "author {}\ncommitter {}\n\n{}",
        draft.author, draft.committer, draft.message
    ));
    let oid = writer.push(GitObjectType::Commit, commit.as_bytes());
    let records = pack_git_objects(
        writer.pending,
        draft.hash,
        MAX_GIT_INLINE_OBJECT_BYTES,
        GIT_CHUNK_SIZE_BYTES,
    )?;
    upload_git_records(
        backend,
        actor,
        "stage native Git commit",
        records.into_iter().map(|o| o.with_if_none_match(true)),
    )?;
    if let Some(graph) = projection::from_git(backend, &oid)? {
        upload_git_records(
            backend,
            actor,
            "stage revision projection",
            graph.materialize()?,
        )?;
    }
    Ok(oid)
}
