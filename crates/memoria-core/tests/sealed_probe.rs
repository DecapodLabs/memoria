use memoria_core::{
    git_object_store::{
        clone_from_cloud, list_remote_git_refs, push_git_refs, rebuild_git_projection,
        stage_git_commit, verify_git_projection, GitCloudCloneOptions, GitCloudPushOptions,
        GitCommitDraft, GitFileEdit, GitHashAlgo,
    },
    git_transport::git_in_dir,
    glacier_cli::{migrate_v2_to_glacier, verify_migration},
    storage_backend::InMemoryBackend,
    store::{Context, Edge, Graph},
    Datagram, Metadata,
};
use std::{env, fs, path::Path, time::Instant};
fn git(root: &Path, args: &[&str]) -> String {
    String::from_utf8(git_in_dir(root, args, &[]).unwrap())
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn reconstruct_sealed_archive_and_active_tail_after_clone() -> Result<(), String> {
    let base = env::temp_dir().join(format!("memoria-glacier-proof-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let root = base.join("repo");
    let path = root.join("note-data");
    fs::create_dir_all(&path).unwrap();
    env::set_current_dir(&root).unwrap();
    git(&root, &["init", "-b", "main"]);
    git(&root, &["config", "user.name", "author"]);
    git(&root, &["config", "user.email", "author@example.invalid"]);
    let mut g = Graph::default();
    g.sources.insert(1, "synthetic".into());
    g.times.insert(1, "2026-12-26T17:00:00Z".into());
    let n = 4097;
    let start = Instant::now();
    for id in 1..=n {
        let mut c = Context {
            provenance: "fixture".into(),
            labels: Default::default(),
            edges: vec![],
        };
        if id == n {
            c.edges.push(Edge {
                target: 1,
                kind: "supports".into(),
                reason: Some("source".into()),
                asserted_by: Some("owner".into()),
                evidence_ref: None,
                source_revision: None,
            });
        }
        g.nodes.insert(id, c);
        let record = Datagram {
            source: 1,
            time: 1,
            metadata: Metadata::default(),
            payload: format!("archive row {id}"),
        };
        fs::write(path.join(id.to_string()), record.encode(&g).unwrap()).unwrap();
    }
    fs::write(path.join("graph"), serde_json::to_vec(&g).unwrap()).unwrap();
    git(&root, &["add", "note-data"]);
    git(&root, &["commit", "-m", "initial"]);
    let original = git(&root, &["rev-parse", "HEAD"]);
    let t = Instant::now();
    let result = migrate_v2_to_glacier(&original, "sealed")?;
    let sealed = result["commit"].as_str().unwrap();
    println!(
        "prepare_ms={} compact_ms={} sealed={} active={}",
        t.duration_since(start).as_millis(),
        t.elapsed().as_millis(),
        result["sealed_archives"],
        result["active_records"]
    );
    assert_eq!(result["sealed_archives"], 1);
    verify_migration(&original, sealed)?;
    git(
        &root,
        &["tag", "-a", "archived", sealed, "-m", "after compaction"],
    );
    let tag = git(&root, &["rev-parse", "refs/tags/archived"]);
    let remote = InMemoryBackend::new();
    let mut opts = GitCloudPushOptions::for_current_branch("writer");
    opts.all_refs = true;
    let t = Instant::now();
    let report = push_git_refs(&root, &remote, &opts)?;
    println!(
        "publish_ms={} objects={} bytes={}",
        t.elapsed().as_millis(),
        report.objects_uploaded,
        report.bytes_uploaded
    );
    let t = Instant::now();
    let restored = verify_git_projection(&remote, sealed)?;
    assert_eq!(n as usize, restored.snapshot().unwrap().records.len());
    assert_eq!(
        "archive row 1",
        restored.snapshot().unwrap().records[&1].payload
    );
    assert_eq!(
        "archive row 4097",
        restored.snapshot().unwrap().records[&n].payload
    );
    assert_eq!(
        restored.snapshot().unwrap().graph.nodes[&n].edges[0].target,
        1
    );
    println!("recover_ms={}", t.elapsed().as_millis());
    let copy = base.join("new");
    let t = Instant::now();
    clone_from_cloud(&remote, &copy, &GitCloudCloneOptions::default())?;
    assert_eq!(git(&copy, &["rev-parse", "refs/tags/archived"]), tag);
    assert_eq!(
        git(&copy, &["rev-parse", "refs/heads/memoria/sealed"]),
        sealed
    );
    println!("cold_clone_ms={}", t.elapsed().as_millis());
    git(&copy, &["gc", "--prune=now"]);
    git(&copy, &["fsck", "--strict"]);
    env::set_current_dir(&copy).unwrap();
    verify_migration(&original, sealed)?;
    // Restore one real classic datagram without restoring the old graph. A
    // segment-only reader must not silently drop it from this revision.
    let accepted = list_remote_git_refs(&remote)?;
    git(&copy, &["read-tree", sealed]);
    git(
        &copy,
        &[
            "restore",
            "--staged",
            "--source",
            &original,
            "--",
            "note-data/1",
        ],
    );
    let tree = git(&copy, &["write-tree"]);
    let ident = "Writer <writer@example.invalid> 1760000000 +0000";
    let raw = format!("tree {tree}\nparent {sealed}\nauthor {ident}\ncommitter {ident}\n\nmixed\n");
    let oid = git_in_dir(
        &copy,
        &["hash-object", "-w", "-t", "commit", "--stdin"],
        raw.as_bytes(),
    )?;
    let mixed = std::str::from_utf8(&oid).unwrap().trim();
    git(
        &copy,
        &["update-ref", "refs/heads/memoria/sealed", mixed, sealed],
    );
    let reason = "ambiguous Glacier and classic layout";
    let mut update = GitCloudPushOptions::for_current_branch("writer");
    update.refs.push("refs/heads/memoria/sealed".into());
    assert!(push_git_refs(&copy, &remote, &update)
        .unwrap_err()
        .contains(reason));

    // Staging writes immutable objects before checking the projection. Rebuild
    // must independently refuse the very same commit even when it exists.
    let bytes = fs::read(path.join("1")).unwrap();
    let draft = GitCommitDraft {
        hash: GitHashAlgo::Sha1,
        parents: &[sealed],
        author: ident,
        committer: ident,
        message: "mixed\n",
        edits: &[GitFileEdit::Put {
            path: "note-data/1",
            bytes: &bytes,
            executable: false,
        }],
    };
    assert!(stage_git_commit(&remote, &draft, "writer")
        .unwrap_err()
        .contains(reason));
    assert!(
        matches!(rebuild_git_projection(&remote, mixed, "repair"), Err(e) if e.contains(reason))
    );
    assert_eq!(list_remote_git_refs(&remote)?, accepted);
    assert_eq!(
        verify_git_projection(&remote, sealed)?
            .snapshot()
            .unwrap()
            .records
            .len(),
        n as usize
    );
    env::set_current_dir(env::temp_dir()).unwrap();
    fs::remove_dir_all(base).unwrap();
    Ok(())
}
