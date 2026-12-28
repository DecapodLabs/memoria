use memoria_core::{
    git_object_store::{
        clone_from_cloud, push_git_refs, verify_git_projection, GitCloudCloneOptions,
        GitCloudPushOptions,
    },
    git_transport::git_in_dir,
    glacier_cli::{glacier_capture_v2_cas, glacier_read_overflow_git, migrate_v2_to_glacier_v2},
    scale_store::{GlacierBitemporal, GlacierBitemporalStatus, GlacierV2Record},
    storage_backend::{InMemoryBackend, MemoriaStorageBackend},
    store::{Context, Edge, Graph},
    Datagram, DatagramPlane, Metadata, RecordId,
};
use std::{env, fs, path::Path};
fn git(path: &Path, args: &[&str]) -> String {
    String::from_utf8(git_in_dir(path, args, &[]).unwrap())
        .unwrap()
        .trim()
        .into()
}
#[test]
fn wide_records_overflow_tombstones_and_archives_are_revision_bound() -> Result<(), String> {
    let temp = env::temp_dir().join(format!("pinned-v2-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let start = env::current_dir().unwrap();
    let root = temp.join("original");
    let data = root.join("note-data");
    fs::create_dir_all(&data).unwrap();
    env::set_current_dir(&root).unwrap();
    git(&root, &["init", "-b", "main"]);
    git(&root, &["config", "user.name", "fixture"]);
    git(&root, &["config", "user.email", "fixture@example.invalid"]);
    let mut graph = Graph::default();
    graph.sources.insert(1, "fixture".into());
    graph.times.insert(1, "2026-12-26T17:00:00Z".into());
    for id in 1..=2 {
        let edges = if id == 2 {
            vec![Edge {
                target: 1,
                kind: "supports".into(),
                reason: Some("evidence".into()),
                asserted_by: Some("author".into()),
                evidence_ref: Some("proof".into()),
                source_revision: None,
            }]
        } else {
            vec![]
        };
        graph.nodes.insert(
            id,
            Context {
                provenance: "author".into(),
                labels: Default::default(),
                edges,
            },
        );
        let node = Datagram {
            source: 1,
            time: 1,
            metadata: Metadata::default(),
            payload: format!("old {id}"),
        };
        fs::write(data.join(id.to_string()), node.encode(&graph).unwrap()).unwrap();
    }
    fs::write(data.join("graph"), serde_json::to_vec(&graph).unwrap()).unwrap();
    git(&root, &["add", "note-data"]);
    git(&root, &["commit", "-m", "graph"]);
    let original = git(&root, &["rev-parse", "HEAD"]);
    let migrated = migrate_v2_to_glacier_v2(&original, "second")?;
    let sealed = migrated["commit"].as_str().unwrap();
    let r = "refs/heads/memoria/second";
    let mut record = GlacierV2Record {
        record_id: RecordId(u128::MAX),
        legacy_id: None,
        plane: DatagramPlane::ControlPlane,
        metadata_bits: 0,
        metadata_present: 0,
        time_unix: 1798304000,
        source_id: 1,
        labels: vec![],
        payload: "native".into(),
        provenance: "fixture".into(),
        bitemporal: Some(GlacierBitemporal {
            status: GlacierBitemporalStatus::Withdrawn,
            ..Default::default()
        }),
        overflow_sha256: None,
        overflow_len: 0,
        redacted: false,
    };
    let extra = vec![37u8; 16384];
    let addition = glacier_capture_v2_cas(
        Some(sealed),
        r,
        Some(sealed),
        "first",
        record.clone(),
        Some(&extra),
    )?;
    let old = addition["commit"].as_str().unwrap();
    let digest = addition["overflow_sha256"].as_str().unwrap();
    record.redacted = true;
    record.payload = "[REDACTED]".into();
    let tomb = glacier_capture_v2_cas(Some(old), r, Some(old), "second", record.clone(), None)?;
    let new = tomb["commit"].as_str().unwrap();
    let backend = InMemoryBackend::new();
    let mut opts = GitCloudPushOptions::for_current_branch("owner");
    opts.all_refs = true;
    push_git_refs(&root, &backend, &opts)?;
    let before = verify_git_projection(&backend, old)?;
    let after = verify_git_projection(&backend, new)?;
    assert_eq!(
        verify_git_projection(&backend, sealed)?
            .glacier_v2()?
            .records
            .len(),
        2
    );
    let v = before.glacier_v2()?;
    assert_eq!(v.records.len(), 3);
    assert_eq!(v.edges.len(), 1);
    assert_eq!(
        v.records[&record.record_id].overflow_sha256.as_deref(),
        Some(digest)
    );
    assert_eq!(v.records[&record.record_id].bitemporal, record.bitemporal);
    assert_eq!(
        v.records[&record.record_id].plane,
        DatagramPlane::ControlPlane
    );
    assert_eq!(after.glacier_v2()?.records[&record.record_id], record);
    assert!(after.snapshot().is_err());
    let copy = temp.join("cold");
    clone_from_cloud(&backend, &copy, &GitCloudCloneOptions::default())?;
    env::set_current_dir(&copy).unwrap();
    assert_eq!(glacier_read_overflow_git(old, digest)?, extra);
    env::set_current_dir(&root).unwrap();
    git(&root, &["checkout", "-b", "malformed", old]);
    let blob = data.join(format!("aux/{}/{digest}.blob", &digest[..2]));
    fs::write(blob, b"wrong bytes").unwrap();
    git(&root, &["commit", "-am", "corrupt overflow"]);
    assert!(push_git_refs(&root, &backend, &opts).is_err());
    assert!(backend.get_ref("refs/heads/malformed")?.is_none());
    env::set_current_dir(&start).unwrap();
    fs::remove_dir_all(temp).unwrap();
    Ok(())
}
