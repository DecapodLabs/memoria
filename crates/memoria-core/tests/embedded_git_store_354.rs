//! Real-Git qualification suite for DecapodLabs/memoria#354:
//! Use an existing project Git store without disturbing its checkout, refs or remotes.

use memoria_core::{
    composition::{
        rollup_writers_to_accepted, write_contribution_to_lane, ClaimKind, ClaimPolarity,
        ComposeRollupRequest, ComposeWriteRequest, ContextAxis, ContextSchema, ContextScope,
        ContextWorldSet, ContributionEnvelope, EnvelopeMember, ObservedFrontier,
        SemanticQualifiers, SourceOriginBinding, WriteIntentKind, CONTRIBUTION_ENVELOPE_SCHEMA,
    },
    git_transport::{
        embedded_store::{
            snapshot_product_repo, verify_embedded_store_invariance_fixture, EmbeddedFetchOutcome,
            EmbeddedGitStore, EmbeddedGitStoreConfig, EmbeddedPublishOutcome,
            ScopedRemoteTransport, StoragePlacementMode,
        },
        git_in_dir, resolve_ref_opt, RefCasOp,
    },
    RecordId,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-354-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn cls14_json() -> serde_json::Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": "useful", "priority": "p1", "relation_weight": "related",
            "relation_depth": "one_hop", "source_value": "useful", "confidence": "strong",
            "durability": "long_term", "sensitivity": "internal", "node_kind": "fact",
            "source_kind": "observation", "knowledge_kind": "declarative",
            "temporal_kind": "current", "derivation_kind": "original",
            "maintenance_state": "current"
        }
    })
}

fn two_world_schema() -> ContextSchema {
    ContextSchema::from_axes(
        "ctx.354.test",
        1,
        vec![ContextAxis {
            name: "env".into(),
            values: vec!["A".into(), "B".into()],
        }],
    )
    .unwrap()
}

fn make_envelope(
    store_id: &str,
    op_id: &str,
    writer_id: &str,
    record_id: RecordId,
    claim_key: &str,
    world_ids: Vec<u32>,
    payload: &str,
) -> ContributionEnvelope {
    let (member, _, _) = EnvelopeMember::build(
        record_id,
        cls14_json(),
        payload,
        Some(claim_key.to_owned()),
        ClaimPolarity::Positive,
        ClaimKind::Observation,
        SemanticQualifiers {
            source_binding: SourceOriginBinding {
                source_ref: format!("source://{writer_id}/{op_id}"),
                origin_available: true,
                independent_origin_id: format!("orig:{writer_id}:{op_id}"),
                ..Default::default()
            },
            ..Default::default()
        },
        ContextScope::Explicit(ContextWorldSet::from_world_ids("ctx.354.test", 1, world_ids)),
        Vec::new(),
        None,
        Vec::new(),
        None,
        None,
        None,
        Some("proj-354".to_owned()),
    )
    .unwrap();
    ContributionEnvelope {
        schema_version: CONTRIBUTION_ENVELOPE_SCHEMA.to_owned(),
        op_id: op_id.to_owned(),
        store_id: store_id.to_owned(),
        writer_id: writer_id.to_owned(),
        incarnation_id: format!("inc:{writer_id}:1"),
        intent: WriteIntentKind::IndependentObservation,
        context_schema_id: "ctx.354.test".to_owned(),
        context_schema_version: 1,
        observed_frontier: ObservedFrontier::default(),
        precondition: None,
        members: vec![member],
    }
}

#[test]
fn embedded_354_dirty_repo_stash_tags_decapod_branch_and_fetch_head_invariance() {
    let root = temp_dir("dirty");
    let origin = root.join("origin.git");
    let proj = root.join("project");
    let state_dir = root.join("external-state");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&proj).unwrap();

    run_git(&origin, &["init", "--bare", "-b", "main"]);
    run_git(&proj, &["init", "-b", "main"]);
    run_git(&proj, &["config", "user.name", "Product Dev"]);
    run_git(&proj, &["config", "user.email", "dev@example.invalid"]);
    run_git(&proj, &["remote", "add", "origin", origin.to_str().unwrap()]);
    // Configure a broken credential helper sentinel so any uninvited network/cred probe fails loudly.
    run_git(&proj, &["config", "--local", "credential.helper", "!false"]);

    fs::write(proj.join("README.md"), "product readme v1\n").unwrap();
    fs::write(proj.join("tracked.txt"), "initial tracked\n").unwrap();
    run_git(&proj, &["add", "."]);
    run_git(&proj, &["commit", "-m", "initial product commit"]);
    run_git(&proj, &["push", "-u", "origin", "main"]);

    // Create tags (lightweight + annotated) and a real product branch literally named `decapod/frontier/active`!
    run_git(&proj, &["tag", "--no-sign", "v0.1.0-light"]);
    run_git(&proj, &["tag", "--no-sign", "-a", "v0.1.0-ann", "-m", "release tag"]);
    run_git(&proj, &["branch", "decapod/frontier/active"]);

    // Create a real stash!
    fs::write(proj.join("tracked.txt"), "stashed edit\n").unwrap();
    run_git(&proj, &["stash", "push", "-m", "product wip stash"]);

    // Leave dirty staged, unstaged, and untracked sentinels in the working tree!
    fs::write(proj.join("staged.txt"), "staged sentinel\n").unwrap();
    run_git(&proj, &["add", "staged.txt"]);
    fs::write(proj.join("tracked.txt"), "unstaged sentinel\n").unwrap();
    fs::write(proj.join("untracked.txt"), "untracked sentinel\n").unwrap();

    // Write sentinel FETCH_HEAD!
    let fetch_head_path = proj.join(".git/FETCH_HEAD");
    fs::write(&fetch_head_path, "SENTINEL_FETCH_HEAD_BYTES_354\n").unwrap();

    // 1. Run public reusable invariance fixture (consumable by Decapod unchanged!).
    let (before, after, fixture_commit) = verify_embedded_store_invariance_fixture(
        &proj,
        "refs/memoria/embedded/project-alpha",
        "store-project-alpha",
        Some(state_dir.clone()),
    )
    .expect("public invariance fixture must preserve product repo bit-for-bit");
    assert_eq!(before, after);
    assert!(!fixture_commit.is_empty());
    assert_eq!(
        fs::read_to_string(&fetch_head_path).unwrap(),
        "SENTINEL_FETCH_HEAD_BYTES_354\n"
    );
    assert!(!proj.join(".local").exists(), "must not create .local inside product tree");
    assert!(!root.join("project.decapod").exists(), "must not create sibling .decapod dir");

    // 2. Local-only store must NEVER infer publish permission from `origin`, nor invoke network!
    let local_store = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: proj.clone(),
        ref_prefix: "refs/memoria/embedded/project-alpha".into(),
        store_id: "store-project-alpha".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: Some(state_dir.clone()),
    })
    .unwrap();
    let fetch_res = local_store.fetch_owned_namespace(true).unwrap();
    assert!(matches!(
        fetch_res,
        EmbeddedFetchOutcome::LocalOnlySkipped { .. }
    ));
    let wref = local_store.writer_ref("fixture-writer").unwrap();
    let woid = resolve_ref_opt(&proj, &wref).unwrap().unwrap();
    let pub_res = local_store
        .publish_owned_refs_cas(&[RefCasOp::Update {
            ref_name: wref.clone(),
            new_oid: woid,
            expected_old_oid: None,
        }])
        .unwrap();
    assert!(matches!(
        pub_res,
        EmbeddedPublishOutcome::UnsupportedOperation { ref code, .. }
            if code == "PUBLISH_NOT_CONFIGURED"
    ));

    // 3. Interrupted/stale CAS failure must ALSO leave product repo untouched!
    let stale_res = local_store
        .atomic_update_owned_refs_local(&[RefCasOp::Update {
            ref_name: wref,
            new_oid: fixture_commit,
            expected_old_oid: Some("1111111111111111111111111111111111111111".into()),
        }])
        .unwrap();
    assert!(matches!(
        stale_res,
        EmbeddedPublishOutcome::ContentionCasRejected { .. }
    ));
    assert_eq!(before, snapshot_product_repo(&proj).unwrap());

    // 4. State-only scoped fetch with explicit authorization must STILL preserve sentinel FETCH_HEAD!
    let sync_store = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: proj.clone(),
        ref_prefix: "refs/memoria/embedded/project-alpha".into(),
        store_id: "store-project-alpha".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: Some(ScopedRemoteTransport {
            remote_name: "origin".into(),
            expected_remote_url: Some(origin.to_str().unwrap().to_owned()),
            allow_fetch: true,
            allow_push: true,
            require_atomic_push: true,
            filter_blobless: false,
            sync_interval_secs: 300,
        }),
        host_state_dir: Some(state_dir),
    })
    .unwrap();
    let fetched = sync_store.fetch_owned_namespace(true).unwrap();
    assert!(matches!(fetched, EmbeddedFetchOutcome::Fetched { .. }));
    assert_eq!(before, snapshot_product_repo(&proj).unwrap());

    // 5. Concurrent normal `git fetch --prune` only affects product tracking data & FETCH_HEAD,
    //    never resetting or altering Memoria's `#285` state freshness or owned refs!
    let freshness_before = sync_store.read_state_freshness_unix("origin").unwrap();
    let owned_before = sync_store.list_owned_refs().unwrap();
    run_git(&proj, &["fetch", "--prune", "origin"]);
    assert_eq!(
        sync_store.read_state_freshness_unix("origin").unwrap(),
        freshness_before
    );
    assert_eq!(sync_store.list_owned_refs().unwrap(), owned_before);
    // Debounced read fetch still honors `#285` state freshness independently of normal fetch!
    let debounced = sync_store.fetch_owned_namespace(false).unwrap();
    assert!(matches!(debounced, EmbeddedFetchOutcome::Debounced { .. }));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_354_unborn_repository_packed_refs_and_repack() {
    let root = temp_dir("unborn");
    let unborn = root.join("unborn-proj");
    fs::create_dir_all(&unborn).unwrap();
    run_git(&unborn, &["init", "-b", "main"]);
    run_git(&unborn, &["config", "user.name", "Unborn Dev"]);
    run_git(&unborn, &["config", "user.email", "unborn@example.invalid"]);

    let before = snapshot_product_repo(&unborn).unwrap();
    assert!(before.head_oid.is_none(), "HEAD must start unborn");

    let store = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: unborn.clone(),
        ref_prefix: "refs/memoria/embedded/unborn".into(),
        store_id: "store-unborn".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: None,
    })
    .unwrap();
    let schema = two_world_schema();
    let env = make_envelope(
        "store-unborn",
        "op-unborn-1",
        "writer-u",
        RecordId::from_u32(101),
        "p",
        vec![0],
        "unborn repo contextual observation",
    );
    let wr = write_contribution_to_lane(
        &store,
        &ComposeWriteRequest {
            envelope: env,
            context_schema: Some(schema.clone()),
            publish_remote: false,
            max_same_lane_retries: 2,
        },
    )
    .unwrap();
    assert!(wr.receipt.verified_by_readback);
    let rr = rollup_writers_to_accepted(
        &store,
        &ComposeRollupRequest {
            context_schema: schema,
            writer_ids: Vec::new(),
            fetch_remote: false,
            publish_remote: false,
            max_cas_retries: 2,
        },
    )
    .unwrap();
    assert_eq!(rr.admitted_op_ids, vec!["op-unborn-1"]);

    // Pack all refs & run git gc so loose ref files disappear — store must still read cleanly via plumbing!
    run_git(&unborn, &["pack-refs", "--all"]);
    run_git(&unborn, &["gc", "--prune=now"]);
    assert_eq!(
        resolve_ref_opt(&unborn, &store.accepted_ref()).unwrap().as_deref(),
        Some(rr.accepted_commit_oid.as_str())
    );
    assert_eq!(before, snapshot_product_repo(&unborn).unwrap());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_354_two_worktrees_two_clones_and_isolated_sidecar_parity() {
    let root = temp_dir("topology");
    let origin = root.join("origin.git");
    let main_wt = root.join("main-wt");
    let wt2 = root.join("linked-wt-2");
    let clone1 = root.join("clone-1");
    let clone2 = root.join("clone-2");
    let sidecar_origin = root.join("sidecar-origin.git");
    let sidecar = root.join("sidecar-standalone.git");
    let state_dir = root.join("state");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&main_wt).unwrap();
    fs::create_dir_all(&sidecar_origin).unwrap();
    fs::create_dir_all(&sidecar).unwrap();

    run_git(&origin, &["init", "--bare", "-b", "main"]);
    run_git(&main_wt, &["init", "-b", "main"]);
    run_git(&main_wt, &["config", "user.name", "WT1"]);
    run_git(&main_wt, &["config", "user.email", "wt1@example.invalid"]);
    run_git(&main_wt, &["remote", "add", "origin", origin.to_str().unwrap()]);
    fs::write(main_wt.join("app.rs"), "fn main() {}\n").unwrap();
    run_git(&main_wt, &["add", "."]);
    run_git(&main_wt, &["commit", "-m", "init app"]);
    run_git(&main_wt, &["push", "-u", "origin", "main"]);

    // Add a linked worktree sharing the same Git object database + two independent clones.
    run_git(&main_wt, &["worktree", "add", "-b", "feature-wt2", wt2.to_str().unwrap()]);
    run_git(&root, &["clone", "--no-local", origin.to_str().unwrap(), clone1.to_str().unwrap()]);
    run_git(&root, &["clone", "--no-local", origin.to_str().unwrap(), clone2.to_str().unwrap()]);
    for repo in [&wt2, &clone1, &clone2] {
        run_git(repo, &["config", "user.name", "Agent"]);
        run_git(repo, &["config", "user.email", "agent@example.invalid"]);
    }

    let snap_main_before = snapshot_product_repo(&main_wt).unwrap();
    let snap_wt2_before = snapshot_product_repo(&wt2).unwrap();
    let snap_c1_before = snapshot_product_repo(&clone1).unwrap();
    let snap_c2_before = snapshot_product_repo(&clone2).unwrap();

    let open_tr = |repo: &Path| {
        EmbeddedGitStore::open(EmbeddedGitStoreConfig {
            repo_path: repo.to_path_buf(),
            ref_prefix: "refs/memoria/embedded/shared-proj".into(),
            store_id: "store-shared-proj".into(),
            placement: StoragePlacementMode::EmbeddedProjectGit,
            transport: Some(ScopedRemoteTransport {
                remote_name: "origin".into(),
                expected_remote_url: Some(origin.to_str().unwrap().to_owned()),
                allow_fetch: true,
                allow_push: true,
                require_atomic_push: true,
                filter_blobless: false,
                sync_interval_secs: 0,
            }),
            host_state_dir: Some(state_dir.clone()),
        })
        .unwrap()
    };

    let s_wt1 = open_tr(&main_wt);
    let s_wt2 = open_tr(&wt2);
    let s_c1 = open_tr(&clone1);
    let s_c2 = open_tr(&clone2);
    assert!(s_wt2.layout().is_linked_worktree);
    assert!(!s_wt1.layout().is_linked_worktree);
    assert_eq!(s_wt1.layout().common_dir, s_wt2.layout().common_dir);

    let schema = two_world_schema();
    // Parallel disjoint writers across worktrees & clones write and push to disjoint writer refs!
    let ops = [
        (&s_wt1, "op-wt1", "writer-wt1", RecordId::from_u32(1), "p", vec![0], "claim p in A"),
        (&s_wt2, "op-wt2", "writer-wt2", RecordId::from_u32(2), "q", vec![0], "claim q in A"),
        (&s_c1, "op-c1", "writer-c1", RecordId::from_u32(3), "r", vec![1], "claim r in B"),
        (&s_c2, "op-c2", "writer-c2", RecordId::from_u32(4), "s", vec![0, 1], "claim s in A,B"),
    ];
    for (st, op_id, writer, rid, ck, worlds, body) in &ops {
        let env = make_envelope("store-shared-proj", op_id, writer, *rid, ck, worlds.clone(), body);
        let resp = write_contribution_to_lane(
            st,
            &ComposeWriteRequest {
                envelope: env,
                context_schema: Some(schema.clone()),
                publish_remote: true,
                max_same_lane_retries: 2,
            },
        )
        .unwrap();
        assert_eq!(
            resp.receipt.stage,
            memoria_core::composition::OperationStage::RemoteWriterPublished
        );
    }

    // Clone 1 rolls up all 4 writers & publishes accepted ref; Clone 2 races with stale expected old OID -> ContentionCasRejected!
    let roll1 = rollup_writers_to_accepted(
        &s_c1,
        &ComposeRollupRequest {
            context_schema: schema.clone(),
            writer_ids: Vec::new(),
            fetch_remote: true,
            publish_remote: true,
            max_cas_retries: 3,
        },
    )
    .unwrap();
    assert!(roll1.remote_published);
    assert_eq!(roll1.admitted_op_ids.len(), 4);

    // Deliberately attempt stale remote accepted push from wt1 pushing a competing commit OID
    // while expecting an empty accepted ref -> must fail closed with ContentionCasRejected!
    let competing_oid = resolve_ref_opt(&main_wt, &s_wt1.writer_ref("writer-wt1").unwrap())
        .unwrap()
        .unwrap();
    let stale_push = s_wt1
        .publish_owned_refs_cas(&[RefCasOp::Update {
            ref_name: s_wt1.accepted_ref(),
            new_oid: competing_oid,
            expected_old_oid: None,
        }])
        .unwrap();
    assert!(
        matches!(stale_push, EmbeddedPublishOutcome::ContentionCasRejected { .. }),
        "expected ContentionCasRejected, got {stale_push:?}"
    );

    // Verify ZERO disturbance to product state across ALL 4 checkouts/worktrees/clones!
    assert_eq!(snap_main_before, snapshot_product_repo(&main_wt).unwrap());
    assert_eq!(snap_wt2_before, snapshot_product_repo(&wt2).unwrap());
    assert_eq!(snap_c1_before, snapshot_product_repo(&clone1).unwrap());
    assert_eq!(snap_c2_before, snapshot_product_repo(&clone2).unwrap());

    // Confirm remote `origin.git` has ZERO staging refs and ZERO product branch changes!
    let remote_refs = String::from_utf8_lossy(
        &git_in_dir(&origin, &["for-each-ref", "--format=%(refname)"], &[]).unwrap(),
    )
    .into_owned();
    assert!(!remote_refs.contains("/staging/"));
    assert!(!remote_refs.contains("/remotes/"));
    assert!(remote_refs.contains("refs/memoria/embedded/shared-proj/accepted"));

    // Run identical workload against an isolated bare sidecar (`StoragePlacementMode::StandaloneIsolated`)
    // and assert 100% identical canonical logical digest!
    run_git(&sidecar_origin, &["init", "--bare", "-b", "main"]);
    run_git(&sidecar, &["init", "--bare", "-b", "main"]);
    run_git(&sidecar, &["config", "user.name", "Sidecar"]);
    run_git(&sidecar, &["config", "user.email", "sidecar@example.invalid"]);
    run_git(
        &sidecar,
        &["remote", "add", "origin", sidecar_origin.to_str().unwrap()],
    );
    let s_sidecar = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: sidecar.clone(),
        ref_prefix: "refs/memoria/standalone/personal".into(),
        store_id: "store-shared-proj".into(),
        placement: StoragePlacementMode::StandaloneIsolated,
        transport: Some(ScopedRemoteTransport {
            remote_name: "origin".into(),
            expected_remote_url: Some(sidecar_origin.to_str().unwrap().to_owned()),
            allow_fetch: true,
            allow_push: true,
            require_atomic_push: true,
            filter_blobless: false,
            sync_interval_secs: 0,
        }),
        host_state_dir: Some(state_dir),
    })
    .unwrap();
    for (_, op_id, writer, rid, ck, worlds, body) in &ops {
        let env = make_envelope("store-shared-proj", op_id, writer, *rid, ck, worlds.clone(), body);
        write_contribution_to_lane(
            &s_sidecar,
            &ComposeWriteRequest {
                envelope: env,
                context_schema: Some(schema.clone()),
                publish_remote: true,
                max_same_lane_retries: 2,
            },
        )
        .unwrap();
    }
    let roll_sidecar = rollup_writers_to_accepted(
        &s_sidecar,
        &ComposeRollupRequest {
            context_schema: schema,
            writer_ids: Vec::new(),
            fetch_remote: true,
            publish_remote: true,
            max_cas_retries: 3,
        },
    )
    .unwrap();
    assert!(roll_sidecar.remote_published);
    assert_eq!(
        roll1.canonical_logical_digest, roll_sidecar.canonical_logical_digest,
        "embedded project Git store and isolated bare sidecar must produce identical logical frontier digest"
    );

    // Namespace confinement & store-identity mismatch negative controls!
    assert!(EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: main_wt.clone(),
        ref_prefix: "refs/heads/memoria".into(),
        store_id: "bad".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: None,
    })
    .is_err());
    assert!(EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: main_wt.clone(),
        ref_prefix: "refs/memoria/standalone/conflict".into(),
        store_id: "bad".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: None,
    })
    .is_err());
    assert!(EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: main_wt.clone(),
        ref_prefix: "refs/memoria/embedded/shared-proj".into(),
        store_id: "WRONG-STORE-ID".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: None,
    })
    .is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_359_batched_blob_reads_parity_fail_closed_and_invariance() {
    use memoria_core::composition::replication::load_envelopes_from_commit;
    use std::collections::BTreeMap;

    let root = temp_dir("batch-359");
    let proj = root.join("project");
    fs::create_dir_all(&proj).unwrap();

    run_git(&proj, &["init", "-b", "main"]);
    run_git(&proj, &["config", "user.name", "Batch Verifier"]);
    run_git(&proj, &["config", "user.email", "batch@example.invalid"]);
    fs::write(proj.join("README.md"), "product readme\n").unwrap();
    run_git(&proj, &["add", "."]);
    run_git(&proj, &["commit", "-m", "initial product commit"]);
    // Leave dirty working tree sentinel to confirm zero disturbance on batched reads too!
    fs::write(proj.join("dirty.txt"), "untracked sentinel 359\n").unwrap();
    let before = snapshot_product_repo(&proj).unwrap();

    let store = EmbeddedGitStore::open(EmbeddedGitStoreConfig {
        repo_path: proj.clone(),
        ref_prefix: "refs/memoria/embedded/batch359".into(),
        store_id: "store-batch-359".into(),
        placement: StoragePlacementMode::EmbeddedProjectGit,
        transport: None,
        host_state_dir: None,
    })
    .unwrap();
    let schema = two_world_schema();

    // Write 12 envelopes (mixing short <=240B and long >240B multibyte overflow payloads!).
    let long_utf8 = format!(
        "Batch359 multilingual prefix {} 🚀🧪 café\u{0301} tail_token_359_verified",
        "漢字テストデータ".repeat(18)
    );
    assert!(long_utf8.len() > 240);
    for i in 0..12u32 {
        let writer = format!("w{}", i % 4);
        let body = if i % 3 == 0 {
            format!("{long_utf8} #{i}")
        } else {
            format!("short observation #{i} for batched read parity")
        };
        let env = make_envelope(
            "store-batch-359",
            &format!("op-batch-{i:02}"),
            &writer,
            RecordId::from_u32(1000 + i),
            "batch_claim",
            vec![(i % 2)],
            &body,
        );
        write_contribution_to_lane(
            &store,
            &ComposeWriteRequest {
                envelope: env,
                context_schema: Some(schema.clone()),
                publish_remote: false,
                max_same_lane_retries: 2,
            },
        )
        .unwrap();
    }

    let rollup = rollup_writers_to_accepted(
        &store,
        &ComposeRollupRequest {
            context_schema: schema.clone(),
            writer_ids: Vec::new(),
            fetch_remote: false,
            publish_remote: false,
            max_cas_retries: 3,
        },
    )
    .unwrap();
    assert_eq!(rollup.admitted_op_ids.len(), 12);
    let commit = &rollup.accepted_commit_oid;

    // 1. Exact byte-for-byte parity between `read_blobs_at_commit_batch` and per-blob `read_blob_at`,
    //    including duplicate paths, missing paths omitted, and empty slice handling!
    let all_paths = store.list_tree_paths(commit, Some("note-data")).unwrap();
    assert!(all_paths.len() >= 24, "expected envelopes + datagrams + overflow blobs");
    let mut query_paths = all_paths.clone();
    query_paths.push(all_paths[0].clone()); // duplicate
    query_paths.push("note-data/does-not-exist.bin".to_owned()); // missing

    let batched = store.read_blobs_at_commit_batch(commit, &query_paths).unwrap();
    assert!(!batched.contains_key("note-data/does-not-exist.bin"));
    let mut single_expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in &all_paths {
        let bytes = store.read_blob_at(commit, p).unwrap().unwrap();
        single_expected.insert(p.clone(), bytes);
    }
    assert_eq!(
        batched, single_expected,
        "batched GitBatchReader output must be byte-identical to single read_blob_at"
    );
    assert!(store.read_blobs_at_commit_batch(commit, &[]).unwrap().is_empty());

    // 2. Fail-closed path & OID validation on `read_blobs_at_commit_batch`!
    for bad_path in ["", "../escape", "/abs/path", "note-data/bad\npath", "a/./b"] {
        let err = store
            .read_blobs_at_commit_batch(commit, &[bad_path.to_owned()])
            .unwrap_err();
        assert!(err.contains("UNSAFE_TREE_PATH"), "bad_path={bad_path:?} got {err}");
    }
    assert!(store.read_blobs_at_commit_batch("not-a-valid-oid", &[]).is_err());

    // 3. `load_envelopes_from_commit` via batched reader decodes all 12 envelopes identically and
    //    fails closed on missing or corrupted datagram / overflow objects!
    let envs = load_envelopes_from_commit(&store, commit).unwrap();
    assert_eq!(envs.len(), 12);

    // Stage a commit with an envelope whose datagram blob is corrupted -> must fail closed!
    let mut bad_dg_files: Vec<(String, Vec<u8>)> = single_expected
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let dg_entry = bad_dg_files
        .iter_mut()
        .find(|(k, _)| k.starts_with("note-data/datagrams/"))
        .unwrap();
    dg_entry.1[0] ^= 0xFF;
    let corrupt_dg_commit = store
        .stage_exact_tree_with_parents(Some(commit), &[], &bad_dg_files, "corrupt dg test")
        .unwrap();
    let dg_err = load_envelopes_from_commit(&store, &corrupt_dg_commit).unwrap_err();
    assert!(dg_err.contains("CORRUPT_DATAGRAM_OBJECT"), "got {dg_err}");

    // Stage a commit missing an overflow blob -> must fail closed!
    let missing_ov_files: Vec<(String, Vec<u8>)> = single_expected
        .iter()
        .filter(|(k, _)| !k.starts_with("note-data/overflow/"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let missing_ov_commit = store
        .stage_exact_tree_with_parents(Some(commit), &[], &missing_ov_files, "missing ov test")
        .unwrap();
    let ov_err = load_envelopes_from_commit(&store, &missing_ov_commit).unwrap_err();
    assert!(ov_err.contains("MISSING_OVERFLOW_OBJECT"), "got {ov_err}");

    // 4. Zero disturbance to product checkout!
    assert_eq!(before, snapshot_product_repo(&proj).unwrap());
    let _ = fs::remove_dir_all(&root);
}
