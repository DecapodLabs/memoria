//! Integration tests for `memoria` CLI & MCP `.decapod/config.toml` `[repo].backend`
//! cloud fail-closed routing and S3-style `object` / `ledger` / `archive` subcommands.

use memoria::{
    ops::{
        get_via_backend, provenance_via_backend, query_via_backend, recall_via_backend,
        remember_via_backend, revise_via_backend, status_via_backend, RecallRequest,
        RememberRequest, ReviseRequest,
    },
    storage_backend::{CloudObjectStoreBackend, InMemoryBackend},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "memoria-cli-routing-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Memoria Test"]);
        git(&["config", "user.email", "memoria@test.local"]);
        fs::write(dir.join("README.md"), "test store\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-m", "initial"]);
        Self(dir)
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_memoria(
    dir: &Path,
    args: &[&str],
    stdin_body: Option<&str>,
    envs: &[(&str, Option<&str>)],
) -> (bool, Value) {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Clear ambient cloud auth env vars so tests are hermetic!
        .env_remove("DECAPOD_CLOUD_ACCESS_TOKEN")
        .env_remove("DECAPOD_CONTAINER_SIGNER_SOCKET")
        .env_remove("DECAPOD_CLOUD_ORIGIN")
        .env_remove("DECAPOD_CLOUD_REPOSITORY")
        .env("XDG_DATA_HOME", dir.join(".hermetic-xdg"));
    for (k, v) in envs {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let mut child = cmd.spawn().expect("spawn memoria");
    if let Some(body) = stdin_body {
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(body.as_bytes()) {
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe,
                    "unexpected stdin write error: {err}"
                );
            }
        }
    }
    let out = child.wait_with_output().unwrap();
    let stream = if out.status.success() {
        &out.stdout
    } else {
        &out.stderr
    };
    let parsed: Value = serde_json::from_slice(stream).unwrap_or_else(|_| {
        json!({
            "raw_stdout": String::from_utf8_lossy(&out.stdout),
            "raw_stderr": String::from_utf8_lossy(&out.stderr),
        })
    });
    (out.status.success(), parsed)
}

#[test]
fn cli_object_ledger_archive_work_on_local_stores() {
    let repo = TempRepo::new("local-s3-cli");

    // 1. object put / get / head / list
    let (ok, put_res) = run_memoria(
        &repo.0,
        &["object", "put"],
        Some(r#"{"object_key":"notes/hello.txt","text":"hello world","if_none_match":true}"#),
        &[],
    );
    assert!(ok, "object put failed: {put_res}");
    assert_eq!(put_res["backend"], "git_fs");
    assert_eq!(put_res["objects_written"], 1);

    let (ok_dup, dup_err) = run_memoria(
        &repo.0,
        &["object", "put"],
        Some(r#"{"object_key":"notes/hello.txt","text":"overwrite","if_none_match":true}"#),
        &[],
    );
    assert!(!ok_dup);
    assert!(dup_err["error"]
        .as_str()
        .unwrap()
        .contains("MEMORIA_OBJECT_EXISTS"));

    let (ok, get_res) = run_memoria(&repo.0, &["object", "get", "notes/hello.txt"], None, &[]);
    assert!(ok, "object get failed: {get_res}");
    assert_eq!(get_res["found"], true);
    assert_eq!(get_res["text"], "hello world");

    let (ok, head_res) = run_memoria(&repo.0, &["object", "head", "notes/hello.txt"], None, &[]);
    assert!(ok, "object head failed: {head_res}");
    assert_eq!(head_res["object_heads"][0]["byte_len"], 11);

    let (ok, list_res) = run_memoria(
        &repo.0,
        &["object", "list", "--prefix", "notes/", "--limit", "10"],
        None,
        &[],
    );
    assert!(ok, "object list failed: {list_res}");
    assert_eq!(list_res["object_heads"].as_array().unwrap().len(), 1);
    assert!(list_res["objects"].as_array().unwrap().is_empty());

    // 2. ledger append / stream
    let (ok, l1) = run_memoria(
        &repo.0,
        &["ledger", "append"],
        Some(
            r#"{"ledger_name":"cli/audit","entry_kind":"test.event","payload_json":{"k":"v"},"idempotency_key":"k1"}"#,
        ),
        &[],
    );
    assert!(ok, "ledger append failed: {l1}");
    assert_eq!(l1["entry"]["seq"], 1);

    let (ok_conflict, l_err) = run_memoria(
        &repo.0,
        &["ledger", "append"],
        Some(
            r#"{"ledger_name":"cli/audit","entry_kind":"test.event","payload_json":{"k":"DIFFERENT"},"idempotency_key":"k1"}"#,
        ),
        &[],
    );
    assert!(!ok_conflict);
    assert!(l_err["error"]
        .as_str()
        .unwrap()
        .contains("ledger_idempotency_conflict"));

    let (ok, stream_res) = run_memoria(
        &repo.0,
        &["ledger", "stream", "cli/audit", "--after-seq", "0", "--limit", "10"],
        None,
        &[],
    );
    assert!(ok, "ledger stream failed: {stream_res}");
    assert_eq!(
        stream_res["ledger_page"]["entries"].as_array().unwrap().len(),
        1
    );

    // 3. archive seal / list / get --include-data
    let (ok, seal_res) = run_memoria(
        &repo.0,
        &["archive", "seal"],
        Some(r#"{"archive_id":"cli-snap-1","format":"snapshot_v1","text":"{\"ok\":true}","record_count":1}"#),
        &[],
    );
    assert!(ok, "archive seal failed: {seal_res}");
    assert_eq!(seal_res["archive"]["archive_id"], "cli-snap-1");

    let (ok, alist) = run_memoria(&repo.0, &["archive", "list", "--prefix", "cli-"], None, &[]);
    assert!(ok, "archive list failed: {alist}");
    assert_eq!(alist["archives"].as_array().unwrap().len(), 1);

    let (ok, aget) = run_memoria(
        &repo.0,
        &["archive", "get", "cli-snap-1", "--include-data"],
        None,
        &[],
    );
    assert!(ok, "archive get failed: {aget}");
    assert_eq!(aget["text"], r#"{"ok":true}"#);
}

#[test]
fn cloud_and_darkmatter_config_fail_closed_with_zero_local_fallback() {
    for backend_val in ["cloud", "darkmatter"] {
        let repo = TempRepo::new(&format!("cloud-failclosed-{backend_val}"));
        fs::create_dir_all(repo.0.join(".decapod")).unwrap();
        fs::write(
            repo.0.join(".decapod/config.toml"),
            format!("[repo]\nbackend = \"{backend_val}\"\n"),
        )
        .unwrap();

        // Without credentials -> CLOUD_AUTH_REQUIRED across ALL routed CLI commands!
        let commands: Vec<(&[&str], Option<&str>)> = vec![
            (&["status", "HEAD"], None),
            (&["recall", "harbor"], None),
            (&["provenance", "1"], None),
            (&["get", "HEAD", "1"], None),
            (
                &["query"],
                Some(r#"{"version":2,"revision":"HEAD","text":"x","hops":0,"filter":{"all":[]}}"#),
            ),
            (
                &["remember"],
                Some(r#"{"text":"should never hit local git"}"#),
            ),
            (
                &["revise"],
                Some(r#"{"target_id":1,"new_text":"should never hit local git"}"#),
            ),
            (&["object", "get", "a/b.txt"], None),
            (&["ledger", "stream", "audit/main"], None),
            (&["archive", "list"], None),
        ];

        for (args, body) in &commands {
            let (ok, err) = run_memoria(&repo.0, args, *body, &[]);
            assert!(!ok, "[{backend_val}] {args:?} MUST fail closed, got ok: {err}");
            let msg = err["error"].as_str().unwrap_or("");
            assert!(
                msg.contains("CLOUD_AUTH_REQUIRED"),
                "[{backend_val}] {args:?} expected CLOUD_AUTH_REQUIRED, got: {err}"
            );
        }

        // With signer socket / token configured but no bound transport -> CLOUD_TRANSPORT_UNAVAILABLE!
        let (ok, err) = run_memoria(
            &repo.0,
            &["status", "HEAD"],
            None,
            &[("DECAPOD_CONTAINER_SIGNER_SOCKET", Some("/tmp/fake.sock"))],
        );
        assert!(!ok);
        assert!(
            err["error"]
                .as_str()
                .unwrap_or("")
                .contains("CLOUD_TRANSPORT_UNAVAILABLE"),
            "[{backend_val}] expected CLOUD_TRANSPORT_UNAVAILABLE, got: {err}"
        );

        // MCP serve tools/call also fails closed with typed `cloud_auth_required` error!
        let mcp_req = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memoria_status","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":{}}"#,
            "\n"
        );
        let (ok, _) = run_memoria(&repo.0, &["mcp", "serve"], Some(mcp_req), &[]);
        assert!(ok, "mcp serve stdio exits 0 on clean shutdown");
        let bin = env!("CARGO_BIN_EXE_memoria");
        let mut child = Command::new(bin)
            .current_dir(&repo.0)
            .args(["mcp", "serve"])
            .env_remove("DECAPOD_CLOUD_ACCESS_TOKEN")
            .env_remove("DECAPOD_CONTAINER_SIGNER_SOCKET")
            .env("XDG_DATA_HOME", repo.0.join(".hermetic-xdg"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(mcp_req.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let first_line = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap()
            .to_owned();
        let mcp_resp: Value = serde_json::from_str(&first_line).unwrap();
        assert_eq!(mcp_resp["result"]["isError"], true);
        assert_eq!(
            mcp_resp["result"]["structuredContent"]["error_code"],
            "cloud_auth_required"
        );
    }

    // Verify local & state config leave existing Git behavior 100% intact!
    for local_val in ["local", "state"] {
        let repo = TempRepo::new(&format!("local-ok-{local_val}"));
        fs::create_dir_all(repo.0.join(".decapod")).unwrap();
        fs::write(
            repo.0.join(".decapod/config.toml"),
            format!("[repo]\nbackend = \"{local_val}\"\n"),
        )
        .unwrap();
        let (ok, st) = run_memoria(&repo.0, &["status", "HEAD"], None, &[]);
        assert!(ok, "[{local_val}] local status must succeed: {st}");
        assert_eq!(st["nodes"], 0);
    }
}

#[test]
fn ops_via_cloud_object_store_backend_end_to_end() {
    let cloud = CloudObjectStoreBackend::new(InMemoryBackend::new());

    let cap = remember_via_backend(
        &cloud,
        &RememberRequest {
            text: "Harbor architecture decision recorded via CloudObjectStoreBackend".into(),
            title: Some("Harbor".into()),
            source: Some("agent:test".into()),
            url: None,
            labels: vec!["arch".into()],
            time: Some(1_760_000_000),
            classification: None,
            importance: Some(3),
            confidence: Some(3),
            durability: Some(3),
            sensitivity: Some(1),
            sync: None,
            branch: Some("writer-cloud".into()),
            supersedes: None,
            supersedes_reason: None,
            asserted_by: None,
            source_revision: None,
            links: Vec::new(),
            preview: false,
            approval: None,
            expected: None,
            no_pr: true,
            destination: None,
            expected_store_id: None,
            audience: None,
            store_kind: None,
        },
    )
    .unwrap();
    let rec_id = cap["record_id"].as_str().unwrap().to_owned();
    assert_eq!(cap["backend"], "cloud_object_store");

    let st = status_via_backend(&cloud).unwrap();
    assert_eq!(st["nodes"], 1);
    assert_eq!(st["requires_git_gates"], false);

    let recalled = recall_via_backend(
        &cloud,
        &RecallRequest {
            query: "harbor".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        },
    )
    .unwrap();
    assert_eq!(recalled["matches"].as_array().unwrap().len(), 1);
    assert_eq!(recalled["matches"][0]["record_id"], rec_id);

    let got = get_via_backend(&cloud, &rec_id).unwrap();
    assert_eq!(got["found"], true);

    let prov = provenance_via_backend(&cloud, &rec_id).unwrap();
    assert_eq!(prov["provenance"], "agent:test");

    let rev = revise_via_backend(
        &cloud,
        &ReviseRequest {
            expected: None,
            target_id: None,
            query: Some(rec_id.clone()),
            new_text: "Harbor updated decision via cloud revise".into(),
            reason: Some("updated".into()),
            source: None,
            labels: Vec::new(),
            classification: None,
            sync: None,
            no_pr: true,
            revision: None,
            destination: None,
            expected_store_id: None,
            audience: None,
            store_kind: None,
        },
    )
    .unwrap();
    assert_eq!(rev["supersedes_record_id"], rec_id);

    let queried = query_via_backend(&cloud, Some("updated"), None, Some(10)).unwrap();
    assert_eq!(queried["nodes"].as_array().unwrap().len(), 1);
}

#[test]
fn cli_cloud_git_push_fetch_sync_clone_verify_and_fail_closed_cloud_routing() {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "memoria-cli-cloud-git-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let repo_dir = base.join("src-repo");
    let clone_dir = base.join("hydrated-clone");
    fs::create_dir_all(&repo_dir).unwrap();

    // 1. Discover advertises cloud-git and git-remote-helper.
    let (ok_disc, disc_json) = run_memoria(&repo_dir, &["discover"], None, &[]);
    assert!(ok_disc, "discover failed: {disc_json}");
    let cmds: Vec<&str> = disc_json["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(cmds.contains(&"cloud-git <refs|push|fetch|sync|clone|verify>"));
    assert!(cmds.contains(&"git-remote-helper [REMOTE] [URL]"));

    // 2. Initialize a real local Memoria Git repository and capture a note.
    let (ok_init, init_json) = run_memoria(
        &repo_dir,
        &["init", repo_dir.to_str().unwrap(), "--local-only"],
        None,
        &[],
    );
    assert!(ok_init, "memoria init failed: {init_json}");

    // Ensure git author identity exists inside this isolated test repo.
    for args in [
        ["config", "user.name", "Memoria Test"],
        ["config", "user.email", "memoria-test@example.invalid"],
    ] {
        let st = Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success());
    }

    let remember_req = json!({
        "text": "Cloud Git object store preserves exact commit and tree structure.",
        "source": "agent",
        "labels": ["arch:cloud-git"],
        "classification": {
            "schema_version": 2,
            "fields": {
                "importance": "essential", "priority": "p1",
                "relation_weight": "foundational", "relation_depth": "self_only",
                "source_value": "significant", "confidence": "verified",
                "durability": "enduring", "sensitivity": "internal",
                "node_kind": "decision", "source_kind": "system",
                "knowledge_kind": "conceptual", "temporal_kind": "current",
                "derivation_kind": "original", "maintenance_state": "unknown"
            }
        }
    });
    let (ok_rem, rem_json) = run_memoria(
        &repo_dir,
        &["remember"],
        Some(&remember_req.to_string()),
        &[],
    );
    assert!(ok_rem, "remember failed: {rem_json}");

    // 3. Push exact Git structure via `memoria cloud-git push` onto the local GitFsBackend.
    let (ok_push, push_json) = run_memoria(&repo_dir, &["cloud-git", "push"], None, &[]);
    assert!(ok_push, "cloud-git push failed: {push_json}");
    assert_eq!(push_json["schema_version"], "memoria.git-object-store.v1");
    assert!(push_json["objects_uploaded"].as_u64().unwrap() >= 3);
    assert_eq!(push_json["refs"][0]["status"], "created");

    // 4. List remote Git refs & independently verify remote Git graph integrity.
    let (ok_refs, refs_json) = run_memoria(&repo_dir, &["cloud-git", "refs"], None, &[]);
    assert!(ok_refs, "cloud-git refs failed: {refs_json}");
    assert_eq!(refs_json["refs"].as_array().unwrap().len(), 1);

    let (ok_ver, ver_json) = run_memoria(&repo_dir, &["cloud-git", "verify"], None, &[]);
    assert!(ok_ver, "cloud-git verify failed: {ver_json}");
    assert_eq!(ver_json["status"], "verified");
    assert!(ver_json["commits_verified"].as_u64().unwrap() >= 1);
    assert!(ver_json["trees_verified"].as_u64().unwrap() >= 1);
    assert!(ver_json["blobs_verified"].as_u64().unwrap() >= 1);

    // 5. Hydrate a brand-new local Git repository via `memoria cloud-git clone`!
    let (ok_clone, clone_json) = run_memoria(
        &repo_dir,
        &["cloud-git", "clone", clone_dir.to_str().unwrap()],
        None,
        &[],
    );
    assert!(ok_clone, "cloud-git clone failed: {clone_json}");
    assert_eq!(clone_json["fsck_verified"], true);
    let src_head = String::from_utf8(
        Command::new("git")
            .current_dir(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let clone_head = String::from_utf8(
        Command::new("git")
            .current_dir(&clone_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(src_head, clone_head, "hydrated clone HEAD SHA must match source byte-for-byte");

    // 6. Recall inside the freshly hydrated clone reads the exact note from Git!
    let (ok_rec, rec_json) = run_memoria(&clone_dir, &["recall", "structure"], None, &[]);
    assert!(ok_rec, "recall in clone failed: {rec_json}");
    let rec_str = rec_json.to_string();
    assert!(
        rec_str.contains("Cloud Git object store preserves exact commit"),
        "expected note in cloned repo recall: {rec_str}"
    );

    // 7. Fail-closed routing when `[repo].backend = "darkmatter"` lacks auth (zero silent local fallback).
    let cloud_only = base.join("cloud-fail-closed");
    fs::create_dir_all(cloud_only.join(".decapod")).unwrap();
    fs::write(
        cloud_only.join(".decapod/config.toml"),
        "[repo]\nbackend = \"darkmatter\"\n",
    )
    .unwrap();
    let (ok_fail, fail_json) = run_memoria(&cloud_only, &["cloud-git", "refs"], None, &[]);
    assert!(!ok_fail, "darkmatter cloud-git refs without auth must fail closed");
    let err_fail = fail_json.to_string();
    assert!(
        err_fail.contains("CLOUD_AUTH_REQUIRED")
            || err_fail.contains("CLOUD_BACKEND_FEATURE_REQUIRED")
            || err_fail.contains("CLOUD_TRANSPORT_UNAVAILABLE"),
        "unexpected fail-closed error: {err_fail}"
    );
    let _ = fs::remove_dir_all(&base);
}

fn checkout_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

// Publish two commits to a private GitFS backend, then return to the older tip.
fn behind_checkout() -> (TempRepo, String, String) {
    let repo = TempRepo::new("behind");
    let dir = &repo.0;
    let git = |args: &[&str]| checkout_git(dir, args);
    let base = git(&["rev-parse", "HEAD"]);
    git(&["branch", "base"]);
    fs::write(dir.join("README.md"), "published\n").unwrap();
    fs::write(dir.join("incoming"), "new\n").unwrap();
    git(&["add", "README.md", "incoming"]);
    git(&["commit", "-m", "published"]);
    let tip = git(&["rev-parse", "HEAD"]);
    let (ok, result) = run_memoria(dir, &["cloud-git", "push"], None, &[]);
    assert!(ok, "{result}");
    git(&["branch", "-m", "published"]);
    git(&["switch", "base"]);
    git(&["branch", "-m", "main"]);
    (repo, base, tip)
}

#[test]
fn checkout_preserves_local_edits_and_untracked_collisions() {
    let (repo, base, _) = behind_checkout();
    let dir = &repo.0;
    let git = |args: &[&str]| checkout_git(dir, args);
    fs::write(dir.join("README.md"), "staged").unwrap();
    git(&["add", "README.md"]);
    fs::write(dir.join("README.md"), "unstaged").unwrap();
    fs::write(dir.join("incoming"), "private").unwrap();
    let sync = ["cloud-git", "sync", "--no-push"];
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert!(result.to_string().contains("local changes"), "{result}");
    assert_eq!(git(&["rev-parse", "HEAD"]), base);
    assert_eq!(git(&["show", ":README.md"]), "staged");
    assert_eq!(
        fs::read_to_string(dir.join("README.md")).unwrap(),
        "unstaged"
    );
    // Even files ignored by status must survive a path collision.
    git(&[
        "restore",
        "--source=HEAD",
        "--staged",
        "--worktree",
        "README.md",
    ]);
    fs::write(dir.join(".git/info/exclude"), "/incoming\n").unwrap();
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert_eq!(git(&["rev-parse", "HEAD"]), base);
    assert_eq!(fs::read_to_string(dir.join("incoming")).unwrap(), "private");
}

#[test]
fn checkout_locked_index_does_not_advance_and_can_retry() {
    let (repo, base, tip) = behind_checkout();
    let dir = &repo.0;
    let git = |args: &[&str]| checkout_git(dir, args);
    let lock = dir.join(".git/index.lock");
    fs::write(&lock, "writer").unwrap();
    let sync = ["cloud-git", "sync", "--no-push"];
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert!(result.to_string().contains("index.lock"), "{result}");
    assert_eq!(git(&["rev-parse", "HEAD"]), base);
    assert_eq!(git(&["show", ":README.md"]), "test store");
    assert_eq!(
        fs::read_to_string(dir.join("README.md")).unwrap(),
        "test store\n"
    );
    assert_eq!(fs::read_to_string(&lock).unwrap(), "writer");
    fs::remove_file(lock).unwrap();
    let ref_lock = dir.join(".git/refs/heads/main.lock");
    fs::write(&ref_lock, "writer").unwrap();
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert_eq!(
        result["error"],
        "cloud-git sync: could not lock expected HEAD"
    );
    assert_eq!(git(&["rev-parse", "HEAD"]), base);
    assert_eq!(fs::read_to_string(&ref_lock).unwrap(), "writer");
    fs::remove_file(ref_lock).unwrap();
    assert_eq!(git(&["status", "--porcelain", "-uno"]), "");
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(ok, "{result}");
    assert_eq!(result["sync_state"], "fast_forwarded_local");
    assert_eq!(git(&["rev-parse", "HEAD"]), tip);
    assert_eq!(git(&["status", "--porcelain", "-uno"]), "");
    assert_eq!(fs::read_to_string(dir.join("incoming")).unwrap(), "new\n");
}

#[test]
fn checkout_refuses_another_worktrees_branch() {
    let (repo, base, _) = behind_checkout();
    let dir = &repo.0;
    checkout_git(dir, &["switch", "published"]);
    checkout_git(dir, &["worktree", "add", "other", "main"]);
    let (ok, result) = run_memoria(
        dir,
        &["cloud-git", "sync", "--branch", "main", "--no-push"],
        None,
        &[],
    );
    assert!(!ok, "{result}");
    assert!(result.to_string().contains("another worktree"), "{result}");
    assert_eq!(
        checkout_git(&dir.join("other"), &["rev-parse", "HEAD"]),
        base
    );
}

#[test]
fn checkout_unborn_branch_preserves_collisions_before_hydration() {
    let (repo, _, tip) = behind_checkout();
    let dir = &repo.0;
    checkout_git(dir, &["branch", "-m", "retained"]);
    checkout_git(dir, &["switch", "--orphan", "main"]);
    fs::write(dir.join("incoming"), "private").unwrap();
    let sync = ["cloud-git", "sync", "--no-push"];
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert_eq!(fs::read_to_string(dir.join("incoming")).unwrap(), "private");
    fs::rename(dir.join("incoming"), dir.join("retained")).unwrap();
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(ok, "{result}");
    assert_eq!(result["sync_state"], "hydrated_local");
    assert_eq!(checkout_git(dir, &["rev-parse", "HEAD"]), tip);
    assert_eq!(fs::read_to_string(dir.join("retained")).unwrap(), "private");
}

#[cfg(unix)]
#[test]
fn interrupted_checkout_preserves_intervening_edits_and_retries_without_reset() {
    use std::os::unix::fs::PermissionsExt;
    let (repo, base, tip) = behind_checkout();
    let dir = &repo.0;
    let shim = dir.join("lose-checkout-ack");
    fs::write(
        &shim,
        r#"#!/bin/sh
if [ "$2" = "read-tree" ]; then
  git "$@" || exit 1
  exit 42
fi
exec git "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let sync = ["cloud-git", "sync", "--no-push"];
    let (ok, result) = run_memoria(dir, &sync, None, &[("MEMORIA_GIT_BIN", shim.to_str())]);
    assert!(!ok, "{result}");
    assert_eq!(checkout_git(dir, &["rev-parse", "HEAD"]), base);
    assert_eq!(checkout_git(dir, &["show", ":README.md"]), "published");
    let intent = dir.join(".git/memoria-cloud-checkout");
    assert!(intent.exists());
    fs::write(dir.join("README.md"), "intervening edit").unwrap();
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert_eq!(
        fs::read_to_string(dir.join("README.md")).unwrap(),
        "intervening edit"
    );
    assert_eq!(checkout_git(dir, &["rev-parse", "HEAD"]), base);
    fs::write(dir.join("README.md"), "published\n").unwrap();
    checkout_git(dir, &["update-index", "--refresh"]);
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(ok, "{result}");
    assert_eq!(checkout_git(dir, &["rev-parse", "HEAD"]), tip);
    assert_eq!(checkout_git(dir, &["status", "--porcelain", "-uno"]), "");
    assert!(!intent.exists());
}

#[cfg(unix)]
#[test]
fn lost_commit_ack_requires_matching_clean_checkout_before_success() {
    use std::os::unix::fs::PermissionsExt;
    let (repo, _, tip) = behind_checkout();
    let dir = &repo.0;
    let shim = dir.join("lose-commit-ack");
    fs::write(
        &shim,
        r#"#!/bin/sh
if [ "$2" = update-ref ] && [ "$3" = --stdin ]; then
  git "$@" || exit 1
  [ ! -f .git/memoria-cloud-checkout ] || exit 42
  exit 0
fi
exec git "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let sync = ["cloud-git", "sync", "--no-push"];
    let (ok, result) = run_memoria(dir, &sync, None, &[("MEMORIA_GIT_BIN", shim.to_str())]);
    assert!(!ok, "{result}");
    assert_eq!(checkout_git(dir, &["rev-parse", "HEAD"]), tip);
    let intent = dir.join(".git/memoria-cloud-checkout");
    assert!(intent.exists());
    fs::write(dir.join("README.md"), "editing after commit").unwrap();
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(!ok, "{result}");
    assert!(intent.exists());
    fs::write(dir.join("README.md"), "published\n").unwrap();
    checkout_git(dir, &["update-index", "--refresh"]);
    let (ok, result) = run_memoria(dir, &sync, None, &[]);
    assert!(ok, "{result}");
    assert_eq!(result["sync_state"], "up_to_date");
    assert!(!intent.exists());
}

#[test]
fn issue_311_backend_revise_preserves_utf8_overflow_indexes_tail_clears_stale_and_supersedes_atomically() {
    use memoria::storage_backend::{GitFsBackend, MemoriaStorageBackend, MAX_NATIVE_OBJECT_BYTES};

    let make_rev = |target_hex: &str, new_text: String| ReviseRequest {
        expected: None,
        target_id: None,
        query: Some(target_hex.to_owned()),
        new_text,
        reason: Some("issue 311 complete utf8 replacement".into()),
        source: Some("agent:311".into()),
        labels: Vec::new(),
        classification: None,
        sync: None,
        no_pr: true,
        revision: None,
        destination: None,
        expected_store_id: None,
        audience: None,
        store_kind: None,
    };

    let run_matrix = |backend: &dyn MemoriaStorageBackend, reopen: Option<&Path>| {
        let fresh = |b: &dyn MemoriaStorageBackend| -> Box<dyn MemoriaStorageBackend> {
            match reopen {
                Some(dir) => Box::new(GitFsBackend::open(dir, dir.join(".git/memoria/scale")).unwrap()),
                None => {
                    // Use the live backend directly for InMemoryBackend; GitFsBackend reopens cold!
                    let _ = b;
                    unreachable!()
                }
            }
        };
        let get_fresh = |id_hex: &str| -> Value {
            if reopen.is_some() {
                get_via_backend(fresh(backend).as_ref(), id_hex).unwrap()
            } else {
                get_via_backend(backend, id_hex).unwrap()
            }
        };
        let recall_fresh = |q: &str| -> Value {
            let req = RecallRequest {
                query: q.to_owned(),
                revision: None,
                limit: Some(10),
                filter: None,
            };
            if reopen.is_some() {
                recall_via_backend(fresh(backend).as_ref(), &req).unwrap()
            } else {
                recall_via_backend(backend, &req).unwrap()
            }
        };

        // 1. Capture short initial observation.
        let cap = remember_via_backend(
            backend,
            &RememberRequest {
                text: "Initial short observation SEED311".into(),
                title: None,
                source: Some("agent:311".into()),
                url: None,
                labels: vec!["issue311".into()],
                time: Some(1_760_000_001),
                classification: None,
                importance: Some(3),
                confidence: Some(3),
                durability: Some(3),
                sensitivity: Some(1),
                sync: None,
                branch: Some("writer-311".into()),
                supersedes: None,
                supersedes_reason: None,
                asserted_by: None,
                source_revision: None,
                links: Vec::new(),
                preview: false,
                approval: None,
                expected: None,
                no_pr: true,
                destination: None,
                expected_store_id: None,
                audience: None,
                store_kind: None,
            },
        )
        .unwrap();
        let id0 = cap["record_id"].as_str().unwrap().to_owned();

        // 2. Exact 239 / 240 / 241 UTF-8 byte boundaries + 4-byte emoji straddling byte 240!
        let b239 = format!("{}X", "a".repeat(238));
        assert_eq!(b239.len(), 239);
        let r239 = revise_via_backend(backend, &make_rev(&id0, b239.clone())).unwrap();
        let id239 = r239["record_id"].as_str().unwrap().to_owned();
        assert!(r239["overflow_sha256"].is_null());
        assert_eq!(r239["overflow_len"], 0);
        let g239 = get_fresh(&id239);
        assert_eq!(g239["full_text"], b239);
        assert!(g239["record"]["overflow_sha256"].is_null());

        let b240 = format!("{}Y", "b".repeat(239));
        assert_eq!(b240.len(), 240);
        let r240 = revise_via_backend(backend, &make_rev(&id239, b240.clone())).unwrap();
        let id240 = r240["record_id"].as_str().unwrap().to_owned();
        assert!(r240["overflow_sha256"].is_null());
        assert_eq!(get_fresh(&id240)["full_text"], b240);

        // 238 ASCII bytes + 4-byte emoji 🚀 straddling byte 240 + 'Z' (= 243 bytes) -> inline <= 240, full in overflow!
        let straddle = format!("{}🚀Z", "c".repeat(238));
        assert_eq!(straddle.len(), 243);
        let r_strad = revise_via_backend(backend, &make_rev(&id240, straddle.clone())).unwrap();
        let id_strad = r_strad["record_id"].as_str().unwrap().to_owned();
        assert!(r_strad["overflow_sha256"].is_string());
        assert_eq!(r_strad["overflow_len"], 243);
        let g_strad = get_fresh(&id_strad);
        assert!(g_strad["record"]["payload"].as_str().unwrap().len() <= 240);
        assert_eq!(g_strad["full_text"], straddle);

        // 3. Long -> long revision with IDENTICAL multilingual prefix (>240 bytes, CJK + combining mark
        //    + 4-byte emoji + >140 distinct filler tokens to prove no 128-term cap drops tail tokens!)
        //    and different sole action-changing tail tokens!
        let filler: String = (0..150).map(|i| format!("w{i:03}k ")).collect();
        let shared_prefix = format!(
            "注意: 漢字テスト café\u{0301} 🚀🧪 shared multilingual prefix {} -- boundary -- ",
            filler
        );
        assert!(shared_prefix.len() > 240);
        let long_old = format!("{shared_prefix} OLDTAIL311ALPHA action=keep_legacy");
        let long_new = format!("{shared_prefix} ZZNEWTAIL311OMEGA action=switch_new");

        let r_old = revise_via_backend(backend, &make_rev(&id_strad, long_old.clone())).unwrap();
        let id_old = r_old["record_id"].as_str().unwrap().to_owned();
        assert_eq!(get_fresh(&id_old)["full_text"], long_old);
        let hit_old_before = recall_fresh("OLDTAIL311ALPHA");
        assert_eq!(hit_old_before["status"], "ok");
        assert_eq!(hit_old_before["matches"].as_array().unwrap().len(), 1);
        assert_eq!(hit_old_before["matches"][0]["record_id"], id_old);
        assert_eq!(hit_old_before["matches"][0]["full_text"], long_old);

        let r_new = revise_via_backend(backend, &make_rev(&id_old, long_new.clone())).unwrap();
        let id_new = r_new["record_id"].as_str().unwrap().to_owned();
        assert_eq!(r_new["supersedes_record_id"], id_old);

        // Competing second successor targeting already-superseded `id_old` MUST fail closed!
        let competing = revise_via_backend(backend, &make_rev(&id_old, "competing fork 311".into()));
        assert!(
            competing.is_err(),
            "competing successor on already-superseded target must fail closed"
        );

        // Current search reaches new tail beyond 240B AND excludes old tail of superseded predecessor!
        let hit_new = recall_fresh("ZZNEWTAIL311OMEGA");
        assert_eq!(hit_new["status"], "ok", "tail-only search must find replacement: {hit_new}");
        assert_eq!(hit_new["matches"].as_array().unwrap().len(), 1);
        assert_eq!(hit_new["matches"][0]["record_id"], id_new);
        assert_eq!(hit_new["matches"][0]["full_text"], long_new);

        let hit_old_after = recall_fresh("OLDTAIL311ALPHA");
        assert_eq!(
            hit_old_after["status"], "abstained",
            "superseded predecessor old tail must not appear in current search: {hit_old_after}"
        );
        assert!(hit_old_after["matches"].as_array().unwrap().is_empty());

        // Historical lookup on `id_old` STILL recovers the exact original bytes intact!
        let hist_old = get_fresh(&id_old);
        assert_eq!(hist_old["found"], true);
        assert_eq!(hist_old["full_text"], long_old);

        // Oversized replacement (> MAX_NATIVE_OBJECT_BYTES) fails closed and leaves `id_new` intact!
        let huge = "x".repeat(MAX_NATIVE_OBJECT_BYTES + 64);
        assert!(revise_via_backend(backend, &make_rev(&id_new, huge)).is_err());
        assert_eq!(recall_fresh("ZZNEWTAIL311OMEGA")["matches"][0]["record_id"], id_new);

        // 4. Long -> short replacement explicitly clears stale `overflow_sha256` and `overflow_len`,
        //    removes old tail from current search, and preserves prior long version separately!
        let short_final = "Short final replacement SHORT311CLEAN".to_owned();
        let r_short = revise_via_backend(backend, &make_rev(&id_new, short_final.clone())).unwrap();
        let id_short = r_short["record_id"].as_str().unwrap().to_owned();
        assert!(r_short["overflow_sha256"].is_null());
        assert_eq!(r_short["overflow_len"], 0);

        let g_short = get_fresh(&id_short);
        assert_eq!(g_short["full_text"], short_final);
        assert!(g_short["record"]["overflow_sha256"].is_null());
        assert_eq!(g_short["record"]["overflow_len"], 0);
        assert!(g_short["overflow_b64"].is_null());

        assert_eq!(recall_fresh("ZZNEWTAIL311OMEGA")["status"], "abstained");
        let hit_short = recall_fresh("SHORT311CLEAN");
        assert_eq!(hit_short["status"], "ok");
        assert_eq!(hit_short["matches"][0]["record_id"], id_short);
        assert_eq!(hit_short["matches"][0]["full_text"], short_final);
        // Prior long version `id_new` stays preserved intact for authorized historical lookup!
        assert_eq!(get_fresh(&id_new)["full_text"], long_new);
    };

    // Exercise on InMemoryBackend (via CloudObjectStoreBackend) AND real disk-backed GitFsBackend!
    let mem_cloud = CloudObjectStoreBackend::new(InMemoryBackend::new());
    run_matrix(&mem_cloud, None);

    let gitfs_repo = TempRepo::new("issue-311-gitfs");
    let gitfs_scale = gitfs_repo.0.join(".git/memoria/scale");
    let gitfs = GitFsBackend::open(&gitfs_repo.0, &gitfs_scale).unwrap();
    run_matrix(&gitfs, Some(&gitfs_repo.0));

    // Corrupt/missing overflow blob negative control on GitFsBackend: tail-only search MUST fail
    // closed instead of silently reporting exhaustive absence from a prefix scan!
    let long_corrupt = format!("{} CORRUPTTAIL311", "d".repeat(250));
    let cap_c = remember_via_backend(
        &gitfs,
        &RememberRequest {
            text: long_corrupt,
            title: None,
            source: Some("agent:311".into()),
            url: None,
            labels: Vec::new(),
            time: Some(1_760_000_050),
            classification: None,
            importance: Some(3),
            confidence: Some(3),
            durability: Some(3),
            sensitivity: Some(1),
            sync: None,
            branch: Some("writer-corrupt".into()),
            supersedes: None,
            supersedes_reason: None,
            asserted_by: None,
            source_revision: None,
            links: Vec::new(),
            preview: false,
            approval: None,
            expected: None,
            no_pr: true,
            destination: None,
            expected_store_id: None,
            audience: None,
            store_kind: None,
        },
    )
    .unwrap();
    let ov_sha = cap_c["overflow_sha256"].as_str().unwrap();
    let ov_path = gitfs_repo
        .0
        .join(".git/memoria/scale/aux")
        .join(&ov_sha[..2])
        .join(format!("{ov_sha}.blob"));
    assert!(ov_path.is_file(), "expected overflow blob at {}", ov_path.display());
    fs::remove_file(&ov_path).unwrap();
    let fresh_gitfs = GitFsBackend::open(&gitfs_repo.0, &gitfs_scale).unwrap();
    let err = recall_via_backend(
        &fresh_gitfs,
        &RecallRequest {
            query: "CORRUPTTAIL311".into(),
            revision: None,
            limit: Some(5),
            filter: None,
        },
    )
    .unwrap_err();
    assert!(
        err.contains("MEMORIA_OVERFLOW_MISSING"),
        "missing overflow blob must fail closed instead of false absence, got: {err}"
    );
}
