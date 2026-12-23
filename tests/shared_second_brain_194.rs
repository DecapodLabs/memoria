//! End-to-end qualification suite for #194:
//! "Qualify shared second brains across independently owned stores and human principals"
//!
//! Exercises the real `memoria` binary across 3 isolated bare Git remotes and independent
//! checkouts using strictly synthetic data and local Git/SSH mechanisms:
//! - Personal store `A` (Human A, SSH key A, Client 1)
//! - Personal store `B` (Human B, SSH key B, Client 2)
//! - Shared store `S` (Human A & Human B writers with distinct SSH keys; Read-Only
//!   Participant `R` blocked from pushing via bare remote pre-receive hook + local role)
//! - Unrelated fresh Client 3 (zero prior cache, zero chat history, zero access to A or B)

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "memoria-shared-194-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_raw(
    dir: &Path,
    program: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> (bool, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let ks = k.to_string_lossy();
        if ks.starts_with("GIT_") || ks.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Synthetic Principal")
        .env("GIT_AUTHOR_EMAIL", "principal@example.invalid")
        .env("GIT_COMMITTER_NAME", "Synthetic Principal")
        .env("GIT_COMMITTER_EMAIL", "principal@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn process");
    if !stdin_bytes.is_empty() {
        child.stdin.as_mut().unwrap().write_all(stdin_bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (out.status.success(), out.stdout, out.stderr)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let (ok, stdout, stderr) = run_raw(dir, "git", args, &[], &[]);
    assert!(
        ok,
        "git {:?} in {} failed:\nstdout={}\nstderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    String::from_utf8_lossy(&stdout).trim().to_string()
}

fn memoria_cli(
    dir: &Path,
    args: &[&str],
    body: Option<&Value>,
    extra_env: &[(&str, &str)],
    expect_ok: bool,
) -> Value {
    let stdin = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let (ok, stdout, stderr) = run_raw(dir, env!("CARGO_BIN_EXE_memoria"), args, &stdin, extra_env);
    assert_eq!(
        ok,
        expect_ok,
        "memoria {:?} in {} expected ok={expect_ok}, got ok={ok}\nstdout={}\nstderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let bytes = if ok { stdout } else { stderr };
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from memoria {:?}: {e}\nraw={}",
            args,
            String::from_utf8_lossy(&bytes)
        )
    })
}

fn full_14d_classification(sensitivity: u8, importance: u8) -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": importance,
            "priority": 1,
            "relation_weight": 1,
            "relation_depth": 1,
            "source_value": 2,
            "confidence": 2,
            "durability": 3,
            "sensitivity": sensitivity,
            "node_kind": 1,
            "source_kind": 0,
            "knowledge_kind": 0,
            "temporal_kind": 2,
            "derivation_kind": 0,
            "maintenance_state": 0
        }
    })
}

fn init_bare_with_seed(root: &Path, name: &str) -> PathBuf {
    let seed = root.join(format!("seed-{name}"));
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-q", "-b", "main"]);
    git(&seed, &["config", "user.name", "Seed Owner"]);
    git(&seed, &["config", "user.email", "seed@example.invalid"]);
    fs::write(seed.join("README.md"), format!("# Synthetic Store {name}\n")).unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-qm", "seed"]);
    let bare = root.join(format!("{name}.git"));
    git(
        root,
        &["clone", "--bare", seed.to_str().unwrap(), bare.to_str().unwrap()],
    );
    let _ = fs::remove_dir_all(&seed);
    bare
}

fn generate_ssh_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let (ok, _, stderr) = run_raw(
        dir,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", key_path.to_str().unwrap()],
        &[],
        &[],
    );
    assert!(
        ok,
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&stderr)
    );
    let pub_key = fs::read_to_string(key_path.with_extension("pub"))
        .unwrap()
        .trim()
        .to_string();
    (key_path, pub_key)
}

fn configure_ssh_signing(repo: &Path, email: &str, key_path: &Path) {
    git(repo, &["config", "user.name", email]);
    git(repo, &["config", "user.email", email]);
    git(repo, &["config", "gpg.format", "ssh"]);
    git(repo, &["config", "user.signingkey", key_path.to_str().unwrap()]);
    git(repo, &["config", "commit.gpgsign", "true"]);
}

fn configure_store_binding(
    repo: &Path,
    store_id: &str,
    store_kind: &str,
    audience: Option<&str>,
    role: &str,
) {
    git(repo, &["config", "memoria.storeId", store_id]);
    git(repo, &["config", "memoria.storeKind", store_kind]);
    git(repo, &["config", "memoria.participantRole", role]);
    if let Some(aud) = audience {
        git(repo, &["config", "memoria.audience", aud]);
    }
}

/// Install a bare-repo `pre-receive` hook that enforces write ACLs on shared remote `S`:
/// denies pushes when `MEMORIA_PUSH_BLOCKED=1` or when the pushed commit is NOT signed
/// by a key present in the host's `host_writers_signers` file (so read-only participant `R`
/// and revoked writers are genuinely blocked at the Git host boundary).
fn install_host_acl_pre_receive_hook(bare_repo: &Path, host_signers_file: &Path) {
    let hook = bare_repo.join("hooks/pre-receive");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "${{MEMORIA_PUSH_BLOCKED:-0}}" = "1" ]; then
  echo "host ACL denied push for principal" >&2
  exit 1
fi
SIGNERS="{signers}"
while read oldrev newrev refname; do
  if [ "$newrev" = "0000000000000000000000000000000000000000" ]; then
    echo "host ACL refuses ref deletion" >&2
    exit 1
  fi
  # Enforce SSH signature verification against host-maintained writer allowlist on main.
  if [ "$refname" = "refs/heads/main" ]; then
    status=$(git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$SIGNERS" log -1 --format="%G?" "$newrev" 2>/dev/null || echo "N")
    if [ "$status" != "G" ]; then
      echo "host ACL rejected push to main: unauthorized or revoked writer signature ($status)" >&2
      exit 1
    fi
  fi
done
"#,
        signers = host_signers_file.display()
    );
    fs::write(&hook, script).unwrap();
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&hook).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook, perms).unwrap();
    }
}

#[test]
fn shared_second_brain_two_humans_two_clients_positive_and_negative_qualification() {
    let fx = TempDir::new("e2e-194");
    let root = &fx.0;

    // 1. Provision 3 isolated bare remotes: Personal A, Personal B, Shared S.
    let remote_a = init_bare_with_seed(root, "personal-a");
    let remote_b = init_bare_with_seed(root, "personal-b");
    let remote_s = init_bare_with_seed(root, "shared-s");

    // 2. Generate independent Ed25519 SSH signing keys for Human A, Human B, and Read-Only R.
    let keys_dir = root.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let (key_a, pub_a) = generate_ssh_key(&keys_dir, "human_a_ed25519");
    let (key_b, pub_b) = generate_ssh_key(&keys_dir, "human_b_ed25519");
    let (key_r, _pub_r) = generate_ssh_key(&keys_dir, "reader_r_ed25519");

    // Out-of-tree allowed signers maintained independently by host & readers.
    let host_signers = root.join("host_allowed_signers");
    let reader_signers = root.join("reader_allowed_signers");
    let signers_content = format!(
        "human-a@example.invalid {pub_a}\nhuman-b@example.invalid {pub_b}\n"
    );
    fs::write(&host_signers, &signers_content).unwrap();
    fs::write(&reader_signers, &signers_content).unwrap();
    install_host_acl_pre_receive_hook(&remote_s, &host_signers);

    // 3. Create isolated client checkouts:
    //    Client 1 (Human A): personal A + shared S
    //    Client 2 (Human B): personal B + shared S
    //    Read-only Participant R: shared S (read_only)
    let client1_a = root.join("client1-personal-a");
    let client1_s = root.join("client1-shared-s");
    let client2_b = root.join("client2-personal-b");
    let client2_s = root.join("client2-shared-s");
    let reader_r_s = root.join("reader-r-shared-s");

    git(root, &["clone", remote_a.to_str().unwrap(), client1_a.to_str().unwrap()]);
    git(root, &["clone", remote_s.to_str().unwrap(), client1_s.to_str().unwrap()]);
    git(root, &["clone", remote_b.to_str().unwrap(), client2_b.to_str().unwrap()]);
    git(root, &["clone", remote_s.to_str().unwrap(), client2_s.to_str().unwrap()]);
    git(root, &["clone", remote_s.to_str().unwrap(), reader_r_s.to_str().unwrap()]);

    configure_ssh_signing(&client1_a, "human-a@example.invalid", &key_a);
    configure_store_binding(&client1_a, "personal-store-a", "personal", None, "owner");

    configure_ssh_signing(&client1_s, "human-a@example.invalid", &key_a);
    configure_store_binding(
        &client1_s,
        "shared-domain-s",
        "shared",
        Some("two-human-lab"),
        "writer",
    );

    configure_ssh_signing(&client2_b, "human-b@example.invalid", &key_b);
    configure_store_binding(&client2_b, "personal-store-b", "personal", None, "owner");

    configure_ssh_signing(&client2_s, "human-b@example.invalid", &key_b);
    configure_store_binding(
        &client2_s,
        "shared-domain-s",
        "shared",
        Some("two-human-lab"),
        "writer",
    );

    configure_ssh_signing(&reader_r_s, "reader-r@example.invalid", &key_r);
    configure_store_binding(
        &reader_r_s,
        "shared-domain-s",
        "shared",
        Some("two-human-lab"),
        "read_only",
    );

    // 4. Verify `discover`, `store-boundaries`, and `setup` honestly expose 5-role principal model
    //    and never hardcode `store_owner` for shared/read-only clones.
    let disc = memoria_cli(&client1_s, &["discover"], None, &[], true);
    assert_eq!(disc["store_boundaries"]["per_record_acl_in_full_clone"], "unsupported");
    assert_eq!(
        disc["store_boundaries"]["write_limited_in_shared_branch"],
        "unsupported_without_host_or_branch_protection"
    );
    assert_eq!(disc["store_boundaries"]["prior_copies_non_recallable"], true);
    assert_eq!(disc["store_boundaries"]["non_transferable_authority"], true);

    let bounds = memoria_cli(&client1_s, &["store-boundaries"], None, &[], true);
    assert_eq!(bounds["schema"], "memoria.store_boundaries.v1");
    assert_eq!(bounds["git_clone_reachable_history_visible"], true);
    assert_eq!(bounds["per_record_acl_in_full_clone"], "unsupported");
    assert_eq!(bounds["prior_copies_non_recallable"], true);
    assert_eq!(
        bounds["principal_roles"]["authority_invariants"]["handle_grants_authority"],
        false
    );
    assert_eq!(
        bounds["principal_roles"]["authority_invariants"]["signature_alone_grants_authority"],
        false
    );
    assert_eq!(
        bounds["principal_roles"]["authority_invariants"]["invitation_reference_grants_authority"],
        false
    );
    assert_eq!(
        bounds["principal_roles"]["authority_invariants"]["non_transferable_authority"],
        true
    );

    let setup_a = memoria_cli(&client1_a, &["setup"], None, &[], true);
    assert_eq!(setup_a["authorized_scope"], "store_owner");
    assert_eq!(setup_a["non_transferable_authority"], true);

    let setup_s_writer = memoria_cli(&client1_s, &["setup"], None, &[], true);
    assert_eq!(setup_s_writer["authorized_scope"], "shared_writer");
    assert_ne!(setup_s_writer["authorized_scope"], "store_owner");
    assert_eq!(setup_s_writer["participant_role"], "writer");
    assert!(setup_s_writer["principal_roles"]["store_owner"].is_string());
    assert!(setup_s_writer["principal_roles"]["repository_principal"].is_string());
    assert!(setup_s_writer["principal_roles"]["delegated_agent"].is_null());
    assert!(setup_s_writer["principal_roles"]["recipient_identity"].is_string());
    assert!(setup_s_writer["principal_roles"]["verified_signing_principal"].is_null());

    let setup_r = memoria_cli(&reader_r_s, &["setup"], None, &[], true);
    assert_eq!(setup_r["authorized_scope"], "read_only_participant");
    assert_ne!(setup_r["authorized_scope"], "store_owner");
    assert_eq!(setup_r["participant_role"], "read_only");

    // 5. Unsupported enforcement claims MUST fail closed with UNSUPPORTED_ENFORCEMENT.
    for bad_req in [
        json!({"per_record_acl_in_full_clone": true}),
        json!({"requested_rule": "per_record_acl"}),
        json!({"write_limited_in_shared_branch": true, "host_or_branch_protection_enforced": false}),
        json!({"require_copy_recall_on_revocation": true}),
    ] {
        let err = memoria_cli(
            &client1_s,
            &["store-boundaries", "--check"],
            Some(&bad_req),
            &[],
            false,
        );
        let msg = err["error"].as_str().unwrap();
        assert!(msg.contains("UNSUPPORTED_ENFORCEMENT"), "got: {msg}");
        assert!(msg.contains("prior_copies_non_recallable=true"), "got: {msg}");
    }

    // 6. Seed strictly private canary notes into Personal A and Personal B (never shared).
    let canary_a = "CANARY_PRIVATE_A_9941 solar telescope calibration schedule";
    let canary_b = "CANARY_PRIVATE_B_7723 solar telescope calibration schedule";
    let saved_a = memoria_cli(
        &client1_a,
        &["remember"],
        Some(&json!({
            "text": canary_a,
            "source": "human-a-private-journal",
            "labels": ["private-a", "telescope"],
            "classification": full_14d_classification(3, 3),
            "destination": {
                "store_kind": "personal",
                "expected_store_id": "personal-store-a",
                "role": "owner"
            },
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(saved_a["durability_state"], "durable");

    let saved_b = memoria_cli(
        &client2_b,
        &["remember"],
        Some(&json!({
            "text": canary_b,
            "source": "human-b-private-journal",
            "labels": ["private-b", "telescope"],
            "classification": full_14d_classification(3, 3),
            "destination": {
                "store_kind": "personal",
                "expected_store_id": "personal-store-b",
                "role": "owner"
            },
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(saved_b["durability_state"], "durable");

    // 7. Wrong-store & ambiguous destination MUST fail closed with zero Git mutation and zero PII.
    let s_head_before = git(&remote_s, &["rev-parse", "main"]);
    let a_head_before = git(&remote_a, &["rev-parse", "main"]);

    // 7a. Omitted destination on shared store S fails closed (AMBIGUOUS_DESTINATION).
    let ambig_dest = memoria_cli(
        &client1_s,
        &["remember"],
        Some(&json!({
            "text": "Unbound shared write attempt SECRET_NEVER_ECHO_1",
            "source": "human-a",
            "labels": ["shared"],
            "classification": full_14d_classification(1, 2),
            "sync": true
        })),
        &[],
        false,
    );
    assert!(ambig_dest["error"].as_str().unwrap().contains("AMBIGUOUS_DESTINATION"));
    assert!(!ambig_dest.to_string().contains("SECRET_NEVER_ECHO_1"));
    assert!(!ambig_dest.to_string().contains("shared-domain-s"));

    // 7b. Wrong expected_store_id (targeting personal A's ID while pointed at S) fails closed.
    let wrong_id = memoria_cli(
        &client1_s,
        &["remember"],
        Some(&json!({
            "text": "Cross-store misrouted note SECRET_NEVER_ECHO_2",
            "source": "human-a",
            "labels": ["shared"],
            "classification": full_14d_classification(1, 2),
            "expected_store_id": "personal-store-a",
            "store_kind": "shared",
            "audience": "two-human-lab",
            "sync": true
        })),
        &[],
        false,
    );
    assert!(wrong_id["error"].as_str().unwrap().contains("WRONG_STORE_ID"));
    assert!(!wrong_id.to_string().contains("SECRET_NEVER_ECHO_2"));
    assert!(!wrong_id.to_string().contains("personal-store-a"));
    assert!(!wrong_id.to_string().contains("shared-domain-s"));

    // 7c. Wrong audience fails closed.
    let wrong_aud = memoria_cli(
        &client1_s,
        &["remember"],
        Some(&json!({
            "text": "Wrong audience note",
            "source": "human-a",
            "labels": ["shared"],
            "classification": full_14d_classification(1, 2),
            "expected_store_id": "shared-domain-s",
            "store_kind": "shared",
            "audience": "other-group",
            "sync": true
        })),
        &[],
        false,
    );
    assert!(wrong_aud["error"].as_str().unwrap().contains("AUDIENCE_MISMATCH"));

    // 7d. Writing to personal A with shared store_kind / S's store ID fails closed (zero transfer).
    let wrong_on_a = memoria_cli(
        &client1_a,
        &["remember"],
        Some(&json!({
            "text": "Shared write accidentally sent to personal A",
            "source": "human-a",
            "labels": ["shared"],
            "classification": full_14d_classification(1, 2),
            "destination": {
                "store_kind": "shared",
                "expected_store_id": "shared-domain-s",
                "audience": "two-human-lab",
                "role": "writer"
            },
            "sync": true
        })),
        &[],
        false,
    );
    assert!(
        wrong_on_a["error"].as_str().unwrap().contains("WRONG_STORE_KIND")
            || wrong_on_a["error"].as_str().unwrap().contains("WRONG_STORE_ID"),
        "got: {wrong_on_a}"
    );
    assert_eq!(git(&remote_s, &["rev-parse", "main"]), s_head_before);
    assert_eq!(git(&remote_a, &["rev-parse", "main"]), a_head_before);

    // 8. Positive flow: explicit destination + 14D validated SSH-signed capture by Human A into S.
    let shared_dest = json!({
        "store_kind": "shared",
        "expected_store_id": "shared-domain-s",
        "audience": "two-human-lab",
        "role": "writer"
    });
    let cap_s1 = memoria_cli(
        &client1_s,
        &["remember"],
        Some(&json!({
            "text": "Shared solar telescope baseline calibration window is Tuesday 10:00 UTC.",
            "source": "human-a-session",
            "labels": ["shared-lab", "telescope", "baseline"],
            "classification": full_14d_classification(1, 3),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(cap_s1["durability_state"], "durable");
    assert_eq!(cap_s1["remote_verified"], true);
    assert_eq!(cap_s1["destination_binding"]["store_kind"], "shared");
    assert_eq!(cap_s1["destination_binding"]["audience"], "two-human-lab");
    assert_eq!(cap_s1["non_transferable_authority"], true);
    let rev_s1 = cap_s1["accepted_revision"].as_str().unwrap().to_string();
    let baseline_id = cap_s1["node_ids"][0].as_u64().unwrap() as u32;

    // Prove `commit_prepared` genuinely SSH-signed the commit when commit.gpgsign=true!
    let raw_commit_s1 = git(&remote_s, &["cat-file", "commit", &rev_s1]);
    assert!(
        raw_commit_s1.contains("gpgsig -----BEGIN SSH SIGNATURE-----"),
        "expected SSH signature on commit_prepared output:\n{raw_commit_s1}"
    );

    // 9. Fresh unrelated Client 3 independently recovers & verifies provenance with out-of-tree allowed_signers.
    let client3_s = root.join("fresh-client-3-s");
    git(
        root,
        &[
            "clone",
            "--single-branch",
            "-b",
            "main",
            remote_s.to_str().unwrap(),
            client3_s.to_str().unwrap(),
        ],
    );
    configure_store_binding(
        &client3_s,
        "shared-domain-s",
        "shared",
        Some("two-human-lab"),
        "read_only",
    );
    git(
        &client3_s,
        &[
            "config",
            "memoria.writerAllowedSigners",
            reader_signers.to_str().unwrap(),
        ],
    );

    // Fresh recovery without disposable caches.
    let _ = fs::remove_dir_all(client3_s.join(".git/memoria"));
    let rec3 = memoria_cli(&client3_s, &["recover-store"], None, &[], true);
    assert_eq!(rec3["status"], "ok");
    assert_eq!(rec3["verified_in_isolation"], true);
    assert_eq!(rec3["history_preserved"], true);

    let recall3 = memoria_cli(&client3_s, &["recall", "telescope", "Tuesday"], None, &[], true);
    assert_eq!(recall3["status"], "ok");
    assert_eq!(recall3["revision"], rev_s1);
    assert_eq!(recall3["snapshot"], "remote_main");
    assert_eq!(recall3["currency"], "current_at_lookup");
    assert_eq!(recall3["permission_currency"], "current_at_lookup");
    assert_eq!(recall3["revocation_status_unverifiable_offline"], false);
    assert_eq!(recall3["non_transferable_authority"], true);

    let prov3 = memoria_cli(
        &client3_s,
        &["provenance", &baseline_id.to_string()],
        None,
        &[],
        true,
    );
    let receipt_s1 = &cap_s1["capture"]["admission_receipt"];
    let vp3 = memoria_cli(
        &client3_s,
        &["verify-provenance"],
        Some(&json!({
            "evidence": prov3["evidence"],
            "receipt": receipt_s1
        })),
        &[],
        true,
    );
    assert_eq!(vp3["status"], "verified_inclusion");
    assert_eq!(vp3["membership"], "remote_main");
    assert_eq!(vp3["currency"], "current_at_lookup");
    assert_eq!(vp3["permission_currency"], "current_at_lookup");
    assert_eq!(vp3["revocation_status_unverifiable_offline"], false);
    assert_eq!(vp3["prior_copies_non_recallable"], true);
    assert_eq!(vp3["non_transferable_authority"], true);
    assert_eq!(vp3["verified_signing_principal"], "human-a@example.invalid");
    assert_eq!(
        vp3["principal_roles"]["verified_signing_principal"],
        "human-a@example.invalid"
    );
    assert_eq!(
        vp3["principal_roles"]["verified_writer"],
        "human-a@example.invalid"
    );
    assert!(vp3["principal_roles"]["delegated_agent"].is_null());
    assert_eq!(vp3["writer_verified"], false);
    assert_eq!(vp3["admission"], "receipt_matches");
    assert_eq!(vp3["asserted_source"], "human-a-session");

    // 10. Pending branch isolation: pending proposal pushed to non-main ref MUST NEVER leak to recall.
    let pending_secret = memoria_cli(
        &client1_s,
        &["remember"],
        Some(&json!({
            "text": "PENDING_PROPOSAL_UNACCEPTED_8812 equinox telescope draft",
            "source": "human-a-draft",
            "labels": ["draft"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "sync": false
        })),
        &[],
        true,
    );
    let pending_sha = pending_secret["pending_commit"].as_str().unwrap();
    git(&client1_s, &["push", "origin", &format!("{pending_sha}:refs/heads/proposal-draft")]);
    // Delete local pending ref on client1_s so it does not drain into later sync tests.
    let pending_ref = pending_secret["capture"]["branch"].as_str().unwrap();
    git(&client1_s, &["update-ref", "-d", pending_ref]);

    let miss_pending = memoria_cli(
        &client3_s,
        &["recall", "PENDING_PROPOSAL_UNACCEPTED_8812"],
        None,
        &[],
        true,
    );
    assert_eq!(miss_pending["status"], "abstained");
    assert_eq!(miss_pending["next_action"], "not found on main");
    assert!(!miss_pending.to_string().contains("PENDING_PROPOSAL_UNACCEPTED_8812") || miss_pending["matches"].as_array().unwrap().is_empty());

    // 11. Simultaneous additions by Human A (Client 1) & Human B (Client 2) into shared S.
    // Sync client2_s to rev_s1 first so both start at identical base.
    git(&client2_s, &["fetch", "origin", "main"]);
    git(&client2_s, &["merge", "--ff-only", "origin/main"]);
    assert_eq!(git(&client1_s, &["rev-parse", "HEAD"]), rev_s1);
    assert_eq!(git(&client2_s, &["rev-parse", "HEAD"]), rev_s1);

    let barrier = std::sync::Barrier::new(2);
    let dest_a = shared_dest.clone();
    let dest_b = shared_dest.clone();
    let (add_a, add_b) = std::thread::scope(|scope| {
        let h = scope.spawn(|| {
            barrier.wait();
            memoria_cli(
                &client1_s,
                &["remember"],
                Some(&json!({
                    "text": "Calibrator optical mirror check completed by Human A.",
                    "source": "human-a-client1",
                    "labels": ["calibrator", "optics"],
                    "classification": full_14d_classification(1, 2),
                    "destination": dest_a,
                    "sync": true
                })),
                &[],
                true,
            )
        });
        barrier.wait();
        let rb = memoria_cli(
            &client2_s,
            &["remember"],
            Some(&json!({
                "text": "Calibrator thermal baffle check completed by Human B.",
                "source": "human-b-client2",
                "labels": ["calibrator", "thermal"],
                "classification": full_14d_classification(1, 2),
                "destination": dest_b,
                "sync": true
            })),
            &[],
            true,
        );
        (h.join().unwrap(), rb)
    });
    assert_eq!(add_a["durability_state"], "durable", "{add_a}");
    assert_eq!(add_b["durability_state"], "durable", "{add_b}");
    let after_sim_adds = git(&remote_s, &["rev-parse", "main"]);
    // Append-only history preserved: rev_s1 is an ancestor of after_sim_adds.
    git(&remote_s, &["merge-base", "--is-ancestor", &rev_s1, &after_sim_adds]);

    // 12. Ambiguity MUST fail closed BEFORE `revise` (two notes match "calibrator").
    let ambig_revise = memoria_cli(
        &client1_s,
        &["revise"],
        Some(&json!({
            "query": "calibrator",
            "new_text": "Should never silently overwrite one of two matches",
            "reason": "ambiguous query test",
            "labels": ["calibrator"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        false,
    );
    let ambig_err = ambig_revise["error"].as_str().unwrap();
    assert!(ambig_err.contains("AMBIGUOUS_TARGET"), "got: {ambig_err}");
    assert!(!ambig_err.contains("optical mirror"));
    assert!(!ambig_err.contains("thermal baffle"));
    assert_eq!(git(&remote_s, &["rev-parse", "main"]), after_sim_adds);

    // 13. Concurrent linked corrections (`revise`) by Human A & Human B on the SAME target note
    //     without history rewrite, preserving structured `Edge.{reason, asserted_by, source_revision}`.
    git(&client1_s, &["fetch", "origin", "main"]);
    git(&client1_s, &["merge", "--ff-only", "origin/main"]);
    git(&client2_s, &["fetch", "origin", "main"]);
    git(&client2_s, &["merge", "--ff-only", "origin/main"]);
    assert_eq!(git(&client1_s, &["rev-parse", "HEAD"]), after_sim_adds);
    assert_eq!(git(&client2_s, &["rev-parse", "HEAD"]), after_sim_adds);

    let barrier2 = std::sync::Barrier::new(2);
    let dest_ra = shared_dest.clone();
    let dest_rb = shared_dest.clone();
    let (rev_a, rev_b) = std::thread::scope(|scope| {
        let h = scope.spawn(|| {
            barrier2.wait();
            memoria_cli(
                &client1_s,
                &["revise"],
                Some(&json!({
                    "target_id": baseline_id,
                    "new_text": "Shared solar telescope calibration shifted to Wednesday 11:00 UTC.",
                    "reason": "weather window update from Human A",
                    "source": "human-a-revision",
                    "labels": ["shared-lab", "telescope"],
                    "classification": full_14d_classification(1, 3),
                    "destination": dest_ra,
                    "sync": true
                })),
                &[],
                true,
            )
        });
        barrier2.wait();
        let rb = memoria_cli(
            &client2_s,
            &["revise"],
            Some(&json!({
                "target_id": baseline_id,
                "new_text": "Shared solar telescope calibration requires dual-dome checklist.",
                "reason": "dome safety addendum from Human B",
                "source": "human-b-revision",
                "labels": ["shared-lab", "telescope"],
                "classification": full_14d_classification(1, 3),
                "destination": dest_rb,
                "sync": true
            })),
            &[],
            true,
        );
        (h.join().unwrap(), rb)
    });
    assert_eq!(rev_a["durability_state"], "durable", "{rev_a}");
    assert_eq!(rev_b["durability_state"], "durable", "{rev_b}");
    let rev_a_id = rev_a["result"]["node_ids"][0].as_u64().unwrap() as u32;
    let rev_b_id = rev_b["result"]["node_ids"][0].as_u64().unwrap() as u32;
    assert_ne!(rev_a_id, rev_b_id, "concurrent revisions must allocate distinct IDs");

    let after_conc_revs = git(&remote_s, &["rev-parse", "main"]);
    git(
        &remote_s,
        &["merge-base", "--is-ancestor", &after_sim_adds, &after_conc_revs],
    );

    // Verify structured Edge.{reason, asserted_by, source_revision} AND distinct SSH signers on Client 3!
    let prov_ra = memoria_cli(&client3_s, &["provenance", &rev_a_id.to_string()], None, &[], true);
    let edge_ra = &prov_ra["edges"][0];
    assert_eq!(edge_ra["kind"], "supersedes");
    assert_eq!(edge_ra["target"], baseline_id);
    assert_eq!(edge_ra["reason"], "weather window update from Human A");
    assert_eq!(edge_ra["asserted_by"], "human-a-revision");
    assert_eq!(edge_ra["source_revision"], after_sim_adds);

    let prov_rb = memoria_cli(&client3_s, &["provenance", &rev_b_id.to_string()], None, &[], true);
    let edge_rb = &prov_rb["edges"][0];
    assert_eq!(edge_rb["kind"], "supersedes");
    assert_eq!(edge_rb["target"], baseline_id);
    assert_eq!(edge_rb["reason"], "dome safety addendum from Human B");
    assert_eq!(edge_rb["asserted_by"], "human-b-revision");
    assert_eq!(edge_rb["source_revision"], after_sim_adds);

    let vp_ra = memoria_cli(
        &client3_s,
        &["verify-provenance"],
        Some(&json!({"evidence": prov_ra["evidence"]})),
        &[],
        true,
    );
    let vp_rb = memoria_cli(
        &client3_s,
        &["verify-provenance"],
        Some(&json!({"evidence": prov_rb["evidence"]})),
        &[],
        true,
    );
    assert_eq!(vp_ra["verified_signing_principal"], "human-a@example.invalid");
    assert_eq!(vp_rb["verified_signing_principal"], "human-b@example.invalid");

    // 14. Read-only participant `R` write refused locally AND at remote host ACL boundary.
    let ro_local = memoria_cli(
        &reader_r_s,
        &["remember"],
        Some(&json!({
            "text": "Read-only participant unauthorized write attempt",
            "source": "reader-r",
            "labels": ["shared-lab"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        false,
    );
    assert!(ro_local["error"].as_str().unwrap().contains("READ_ONLY_ROLE_DENIED"));
    assert_eq!(git(&remote_s, &["rev-parse", "main"]), after_conc_revs);

    // Even if R strips local participantRole config and tries to push signed with R's unauthorized key,
    // the remote host pre-receive hook MUST refuse push and leave remote_s main untouched!
    git(&reader_r_s, &["fetch", "origin", "main"]);
    git(&reader_r_s, &["merge", "--ff-only", "origin/main"]);
    git(&reader_r_s, &["config", "memoria.participantRole", "writer"]);
    let ro_bypass_attempt = memoria_cli(
        &reader_r_s,
        &["remember"],
        Some(&json!({
            "text": "Bypass local role attempt by read-only participant R",
            "source": "reader-r",
            "labels": ["shared-lab"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "no_pr": true,
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(ro_bypass_attempt["remote_verified"], false);
    assert_ne!(ro_bypass_attempt["durability_state"], "durable");
    assert_eq!(git(&remote_s, &["rev-parse", "main"]), after_conc_revs);
    // Restore R's local read_only role.
    git(&reader_r_s, &["config", "memoria.participantRole", "read_only"]);

    // 15. Revoked writer denied at host & verification layers; prior copies remain honestly non-recallable.
    // Revoke Human B from both host_signers and reader_signers.
    fs::write(&host_signers, format!("human-a@example.invalid {pub_a}\n")).unwrap();
    fs::write(&reader_signers, format!("human-a@example.invalid {pub_a}\n")).unwrap();

    // Human B's future push to S is rejected by host ACL.
    git(&client2_s, &["fetch", "origin", "main"]);
    git(&client2_s, &["merge", "--ff-only", "origin/main"]);
    let revoked_push = memoria_cli(
        &client2_s,
        &["remember"],
        Some(&json!({
            "text": "Post-revocation write from Human B must not land on S main",
            "source": "human-b-revoked",
            "labels": ["shared-lab"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "no_pr": true,
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(revoked_push["remote_verified"], false);
    assert_eq!(git(&remote_s, &["rev-parse", "main"]), after_conc_revs);

    // Reader 3 re-verifies Human B's earlier record: signer is no longer trusted (`null`),
    // while prior copy remains honestly non-recallable (`prior_copies_non_recallable: true`).
    let vp_rb_revoked = memoria_cli(
        &client3_s,
        &["verify-provenance"],
        Some(&json!({"evidence": prov_rb["evidence"]})),
        &[],
        true,
    );
    assert!(vp_rb_revoked["verified_signing_principal"].is_null());
    assert_eq!(vp_rb_revoked["prior_copies_non_recallable"], true);
    assert_eq!(vp_rb_revoked["non_transferable_authority"], true);

    // Prior local clone copy on `client2_s` still retains already-cloned reachable Git history offline.
    let prior_copy_offline = memoria_cli(
        &client2_s,
        &["recall"],
        Some(&json!({"query": "Tuesday", "revision": after_conc_revs})),
        &[],
        true,
    );
    assert_eq!(prior_copy_offline["status"], "ok");
    assert_eq!(prior_copy_offline["offline"], true);
    assert_eq!(prior_copy_offline["currency"], "unknown");
    assert_eq!(prior_copy_offline["permission_currency"], "unknown");
    assert_eq!(prior_copy_offline["revocation_status_unverifiable_offline"], true);

    // 16. Forwarded-reference non-authority & zero-oracle isolation.
    // Presenting S's evidence bundle, receipt, store ID, handle, signature, or invitation against
    // Personal A or an unauthorized reader MUST fail closed without leaking existence or counts.
    let fwd_unauth_valid = memoria_cli(
        &client1_a,
        &["verify-forwarded-reference"],
        Some(&json!({
            "evidence": prov3["evidence"],
            "receipt": receipt_s1,
            "forwarded_handle": "@human-a",
            "forwarded_signature": "ssh-ed25519 AAAA_SYNTHETIC",
            "forwarded_invitation": "invite-shared-s",
            "target_authorized": false
        })),
        &[],
        false,
    );
    let fwd_wrong_store = memoria_cli(
        &client1_a,
        &["verify-forwarded-reference"],
        Some(&json!({
            "evidence": prov3["evidence"],
            "forwarded_store_id": "shared-domain-s",
            "target_authorized": true
        })),
        &[],
        false,
    );
    let fwd_revoked_signer = memoria_cli(
        &client3_s,
        &["verify-forwarded-reference"],
        Some(&json!({
            "evidence": prov_rb["evidence"],
            "target_authorized": true,
            "signer_revoked": true
        })),
        &[],
        false,
    );
    let fwd_handle_only = memoria_cli(
        &client3_s,
        &["verify-forwarded-reference"],
        Some(&json!({
            "forwarded_handle": "@human-a",
            "forwarded_signature": "ssh-ed25519 AAAA_SYNTHETIC",
            "forwarded_invitation": "invite-shared-s",
            "target_authorized": true
        })),
        &[],
        false,
    );
    // Uniform redacted denial across all failure classes (zero existence/count oracle).
    assert_eq!(fwd_unauth_valid["error"], fwd_wrong_store["error"]);
    assert_eq!(fwd_unauth_valid["error"], fwd_revoked_signer["error"]);
    assert_eq!(fwd_unauth_valid["error"], fwd_handle_only["error"]);
    assert!(fwd_unauth_valid["error"]
        .as_str()
        .unwrap()
        .contains("FORWARDED_REFERENCE_DENIED"));

    // Forwarded S evidence presented to `verify-provenance` on Personal A MUST fail closed.
    let vp_on_a = memoria_cli(
        &client1_a,
        &["verify-provenance"],
        Some(&json!({
            "evidence": prov3["evidence"],
            "trusted_revision": rev_s1
        })),
        &[],
        false,
    );
    assert!(vp_on_a["error"].is_string());

    // 17. Offline pinned-snapshot continuation on fresh Client 3 after disconnecting remote S.
    git(&client3_s, &["fetch", "origin", "main"]);
    git(&client3_s, &["merge", "--ff-only", "origin/main"]);
    let disconnected_s = root.join("shared-s-disconnected.git");
    fs::rename(&remote_s, &disconnected_s).unwrap();

    // Connected recall fails closed when remote S is unreachable.
    let unavail = memoria_cli(&client3_s, &["recall", "Wednesday"], None, &[], false);
    assert!(unavail["error"]
        .as_str()
        .unwrap()
        .contains("remote main unavailable"));

    // Offline continuation with explicit pinned revision reports explicit unknown currency & permissions.
    let offline_pinned = memoria_cli(
        &client3_s,
        &["recall"],
        Some(&json!({"query": "Wednesday", "revision": after_conc_revs})),
        &[],
        true,
    );
    assert_eq!(offline_pinned["status"], "ok");
    assert_eq!(offline_pinned["offline"], true);
    assert_eq!(offline_pinned["snapshot"], "explicit_unverified");
    assert_eq!(offline_pinned["currency"], "unknown");
    assert_eq!(offline_pinned["permission_currency"], "unknown");
    assert_eq!(offline_pinned["revocation_status_unverifiable_offline"], true);
    assert_eq!(offline_pinned["non_transferable_authority"], true);

    // Offline cached snapshot (`MEMORIA_AUTO_FETCH=false`) also reports unknown currency & permissions.
    let offline_cached = memoria_cli(
        &client3_s,
        &["recall", "Wednesday"],
        None,
        &[("MEMORIA_AUTO_FETCH", "false")],
        true,
    );
    assert_eq!(offline_cached["status"], "ok");
    assert_eq!(offline_cached["offline"], true);
    assert_eq!(offline_cached["snapshot"], "cached_unverified");
    assert_eq!(offline_cached["currency"], "unknown");
    assert_eq!(offline_cached["permission_currency"], "unknown");
    assert_eq!(offline_cached["revocation_status_unverifiable_offline"], true);

    // Offline `verify-provenance` with reader-pinned `trusted_revision` reports explicit offline limitations.
    let offline_vp = memoria_cli(
        &client3_s,
        &["verify-provenance"],
        Some(&json!({
            "evidence": prov_ra["evidence"],
            "trusted_revision": after_conc_revs
        })),
        &[],
        true,
    );
    assert_eq!(offline_vp["status"], "verified_inclusion");
    assert_eq!(offline_vp["membership"], "trusted_snapshot");
    assert_eq!(offline_vp["currency"], "unknown");
    assert_eq!(offline_vp["permission_currency"], "unknown");
    assert_eq!(offline_vp["revocation_status_unverifiable_offline"], true);
    assert_eq!(offline_vp["prior_copies_non_recallable"], true);
    assert_eq!(offline_vp["non_transferable_authority"], true);
    assert_eq!(offline_vp["verified_signing_principal"], "human-a@example.invalid");

    // 18. Zero private content leakage check across all shared-store outputs.
    for val in [
        &setup_s_writer,
        &setup_r,
        &cap_s1,
        &recall3,
        &vp3,
        &offline_pinned,
        &offline_vp,
    ] {
        let s = val.to_string();
        assert!(!s.contains("CANARY_PRIVATE_A_9941"), "leaked A canary: {s}");
        assert!(!s.contains("CANARY_PRIVATE_B_7723"), "leaked B canary: {s}");
    }
}

#[test]
fn recall_filter_evidence_stale_index_count_redaction_and_multi_repo_canary_non_interference() {
    let fx = TempDir::new("leakage-194");
    let root = &fx.0;

    // Set up 3 independent stores A (private canaries), B (private canaries), S (shared with mixed sensitivity).
    let store_a = root.join("store-a");
    let store_b = root.join("store-b");
    let store_s = root.join("store-s");
    for d in [&store_a, &store_b, &store_s] {
        memoria_cli(root, &["init", d.to_str().unwrap()], None, &[], true);
    }
    configure_store_binding(
        &store_s,
        "shared-domain-s",
        "shared",
        Some("research-team"),
        "writer",
    );
    let shared_dest = json!({
        "store_kind": "shared",
        "expected_store_id": "shared-domain-s",
        "audience": "research-team",
        "role": "writer"
    });

    // Populate Store A & Store B with 15 canary notes heavily repeating query words to attempt DF/IDF skew.
    for i in 0..15 {
        memoria_cli(
            &store_a,
            &["remember"],
            Some(&json!({
                "text": format!("CANARY_PRIVATE_A_{i} quartz resonator drift compensation lab note {i}"),
                "source": "private-a",
                "labels": ["resonator", "secret-a"],
                "classification": full_14d_classification(3, 3),
                "sync": true
            })),
            &[],
            true,
        );
        memoria_cli(
            &store_b,
            &["remember"],
            Some(&json!({
                "text": format!("CANARY_PRIVATE_B_{i} quartz resonator drift compensation budget note {i}"),
                "source": "private-b",
                "labels": ["resonator", "secret-b"],
                "classification": full_14d_classification(3, 3),
                "sync": true
            })),
            &[],
            true,
        );
    }

    // Populate Store S with:
    // - Note 1: sensitivity=1 permitted note ("quartz resonator drift")
    // - Note 2: sensitivity=3 restricted canary note matching BOTH text ("quartz resonator drift")
    //   AND label ("secretbadge") so both rank_search/evidence AND label-posting fallback are tested!
    // - Note 3: sensitivity=1 note that will be indexed and then redacted (stale projection check).
    let s1 = memoria_cli(
        &store_s,
        &["remember"],
        Some(&json!({
            "text": "Shared quartz resonator drift benchmark measured at 20C.",
            "source": "shared-bench",
            "labels": ["resonator", "publicbench"],
            "classification": full_14d_classification(1, 2),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        true,
    );
    assert_eq!(s1["status"], "ok");

    let s2 = memoria_cli(
        &store_s,
        &["remember"],
        Some(&json!({
            "text": "RESTRICTED_CANARY_S_4409 quartz resonator drift internal secret.",
            "source": "restricted-lab",
            "labels": ["secretbadge"],
            "classification": full_14d_classification(3, 3),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        true,
    );
    let restricted_id = s2["node_ids"][0].as_u64().unwrap() as u32;

    let s3 = memoria_cli(
        &store_s,
        &["remember"],
        Some(&json!({
            "text": "EPHEMERAL_QUINTET_5518 temporary oscillator reading.",
            "source": "temp-sensor",
            "labels": ["oscillator"],
            "classification": full_14d_classification(1, 1),
            "destination": shared_dest,
            "sync": true
        })),
        &[],
        true,
    );
    let to_redact_id = s3["node_ids"][0].as_u64().unwrap() as u32;

    // 1. Stale projection test: build index before redaction, then redact Note 3 and advance main.
    let pre_redact_head = git(&store_s, &["rev-parse", "HEAD"]);
    memoria_cli(&store_s, &["index", &pre_redact_head], None, &[], true);
    let red = memoria_cli(
        &store_s,
        &["redact", &pre_redact_head, &to_redact_id.to_string(), "redact-temp"],
        None,
        &[],
        true,
    );
    git(&store_s, &["merge", "--ff-only", red["branch"].as_str().unwrap()]);
    let rev_s = git(&store_s, &["rev-parse", "HEAD"]);

    let stale_check = memoria_cli(
        &store_s,
        &["recall"],
        Some(&json!({"query": "EPHEMERAL_QUINTET_5518", "revision": rev_s})),
        &[],
        true,
    );
    assert_eq!(stale_check["status"], "abstained", "{stale_check}");
    assert!(!stale_check["matches"].to_string().contains("EPHEMERAL_QUINTET_5518"));

    // Also test label fallback does NOT resurrect redacted Note 3 via its old label or text.
    let stale_label_check = memoria_cli(
        &store_s,
        &["recall"],
        Some(&json!({"query": "oscillator", "revision": rev_s})),
        &[],
        true,
    );
    assert_eq!(stale_label_check["status"], "abstained");

    // 2. `recall` label-posting fallback + `evidence` MUST obey `req.filter` (zero leak of sensitivity=3 canary!).
    let sens_filter = json!({"between": ["sensitivity", 0, 1]});
    // 2a. Query matching ONLY the restricted note's label ("secretbadge") -> label fallback must NOT leak Note 2!
    let label_leak_check = memoria_cli(
        &store_s,
        &["recall"],
        Some(&json!({
            "query": "secretbadge",
            "revision": rev_s,
            "filter": sens_filter
        })),
        &[],
        true,
    );
    assert_eq!(label_leak_check["status"], "abstained", "{label_leak_check}");
    assert!(!label_leak_check.to_string().contains("RESTRICTED_CANARY_S_4409"));

    // 2b. Query matching BOTH Note 1 (sensitivity=1) and Note 2 (sensitivity=3):
    //     neither `matches` nor `evidence` may leak Note 2!
    let filtered_recall = memoria_cli(
        &store_s,
        &["recall"],
        Some(&json!({
            "query": "quartz resonator drift",
            "revision": rev_s,
            "filter": sens_filter
        })),
        &[],
        true,
    );
    assert_eq!(filtered_recall["status"], "ok");
    let filtered_str = filtered_recall.to_string();
    assert!(filtered_str.contains("Shared quartz resonator drift benchmark"));
    assert!(
        !filtered_str.contains("RESTRICTED_CANARY_S_4409"),
        "filtered recall or its evidence leaked restricted note: {filtered_str}"
    );
    if let Some(ev_facts) = filtered_recall["evidence"]["remembered_facts"].as_array() {
        for f in ev_facts {
            assert_ne!(
                f["node_id"].as_u64(),
                Some(restricted_id as u64),
                "evidence leaked restricted node_id: {filtered_recall}"
            );
        }
    }

    // 3. Multi-repo `recover-research` across A (denied), B (denied), and S (permitted + filtered)
    //    MUST match baseline S-only bit-for-bit (zero DF/IDF, score, count, or existence inference!).
    let rev_a = git(&store_a, &["rev-parse", "HEAD"]);
    let rev_b = git(&store_b, &["rev-parse", "HEAD"]);

    let baseline = memoria_cli(
        &store_s,
        &["recover-research"],
        Some(&json!({
            "query": "quartz resonator drift",
            "limit": 10,
            "stores": [
                {
                    "store_id": "shared-s",
                    "repo_path": store_s.to_str().unwrap(),
                    "revision": rev_s,
                    "permitted": true,
                    "filter": sens_filter
                }
            ]
        })),
        &[],
        true,
    );
    let with_denied = memoria_cli(
        &store_s,
        &["recover-research"],
        Some(&json!({
            "query": "quartz resonator drift",
            "limit": 10,
            "stores": [
                {
                    "store_id": "personal-a",
                    "repo_path": store_a.to_str().unwrap(),
                    "revision": rev_a,
                    "permitted": false
                },
                {
                    "store_id": "personal-b",
                    "repo_path": store_b.to_str().unwrap(),
                    "revision": rev_b,
                    "permitted": false
                },
                {
                    "store_id": "shared-s",
                    "repo_path": store_s.to_str().unwrap(),
                    "revision": rev_s,
                    "permitted": true,
                    "filter": sens_filter
                }
            ]
        })),
        &[],
        true,
    );
    assert_eq!(with_denied["excluded_denied_stores"], json!(["personal-a", "personal-b"]));
    assert_eq!(baseline["status"], with_denied["status"]);
    assert_eq!(baseline["matches"], with_denied["matches"]);
    assert_eq!(baseline["store_coverages"], with_denied["store_coverages"]);
    let wd_str = with_denied.to_string();
    assert!(!wd_str.contains("CANARY_PRIVATE_A_"));
    assert!(!wd_str.contains("CANARY_PRIVATE_B_"));
    assert!(
        !wd_str.contains("RESTRICTED_CANARY_S_4409"),
        "store.filter must be enforced in recover_related_research: {wd_str}"
    );

    // 4. Zero-leakage count redaction on shared store S for `lineage` and `export`.
    let lin = memoria_cli(
        &store_s,
        &["lineage"],
        Some(&json!({
            "revision": rev_s,
            "node_id": restricted_id,
            "max_sensitivity": 1
        })),
        &[],
        true,
    );
    assert_eq!(lin["occurrences"].as_array().unwrap().len(), 0);
    assert!(
        lin["restricted_versions_omitted"].is_null(),
        "shared store lineage must redact omitted count: {lin}"
    );
    assert_eq!(lin["restricted_versions_omitted_redacted"], true);

    let out_exp = root.join("shared-export.json");
    let exp = memoria_cli(
        &store_s,
        &["export", &rev_s, "json", out_exp.to_str().unwrap(), "1"],
        None,
        &[],
        true,
    );
    assert!(
        exp["excluded_by_sensitivity"].is_null(),
        "shared store export must redact omitted count: {exp}"
    );
    let exp_file: Value = serde_json::from_str(&fs::read_to_string(&out_exp).unwrap()).unwrap();
    assert!(exp_file["excluded_by_sensitivity"].is_null());
    assert_eq!(exp_file["excluded_by_sensitivity_redacted"], true);
    assert!(!exp_file.to_string().contains("RESTRICTED_CANARY_S_4409"));

    // Explicit `--redact-counts` also redacts on a personal store.
    let out_personal_exp = root.join("personal-redacted-export.json");
    let p_exp = memoria_cli(
        &store_a,
        &[
            "export",
            &rev_a,
            "json",
            out_personal_exp.to_str().unwrap(),
            "1",
            "--redact-counts",
        ],
        None,
        &[],
        true,
    );
    assert!(p_exp["excluded_by_sensitivity"].is_null());
    assert_eq!(p_exp["exported_nodes"], 0);

    // 5. Glacier `glacier_rank` MUST honor `denied_sources` and `labels` without canary/DF-IDF leakage.
    // Compare two Glacier stores: one with ONLY permitted records, and one with extra denied-source canaries.
    let g_base = root.join("glacier-base");
    let g_with_denied = root.join("glacier-with-denied");
    for d in [&g_base, &g_with_denied] {
        memoria_cli(root, &["init", d.to_str().unwrap()], None, &[], true);
        memoria_cli(
            d,
            &["remember"],
            Some(&json!({
                "text": "Glacier spectroscopy mirror alignment verified at 405nm.",
                "source": "permitted-optics",
                "labels": ["optics", "verified"],
                "time": 1766000000u64,
                "classification": full_14d_classification(1, 2),
                "sync": true
            })),
            &[],
            true,
        );
        memoria_cli(
            d,
            &["remember"],
            Some(&json!({
                "text": "Glacier spectroscopy thermal chamber log.",
                "source": "permitted-thermal",
                "labels": ["thermal"],
                "time": 1766000001u64,
                "classification": full_14d_classification(1, 1),
                "sync": true
            })),
            &[],
            true,
        );
    }
    // Add 10 denied-source canary notes ONLY to g_with_denied before migrating both to Glacier.
    for i in 0..10 {
        memoria_cli(
            &g_with_denied,
            &["remember"],
            Some(&json!({
                "text": format!("GLACIER_DENIED_CANARY_{i} spectroscopy mirror alignment confidential"),
                "source": "denied-vault-source",
                "labels": ["optics"],
                "classification": full_14d_classification(3, 3),
                "sync": true
            })),
            &[],
            true,
        );
    }
    let mig_base = memoria_cli(
        &g_base,
        &["migrate-glacier", &git(&g_base, &["rev-parse", "HEAD"]), "glacier-m"],
        None,
        &[],
        true,
    );
    git(&g_base, &["merge", "--ff-only", mig_base["branch"].as_str().unwrap()]);
    let g_base_rev = git(&g_base, &["rev-parse", "HEAD"]);

    let mig_den = memoria_cli(
        &g_with_denied,
        &[
            "migrate-glacier",
            &git(&g_with_denied, &["rev-parse", "HEAD"]),
            "glacier-m",
        ],
        None,
        &[],
        true,
    );
    git(
        &g_with_denied,
        &["merge", "--ff-only", mig_den["branch"].as_str().unwrap()],
    );
    let g_den_rev = git(&g_with_denied, &["rev-parse", "HEAD"]);

    let rank_base = memoria_cli(
        &g_base,
        &["rank"],
        Some(&json!({
            "revision": g_base_rev,
            "query": "spectroscopy mirror alignment",
            "labels": ["optics"],
            "denied_sources": ["denied-vault-source"]
        })),
        &[],
        true,
    );
    let rank_den = memoria_cli(
        &g_with_denied,
        &["rank"],
        Some(&json!({
            "revision": g_den_rev,
            "query": "spectroscopy mirror alignment",
            "labels": ["optics"],
            "denied_sources": ["denied-vault-source"]
        })),
        &[],
        true,
    );
    assert_eq!(rank_base["total_candidates"], 1, "{rank_base}");
    assert_eq!(rank_den["total_candidates"], 1, "{rank_den}");
    assert_eq!(rank_base["hits"], rank_den["hits"]);
    assert!(!rank_den.to_string().contains("GLACIER_DENIED_CANARY_"));
    assert!(!rank_den.to_string().contains("thermal chamber"));
}
