//! Regression & negative-control suite for:
//! - `#167`: Independently verifiable admission & writer identity evidence on recall
//!   (`evidence_query_v2`, `recall`, `provenance`, `verify-provenance`, explicit
//!   owner-local agent identity bindings, signature/trust-policy status, read-time
//!   applicability vs authenticated history, explicit proposal review labeling, and
//!   selective-publication destination verification).
//! - `#173`: Reproducible Inter-Bot Communications two-agent walkthrough from first
//!   save to corrected answer (CLI + native stdio MCP, minimum grants, pending/resume,
//!   missing-grant negative control, asserted author vs verified signing principal,
//!   relative doc link integrity, and verbatim execution of documented shell blocks
//!   when POSIX helpers + `jq` are available).

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-167-173-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    Fixture(p)
}

fn memoria_bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn run_env(
    dir: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
    extra_env: &[(&str, &str)],
    expect_ok: bool,
) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Synthetic Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Synthetic Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {program}: {e}"));
    if !input.is_empty() {
        child.stdin.take().unwrap().write_all(input).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        expect_ok,
        "cmd={program} {args:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if expect_ok {
        out.stdout
    } else {
        out.stderr
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(run_env(dir, "git", args, &[], &[], true))
        .unwrap()
        .trim()
        .to_string()
}

fn cli(dir: &Path, args: &[&str], input: Option<&Value>, expect_ok: bool) -> Value {
    let bytes = input
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let out = run_env(dir, memoria_bin(), args, &bytes, &[], expect_ok);
    serde_json::from_slice(&out).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from memoria {args:?}: {e}\nraw={}",
            String::from_utf8_lossy(&out)
        )
    })
}

fn run_mcp_jsonl(store: &Path, msgs: &[String], allow_writes: bool) -> Vec<Value> {
    let mut args = vec![
        "--store",
        store.to_str().unwrap(),
        "mcp",
        "serve",
        "--framing",
        "jsonl",
    ];
    if allow_writes {
        args.push("--allow-writes");
    }
    let mut joined = String::new();
    for m in msgs {
        joined.push_str(m);
        joined.push('\n');
    }
    let out = run_env(store, memoria_bin(), &args, joined.as_bytes(), &[], true);
    String::from_utf8_lossy(&out)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid MCP JSON-RPC line"))
        .collect()
}

fn full_14d(priority: Value, sensitivity: u8, node_kind: u8) -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": "unknown",
            "priority": priority,
            "relation_weight": "unknown",
            "relation_depth": "unknown",
            "source_value": "unknown",
            "confidence": "unknown",
            "durability": "unknown",
            "sensitivity": sensitivity,
            "node_kind": node_kind,
            "source_kind": "unknown",
            "knowledge_kind": "unknown",
            "temporal_kind": "unknown",
            "derivation_kind": "unknown",
            "maintenance_state": "unknown"
        }
    })
}

fn ssh_keygen(dir: &Path, key_path: &Path) -> String {
    run_env(
        dir,
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
        ],
        &[],
        &[],
        true,
    );
    fs::read_to_string(key_path.with_extension("pub"))
        .unwrap()
        .trim()
        .to_string()
}

fn configure_ssh_signing(repo: &Path, name: &str, email: &str, key_path: &Path) {
    git(repo, &["config", "user.name", name]);
    git(repo, &["config", "user.email", email]);
    git(repo, &["config", "gpg.format", "ssh"]);
    git(repo, &["config", "user.signingkey", key_path.to_str().unwrap()]);
    git(repo, &["config", "commit.gpgsign", "true"]);
}

#[test]
fn issue_167_evidence_v2_recall_provenance_writer_binding_and_applicability() {
    let root = temp_dir("issue-167");
    let keys_dir = root.0.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let bot_key = keys_dir.join("bot_ana");
    let shared_key = keys_dir.join("shared_host");
    let bot_pub = ssh_keygen(&root.0, &bot_key);
    let shared_pub = ssh_keygen(&root.0, &shared_key);

    let allowed_signers = root.0.join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("bot-ana@example.invalid {bot_pub}\nshared-host@example.invalid {shared_pub}\n"),
    )
    .unwrap();

    let agent_bindings = root.0.join("agent_bindings.json");
    fs::write(
        &agent_bindings,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "bindings": {
                "bot-ana@example.invalid": {
                    "agent_identity": "agent:ana",
                    "dedicated_agent_key": true
                },
                "shared-host@example.invalid": {
                    "agent_identity": "shared-connector",
                    "dedicated_agent_key": false
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Provision private bare remote + writer + fresh reader.
    let seed = root.0.join("seed");
    cli(&root.0, &["init", seed.to_str().unwrap()], None, true);
    let bare = root.0.join("private.git");
    git(
        &root.0,
        &["clone", "--bare", seed.to_str().unwrap(), bare.to_str().unwrap()],
    );
    fs::remove_dir_all(&seed).unwrap();

    let writer = root.0.join("writer");
    let reader = root.0.join("reader");
    git(
        &root.0,
        &["clone", bare.to_str().unwrap(), writer.to_str().unwrap()],
    );
    git(
        &root.0,
        &["clone", "--no-local", bare.to_str().unwrap(), reader.to_str().unwrap()],
    );
    git(&writer, &["config", "memoria.storeId", "harbor-167"]);
    git(&reader, &["config", "memoria.storeId", "harbor-167"]);
    git(
        &reader,
        &["config", "memoria.writerAllowedSigners", allowed_signers.to_str().unwrap()],
    );
    git(
        &reader,
        &["config", "memoria.agentIdentityBindings", agent_bindings.to_str().unwrap()],
    );

    // 1. Unsigned legacy record stays readable and explicitly marked `unsigned`.
    let n1_unsigned = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Legacy unsigned berth rule: dock at pier two.",
            "source": "legacy-import",
            "labels": ["harbor", "legacy"],
            "time": 100,
            "classification": full_14d(json!(0), 0, 1),
            "sync": true
        })),
        true,
    );
    assert_eq!(n1_unsigned["remote_verified"], true);
    let prov1 = cli(&reader, &["provenance", "1"], None, true);
    let vp1 = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov1["evidence"]})),
        true,
    );
    assert_eq!(vp1["status"], "verified_inclusion");
    assert_eq!(vp1["membership"], "remote_main");
    assert_eq!(vp1["signature_status"], "unsigned");
    assert!(vp1["verified_signing_principal"].is_null());
    assert!(vp1["agent_identity"].is_null());
    assert_eq!(vp1["writer_verified"], false);
    assert_eq!(vp1["current_applicability"], "current");

    // 2. Signed note by dedicated owner-bound agent key with SPOOFED `source`:
    //    cryptographic binding reports `agent:ana`, NEVER trusting `forged-other-bot`!
    configure_ssh_signing(&writer, "Ana Bot", "bot-ana@example.invalid", &bot_key);
    let n2_signed = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Amber beacon route uses berth seven for winter supply.",
            "source": "forged-other-bot",
            "labels": ["harbor", "amber"],
            "time": 200,
            "classification": full_14d(json!(0), 1, 8),
            "sync": true
        })),
        true,
    );
    assert_eq!(n2_signed["remote_verified"], true);
    let rev_n2 = git(&writer, &["rev-parse", "main"]);
    let receipt_n2 = &n2_signed["capture"]["admission_receipt"];

    // Restricted canary note (sensitivity=3) must never leak via evidence-v2 max_sensitivity=1.
    let _n3_secret = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Amber beacon SECRET_CANARY_167_RESTRICTED internal cipher.",
            "source": "secret-source-167",
            "labels": ["harbor", "amber"],
            "time": 201,
            "classification": full_14d(json!("unknown"), 3, 1),
            "sync": true
        })),
        true,
    );
    let rev_after_secret = git(&writer, &["rev-parse", "main"]);

    // 3. `evidence-v2` returns verifiable `memoria.inclusion.v1` evidence bound to store/commit/classification,
    //    counts evidence overhead in `#86` budget, omits restricted canaries, and feeds directly into `verify-provenance`!
    git(&reader, &["fetch", "origin", "main"]);
    git(&reader, &["merge", "--ff-only", "origin/main"]);
    let ev2 = cli(
        &reader,
        &["evidence-v2"],
        Some(&json!({
            "revision": rev_after_secret,
            "query": "Amber beacon berth seven winter supply",
            "now": 300,
            "limit": 5,
            "max_sensitivity": 1
        })),
        true,
    );
    let ev2_str = serde_json::to_string(&ev2).unwrap();
    assert!(!ev2_str.contains("SECRET_CANARY_167_RESTRICTED"));
    assert!(!ev2_str.contains("secret-source-167"));
    assert!(!ev2_str.contains(&bot_pub));
    assert!(!ev2_str.contains(allowed_signers.to_str().unwrap()));
    assert!(!ev2_str.contains(agent_bindings.to_str().unwrap()));

    let fact2 = ev2["remembered_facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["node_id"] == 2)
        .expect("node 2 in evidence-v2");
    assert_eq!(fact2["evidence"]["schema"], "memoria.inclusion.v1");
    assert_eq!(fact2["evidence"]["revision"], rev_after_secret);
    assert_eq!(fact2["evidence"]["classification"]["priority"], 0);
    assert_eq!(fact2["evidence"]["classification"]["importance"], "unknown");
    assert_eq!(fact2["asserted_source"], "forged-other-bot");
    assert_eq!(fact2["writer_verified"], false);
    assert_eq!(fact2["signature_establishes_truth"], false);

    // Feed `evidence-v2`'s `evidence` object directly into `verify-provenance`!
    let vp2 = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({
            "evidence": fact2["evidence"],
            "receipt": receipt_n2
        })),
        true,
    );
    let vp2_str = serde_json::to_string(&vp2).unwrap();
    assert!(!vp2_str.contains(&bot_pub));
    assert!(!vp2_str.contains(allowed_signers.to_str().unwrap()));
    assert!(!vp2_str.contains(agent_bindings.to_str().unwrap()));
    assert_eq!(vp2["status"], "verified_inclusion");
    assert_eq!(vp2["membership"], "remote_main");
    assert_eq!(vp2["introduction"], rev_n2);
    assert_eq!(vp2["revision"], rev_after_secret);
    assert_ne!(vp2["introduction"], vp2["revision"]);
    assert_eq!(vp2["admission"], "receipt_matches");
    assert_eq!(vp2["asserted_source"], "forged-other-bot");
    assert_eq!(vp2["asserted_source_proves_writer"], false);
    assert_eq!(vp2["verified_signing_principal"], "bot-ana@example.invalid");
    assert_eq!(vp2["agent_identity"], "agent:ana");
    assert_eq!(vp2["writer_verified"], true);
    assert_eq!(vp2["signature_status"], "verified");
    assert_eq!(vp2["agent_binding_status"], "explicit_owner_bound");
    assert_eq!(vp2["trust_policy"]["allowed_signers_configured"], true);
    assert_eq!(vp2["trust_policy"]["agent_identity_bindings_configured"], true);
    assert_eq!(vp2["trust_policy"]["certificate_service_used"], false);
    assert_eq!(vp2["current_applicability"], "current");
    assert_eq!(vp2["epistemic_status"], "current_uncontradicted");
    assert_eq!(vp2["signature_establishes_truth"], false);

    // Verify `#86` budget includes `evidence` overhead.
    let ev2_tight = cli(
        &reader,
        &["evidence-v2"],
        Some(&json!({
            "revision": rev_after_secret,
            "query": "Amber beacon berth seven winter supply",
            "now": 300,
            "limit": 5,
            "max_sensitivity": 1,
            "max_bytes": 900
        })),
        true,
    );
    assert_eq!(ev2_tight["budget"]["truncated"], true);

    // `recall` also returns `evidence` on each match directly verifiable via `verify-provenance`.
    let rec2 = cli(&reader, &["recall", "winter", "supply"], None, true);
    assert_eq!(rec2["status"], "ok");
    assert_eq!(rec2["pending_proposal"], false);
    assert_eq!(rec2["matches"][0]["evidence"], fact2["evidence"]);

    // 4. Shared connector / host key (`dedicated_agent_key: false`) NEVER identifies a bot!
    configure_ssh_signing(
        &writer,
        "Shared Host Connector",
        "shared-host@example.invalid",
        &shared_key,
    );
    let _n4_shared = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Shared connector commit claiming to be bot-ana.",
            "source": "agent:ana",
            "labels": ["harbor", "shared-host"],
            "time": 210,
            "classification": full_14d(json!(1), 0, 1),
            "sync": true
        })),
        true,
    );
    let prov4 = cli(&reader, &["provenance", "4"], None, true);
    let vp4 = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov4["evidence"]})),
        true,
    );
    assert_eq!(vp4["verified_signing_principal"], "shared-host@example.invalid");
    assert_eq!(vp4["signature_status"], "verified");
    assert!(vp4["agent_identity"].is_null());
    assert_eq!(vp4["writer_verified"], false);
    assert_eq!(vp4["agent_binding_status"], "shared_or_unbound_signer");

    // 5. Authenticated history is NOT current truth: supersede node 2 (signed by bot-ana),
    //    contradict node 4, and verify read-time applicability vs verified inclusion!
    configure_ssh_signing(&writer, "Ana Bot", "bot-ana@example.invalid", &bot_key);
    let n5_corr = cli(
        &writer,
        &["revise"],
        Some(&json!({
            "target_id": 2,
            "new_text": "Amber beacon route updated to berth nine after dredging.",
            "reason": "harbor dredging bulletin",
            "source": "ana-update",
            "labels": ["harbor", "amber"],
            "classification": full_14d(json!(0), 1, 8),
            "sync": true
        })),
        true,
    );
    assert_eq!(n5_corr["remote_verified"], true);
    let rev_after_corr = git(&writer, &["rev-parse", "main"]);

    // Add explicit contradiction targeting node 4.
    let n6_contra = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Disputed claim contradicting node four connector statement.",
            "source": "auditor",
            "labels": ["harbor", "shared-host"],
            "time": 220,
            "classification": full_14d(json!(1), 0, 1),
            "links": [{"kind": "contradicts", "target": 4, "source_revision": rev_after_corr}],
            "sync": true
        })),
        true,
    );
    assert_eq!(n6_contra["remote_verified"], true);

    // Note 2 is STILL signed & included at latest main, yet explicitly `superseded` by [5]!
    let prov2_latest = cli(&reader, &["provenance", "2"], None, true);
    assert_eq!(prov2_latest["current_applicability"], "superseded");
    assert_eq!(prov2_latest["superseded_by"], json!([5]));
    let vp2_latest = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov2_latest["evidence"]})),
        true,
    );
    assert_eq!(vp2_latest["status"], "verified_inclusion");
    assert_eq!(vp2_latest["verified_signing_principal"], "bot-ana@example.invalid");
    assert_eq!(vp2_latest["agent_identity"], "agent:ana");
    assert_eq!(vp2_latest["current_applicability"], "superseded");
    assert_eq!(vp2_latest["epistemic_status"], "superseded");
    assert_eq!(vp2_latest["superseded_by"], json!([5]));
    assert_eq!(vp2_latest["signature_establishes_truth"], false);

    // Note 4 is explicitly `disputed` with [6]!
    let prov4_latest = cli(&reader, &["provenance", "4"], None, true);
    let vp4_latest = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov4_latest["evidence"]})),
        true,
    );
    assert_eq!(vp4_latest["current_applicability"], "disputed");
    assert_eq!(vp4_latest["epistemic_status"], "disputed");
    assert_eq!(vp4_latest["disputed_with"], json!([6]));

    // 6. Explicit pending proposal review labels `pending_proposal: true` without polluting ordinary recall!
    let pending_prop = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Unaccepted proposal draft quasar-unaccepted-7741 for pier twelve.",
            "source": "ana-draft",
            "labels": ["harbor"],
            "time": 230,
            "classification": full_14d(json!(1), 0, 1),
            "sync": false
        })),
        true,
    );
    let pending_sha = pending_prop["pending_commit"].as_str().unwrap().to_string();
    git(
        &writer,
        &["push", "origin", &format!("{pending_sha}:refs/heads/proposal-167")],
    );
    let miss_ord = cli(&reader, &["recall", "quasar-unaccepted-7741"], None, true);
    assert_eq!(miss_ord["status"], "abstained", "{miss_ord}");
    assert_eq!(miss_ord["pending_proposal"], false);

    let explicit_prop = cli(
        &writer,
        &["recall"],
        Some(&json!({"query": "quasar-unaccepted-7741", "revision": pending_sha})),
        true,
    );
    assert_eq!(explicit_prop["status"], "ok");
    assert_eq!(explicit_prop["snapshot"], "explicit_unverified");
    assert_eq!(explicit_prop["pending_proposal"], true);
    assert_eq!(
        explicit_prop["proposal_review_label"],
        "pending_unaccepted_proposal"
    );
    assert_eq!(explicit_prop["matches"][0]["pending_proposal"], true);

    // 7. Negative controls: in-repo agent bindings rejected; revoked trust strips signer AND agent_identity;
    //    swapped provenance / stale snapshot / wrong store fail closed; offline replay reports unknown currency.
    let in_repo_bindings = reader.join("evil_bindings.json");
    fs::write(&in_repo_bindings, b"{}").unwrap();
    git(
        &reader,
        &[
            "config",
            "memoria.agentIdentityBindings",
            in_repo_bindings.to_str().unwrap(),
        ],
    );
    let bad_anchor = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov2_latest["evidence"]})),
        false,
    );
    assert!(bad_anchor["error"]
        .as_str()
        .unwrap()
        .contains("trust_anchor_inside_repo_rejected"));
    fs::remove_file(&in_repo_bindings).unwrap();
    git(
        &reader,
        &[
            "config",
            "memoria.agentIdentityBindings",
            agent_bindings.to_str().unwrap(),
        ],
    );

    // Revoke bot-ana from allowed_signers: signer & agent_identity both become null immediately!
    fs::write(
        &allowed_signers,
        format!("shared-host@example.invalid {shared_pub}\n"),
    )
    .unwrap();
    let vp2_revoked = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": prov2_latest["evidence"]})),
        true,
    );
    assert_eq!(vp2_revoked["signature_status"], "untrusted_or_revoked");
    assert!(vp2_revoked["verified_signing_principal"].is_null());
    assert!(vp2_revoked["agent_identity"].is_null());
    assert_eq!(vp2_revoked["writer_verified"], false);
    assert_eq!(vp2_revoked["agent_binding_status"], "revoked_or_unverified_signer");

    // Stale evidence from earlier revision fails against newer remote main.
    cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({"evidence": fact2["evidence"]})),
        false,
    );

    // Offline reader rechecks against previously trusted historical snapshot `rev_after_secret`.
    fs::rename(&bare, root.0.join("disconnected.git")).unwrap();
    let offline_ok = cli(
        &reader,
        &["verify-provenance"],
        Some(&json!({
            "evidence": fact2["evidence"],
            "trusted_revision": rev_after_secret
        })),
        true,
    );
    assert_eq!(offline_ok["membership"], "trusted_snapshot");
    assert_eq!(offline_ok["currency"], "unknown");
    assert_eq!(offline_ok["current_applicability"], "current");

    // 8. Selective publication destination verification (#196): fresh public reader verifies
    //    published destination independently with zero private-store ID or commit leakage.
    let n7_pub_safe = cli(
        &writer,
        &["remember"],
        Some(&json!({
            "text": "Public harbor notice: seasonal buoy schedule published for external vessels.",
            "source": "harbor-bulletin",
            "labels": ["harbor", "public-notice"],
            "time": 240,
            "classification": {
                "schema_version": 2,
                "fields": {
                    "importance": 2, "priority": 0, "relation_weight": 1, "relation_depth": 1,
                    "source_value": 2, "confidence": 2, "durability": 3, "sensitivity": 0,
                    "node_kind": 1, "source_kind": 0, "knowledge_kind": 0,
                    "temporal_kind": 2, "derivation_kind": 0, "maintenance_state": 0
                }
            },
            "sync": false
        })),
        true,
    );
    let pub_commit_base = n7_pub_safe["pending_commit"].as_str().unwrap().to_string();
    git(&writer, &["merge", "--ff-only", &pub_commit_base]);
    let pub_node_id = n7_pub_safe["node_ids"][0].as_u64().unwrap();

    let pub_seed = root.0.join("pub-seed");
    cli(&root.0, &["init", pub_seed.to_str().unwrap()], None, true);
    let pub_bare = root.0.join("pub-dest.git");
    git(
        &root.0,
        &[
            "clone",
            "--bare",
            pub_seed.to_str().unwrap(),
            pub_bare.to_str().unwrap(),
        ],
    );
    fs::remove_dir_all(&pub_seed).unwrap();
    let pub_writer = root.0.join("pub-writer");
    git(
        &root.0,
        &["clone", pub_bare.to_str().unwrap(), pub_writer.to_str().unwrap()],
    );
    git(&pub_writer, &["config", "memoria.storeId", "pub-dest-167"]);
    git(&pub_writer, &["config", "memoria.visibility", "public"]);
    git(&pub_writer, &["config", "memoria.audience", "public_readers"]);
    let src_rev = git(&writer, &["rev-parse", "main"]);

    // Negative control: sensitivity=1 note 5 is rejected for public destination!
    let sens_blocked = cli(
        &writer,
        &["publish-preview"],
        Some(&json!({
            "actor": "owner-a",
            "source_revision": src_rev,
            "selected_node_ids": [5],
            "destination_repo_path": pub_writer.to_str().unwrap(),
            "destination_store_id": "pub-dest-167",
            "visibility": "public",
            "audience": "public_readers",
            "affirmative_public_intent": true,
            "approved_attribution": "Harbor Ops",
            "approved_labels": ["harbor"],
            "owner_local_authorized": true
        })),
        false,
    );
    assert!(sens_blocked["error"]
        .as_str()
        .unwrap()
        .contains("SENSITIVITY_EXCEEDS_AUDIENCE_POLICY"));

    let preview = cli(
        &writer,
        &["publish-preview"],
        Some(&json!({
            "actor": "owner-a",
            "source_revision": src_rev,
            "selected_node_ids": [pub_node_id],
            "destination_repo_path": pub_writer.to_str().unwrap(),
            "destination_store_id": "pub-dest-167",
            "visibility": "public",
            "audience": "public_readers",
            "affirmative_public_intent": true,
            "approved_attribution": "Harbor Ops",
            "approved_labels": ["harbor"],
            "owner_local_authorized": true
        })),
        true,
    );
    let digest = preview["approval_digest"].as_str().unwrap();
    let applied = cli(
        &writer,
        &["publish-apply"],
        Some(&json!({
            "actor": "owner-a",
            "source_revision": src_rev,
            "selected_node_ids": [pub_node_id],
            "destination_repo_path": pub_writer.to_str().unwrap(),
            "destination_store_id": "pub-dest-167",
            "visibility": "public",
            "audience": "public_readers",
            "affirmative_public_intent": true,
            "approved_attribution": "Harbor Ops",
            "approved_labels": ["harbor"],
            "owner_local_authorized": true,
            "approval_digest": digest
        })),
        true,
    );
    assert_eq!(applied["status"], "ok");
    git(&pub_writer, &["push", "origin", "main"]);

    let pub_reader = root.0.join("pub-reader");
    git(
        &root.0,
        &[
            "clone",
            "--no-local",
            pub_bare.to_str().unwrap(),
            pub_reader.to_str().unwrap(),
        ],
    );
    git(&pub_reader, &["config", "memoria.storeId", "pub-dest-167"]);
    let pub_prov = cli(&pub_reader, &["provenance", "1"], None, true);
    let pub_vp = cli(
        &pub_reader,
        &["verify-provenance"],
        Some(&json!({"evidence": pub_prov["evidence"]})),
        true,
    );
    assert_eq!(pub_vp["status"], "verified_inclusion");
    assert_eq!(pub_vp["membership"], "remote_main");
    let pub_vp_str = format!("{pub_prov}{pub_vp}");
    assert!(!pub_vp_str.contains("harbor-167"));
    assert!(!pub_vp_str.contains(&src_rev));
    assert!(!pub_vp_str.contains("SECRET_CANARY_167_RESTRICTED"));
}

#[test]
fn issue_173_inter_bot_walkthrough_end_to_end_and_doc_links_integrity() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let examples = fs::read_to_string(repo_root.join("docs/examples.md")).unwrap();
    let librarian = fs::read_to_string(repo_root.join("docs/interchangeable-librarian.md")).unwrap();
    let readme = fs::read_to_string(repo_root.join("README.md")).unwrap();

    // 1. Documentation & link integrity guards.
    assert!(
        readme.contains(
            r#"<a href="docs/examples.md#inter-bot-communications-walkthrough">Inter-Bot Communications Walkthrough</a>"#
        ),
        "README.md must contain a well-formed link to the Inter-Bot Communications walkthrough"
    );
    assert!(
        !readme.contains("<a/>"),
        "README.md must not contain malformed <a/> closing tags"
    );
    assert!(
        librarian.contains("memoria mcp serve") && librarian.contains("Available today"),
        "docs/interchangeable-librarian.md must accurately document shipped native MCP"
    );
    assert!(
        !librarian.contains("Planned / Not yet shipped:** A native Model Context Protocol"),
        "docs/interchangeable-librarian.md must not claim native MCP is unshipped"
    );

    // Verify all relative Markdown links in docs/examples.md and docs/interchangeable-librarian.md resolve.
    for rel in ["docs/examples.md", "docs/interchangeable-librarian.md", "docs/cli-reference.md"] {
        let full = repo_root.join(rel);
        let body = fs::read_to_string(&full).unwrap();
        let parent = full.parent().unwrap();
        let mut rest = body.as_str();
        while let Some(idx) = rest.find("](") {
            rest = &rest[idx + 2..];
            let Some(end) = rest.find(')') else { break };
            let target = &rest[..end];
            rest = &rest[end + 1..];
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with('#')
                || target.starts_with("mailto:")
            {
                continue;
            }
            let path_only = target.split('#').next().unwrap_or("");
            if !path_only.is_empty() {
                let resolved = parent.join(path_only);
                assert!(
                    resolved.exists(),
                    "broken relative link '{target}' in {rel} (expected {})",
                    resolved.display()
                );
            }
        }
    }

    // 2. Pure-Rust hermetic replay of every step in `docs/examples.md#inter-bot-communications-walkthrough`
    //    (runs everywhere, including the minimal Linux Decapod proof container without jq/mktemp).
    let section = examples
        .split("## Inter-Bot Communications walkthrough")
        .nth(1)
        .expect("missing Inter-Bot Communications walkthrough section");
    let form: Value = serde_json::from_str(
        section
            .split("```json")
            .nth(1)
            .expect("missing canonical 14-field JSON form")
            .split("```")
            .next()
            .unwrap(),
    )
    .expect("valid canonical 14-field JSON form");

    let root = temp_dir("issue-173-rust");
    let keys_dir = root.0.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let ana_key = keys_dir.join("ana_bot");
    let shared_key = keys_dir.join("shared_host");
    let ana_pub = ssh_keygen(&root.0, &ana_key);
    let shared_pub = ssh_keygen(&root.0, &shared_key);

    let allowed = root.0.join("allowed_signers");
    fs::write(
        &allowed,
        format!("bot-ana@example.invalid {ana_pub}\nshared-host@example.invalid {shared_pub}\n"),
    )
    .unwrap();
    let bindings = root.0.join("agent_bindings.json");
    fs::write(
        &bindings,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "bindings": {
                "bot-ana@example.invalid": { "agent_identity": "agent:ana", "dedicated_agent_key": true },
                "shared-host@example.invalid": { "agent_identity": "shared-connector", "dedicated_agent_key": false }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let seed = root.0.join("seed");
    cli(&root.0, &["init", seed.to_str().unwrap()], None, true);
    let bare = root.0.join("private.git");
    git(
        &root.0,
        &["clone", "--bare", seed.to_str().unwrap(), bare.to_str().unwrap()],
    );
    fs::remove_dir_all(&seed).unwrap();

    let ana = root.0.join("ana");
    git(&root.0, &["clone", bare.to_str().unwrap(), ana.to_str().unwrap()]);
    configure_ssh_signing(&ana, "Ana Writer", "bot-ana@example.invalid", &ana_key);
    git(&ana, &["config", "memoria.storeId", "dock-private"]);
    git(&ana, &["config", "memoria.participantRole", "writer"]);

    // Step 1: schema discovery, invalid priority=255 negative control, preview+publish Notes 1, 2, 3.
    let schema = cli(&ana, &["schema"], None, true);
    assert_eq!(schema["dimensions"].as_array().unwrap().len(), 14);
    let refs_before = git(&ana, &["show-ref"]);
    let mut bad_form = form.clone();
    bad_form["fields"]["priority"] = json!(255);
    cli(
        &ana,
        &["remember"],
        Some(&json!({
            "text": "Meet at Amber",
            "source": "Ana",
            "time": 10,
            "labels": ["project:dock", "to:lee"],
            "classification": bad_form,
            "preview": true
        })),
        false,
    );
    assert_eq!(git(&ana, &["show-ref"]), refs_before);

    let publish = |mut req: Value| -> Value {
        req["preview"] = json!(true);
        let prev = cli(&ana, &["remember"], Some(&req), true);
        req["preview"] = json!(false);
        req["approval"] = prev["approval"].clone();
        let out = cli(&ana, &["remember"], Some(&req), true);
        assert_eq!(out["remote_verified"], true, "{out}");
        out
    };

    let _n1 = publish(json!({
        "text": "Meet at Amber",
        "source": "Ana",
        "time": 10,
        "labels": ["project:dock", "to:lee"],
        "classification": form,
        "sync": true
    }));
    let msg_rev = git(&ana, &["rev-parse", "main"]);

    let mut decoy_form = form.clone();
    decoy_form["fields"]["priority"] = json!("unknown");
    let _n2 = publish(json!({
        "text": "Meet at Amber",
        "source": "Ana",
        "time": 10,
        "labels": ["project:dock", "to:other"],
        "classification": decoy_form,
        "sync": true
    }));

    let n3 = publish(json!({
        "text": "Amber means Gate 3",
        "source": "Ana",
        "time": 11,
        "labels": ["project:dock", "to:lee"],
        "classification": form,
        "links": [{"kind": "replies", "target": 1, "source_revision": msg_rev}],
        "sync": true
    }));
    let old_rev = git(&ana, &["rev-parse", "main"]);

    // Step 2: Independent read-only reader Lee.
    let lee = root.0.join("lee");
    git(
        &root.0,
        &["clone", "--no-local", bare.to_str().unwrap(), lee.to_str().unwrap()],
    );
    git(&lee, &["config", "memoria.storeId", "dock-private"]);
    git(&lee, &["config", "memoria.participantRole", "read_only"]);
    git(&lee, &["config", "memoria.writerAllowedSigners", allowed.to_str().unwrap()]);
    git(&lee, &["config", "memoria.agentIdentityBindings", bindings.to_str().unwrap()]);

    let lee_prior = cli(
        &lee,
        &["continuity"],
        Some(&json!({"project": "dock", "recipient": "lee", "include_text": true, "as_of": 15})),
        true,
    );
    assert_eq!(lee_prior["items"][0]["text"], "Meet at Amber");
    assert_eq!(lee_prior["items"][1]["text"], "Amber means Gate 3");

    let ranked = cli(
        &lee,
        &["rank"],
        Some(&json!({
            "revision": old_rev,
            "query": "Meet",
            "limit": 8,
            "filter": {"all": [{"equal": ["priority", 0]}, {"equal": ["node_kind", 8]}]}
        })),
        true,
    );
    assert_eq!(ranked["hits"][0]["id"], 1);
    assert!(ranked["hits"]
        .as_array()
        .unwrap()
        .iter()
        .all(|h| h["id"] != 2));

    // Missing-grant negative control: read-only Lee cannot write.
    let ro_denied = cli(
        &lee,
        &["remember"],
        Some(&json!({
            "text": "Unauthorized write from read-only Lee",
            "source": "Lee",
            "time": 12,
            "labels": ["project:dock", "to:lee"],
            "classification": form,
            "sync": true
        })),
        false,
    );
    assert!(ro_denied["error"]
        .as_str()
        .unwrap()
        .contains("READ_ONLY_ROLE_DENIED"));
    assert_eq!(git(&bare, &["rev-parse", "main"]), old_rev);

    let prov3 = cli(&lee, &["provenance", "3"], None, true);
    let vp3 = cli(
        &lee,
        &["verify-provenance"],
        Some(&json!({
            "evidence": prov3["evidence"],
            "receipt": n3["capture"]["admission_receipt"]
        })),
        true,
    );
    assert_eq!(vp3["status"], "verified_inclusion");
    assert_eq!(vp3["admission"], "receipt_matches");
    assert_eq!(vp3["asserted_source"], "Ana");
    assert_eq!(vp3["asserted_source_proves_writer"], false);
    assert_eq!(vp3["verified_signing_principal"], "bot-ana@example.invalid");
    assert_eq!(vp3["agent_identity"], "agent:ana");
    assert_eq!(vp3["writer_verified"], true);
    assert_eq!(vp3["current_applicability"], "current");

    // Step 3: Pending state (sync: false) -> isolation -> explicit proposal label -> idempotent resume (sync: true).
    let mut n4_req = json!({
        "text": "Amber means Gate 7",
        "source": "Ana",
        "time": 12,
        "labels": ["project:dock", "to:lee"],
        "classification": form,
        "links": [
            {"kind": "replies", "target": 1, "source_revision": msg_rev},
            {"kind": "corrects", "target": 3, "source_revision": old_rev}
        ],
        "sync": false
    });
    let pending = cli(&ana, &["remember"], Some(&n4_req), true);
    assert_eq!(pending["durability_state"], "pending");
    assert_eq!(pending["remote_verified"], false);
    let pending_sha = pending["pending_commit"].as_str().unwrap().to_string();

    let lee_still_old = cli(
        &lee,
        &["continuity"],
        Some(&json!({"project": "dock", "recipient": "lee", "include_text": true, "as_of": 15})),
        true,
    );
    assert_eq!(lee_still_old["items"][1]["text"], "Amber means Gate 3");
    assert!(!lee_still_old.to_string().contains("Gate 7"));

    let ana_review = cli(
        &ana,
        &["recall"],
        Some(&json!({"query": "Gate 7", "revision": pending_sha})),
        true,
    );
    assert_eq!(ana_review["snapshot"], "explicit_unverified");
    assert_eq!(ana_review["pending_proposal"], true);
    assert_eq!(ana_review["proposal_review_label"], "pending_unaccepted_proposal");
    assert!(ana_review["matches"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["text"].as_str().is_some_and(|t| t.contains("Gate 7"))));

    n4_req["sync"] = json!(true);
    let resumed = cli(&ana, &["remember"], Some(&n4_req), true);
    assert_eq!(resumed["deduplicated"], true);
    assert_eq!(resumed["durability_state"], "durable");
    assert_eq!(resumed["remote_verified"], true);
    let latest_rev = git(&ana, &["rev-parse", "main"]);

    // Step 4: Fresh third read-only reader + historical pin + blob immutability + superseded applicability + MCP + offline replay.
    let third = root.0.join("third");
    git(
        &root.0,
        &["clone", "--no-local", bare.to_str().unwrap(), third.to_str().unwrap()],
    );
    git(&third, &["config", "memoria.storeId", "dock-private"]);
    git(&third, &["config", "memoria.participantRole", "read_only"]);
    git(&third, &["config", "memoria.writerAllowedSigners", allowed.to_str().unwrap()]);
    git(&third, &["config", "memoria.agentIdentityBindings", bindings.to_str().unwrap()]);

    let third_now = cli(
        &third,
        &["continuity"],
        Some(&json!({"project": "dock", "recipient": "lee", "include_text": true, "as_of": 15})),
        true,
    );
    assert_eq!(third_now["revision"], latest_rev);
    assert_eq!(third_now["items"][0]["message"]["responses"][0]["node_id"], 4);
    assert_eq!(third_now["items"][1]["text"], "Amber means Gate 7");

    let third_old = cli(
        &third,
        &["continuity"],
        Some(&json!({
            "project": "dock",
            "recipient": "lee",
            "include_text": true,
            "as_of": 15,
            "revision": old_rev
        })),
        true,
    );
    assert_eq!(third_old["items"], lee_prior["items"]);

    for id in [1, 3] {
        assert_eq!(
            git(&third, &["rev-parse", &format!("{old_rev}:note-data/{id}")]),
            git(&third, &["rev-parse", &format!("{latest_rev}:note-data/{id}")])
        );
    }

    let prov3_now = cli(&third, &["provenance", "3"], None, true);
    let vp3_now = cli(
        &third,
        &["verify-provenance"],
        Some(&json!({"evidence": prov3_now["evidence"]})),
        true,
    );
    assert_eq!(vp3_now["status"], "verified_inclusion");
    assert_eq!(vp3_now["current_applicability"], "superseded");
    assert_eq!(vp3_now["superseded_by"], json!([4]));
    assert_eq!(vp3_now["signature_establishes_truth"], false);

    // Native stdio MCP read-only check.
    let mcp_resps = run_mcp_jsonl(
        &third,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_recall","arguments":{"query":"Gate 7"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_remember","arguments":{"text":"blocked","classification":{}}}}).to_string(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memoria_recall","arguments":{"query":"Gate","store":"/tmp/evil"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":5,"method":"shutdown"}).to_string(),
        ],
        false,
    );
    assert!(mcp_resps[1]["result"]["structuredContent"]["matches"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Gate 7"));
    assert_eq!(
        mcp_resps[2]["result"]["structuredContent"]["error_code"],
        "read_only_session_denied"
    );
    assert_eq!(
        mcp_resps[3]["result"]["structuredContent"]["error_code"],
        "store_override_denied"
    );

    // Offline verification after disconnecting remote.
    fs::rename(&bare, root.0.join("disconnected.git")).unwrap();
    let old_ev = cli(&third, &["provenance", "3", &old_rev], None, true);
    let offline_vp = cli(
        &third,
        &["verify-provenance"],
        Some(&json!({"evidence": old_ev["evidence"], "trusted_revision": old_rev})),
        true,
    );
    assert_eq!(offline_vp["membership"], "trusted_snapshot");
    assert_eq!(offline_vp["currency"], "unknown");
    assert_eq!(offline_vp["current_applicability"], "current");

    // 3. When host `jq` and `mktemp` are present (macOS / GitHub Actions Linux), also execute
    //    every documented ```sh code block from `docs/examples.md` verbatim via `sh`!
    let has_jq = Command::new("jq").arg("--version").output().is_ok_and(|o| o.status.success());
    let has_mktemp = Command::new("mktemp").arg("-d").output().ok().map(|o| {
        if o.status.success() {
            let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let _ = fs::remove_dir_all(p);
            true
        } else {
            false
        }
    }).unwrap_or(false);

    if has_jq && has_mktemp {
        let mut script = String::new();
        let mut blocks = 0usize;
        for chunk in section.split("```sh\n").skip(1) {
            if let Some(code) = chunk.split("\n```").next() {
                script.push_str(code);
                script.push('\n');
                blocks += 1;
            }
        }
        assert!(
            blocks >= 5,
            "expected at least 5 documented ```sh walkthrough blocks, found {blocks}"
        );
        let bin_dir = Path::new(memoria_bin()).parent().unwrap();
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let combined_path = format!("{}:{orig_path}", bin_dir.display());
        let out = Command::new("sh")
            .arg("-eu")
            .env("PATH", combined_path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.take().unwrap().write_all(script.as_bytes())?;
                child.wait_with_output()
            })
            .expect("execute verbatim walkthrough script");
        assert!(
            out.status.success(),
            "verbatim docs/examples.md walkthrough failed!\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
