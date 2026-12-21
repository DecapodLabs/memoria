//! Integration tests for #112 (conversation & turn provenance capture) and
//! #113 (symptom-to-conversation recall) across both the `memoria` CLI and
//! embedded `memoria-core::MemoriaEngine`.

use memoria::{
    conversation_recall::{ConversationRecallRequest, QueryIntent},
    engine::MemoriaEngine,
    provenance::{
        sanitize_source_url, CaptureMode, ContextCompleteness, ConversationCaptureRequest,
        ConversationNoteInput, EpistemicRole, SourceAccessState, TurnExcerpt, TurnSpan,
        UrlCredentialPolicy,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::SystemTime,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_repo(tag: &str) -> Fixture {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-112-113-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    git(&p, &["init", "-q", "-b", "main"]);
    git(&p, &["config", "user.name", "Memoria Test"]);
    git(&p, &["config", "user.email", "test@example.invalid"]);
    fs::write(p.join("README.md"), "# Memoria Test Repo\n").unwrap();
    git(&p, &["add", "README.md"]);
    git(&p, &["commit", "-qm", "init"]);
    Fixture(p)
}

fn run(path: &Path, program: &str, args: &[&str], input: &[u8], ok: bool) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        ok,
        "cmd={program} {args:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if ok {
        out.stdout
    } else {
        out.stderr
    }
}

fn git(path: &Path, args: &[&str]) -> String {
    String::from_utf8(run(path, "git", args, &[], true))
        .unwrap()
        .trim()
        .to_string()
}

fn cli(path: &Path, args: &[&str], body: Option<Value>, ok: bool) -> Value {
    let input = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let out = run(path, env!("CARGO_BIN_EXE_memoria"), args, &input, ok);
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn url_credential_rejection_and_stripping() {
    // Reject embedded credentials by default.
    assert!(sanitize_source_url(
        "https://alice:supersecret@chat.example.com/c/123",
        UrlCredentialPolicy::Reject
    )
    .is_err());

    // Strip mode removes userinfo AND secret query params.
    let (clean, redacted) = sanitize_source_url(
        "https://alice:supersecret@chat.example.com/c/123?tab=2&token=tok_live_999&api_key=sk-123#section",
        UrlCredentialPolicy::Strip,
    )
    .unwrap();
    assert!(redacted);
    assert_eq!(clean, "https://chat.example.com/c/123?tab=2#section");
    assert!(!clean.contains("supersecret"));
    assert!(!clean.contains("tok_live_999"));
    assert!(!clean.contains("sk-123"));

    // Reject disallowed schemes.
    assert!(sanitize_source_url("javascript:alert(1)", UrlCredentialPolicy::Strip).is_err());
    assert!(sanitize_source_url("file:///etc/passwd", UrlCredentialPolicy::Strip).is_err());
}

#[test]
fn provenance_capture_dedup_edits_branches_titles_and_datagram_cap() {
    let fx = temp_repo("prov-112");
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let base = engine.head_oid().unwrap();

    // 1. Capture a note with full provenance, offline excerpt, and >240-byte payload (preserving 256-byte wire cap).
    let long_summary = format!(
        "Diagnosed double charge after timeout: payment worker retried after an expired idempotency window of 60s. {}",
        "Detail ".repeat(40)
    );
    assert!(long_summary.len() > 240);

    let req1 = ConversationCaptureRequest {
        version: 2,
        base: base.clone(),
        branch: "prov-b1".into(),
        notes: vec![ConversationNoteInput {
            id: None,
            payload: long_summary.clone(),
            conversation_id: "conv-100".into(),
            client_kind: "claude_code".into(),
            client_ref: Some("session-abc".into()),
            source_url: Some("https://chat.example.com/c/conv-100?token=secret123&view=full".into()),
            url_credential_policy: UrlCredentialPolicy::Reject,
            title: Some("Billing Investigation".into()),
            branch_id: Some("main-thread".into()),
            turn_span: Some(TurnSpan {
                start_turn: 4,
                end_turn: 7,
                turn_ids: vec!["t4".into(), "t5".into(), "t6".into(), "t7".into()],
                char_start: None,
                char_end: None,
                edit_revision: Some(1),
                branch_id: Some("main-thread".into()),
            }),
            source_revision: Some("rev-1".into()),
            available_time: Some("2026-06-15T14:30:00Z".into()),
            epistemic_role: EpistemicRole::VerifiedResolution,
            capture_mode: CaptureMode::OfflineExcerpt,
            access_state: SourceAccessState::Available,
            excerpts: vec![TurnExcerpt {
                turn_index: 5,
                turn_id: Some("t5".into()),
                speaker: "assistant".into(),
                text: "Root cause: retry after an expired idempotency window caused duplicate capture.".into(),
                timestamp: Some("2026-06-15T14:31:00Z".into()),
                edit_revision: Some(1),
                branch_id: Some("main-thread".into()),
            }],
            labels: vec!["billing".into(), "incident".into()],
            sensitivity: Some(1),
            supersedes_note_id: None,
            project: Some("checkout-api".into()),
            edges: Vec::new(),
        }],
    };
    let r1 = engine.capture_conversation_notes(&req1).unwrap();
    assert_eq!(r1["status"], "captured");
    assert_eq!(r1["captured_count"], 1);
    assert_eq!(r1["deduplicated_count"], 0);
    let c1 = r1["commit"].as_str().unwrap().to_owned();
    let n1 = r1["captured"][0]["node_id"].as_u64().unwrap() as u32;

    // Verify wire datagram is <= 256 bytes and auxiliary holds full long_body + sanitized URL.
    let raw_node = git(&fx.0, &["cat-file", "-s", &format!("{c1}:note-data/{n1}")]);
    let byte_len: usize = raw_node.parse().unwrap();
    assert!(byte_len <= 256, "wire datagram exceeded 256 bytes: {byte_len}");

    let aux = engine.read_auxiliary(&c1, n1).unwrap().unwrap();
    assert_eq!(aux.long_body.as_deref(), Some(long_summary.trim()));
    let prov = engine.read_provenance(&c1, n1).unwrap().unwrap();
    assert_eq!(prov.source_url.as_deref(), Some("https://chat.example.com/c/conv-100?view=full"));
    assert!(prov.source_url_redacted);
    assert_eq!(prov.context_completeness, ContextCompleteness::Complete);
    assert!(prov.untrusted_data);

    // 2. Exact replay MUST deduplicate with zero duplicate notes!
    git(&fx.0, &["checkout", "-q", "-B", "main", &c1]);
    let mut replay = req1.clone();
    replay.base = c1.clone();
    replay.branch = "prov-replay".into();
    let r_replay = engine.capture_conversation_notes(&replay).unwrap();
    assert_eq!(r_replay["status"], "deduplicated_noop");
    assert_eq!(r_replay["captured_count"], 0);
    assert_eq!(r_replay["deduplicated_count"], 1);
    assert_eq!(r_replay["deduplicated"][0]["existing_node_id"], n1);

    // 3. Overlapping span, edited turn, conversation branch, identical title on different client,
    //    and absent-context reference-only capture MUST all be preserved as distinct occurrences!
    let req_distinct = ConversationCaptureRequest {
        version: 2,
        base: c1.clone(),
        branch: "prov-distinct".into(),
        notes: vec![
            // Overlapping turn span (turns 6..9 overlaps 4..7)
            ConversationNoteInput {
                turn_span: Some(TurnSpan {
                    start_turn: 6,
                    end_turn: 9,
                    turn_ids: vec!["t6".into(), "t9".into()],
                    char_start: None,
                    char_end: None,
                    edit_revision: Some(1),
                    branch_id: Some("main-thread".into()),
                }),
                payload: "Follow-up span confirming idempotency TTL extended to 24h.".into(),
                ..req1.notes[0].clone()
            },
            // Edited turn (edit_revision = 2)
            ConversationNoteInput {
                turn_span: Some(TurnSpan {
                    start_turn: 4,
                    end_turn: 7,
                    turn_ids: vec!["t4".into(), "t5".into()],
                    char_start: None,
                    char_end: None,
                    edit_revision: Some(2),
                    branch_id: Some("main-thread".into()),
                }),
                source_revision: Some("rev-2".into()),
                ..req1.notes[0].clone()
            },
            // Separate branch in same conversation
            ConversationNoteInput {
                branch_id: Some("alt-branch-b".into()),
                payload: "Alternative branch explored webhook deduplication.".into(),
                epistemic_role: EpistemicRole::Hypothesis,
                ..req1.notes[0].clone()
            },
            // Identical title in a different client (`chatgpt`)
            ConversationNoteInput {
                client_kind: "chatgpt".into(),
                conversation_id: "conv-100".into(),
                title: Some("Billing Investigation".into()),
                payload: "Separate ChatGPT discussion with identical title.".into(),
                epistemic_role: EpistemicRole::OriginalStatement,
                ..req1.notes[0].clone()
            },
            // Reference-only capture with absent context (missing turn_span, time, url, title, client_ref)
            ConversationNoteInput {
                id: None,
                payload: "Reference-only billing note without transcript or timestamps.".into(),
                conversation_id: "conv-minimal".into(),
                client_kind: "claude_desktop".into(),
                client_ref: None,
                source_url: None,
                url_credential_policy: UrlCredentialPolicy::Reject,
                title: None,
                branch_id: None,
                turn_span: None,
                source_revision: None,
                available_time: None,
                epistemic_role: EpistemicRole::OriginalStatement,
                capture_mode: CaptureMode::ReferenceOnly,
                access_state: SourceAccessState::Unavailable,
                excerpts: vec![TurnExcerpt {
                    turn_index: 1,
                    turn_id: None,
                    speaker: "user".into(),
                    text: "Should be omitted in ReferenceOnly mode".into(),
                    timestamp: None,
                    edit_revision: None,
                    branch_id: None,
                }],
                labels: vec![],
                sensitivity: Some(1),
                supersedes_note_id: None,
                project: None,
                edges: vec![],
            },
        ],
    };
    let r2 = engine.capture_conversation_notes(&req_distinct).unwrap();
    assert_eq!(r2["captured_count"], 5);
    let c2 = r2["commit"].as_str().unwrap();

    // Verify ReferenceOnly note stripped excerpts and marked ContextCompleteness::Absent.
    let min_id = r2["captured"][4]["node_id"].as_u64().unwrap() as u32;
    let min_prov = engine.read_provenance(c2, min_id).unwrap().unwrap();
    assert_eq!(min_prov.capture_mode, CaptureMode::ReferenceOnly);
    assert!(min_prov.excerpts.is_empty());
    assert_eq!(min_prov.context_completeness, ContextCompleteness::Absent);
    assert!(min_prov.missing_fields.contains(&"turn_span".to_string()));
    assert!(min_prov.missing_fields.contains(&"available_time".to_string()));
    assert!(min_prov.missing_fields.contains(&"source_url".to_string()));
}

#[test]
fn symptom_recall_billing_example_grouping_intents_access_and_archive() {
    let fx = temp_repo("recall-113");
    let base = git(&fx.0, &["rev-parse", "HEAD"]);

    // Capture via `memoria capture-provenance` CLI to test production CLI path!
    let cap = cli(
        &fx.0,
        &["capture-provenance"],
        Some(json!({
            "version": 2,
            "base": base,
            "branch": "seed-recall",
            "notes": [
                // 1. Discarded hypothesis about billing (will be superseded)
                {
                    "id": 1,
                    "payload": "Initial billing hypothesis: thought duplicate charges came from webhook worker firing twice.",
                    "conversation_id": "conv-billing-discarded",
                    "client_kind": "chatgpt",
                    "title": "Billing duplicate charges theory",
                    "turn_span": {"start_turn": 1, "end_turn": 3},
                    "source_revision": "rev-1",
                    "available_time": "2026-01-10T10:00:00Z",
                    "epistemic_role": "hypothesis",
                    "capture_mode": "offline_excerpt",
                    "access_state": "available",
                    "excerpts": [{"turn_index": 2, "speaker": "assistant", "text": "Maybe the webhook fired twice on billing events."}],
                    "project": "checkout-api"
                },
                // 2. Canonical #113 diagnostic exchange ("retry after an expired idempotency window")
                {
                    "id": 2,
                    "payload": "Root cause confirmed: payment gateway retry after an expired idempotency window created duplicate charges.",
                    "conversation_id": "conv-billing-diag",
                    "client_kind": "claude_code",
                    "title": "Checkout incident follow-up",
                    "source_url": "https://chat.example.com/c/conv-billing-diag",
                    "turn_span": {"start_turn": 4, "end_turn": 7},
                    "source_revision": "rev-diag-1",
                    "available_time": "2026-01-12T15:00:00Z",
                    "epistemic_role": "verified_resolution",
                    "capture_mode": "offline_excerpt",
                    "access_state": "available",
                    "supersedes_note_id": 1,
                    "excerpts": [{
                        "turn_index": 5,
                        "speaker": "assistant",
                        "text": "The client retried after an expired idempotency window following a 30s gateway timeout."
                    }],
                    "project": "checkout-api"
                },
                // 3..6. Four repeated summaries of a noisy unrelated billing thread (must NOT crowd out conv-billing-diag!)
                {
                    "id": 3,
                    "payload": "Billing dashboard export summary note 1: monthly billing CSV format.",
                    "conversation_id": "conv-billing-noise",
                    "client_kind": "chatgpt",
                    "title": "Billing notes",
                    "turn_span": {"start_turn": 1, "end_turn": 2},
                    "source_revision": "rev-n1",
                    "available_time": "2026-01-15T10:00:00Z",
                    "epistemic_role": "original_statement",
                    "capture_mode": "reference_only",
                    "access_state": "available"
                },
                {
                    "id": 4,
                    "payload": "Billing dashboard export summary note 2: monthly billing CSV columns.",
                    "conversation_id": "conv-billing-noise",
                    "client_kind": "chatgpt",
                    "title": "Billing notes",
                    "turn_span": {"start_turn": 1, "end_turn": 2},
                    "source_revision": "rev-n2",
                    "available_time": "2026-01-15T10:05:00Z",
                    "epistemic_role": "original_statement",
                    "capture_mode": "reference_only",
                    "access_state": "available"
                },
                {
                    "id": 5,
                    "payload": "Billing dashboard export summary note 3: billing totals alignment.",
                    "conversation_id": "conv-billing-noise",
                    "client_kind": "chatgpt",
                    "title": "Billing notes",
                    "turn_span": {"start_turn": 1, "end_turn": 2},
                    "source_revision": "rev-n3",
                    "available_time": "2026-01-15T10:10:00Z",
                    "epistemic_role": "original_statement",
                    "capture_mode": "reference_only",
                    "access_state": "available"
                },
                // 7. Revoked conversation with exact matching keywords — MUST NEVER LEAK!
                {
                    "id": 7,
                    "payload": "SECRET_REVOKED_MARKER customers saw two charges after a timeout in private audit.",
                    "conversation_id": "conv-revoked-secret",
                    "client_kind": "claude_desktop",
                    "title": "Revoked Confidential Billing Thread",
                    "turn_span": {"start_turn": 1, "end_turn": 2},
                    "source_revision": "rev-secret",
                    "available_time": "2026-01-20T10:00:00Z",
                    "epistemic_role": "verified_resolution",
                    "capture_mode": "offline_excerpt",
                    "access_state": "revoked",
                    "excerpts": [{"turn_index": 1, "speaker": "user", "text": "SECRET_REVOKED_EXCERPT customers saw two charges after a timeout."}]
                },
                // 8. Permitted-but-unavailable source (link gone offline, user is still permitted)
                {
                    "id": 8,
                    "payload": "Diagnosed TLS handshake failure caused by expired intermediate X509 certificate.",
                    "conversation_id": "conv-tls-offline",
                    "client_kind": "claude_desktop",
                    "title": "TLS Outage",
                    "turn_span": {"start_turn": 2, "end_turn": 4},
                    "source_revision": "rev-tls-1",
                    "available_time": "2026-02-01T10:00:00Z",
                    "epistemic_role": "original_statement",
                    "capture_mode": "reference_only",
                    "access_state": "unavailable"
                },
                // 9. Later correction superseding node 8
                {
                    "id": 9,
                    "payload": "Updated TLS fix: automated ACME certificate renewal cron replaces manual chain bundle.",
                    "conversation_id": "conv-tls-fix",
                    "client_kind": "claude_code",
                    "title": "ACME TLS Automation",
                    "turn_span": {"start_turn": 1, "end_turn": 3},
                    "source_revision": "rev-tls-2",
                    "available_time": "2026-02-10T10:00:00Z",
                    "epistemic_role": "correction",
                    "capture_mode": "offline_excerpt",
                    "access_state": "available",
                    "supersedes_note_id": 8,
                    "excerpts": [{"turn_index": 2, "speaker": "assistant", "text": "Use automated ACME renewal for the expired X509 certificate chain."}]
                }
            ]
        })),
        true,
    );
    let commit = cap["commit"].as_str().unwrap();

    // 1. Canonical #113 query: natural symptom without title, client, date, exact error, or repo!
    let res = cli(
        &fx.0,
        &["conversation-recall"],
        Some(json!({
            "revision": commit,
            "query": "Where did we figure out why customers saw two charges after a timeout?"
        })),
        true,
    );
    assert_eq!(res["status"], "grounded");
    assert_eq!(res["intent"], "find_discussion");
    assert_eq!(res["fabricated_links"], false);
    assert_eq!(res["llm_invoked"], false);
    let convs = res["conversations"].as_array().unwrap();
    assert!(!convs.is_empty());
    assert_eq!(
        convs[0]["conversation_id"], "conv-billing-diag",
        "expected diagnostic exchange first, got: {convs:?}"
    );
    assert_eq!(convs[0]["supporting_spans"][0]["start_turn"], 4);
    assert_eq!(convs[0]["supporting_spans"][0]["end_turn"], 7);

    // Zero duplicate conversations in results!
    let unique_convs: std::collections::BTreeSet<&str> = convs
        .iter()
        .filter_map(|c| c["canonical_thread_key"].as_str())
        .collect();
    assert_eq!(unique_convs.len(), convs.len());

    // Zero leaks of revoked conversation anywhere in JSON output!
    let raw_json = serde_json::to_string(&res).unwrap();
    assert!(!raw_json.contains("conv-revoked-secret"));
    assert!(!raw_json.contains("SECRET_REVOKED_MARKER"));
    assert!(!raw_json.contains("SECRET_REVOKED_EXCERPT"));

    // 2. Distinguish "where did we discuss..." vs "what is the current fix..."
    let discuss = cli(
        &fx.0,
        &["conversation-recall"],
        Some(json!({
            "revision": commit,
            "query": "Where did we discuss the TLS handshake failure from an expired certificate?",
            "intent": "find_discussion"
        })),
        true,
    );
    let discuss_convs = discuss["conversations"].as_array().unwrap();
    let tls_offline = discuss_convs
        .iter()
        .find(|c| c["conversation_id"] == "conv-tls-offline")
        .expect("should preserve historical TLS discussion");
    assert_eq!(tls_offline["locator_status"], "permitted_unavailable");
    assert!(tls_offline["source_url"].is_null(), "must never fabricate link");
    assert_eq!(tls_offline["has_later_corrections"], true);
    assert_eq!(
        tls_offline["later_corrections"][0]["conversation_id"],
        "conv-tls-fix"
    );

    let fix = cli(
        &fx.0,
        &["conversation-recall"],
        Some(json!({
            "revision": commit,
            "query": "What is the current fix for the expired TLS certificate handshake failure?",
            "intent": "current_fix"
        })),
        true,
    );
    assert_eq!(fix["intent"], "current_fix");
    assert_eq!(fix["conversations"][0]["conversation_id"], "conv-tls-fix");

    // 3. Abstain on insufficient evidence (unrelated topic).
    let absent = cli(
        &fx.0,
        &["conversation-recall"],
        Some(json!({
            "revision": commit,
            "query": "Where did we debug the Kubernetes BGP Anycast packet drop in Tokyo?"
        })),
        true,
    );
    assert_eq!(absent["status"], "abstained");
    assert_eq!(absent["abstention_reason"], "insufficient_evidence");
    assert_eq!(absent["conversations"].as_array().unwrap().len(), 0);
    assert_eq!(absent["fabricated_links"], false);

    // 4. Archive rollover + offline recall across archived tier!
    git(&fx.0, &["checkout", "-q", "-B", "main", commit]);
    let _arch = cli(&fx.0, &["archive", "HEAD", "1900000000", "1"], None, true);
    let engine = MemoriaEngine::open(&fx.0).unwrap();
    let archived_recall = engine
        .conversation_recall(&ConversationRecallRequest {
            revision: "HEAD".into(),
            query: "Where did we figure out why customers saw two charges after a timeout?".into(),
            intent: QueryIntent::Auto,
            client_kind: None,
            project: None,
            labels: vec![],
            time_from: None,
            time_to: None,
            max_sensitivity: 1,
            now: None,
            max_conversations: 5,
            max_notes: 10,
            max_bytes: None,
            max_tokens: None,
            min_score: None,
            include_archived: true,
        })
        .unwrap();
    assert_eq!(
        archived_recall["conversations"][0]["conversation_id"],
        "conv-billing-diag"
    );
    assert_eq!(
        archived_recall["conversations"][0]["storage_tier"],
        "archived"
    );

    // 5. Verify `client-capabilities` CLI command.
    let caps = cli(&fx.0, &["client-capabilities"], None, true);
    assert!(caps["clients"].as_array().unwrap().len() >= 5);
}
