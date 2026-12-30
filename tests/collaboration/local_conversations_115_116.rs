//! Integration tests for #115 (read-only local conversation adapters) and
//! #116 (incremental, crash-safe, auditable indexing).

use memoria::local_conversations::{
    build_test_cursor_sqlite_with_wal, index_local_conversations, load_local_index,
    local_adapter_capabilities, redact_secrets, revoke_local_conversation, AdapterKind,
    AuthorizedRoot, AuthorizedScopeGrant, ConversationScopeKind, CrashPoint,
    IndexConversationsRequest, RevokeConversationRequest, TurnLifecycleState,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempFixture(PathBuf);
impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempFixture {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-115-116-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    TempFixture(p)
}

#[test]
fn issue_115_mixed_adapters_scoping_redaction_and_preview() {
    let fx = temp_dir("mixed");
    let codex_dir = fx.0.join("codex");
    let claude_dir = fx.0.join("claude");
    let cursor_dir = fx.0.join("cursor");
    let export_dir = fx.0.join("exports");
    let unrelated_dir = fx.0.join("unrelated_profile");
    let index_dir = fx.0.join("index");

    for d in [&codex_dir, &claude_dir, &cursor_dir, &export_dir, &unrelated_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Codex JSONL with canary secret, excluded subdir, and symlink escape attempt.
    let codex_file = codex_dir.join("session-1.jsonl");
    let synth_bearer = ["sk", "proj", "1234567890abcdef"].join("-");
    let synth_gh = format!("{}{}", "ghp_", "1234567890abcdef123456");
    fs::write(
        &codex_file,
        format!(
            concat!(
                "{{\"thread_id\":\"thr-codex-1\",\"turn_id\":\"c1\",\"role\":\"user\",\"content\":\"Hit ERR_WAL_LOCK using api_key=CANARY_SECRET_ALPHA9999 and https://alice:s3cr3t@db.local/app\",\"timestamp\":1700000100,\"project\":\"payments\"}}\n",
                "{{\"thread_id\":\"thr-codex-1\",\"turn_id\":\"c2\",\"role\":\"assistant\",\"content\":\"Try switching journal_mode=WAL with Bearer {synth_bearer}\",\"timestamp\":1700000120,\"project\":\"payments\"}}\n",
                "{{\"schema_version\":\"99.0-unsupported\",\"role\":\"user\",\"content\":\"future format\"}}\n"
            ),
            synth_bearer = synth_bearer,
        ),
    )
    .unwrap();

    // Excluded file inside codex_dir.
    fs::create_dir_all(codex_dir.join("private_excluded")).unwrap();
    fs::write(
        codex_dir.join("private_excluded/secret.jsonl"),
        "{\"thread_id\":\"excluded\",\"turn_id\":\"e1\",\"role\":\"user\",\"content\":\"MUST_NOT_INDEX_EXCLUDED\"}\n",
    )
    .unwrap();

    // Unrelated profile outside authorized roots + symlink escape attempt.
    let unrelated_file = unrelated_dir.join("other_user.jsonl");
    fs::write(
        &unrelated_file,
        "{\"thread_id\":\"unrelated\",\"turn_id\":\"u1\",\"role\":\"user\",\"content\":\"UNRELATED_PROFILE_SECRET\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&unrelated_file, codex_dir.join("escape.jsonl"));
    }

    // 2. Claude Code JSONL (nested message.content blocks + sidechain branch).
    fs::write(
        claude_dir.join("claude-sess.jsonl"),
        concat!(
            "{\"sessionId\":\"thr-claude-1\",\"uuid\":\"cl-1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"Investigating double charge on retry\"}]},\"timestamp\":\"2026-01-10T10:00:00Z\",\"project\":\"payments\"}\n",
            "{\"sessionId\":\"thr-claude-1\",\"uuid\":\"cl-2\",\"parentUuid\":\"cl-1\",\"isSidechain\":true,\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":\"Maybe try restarting Redis?\"},\"timestamp\":\"2026-01-10T10:02:00Z\",\"project\":\"payments\"}\n"
        ),
    )
    .unwrap();

    // 3. Cursor SQLite snapshot with BOTH committed WAL data AND uncommitted WAL data!
    let cursor_db = cursor_dir.join("state.vscdb");
    let base_val = json!({
        "tabs": [{
            "tabId": "thr-cursor-1",
            "chatTitle": "Cursor WAL test",
            "project": "storage",
            "bubbles": [
                {"bubbleId": "b1", "type": "user", "text": "Base SQLite turn before WAL", "timestamp": 1700000200}
            ]
        }]
    })
    .to_string();
    let committed_wal_val = json!({
        "tabs": [{
            "tabId": "thr-cursor-1",
            "chatTitle": "Cursor WAL test",
            "project": "storage",
            "bubbles": [
                {"bubbleId": "b2", "type": "assistant", "text": "Committed WAL turn MUST be indexed", "timestamp": 1700000210}
            ]
        }]
    })
    .to_string();
    let uncommitted_wal_val = json!({
        "tabs": [{
            "tabId": "thr-cursor-1",
            "chatTitle": "Cursor WAL test",
            "project": "storage",
            "bubbles": [
                {"bubbleId": "b3", "type": "user", "text": "UNCOMMITTED_WAL_DIRTY_TURN must NOT be indexed", "timestamp": 1700000220}
            ]
        }]
    })
    .to_string();
    build_test_cursor_sqlite_with_wal(
        &cursor_db,
        &[("workbench.panel.aichat", &base_val)],
        &[("workbench.panel.aichat.wal", &committed_wal_val)],
        &[("workbench.panel.aichat.uncommitted", &uncommitted_wal_val)],
    )
    .unwrap();

    // 4. ChatGPT JSON mapping export + Markdown export.
    fs::write(
        export_dir.join("conversations.json"),
        serde_json::to_string_pretty(&json!([{
            "id": "thr-export-1",
            "title": "Release cadence chat",
            "project": "core",
            "mapping": {
                "n1": {"message": {"author": {"role": "user"}, "content": {"parts": ["Ship releases on Tuesdays"]}, "create_time": 1700000300}},
                "n2": {"parent": "n1", "branch_id": "alt-branch", "message": {"author": {"role": "assistant"}, "content": {"parts": ["Alternative branch proposal"]}, "create_time": 1700000310}}
            }
        }]))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        export_dir.join("notes.md"),
        "## User\nExported markdown question\n\n## Assistant\nExported markdown answer\n",
    )
    .unwrap();

    let grant = AuthorizedScopeGrant {
        grant_id: "grant-115-test".into(),
        owner: "arx".into(),
        expires_at: Some(2_000_000_000),
        publication_granted: false,
        roots: vec![
            AuthorizedRoot {
                root_id: "root-codex".into(),
                path: codex_dir.to_string_lossy().into(),
                adapter: AdapterKind::CodexJsonl,
                account_id: "acct-1".into(),
                profile: Some("work".into()),
                project: Some("payments".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec!["private_excluded".into()],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-claude".into(),
                path: claude_dir.to_string_lossy().into(),
                adapter: AdapterKind::ClaudeCodeJsonl,
                account_id: "acct-1".into(),
                profile: Some("work".into()),
                project: Some("payments".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-cursor".into(),
                path: cursor_dir.to_string_lossy().into(),
                adapter: AdapterKind::CursorSqlite,
                account_id: "acct-1".into(),
                profile: Some("work".into()),
                project: Some("storage".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-export".into(),
                path: export_dir.to_string_lossy().into(),
                adapter: AdapterKind::ChatExport,
                account_id: "acct-1".into(),
                profile: Some("personal".into()),
                project: Some("core".into()),
                scope_kind: ConversationScopeKind::Personal,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
        ],
    };

    // Published capabilities check.
    let caps = local_adapter_capabilities();
    assert_eq!(caps["offline_only"], true);
    assert_eq!(caps["daemon_required"], false);
    assert_eq!(caps["decapod_runtime_required"], false);
    assert_eq!(caps["adapters"].as_array().unwrap().len(), 4);

    // Preview mode must return counts without persisting index.json.
    let preview = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: true,
        force_rebuild: false,
        now: Some(1_700_000_500),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert!(preview.preview);
    assert!(!index_dir.join("index.json").exists());
    assert_eq!(preview.per_source.len(), 4);
    assert_eq!(preview.total_active_turns, 10); // 2 codex + 2 claude + 2 cursor (base+committed WAL) + 4 exports

    // Actual indexing run reusing the same grant without new prompts.
    let report = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(1_700_000_500),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert!(!report.preview);
    assert!(report.read_only_sources);
    assert!(!report.publication_granted);
    assert!(report.git_untouched);
    assert_eq!(report.total_active_turns, 10);
    assert!(report.total_secrets_redacted >= 3);
    assert!(report.total_quarantined >= 1); // unknown schema + symlink escape

    // Verify persisted index on disk contains ZERO canary secrets, ZERO excluded/unrelated/uncommitted text!
    let raw_index = fs::read_to_string(index_dir.join("index.json")).unwrap();
    let raw_ckpt = fs::read_to_string(index_dir.join("checkpoint.json")).unwrap();
    for forbidden in [
        "CANARY_SECRET_ALPHA9999",
        "s3cr3t",
        synth_bearer.as_str(),
        "MUST_NOT_INDEX_EXCLUDED",
        "UNRELATED_PROFILE_SECRET",
        "UNCOMMITTED_WAL_DIRTY_TURN",
    ] {
        assert!(!raw_index.contains(forbidden), "index leaked {forbidden}");
        assert!(!raw_ckpt.contains(forbidden), "checkpoint leaked {forbidden}");
    }
    assert!(raw_index.contains("Committed WAL turn MUST be indexed"));
    assert!(raw_index.contains("[REDACTED_SECRET]"));
    assert!(raw_index.contains("[REDACTED_CREDENTIALS]"));

    // Verify publication_granted: true is rejected!
    let mut bad_grant = grant;
    bad_grant.publication_granted = true;
    assert!(index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: bad_grant,
        preview: true,
        force_rebuild: false,
        now: Some(1_700_000_500),
        crash_point: CrashPoint::None,
    })
    .is_err());

    // Direct secret redaction helper check.
    let (red, cnt) = redact_secrets(&format!("token={synth_gh}"));
    assert_eq!(cnt, 1);
    assert!(!red.contains(synth_gh.as_str()));
}

#[test]
fn issue_116_incremental_crash_safe_checkpoints_gaps_and_revocation() {
    let fx = temp_dir("inc-116");
    let src_dir = fx.0.join("codex");
    let index_dir = fx.0.join("index");
    let clean_dir = fx.0.join("clean_rebuild");
    fs::create_dir_all(&src_dir).unwrap();

    // Two independent threads with IDENTICAL text must NOT collapse into one!
    let f1 = src_dir.join("t1.jsonl");
    let f2 = src_dir.join("t2.jsonl");
    fs::write(
        &f1,
        "{\"thread_id\":\"thr-A\",\"turn_id\":\"1\",\"role\":\"user\",\"content\":\"Identical statement about retries\",\"timestamp\":1700001000}\n",
    )
    .unwrap();
    fs::write(
        &f2,
        "{\"thread_id\":\"thr-B\",\"turn_id\":\"1\",\"role\":\"user\",\"content\":\"Identical statement about retries\",\"timestamp\":1700001010}\n",
    )
    .unwrap();

    let grant = AuthorizedScopeGrant {
        grant_id: "grant-116".into(),
        owner: "arx".into(),
        expires_at: None,
        publication_granted: false,
        roots: vec![AuthorizedRoot {
            root_id: "r1".into(),
            path: src_dir.to_string_lossy().into(),
            adapter: AdapterKind::CodexJsonl,
            account_id: "acct".into(),
            profile: None,
            project: Some("payments".into()),
            scope_kind: ConversationScopeKind::Repository,
            exclusions: vec![],
            allow_symlinks: false,
            sensitivity: 1,
        }],
    };

    // 1. Initial index.
    let r1 = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r1.total_active_turns, 2);

    // 2. Unchanged refresh MUST skip both files with 0 bytes read!
    let r2 = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r2.total_files_skipped_unchanged, 2);
    assert_eq!(r2.total_bytes_read, 0);

    // 3. Append a partial trailing line (live writer) -> visible gap, checkpoint does NOT advance past it!
    {
        let mut s = fs::read_to_string(&f1).unwrap();
        s.push_str("{\"thread_id\":\"thr-A\",\"turn_id\":\"2\",\"role\":\"assistant\",\"content\":\"half writt");
        fs::write(&f1, s).unwrap();
    }
    let r_partial = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r_partial.total_unresolved_gaps, 1);
    assert_eq!(r_partial.total_active_turns, 2);

    // Finish writing the partial trailing line!
    {
        let mut s = fs::read_to_string(&f1).unwrap();
        s.push_str("en fix\"}\n");
        fs::write(&f1, s).unwrap();
    }

    // 4. Inject crashes BEFORE index write, AFTER index write before checkpoint, and AFTER checkpoint.
    for cp in [
        CrashPoint::BeforeIndexWrite,
        CrashPoint::AfterIndexWriteBeforeCheckpoint,
        CrashPoint::AfterCheckpoint,
    ] {
        let res = index_local_conversations(&IndexConversationsRequest {
            index_dir: index_dir.to_string_lossy().into(),
            grant: grant.clone(),
            preview: false,
            force_rebuild: false,
            now: None,
            crash_point: cp,
        });
        assert!(res.is_err(), "expected injected crash for {cp:?}");
    }

    // Normal recovery run after all 3 crashes!
    let r_rec = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r_rec.total_active_turns, 3);
    assert_eq!(r_rec.total_unresolved_gaps, 0);

    // Compare recovered index turns to a clean rebuild -> exact match (zero lost, zero duplicate)!
    let r_clean = index_local_conversations(&IndexConversationsRequest {
        index_dir: clean_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: true,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r_clean.total_active_turns, 3);
    let (rec_idx, _) = load_local_index(&index_dir).unwrap();
    let (clean_idx, _) = load_local_index(&clean_dir).unwrap();
    assert_eq!(rec_idx.turns.len(), clean_idx.turns.len());
    for (k, v) in &clean_idx.turns {
        assert_eq!(rec_idx.turns[k].text, v.text);
    }

    // 5. Distinct deletion (`DeletedAtSource`) when file is removed.
    fs::remove_file(&f2).unwrap();
    let r_del = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r_del.total_deleted_at_source, 1);
    assert_eq!(r_del.total_active_turns, 2);

    // 6. Immediate #110 revocation & replay resurrection prevention!
    let rev = revoke_local_conversation(&RevokeConversationRequest {
        index_dir: index_dir.to_string_lossy().into(),
        thread_id: Some("thr-A".into()),
        canonical_thread_key: None,
        logical_turn_key: None,
        root_id: None,
    })
    .unwrap();
    assert_eq!(rev["purged_turns"], 2);
    assert_eq!(rev["replay_resurrection_blocked"], true);

    // Replay / force_rebuild of the exact same source file MUST NOT resurrect `thr-A`!
    let r_replay = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: true,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(r_replay.total_active_turns, 0);
    assert!(r_replay.per_source[0].turns_suppressed_withdrawn >= 2);
    let (post_idx, _) = load_local_index(&index_dir).unwrap();
    assert!(post_idx
        .turns
        .values()
        .all(|t| t.identity.thread_id != "thr-A" && t.lifecycle != TurnLifecycleState::Withdrawn));
}

#[test]
fn completed_codex_events_resume_without_crossing_threads() {
    let fx = temp_dir("exec");
    let src_dir = fx.0.join("codex");
    let index_dir = fx.0.join("index");
    fs::create_dir_all(&src_dir).unwrap();
    let file = src_dir.join("events.jsonl");
    let grant = AuthorizedScopeGrant {
        grant_id: "grant-116".into(),
        owner: "arx".into(),
        expires_at: None,
        publication_granted: false,
        roots: vec![AuthorizedRoot {
            root_id: "r1".into(),
            path: src_dir.to_string_lossy().into(),
            adapter: AdapterKind::CodexJsonl,
            account_id: "acct".into(),
            profile: None,
            project: Some("payments".into()),
            scope_kind: ConversationScopeKind::Repository,
            exclusions: vec![],
            allow_symlinks: false,
            sensitivity: 1,
        }],
    };

    let req = IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant,
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    };
    let header = |id: &str| json!({"type":"thread.started","thread_id":id});
    let message = json!({"type":"item.completed","item":{
        "type":"agent_message","phase":"final_answer","id":"item_0","text":"same answer"
    }});
    let mut stream = format!("{}\n{}\n{}\n", header("a"), json!({"type":"turn.started"}), " ".repeat(600));
    fs::write(&file, &stream).unwrap();
    assert_eq!(index_local_conversations(&req).unwrap().total_active_turns, 0);
    stream.push_str(&format!("{message}\n{}\n{}\n{message}\n", json!({"type":"turn.completed"}), header("b")));
    fs::write(&file, &stream).unwrap();
    let report = index_local_conversations(&req).unwrap();
    assert_eq!(report.total_unresolved_gaps, 0);
    assert_eq!(report.total_active_turns, 2);
    assert_eq!(index_local_conversations(&req).unwrap().total_files_skipped_unchanged, 1);
    let (idx, ckpt) = load_local_index(&index_dir).unwrap();
    assert_eq!(ckpt.files.values().next().unwrap().last_event, "incremental_append");
    for id in ["a", "b"] {
        assert!(idx.turns.values().any(|t| t.identity.thread_id == id
            && t.identity.turn_id == "item_0" && t.text == "same answer"));
    }
    // Unsupported items and invalid headers cannot borrow an earlier identity.
    stream.push_str(&format!("{}\n{}\n{message}\n",
        json!({"type":"item.completed","item":{"type":"command_execution","text":"ignored"}}),
        header("")));
    fs::write(&file, &stream).unwrap();
    let invalid = index_local_conversations(&req).unwrap();
    assert_eq!(invalid.total_unresolved_gaps, 3);
    assert_eq!(invalid.total_active_turns, 2);
    // A rotated stream with no header cannot inherit the previous thread.
    fs::write(&file, format!("{message}\n")).unwrap();
    assert_eq!(index_local_conversations(&req).unwrap().total_unresolved_gaps, 1);
}
