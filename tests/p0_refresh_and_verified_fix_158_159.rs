//! Integration & adversarial qualification tests for Memoria P0 issues #158 and #159.
//!
//! #158: Refresh recurring answers when evidence changes outside the original citations.
//! #159: Find the verified fix in authorized local history before the first saved note.

use memoria_core::{
    bitemporal::ApplicabilityScope,
    derived_views::{
        evaluate_question, evaluate_question_authorized, export_authorized_views,
        pin_recurring_question, record_corpus_change, refresh_pinned_question_cas,
        resolve_independent_origins, AnswerFreshness, ClaimAttribution, ClaimDisposition,
        ClaimSourceSpan, DerivedClaim, DerivedViewStore, OriginLineageRecord, TimeSemantics,
        DERIVED_VIEW_SCHEMA,
    },
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    local_conversations::{
        index_local_conversations, load_local_index, revoke_local_conversation, AdapterKind,
        AuthorizedRoot, AuthorizedScopeGrant, ConversationScopeKind, CrashPoint, ExecutionOutcome,
        IndexConversationsRequest, RevokeConversationRequest,
    },
    unified_recall::{search_verified_fixes, RecallScope, VerifiedFixSearchRequest},
};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs;
use std::path::Path;
use std::process::Command;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "memoria_158_159_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn init_git_checkout(dir: &Path) -> String {
    let git = std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string());
    let run = |args: &[&str]| {
        let out = Command::new(&git)
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command failed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "Memoria Test"]);
    run(&["config", "user.email", "memoria-test@example.invalid"]);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/tls_handshake.rs"),
        "pub fn negotiate_tls_alpn() -> bool { true }\n",
    )
    .unwrap();
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "initial commit"]);
    run(&["rev-parse", "HEAD"])
}

fn span(origin: &str, turn: &str, ts: i64, root: Option<&str>) -> ClaimSourceSpan {
    ClaimSourceSpan {
        origin_id: origin.to_string(),
        source_id: format!("src::{origin}"),
        revision: 1,
        turn_id: turn.to_string(),
        char_start: 0,
        char_end: 42,
        timestamp: ts,
        root_id: root.map(str::to_string),
    }
}

#[test]
fn issue_158_pinned_refresh_uncited_reversal_origin_accounting_and_cas_fencing() {
    let mut store = DerivedViewStore {
        schema_version: DERIVED_VIEW_SCHEMA.to_string(),
        evidence_epoch: 1,
        claims: Map::new(),
        withdrawn_sources: Set::new(),
        cached_answers: Map::new(),
        corpus_revision: "rev-1".to_string(),
        origin_lineage: Map::new(),
        source_access: Map::new(),
        pinned_questions: Map::new(),
    };

    // 1. Primary decision + 20 copies + cyclic summary + reimport + unknown lineage.
    let mut primary_spans = vec![span("orig-primary", "t1", 1000, Some("r-pub"))];
    for i in 0..20 {
        let copy_id = format!("orig-copy-{i}");
        store.origin_lineage.insert(
            copy_id.clone(),
            OriginLineageRecord {
                origin_id: copy_id.clone(),
                derived_from_origins: vec!["orig-primary".to_string()],
                is_generated_summary: false,
                lineage_known: true,
            },
        );
        primary_spans.push(span(
            &copy_id,
            &format!("t-copy-{i}"),
            1001 + i as i64,
            Some("r-pub"),
        ));
    }
    // Cyclic summaries A <-> B without external root must NEVER inflate support.
    store.origin_lineage.insert(
        "orig-cycle-a".to_string(),
        OriginLineageRecord {
            origin_id: "orig-cycle-a".to_string(),
            derived_from_origins: vec!["orig-cycle-b".to_string()],
            is_generated_summary: true,
            lineage_known: true,
        },
    );
    store.origin_lineage.insert(
        "orig-cycle-b".to_string(),
        OriginLineageRecord {
            origin_id: "orig-cycle-b".to_string(),
            derived_from_origins: vec!["orig-cycle-a".to_string()],
            is_generated_summary: true,
            lineage_known: true,
        },
    );
    // Unknown lineage must NEVER prove independence.
    store.origin_lineage.insert(
        "orig-unknown-src".to_string(),
        OriginLineageRecord {
            origin_id: "orig-unknown-src".to_string(),
            derived_from_origins: Vec::new(),
            is_generated_summary: false,
            lineage_known: false,
        },
    );
    primary_spans.push(span("orig-cycle-a", "t-cyc", 1030, Some("r-pub")));
    primary_spans.push(span("orig-unknown-src", "t-unk", 1031, Some("r-pub")));

    let acct = resolve_independent_origins(
        &primary_spans,
        &store.origin_lineage,
        &store.withdrawn_sources,
        &Set::new(),
    );
    assert_eq!(
        acct.independent_support_count, 1,
        "20 copies + cyclic summary + unknown lineage must collapse to exactly 1 independent origin"
    );
    assert!(acct.uncertain_independence_origins.contains("orig-cycle-a"));
    assert!(acct
        .uncertain_independence_origins
        .contains("orig-unknown-src"));

    store.claims.insert(
        "c-initial".to_string(),
        DerivedClaim {
            claim_id: "c-initial".to_string(),
            question_key: "deploy-strategy".to_string(),
            statement: "Use blue-green deploy for payments".to_string(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope::default(),
            evidence: primary_spans,
            reverses_claim_id: None,
            sensitivity: 1,
        },
    );

    // Pin BOTH a `Current` answer and a historical `AsOf` answer at t=1100.
    let empty_w = Set::new();
    let pin_cur = pin_recurring_question(
        &mut store,
        &empty_w,
        "pin-current",
        "deploy-strategy",
        ApplicabilityScope::default(),
        TimeSemantics::Current,
        None,
        1100,
        None,
    );
    let pin_asof = pin_recurring_question(
        &mut store,
        &empty_w,
        "pin-asof-1100",
        "deploy-strategy",
        ApplicabilityScope::default(),
        TimeSemantics::AsOf {
            valid_at: 1100,
            known_at: Some(1100),
        },
        None,
        1100,
        None,
    );
    assert_eq!(pin_cur.freshness, AnswerFreshness::Fresh);
    assert_eq!(pin_asof.freshness, AnswerFreshness::Fresh);
    assert_eq!(
        pin_cur
            .last_answer
            .as_ref()
            .unwrap()
            .current_decision
            .as_ref()
            .unwrap()
            .independent_support_count,
        1
    );

    // 2. Unrelated append to another question must NOT invalidate `pin-current`.
    let inv_unrelated = record_corpus_change(
        &mut store,
        "rev-2",
        Some(&["other-question".to_string()]),
        "unrelated_append",
        false,
    );
    assert!(inv_unrelated.is_empty());
    assert_eq!(
        store.pinned_questions["pin-current"].freshness,
        AnswerFreshness::Fresh
    );

    // 3. Uncited reversal captured outside the original citations at t=1200!
    store.claims.insert(
        "c-reversal".to_string(),
        DerivedClaim {
            claim_id: "c-reversal".to_string(),
            question_key: "deploy-strategy".to_string(),
            statement: "Switch to canary deploy for payments".to_string(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope::default(),
            evidence: vec![span("orig-independent-rev", "t-rev", 1200, Some("r-pub"))],
            reverses_claim_id: Some("c-initial".to_string()),
            sensitivity: 1,
        },
    );
    let inv_rev = record_corpus_change(
        &mut store,
        "rev-3",
        Some(&["deploy-strategy".to_string()]),
        "uncited_reversal_captured",
        false,
    );
    assert_eq!(inv_rev, vec!["pin-current".to_string()]);
    assert_eq!(
        store.pinned_questions["pin-current"].freshness,
        AnswerFreshness::Stale
    );
    assert_eq!(
        store.pinned_questions["pin-asof-1100"].freshness,
        AnswerFreshness::Fresh,
        "historical AsOf pin at t=1100 must remain unaffected by a future t=1200 reversal"
    );

    // 4. CAS stale-write rejection (interrupted refresh / withdrawal during refresh).
    let stale_epoch = store.evidence_epoch - 1;
    let stale_err = refresh_pinned_question_cas(
        &mut store,
        &empty_w,
        "pin-current",
        stale_epoch,
        None,
        1250,
        None,
    )
    .unwrap_err();
    assert!(stale_err.contains("stale_write_rejected"));

    // 5. Valid CAS refresh captures uncited reversal + delta and matches clean rebuild!
    let cur_epoch = store.evidence_epoch;
    let refreshed = refresh_pinned_question_cas(
        &mut store,
        &empty_w,
        "pin-current",
        cur_epoch,
        None,
        1250,
        None,
    )
    .unwrap();
    assert!(!refreshed.authority_to_act);
    assert!(!refreshed.authority_to_publish);
    assert!(refreshed.delta.coverage_changed_outside_citations);
    assert!(!refreshed.delta.uncited_reversals.is_empty());
    assert_eq!(
        refreshed.answer.current_decision.as_ref().unwrap().claim_id,
        "c-reversal"
    );
    // Clean rebuild parity at rev-3:
    let clean_rebuild = evaluate_question(
        &store,
        &empty_w,
        "deploy-strategy",
        1250,
        None,
        None,
        1,
        None,
    );
    assert_eq!(refreshed.answer, clean_rebuild);

    // 6. Late evidence / branch divergence / conservative invalidation (unknown impact -> None).
    let inv_conservative = record_corpus_change(
        &mut store,
        "rev-4-diverged",
        None,
        "branch_divergence_late_evidence",
        false,
    );
    assert!(inv_conservative.contains(&"pin-current".to_string()));
    assert!(inv_conservative.contains(&"pin-asof-1100".to_string()));

    // 7. Apply #139 grant before delivery and export (private claim excluded with zero hints).
    store.claims.insert(
        "c-private".to_string(),
        DerivedClaim {
            claim_id: "c-private".to_string(),
            question_key: "deploy-strategy".to_string(),
            statement: "Private canary secret override".to_string(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope::default(),
            evidence: vec![span("orig-private", "t-priv", 1300, Some("r-priv"))],
            reverses_claim_id: Some("c-reversal".to_string()),
            sensitivity: 2,
        },
    );
    store.source_access.insert(
        "orig-private".to_string(),
        SourceAccessBoundary {
            store_id: None,
            root_id: Some("r-priv".to_string()),
            project: None,
            is_personal: true,
            sensitivity: 2,
            allowed_audiences: vec!["personal_owner".to_string()],
            ..Default::default()
        },
    );
    let mut actions = Set::new();
    actions.insert(LibrarianAction::Search);
    actions.insert(LibrarianAction::Disclose);
    actions.insert(LibrarianAction::Export);
    let narrow_grant = LibrarianGrant {
        grant_id: "g-narrow".to_string(),
        caller_id: "agent-a".to_string(),
        audience: "project_agent:payments".to_string(),
        purpose: "deploy_check".to_string(),
        permitted_stores: Vec::new(),
        permitted_roots: vec!["r-pub".to_string()],
        permitted_projects: vec!["payments".to_string()],
        allow_personal: false,
        max_sensitivity: 1,
        allowed_actions: actions,
        expires_at: 9_999_999,
        ..Default::default()
    };
    let auth_ans = evaluate_question_authorized(
        &store,
        &empty_w,
        "deploy-strategy",
        1350,
        None,
        None,
        &narrow_grant,
        LibrarianAction::Disclose,
        1350,
        None,
    );
    assert_eq!(
        auth_ans.current_decision.as_ref().unwrap().claim_id,
        "c-reversal"
    );
    let exp = export_authorized_views(&store, &empty_w, 1350, &narrow_grant, 1350);
    let exp_str = exp.to_string();
    assert!(!exp_str.contains("Private canary secret override"));
    assert!(!exp_str.contains("orig-private"));
}

#[test]
fn issue_159_day_zero_verified_fix_two_clients_checkout_diff_and_same_size_rewrite() {
    let base = temp_dir("159");
    let codex_root = base.join("codex");
    let claude_root = base.join("claude");
    let outside_root = base.join("outside_secret");
    let checkout_dir = base.join("payments_checkout");
    let index_dir = base.join("local_index");
    let clean_index_dir = base.join("clean_index");
    fs::create_dir_all(&codex_root).unwrap();
    fs::create_dir_all(&claude_root).unwrap();
    fs::create_dir_all(&outside_root).unwrap();
    fs::create_dir_all(&checkout_dir).unwrap();

    let head_sha = init_git_checkout(&checkout_dir);

    // Symlink escape fixture (must be quarantined, never indexed!).
    fs::write(
        outside_root.join("escaped.jsonl"),
        "{\"role\":\"user\",\"content\":\"SECRET_OUTSIDE_TOKEN\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside_root.join("escaped.jsonl"),
        codex_root.join("escape_link.jsonl"),
    )
    .unwrap();

    // Client 1 (Codex): copied error + rejected fix (exit_code=1) + misleading sibling + prose suggestion + secret!
    let codex_file = codex_root.join("session_codex.jsonl");
    let secret_tok = ["sk", "proj", "AAAABBBBCCCCDDDDEEEEFFFF111122223333"].join("-");
    let secret_tok = secret_tok.as_str();
    let codex_lines = [
        format!(
            r#"{{"thread_id":"th-rejected","turn_id":"c1","turn_index":1,"role":"user","project":"payments","timestamp":2000,"git_revision":"{head_sha}","content":"Hit ERR_TLS_ALPN_MISMATCH in src/tls_handshake.rs negotiate_tls_alpn with token {secret_tok}"}}"#
        ),
        format!(
            r#"{{"thread_id":"th-rejected","turn_id":"c2","turn_index":2,"role":"assistant","project":"payments","timestamp":2001,"git_revision":"{head_sha}","content":"Maybe try running cargo test --features old-alpn to fix ERR_TLS_ALPN_MISMATCH in src/tls_handshake.rs"}}"#
        ),
        format!(
            r#"{{"thread_id":"th-rejected","turn_id":"c3","turn_index":3,"type":"tool_call","tool_call_id":"call-fail-1","tool_name":"shell","role":"assistant","project":"payments","timestamp":2002,"git_revision":"{head_sha}","command":"cargo test --test tls_alpn -- --nocapture src/tls_handshake.rs"}}"#
        ),
        r#"{"thread_id":"th-rejected","turn_id":"c4","turn_index":4,"type":"tool_result","tool_call_id":"call-fail-1","tool_name":"shell","role":"tool","project":"payments","timestamp":2003,"exit_code":1,"is_error":true,"output":"error: ERR_TLS_ALPN_MISMATCH failed in negotiate_tls_alpn"}"#.to_string(),
        // Later unrelated green run must NEVER upgrade the earlier failed call!
        r#"{"thread_id":"th-rejected","turn_id":"c5","turn_index":5,"type":"tool_call","tool_call_id":"call-unrelated","tool_name":"shell","role":"assistant","project":"payments","timestamp":2004,"command":"echo unrelated_ok"}"#.to_string(),
        r#"{"thread_id":"th-rejected","turn_id":"c6","turn_index":6,"type":"tool_result","tool_call_id":"call-unrelated","tool_name":"shell","role":"tool","project":"payments","timestamp":2005,"exit_code":0,"is_error":false,"output":"unrelated_ok"}"#.to_string(),
        // Misleading sibling project with copied error and no correlated result (Unknown).
        r#"{"thread_id":"th-sibling","turn_id":"s1","turn_index":1,"type":"tool_call","tool_call_id":"call-uncorr","tool_name":"shell","role":"assistant","project":"billing","timestamp":2006,"command":"echo ERR_TLS_ALPN_MISMATCH src/tls_handshake.rs"}"#.to_string(),
    ];
    fs::write(&codex_file, format!("{}\n", codex_lines.join("\n"))).unwrap();

    // Client 2 (Claude Code): ONE genuinely resolving turn correlated by `tool_use_id` with exit_code=0!
    let claude_file = claude_root.join("session_claude.jsonl");
    let claude_lines = [
        format!(
            r#"{{"sessionId":"th-resolved","uuid":"cl-1","turn_index":1,"type":"user","project":"payments","timestamp":2100,"git_revision":"{head_sha}","message":{{"role":"user","content":"Debugging ERR_TLS_ALPN_MISMATCH in src/tls_handshake.rs negotiate_tls_alpn"}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-resolved","uuid":"cl-2","turn_index":2,"type":"assistant","project":"payments","timestamp":2101,"git_revision":"{head_sha}","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"tu-fix-1","name":"bash","input":{{"command":"cargo test --features alpn-strict negotiate_tls_alpn src/tls_handshake.rs"}}}}]}}}}"#
        ),
        format!(
            r#"{{"sessionId":"th-resolved","uuid":"cl-3","turn_index":3,"type":"user","project":"payments","timestamp":2102,"git_revision":"{head_sha}","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"tu-fix-1","exit_code":0,"is_error":false,"content":"test negotiate_tls_alpn ... ok; ERR_TLS_ALPN_MISMATCH resolved in src/tls_handshake.rs"}}]}}}}"#
        ),
    ];
    fs::write(&claude_file, format!("{}\n", claude_lines.join("\n"))).unwrap();

    let grant = AuthorizedScopeGrant {
        grant_id: "grant-159".to_string(),
        owner: "owner".to_string(),
        expires_at: Some(9_999_999),
        publication_granted: false,
        roots: vec![
            AuthorizedRoot {
                root_id: "r-codex".to_string(),
                adapter: AdapterKind::CodexJsonl,
                path: codex_root.to_string_lossy().to_string(),
                account_id: "acct-1".to_string(),
                project: Some("payments".to_string()),
                profile: None,
                scope_kind: ConversationScopeKind::Repository,
                sensitivity: 1,
                allow_symlinks: false,
                exclusions: Vec::new(),
            },
            AuthorizedRoot {
                root_id: "r-claude".to_string(),
                adapter: AdapterKind::ClaudeCodeJsonl,
                path: claude_root.to_string_lossy().to_string(),
                account_id: "acct-1".to_string(),
                project: Some("payments".to_string()),
                profile: None,
                scope_kind: ConversationScopeKind::Repository,
                sensitivity: 1,
                allow_symlinks: false,
                exclusions: Vec::new(),
            },
        ],
    };

    // 1. Explicit scoped preview (read-only, no index persisted).
    let preview = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        grant: grant.clone(),
        now: Some(2200),
        preview: true,
        force_rebuild: false,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert!(preview.preview);
    assert!(preview.read_only_sources);
    assert!(preview.git_untouched);
    assert!(!index_dir.join("index.json").exists());

    // 2. Real offline first index (zero saved Memoria notes, zero models!).
    let indexed = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        grant: grant.clone(),
        now: Some(2200),
        preview: false,
        force_rebuild: false,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert!(indexed.total_secrets_redacted >= 1);
    assert!(
        indexed.total_quarantined >= 1,
        "symlink escape must be quarantined"
    );

    // Verify zero secret leakage in persisted index.json and checkpoint.json sidecars!
    let raw_idx_bytes = fs::read_to_string(index_dir.join("index.json")).unwrap();
    let raw_ckpt_bytes = fs::read_to_string(index_dir.join("checkpoint.json")).unwrap();
    assert!(!raw_idx_bytes.contains(secret_tok));
    assert!(!raw_ckpt_bytes.contains(secret_tok));
    assert!(!raw_idx_bytes.contains("SECRET_OUTSIDE_TOKEN"));

    // 3. Two-client replay query: resolving turn MUST be rank 1 with checkout status == "unchanged"!
    let fix_resp = search_verified_fixes(&VerifiedFixSearchRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        query: "ERR_TLS_ALPN_MISMATCH negotiate_tls_alpn".to_string(),
        file_path: Some("src/tls_handshake.rs".to_string()),
        symbol: Some("negotiate_tls_alpn".to_string()),
        tool_name: None,
        error_fragment: Some("ERR_TLS_ALPN_MISMATCH".to_string()),
        outcome: None,
        project: Some("payments".to_string()),
        client_kind: None,
        date_from: None,
        date_to: None,
        checkout_dir: Some(checkout_dir.to_string_lossy().to_string()),
        context_window: 1,
        max_threads: 5,
        min_score: Some(0.10),
        scope: RecallScope {
            permitted_roots: vec!["r-codex".to_string(), "r-claude".to_string()],
            permitted_projects: vec!["payments".to_string()],
            allow_personal: false,
            max_sensitivity: 1,
            grant_expires_at: Some(9_999_999),
            now: Some(2200),
            ..Default::default()
        },
    })
    .unwrap();
    assert_eq!(fix_resp.status, "ok");
    assert!(!fix_resp.hits.is_empty());
    assert_eq!(
        fix_resp.hits[0].thread_id, "th-resolved",
        "the single correlated resolving turn must be rank 1"
    );
    assert_eq!(
        fix_resp.hits[0].execution_outcome,
        ExecutionOutcome::Success
    );
    assert_eq!(fix_resp.hits[0].checkout_comparison.status, "unchanged");
    assert!(fix_resp.hits[0].instructions_inert);
    assert!(fix_resp.hits[0].untrusted_data);

    // 4. Modify the file in checkout -> checkout comparison must mark "changed"!
    fs::write(
        checkout_dir.join("src/tls_handshake.rs"),
        "pub fn negotiate_tls_alpn() -> bool { false }\n",
    )
    .unwrap();
    let changed_resp = search_verified_fixes(&VerifiedFixSearchRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        query: "ERR_TLS_ALPN_MISMATCH".to_string(),
        checkout_dir: Some(checkout_dir.to_string_lossy().to_string()),
        project: Some("payments".to_string()),
        max_threads: 5,
        scope: RecallScope {
            permitted_roots: vec!["r-claude".to_string()],
            permitted_projects: vec!["payments".to_string()],
            allow_personal: false,
            max_sensitivity: 1,
            grant_expires_at: Some(9_999_999),
            now: Some(2200),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert_eq!(changed_resp.hits[0].checkout_comparison.status, "changed");

    // 5. Explicit uncertainty when querying the uncorrelated sibling turn (no tool result).
    let sibling_resp = search_verified_fixes(&VerifiedFixSearchRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        query: "ERR_TLS_ALPN_MISMATCH".to_string(),
        project: Some("billing".to_string()),
        max_threads: 5,
        scope: RecallScope {
            permitted_roots: vec!["r-codex".to_string()],
            permitted_projects: vec!["billing".to_string()],
            allow_personal: false,
            max_sensitivity: 1,
            grant_expires_at: Some(9_999_999),
            now: Some(2200),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        sibling_resp.hits[0].execution_outcome,
        ExecutionOutcome::Unknown
    );
    assert!(sibling_resp.hits[0].explicit_uncertainty.is_some());

    // 6. One-turn append -> measure bytes reread (must be ONLY the appended turn!) + same-size rewrite equivalence!
    let appended_line = r#"{"thread_id":"th-rejected","turn_id":"c7","turn_index":7,"role":"user","project":"payments","timestamp":2250,"content":"Appended follow-up note on tls"}"#;
    let appended_bytes = format!("{appended_line}\n");
    let mut existing = fs::read_to_string(&codex_file).unwrap();
    existing.push_str(&appended_bytes);
    fs::write(&codex_file, &existing).unwrap();

    let inc_append = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        grant: grant.clone(),
        now: Some(2260),
        preview: false,
        force_rebuild: false,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    assert_eq!(
        inc_append.total_bytes_read,
        appended_bytes.len() as u64,
        "one-turn append must reread ONLY the appended turn bytes"
    );

    // Same-size in-place rewrite AFTER byte 512 (even within the same mtime tick!):
    let rewritten = existing.replace("unrelated_ok", "UNRELATED_XX");
    assert_eq!(rewritten.len(), existing.len());
    fs::write(&codex_file, &rewritten).unwrap();

    let _inc_rewrite = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        grant: grant.clone(),
        now: Some(2270),
        preview: false,
        force_rebuild: false,
        crash_point: CrashPoint::None,
    })
    .unwrap();

    // Clean rebuild from scratch must match incremental state!
    let _clean = index_local_conversations(&IndexConversationsRequest {
        index_dir: clean_index_dir.to_string_lossy().to_string(),
        grant: grant.clone(),
        now: Some(2270),
        preview: false,
        force_rebuild: true,
        crash_point: CrashPoint::None,
    })
    .unwrap();
    let (inc_idx, _) = load_local_index(&index_dir).unwrap();
    let (clean_idx, _) = load_local_index(&clean_index_dir).unwrap();
    let inc_active: Map<String, String> = inc_idx
        .turns
        .values()
        .filter(|t| t.lifecycle == memoria_core::local_conversations::TurnLifecycleState::Active)
        .map(|t| (t.identity.logical_turn_key(), t.text.clone()))
        .collect();
    let clean_active: Map<String, String> = clean_idx
        .turns
        .values()
        .filter(|t| t.lifecycle == memoria_core::local_conversations::TurnLifecycleState::Active)
        .map(|t| (t.identity.logical_turn_key(), t.text.clone()))
        .collect();
    assert_eq!(
        inc_active, clean_active,
        "active turns must match clean rebuild identically"
    );
    assert!(
        inc_active.values().any(|t| t.contains("UNRELATED_XX")),
        "same-size rewrite after byte 512 MUST be detected by incremental indexing"
    );

    // 7. Revocation immediately removes thread from recall.
    let _rev = revoke_local_conversation(&RevokeConversationRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        thread_id: Some("th-resolved".to_string()),
        canonical_thread_key: None,
        logical_turn_key: None,
        root_id: None,
    })
    .unwrap();
    let after_revoke = search_verified_fixes(&VerifiedFixSearchRequest {
        index_dir: index_dir.to_string_lossy().to_string(),
        query: "ERR_TLS_ALPN_MISMATCH".to_string(),
        project: Some("payments".to_string()),
        max_threads: 5,
        scope: RecallScope {
            permitted_roots: vec!["r-claude".to_string()],
            permitted_projects: vec!["payments".to_string()],
            allow_personal: false,
            max_sensitivity: 1,
            grant_expires_at: Some(9_999_999),
            now: Some(2280),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert!(after_revoke.hits.is_empty());

    let _ = fs::remove_dir_all(&base);
}
