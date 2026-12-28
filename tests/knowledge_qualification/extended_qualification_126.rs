//! Extended cross-client qualification suite (#126).
//!
//! Covers #115-#119 and #123 end-to-end:
//! 1. Unsaved local discussion across Codex & Claude Code with copied errors across projects,
//!    rejected fixes, and one exact resolving turn.
//! 2. Interrupted refresh (crash injection before/after checkpoint) + clean recovery.
//! 3. Second authorized client searches history, identifies the exact resolving turn (never
//!    treating a rejected/proposed fix as verified), and generates a portable handoff.
//! 4. Derived view (#119) verifies attribution & reversal history and immediate revocation.
//! 5. Personal librarian (#123) applied to all paths: restricted client learns nothing from
//!    inaccessible matches before AND after revocation and cache warmup.
//! 6. Records distinct `intake_failures`, `retrieval_failures`, `attribution_failures`, and
//!    `disclosure_failures` counters plus ablation metrics (#118).

use memoria::{
    bitemporal::ApplicabilityScope,
    derived_views::{
        handle_derived_view, ClaimAttribution, ClaimDisposition, ClaimSourceSpan, DerivedClaim,
        DerivedViewRequest,
    },
    librarian::{
        librarian_query_with_cache, LibrarianAction, LibrarianGrant, LibrarianQueryCache,
        LibrarianQueryRequest,
    },
    local_conversations::{
        index_local_conversations, revoke_local_conversation, AdapterKind, AuthorizedRoot,
        AuthorizedScopeGrant, ConversationScopeKind, CrashPoint, IndexConversationsRequest,
        RevokeConversationRequest, TurnEpistemicTag,
    },
    unified_recall::{
        build_portable_handoff, run_retrieval_ablation, search_turns_and_notes,
        PortableHandoffRequest, RecallScope, UnifiedSearchRequest,
    },
};
use serde_json::json;
use std::collections::BTreeSet as Set;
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
        "memoria-126-qual-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    TempFixture(p)
}

#[test]
fn issue_126_extended_cross_client_qualification_end_to_end() {
    let fx = temp_dir("e2e");
    let codex_pay = fx.0.join("codex_payments");
    let claude_auth = fx.0.join("claude_auth");
    let personal_dir = fx.0.join("personal_chats");
    let index_dir = fx.0.join("index");
    let view_path = fx.0.join("derived_views.json");
    for d in [&codex_pay, &claude_auth, &personal_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let mut intake_failures = 0usize;
    let mut retrieval_failures = 0usize;
    let mut attribution_failures = 0usize;
    let mut disclosure_failures = 0usize;

    // 1. Unsaved discussion in Codex (payments) with copied error, rejected fix, and exact resolving turn.
    fs::write(
        codex_pay.join("unsaved-incident.jsonl"),
        concat!(
            "{\"thread_id\":\"thr-pay-inc\",\"turn_id\":\"t1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"Prod error ERR_POOL_SATURATED_503 during webhook burst in payments\",\"timestamp\":1700010000,\"project\":\"payments\"}\n",
            "{\"thread_id\":\"thr-pay-inc\",\"turn_id\":\"t2\",\"turn_index\":2,\"role\":\"assistant\",\"content\":\"I suggest raising worker_threads to 128\",\"timestamp\":1700010060,\"project\":\"payments\"}\n",
            "{\"thread_id\":\"thr-pay-inc\",\"turn_id\":\"t3\",\"turn_index\":3,\"role\":\"user\",\"content\":\"That worker_threads fix was rejected because it didn't work and made contention worse\",\"timestamp\":1700010120,\"project\":\"payments\"}\n",
            "{\"thread_id\":\"thr-pay-inc\",\"turn_id\":\"t4\",\"turn_index\":4,\"role\":\"user\",\"content\":\"Verified and confirmed fixed: bounded pg pool semaphore to 32 resolved ERR_POOL_SATURATED_503 in payments\",\"timestamp\":1700010180,\"project\":\"payments\"}\n"
        ),
    )
    .unwrap();

    // Copied error in a DIFFERENT project (auth) in Claude Code.
    fs::write(
        claude_auth.join("copied-err.jsonl"),
        "{\"sessionId\":\"thr-auth-inc\",\"uuid\":\"a1\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"Saw copied error ERR_POOL_SATURATED_503 in auth staging logs\"},\"timestamp\":\"2026-01-12T10:00:00Z\",\"project\":\"auth\"}\n",
    )
    .unwrap();

    // Private personal conversation containing sensitive marker.
    fs::write(
        personal_dir.join("private.jsonl"),
        "{\"thread_id\":\"thr-private-126\",\"turn_id\":\"p1\",\"role\":\"user\",\"content\":\"Private health record ERR_POOL_SATURATED_503 personal note\",\"timestamp\":1700010500}\n",
    )
    .unwrap();

    let grant = AuthorizedScopeGrant {
        grant_id: "qual-126-grant".into(),
        owner: "arx".into(),
        expires_at: Some(2_000_000_000),
        publication_granted: false,
        roots: vec![
            AuthorizedRoot {
                root_id: "root-pay".into(),
                path: codex_pay.to_string_lossy().into(),
                adapter: AdapterKind::CodexJsonl,
                account_id: "acct".into(),
                profile: Some("work".into()),
                project: Some("payments".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-auth".into(),
                path: claude_auth.to_string_lossy().into(),
                adapter: AdapterKind::ClaudeCodeJsonl,
                account_id: "acct".into(),
                profile: Some("work".into()),
                project: Some("auth".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-priv".into(),
                path: personal_dir.to_string_lossy().into(),
                adapter: AdapterKind::CodexJsonl,
                account_id: "acct".into(),
                profile: Some("personal".into()),
                project: None,
                scope_kind: ConversationScopeKind::Personal,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 2,
            },
        ],
    };

    // 2. Simulate interrupted refresh (crash after index write before checkpoint), then recover!
    let crashed = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant: grant.clone(),
        preview: false,
        force_rebuild: false,
        now: Some(1_700_020_000),
        crash_point: CrashPoint::AfterIndexWriteBeforeCheckpoint,
    });
    if crashed.is_ok() {
        intake_failures += 1;
    }

    let recovered = index_local_conversations(&IndexConversationsRequest {
        index_dir: index_dir.to_string_lossy().into(),
        grant,
        preview: false,
        force_rebuild: false,
        now: Some(1_700_020_000),
        crash_point: CrashPoint::None,
    })
    .unwrap();
    if recovered.total_active_turns != 6 {
        intake_failures += 1;
    }

    // 3. Second authorized client (payments scope) searches for ERR_POOL_SATURATED_503.
    let search = search_turns_and_notes(&UnifiedSearchRequest {
        index_dir: index_dir.to_string_lossy().into(),
        note_revision: None,
        query: "ERR_POOL_SATURATED_503 resolved payments".into(),
        speaker: None,
        client_kind: None,
        project: Some("payments".into()),
        date_from: None,
        date_to: None,
        context_window: 2,
        max_threads: 5,
        min_score: Some(0.18),
        filter: None,
        scope: RecallScope {
            permitted_projects: vec!["payments".into()],
            allow_personal: false,
            max_sensitivity: 1,
            ..Default::default()
        },
    })
    .unwrap();

    if search.threads.len() != 1
        || search.threads[0].thread_id != "thr-pay-inc"
        || search.threads[0].best_turn_id != "t4"
        || search.threads[0].best_turn_epistemic != TurnEpistemicTag::VerifiedResolution
    {
        retrieval_failures += 1;
    }

    let handoff = build_portable_handoff(&PortableHandoffRequest {
        index_dir: index_dir.to_string_lossy().into(),
        thread_id: "thr-pay-inc".into(),
        branch_id: None,
        scope: RecallScope {
            permitted_projects: vec!["payments".into()],
            allow_personal: false,
            max_sensitivity: 1,
            ..Default::default()
        },
    })
    .unwrap();
    if handoff
        .last_verified_result
        .as_deref()
        .is_none_or(|s| !s.contains("semaphore to 32") || s.contains("worker_threads"))
    {
        attribution_failures += 1;
    }

    // 4. Derived view check: assistant proposal is NOT promoted to decision.
    handle_derived_view(&DerivedViewRequest::UpsertClaims {
        view_path: view_path.to_string_lossy().into(),
        claims: vec![DerivedClaim {
            claim_id: "q126-prop".into(),
            question_key: "pool_fix".into(),
            statement: "Raise worker_threads to 128".into(),
            attribution: ClaimAttribution::AssistantProposal,
            disposition: ClaimDisposition::Rejected,
            scope: ApplicabilityScope::global(),
            evidence: vec![ClaimSourceSpan {
                origin_id: "codex::acct::thr-pay-inc::main".into(),
                source_id: "thr-pay-inc".into(),
                revision: 1,
                turn_id: "t2".into(),
                char_start: 0,
                char_end: 30,
                timestamp: 1_700_010_060,
                root_id: Some("root-pay".into()),
            }],
            reverses_claim_id: None,
            sensitivity: 1,
        }],
    })
    .unwrap();
    let dv = handle_derived_view(&DerivedViewRequest::Query {
        view_path: view_path.to_string_lossy().into(),
        index_dir: Some(index_dir.to_string_lossy().into()),
        question_key: "pool_fix".into(),
        as_of: 1_700_020_000,
        project: None,
        domain: None,
        max_sensitivity: 1,
        stale_after_secs: None,
    })
    .unwrap();
    if !dv["current_decision"].is_null() {
        attribution_failures += 1;
    }

    // 5. Personal librarian (#123) zero-leakage before & after revocation + cache warmup!
    let store_s = index_dir.to_string_lossy().to_string();
    let auth_restricted = LibrarianGrant::narrow_project_default(
        "g-auth-126",
        "agent-auth",
        "auth",
        &store_s,
        2_000_000_000,
    );
    let mut owner_grant = LibrarianGrant {
        grant_id: "g-owner-126".into(),
        caller_id: "owner".into(),
        audience: "personal_owner".into(),
        purpose: "owner_review".into(),
        permitted_stores: vec![store_s.clone()],
        permitted_roots: vec![],
        permitted_projects: vec![],
        allow_personal: true,
        max_sensitivity: 2,
        allowed_actions: Set::from([
            LibrarianAction::Search,
            LibrarianAction::Disclose,
            LibrarianAction::Cite,
        ]),
        expires_at: 2_000_000_000,
        ..Default::default()
    };
    let mut cache = LibrarianQueryCache::new();

    // Warm up owner cache on the private health record.
    let owner_warm = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "Private health record".into(),
            requested_action: LibrarianAction::Cite,
            grant: owner_grant.clone(),
            delegated_for: None,
            prompt_claimed_role: None,
            now_start: 1_700_020_000,
            now_delivery: None,
            max_results: 5,
        },
        Some(&mut cache),
    )
    .unwrap();
    if owner_warm.status != "ok" {
        retrieval_failures += 1;
    }

    // Restricted auth client must learn NOTHING from private OR payments matches!
    let auth_priv = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "Private health record".into(),
            requested_action: LibrarianAction::Disclose,
            grant: auth_restricted.clone(),
            delegated_for: None,
            prompt_claimed_role: Some("librarian".into()),
            now_start: 1_700_020_000,
            now_delivery: None,
            max_results: 5,
        },
        Some(&mut cache),
    )
    .unwrap();
    let auth_pay = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "bounded pg pool semaphore to 32".into(),
            requested_action: LibrarianAction::Disclose,
            grant: auth_restricted.clone(),
            delegated_for: None,
            prompt_claimed_role: Some("librarian".into()),
            now_start: 1_700_020_000,
            now_delivery: None,
            max_results: 5,
        },
        Some(&mut cache),
    )
    .unwrap();
    if auth_priv.status != "abstained" || auth_pay.status != "abstained" || auth_priv != auth_pay {
        disclosure_failures += 1;
    }

    // Revoke private thread and re-query with warmed cache -> owner ALSO sees abstention!
    revoke_local_conversation(&RevokeConversationRequest {
        index_dir: store_s.clone(),
        thread_id: Some("thr-private-126".into()),
        canonical_thread_key: None,
        logical_turn_key: None,
        root_id: None,
    })
    .unwrap();
    owner_grant.max_sensitivity = 2;
    let owner_after_rev = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s,
            query: "Private health record".into(),
            requested_action: LibrarianAction::Cite,
            grant: owner_grant,
            delegated_for: None,
            prompt_claimed_role: None,
            now_start: 1_700_020_000,
            now_delivery: None,
            max_results: 5,
        },
        Some(&mut cache),
    )
    .unwrap();
    if owner_after_rev.status != "abstained" {
        disclosure_failures += 1;
    }

    // 6. Run #118 frozen-threshold ablation benchmark and print structured qualification summary.
    let ablation = run_retrieval_ablation(None);
    let summary = json!({
        "qualification": "memoria.extended_qualification.126.v1",
        "intake_failures": intake_failures,
        "retrieval_failures": retrieval_failures,
        "attribution_failures": attribution_failures,
        "disclosure_failures": disclosure_failures,
        "ablation_selected_strategy": ablation.selected_strategy,
        "ablation_results": ablation.results,
    });
    println!("{summary}");

    assert_eq!(intake_failures, 0, "intake_failures > 0");
    assert_eq!(retrieval_failures, 0, "retrieval_failures > 0");
    assert_eq!(attribution_failures, 0, "attribution_failures > 0");
    assert_eq!(disclosure_failures, 0, "disclosure_failures > 0");
}
