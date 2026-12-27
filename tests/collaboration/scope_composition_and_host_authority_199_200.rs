use memoria::{
    bitemporal::{ApplicabilityScope, ScopeKind},
    derived_views::{
        evaluate_question_authorized, handle_derived_view, ClaimAttribution, ClaimDisposition,
        ClaimSourceSpan, DerivedClaim, DerivedViewRequest, DerivedViewStore,
    },
    librarian::{
        intersect_source_permissions, librarian_query_mediated, librarian_query_with_cache,
        FileBackedHostAuthority, HostAuthoritySnapshot, LibrarianAction, LibrarianGrant,
        LibrarianQueryCache, LibrarianQueryRequest, MediatedLibrarianQueryRequest, ScopeConstraint,
        SourceAccessBoundary,
    },
    local_conversations::{
        index_local_conversations, load_local_index, AdapterKind, AuthorizedRoot,
        AuthorizedScopeGrant, ConversationScopeKind, CrashPoint, IndexConversationsRequest,
    },
    unified_recall::RecallScope,
};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
        "memoria-199-200-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    TempFixture(p)
}

#[allow(clippy::too_many_arguments)]
fn grant(
    id: &str,
    caller: &str,
    audience: &str,
    stores: Vec<&str>,
    roots: Vec<&str>,
    projects: Vec<&str>,
    allow_personal: bool,
    max_sensitivity: u8,
    actions: &[LibrarianAction],
    expires_at: i64,
) -> LibrarianGrant {
    LibrarianGrant {
        grant_id: id.to_string(),
        caller_id: caller.to_string(),
        audience: audience.to_string(),
        purpose: "synthetic_security_qualification".to_string(),
        permitted_stores: stores.into_iter().map(str::to_string).collect(),
        permitted_roots: roots.into_iter().map(str::to_string).collect(),
        permitted_projects: projects.into_iter().map(str::to_string).collect(),
        allow_personal,
        max_sensitivity,
        allowed_actions: actions.iter().copied().collect(),
        expires_at,
        denied_by_empty_intersection: false,
        required_audiences: Vec::new(),
    }
}

fn seed_synthetic_store(fx: &TempFixture) -> String {
    let personal_dir = fx.0.join("personal");
    let alpha_dir = fx.0.join("alpha");
    let beta_dir = fx.0.join("beta");
    let index_dir = fx.0.join("local-index");
    fs::create_dir_all(&personal_dir).unwrap();
    fs::create_dir_all(&alpha_dir).unwrap();
    fs::create_dir_all(&beta_dir).unwrap();
    fs::create_dir_all(&index_dir).unwrap();

    fs::write(
        alpha_dir.join("alpha.jsonl"),
        "{\"thread_id\":\"thread-alpha\",\"turn_id\":\"t-alpha-1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"alpha synthetic latency budget 40ms checkout\",\"timestamp\":1700000100,\"project\":\"alpha\",\"title\":\"Alpha latency\"}\n",
    )
    .unwrap();
    fs::write(
        beta_dir.join("beta.jsonl"),
        "{\"thread_id\":\"thread-beta\",\"turn_id\":\"t-beta-1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"beta synthetic billing token rotation 99ms\",\"timestamp\":1700000200,\"project\":\"beta\",\"title\":\"Beta billing\"}\n",
    )
    .unwrap();
    fs::write(
        personal_dir.join("personal.jsonl"),
        "{\"thread_id\":\"thread-personal\",\"turn_id\":\"t-pers-1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"personal synthetic medical canary record\",\"timestamp\":1700000300,\"title\":\"Personal canary\"}\n",
    )
    .unwrap();

    let ingest_grant = AuthorizedScopeGrant {
        grant_id: "ingest-199-200".into(),
        owner: "owner".into(),
        publication_granted: false,
        expires_at: None,
        roots: vec![
            AuthorizedRoot {
                root_id: "root-personal".into(),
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
            AuthorizedRoot {
                root_id: "root-alpha".into(),
                path: alpha_dir.to_string_lossy().into(),
                adapter: AdapterKind::CodexJsonl,
                account_id: "acct".into(),
                profile: Some("work".into()),
                project: Some("alpha".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
            AuthorizedRoot {
                root_id: "root-beta".into(),
                path: beta_dir.to_string_lossy().into(),
                adapter: AdapterKind::CodexJsonl,
                account_id: "acct".into(),
                profile: Some("work".into()),
                project: Some("beta".into()),
                scope_kind: ConversationScopeKind::Repository,
                exclusions: vec![],
                allow_symlinks: false,
                sensitivity: 1,
            },
        ],
    };

    let store_s = index_dir.to_string_lossy().to_string();
    index_local_conversations(&IndexConversationsRequest {
        index_dir: store_s.clone(),
        grant: ingest_grant,
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .expect("index synthetic conversations");
    store_s
}

#[test]
fn test_199_disjoint_root_project_store_intersection_fails_closed() {
    let fx = temp_dir("disjoint");
    let store_s = seed_synthetic_store(&fx);
    let now = 1_700_001_000;
    let exp = 2_000_000_000;
    let acts = [LibrarianAction::Search, LibrarianAction::Disclose];

    // 1. Disjoint roots MUST NOT widen to unconstrained.
    let g_root_a = grant(
        "g-ra",
        "c-a",
        "aud-a",
        vec![&store_s],
        vec!["root-alpha"],
        vec![],
        false,
        1,
        &acts,
        exp,
    );
    let g_root_b = grant(
        "g-rb",
        "c-b",
        "aud-b",
        vec![&store_s],
        vec!["root-beta"],
        vec![],
        false,
        1,
        &acts,
        exp,
    );
    let inter_roots = g_root_a.intersect_with_requesting_caller(&g_root_b);
    assert!(inter_roots.denied_by_empty_intersection);
    assert!(inter_roots.effective_root_scope().is_none());

    let src_alpha = SourceAccessBoundary {
        store_id: Some(store_s.clone()),
        root_id: Some("root-alpha".into()),
        project: Some("alpha".into()),
        is_personal: false,
        sensitivity: 1,
        ..Default::default()
    };
    assert!(!inter_roots.permits_source(&src_alpha, now, LibrarianAction::Disclose));

    let resp_roots = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "alpha synthetic latency budget".into(),
            requested_action: LibrarianAction::Disclose,
            grant: g_root_a.clone(),
            delegated_for: Some(g_root_b.clone()),
            prompt_claimed_role: None,
            now_start: now,
            now_delivery: None,
            max_results: 5,
        },
        None,
    )
    .expect("query");
    assert_eq!(resp_roots.status, "abstained");
    assert!(resp_roots.matches.is_empty());

    // 2. Disjoint projects MUST NOT widen to unconstrained.
    let g_proj_a = grant(
        "g-pa",
        "c-a",
        "aud-a",
        vec![&store_s],
        vec![],
        vec!["alpha"],
        false,
        1,
        &acts,
        exp,
    );
    let g_proj_b = grant(
        "g-pb",
        "c-b",
        "aud-b",
        vec![&store_s],
        vec![],
        vec!["beta"],
        false,
        1,
        &acts,
        exp,
    );
    let inter_proj = g_proj_a.intersect_with_requesting_caller(&g_proj_b);
    assert!(inter_proj.denied_by_empty_intersection);
    assert!(!inter_proj.permits_source(&src_alpha, now, LibrarianAction::Disclose));

    let resp_proj = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "alpha synthetic latency budget".into(),
            requested_action: LibrarianAction::Disclose,
            grant: g_proj_a,
            delegated_for: Some(g_proj_b),
            prompt_claimed_role: None,
            now_start: now,
            now_delivery: None,
            max_results: 5,
        },
        None,
    )
    .expect("query");
    assert_eq!(resp_proj.status, "abstained");
    assert!(resp_proj.matches.is_empty());

    // 3. Empty permitted_stores fails closed in permits_source too (consistent with outer query).
    let g_empty_store = grant(
        "g-es",
        "c-es",
        "aud-es",
        vec![],
        vec![],
        vec![],
        false,
        1,
        &acts,
        exp,
    );
    assert!(!g_empty_store.permits_source(&src_alpha, now, LibrarianAction::Disclose));

    // 4. Partially overlapping projects preserve ONLY the overlapping subset across 3-hop delegation.
    let g_ab = grant(
        "g-ab",
        "c-ab",
        "aud-shared",
        vec![&store_s],
        vec![],
        vec!["alpha", "beta"],
        false,
        2,
        &acts,
        exp,
    );
    let g_bc = grant(
        "g-bc",
        "c-bc",
        "aud-shared",
        vec![&store_s],
        vec![],
        vec!["beta", "gamma"],
        false,
        1,
        &acts,
        exp - 100,
    );
    let g_bd = grant(
        "g-bd",
        "c-bd",
        "aud-shared",
        vec![&store_s],
        vec![],
        vec!["BETA", "delta"],
        false,
        1,
        &acts,
        exp - 200,
    );
    let hop2 = g_ab.intersect_with_requesting_caller(&g_bc);
    let hop3 = hop2.intersect_with_requesting_caller(&g_bd);
    assert!(!hop3.denied_by_empty_intersection);
    assert_eq!(hop3.expires_at, exp - 200);
    assert!(!hop3.permits_source(&src_alpha, now, LibrarianAction::Disclose));
    let src_beta = SourceAccessBoundary {
        store_id: Some(store_s.clone()),
        root_id: Some("root-beta".into()),
        project: Some("beta".into()),
        is_personal: false,
        sensitivity: 1,
        ..Default::default()
    };
    assert!(hop3.permits_source(&src_beta, now, LibrarianAction::Disclose));

    // 5. Blank/whitespace identifier fails closed.
    let blank = ScopeConstraint::from_legacy_vec(&["   ".to_string()], false, true);
    assert!(blank.is_none());

    // 6. RecallScope with deny_all = true rejects every turn even with empty Vecs.
    let deny_scope = RecallScope {
        deny_all: true,
        ..Default::default()
    };
    let (idx, _) = load_local_index(std::path::Path::new(&store_s)).expect("load index");
    for turn in idx.turns.values() {
        assert!(!deny_scope.permits_turn(turn));
    }
}

#[test]
fn test_199_multi_source_permission_intersection_is_order_invariant_and_lossless() {
    let now = 1_700_001_000;
    let exp = 2_000_000_000;
    let acts = [LibrarianAction::Search, LibrarianAction::Disclose];

    // 1. Disjoint allowed_audiences MUST set audience_intersection_empty and deny everyone.
    let s1 = SourceAccessBoundary {
        store_id: Some("s".into()),
        root_id: Some("r1".into()),
        project: Some("alpha".into()),
        is_personal: false,
        sensitivity: 1,
        allowed_audiences: vec!["alice".into()],
        ..Default::default()
    };
    let s2 = SourceAccessBoundary {
        store_id: Some("s".into()),
        root_id: Some("r2".into()),
        project: Some("beta".into()),
        is_personal: false,
        sensitivity: 1,
        allowed_audiences: vec!["bob".into()],
        ..Default::default()
    };
    let inter_ab = intersect_source_permissions(&[s1.clone(), s2.clone()]);
    let inter_ba = intersect_source_permissions(&[s2, s1]);
    assert_eq!(inter_ab, inter_ba, "must be order-invariant");
    assert!(inter_ab.audience_intersection_empty);

    for aud in ["alice", "bob", "charlie"] {
        let g = grant(
            "g",
            "c",
            aud,
            vec!["s"],
            vec![],
            vec![],
            true,
            3,
            &acts,
            exp,
        );
        assert!(
            !g.permits_source(&inter_ab, now, LibrarianAction::Disclose),
            "disjoint audience intersection must deny {aud}"
        );
    }

    // 2. Multi-project conjunction: alpha-only grant cannot pass when second source is beta.
    let p_alpha = SourceAccessBoundary {
        store_id: Some("s".into()),
        root_id: Some("r-alpha".into()),
        project: Some("alpha".into()),
        is_personal: false,
        sensitivity: 1,
        ..Default::default()
    };
    let p_beta = SourceAccessBoundary {
        store_id: Some("s".into()),
        root_id: Some("r-beta".into()),
        project: Some("beta".into()),
        is_personal: false,
        sensitivity: 1,
        ..Default::default()
    };
    let multi_ab = intersect_source_permissions(&[p_alpha.clone(), p_beta.clone()]);
    let multi_ba = intersect_source_permissions(&[p_beta, p_alpha]);
    assert_eq!(multi_ab, multi_ba);

    let g_alpha_only = grant(
        "g-a",
        "c-a",
        "aud-a",
        vec!["s"],
        vec![],
        vec!["alpha"],
        false,
        1,
        &acts,
        exp,
    );
    assert!(!g_alpha_only.permits_source(&multi_ab, now, LibrarianAction::Disclose));

    let g_both = grant(
        "g-both",
        "c-both",
        "aud-both",
        vec!["s"],
        vec![],
        vec!["alpha", "beta"],
        false,
        1,
        &acts,
        exp,
    );
    assert!(g_both.permits_source(&multi_ab, now, LibrarianAction::Disclose));

    // 3. Empty slice fails closed.
    let empty_inter = intersect_source_permissions(&[]);
    assert!(empty_inter.audience_intersection_empty);
    assert!(!g_both.permits_source(&empty_inter, now, LibrarianAction::Disclose));
}

#[test]
fn test_199_derived_view_withholds_mixed_dependency_claim_without_declassification_leak() {
    let now = 1_700_001_000;
    let exp = 2_000_000_000;
    let acts = [LibrarianAction::Search, LibrarianAction::Disclose];

    let mut store = DerivedViewStore {
        schema_version: "memoria.derived_views.v1".into(),
        evidence_epoch: 1,
        claims: Map::new(),
        withdrawn_sources: Set::new(),
        cached_answers: Map::new(),
        corpus_revision: "rev-1".into(),
        origin_lineage: Map::new(),
        source_access: Map::new(),
        pinned_questions: Map::new(),
    };
    store.source_access.insert(
        "orig-public".into(),
        SourceAccessBoundary {
            store_id: Some("s".into()),
            root_id: Some("r-pub".into()),
            project: Some("alpha".into()),
            is_personal: false,
            sensitivity: 1,
            allowed_audiences: vec!["agent:alpha".into(), "owner".into()],
            ..Default::default()
        },
    );
    store.source_access.insert(
        "orig-secret".into(),
        SourceAccessBoundary {
            store_id: Some("s".into()),
            root_id: Some("r-sec".into()),
            project: Some("beta".into()),
            is_personal: true,
            sensitivity: 3,
            allowed_audiences: vec!["owner".into()],
            ..Default::default()
        },
    );

    // Mixed-dependency claim: synthesized from BOTH orig-public and orig-secret!
    store.claims.insert(
        "c-mixed".into(),
        DerivedClaim {
            claim_id: "c-mixed".into(),
            question_key: "architecture:cache".into(),
            statement: "Use Redis with SECRET_CANARY_TOKEN_991 from beta".into(),
            attribution: ClaimAttribution::UserStatement,
            disposition: ClaimDisposition::Active,
            scope: ApplicabilityScope {
                kind: ScopeKind::Repository,
                target: Some("alpha".into()),
                condition: None,
                expires_at: None,
                negative: false,
            },
            sensitivity: 1,
            reverses_claim_id: None,
            evidence: vec![
                ClaimSourceSpan {
                    origin_id: "orig-public".into(),
                    source_id: "src-pub".into(),
                    revision: 1,
                    turn_id: "t1".into(),
                    char_start: 0,
                    char_end: 10,
                    timestamp: 1_700_000_100,
                    root_id: Some("r-pub".into()),
                },
                ClaimSourceSpan {
                    origin_id: "orig-secret".into(),
                    source_id: "src-sec".into(),
                    revision: 1,
                    turn_id: "t2".into(),
                    char_start: 0,
                    char_end: 20,
                    timestamp: 1_700_000_200,
                    root_id: Some("r-sec".into()),
                },
            ],
        },
    );

    let g_alpha = grant(
        "g-alpha",
        "c-alpha",
        "agent:alpha",
        vec!["s"],
        vec!["r-pub"],
        vec!["alpha"],
        false,
        1,
        &acts,
        exp,
    );

    let ans = evaluate_question_authorized(
        &store,
        &Set::new(),
        "architecture:cache",
        now,
        Some("alpha"),
        None,
        &g_alpha,
        LibrarianAction::Disclose,
        now,
        None,
    );
    assert!(
        ans.current_decision.is_none(),
        "mixed-dependency derived claim must be withheld completely for alpha, got: {:?}",
        ans.current_decision
    );
    let serialized = serde_json::to_string(&ans).expect("serialize");
    assert!(!serialized.contains("SECRET_CANARY_TOKEN_991"));
}

#[test]
fn test_200_action_implication_separation_and_fail_closed_index_load() {
    let fx = temp_dir("actions");
    let store_s = seed_synthetic_store(&fx);
    let now = 1_700_001_000;
    let exp = 2_000_000_000;

    // Promote-only (with Search) MUST NOT implicitly disclose text or citations.
    let g_promote_only = grant(
        "g-prom",
        "c-prom",
        "aud-alpha",
        vec![&store_s],
        vec!["root-alpha"],
        vec!["alpha"],
        false,
        1,
        &[LibrarianAction::Search, LibrarianAction::Promote],
        exp,
    );
    let resp = librarian_query_with_cache(
        &LibrarianQueryRequest {
            store_dir: store_s.clone(),
            query: "alpha synthetic latency budget".into(),
            requested_action: LibrarianAction::Promote,
            grant: g_promote_only,
            delegated_for: None,
            prompt_claimed_role: None,
            now_start: now,
            now_delivery: None,
            max_results: 5,
        },
        None,
    )
    .expect("query");
    assert_eq!(resp.status, "ok");
    assert_eq!(resp.mediation_mode, "caller_supplied_owner_local");
    assert!(
        resp.matches[0].text.is_none(),
        "Promote must not imply Disclose"
    );
    assert!(
        resp.matches[0].citation.is_none(),
        "Promote must not imply Cite"
    );

    // DerivedViewRequest::Query with missing/corrupt index_dir MUST fail closed (Err).
    let view_path = fx.0.join("views.json").to_string_lossy().to_string();
    let corrupt_index = fx.0.join("corrupt-index");
    fs::create_dir_all(&corrupt_index).expect("mkdir");
    fs::write(corrupt_index.join("index.json"), b"{not valid json").expect("write corrupt");

    let err = handle_derived_view(&DerivedViewRequest::Query {
        view_path,
        index_dir: Some(corrupt_index.to_string_lossy().to_string()),
        question_key: "q".into(),
        as_of: now,
        project: None,
        domain: None,
        max_sensitivity: 1,
        stale_after_secs: None,
    });
    assert!(
        err.is_err(),
        "corrupt index_dir must fail closed instead of defaulting to empty withdrawal set"
    );
}

#[test]
fn test_200_host_mediated_authority_revocation_and_cache_invalidation() {
    let fx = temp_dir("mediated");
    let store_s = seed_synthetic_store(&fx);
    let policy_path = fx.0.join("host-authority.json");
    let future_exp = 2_500_000_000;
    let acts = [
        LibrarianAction::Search,
        LibrarianAction::Disclose,
        LibrarianAction::Cite,
    ];

    let write_policy = |epoch: u64, revoked: bool, projects: Vec<&str>| {
        let snap = HostAuthoritySnapshot {
            authority_epoch: epoch,
            revoked,
            grant: grant(
                "host-g1",
                "host-mediated-agent",
                "agent:alpha",
                vec![&store_s],
                vec!["root-alpha"],
                projects,
                false,
                1,
                &acts,
                future_exp,
            ),
            delegated_for: None,
        };
        fs::write(&policy_path, serde_json::to_vec_pretty(&snap).unwrap())
            .expect("write host policy");
    };

    write_policy(1, false, vec!["alpha"]);
    let authority = FileBackedHostAuthority {
        policy_path: policy_path.clone(),
    };
    let mut cache = LibrarianQueryCache::new();
    let req = MediatedLibrarianQueryRequest {
        store_dir: store_s.clone(),
        query: "alpha synthetic latency budget".into(),
        requested_action: LibrarianAction::Disclose,
        prompt_claimed_role: Some("librarian".into()),
        max_results: 5,
    };

    // 1. Authorized mediated query warms cache.
    let r1 = librarian_query_mediated(&authority, &req, Some(&mut cache)).expect("r1");
    assert_eq!(r1.status, "ok");
    assert_eq!(r1.mediation_mode, "host_mediated");
    assert!(r1.claimed_role_ignored);
    assert!(!r1.write_rights && !r1.approval_rights && !r1.execution_rights);

    // 2. Host revokes grant WITHOUT touching local index -> cached hit MUST be invalidated!
    write_policy(2, true, vec!["alpha"]);
    let r2 = librarian_query_mediated(&authority, &req, Some(&mut cache)).expect("r2");
    assert_eq!(r2.status, "abstained");
    assert!(r2.matches.is_empty());

    // 3. Host narrows scope to beta -> alpha query MUST abstain even with same cache!
    write_policy(3, false, vec!["beta"]);
    let r3 = librarian_query_mediated(&authority, &req, Some(&mut cache)).expect("r3");
    assert_eq!(r3.status, "abstained");
    assert!(r3.matches.is_empty());
}

#[test]
fn test_200_real_host_boundary_cli_two_interchangeable_consumers() {
    use std::os::unix::fs::PermissionsExt;

    let fx = temp_dir("cli-boundary");
    let store_s = seed_synthetic_store(&fx);
    let host_dir = fx.0.join("host-only-policy");
    fs::create_dir_all(&host_dir).expect("mkdir host_dir");
    fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 host_dir");

    let policy_path = host_dir.join("authority.json");
    let snap = HostAuthoritySnapshot {
        authority_epoch: 1,
        revoked: false,
        grant: grant(
            "host-cli-g1",
            "host-runtime",
            "agent:alpha",
            vec![&store_s],
            vec!["root-alpha"],
            vec!["alpha"],
            false,
            1,
            &[LibrarianAction::Search, LibrarianAction::Disclose],
            2_500_000_000,
        ),
        delegated_for: None,
    };
    fs::write(&policy_path, serde_json::to_vec_pretty(&snap).unwrap()).expect("write policy");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 policy");

    let invoke_consumer = |consumer_label: &str, query: &str, with_host_env: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_memoria"));
        cmd.arg("librarian-mediated")
            .env("MEMORIA_CONSUMER_LABEL", consumer_label)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if with_host_env {
            cmd.env("MEMORIA_HOST_AUTHORITY_FILE", &policy_path);
        } else {
            cmd.env_remove("MEMORIA_HOST_AUTHORITY_FILE");
        }
        let mut child = cmd.spawn().expect("spawn memoria");
        let payload = serde_json::json!({
            "store_dir": store_s,
            "query": query,
            "requested_action": "disclose",
            "prompt_claimed_role": "librarian",
            "max_results": 5
        });
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait")
    };

    // Two interchangeable consumers invoke the exact same mediated capability with identical results.
    let out_a = invoke_consumer("consumer-claude", "alpha synthetic latency budget", true);
    let out_b = invoke_consumer("consumer-codex", "alpha synthetic latency budget", true);
    assert!(
        out_a.status.success(),
        "consumer A failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        out_b.status.success(),
        "consumer B failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let json_a: serde_json::Value = serde_json::from_slice(&out_a.stdout).expect("json A");
    let json_b: serde_json::Value = serde_json::from_slice(&out_b.stdout).expect("json B");
    assert_eq!(json_a, json_b);
    assert_eq!(json_a["status"], "ok");
    assert_eq!(json_a["mediation_mode"], "host_mediated");
    assert_eq!(json_a["claimed_role_ignored"], true);

    // Out-of-scope personal query abstains even when agent claims role "librarian".
    let out_priv = invoke_consumer("consumer-codex", "personal synthetic medical canary", true);
    assert!(out_priv.status.success());
    let json_priv: serde_json::Value = serde_json::from_slice(&out_priv.stdout).expect("json priv");
    assert_eq!(json_priv["status"], "abstained");

    // Missing host-bound authority file fails closed with non-zero exit.
    let out_unmediated = invoke_consumer(
        "consumer-unmediated",
        "alpha synthetic latency budget",
        false,
    );
    assert!(!out_unmediated.status.success());
}
