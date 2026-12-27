//! Issue #133: Reproducible, offline qualification suite for recovering related research
//! from incomplete notes, logs, chat transcripts, and non-compiling code fragments with
//! cited matches, explicit match-kind attribution, bounded archive fuzzy candidate selection
//! past 2,000 records (2,000 vs 2,001 parity), and denied-store isolation.

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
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
        "memoria-133-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    Fixture(p)
}

fn run_raw(path: &Path, program: &str, args: &[&str], input: &[u8], ok: bool) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Qual133")
        .env("GIT_AUTHOR_EMAIL", "qual133@example.invalid")
        .env("GIT_COMMITTER_NAME", "Qual133")
        .env("GIT_COMMITTER_EMAIL", "qual133@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{program} {args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}

fn git(p: &Path, args: &[&str]) -> String {
    String::from_utf8(run_raw(p, "git", args, &[], true))
        .unwrap()
        .trim()
        .into()
}

fn memoria_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memoria"))
}

use super::common;

fn memoria(p: &Path, args: &[&str], input: &str) -> Value {
    let bin = memoria_bin();
    let upgraded = common::upgrade_write_fixture_str(args, input);
    let out = run_raw(p, bin.to_str().unwrap(), args, upgraded.as_bytes(), true);
    serde_json::from_slice(&out).unwrap_or_else(|e| {
        panic!(
            "invalid json from memoria {args:?}: {e}; raw={}",
            String::from_utf8_lossy(&out)
        )
    })
}

fn init_repo(p: &Path) -> String {
    git(p, &["init", "-b", "main"]);
    git(p, &["commit", "--allow-empty", "-m", "root"]);
    git(p, &["rev-parse", "HEAD"])
}

struct RawNote {
    id: u32,
    payload: String,
    source: String,
    time: String,
    labels: Vec<String>,
    edges: Vec<Value>,
}

fn make_node(
    id: u32,
    payload: &str,
    source: &str,
    time: &str,
    labels: &[&str],
    edges: Vec<Value>,
) -> RawNote {
    RawNote {
        id,
        payload: payload.to_owned(),
        source: source.to_owned(),
        time: time.to_owned(),
        labels: labels.iter().map(|s| (*s).to_owned()).collect(),
        edges,
    }
}

#[derive(Default)]
struct CaptureDict {
    source_ids: std::collections::BTreeMap<String, u32>,
    time_ids: std::collections::BTreeMap<String, u32>,
    label_ids: std::collections::BTreeMap<String, u32>,
    next_src: u32,
    next_time: u32,
    next_lbl: u32,
}

impl CaptureDict {
    fn new() -> Self {
        Self {
            source_ids: Default::default(),
            time_ids: Default::default(),
            label_ids: Default::default(),
            next_src: 1,
            next_time: 1,
            next_lbl: 1,
        }
    }
}

fn capture_batch(
    p: &Path,
    base: &str,
    branch: &str,
    notes: &[RawNote],
    dict: &mut CaptureDict,
    update_main: bool,
) -> String {
    let mut sources = serde_json::Map::new();
    let mut times = serde_json::Map::new();
    let mut labels = serde_json::Map::new();

    let mut nodes_json = Vec::with_capacity(notes.len());
    for n in notes {
        let sid = *dict.source_ids.entry(n.source.clone()).or_insert_with(|| {
            let id = dict.next_src;
            dict.next_src += 1;
            sources.insert(id.to_string(), json!(n.source));
            id
        });
        let tid = *dict.time_ids.entry(n.time.clone()).or_insert_with(|| {
            let id = dict.next_time;
            dict.next_time += 1;
            times.insert(id.to_string(), json!(n.time));
            id
        });
        let mut lids = Vec::with_capacity(n.labels.len());
        for l in &n.labels {
            let lid = *dict.label_ids.entry(l.clone()).or_insert_with(|| {
                let id = dict.next_lbl;
                dict.next_lbl += 1;
                labels.insert(id.to_string(), json!(l));
                id
            });
            lids.push(lid);
        }
        nodes_json.push(json!({
            "id": n.id,
            "payload": n.payload,
            "source": sid,
            "time": tid,
            "metadata": {
                "importance": 2,
                "node_kind": 0,
                "maintenance_state": 0
            },
            "context": {
                "provenance": "qual-133",
                "labels": lids,
                "edges": n.edges
            }
        }));
    }

    let req = json!({
        "version": 2,
        "base": base,
        "branch": branch,
        "sources": sources,
        "times": times,
        "labels": labels,
        "nodes": nodes_json
    });
    let res = memoria(p, &["capture"], &req.to_string());
    let commit = res["commit"].as_str().unwrap().to_owned();
    if update_main {
        git(p, &["update-ref", "refs/heads/main", &commit]);
    }
    commit
}

#[test]
fn issue_133_heterogeneous_cited_research_qualification_suite() {
    let fx = temp_dir("hetero");
    let p = &fx.0;
    let base = init_repo(p);

    // Build heterogeneous benign synthetic corpus:
    // 1: Incomplete personal note (abbreviated postgres vacuum freeze)
    // 2: Chat/meeting transcript (raft quorum election + synchronize replica)
    // 3: Runtime log / stack trace (bitemporal ledger + wal_checkpoint_flush)
    // 4: Partial non-compiling code fragment (wal_checkpoint_flush)
    // 5: Partial non-compiling code fragment with renamed identifier (journal_sync_commit)
    // 6: Recorded-link follow-up note linked explicitly to node 3 via `relates_to`
    // 7: Misleading near-match (similar surface tokens `auth_token_flush`, unrelated meaning)
    // 8: Misleading near-match (similar surface tokens `pg_vac_freeze_ui_frost`, unrelated meaning)
    // 9..14: Unrelated control documents
    let nodes = vec![
        make_node(
            1,
            "WIP note: postgres vacuum freeze on shard4 -- forgot xid wraparound threshold before Fri",
            "notes/personal/db-maintenance.md",
            "2026-04-01",
            &["database", "wip"],
            vec![],
        ),
        make_node(
            2,
            "[14:22] @sam: raft quorum election stalled again? @lee: yes, synchronize replica state first",
            "transcripts/2026-04-02-standup.txt",
            "2026-04-02",
            &["consensus", "transcript"],
            vec![],
        ),
        make_node(
            3,
            "ERROR 2026-04-03T08:12Z bitemporal ledger snapshot recovery failed at wal_checkpoint_flush+0x1a",
            "logs/storage-engine-2026-04-03.log",
            "2026-04-03",
            &["logs", "storage"],
            vec![],
        ),
        make_node(
            4,
            "fn wal_checkpoint_flush(fd: RawFd, /* TODO missing closing paren */ { let n = sync_dirty(",
            "fragments/incomplete_wal.rs.frag",
            "2026-04-04",
            &["code-fragment", "storage"],
            vec![],
        ),
        make_node(
            5,
            "pub fn journal_sync_commit(seg: &mut Segment) -> /* incomplete */ { seg.seal_epoch(",
            "fragments/journal_draft.rs.frag",
            "2026-04-05",
            &["code-fragment", "durability"],
            vec![],
        ),
        make_node(
            6,
            "Postmortem appendix: cold archive checksum verified after replay window closed cleanly",
            "notes/postmortem/appendix-c.md",
            "2026-04-06",
            &["postmortem"],
            vec![json!({"kind": "relates_to", "target": 3})],
        ),
        make_node(
            7,
            "fn auth_token_flush(ctx: &AuthCtx) { ctx.clear_browser_cookies(); /* NOT storage */ }",
            "fragments/auth_cookie_flush.rs.frag",
            "2026-04-07",
            &["auth", "ui"],
            vec![],
        ),
        make_node(
            8,
            "css helper: frost_animation_banner renders winter holiday snow overlay on landing page",
            "fragments/ui_frost.css.frag",
            "2026-04-08",
            &["frontend"],
            vec![],
        ),
        make_node(
            9,
            "Grocery list: sourdough starter, olive oil, rosemary, sea salt, tomatoes",
            "notes/personal/kitchen.md",
            "2026-04-09",
            &["personal"],
            vec![],
        ),
        make_node(
            10,
            "Trail map: north ridge switchbacks gain 420m elevation past cedar bridge",
            "notes/personal/hiking.md",
            "2026-04-10",
            &["outdoors"],
            vec![],
        ),
        make_node(
            11,
            "Book club schedule: chapter 4 discussion moved to Thursday evening at 7pm",
            "transcripts/bookclub.txt",
            "2026-04-11",
            &["social"],
            vec![],
        ),
        make_node(
            12,
            "Bicycle tune-up: replace rear derailleur cable and true front wheel rim",
            "notes/personal/bike.md",
            "2026-04-12",
            &["maintenance"],
            vec![],
        ),
    ];

    let mut dict = CaptureDict::new();
    let head = capture_batch(p, &base, "qual-133-hetero", &nodes, &mut dict, true);
    let idx_info = memoria(p, &["index", &head], "");
    assert_eq!(idx_info["status"], "indexed");

    struct Case {
        name: &'static str,
        query: &'static str,
        include_graph_hops: u8,
        expected_ids: &'static [u64],
        expected_match_kind: Option<&'static str>,
        expect_no_credible_match: bool,
    }

    let cases = vec![
        Case {
            name: "typo_quorom",
            query: "quorom",
            include_graph_hops: 0,
            expected_ids: &[2],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "typo_synchornize",
            query: "synchornize",
            include_graph_hops: 0,
            expected_ids: &[2],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "typo_bitemproal",
            query: "bitemproal",
            include_graph_hops: 0,
            expected_ids: &[3],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "abbrev_pg_vac_freeze",
            query: "pg_vac_freeze",
            include_graph_hops: 0,
            expected_ids: &[1],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "abbrev_pg_vac_frz_zero_overlap",
            query: "pg_vac_frz",
            include_graph_hops: 0,
            expected_ids: &[1],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "renamed_ident_wal_chkpt_flsh",
            query: "wal_chkpt_flsh",
            include_graph_hops: 0,
            expected_ids: &[3, 4],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "renamed_ident_chkpt_flsh_zero_overlap",
            query: "chkpt_flsh",
            include_graph_hops: 0,
            expected_ids: &[3, 4],
            expected_match_kind: Some("textual_resemblance"),
            expect_no_credible_match: false,
        },
        Case {
            name: "inferred_assoc_journal_sync_commit",
            query: "wal_checkpoint_flush",
            include_graph_hops: 0,
            expected_ids: &[5],
            expected_match_kind: Some("inferred_association"),
            expect_no_credible_match: false,
        },
        Case {
            name: "recorded_link_via_graph_hop",
            query: "bitemproal",
            include_graph_hops: 1,
            expected_ids: &[6],
            expected_match_kind: Some("recorded_link"),
            expect_no_credible_match: false,
        },
        Case {
            name: "no_credible_match_unrelated_query",
            query: "zxqjvbnm_nonexistent_topic",
            include_graph_hops: 1,
            expected_ids: &[],
            expected_match_kind: None,
            expect_no_credible_match: true,
        },
    ];

    let control_ids: [u64; 4] = [9, 10, 11, 12];
    let mut report_cases = Vec::new();
    let mut total_false_control_matches = 0usize;

    for c in &cases {
        let t0 = Instant::now();
        let res = memoria(
            p,
            &["rank"],
            &json!({
                "revision": head,
                "query": c.query,
                "limit": 10,
                "mode": "local_hybrid",
                "include_graph_hops": c.include_graph_hops,
                "min_score": 0.15
            })
            .to_string(),
        );
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(res["index_used"], true, "case {} should use index", c.name);
        let hits = res["hits"].as_array().unwrap();
        let observed_ids: Vec<u64> = hits.iter().map(|h| h["id"].as_u64().unwrap()).collect();

        // No unrelated control document may falsely match any case!
        let false_controls: Vec<u64> = observed_ids
            .iter()
            .copied()
            .filter(|id| control_ids.contains(id))
            .collect();
        total_false_control_matches += false_controls.len();
        assert!(
            false_controls.is_empty(),
            "case {} falsely matched control docs: {:?}",
            c.name,
            false_controls
        );

        if c.expect_no_credible_match {
            assert_eq!(res["no_credible_match"], true);
            assert!(hits.is_empty(), "case {} expected empty hits", c.name);
        } else {
            assert_eq!(res["no_credible_match"], false);
            for &exp_id in c.expected_ids {
                let hit = hits
                    .iter()
                    .find(|h| h["id"].as_u64() == Some(exp_id))
                    .unwrap_or_else(|| {
                        panic!(
                            "case {} missing expected id {}; observed={:?}, hits={}",
                            c.name, exp_id, observed_ids, res
                        )
                    });
                assert_eq!(hit["revision"].as_str().unwrap(), head);
                assert!(
                    hit["source"].as_str().is_some_and(|s| !s.is_empty()),
                    "hit must cite permitted source"
                );
                assert!(
                    hit["reason"].as_str().is_some_and(|s| !s.is_empty()),
                    "hit must provide grounded reason"
                );
                // NEVER infer functional equivalence from similar text!
                assert_eq!(hit["functional_equivalence_inferred"], false);
                if let Some(exp_kind) = c.expected_match_kind {
                    assert_eq!(
                        hit["match_kind"].as_str().unwrap(),
                        exp_kind,
                        "case {} id {} wrong match_kind: {}",
                        c.name,
                        exp_id,
                        hit
                    );
                }
            }
        }

        // Verify misleading near-match (id 7 `auth_token_flush`) is NEVER claimed functionally
        // equivalent if it appears for `wal_checkpoint_flush`.
        if let Some(near) = hits.iter().find(|h| h["id"].as_u64() == Some(7)) {
            assert_eq!(near["match_kind"], "textual_resemblance");
            assert_eq!(near["functional_equivalence_inferred"], false);
            assert!(
                near["reason"]
                    .as_str()
                    .unwrap()
                    .contains("does not imply functional equivalence"),
                "near-match reason must explicitly disclaim functional equivalence: {}",
                near["reason"]
            );
        }

        report_cases.push(json!({
            "case": c.name,
            "query": c.query,
            "expected_ids": c.expected_ids,
            "observed_ids": observed_ids,
            "false_control_matches": false_controls,
            "candidates_fetched": res["candidates_fetched"],
            "coverage": res["coverage"],
            "latency_ms": (elapsed_ms * 100.0).round() / 100.0,
        }));
    }

    assert_eq!(total_false_control_matches, 0);
    let report = json!({
        "suite": "issue_133_heterogeneous_cited_research",
        "cases": report_cases,
        "total_false_control_matches": total_false_control_matches,
    });
    println!(
        "QUALIFICATION_REPORT_133_HETERO={}",
        serde_json::to_string(&report).unwrap()
    );
}

#[test]
fn issue_133_2000_vs_2001_zero_token_overlap_parity_and_bounded_coverage() {
    let fx = temp_dir("2000-vs-2001");
    let p = &fx.0;
    let mut head = init_repo(p);

    // Seed 1,997 benign filler records + 3 zero-token-overlap targets = 2,000 records total!
    // Capture in chunks of 500 to keep test fast and clean.
    let mut all_nodes = Vec::with_capacity(2000);
    all_nodes.push(make_node(
        1,
        "Incident memo: bitemporal ledger snapshot recovery verified checksum at epoch 91",
        "notes/incidents/bitemporal-recovery.md",
        "2026-03-10",
        &["storage", "incident"],
        vec![],
    ));
    all_nodes.push(make_node(
        2,
        "Standup chat: raft quorum election timeout triggered leader stepdown on node-c",
        "transcripts/raft-quorum.txt",
        "2026-03-11",
        &["consensus"],
        vec![],
    ));
    all_nodes.push(make_node(
        3,
        "Runbook fragment: postgres vacuum freeze prevents transaction id wraparound",
        "notes/runbooks/pg-vacuum.md",
        "2026-03-12",
        &["database"],
        vec![],
    ));
    for i in 4..=2000u32 {
        all_nodes.push(make_node(
            i,
            &format!("Daily botanical greenhouse log entry {i}: watered fern tray section {}", i % 19),
            &format!("notes/filler/greenhouse-{}.md", i % 25),
            "2026-02-01",
            &["filler"],
            vec![],
        ));
    }
    assert_eq!(all_nodes.len(), 2000);

    let mut dict = CaptureDict::new();
    for (chunk_idx, chunk) in all_nodes.chunks(500).enumerate() {
        head = capture_batch(
            p,
            &head,
            &format!("seed-2000-{chunk_idx}"),
            chunk,
            &mut dict,
            true,
        );
    }

    let queries = [
        ("bitemproal", 1u64),
        ("quorom", 2u64),
        ("pg_vac_frz", 3u64),
    ];

    let measure_mode = |rev: &str, with_index: bool| -> Vec<Value> {
        let derived_idx = p.join(".git").join("memoria").join("index");
        if with_index {
            let idx = memoria(p, &["index", rev], "");
            assert_eq!(idx["status"], "indexed");
        } else {
            let _ = fs::remove_dir_all(&derived_idx);
        }
        let mut out = Vec::new();
        for &(q, expected_id) in &queries {
            let t0 = Instant::now();
            let res = memoria(
                p,
                &["rank"],
                &json!({
                    "revision": rev,
                    "query": q,
                    "limit": 5,
                    "mode": "local_hybrid",
                    "min_score": 0.15
                })
                .to_string(),
            );
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(res["index_used"], with_index);
            let hits = res["hits"].as_array().unwrap();
            let top_id = hits.first().and_then(|h| h["id"].as_u64());
            assert_eq!(
                top_id,
                Some(expected_id),
                "rev={rev} with_index={with_index} query={q} failed to recover expected id {expected_id}: {res}"
            );
            out.push(json!({
                "query": q,
                "expected_id": expected_id,
                "observed_top_id": top_id,
                "top_score": hits[0]["score"],
                "match_kind": hits[0]["match_kind"],
                "candidates_fetched": res["candidates_fetched"],
                "coverage": res["coverage"],
                "latency_ms": (elapsed_ms * 100.0).round() / 100.0,
            }));
        }
        out
    };

    // 1. Measure at exactly 2,000 records: Snapshot::load vs indexed rank.bin
    let snap_2000 = measure_mode(&head, false);
    let idx_2000 = measure_mode(&head, true);

    // 2. Add 1 filler record -> 2,001 records (past the old hardcoded `n_docs <= 2000` cliff!)
    let extra = vec![make_node(
        2001,
        "Daily botanical greenhouse log entry 2001: repotted orchid pot section 7",
        "notes/filler/greenhouse-7.md",
        "2026-02-02",
        &["filler"],
        vec![],
    )];
    let head_2001 = capture_batch(p, &head, "seed-2001", &extra, &mut dict, true);

    let snap_2001 = measure_mode(&head_2001, false);
    let idx_2001 = measure_mode(&head_2001, true);

    // Verify bounded candidate fetching at 2,001 records: indexed fetches << 2,001 blobs!
    for entry in &idx_2001 {
        let fetched = entry["candidates_fetched"].as_u64().unwrap();
        assert!(
            fetched <= 64,
            "expected tightly bounded candidate blob fetch at 2001 records, got {fetched}: {entry}"
        );
        assert_eq!(entry["coverage"]["kind"], "complete");
    }

    // 3. Verify explicit `Bounded` coverage metadata when a hard budget is reached
    //    (incomplete coverage is NEVER silently hidden!).
    let bounded_vocab = memoria(
        p,
        &["rank"],
        &json!({
            "revision": head_2001,
            "query": "bitemproal",
            "limit": 5,
            "mode": "local_hybrid",
            "fuzzy_vocab_budget": 5
        })
        .to_string(),
    );
    assert_eq!(bounded_vocab["index_used"], true);
    assert_eq!(bounded_vocab["coverage"]["kind"], "bounded");
    assert_eq!(bounded_vocab["coverage"]["scanned"], 5);
    assert_eq!(bounded_vocab["coverage"]["budget"], 5);
    assert_eq!(
        bounded_vocab["coverage"]["reason"],
        "fuzzy_vocab_budget_reached"
    );

    let bounded_cands = memoria(
        p,
        &["rank"],
        &json!({
            "revision": head_2001,
            "query": "greenhoues",
            "limit": 5,
            "mode": "local_hybrid",
            "fuzzy_candidate_budget": 10
        })
        .to_string(),
    );
    assert_eq!(bounded_cands["index_used"], true);
    assert_eq!(bounded_cands["coverage"]["kind"], "bounded");
    assert_eq!(bounded_cands["coverage"]["scanned"], 10);
    assert_eq!(bounded_cands["coverage"]["total"], 2001);
    assert_eq!(bounded_cands["coverage"]["budget"], 10);
    assert_eq!(
        bounded_cands["coverage"]["reason"],
        "fuzzy_candidate_budget_reached"
    );
    assert!(bounded_cands["candidates_fetched"].as_u64().unwrap() <= 10);

    let report = json!({
        "suite": "issue_133_2000_vs_2001_parity",
        "records_2000": {
            "snapshot": snap_2000,
            "indexed": idx_2000,
        },
        "records_2001": {
            "snapshot": snap_2001,
            "indexed": idx_2001,
        },
        "bounded_vocab_coverage": bounded_vocab["coverage"],
        "bounded_candidate_coverage": bounded_cands["coverage"],
    });
    println!(
        "QUALIFICATION_REPORT_133_2000_VS_2001={}",
        serde_json::to_string(&report).unwrap()
    );
}

#[test]
fn issue_133_denied_store_isolation_proves_zero_df_idf_or_ranking_leakage() {
    let fx = temp_dir("denied-isolation");
    let p = &fx.0;
    let base = init_repo(p);

    // Branch 1: Permitted store (`refs/heads/store-permitted`)
    let permitted_nodes = vec![
        make_node(
            1,
            "Research note: bitemporal ledger snapshot recovery with checksum verification",
            "permitted/notes/bitemporal.md",
            "2026-04-01",
            &["research"],
            vec![],
        ),
        make_node(
            2,
            "Research note: storage compaction cadence and checkpoint flush timing",
            "permitted/notes/compaction.md",
            "2026-04-02",
            &["research"],
            vec![],
        ),
        make_node(
            3,
            "Control note: botanical garden watering calendar for spring",
            "permitted/notes/garden.md",
            "2026-04-03",
            &["personal"],
            vec![],
        ),
    ];
    let mut perm_dict = CaptureDict::new();
    let permitted_rev = capture_batch(
        p,
        &base,
        "store-permitted",
        &permitted_nodes,
        &mut perm_dict,
        false,
    );
    memoria(p, &["index", &permitted_rev], "");

    // Branch 2: Denied/unauthorized store (`refs/heads/store-denied`) packed with 50
    // adversarial exact-match & high-DF records that would massively skew DF/IDF and
    // dominate rankings if ever read!
    let mut denied_nodes = Vec::new();
    for i in 0..50u32 {
        denied_nodes.push(make_node(
            100 + i,
            &format!("SECRET DENIED STORE #{i}: bitemporal ledger snapshot recovery bitemproal quorum"),
            &format!("denied-vault/secret-{i}.md"),
            "2026-04-05",
            &["restricted"],
            vec![],
        ));
    }
    let mut denied_dict = CaptureDict::new();
    let denied_rev = capture_batch(
        p,
        &base,
        "store-denied",
        &denied_nodes,
        &mut denied_dict,
        false,
    );

    // 1. Store-level isolation via `recover-research`:
    // Compare baseline (permitted store only) vs with denied store present (permitted: false).
    for q in ["bitemporal ledger", "bitemproal"] {
        let baseline = memoria(
            p,
            &["recover-research"],
            &json!({
                "stores": [
                    { "store_id": "permitted-alpha", "revision": permitted_rev, "permitted": true }
                ],
                "query": q,
                "limit": 10
            })
            .to_string(),
        );
        let with_denied = memoria(
            p,
            &["recover-research"],
            &json!({
                "stores": [
                    { "store_id": "permitted-alpha", "revision": permitted_rev, "permitted": true },
                    { "store_id": "denied-vault", "revision": denied_rev, "permitted": false }
                ],
                "query": q,
                "limit": 10
            })
            .to_string(),
        );

        assert_eq!(with_denied["excluded_denied_stores"], json!(["denied-vault"]));
        // Exact bit-for-bit parity on matches, scores, DF/IDF-derived lexical_score,
        // explanations, and store_coverages!
        assert_eq!(baseline["status"], with_denied["status"]);
        assert_eq!(baseline["matches"], with_denied["matches"]);
        assert_eq!(baseline["store_coverages"], with_denied["store_coverages"]);
        assert!(!with_denied["matches"].as_array().unwrap().is_empty());
        for m in with_denied["matches"].as_array().unwrap() {
            assert_eq!(m["store_id"], "permitted-alpha");
            assert!(!m["source"].as_str().unwrap().contains("denied-vault"));
            assert!(!m["payload"].as_str().unwrap().contains("SECRET DENIED"));
        }
    }

    // 2. Intra-store `denied_sources` isolation:
    // Add denied-source records into a combined commit and verify scores/DF/IDF/explanations
    // are IDENTICAL to the clean permitted-only commit!
    git(p, &["update-ref", "refs/heads/main", &permitted_rev]);
    let combined_rev = capture_batch(
        p,
        &permitted_rev,
        "combined-with-denied-src",
        &denied_nodes,
        &mut perm_dict,
        false,
    );
    let clean_rank = memoria(
        p,
        &["rank"],
        &json!({
            "revision": permitted_rev,
            "query": "bitemporal ledger",
            "limit": 10,
            "mode": "local_hybrid"
        })
        .to_string(),
    );
    let isolated_rank = memoria(
        p,
        &["rank"],
        &json!({
            "revision": combined_rev,
            "query": "bitemporal ledger",
            "limit": 10,
            "mode": "local_hybrid",
            "denied_sources": ["denied-vault/"]
        })
        .to_string(),
    );

    let clean_hits = clean_rank["hits"].as_array().unwrap();
    let iso_hits = isolated_rank["hits"].as_array().unwrap();
    assert_eq!(clean_hits.len(), iso_hits.len());
    for (a, b) in clean_hits.iter().zip(iso_hits.iter()) {
        assert_eq!(a["id"], b["id"]);
        assert_eq!(a["score"], b["score"]);
        assert_eq!(a["lexical_score"], b["lexical_score"]);
        assert_eq!(a["semantic_score"], b["semantic_score"]);
        assert_eq!(a["match_kind"], b["match_kind"]);
        assert_eq!(a["reason"], b["reason"]);
        assert_eq!(a["source"], b["source"]);
    }
}
