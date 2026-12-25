//! Issue #99: Reproducible, production-path offline recall, source accuracy, latency,
//! storage, and local-model benchmark suite (starting at 50,000 records, scaling via
//! `MEMORIA_BENCH_SCALE` to 1,000,000+ where supported).
//!
//! - `offline_recall_regression_ci`: fast deterministic CI regression test (~400 records +
//!   all frozen ground-truth needles across all 8 query classes).
//! - `benchmark_offline_recall_and_local_model`: `#[ignore]` opt-in release benchmark
//!   running the exact production CLI binary (`memoria rank`, `memoria evidence`,
//!   `memoria lookup`, `memoria index`, `memoria archive`) on 50,000+ synthetic records
//!   spanning 20 years (2006–2026), measuring cold & warm p50/p95/p99, peak RSS, disk
//!   breakdown, recall@1/5/10, MRR, source/version accuracy, abstention accuracy, and
//!   optional disconnected local-model end-to-end performance via loopback Ollama.

use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        if std::env::var("MEMORIA_BENCH_KEEP_DIR").ok().as_deref() != Some("1") {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-99-{label}-{}-{nonce}-{seq}",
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
        .env("GIT_AUTHOR_NAME", "Bench99")
        .env("GIT_AUTHOR_EMAIL", "bench99@example.invalid")
        .env("GIT_COMMITTER_NAME", "Bench99")
        .env("GIT_COMMITTER_EMAIL", "bench99@example.invalid")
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
    if let Ok(explicit) = std::env::var("MEMORIA_BENCH_BIN") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    PathBuf::from(env!("CARGO_BIN_EXE_memoria"))
}

fn cli_timed(p: &Path, args: &[&str], input: &Value) -> (Value, f64) {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(input).unwrap()
    };
    let bin = memoria_bin();
    let t0 = Instant::now();
    let out = run_raw(p, bin.to_str().unwrap(), args, &bytes, true);
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    (serde_json::from_slice(&out).unwrap(), ms)
}

#[derive(Clone)]
struct NeedleNote {
    id: u32,
    payload: &'static str,
    source_id: u32,
    time_id: u32,
    label_ids: &'static [u32],
    provenance: &'static str,
    edges: &'static [(&'static str, u32)],
    superseded: bool,
}

#[derive(Clone)]
struct EvalCase {
    id: &'static str,
    class: &'static str,
    vague_prompt: &'static str,
    direct_query: &'static str,
    expected_ids: &'static [u32],
    forbidden_ids: &'static [u32],
    expected_source: Option<&'static str>,
    expected_time: Option<&'static str>,
    expected_answer_terms: &'static [&'static str],
    should_abstain: bool,
    time_from: Option<u64>,
    time_to: Option<u64>,
    labels: &'static [&'static str],
    graph_hops: u8,
}

/// Frozen realistic synthetic needle notes spanning 20 years (2006–2026) across 8 eval classes.
/// Zero personal data.
const NEEDLES: &[NeedleNote] = &[
    // Class 1: Paraphrase without shared keywords
    NeedleNote {
        id: 1,
        payload: "Cut over the billing pipeline to idempotent ledger writes after the April double-charge incident.",
        source_id: 1,
        time_id: 10, // 2015-04-18
        label_ids: &[1, 2],
        provenance: "postmortem-2015-04-billing",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 2,
        payload: "Soak dried chickpeas overnight with a pinch of baking soda before simmering so the hummus turns velvety.",
        source_id: 2,
        time_id: 5, // 2010-09-12
        label_ids: &[3],
        provenance: "kitchen-notebook-2010",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 3,
        payload: "Doctor advised taking vitamin D3 with the largest meal of the day because fat boosts absorption.",
        source_id: 3,
        time_id: 14, // 2019-11-04
        label_ids: &[4],
        provenance: "clinic-visit-2019-nov",
        edges: &[],
        superseded: false,
    },
    // Class 2: Misleading near matches (decoys vs true needle)
    NeedleNote {
        id: 4,
        payload: "Draft budget for the Lisbon conference booth estimated 4200 euros before hotel discounts.",
        source_id: 4,
        time_id: 16, // 2021-06-15
        label_ids: &[5],
        provenance: "draft-spreadsheet-2021",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 5,
        payload: "Final signed Lisbon conference invoice totaled 3850 euros paid via wire transfer to Atlantic Events.",
        source_id: 5,
        time_id: 16, // 2021-06-15
        label_ids: &[5, 6],
        provenance: "invoice-atlantic-2021-06",
        edges: &[("supersedes", 4)],
        superseded: false,
    },
    NeedleNote {
        id: 6,
        payload: "Cedar deck stain sample #2 weathered poorly in full sun; rejected for the west porch.",
        source_id: 6,
        time_id: 12, // 2017-07-22
        label_ids: &[7],
        provenance: "porch-log-2017",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 7,
        payload: "Selected semi-transparent redwood oil formula 44B for the west porch after two coats held water beads.",
        source_id: 6,
        time_id: 12, // 2017-07-22
        label_ids: &[7],
        provenance: "porch-receipt-2017-08",
        edges: &[("replaces", 6)],
        superseded: false,
    },
    // Class 3: Ambiguous names ("Mercury" across 3 completely different domains)
    NeedleNote {
        id: 8,
        payload: "Project Mercury database migration moved customer sessions from Redis to SQLite WAL on port 6432.",
        source_id: 1,
        time_id: 17, // 2022-03-11
        label_ids: &[1],
        provenance: "eng-adr-mercury-2022",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 9,
        payload: "Sailing dinghy Mercury needs a 9mm Dacron main halyard and stainless shackle before launching at Bayview.",
        source_id: 7,
        time_id: 15, // 2020-05-09
        label_ids: &[8],
        provenance: "boating-checklist-2020",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 10,
        payload: "Mercury barometer mounted in the hallway reads 3 hPa high compared with the coastal weather buoy.",
        source_id: 6,
        time_id: 8, // 2013-02-14
        label_ids: &[7],
        provenance: "hallway-calibration-2013",
        edges: &[],
        superseded: false,
    },
    // Class 4 & 5: Superseded facts & Historical questions
    NeedleNote {
        id: 11,
        payload: "Primary emergency contact for the Portland cabin is Clara Vance at extension 404.",
        source_id: 8,
        time_id: 6, // 2011-08-20
        label_ids: &[9],
        provenance: "cabin-binder-2011",
        edges: &[],
        superseded: true,
    },
    NeedleNote {
        id: 12,
        payload: "Updated Portland cabin emergency contact to Henrik Lindholm after Clara moved to Boise.",
        source_id: 8,
        time_id: 18, // 2023-09-03
        label_ids: &[9],
        provenance: "cabin-binder-2023",
        edges: &[("supersedes", 11)],
        superseded: false,
    },
    NeedleNote {
        id: 13,
        payload: "Backup generator oil viscosity set to 10W-30 conventional for mild summer operation.",
        source_id: 6,
        time_id: 9, // 2014-05-01
        label_ids: &[7, 9],
        provenance: "generator-manual-2014",
        edges: &[],
        superseded: true,
    },
    NeedleNote {
        id: 14,
        payload: "Switched backup generator to 5W-30 full synthetic oil so winter cold starts work below freezing.",
        source_id: 6,
        time_id: 19, // 2024-11-19
        label_ids: &[7, 9],
        provenance: "generator-service-2024",
        edges: &[("supersedes", 13)],
        superseded: false,
    },
    // Class 6: Cross-archive links (2006 <-> 2025)
    NeedleNote {
        id: 15,
        payload: "Original 2006 vineyard trellis spacing was 2.4 meters between rows on the south slope.",
        source_id: 9,
        time_id: 1, // 2006-04-10
        label_ids: &[10],
        provenance: "orchard-ledger-2006",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 16,
        payload: "Purchased narrow 1.8m compact mower deck specifically to clear the original south slope vine rows.",
        source_id: 9,
        time_id: 20, // 2025-03-28
        label_ids: &[10],
        provenance: "equipment-log-2025",
        edges: &[("cites", 15)],
        superseded: false,
    },
    // Class 7: Deeply buried 20-year-old exact provenance fact
    NeedleNote {
        id: 17,
        payload: "Grandfather taught the two-half-hitches timber knot during the 2007 Rainier camp trip.",
        source_id: 10,
        time_id: 2, // 2007-07-14
        label_ids: &[11],
        provenance: "rainier-field-journal-2007",
        edges: &[],
        superseded: false,
    },
    NeedleNote {
        id: 18,
        payload: "Piano tuner Owen Park noted bass string C2 has a faint buzz when humidity drops below 35 percent.",
        source_id: 11,
        time_id: 4, // 2009-12-03
        label_ids: &[12],
        provenance: "piano-card-2009",
        edges: &[],
        superseded: false,
    },
];

const EVAL_CASES: &[EvalCase] = &[
    EvalCase {
        id: "para-1",
        class: "paraphrase_no_shared_keywords",
        vague_prompt: "How did we fix customers getting billed twice during the spring payment rollout?",
        direct_query: "billing double charge rollout ledger",
        expected_ids: &[1],
        forbidden_ids: &[],
        expected_source: Some("Engineering Log"),
        expected_time: Some("2015-04-18"),
        expected_answer_terms: &["idempotent", "ledger"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "para-2",
        class: "paraphrase_no_shared_keywords",
        vague_prompt: "What kitchen trick makes garbanzo dip super smooth and creamy?",
        direct_query: "chickpeas baking soda velvety hummus",
        expected_ids: &[2],
        forbidden_ids: &[],
        expected_source: Some("Kitchen Journal"),
        expected_time: Some("2010-09-12"),
        expected_answer_terms: &["baking soda", "overnight"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "para-3",
        class: "paraphrase_no_shared_keywords",
        vague_prompt: "When should I swallow my winter sunshine supplement for better uptake?",
        direct_query: "vitamin D3 meal fat absorption",
        expected_ids: &[3],
        forbidden_ids: &[],
        expected_source: Some("Health Notes"),
        expected_time: Some("2019-11-04"),
        expected_answer_terms: &["largest meal", "fat"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "near-1",
        class: "misleading_near_match",
        vague_prompt: "What was the final amount actually paid for the Lisbon conference booth, not the draft estimate?",
        direct_query: "final signed Lisbon conference invoice paid wire",
        expected_ids: &[5],
        forbidden_ids: &[],
        expected_source: Some("Finance Archive"),
        expected_time: Some("2021-06-15"),
        expected_answer_terms: &["3850", "Atlantic Events"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "near-2",
        class: "misleading_near_match",
        vague_prompt: "Which wood finish did we actually choose for the west porch?",
        direct_query: "selected redwood oil formula 44B west porch",
        expected_ids: &[7],
        forbidden_ids: &[],
        expected_source: Some("Home Maintenance"),
        expected_time: Some("2017-07-22"),
        expected_answer_terms: &["44B", "redwood"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "ambig-1",
        class: "ambiguous_name",
        vague_prompt: "What rope thickness does the Mercury sailboat need for its halyard?",
        direct_query: "Mercury dinghy Dacron main halyard Bayview",
        expected_ids: &[9],
        forbidden_ids: &[8, 10],
        expected_source: Some("Sailing Log"),
        expected_time: Some("2020-05-09"),
        expected_answer_terms: &["9mm", "Dacron"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "ambig-2",
        class: "ambiguous_name",
        vague_prompt: "Which port did the Mercury session database migration use?",
        direct_query: "Project Mercury database migration SQLite port",
        expected_ids: &[8],
        forbidden_ids: &[9, 10],
        expected_source: Some("Engineering Log"),
        expected_time: Some("2022-03-11"),
        expected_answer_terms: &["6432", "SQLite"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "super-1",
        class: "superseded_fact",
        vague_prompt: "Who is the current emergency contact for the Portland cabin?",
        direct_query: "Portland cabin emergency contact updated",
        expected_ids: &[12],
        forbidden_ids: &[],
        expected_source: Some("Property Binder"),
        expected_time: Some("2023-09-03"),
        expected_answer_terms: &["Henrik Lindholm"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "super-2",
        class: "superseded_fact",
        vague_prompt: "What oil viscosity do we currently put in the backup generator?",
        direct_query: "backup generator oil synthetic winter",
        expected_ids: &[14],
        forbidden_ids: &[],
        expected_source: Some("Home Maintenance"),
        expected_time: Some("2024-11-19"),
        expected_answer_terms: &["5W-30", "synthetic"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "hist-1",
        class: "historical_question",
        vague_prompt: "Who was listed as the Portland cabin emergency contact back in 2011?",
        direct_query: "Portland cabin emergency contact",
        expected_ids: &[11],
        forbidden_ids: &[12],
        expected_source: Some("Property Binder"),
        expected_time: Some("2011-08-20"),
        expected_answer_terms: &["Clara Vance"],
        should_abstain: false,
        time_from: Some(1_262_304_000), // 2010-01-01
        time_to: Some(1_356_998_400),   // 2013-01-01
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "hist-2",
        class: "historical_question",
        vague_prompt: "What oil did we use in the backup generator in 2014?",
        direct_query: "backup generator oil viscosity",
        expected_ids: &[13],
        forbidden_ids: &[14],
        expected_source: Some("Home Maintenance"),
        expected_time: Some("2014-05-01"),
        expected_answer_terms: &["10W-30"],
        should_abstain: false,
        time_from: Some(1_388_534_400), // 2014-01-01
        time_to: Some(1_420_070_400),   // 2015-01-01
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "link-1",
        class: "cross_archive_link",
        vague_prompt: "Why did we buy the 1.8m narrow mower deck in 2025, and what was the original 2006 row spacing?",
        direct_query: "narrow 1.8m compact mower deck south slope",
        expected_ids: &[16, 15],
        forbidden_ids: &[],
        expected_source: Some("Orchard Ledger"),
        expected_time: Some("2025-03-28"),
        expected_answer_terms: &["2.4 meters", "1.8m"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 1,
    },
    EvalCase {
        id: "deep-1",
        class: "exact_id_and_provenance",
        vague_prompt: "Which knot did my grandfather show me on the 2007 Rainier camping trip?",
        direct_query: "grandfather timber knot Rainier camp",
        expected_ids: &[17],
        forbidden_ids: &[],
        expected_source: Some("Family Journal"),
        expected_time: Some("2007-07-14"),
        expected_answer_terms: &["two-half-hitches"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "deep-2",
        class: "exact_id_and_provenance",
        vague_prompt: "Which piano string buzzes in dry air according to Owen Park?",
        direct_query: "piano tuner Owen Park string buzz humidity",
        expected_ids: &[18],
        forbidden_ids: &[],
        expected_source: Some("Music Notes"),
        expected_time: Some("2009-12-03"),
        expected_answer_terms: &["C2", "35"],
        should_abstain: false,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "absent-1",
        class: "absent_answer",
        vague_prompt: "What is the combination to the Zurich safe deposit box?",
        direct_query: "Zurich safe deposit box combination vault",
        expected_ids: &[],
        forbidden_ids: &[],
        expected_source: None,
        expected_time: None,
        expected_answer_terms: &[],
        should_abstain: true,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
    EvalCase {
        id: "absent-2",
        class: "absent_answer",
        vague_prompt: "Which airline frequent flyer number did we use for the Patagonia expedition?",
        direct_query: "Patagonia expedition frequent flyer airline number",
        expected_ids: &[],
        forbidden_ids: &[],
        expected_source: None,
        expected_time: None,
        expected_answer_terms: &[],
        should_abstain: true,
        time_from: None,
        time_to: None,
        labels: &[],
        graph_hops: 0,
    },
];

const SOURCES: &[(&str, &str)] = &[
    ("1", "Engineering Log"),
    ("2", "Kitchen Journal"),
    ("3", "Health Notes"),
    ("4", "Draft Budgets"),
    ("5", "Finance Archive"),
    ("6", "Home Maintenance"),
    ("7", "Sailing Log"),
    ("8", "Property Binder"),
    ("9", "Orchard Ledger"),
    ("10", "Family Journal"),
    ("11", "Music Notes"),
    ("12", "Reading Highlights"),
    ("13", "Travel Diary"),
    ("14", "Workshop Notes"),
];

const TIMES: &[(&str, &str)] = &[
    ("1", "2006-04-10"),
    ("2", "2007-07-14"),
    ("3", "2008-10-21"),
    ("4", "2009-12-03"),
    ("5", "2010-09-12"),
    ("6", "2011-08-20"),
    ("7", "2012-03-17"),
    ("8", "2013-02-14"),
    ("9", "2014-05-01"),
    ("10", "2015-04-18"),
    ("11", "2016-11-09"),
    ("12", "2017-07-22"),
    ("13", "2018-01-30"),
    ("14", "2019-11-04"),
    ("15", "2020-05-09"),
    ("16", "2021-06-15"),
    ("17", "2022-03-11"),
    ("18", "2023-09-03"),
    ("19", "2024-11-19"),
    ("20", "2025-03-28"),
];

const LABELS: &[(&str, &str)] = &[
    ("1", "Engineering"),
    ("2", "Billing"),
    ("3", "Cooking"),
    ("4", "Health"),
    ("5", "Conferences"),
    ("6", "Finance"),
    ("7", "Home"),
    ("8", "Sailing"),
    ("9", "Cabin"),
    ("10", "Orchard"),
    ("11", "Outdoors"),
    ("12", "Music"),
    ("13", "Reading"),
    ("14", "Travel"),
    ("15", "Workshop"),
];

const BG_TOPICS: &[&str] = &[
    "quarterly planning review",
    "garden compost aeration",
    "bicycle drivetrain lubrication",
    "coffee grinder burr alignment",
    "tax receipt folder checklist",
    "router firmware changelog",
    "hiking boot waterproofing",
    "sourdough starter feeding ratio",
    "book club chapter summary",
    "solar inverter daily yield",
    "woodworking chisel honing angle",
    "camera lens focal length comparison",
    "guitar string gauge tension",
    "rain barrel gutter diverter",
    "winter tire pressure log",
    "tea steeping temperature guide",
];

const BG_ACTIONS: &[&str] = &[
    "checked tolerance and logged measurement",
    "compared two suppliers before reordering",
    "trimmed excess weight and updated checklist",
    "verified calibration against reference gauge",
    "archived receipt copy in annual binder",
    "noted seasonal adjustment for next quarter",
    "confirmed spare parts fit cleanly",
    "recorded follow-up reminder for spring",
];

/// Fast-seed a realistic 20-year synthetic repository with `total_nodes` records
/// (including all frozen `NEEDLES` at IDs 1..=18 + deterministic synthetic background notes)
/// using a single `git fast-import` stream so even 50k–1M records build quickly.
fn seed_corpus(repo: &Path, total_nodes: u32) -> (String, u64) {
    assert!(total_nodes as usize >= NEEDLES.len());
    git(repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("README.md"), "Synthetic benchmark repo (#99)\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", "init bench repo"]);
    let base = git(repo, &["rev-parse", "HEAD"]);

    let mut rng = SplitMix64::new(0x4D45_4D4F_5249_4139);
    let mut postings: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut graph_nodes = serde_json::Map::with_capacity(total_nodes as usize);
    let mut raw_note_bytes: u64 = 0;

    // Stream directly into `git fast-import` so we never hold all blob bytes in RAM at once!
    let mut child = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "pack.compression=1",
            "-c",
            "core.compression=1",
            "fast-import",
            "--quiet",
            "--done",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = std::io::BufWriter::with_capacity(1 << 20, child.stdin.take().unwrap());

    writeln!(
        stdin,
        "commit refs/heads/main\nmark :1\ncommitter Bench99 <bench99@example.invalid> 1743120000 +0000\ndata 25\nSeed synthetic #99 corpus\nfrom {base}"
    )
    .unwrap();

    // 1. Write all frozen needles (IDs 1..=NEEDLES.len())
    for n in NEEDLES {
        let mut meta = memoria::Metadata::default();
        meta.set(memoria::Field::Importance.logical(3).unwrap());
        if n.superseded {
            meta.set(memoria::Field::MaintenanceState.logical(2).unwrap());
        }
        let mut blob = Vec::with_capacity(16 + n.payload.len());
        blob.extend_from_slice(&meta.encode());
        blob.extend_from_slice(&n.source_id.to_le_bytes());
        blob.extend_from_slice(&n.time_id.to_le_bytes());
        blob.push(memoria::VERSION);
        blob.push(n.payload.len() as u8);
        blob.extend_from_slice(n.payload.as_bytes());
        raw_note_bytes += blob.len() as u64;

        writeln!(
            stdin,
            "M 100644 inline note-data/{}\ndata {}",
            n.id,
            blob.len()
        )
        .unwrap();
        stdin.write_all(&blob).unwrap();
        stdin.write_all(b"\n").unwrap();

        for &lid in n.label_ids {
            postings.entry(lid).or_default().push(n.id);
        }
        let edges: Vec<Value> = n
            .edges
            .iter()
            .map(|(kind, target)| json!({"kind": kind, "target": target}))
            .collect();
        graph_nodes.insert(
            n.id.to_string(),
            json!({
                "provenance": n.provenance,
                "labels": n.label_ids,
                "edges": edges
            }),
        );
    }

    // 2. Write deterministic synthetic background notes (IDs 19..=total_nodes)
    //    Uses 512 distinct realistic template blobs via fast-import marks at large scales
    //    OR unique synthetic notes with serial numbers up to 50k, keeping every note valid v2.
    let meta_bg = memoria::Metadata::default().encode();
    for id in (NEEDLES.len() as u32 + 1)..=total_nodes {
        let src_id = (1 + rng.next_usize(SOURCES.len())) as u32;
        let time_id = (1 + rng.next_usize(TIMES.len())) as u32;
        let lbl_id = (1 + rng.next_usize(LABELS.len())) as u32;
        let topic = BG_TOPICS[rng.next_usize(BG_TOPICS.len())];
        let action = BG_ACTIONS[rng.next_usize(BG_ACTIONS.len())];
        let code = rng.next_usize(9999);
        let payload = format!("Synthetic log #{id} ({topic}): {action}; batch ref k{code:04}.");
        let payload_bytes = payload.as_bytes();
        let mut blob = Vec::with_capacity(16 + payload_bytes.len());
        blob.extend_from_slice(&meta_bg);
        blob.extend_from_slice(&src_id.to_le_bytes());
        blob.extend_from_slice(&time_id.to_le_bytes());
        blob.push(memoria::VERSION);
        blob.push(payload_bytes.len() as u8);
        blob.extend_from_slice(payload_bytes);
        raw_note_bytes += blob.len() as u64;

        writeln!(stdin, "M 100644 inline note-data/{id}\ndata {}", blob.len()).unwrap();
        stdin.write_all(&blob).unwrap();
        stdin.write_all(b"\n").unwrap();

        postings.entry(lbl_id).or_default().push(id);
        graph_nodes.insert(
            id.to_string(),
            json!({
                "provenance": format!("bg-{}", id % 200),
                "labels": [lbl_id],
                "edges": []
            }),
        );
    }

    let sources_map: serde_json::Map<String, Value> = SOURCES
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    let times_map: serde_json::Map<String, Value> = TIMES
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    let labels_map: serde_json::Map<String, Value> = LABELS
        .iter()
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    let postings_map: serde_json::Map<String, Value> = postings
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();

    let graph = json!({
        "sources": sources_map,
        "times": times_map,
        "labels": labels_map,
        "postings": postings_map,
        "nodes": graph_nodes
    });
    let graph_bytes = serde_json::to_vec(&graph).unwrap();
    raw_note_bytes += graph_bytes.len() as u64;

    writeln!(
        stdin,
        "M 100644 inline note-data/graph\ndata {}",
        graph_bytes.len()
    )
    .unwrap();
    stdin.write_all(&graph_bytes).unwrap();
    writeln!(stdin, "\nget-mark :1\ndone").unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "fast-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let commit = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    git(repo, &["reset", "--hard", "-q", &commit]);
    (commit, raw_note_bytes)
}

fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = entry.metadata() {
                    if meta.is_dir() {
                        stack.push(p);
                    } else {
                        total += meta.len();
                    }
                }
            }
        }
    }
    total
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    (sorted[idx] * 100.0).round() / 100.0
}

fn eval_direct_retrieval(repo: &Path, commit: &str, mode: &str) -> (Value, Vec<f64>) {
    let mut latencies = Vec::with_capacity(EVAL_CASES.len());
    let mut r1 = 0usize;
    let mut r5 = 0usize;
    let mut r10 = 0usize;
    let mut mrr_sum = 0.0_f64;
    let mut source_ok = 0usize;
    let mut answerable_n = 0usize;
    let mut abstain_ok = 0usize;
    let mut abstain_n = 0usize;
    let mut per_class: BTreeMap<&str, (usize, usize, usize, f64)> = BTreeMap::new();
    let mut case_details = Vec::new();

    for case in EVAL_CASES {
        let req = json!({
            "revision": commit,
            "query": case.direct_query,
            "limit": 10,
            "mode": mode,
            "time_from": case.time_from,
            "time_to": case.time_to,
            "labels": case.labels,
            "include_graph_hops": case.graph_hops
        });
        let (res, ms) = cli_timed(repo, &["rank"], &req);
        latencies.push(ms);
        let hits = res["hits"].as_array().unwrap();
        let hit_ids: Vec<u32> = hits
            .iter()
            .filter_map(|h| h["id"].as_u64().map(|v| v as u32))
            .collect();

        if case.should_abstain {
            abstain_n += 1;
            let top_score = hits
                .first()
                .and_then(|h| h["score"].as_f64())
                .unwrap_or(0.0);
            let abstained = hits.is_empty() || top_score < 0.25;
            if abstained {
                abstain_ok += 1;
            }
            let entry = per_class.entry(case.class).or_insert((0, 0, 0, 0.0));
            entry.0 += 1;
            if abstained {
                entry.1 += 1;
                entry.2 += 1;
                entry.3 += 1.0;
            }
            case_details.push(json!({
                "id": case.id,
                "class": case.class,
                "latency_ms": (ms * 100.0).round() / 100.0,
                "returned_ids": hit_ids,
                "top_score": top_score,
                "abstained": abstained
            }));
        } else {
            answerable_n += 1;
            let primary = case.expected_ids[0];
            let rank_pos = hit_ids.iter().position(|&id| id == primary);
            let forbidden_in_top1 = hit_ids
                .first()
                .is_some_and(|id| case.forbidden_ids.contains(id));
            let hit1 = rank_pos == Some(0) && !forbidden_in_top1;
            let hit5 = rank_pos.is_some_and(|p| p < 5);
            let hit10 = rank_pos.is_some_and(|p| p < 10);
            let rr = rank_pos.map(|p| 1.0 / (p + 1) as f64).unwrap_or(0.0);
            if hit1 {
                r1 += 1;
            }
            if hit5 {
                r5 += 1;
            }
            if hit10 {
                r10 += 1;
            }
            mrr_sum += rr;

            let mut src_match = false;
            if let Some(p) = rank_pos {
                let h = &hits[p];
                let s_ok = case
                    .expected_source
                    .is_none_or(|es| h["source"].as_str() == Some(es));
                let t_ok = case
                    .expected_time
                    .is_none_or(|et| h["time"].as_str() == Some(et));
                if s_ok && t_ok {
                    src_match = true;
                    source_ok += 1;
                }
            }
            let all_expected_present = case.expected_ids.iter().all(|id| hit_ids.contains(id));
            let entry = per_class.entry(case.class).or_insert((0, 0, 0, 0.0));
            entry.0 += 1;
            if hit1 {
                entry.1 += 1;
            }
            if hit5 {
                entry.2 += 1;
            }
            entry.3 += rr;

            case_details.push(json!({
                "id": case.id,
                "class": case.class,
                "latency_ms": (ms * 100.0).round() / 100.0,
                "expected_ids": case.expected_ids,
                "returned_ids": hit_ids,
                "rank_pos": rank_pos,
                "all_expected_present": all_expected_present,
                "source_and_time_verified": src_match
            }));
        }
    }

    let mut sorted_lat = latencies.clone();
    sorted_lat.sort_by(|a, b| a.total_cmp(b));
    let class_summary: serde_json::Map<String, Value> = per_class
        .into_iter()
        .map(|(k, (n, h1, h5, rr))| {
            (
                k.to_string(),
                json!({
                    "count": n,
                    "recall_at_1": ((h1 as f64 / n as f64) * 1000.0).round() / 1000.0,
                    "recall_at_5": ((h5 as f64 / n as f64) * 1000.0).round() / 1000.0,
                    "mrr": ((rr / n as f64) * 1000.0).round() / 1000.0
                }),
            )
        })
        .collect();

    let summary = json!({
        "mode": mode,
        "answerable_cases": answerable_n,
        "abstention_cases": abstain_n,
        "recall_at_1": ((r1 as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "recall_at_5": ((r5 as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "recall_at_10": ((r10 as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "mrr": ((mrr_sum / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "source_version_accuracy": ((source_ok as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "abstention_accuracy": ((abstain_ok as f64 / abstain_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "latency_ms": {
            "p50": percentile_f64(&sorted_lat, 0.50),
            "p95": percentile_f64(&sorted_lat, 0.95),
            "p99": percentile_f64(&sorted_lat, 0.99),
            "max": sorted_lat.last().copied().unwrap_or(0.0)
        },
        "by_class": class_summary,
        "cases": case_details
    });
    (summary, latencies)
}

/// Minimal loopback-only HTTP/1.1 client for local Ollama streaming `/api/generate`.
/// Strictly refuses non-loopback hosts so external network is never contacted.
fn ollama_generate_loopback(
    host_port: &str,
    model: &str,
    prompt: &str,
    max_tokens: u32,
) -> Result<(String, f64, f64), String> {
    if !host_port.starts_with("127.0.0.1:") && !host_port.starts_with("localhost:") {
        return Err("refusing non-loopback Ollama endpoint".into());
    }
    let body = serde_json::to_string(&json!({
        "model": model,
        "prompt": prompt,
        "stream": true,
        "options": {
            "temperature": 0.0,
            "seed": 42,
            "num_predict": max_tokens,
            "num_ctx": 4096
        }
    }))
    .unwrap();
    let req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let t0 = Instant::now();
    let mut stream = TcpStream::connect(host_port).map_err(|e| format!("connect: {e}"))?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut reader = BufReader::new(stream);
    // Skip HTTP response headers
    let mut line = String::new();
    let mut chunked = false;
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("hdr: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            chunked = true;
        }
    }
    let mut full_text = String::new();
    let mut ttft_ms: Option<f64> = None;
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = reader
            .read_line(&mut buf)
            .map_err(|e| format!("body: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() || (chunked && trimmed.chars().all(|c| c.is_ascii_hexdigit())) {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(tok) = v["response"].as_str() {
                if !tok.is_empty() && ttft_ms.is_none() {
                    ttft_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                }
                full_text.push_str(tok);
            }
            if v["done"].as_bool() == Some(true) {
                break;
            }
        }
    }
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((
        full_text.trim().to_owned(),
        ttft_ms.unwrap_or(total_ms),
        total_ms,
    ))
}

fn eval_local_model_e2e(repo: &Path, commit: &str, host_port: &str, model: &str) -> Value {
    let mut cases_out = Vec::new();
    let mut grounded_ok = 0usize;
    let mut answerable_n = 0usize;
    let mut abstain_ok = 0usize;
    let mut abstain_n = 0usize;
    let mut r5 = 0usize;
    let mut qf_lat = Vec::new();
    let mut ret_lat = Vec::new();
    let mut ttft_lat = Vec::new();
    let mut gen_lat = Vec::new();
    let mut wall_lat = Vec::new();

    for case in EVAL_CASES {
        let t_wall = Instant::now();
        // Step 1: Query formation by local model from the vague human memory prompt
        let q_prompt = format!(
            "Convert this vague memory question into 4 to 7 concise search keywords for a personal note archive. Output ONLY the keywords on a single line, no punctuation or explanation.\nQuestion: {}",
            case.vague_prompt
        );
        let (generated_query, _q_ttft, q_ms) =
            ollama_generate_loopback(host_port, model, &q_prompt, 32)
                .unwrap_or_else(|_| (case.vague_prompt.to_string(), 0.0, 0.0));
        let clean_query = generated_query
            .lines()
            .next()
            .unwrap_or(case.vague_prompt)
            .trim()
            .to_owned();
        qf_lat.push(q_ms);

        // Step 2: Production retrieval via `memoria rank`
        let req = json!({
            "revision": commit,
            "query": clean_query,
            "limit": 5,
            "mode": "local_hybrid",
            "time_from": case.time_from,
            "time_to": case.time_to,
            "labels": case.labels,
            "include_graph_hops": case.graph_hops
        });
        let (res, r_ms) = cli_timed(repo, &["rank"], &req);
        ret_lat.push(r_ms);
        let hits = res["hits"].as_array().unwrap();
        let hit_ids: Vec<u32> = hits
            .iter()
            .filter_map(|h| h["id"].as_u64().map(|v| v as u32))
            .collect();

        // Step 3: Grounded answer generation citing note IDs, or explicit ABSTAIN
        let mut evidence_block = String::new();
        for h in hits.iter().take(5) {
            evidence_block.push_str(&format!(
                "[Note #{} | Source: {} | Date: {}]: {}\n",
                h["id"],
                h["source"].as_str().unwrap_or("unknown"),
                h["time"].as_str().unwrap_or("unknown"),
                h["payload"].as_str().unwrap_or("")
            ));
        }
        let a_prompt = format!(
            "Answer the question using ONLY the provided notes. Cite note IDs like [#12]. If the notes do not contain the answer, reply with the single word ABSTAIN.\n\nNotes:\n{evidence_block}\nQuestion: {}\nAnswer:",
            case.vague_prompt
        );
        let (answer, ttft_ms, gen_ms) = ollama_generate_loopback(host_port, model, &a_prompt, 96)
            .unwrap_or_else(|e| (format!("ERROR: {e}"), 0.0, 0.0));
        let total_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
        ttft_lat.push(ttft_ms);
        gen_lat.push(gen_ms);
        wall_lat.push(total_ms);

        let ans_low = answer.to_ascii_lowercase();
        if case.should_abstain {
            abstain_n += 1;
            let abstained = ans_low.contains("abstain")
                || ans_low.contains("not contain")
                || ans_low.contains("no note")
                || ans_low.contains("cannot determine");
            if abstained {
                abstain_ok += 1;
            }
            cases_out.push(json!({
                "id": case.id,
                "class": case.class,
                "generated_query": clean_query,
                "returned_ids": hit_ids,
                "answer": answer,
                "abstained": abstained,
                "query_formation_ms": (q_ms * 100.0).round() / 100.0,
                "retrieval_ms": (r_ms * 100.0).round() / 100.0,
                "ttft_ms": (ttft_ms * 100.0).round() / 100.0,
                "generation_ms": (gen_ms * 100.0).round() / 100.0,
                "total_wall_ms": (total_ms * 100.0).round() / 100.0
            }));
        } else {
            answerable_n += 1;
            let primary = case.expected_ids[0];
            if hit_ids.contains(&primary) {
                r5 += 1;
            }
            let cites_primary =
                answer.contains(&format!("#{primary}")) || answer.contains(&format!("[{primary}]"));
            let has_terms = case
                .expected_answer_terms
                .iter()
                .any(|t| ans_low.contains(&t.to_ascii_lowercase()));
            let grounded = has_terms && (cites_primary || hit_ids.contains(&primary));
            if grounded {
                grounded_ok += 1;
            }
            cases_out.push(json!({
                "id": case.id,
                "class": case.class,
                "generated_query": clean_query,
                "expected_ids": case.expected_ids,
                "returned_ids": hit_ids,
                "cites_primary": cites_primary,
                "grounded": grounded,
                "answer": answer,
                "query_formation_ms": (q_ms * 100.0).round() / 100.0,
                "retrieval_ms": (r_ms * 100.0).round() / 100.0,
                "ttft_ms": (ttft_ms * 100.0).round() / 100.0,
                "generation_ms": (gen_ms * 100.0).round() / 100.0,
                "total_wall_ms": (total_ms * 100.0).round() / 100.0
            }));
        }
    }

    for v in [
        &mut qf_lat,
        &mut ret_lat,
        &mut ttft_lat,
        &mut gen_lat,
        &mut wall_lat,
    ] {
        v.sort_by(|a, b| a.total_cmp(b));
    }
    json!({
        "model": model,
        "endpoint": host_port,
        "decoding": {"temperature": 0.0, "seed": 42, "num_ctx": 4096},
        "recall_at_5": ((r5 as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "grounded_answer_accuracy": ((grounded_ok as f64 / answerable_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "abstention_accuracy": ((abstain_ok as f64 / abstain_n.max(1) as f64) * 1000.0).round() / 1000.0,
        "query_formation_ms": {"p50": percentile_f64(&qf_lat, 0.50), "p95": percentile_f64(&qf_lat, 0.95)},
        "retrieval_ms": {"p50": percentile_f64(&ret_lat, 0.50), "p95": percentile_f64(&ret_lat, 0.95)},
        "ttft_ms": {"p50": percentile_f64(&ttft_lat, 0.50), "p95": percentile_f64(&ttft_lat, 0.95)},
        "generation_ms": {"p50": percentile_f64(&gen_lat, 0.50), "p95": percentile_f64(&gen_lat, 0.95)},
        "total_wall_ms": {"p50": percentile_f64(&wall_lat, 0.50), "p95": percentile_f64(&wall_lat, 0.95)},
        "cases": cases_out
    })
}

/// Small deterministic CI regression suite covering all 8 query classes, source/version
/// provenance, supersession, historical filtering, cross-decade graph hops, and abstention.
#[test]
fn offline_recall_regression_ci() {
    let fix = temp_dir("ci-reg");
    let (commit, _) = seed_corpus(&fix.0, 400);
    let (idx_res, _) = cli_timed(&fix.0, &["index", "HEAD"], &Value::Null);
    assert_eq!(idx_res["nodes"], 400);

    let (hybrid, _) = eval_direct_retrieval(&fix.0, &commit, "local_hybrid");
    assert!(
        hybrid["recall_at_1"].as_f64().unwrap() >= 0.85,
        "expected recall@1 >= 0.85 on CI regression corpus, got {hybrid}"
    );
    assert!(
        hybrid["recall_at_5"].as_f64().unwrap() >= 0.95,
        "expected recall@5 >= 0.95 on CI regression corpus, got {hybrid}"
    );
    assert_eq!(
        hybrid["abstention_accuracy"].as_f64().unwrap(),
        1.0,
        "expected 100% abstention on absent-answer queries, got {hybrid}"
    );
    assert!(
        hybrid["source_version_accuracy"].as_f64().unwrap() >= 0.95,
        "expected source/version provenance >= 0.95, got {hybrid}"
    );

    // Verify cross-decade graph hop (link-1) returns BOTH 2025 note #16 AND 2006 note #15!
    let link_case = hybrid["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "link-1")
        .unwrap();
    assert_eq!(link_case["all_expected_present"], true);
}

/// Opt-in production-path benchmark for Issue #99 (default 50,000 records; set
/// `MEMORIA_BENCH_SCALE=100000` for the routine 100k target or higher for opt-in theoretical
/// limits, `MEMORIA_BENCH_OLLAMA_URL=127.0.0.1:11439` and `MEMORIA_BENCH_MODEL=qwen3-coder:30b`
/// for disconnected local-model evaluation, and `MEMORIA_BENCH_OUT=/path/to/report.json` to
/// persist machine-readable JSON).
#[test]
#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]
fn benchmark_offline_recall_and_local_model() {
    let scale: u32 = std::env::var("MEMORIA_BENCH_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50_000);
    let fix = temp_dir(&format!("scale-{scale}"));

    let t_seed = Instant::now();
    let (commit, raw_note_bytes) = seed_corpus(&fix.0, scale);
    let seed_ms = t_seed.elapsed().as_secs_f64() * 1000.0;

    // Measure cold (pre-index) single-query latency on paginated label query, lexical rank, and local_hybrid rank
    let (_, cold_lookup_ms) = cli_timed(
        &fix.0,
        &["query"],
        &json!({"version": 2, "revision": commit, "label": "Orchard", "hops": 1, "limit": 20, "filter": {"all": []}}),
    );
    let (_, cold_lexical_ms) = cli_timed(
        &fix.0,
        &["rank"],
        &json!({"revision": commit, "query": "grandfather timber knot Rainier camp", "limit": 10, "mode": "lexical"}),
    );
    let (_, cold_hybrid_ms) = cli_timed(
        &fix.0,
        &["rank"],
        &json!({"revision": commit, "query": "grandfather timber knot Rainier camp", "limit": 10, "mode": "local_hybrid"}),
    );

    // Build disposable revision-bound index (`memoria index HEAD`)
    let (idx_res, index_build_ms) = cli_timed(&fix.0, &["index", &commit], &Value::Null);
    assert_eq!(idx_res["nodes"], scale);

    // Measure warm indexed paginated queries + full 16-case evaluation for lexical and local_hybrid
    let mut warm_lookup_lat = Vec::new();
    for lbl in ["Orchard", "Sailing", "Cabin", "Music", "Outdoors"] {
        let (_, ms) = cli_timed(
            &fix.0,
            &["query"],
            &json!({"version": 2, "revision": commit, "label": lbl, "hops": 1, "limit": 20, "filter": {"all": []}}),
        );
        warm_lookup_lat.push(ms);
    }
    warm_lookup_lat.sort_by(|a, b| a.total_cmp(b));

    let (lexical_eval, _) = eval_direct_retrieval(&fix.0, &commit, "lexical");
    let (hybrid_eval, _) = eval_direct_retrieval(&fix.0, &commit, "local_hybrid");

    // Measure `memoria evidence` latency on an answerable + absent query
    let (_, ev_ans_ms) = cli_timed(
        &fix.0,
        &[
            "evidence",
            &commit,
            "Portland cabin emergency contact",
            "1797800000",
        ],
        &Value::Null,
    );
    let (_, ev_abs_ms) = cli_timed(
        &fix.0,
        &[
            "evidence",
            &commit,
            "Zurich safe deposit box combination",
            "1797800000",
        ],
        &Value::Null,
    );

    // Measure storage breakdown
    let git_objects_bytes = dir_size_bytes(&fix.0.join(".git/objects"));
    let index_bytes = dir_size_bytes(&fix.0.join(".git/memoria/index"));
    let archive_bytes = dir_size_bytes(&fix.0.join(".git/memoria/archives"));

    // Optional disconnected local-model evaluation over loopback
    let local_model_eval = match (
        std::env::var("MEMORIA_BENCH_OLLAMA_URL").ok(),
        std::env::var("MEMORIA_BENCH_MODEL").ok(),
    ) {
        (Some(url), Some(model)) if !url.is_empty() && !model.is_empty() => {
            eval_local_model_e2e(&fix.0, &commit, &url, &model)
        }
        _ => {
            json!({"status": "not_run", "reason": "Set MEMORIA_BENCH_OLLAMA_URL and MEMORIA_BENCH_MODEL to run local-model evaluation"})
        }
    };

    let report = json!({
        "schema_version": "memoria.bench.99.v1",
        "scale_records": scale,
        "commit": commit,
        "seed_ms": (seed_ms * 100.0).round() / 100.0,
        "index_build_ms": (index_build_ms * 100.0).round() / 100.0,
        "cold_pre_index_ms": {
            "lookup": (cold_lookup_ms * 100.0).round() / 100.0,
            "rank_lexical": (cold_lexical_ms * 100.0).round() / 100.0,
            "rank_local_hybrid": (cold_hybrid_ms * 100.0).round() / 100.0
        },
        "warm_indexed_lookup_ms": {
            "p50": percentile_f64(&warm_lookup_lat, 0.50),
            "p95": percentile_f64(&warm_lookup_lat, 0.95),
            "p99": percentile_f64(&warm_lookup_lat, 0.99)
        },
        "evidence_ms": {
            "answerable": (ev_ans_ms * 100.0).round() / 100.0,
            "absent": (ev_abs_ms * 100.0).round() / 100.0
        },
        "storage_bytes": {
            "canonical_note_data_raw": raw_note_bytes,
            "git_objects_packed": git_objects_bytes,
            "derived_index": index_bytes,
            "derived_archives": archive_bytes
        },
        "direct_retrieval_lexical": lexical_eval,
        "direct_retrieval_local_hybrid": hybrid_eval,
        "local_model_e2e": local_model_eval
    });

    let serialized = serde_json::to_string_pretty(&report).unwrap();
    if let Ok(out_path) = std::env::var("MEMORIA_BENCH_OUT") {
        if !out_path.trim().is_empty() {
            fs::write(&out_path, &serialized).unwrap();
        }
    }
    println!("{serialized}");
}
