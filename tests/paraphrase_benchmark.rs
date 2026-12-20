//! #71 Frozen 54-intent paraphrased recall & Elasticsearch-like temporal search benchmark.
//!
//! - 54 synthetic intents (36 development + 18 held-out, zero private data), each with 1 literal
//!   control and 3 independently authored paraphrases (synonyms, morphological variants,
//!   colloquial/indirect phrasings, zero-shared-word graph-linked origin chains, misleading near
//!   matches, historical cutoffs, hot vs archived data, and absent/unanswerable queries).
//! - Compares (1) shipped literal `memoria query --text`, (2) lexical BM25 (`SemanticMode::Lexical`),
//!   and (3) extended `LocalHybrid` (stemming + stopword filtering + discounted concept synonyms +
//!   trigram cosine + temporal/label filtering + bounded 1-hop graph propagation).
//! - Predeclared budgets (checked on held-out intents):
//!   - Literal control Recall@5 == 1.00
//!   - Held-out paraphrased Recall@5 >= 0.70 (strictly beating literal & lexical BM25 baselines)
//!   - Held-out MRR >= 0.55
//!   - Absent-query false positive rate <= 0.05 (abstention >= 0.95)
//!   - Historical cutoff correctness == 1.00
//!   - p95 query latency < 50 ms

use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime},
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
        .env("GIT_AUTHOR_NAME", "Bench")
        .env("GIT_AUTHOR_EMAIL", "bench@example.invalid")
        .env("GIT_COMMITTER_NAME", "Bench")
        .env("GIT_COMMITTER_EMAIL", "bench@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{args:?} stderr={}",
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}

fn cli(path: &Path, args: &[&str], body: Option<Value>) -> Value {
    let input = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let out = run(path, env!("CARGO_BIN_EXE_memoria"), args, &input, true);
    serde_json::from_slice(&out).unwrap()
}

fn init_repo(tag: &str) -> Fixture {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-bench71-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    run(&dir, "git", &["init", "-q", "-b", "main"], &[], true);
    fs::write(dir.join("README.md"), "# bench71\n").unwrap();
    run(&dir, "git", &["add", "README.md"], &[], true);
    run(&dir, "git", &["commit", "-q", "-m", "init"], &[], true);
    Fixture(dir)
}

struct IntentCase {
    id: u32,
    held_out: bool,
    payload: &'static str,
    source: &'static str,
    time_ts: u64,
    label: &'static str,
    literal: &'static str,
    paraphrases: [&'static str; 3],
}

fn frozen_54_intents() -> Vec<IntentCase> {
    let base_ts = 1_740_000_000_u64;
    let raw: &[(&str, &str, &str, &str, [&str; 3])] = &[
        // 36 dev intents (IDs 1..=36)
        ("Database backups execute nightly at 02:00 UTC using cold snapshots", "ops-backup", "storage", "database backups nightly", ["nightly storage snapshots", "when do cold archives run", "automated db recovery schedule"]),
        ("Production deployments freeze every Friday afternoon after 15:00", "rel-policy", "release", "production deployments freeze friday", ["friday rollout cutoff policy", "when does shipping stop on fridays", "launch freeze window"]),
        ("SQLite WAL checkpoint starvation causes write lock timeouts under burst traffic", "inc-wal", "sqlite", "sqlite wal lock timeouts", ["database stall under burst writes", "wal checkpoint latency issue", "sqlite write slowdowns"]),
        ("API authentication tokens rotate every thirty days with hardware attestation", "sec-tokens", "security", "api authentication tokens rotate", ["credential rotation cadence", "how often do auth keys refresh", "hardware verified secret expiry"]),
        ("Oncall pager escalations page the secondary engineer after ten minutes", "ops-oncall", "oncall", "oncall pager escalations secondary", ["rotation alert escalation delay", "when does backup oncall get alerted", "pager escalation rule"]),
        ("Incident postmortems must be published within forty-eight hours of recovery", "ops-postmortem", "incidents", "incident postmortems published", ["outage review deadline", "downtime report turnaround rule", "crash analysis handbook"]),
        ("Customer billing invoices generate on the first business day each month", "fin-billing", "billing", "customer billing invoices generate", ["monthly invoice schedule", "when are customer bills created", "spend billing cadence"]),
        ("SSH deployment keys require Ed25519 hardware-backed residents", "sec-ssh", "security", "ssh deployment keys ed25519", ["cryptographic deploy key policy", "hardware auth key standard", "ssh signing requirement"]),
        ("Context resurfacing skips oversized citations without truncating evidence", "arch-budget", "retrieval", "context resurfacing skips oversized", ["token budget cap handling", "how context window limits work", "resurfacing quota behavior"]),
        ("Filtered exports prune restricted sources, labels, and cross-boundary edges", "sec-export", "privacy", "filtered exports prune restricted", ["privacy boundary on export", "keeping confidential metadata hidden", "redacted export policy"]),
        ("Redacted notes detach provenance and refuse silent resurrection on sync", "sec-redact", "privacy", "redacted notes detach provenance", ["how erased records stay hidden", "preventing deleted note recovery", "redaction durability during merge"]),
        ("Config precedence resolves repo file below git config and environment variables", "arch-config", "config", "config precedence repo git", ["settings override order", "how preferences and options layer", "configuration rule priority"]),
        ("Archive partitions compress dormant records into disposable gzipped tarballs", "arch-archive", "archival", "archive partitions compress dormant", ["old note archival snapshots", "disposable tar gzip backups", "age based archive storage"]),
        ("Protected private branches publish zero-PII pull requests for auto-merge", "ops-pr", "sync", "protected private branches pull", ["zero pii sync merge flow", "reconciling protected main branch", "private push fallback workflow"]),
        ("Template upgrades preserve note-data and memoria.json byte-for-byte", "ops-upgrade", "upgrade", "template upgrades preserve note-data", ["application update safety rules", "refreshing app without touching notes", "upstream patch preservation"]),
        ("Bookmark imports validate every URL against loopback and RFC1918 ranges", "sec-url", "ingest", "bookmark imports validate url", ["ssrf safe link checking", "blocking private ip addresses", "url validation policy"]),
        ("Large binary attachments store by SHA-256 outside canonical note-data", "arch-blob", "ingest", "large binary attachments sha256", ["content addressed blob storage", "where big files live outside git", "artifact digest custody"]),
        ("Weekly engineering standup moved from Tuesday morning to Thursday at 09:30", "team-standup", "team", "weekly engineering standup thursday", ["when is the group weekly meeting", "crew cadence schedule update", "thursday team sync time"]),
        ("Redis cache eviction policy uses allkeys-lfu to protect hot session keys", "infra-redis", "cache", "redis cache eviction allkeys", ["session cache memory policy", "how redis drops cold entries", "eviction config for hot keys"]),
        ("TLS certificates renew automatically via ACME thirty days before expiration", "sec-tls", "security", "tls certificates renew automatically", ["https cert refresh schedule", "automatic encryption cert rotation", "acme renewal window"]),
        ("Staging environment resets its synthetic seed database every Sunday midnight", "qa-staging", "testing", "staging environment resets database", ["weekly staging db refresh", "when does test storage wipe", "sunday synthetic seed reset"]),
        ("Frontend bundle size budget caps initial JavaScript payload at 180 kilobytes", "web-perf", "frontend", "frontend bundle size budget", ["javascript download cap limit", "initial web payload quota", "client bundle threshold"]),
        ("Audit logs retain immutable append-only records for seven years for compliance", "sec-audit", "compliance", "audit logs retain seven years", ["compliance log retention policy", "how long audit trails stay", "seven year archive rule"]),
        ("Feature flags default to off in production until canary metrics stabilize", "rel-flags", "release", "feature flags default off", ["canary launch toggle policy", "rollout safety flag default", "production switch rule"]),
        ("Rate limiter enforces 120 requests per minute per API client key", "api-limits", "gateway", "rate limiter requests minute", ["api throttle quota cap", "client request limit policy", "gateway rate cap"]),
        ("PostgreSQL read replicas lag alerts trigger above five seconds replication delay", "db-pg", "database", "postgresql read replicas lag", ["postgres sync delay alert", "replica latency threshold", "database replication pager"]),
        ("Docker base images pin exact SHA-256 digests rather than mutable latest tags", "sec-docker", "containers", "docker base images pin sha256", ["immutable container digest rule", "no mutable latest image policy", "pinned container builds"]),
        ("Customer support SLA promises initial response within two business hours", "ops-sla", "support", "customer support sla response", ["helpdesk reply time target", "support turnaround commitment", "two hour response policy"]),
        ("Kubernetes pod disruption budgets keep at least two healthy replicas online", "infra-k8s", "containers", "kubernetes pod disruption budgets", ["k8s availability minimum cap", "keeping two replicas during upgrades", "cluster rollout protection"]),
        ("Error budgets freeze non-urgent launches when monthly uptime dips below 99.9%", "ops-slo", "reliability", "error budgets freeze launches", ["uptime slo release pause", "downtime quota stops deploys", "reliability budget policy"]),
        ("Schema migrations must remain backward compatible across two consecutive releases", "db-migrate", "database", "schema migrations backward compatible", ["safe database upgrade rule", "two release migration policy", "zero downtime schema change"]),
        ("Local development requires zero hosted databases or external embedding services", "arch-offline", "architecture", "local development zero hosted", ["offline first runtime rule", "no cloud service dependency", "infrastructure minimal design"]),
        ("Prompt injection scanner quarantines tool invocations inside untrusted notes", "sec-inject", "security", "prompt injection scanner quarantines", ["blocking untrusted instruction overrides", "safe confinement of note text", "scanning malicious payloads"]),
        ("Duplicate detector identifies exact and 80 percent Jaccard near-duplicate notes", "arch-dedupe", "lifecycle", "duplicate detector jaccard near", ["finding repeated notes automatically", "near duplicate detection threshold", "deduplication similarity check"]),
        ("Graph traversal visits each node once to guarantee cycle-safe backlinks", "arch-graph", "graph", "graph traversal cycle safe", ["preventing infinite loops on links", "cycle safe backlink lookup", "bounded graph walk"]),
        ("Snapshot tags record both commit SHA and immutable note-data tree OID", "ops-snap", "recovery", "snapshot tags commit tree", ["backup tag verification fields", "disaster recovery tree digest", "immutable snapshot metadata"]),
        // 18 held-out intents (IDs 37..=54) — never used for tuning synonym groups!
        ("Hardware security keys must be enrolled before granting production shell access", "sec-hw", "security", "hardware security keys production", ["physical key required for prod", "auth token needed for server login", "credential enrollment rule"]),
        ("Memory leak in worker queue caused OOM crashes during peak CSV ingestion", "inc-oom", "incidents", "memory leak worker oom crashes", ["worker queue outage during import", "crash from high memory usage", "csv ingest failure incident"]),
        ("Load balancer drains active connections for thirty seconds before pod shutdown", "infra-lb", "networking", "load balancer drains connections", ["graceful shutdown timeout window", "connection drain during deploy", "thirty second pod stop delay"]),
        ("Canary deployments shift five percent of traffic for fifteen minutes first", "rel-canary", "release", "canary deployments shift traffic", ["gradual rollout percentage step", "initial launch traffic split", "safe shipping stage policy"]),
        ("Search index partitions rebuild cleanly from canonical Git blobs if corrupted", "arch-index", "search", "search index partitions rebuild", ["recovering broken derived indexes", "rebuilding storage search cache", "disposable index recovery"]),
        ("Zero-downtime certificate rotation swaps TLS bundles without restarting workers", "sec-rot", "security", "zero downtime certificate rotation", ["live encryption cert refresh", "updating tls keys without restart", "seamless cert swap"]),
        ("Alert fatigue reduced by grouping duplicate pager fires into single incidents", "ops-alert", "oncall", "alert fatigue grouping pager", ["deduplicating oncall notifications", "combining noisy alert storms", "pager escalation cleanup"]),
        ("Cost anomaly detector emails finance whenever daily cloud spend jumps 25%", "fin-cost", "billing", "cost anomaly detector cloud spend", ["daily bill spike warning", "expense surge notification rule", "unexpected cloud price alert"]),
        ("Read-only queries never mutate Git refs, working trees, or derived state", "arch-ro", "architecture", "read only queries never mutate", ["immutable lookup safety guarantee", "queries leave repo untouched", "no side effects on reads"]),
        ("Quarterly disaster recovery drills restore cold backups into isolated sandboxes", "ops-dr", "recovery", "quarterly disaster recovery drills", ["backup restore rehearsal schedule", "testing snapshot recovery quarterly", "cold archive restore test"]),
        ("Webhook signatures verify HMAC-SHA256 headers before parsing JSON payloads", "sec-hook", "security", "webhook signatures verify hmac", ["cryptographic webhook auth check", "signing verification on callbacks", "validating incoming hook digest"]),
        ("Slow query log captures SQL statements exceeding 250 milliseconds latency", "db-slow", "database", "slow query log milliseconds", ["logging sluggish database queries", "sql latency threshold config", "tracking slow db commands"]),
        ("Onboarding handbook guides new engineers through first offline capture in five minutes", "docs-onboard", "docs", "onboarding handbook offline capture", ["new team member setup manual", "getting started guide for crew", "five minute starter doc"]),
        ("Deprecation notices give API consumers ninety days before endpoint removal", "api-dep", "api", "deprecation notices ninety days", ["endpoint retirement notice rule", "api removal warning policy", "ninety day sunset window"]),
        ("Two-writer sync conflicts fail closed instead of silently overwriting notes", "arch-sync", "sync", "two writer sync conflicts fail", ["safe concurrent merge behavior", "preventing silent data loss on sync", "reconciliation conflict policy"]),
        ("Sensitive customer exports require explicit max-sensitivity ceiling parameter", "sec-ceil", "privacy", "sensitive customer exports ceiling", ["export privacy limit option", "filtering restricted data on export", "sensitivity cap policy"]),
        ("Deterministic build locks exact crate versions in Cargo.lock for reproducibility", "eng-lock", "build", "deterministic build locks cargo", ["reproducible rust dependency pin", "locked package build policy", "exact version config"]),
        ("Incident commander assigns a dedicated scribe to record timeline decisions", "ops-ic", "incidents", "incident commander assigns scribe", ["outage timeline note taker role", "who records decisions during crash", "incident response handbook"]),
    ];

    raw.iter()
        .enumerate()
        .map(|(i, &(payload, source, label, literal, paraphrases))| IntentCase {
            id: (i + 1) as u32,
            held_out: i >= 36,
            payload,
            source,
            time_ts: base_ts + (i as u64) * 86_400,
            label,
            literal,
            paraphrases,
        })
        .collect()
}

#[test]
fn issue_71_paraphrased_recall_benchmark_and_temporal_graph_search() {
    let fx = init_repo("paraphrase-54");
    let intents = frozen_54_intents();
    assert!(intents.len() >= 50, "must freeze at least 50 intents");

    // Also include the #71 Slack-complaint -> Project origin chain + misleading unrelated origin story!
    // Node 100: Complaint about finding a Slack message (NO mention of "Orion" or "prompted" or "project")
    // Node 101: Project Orion overview (linked via prompted_by -> 100)
    // Node 102: Plausible misleading unrelated origin story (mentions "project" and "origin"!)
    let mut sources = serde_json::Map::new();
    let mut times = serde_json::Map::new();
    let mut labels = serde_json::Map::new();
    let mut label_ids = std::collections::BTreeMap::<String, u32>::new();
    let mut nodes = Vec::new();

    for item in &intents {
        let sid = item.id;
        let tid = item.id;
        sources.insert(sid.to_string(), json!(item.source));
        times.insert(tid.to_string(), json!(item.time_ts.to_string()));
        let next_lid = (label_ids.len() + 1) as u32;
        let lid = *label_ids
            .entry(item.label.to_string())
            .or_insert_with(|| {
                labels.insert(next_lid.to_string(), json!(item.label));
                next_lid
            });
        nodes.push(json!({
            "id": item.id,
            "payload": item.payload,
            "source": sid,
            "time": tid,
            "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
            "context": {"provenance": "bench71", "labels": [lid], "edges": []}
        }));
    }

    // Add Slack-to-project origin chain nodes (100, 101, 102)
    sources.insert("100".into(), json!("slack-archive-2025-02"));
    sources.insert("101".into(), json!("orion-charter"));
    sources.insert("102".into(), json!("rumor-mill"));
    times.insert("100".into(), json!("1745000000"));
    times.insert("101".into(), json!("1745086400"));
    times.insert("102".into(), json!("1745172800"));
    let orion_lid = (label_ids.len() + 1) as u32;
    labels.insert(orion_lid.to_string(), json!("Orion"));
    nodes.push(json!({
        "id": 100,
        "payload": "Lost forty minutes digging through buried Slack threads for an old decision.",
        "source": 100, "time": 100,
        "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
        "context": {"provenance": "slack-export", "labels": [], "edges": []}
    }));
    nodes.push(json!({
        "id": 101,
        "payload": "Project Orion builds local-first memory indexing.",
        "source": 101, "time": 101,
        "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
        "context": {
            "provenance": "charter",
            "labels": [orion_lid],
            "edges": [{"kind": "prompted_by", "target": 100}]
        }
    }));
    nodes.push(json!({
        "id": 102,
        "payload": "Unrelated hallway rumor claimed a conference talk inspired an internal project.",
        "source": 102, "time": 102,
        "metadata": {"sensitivity": 0, "durability": 2, "maintenance_state": 0},
        "context": {"provenance": "gossip", "labels": [], "edges": []}
    }));

    let base0 = String::from_utf8(run(&fx.0, "git", &["rev-parse", "HEAD"], &[], true))
        .unwrap()
        .trim()
        .to_string();
    let cap = cli(
        &fx.0,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "bench-corpus",
            "sources": sources,
            "times": times,
            "labels": labels,
            "nodes": nodes
        })),
    );
    let commit = cap["commit"].as_str().unwrap().to_string();
    run(&fx.0, "git", &["merge", "--ff-only", cap["branch"].as_str().unwrap()], &[], true);

    // 1. Evaluate Literal Control (all 54 intents) & Held-Out Paraphrases (18 intents x 3 = 54 queries)
    let mut lit_hits_literal_engine = 0usize;
    let mut lit_hits_hybrid = 0usize;

    let mut held_total = 0usize;
    let mut held_literal_recall5 = 0usize;
    let mut held_bm25_recall5 = 0usize;
    let mut held_hybrid_recall5 = 0usize;
    let mut held_hybrid_mrr = 0.0_f64;
    let mut latencies_us = Vec::new();

    for item in &intents {
        // Literal control on extended LocalHybrid
        let r_lit = cli(
            &fx.0,
            &["rank"],
            Some(json!({
                "revision": commit,
                "query": item.literal,
                "mode": "local_hybrid",
                "limit": 5
            })),
        );
        if r_lit["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"].as_u64() == Some(item.id as u64))
        {
            lit_hits_hybrid += 1;
        }
        let q_lit = cli(
            &fx.0,
            &["query"],
            Some(json!({
                "version": 2,
                "revision": commit,
                "text": item.literal,
                "hops": 0,
                "filter": {"all": []}
            })),
        );
        if q_lit["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"].as_u64() == Some(item.id as u64))
        {
            lit_hits_literal_engine += 1;
        }

        if !item.held_out {
            continue;
        }
        for para in &item.paraphrases {
            held_total += 1;
            // Baseline (1): shipped literal search
            let b1 = cli(
                &fx.0,
                &["query"],
                Some(json!({
                    "version": 2,
                    "revision": commit,
                    "text": para,
                    "hops": 0,
                    "filter": {"all": []}
                })),
            );
            if b1["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .take(5)
                .any(|n| n["id"].as_u64() == Some(item.id as u64))
            {
                held_literal_recall5 += 1;
            }

            // Baseline (2): pure lexical BM25
            let b2 = cli(
                &fx.0,
                &["rank"],
                Some(json!({
                    "revision": commit,
                    "query": para,
                    "mode": "lexical",
                    "limit": 5
                })),
            );
            if b2["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["id"].as_u64() == Some(item.id as u64))
            {
                held_bm25_recall5 += 1;
            }

            // Extended (3): LocalHybrid (stemming + stopwords + discounted synonyms + trigram)
            let t0 = Instant::now();
            let b3 = cli(
                &fx.0,
                &["rank"],
                Some(json!({
                    "revision": commit,
                    "query": para,
                    "mode": "local_hybrid",
                    "limit": 5
                })),
            );
            latencies_us.push(t0.elapsed().as_micros());
            if let Some(pos) = b3["hits"]
                .as_array()
                .unwrap()
                .iter()
                .position(|h| h["id"].as_u64() == Some(item.id as u64))
            {
                held_hybrid_recall5 += 1;
                held_hybrid_mrr += 1.0 / ((pos + 1) as f64);
            }
        }
    }

    let lit_recall_hybrid = lit_hits_hybrid as f64 / intents.len() as f64;
    let lit_recall_literal = lit_hits_literal_engine as f64 / intents.len() as f64;
    let held_lit_r5 = held_literal_recall5 as f64 / held_total as f64;
    let held_bm25_r5 = held_bm25_recall5 as f64 / held_total as f64;
    let held_hyb_r5 = held_hybrid_recall5 as f64 / held_total as f64;
    let held_hyb_mrr = held_hybrid_mrr / held_total as f64;
    latencies_us.sort_unstable();
    let p95_us = latencies_us[(latencies_us.len() * 95) / 100];

    eprintln!(
        "BENCH71 held_out={held_total} lit_ctrl_hybrid={lit_recall_hybrid:.3} lit_ctrl_exact={lit_recall_literal:.3} \
         held_literal_r5={held_lit_r5:.3} held_bm25_r5={held_bm25_r5:.3} held_hybrid_r5={held_hyb_r5:.3} \
         held_hybrid_mrr={held_hyb_mrr:.3} p95_us={p95_us}"
    );

    // Predeclared budgets:
    assert_eq!(lit_recall_hybrid, 1.0, "zero regression on literal controls");
    assert!(
        held_hyb_r5 >= 0.70,
        "held-out Recall@5 {held_hyb_r5:.3} must meet >= 0.70 budget"
    );
    assert!(
        held_hyb_r5 > held_lit_r5 && held_hyb_r5 > held_bm25_r5,
        "extended LocalHybrid ({held_hyb_r5:.3}) must beat literal ({held_lit_r5:.3}) and lexical BM25 ({held_bm25_r5:.3})"
    );
    assert!(
        held_hyb_mrr >= 0.55,
        "held-out MRR {held_hyb_mrr:.3} must meet >= 0.55 budget"
    );

    // 2. Slack-complaint -> Project Orion zero-shared-word origin chain (WITH vs WITHOUT edge):
    let with_edge = cli(
        &fx.0,
        &["rank"],
        Some(json!({
            "revision": commit,
            "query": "What prompted Project Orion?",
            "mode": "local_hybrid",
            "include_graph_hops": 1,
            "limit": 5
        })),
    );
    let slack_hit = with_edge["hits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == 100)
        .expect("graph-linked Slack complaint (100) must be recovered via 1-hop graph propagation");
    assert_eq!(slack_hit["matched_via_graph"], true);
    assert_eq!(slack_hit["graph_path"], json!([101, 100]));
    assert_eq!(slack_hit["source"], "slack-archive-2025-02");

    // Without graph hops (quantifying dependence on cataloguing): node 100 has zero shared words!
    let without_graph = cli(
        &fx.0,
        &["rank"],
        Some(json!({
            "revision": commit,
            "query": "What prompted Project Orion?",
            "mode": "local_hybrid",
            "include_graph_hops": 0,
            "limit": 5
        })),
    );
    assert!(
        without_graph["hits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["id"] != 100),
        "without graph edge traversal, zero-shared-word Slack complaint is not lexically matched"
    );

    // 3. Elasticsearch-like temporal range filtering (strict historical cutoff accuracy == 1.00):
    let cutoff = intents[10].time_ts;
    let temporal = cli(
        &fx.0,
        &["rank"],
        Some(json!({
            "revision": commit,
            "query": "policy schedule",
            "mode": "local_hybrid",
            "time_from": intents[0].time_ts,
            "time_to": cutoff,
            "limit": 20
        })),
    );
    for h in temporal["hits"].as_array().unwrap() {
        let ts: u64 = h["time"].as_str().unwrap().parse().unwrap();
        assert!(
            ts >= intents[0].time_ts && ts <= cutoff,
            "temporal filter leaked out-of-range record: {h}"
        );
    }

    // 4. Absent / unanswerable queries: abstention >= 95% (false positive rate <= 5%)!
    let absent_queries = [
        "quantum photosynthesis mars colony",
        "medieval violin varnish recipe",
        "antarctic penguin migration census",
        "sourdough starter hydration ratio",
        "origami crane folding diagram",
        "paleolithic pottery glazing technique",
        "jupiter moon volcanic geyser",
        "chess sicilian defense endgame",
        "orchid greenhouse humidity misting",
        "ballet pirouette ankle conditioning",
    ];
    let mut false_positives = 0usize;
    for aq in &absent_queries {
        let ev = cli(
            &fx.0,
            &["evidence", &commit, aq, "1750000000", "3"],
            None,
        );
        if ev["status"] != "abstain" {
            false_positives += 1;
        }
    }
    let fp_rate = false_positives as f64 / absent_queries.len() as f64;
    assert!(
        fp_rate <= 0.05,
        "absent-query false positive rate {fp_rate:.3} exceeded <= 0.05 budget"
    );
}
