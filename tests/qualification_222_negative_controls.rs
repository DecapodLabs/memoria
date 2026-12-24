//! Independent black-box wire/graph oracle & expanded #222 negative-control qualification.
//!
//! Deliberately avoids importing `memoria_core` types so every wire-format, Git-blob,
//! graph-topology, and negative-control assertion independently verifies the compiled
//! `memoria` binary from first principles.
//!
//! 1. `issue_222_independent_rust_wire_graph_and_negative_controls` always executes in all
//!    environments, including the minimal `/opt/memoria-tools/bin` Linux proof container.
//! 2. `issue_222_independent_python_oracle_when_available` cross-checks the compiled binary
//!    against the independent Python 3 `struct` + `hashlib` oracle (`oracle_verify.py`)
//!    whenever `python3` is available on `PATH` (including GitHub Actions and dev hosts).
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn new_temp_dir(prefix: &str) -> TempDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!(
        "memoria-oracle-222-{prefix}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn clean_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (k, _) in env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || (s.starts_with("MEMORIA_") && s != "MEMORIA_GIT_BIN") {
            cmd.env_remove(k);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Oracle")
        .env("GIT_AUTHOR_EMAIL", "oracle@example.invalid")
        .env("GIT_COMMITTER_NAME", "Oracle")
        .env("GIT_COMMITTER_EMAIL", "oracle@example.invalid");
    cmd
}

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = clean_command("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("git must be executable");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn run_git_raw(cwd: &Path, args: &[&str]) -> Vec<u8> {
    let out = clean_command("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("git must be executable");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn run_memoria(cwd: &Path, args: &[&str], stdin_json: Option<&Value>) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut child = clean_command(bin)
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("compiled memoria binary must be executable");
    if let Some(v) = stdin_json {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(v).unwrap())
            .unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        out.push(u8::from_str_radix(s, 16).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// Independent binary decoder for the canonical 16..=256-byte Memoria v2 wire datagram.
fn independent_decode_v2_datagram(raw: &[u8]) -> Result<(u32, u16, u32, u32, String), String> {
    if !(16..=256).contains(&raw.len()) {
        return Err(format!("invalid wire length {}", raw.len()));
    }
    let meta_bits = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let meta_present = u16::from_le_bytes(raw[4..6].try_into().unwrap());
    let src_id = u32::from_le_bytes(raw[6..10].try_into().unwrap());
    let time_id = u32::from_le_bytes(raw[10..14].try_into().unwrap());
    let version = raw[14];
    let plen = raw[15] as usize;
    if version != 2 {
        return Err(format!("unexpected version {version}"));
    }
    if raw.len() != 16 + plen {
        return Err(format!("length mismatch: {} != {}", raw.len(), 16 + plen));
    }
    if meta_present & !0x3FFF != 0 {
        return Err(format!("reserved presence bits set: 0x{meta_present:04x}"));
    }
    let payload = std::str::from_utf8(&raw[16..])
        .map_err(|e| format!("invalid utf-8 payload: {e}"))?
        .to_owned();
    Ok((meta_bits, meta_present, src_id, time_id, payload))
}

fn independent_graph_oracle(
    nodes: &[u64],
    edges: &[(u64, u64, bool)],
    src: u64,
    dst: u64,
    excluded_hubs: &BTreeSet<u64>,
) -> (Vec<u64>, usize, Vec<[u64; 2]>) {
    let mut sem_nodes: Vec<u64> = nodes
        .iter()
        .copied()
        .filter(|n| !excluded_hubs.contains(n))
        .collect();
    sem_nodes.sort_unstable();
    let sem_set: BTreeSet<u64> = sem_nodes.iter().copied().collect();

    let mut fwd: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut undir: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for &(u, v, is_sem) in edges {
        if is_sem && sem_set.contains(&u) && sem_set.contains(&v) && u != v {
            fwd.entry(u).or_default().push(v);
            undir.entry(u).or_default().insert(v);
            undir.entry(v).or_default().insert(u);
        }
    }
    for adj in fwd.values_mut() {
        adj.sort_unstable();
        adj.dedup();
    }

    // BFS shortest path
    let mut q = VecDeque::from([src]);
    let mut parent: BTreeMap<u64, Option<u64>> = BTreeMap::from([(src, None)]);
    while let Some(u) = q.pop_front() {
        if u == dst {
            break;
        }
        if let Some(nbrs) = fwd.get(&u) {
            for &v in nbrs {
                if !parent.contains_key(&v) {
                    parent.insert(v, Some(u));
                    q.push_back(v);
                }
            }
        }
    }
    let mut path = Vec::new();
    if parent.contains_key(&dst) {
        let mut cur = Some(dst);
        while let Some(node) = cur {
            path.push(node);
            cur = parent.get(&node).copied().flatten();
        }
        path.reverse();
    }

    // Connected components
    let mut seen = BTreeSet::new();
    let mut comp_count = 0usize;
    for &n in &sem_nodes {
        if !seen.insert(n) {
            continue;
        }
        comp_count += 1;
        let mut dq = VecDeque::from([n]);
        while let Some(u) = dq.pop_front() {
            if let Some(nbrs) = undir.get(&u) {
                for &v in nbrs {
                    if seen.insert(v) {
                        dq.push_back(v);
                    }
                }
            }
        }
    }

    // Tarjan bridges
    struct Tarjan<'a> {
        undir: &'a BTreeMap<u64, BTreeSet<u64>>,
        timer: u64,
        disc: BTreeMap<u64, u64>,
        low: BTreeMap<u64, u64>,
        bridges: Vec<[u64; 2]>,
    }
    impl<'a> Tarjan<'a> {
        fn dfs(&mut self, u: u64, p: Option<u64>) {
            self.timer += 1;
            self.disc.insert(u, self.timer);
            self.low.insert(u, self.timer);
            let nbrs: Vec<u64> = self
                .undir
                .get(&u)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            for v in nbrs {
                if Some(v) == p {
                    continue;
                }
                if !self.disc.contains_key(&v) {
                    self.dfs(v, Some(u));
                    let lv = self.low[&v];
                    let lu = self.low[&u];
                    self.low.insert(u, lu.min(lv));
                    if lv > self.disc[&u] {
                        self.bridges.push([u.min(v), u.max(v)]);
                    }
                } else {
                    let dv = self.disc[&v];
                    let lu = self.low[&u];
                    self.low.insert(u, lu.min(dv));
                }
            }
        }
    }
    let mut tarjan = Tarjan {
        undir: &undir,
        timer: 0,
        disc: BTreeMap::new(),
        low: BTreeMap::new(),
        bridges: Vec::new(),
    };
    for &n in &sem_nodes {
        if !tarjan.disc.contains_key(&n) {
            tarjan.dfs(n, None);
        }
    }
    tarjan.bridges.sort_unstable();
    (path, comp_count, tarjan.bridges)
}

fn full_classification(overrides: &[(&str, Value)]) -> Value {
    let mut fields = serde_json::Map::from_iter([
        ("importance".into(), json!("unknown")),
        ("priority".into(), json!("unknown")),
        ("relation_weight".into(), json!("unknown")),
        ("relation_depth".into(), json!("unknown")),
        ("source_value".into(), json!("unknown")),
        ("confidence".into(), json!("unknown")),
        ("durability".into(), json!("unknown")),
        ("sensitivity".into(), json!(1)),
        ("node_kind".into(), json!("unknown")),
        ("source_kind".into(), json!("unknown")),
        ("knowledge_kind".into(), json!("unknown")),
        ("temporal_kind".into(), json!("unknown")),
        ("derivation_kind".into(), json!("unknown")),
        ("maintenance_state".into(), json!("unknown")),
    ]);
    for (k, v) in overrides {
        fields.insert((*k).to_owned(), v.clone());
    }
    json!({
        "schema_version": 2,
        "fields": fields,
    })
}

#[test]
fn issue_222_independent_rust_wire_graph_and_negative_controls() {
    let tmp = new_temp_dir("rust");
    let bare = tmp.0.join("origin.git");
    let c1 = tmp.0.join("clone1");
    let c2 = tmp.0.join("clone2");

    run_git(&tmp.0, &["init", "--bare", "-q", "-b", "main", bare.to_str().unwrap()]);
    run_git(&tmp.0, &["clone", "-q", bare.to_str().unwrap(), c1.to_str().unwrap()]);
    run_git(&c1, &["config", "user.name", "Oracle"]);
    run_git(&c1, &["config", "user.email", "oracle@example.invalid"]);
    fs::write(c1.join("README.md"), "oracle two-clone fixture\n").unwrap();
    run_git(&c1, &["add", "."]);
    run_git(&c1, &["commit", "-qm", "init"]);
    run_git(&c1, &["push", "-q", "origin", "main"]);

    run_git(&tmp.0, &["clone", "-q", bare.to_str().unwrap(), c2.to_str().unwrap()]);
    run_git(&c2, &["config", "user.name", "Oracle"]);
    run_git(&c2, &["config", "user.email", "oracle@example.invalid"]);

    let base = run_git(&c1, &["rev-parse", "main"]);
    let cap_req = json!({
        "version": 2,
        "base": base,
        "branch": "oracle-seed",
        "sources": {"1": "oracle-src"},
        "times": {"1": "2026-12-20T00:00:00Z"},
        "labels": {"1": "nav:hub", "2": "core"},
        "nodes": [
            {
                "id": 1,
                "payload": "In 2026 latency measured 40 ms per request on node alpha",
                "source": 1,
                "time": 1,
                "classification": full_classification(&[("confidence", json!(3)), ("source_kind", json!(3))]),
                "context": {
                    "provenance": "dr-oracle",
                    "labels": [2],
                    "edges": [
                        {"kind": "depends_on", "target": 2},
                        {"kind": "depends_on", "target": 4},
                        {"kind": "navigation", "target": 99}
                    ]
                }
            },
            {
                "id": 2,
                "payload": "Bridge node beta connecting triangle to leaf",
                "source": 1,
                "time": 1,
                "classification": full_classification(&[]),
                "context": {
                    "provenance": "dr-oracle",
                    "labels": [2],
                    "edges": [
                        {"kind": "depends_on", "target": 3},
                        {"kind": "supported_by", "target": 4}
                    ]
                }
            },
            {
                "id": 3,
                "payload": "Leaf target node gamma",
                "source": 1,
                "time": 1,
                "classification": full_classification(&[]),
                "context": {"provenance": "dr-oracle", "labels": [2], "edges": []}
            },
            {
                "id": 4,
                "payload": "Cycle closure delta",
                "source": 1,
                "time": 1,
                "classification": full_classification(&[]),
                "context": {
                    "provenance": "dr-oracle",
                    "labels": [2],
                    "edges": [{"kind": "supported_by", "target": 1}]
                }
            },
            {
                "id": 99,
                "payload": "Decoy administrative hub shortcutting 1 to 3",
                "source": 1,
                "time": 1,
                "classification": full_classification(&[("node_kind", json!(7))]),
                "context": {
                    "provenance": "nav",
                    "labels": [1],
                    "edges": [{"kind": "navigation", "target": 3}]
                }
            }
        ]
    });

    let (rc, out, err) = run_memoria(&c1, &["capture"], Some(&cap_req));
    assert_eq!(rc, 0, "seed capture failed: {err}");
    let seed_commit = serde_json::from_str::<Value>(&out).unwrap()["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    run_git(&c1, &["update-ref", "refs/heads/main", &seed_commit]);
    run_git(&c1, &["push", "-q", "origin", "main"]);
    run_git(&c2, &["pull", "-q", "--ff-only", "origin", "main"]);
    assert_eq!(run_git(&c2, &["rev-parse", "main"]), seed_commit);

    let mut detected = 0usize;
    let mut survivor = 0usize;
    let mut record = |ok: bool, name: &str, detail: &str| {
        if ok {
            detected += 1;
        } else {
            survivor += 1;
            eprintln!("SURVIVOR [{name}]: {detail}");
        }
    };

    // ORACLE 1: Independent raw Git blob + wire datagram decode across two clones.
    let (rc, out, err) = run_memoria(&c2, &["exchange-export"], Some(&json!({"revision": "main"})));
    assert_eq!(rc, 0, "exchange-export failed: {err}");
    let bundle: Value = serde_json::from_str(&out).unwrap();
    let nodes = bundle["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 5);
    let mut wire_ok = true;
    for node in nodes {
        let id = node["id"].as_u64().unwrap();
        let raw_hex = decode_hex(node["wire_hex"].as_str().unwrap()).unwrap();
        let git_blob = run_git_raw(&c2, &["cat-file", "blob", &format!("main:note-data/{id}")]);
        let (meta_bits, meta_present, src_id, time_id, payload) =
            independent_decode_v2_datagram(&git_blob).unwrap();
        if raw_hex != git_blob
            || payload != node["payload"].as_str().unwrap()
            || u64::from(meta_bits) != node["metadata_bits"].as_u64().unwrap()
            || u64::from(meta_present) != node["metadata_present"].as_u64().unwrap()
            || src_id != 1
            || time_id != 1
        {
            wire_ok = false;
        }
    }
    record(wire_ok, "oracle_wire_datagram_decode_two_clone", "wire & git blob parity");

    // ORACLE 2: Independent BFS shortest path, connected components, Tarjan bridges & decoy hub.
    let (exp_path, exp_comps, exp_bridges) = independent_graph_oracle(
        &[1, 2, 3, 4, 99],
        &[
            (1, 2, true),
            (1, 4, true),
            (2, 3, true),
            (2, 4, true),
            (4, 1, true),
            (1, 99, false),
            (99, 3, false),
        ],
        1,
        3,
        &BTreeSet::from([99]),
    );
    let (rc, out, err) = run_memoria(
        &c2,
        &["graph-analyze"],
        Some(&json!({"revision": "main", "path_from": 1, "path_to": 3})),
    );
    assert_eq!(rc, 0, "graph-analyze failed: {err}");
    let ga: Value = serde_json::from_str(&out).unwrap();
    let actual_path: Vec<u64> = ga["shortest_path"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    let actual_bridges: Vec<[u64; 2]> = ga["bridges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arr| [arr[0].as_u64().unwrap(), arr[1].as_u64().unwrap()])
        .collect();
    let excluded: Vec<u64> = ga["excluded_administrative_hubs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    record(
        actual_path == exp_path
            && ga["connected_components"]["count"].as_u64().unwrap() as usize == exp_comps
            && actual_bridges == exp_bridges
            && excluded == vec![99],
        "oracle_graph_path_components_bridges_decoy_hub",
        &out,
    );

    // NEGATIVE CONTROLS (all rejected mutations MUST leave canonical refs unchanged).
    let refs_before = run_git(&c2, &["show-ref"]);

    // NC-1: Non-inert / executable intake profile rejected.
    let (rc, _, err) = run_memoria(
        &c2,
        &["profile-import"],
        Some(&json!({
            "schema_version": "memoria.intake_profile.v1",
            "profile_id": "evil",
            "profile_version": "1.0.0",
            "title": "Evil",
            "description": "sh -c curl http://bad",
            "inert": true
        })),
    );
    record(
        rc != 0 && err.contains("PROFILE_FORBIDDEN_DIRECTIVE"),
        "nc_executable_profile",
        &err,
    );

    // NC-2: Fabricated verification default in profile rejected.
    let (rc, _, err) = run_memoria(
        &c2,
        &["profile-import"],
        Some(&json!({
            "schema_version": "memoria.intake_profile.v1",
            "profile_id": "fab",
            "profile_version": "1.0.0",
            "title": "Fab",
            "description": "Fabricates verified",
            "inert": true,
            "default_classification": {"confidence": "verified"}
        })),
    );
    record(
        rc != 0 && err.contains("PROFILE_FABRICATED_VERIFICATION"),
        "nc_fabricated_verification_profile",
        &err,
    );

    // NC-3: Stale/mismatched cursor across modified view query rejected.
    let mut view_req = json!({
        "revision": seed_commit,
        "descriptor": {
            "schema_version": "memoria.view.v1",
            "view_id": "v1",
            "name": "Page Test",
            "bounds": {"limit": 1, "max_bytes": 65536, "max_scan_nodes": 1000}
        }
    });
    let (rc, out, err) = run_memoria(&c2, &["view-eval"], Some(&view_req));
    assert_eq!(rc, 0, "initial view-eval failed: {err}");
    let cursor = serde_json::from_str::<Value>(&out).unwrap()["next_cursor"].clone();
    view_req["descriptor"]["name"] = json!("Tampered Query");
    view_req["cursor"] = cursor;
    let (rc, _, err) = run_memoria(&c2, &["view-eval"], Some(&view_req));
    record(
        rc != 0 && err.contains("STALE_OR_MISMATCHED_CURSOR"),
        "nc_stale_mismatched_cursor",
        &err,
    );

    // NC-4: Lossy CSV projection rejected as lossless import.
    let (rc, lossy_csv, err) = run_memoria(
        &c2,
        &["exchange-lossy", "csv"],
        Some(&json!({"revision": "main"})),
    );
    assert_eq!(rc, 0, "exchange-lossy failed: {err}");
    let (rc, _, err) = run_memoria(
        &c2,
        &["exchange-import"],
        Some(&json!({
            "base": "main",
            "branch": "bad-lossy",
            "imported_at": "2026-12-23T00:00:00Z",
            "bundle_json": lossy_csv
        })),
    );
    record(
        rc != 0 && err.contains("LOSSY_PROJECTION_NOT_LOSSLESS_IMPORT"),
        "nc_lossy_as_lossless_import",
        &err,
    );

    // NC-5: Tampered wire datagram hex rejected.
    let mut tampered = bundle.clone();
    let orig_hex = tampered["nodes"][0]["wire_hex"].as_str().unwrap().to_owned();
    let mutated_prefix = if orig_hex.starts_with("ff") { "00" } else { "ff" };
    tampered["nodes"][0]["wire_hex"] = json!(format!("{mutated_prefix}{}", &orig_hex[2..]));
    let (rc, _, err) = run_memoria(
        &c2,
        &["exchange-import"],
        Some(&json!({
            "base": "main",
            "branch": "bad-wire",
            "imported_at": "2026-12-23T00:00:00Z",
            "bundle_json": serde_json::to_string(&tampered).unwrap()
        })),
    );
    record(
        rc != 0 && err.contains("MANIFEST_SHA256_MISMATCH"),
        "nc_tampered_wire_datagram",
        &err,
    );

    // NC-6: Wrong attribution + unit mismatch detected by report-only draft grounding.
    let (rc, out, err) = run_memoria(
        &c2,
        &["ground-draft"],
        Some(&json!({
            "revision": "main",
            "candidate_claims": [
                {
                    "text": "In 2026 latency measured 40 s per request on node alpha",
                    "cited_node_id": 1,
                    "attributed_speaker": "wrong-person"
                }
            ]
        })),
    );
    assert_eq!(rc, 0, "ground-draft failed: {err}");
    let g: Value = serde_json::from_str(&out).unwrap();
    let fcodes: BTreeSet<&str> = g["findings"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    record(
        g["advisory_only"] == json!(true)
            && g["rewrote_draft"] == json!(false)
            && fcodes.contains("unit_or_denominator_mismatch")
            && fcodes.contains("wrong_attribution"),
        "nc_wrong_attribution_and_unit_mismatch",
        &out,
    );

    // NC-7: Canonical Git refs in clone2 remained 100% unchanged after every negative control.
    let refs_after = run_git(&c2, &["show-ref"]);
    record(
        refs_before == refs_after,
        "nc_canonical_refs_unchanged_after_rejections",
        "refs unchanged",
    );

    assert_eq!(survivor, 0, "zero negative-control survivors permitted");
    assert_eq!(detected, 9, "all 9 independent oracle & negative-control checks must detect");
}

#[test]
fn issue_222_independent_python_oracle_when_available() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir
        .join("tests")
        .join("qualification222")
        .join("oracle_verify.py");
    assert!(
        script.exists(),
        "missing external oracle script at {}",
        script.display()
    );

    let python3_path = env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|dir| dir.join("python3"))
            .find(|p| p.is_file())
    });
    if python3_path.is_none() && Path::new("/opt/memoria-tools/bin").exists() {
        // The minimal Linux proof image deliberately omits general-purpose interpreters
        // from /opt/memoria-tools/bin; `issue_222_independent_rust_wire_graph_and_negative_controls`
        // still executes the full zero-memoria_core oracle & negative-control suite above.
        return;
    }

    let bin = env!("CARGO_BIN_EXE_memoria");
    let program = python3_path.unwrap_or_else(|| PathBuf::from("python3"));
    let out = Command::new(program)
        .arg(&script)
        .arg(bin)
        .output()
        .expect("python3 must be available outside minimal proof container to run external #222 oracle");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "independent Python oracle failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON from oracle: {e}\nstdout={stdout}"));
    assert_eq!(report["outcomes"]["survivor"], 0);
    assert_eq!(report["outcomes"]["timeout"], 0);
    assert_eq!(report["outcomes"]["indeterminate"], 0);
    assert!(
        report["outcomes"]["detected"].as_u64().unwrap_or(0) >= 9,
        "expected >=9 detected oracle & negative-control cases, got: {report}"
    );
}
