//! Exercise the actual executable and a disconnected Git clone.
mod common;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::SystemTime,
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
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        if let Err(err) = child.stdin.take().unwrap().write_all(input) {
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        }
    }
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{args:?} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}
fn git(p: &Path, args: &[&str]) -> String {
    String::from_utf8(run(p, "git", args, &[], true))
        .unwrap()
        .trim()
        .into()
}
fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    serde_json::from_slice(&run(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        args,
        &serde_json::to_vec(&common::upgrade_write_fixture(args, input)).unwrap(),
        ok,
    ))
    .unwrap()
}

fn new_repo() -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("memoria-journey-{}-{nonce}", std::process::id()));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(p.join(".decapod/managed/specs")).unwrap();
    fs::write(p.join(".decapod/managed/specs/INTENT.md"), "fixture").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "initial"]);
    fixture
}

#[test]
fn capture_classify_commit_clone_lookup_recover() {
    let fixture = new_repo();
    let p = fixture.0.clone();
    let base = git(&p, &["rev-parse", "HEAD"]);
    let mut request = json!({"version":2,"branch":"atlas","sources":{"81":"On 2026-12-19, the Atlas team decided to move the weekly reviews from Tuesday to Thursday at 09:30 Pacific, starting 2027-01-07. The change applies only to the engineering group and does not affect the Tuesday safety review for field staff. The earlier engineering schedule was Tuesday at 09:30 Pacific."},"times":{"56":"2026-12-19","57":"2027-01-07"},"labels":{"42":"Atlas","53":"Scheduling","77":"Former schedule"},"nodes":[{"id":4102,"payload":"On 2026-12-19, the Atlas team decided to move the weekly reviews from Tuesday to Thursday at 09:30 Pacific, starting 2027-01-07. The change applies only to the engineering group and does not affect the Tuesday safety review for field staff.","metadata":{"importance":3,"priority":0,"relation_weight":2,"relation_depth":1,"source_value":3,"confidence":2,"durability":3,"sensitivity":1,"node_kind":8,"source_kind":2,"knowledge_kind":6,"temporal_kind":3,"derivation_kind":1,"maintenance_state":0},"source":81,"time":57,"context":{"provenance":"Synthetic meeting minutes, 2026-12-19. Classified by capture agent.","labels":[42,53],"edges":[{"kind":"supersedes","target":4101}]}},{"id":4101,"payload":"The earlier engineering schedule was Tuesday at 09:30 Pacific.","source":81,"time":56,"metadata":{"node_kind":1,"maintenance_state":3},"context":{"provenance":"Earlier schedule in synthetic meeting minutes.","labels":[77],"edges":[]}}]});
    request["base"] = json!(base);
    for (path, bad) in [
        ("/version", json!(1)),
        ("/base", json!("stale")),
        ("/nodes/0/source", json!(99)),
        ("/nodes/0/time", json!(99)),
        ("/nodes/0/context/edges/0/target", json!(999)),
        ("/nodes/0/context/labels/0", json!(0)),
        ("/nodes/0/metadata/priority", json!(3)),
        ("/nodes/0/id", json!(4101)),
        ("/nodes/0/payload", json!("x".repeat(241))),
        ("/branch", json!("../main")),
    ] {
        let mut copy = request.clone();
        *copy.pointer_mut(path).unwrap() = bad;
        assert!(cli(&p, &["capture"], &copy, false)["error"].is_string());
    }
    assert_eq!(git(&p, &["branch", "--format=%(refname:short)"]), "main");
    let result = cli(&p, &["capture"], &request, true);
    assert_eq!(result["status"], "pending");
    assert_eq!(git(&p, &["rev-parse", "HEAD"]), base);
    assert_eq!(git(&p, &["status", "--porcelain"]), "");
    assert_eq!(cli(&p, &["capture"], &request, true), result);
    let mut collision = request.clone();
    collision["nodes"][0]["payload"] = json!("different capture");
    cli(&p, &["capture"], &collision, false);
    assert_eq!(
        git(&p, &["rev-parse", "refs/heads/memoria/atlas"]),
        result["commit"]
    );
    git(
        &p,
        &[
            "clone",
            "--quiet",
            "--no-local",
            "--single-branch",
            "-b",
            "memoria/atlas",
            ".",
            "clone",
        ],
    );
    let q = p.join("clone");
    git(&q, &["remote", "remove", "origin"]);
    assert_eq!(git(&q, &["rev-parse", "HEAD"]), result["commit"]);
    assert_eq!(
        git(&q, &["diff", "--name-only", "HEAD^", "HEAD"]),
        "note-data/4101\nnote-data/4102\nnote-data/graph"
    );
    assert_eq!(git(&q, &["cat-file", "-s", "HEAD:note-data/4102"]), "256");
    let direct = cli(&q, &["lookup", "HEAD", "ATLAS", "0"], &Value::Null, true);
    assert_eq!(direct["nodes"].as_array().unwrap().len(), 1);
    let recovered = cli(&q, &["lookup", "HEAD", "Atlas", "1"], &Value::Null, true);
    assert_eq!(recovered["label_id"], 42);
    let mut query = json!({"revision":"HEAD","label":"Atlas","hops":1,"time":57,
        "filter":{"all":[{"equal":["node_kind",8]},{"between":["priority",0,1]},
            {"any":[{"unknown":"confidence"},{"equal":["confidence",2]}]}]}});
    assert_eq!(cli(&q, &["query"], &query, true), direct);
    query["time"] = json!(56);
    assert_eq!(cli(&q, &["query"], &query, true)["nodes"], json!([]));
    query["filter"] = json!({"between":["node_kind",0,8]});
    cli(&q, &["query"], &query, false);
    let n = &recovered["nodes"][1];
    assert_eq!(n["bytes"], 256);
    assert_eq!(n["presence"], 16383);
    assert_eq!(n["descriptor"], 522742627);
    assert_eq!(n["payload"], request["nodes"][0]["payload"]);
    assert_eq!(n["metadata"], request["nodes"][0]["metadata"]);
    assert_eq!(n["labels"], json!({"42":"Atlas","53":"Scheduling"}));
    assert_eq!(n["edges"], request["nodes"][0]["context"]["edges"]);
    assert_eq!(n["source"], request["sources"]["81"]);
    assert_eq!(n["time"], "2027-01-07");
    assert_eq!(recovered["nodes"][0]["id"], 4101);
    assert_eq!(recovered["nodes"][0]["direct"], false);
    assert_eq!(git(&q, &["status", "--porcelain"]), "");
    request["base"] = result["commit"].clone();
    request["branch"] = json!("corrected");
    request["nodes"].as_array_mut().unwrap().pop();
    request["nodes"][0]["replaces"] = json!(true);
    request["nodes"][0]["payload"] = json!("Correction pending confirmation of the new date.");
    request["sources"]["81"] = json!("attempted overwrite");
    cli(&q, &["capture"], &request, false);
    request["sources"] = json!({});
    let updated = cli(&q, &["capture"], &request, true);
    let corrected = updated["commit"].as_str().unwrap();
    let report = cli(&q, &["verify", "HEAD", corrected], &Value::Null, true);
    assert_eq!(report["nodes"], 2);
    assert_eq!(report["commit"], corrected);
    cli(&q, &["verify", "HEAD^", corrected], &Value::Null, false);
    let next = cli(
        &q,
        &["lookup", updated["commit"].as_str().unwrap(), "Atlas", "0"],
        &Value::Null,
        true,
    );
    assert_eq!(next["nodes"][0]["id"], 4102);
    assert_eq!(next["nodes"][0]["payload"], request["nodes"][0]["payload"]);
    assert_eq!(
        cli(&q, &["lookup", "HEAD", "Atlas", "1"], &Value::Null, true),
        recovered
    );

    // Construct invalid candidates without moving the accepted branch.
    let graph = fs::read(q.join("note-data/graph")).unwrap();
    for (pointer, replacement, expected) in [
        ("/sources/81", json!("edited"), "existing evidence"),
        ("/times/57", json!("edited"), "temporal context"),
        ("/postings/42", json!([]), "inconsistent graph"),
        ("/nodes/4102/edges/0/target", json!(999), "invalid edge"),
    ] {
        let mut bad: Value = serde_json::from_slice(&graph).unwrap();
        *bad.pointer_mut(pointer).unwrap() = replacement;
        fs::write(q.join("note-data/graph"), serde_json::to_vec(&bad).unwrap()).unwrap();
        git(&q, &["add", "note-data/graph"]);
        let tree = git(&q, &["write-tree"]);
        let id = git(&q, &["commit-tree", &tree, "-p", "HEAD", "-m", "bad graph"]);
        let error = cli(&q, &["verify", "HEAD", &id], &Value::Null, false);
        assert!(
            error["error"].as_str().unwrap().contains(expected),
            "{error}"
        );
    }
    git(&q, &["read-tree", corrected]);
    fs::write(q.join(".decapod/managed/specs/INTENT.md"), "changed").unwrap();
    git(&q, &["add", ".decapod/managed/specs/INTENT.md"]);
    let tree = git(&q, &["write-tree"]);
    let mixed = git(&q, &["commit-tree", &tree, "-p", "HEAD", "-m", "mixed"]);
    let error = cli(&q, &["verify", "HEAD", &mixed], &Value::Null, false);
    assert_eq!(error["error"], "invalid data diff");
}

fn commit_data(p: &Path, mut request: Value) -> String {
    request["base"] = json!(git(p, &["rev-parse", "HEAD"]));
    request["version"] = json!(2);
    let result = cli(p, &["capture"], &request, true);
    let id = result["commit"].as_str().unwrap();
    cli(p, &["verify", "HEAD", id], &Value::Null, true);
    git(p, &["switch", "--detach", id]);
    id.to_owned()
}
fn ids(result: &Value) -> Vec<u64> {
    result["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_u64().unwrap())
        .collect()
}
#[test]
fn attention_history_aliases_and_offline_recovery() {
    let fixture = new_repo();
    let p = &fixture.0;
    let first = commit_data(
        p,
        json!({
        "branch":"first","labels":{"1":"Atlas","2":"Other"},
        "sources":{"1":"Original decision, dated 2003."},
        "attention":{"1":"dormant","2":{"deferred":400},"3":"dormant"},
        "nodes":[
         {"id":1,"payload":"Original decision","source":1,"metadata":{"priority":0},"context":{"labels":[1],"provenance":"archive"}},
         {"id":2,"payload":"Review the decision","metadata":{},"context":{"labels":[1],"provenance":"owner"}},
         {"id":3,"payload":"Obsolete proposal","metadata":{"maintenance_state":2},"context":{"labels":[1],"provenance":"archive"}},
         {"id":4,"payload":"New unrelated item","metadata":{},"context":{"labels":[2],"provenance":"today"}}
        ]}),
    );
    let at =
        |rev: &str, label: &str, t: &str| cli(p, &["resurface", rev, label, t], &Value::Null, true);
    assert_eq!(ids(&at("HEAD", "Other", "400")), Vec::<u64>::new());
    let early = at("HEAD", "Atlas", "399");
    assert_eq!(ids(&early), vec![1]);
    assert_eq!(early["nodes"][0]["resurface_reason"], "dormant_label_match");
    assert_eq!(
        early["nodes"][0]["source"],
        "Original decision, dated 2003."
    );
    let due = at("HEAD", "Atlas", "400");
    assert_eq!(ids(&due), vec![1, 2]);
    assert_eq!(due["nodes"][1]["resurface_reason"], "due_label_match");
    let bad = json!({"version":2,"branch":"invalid","base":first,"attention":{"999":"active"}});
    cli(p, &["capture"], &bad, false);
    let mut collision = bad.clone();
    collision["attention"] = json!({});
    collision["rename_labels"] = json!({"1":"other"});
    cli(p, &["capture"], &collision, false);
    let changed = commit_data(
        p,
        json!({"branch":"later","attention":{"1":"dismissed","2":"resolved"},"rename_labels":{"1":"Atlas Project"}}),
    );
    assert!(ids(&at(&changed, "Atlas Project", "500")).is_empty());
    assert_eq!(at(&first, "Atlas", "400"), due);
    let lookup = |rev: &str, label: &str| cli(p, &["lookup", rev, label, "0"], &Value::Null, true);
    let original = lookup(&changed, "Atlas");
    assert_eq!(original, lookup(&changed, "Atlas Project"));
    assert_eq!(original["nodes"][0]["attention"], "dismissed");
    assert_eq!(original["nodes"][0]["labels"]["1"], "Atlas Project");
    let final_id = commit_data(p, json!({"branch":"reopen","attention":{"1":"active"}}));
    assert_eq!(lookup("HEAD", "Atlas")["nodes"][0]["attention"], "active");
    assert_eq!(
        git(p, &["diff", "--name-only", &first, &final_id]),
        "note-data/graph"
    );
    let snap = cli(p, &["snapshot", "HEAD", "task-end"], &Value::Null, true);
    assert_eq!(snap["commit"], final_id);
    assert_eq!(snap["runtime_backup"], false);
    cli(p, &["snapshot", &first, "task-end"], &Value::Null, false);
    cli(p, &["snapshot", "HEAD", "../bad"], &Value::Null, false);
    git(p, &["clone", "--no-local", "--quiet", ".", "offline"]);
    let q = p.join("offline");
    git(&q, &["remote", "remove", "origin"]);
    let rev = snap["tag"].as_str().unwrap();
    let digest = snap["tree"].as_str().unwrap();
    let proof = cli(&q, &["recover", rev, digest], &Value::Null, true);
    assert_eq!(proof["nodes"], 4);
    assert_eq!(proof["commit"], final_id);
    assert_eq!(
        cli(&q, &["lookup", rev, "Atlas", "0"], &Value::Null, true),
        lookup("HEAD", "Atlas Project")
    );
    cli(&q, &["recover", &first, digest], &Value::Null, false);
    cli(&q, &["recover", "missing", digest], &Value::Null, false);
    assert_eq!(git(&q, &["status", "--porcelain"]), "");
}

#[test]
fn frozen_retrieval_corpus() {
    let fixture = new_repo();
    let p = &fixture.0;
    let mut nodes = Vec::new();
    for id in 1..=20 {
        let mut metadata = json!({"node_kind":id%4});
        if id % 2 == 0 {
            metadata["priority"] = json!(id % 3);
        }
        let edges = if id < 20 {
            json!([{"kind":"next","target":id+1}])
        } else {
            json!([])
        };
        nodes.push(json!({"id":id,"payload":format!("Synthetic record {id}"),"metadata":metadata,
        "context":{"labels":[if id==1 {1}else if id<=10 {2}else{3}],"edges":edges,"provenance":"fixture"}}));
    }
    let first = commit_data(
        p,
        json!({"branch":"corpus","labels":{"1":"Start","2":"Middle","3":"End"},"nodes":nodes}),
    );
    let second = commit_data(
        p,
        json!({"branch":"reassign","nodes":[{"id":1,"payload":"Corrected record","metadata":{},"context":{"labels":[3],"provenance":"revision"},"replaces":true}]}),
    );
    for (rev, label, hops, filter, want) in [
        (&first, "Start", 0, json!({"all":[]}), vec![1]),
        (&first, "Start", 1, json!({"all":[]}), vec![1, 2]),
        (&first, "Start", 3, json!({"all":[]}), vec![1, 2, 3, 4]),
        (
            &first,
            "Middle",
            0,
            json!({"unknown":"priority"}),
            vec![3, 5, 7, 9],
        ),
        (
            &first,
            "Middle",
            0,
            json!({"equal":["priority",0]}),
            vec![6],
        ),
        (
            &first,
            "End",
            0,
            json!({"between":["priority",0,1]}),
            vec![12, 16, 18],
        ),
        (
            &first,
            "End",
            0,
            json!({"equal":["node_kind",1]}),
            vec![13, 17],
        ),
        (
            &first,
            "Middle",
            0,
            json!({"all":[{"equal":["priority",0]},{"unknown":"priority"}]}),
            vec![],
        ),
        (&second, "Start", 0, json!({"all":[]}), vec![]),
        (&second, "End", 0, json!({"unknown":"node_kind"}), vec![1]),
    ] {
        let query = json!({"revision":rev,"label":label,"hops":hops,"filter":filter});
        let result = cli(p, &["query"], &query, true);
        assert_eq!(ids(&result), want, "{query}");
        assert!(result["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["source"].is_null()));
    }
    cli(p, &["lookup", "HEAD", "absent", "0"], &Value::Null, false);
}

#[test]
fn discovery_status_and_paging_pin_history() {
    let fixture = new_repo();
    let p = &fixture.0;
    let schema = cli(p, &["discover"], &Value::Null, true);
    assert_eq!(schema["version"], 2);
    let empty = cli(p, &["status", "HEAD"], &Value::Null, true);
    assert_eq!(empty["empty"], true);
    let node = |id| {
        json!({"id":id,"payload":"private content","metadata":{},
        "context":{"labels":[1],"provenance":"synthetic"}})
    };
    let first = commit_data(
        p,
        json!({"branch":"start","labels":{"1":"Atlas"},
        "nodes":[node(30),node(10),node(20)]}),
    );
    let status = cli(p, &["status", "HEAD"], &Value::Null, true);
    assert_eq!(status["nodes"], 3);
    assert_eq!(status["commit"], first);
    assert!(!status.to_string().contains("private content"));
    let mut query = schema["query_example"].clone();
    query["limit"] = json!(2);
    let page = cli(p, &["query"], &query, true);
    assert_eq!(ids(&page), [10, 20]);
    assert_eq!(page["next_after"], 20);
    commit_data(p, json!({"branch":"newer","nodes":[node(25)]}));
    query["after"] = page["next_after"].clone();
    cli(p, &["query"], &query, false);
    query["revision"] = page["commit"].clone();
    let last = cli(p, &["query"], &query, true);
    assert_eq!(ids(&last), [30]);
    assert_eq!(last["next_after"], Value::Null);
    assert_eq!(last["commit"], first);
    for (key, value) in [
        ("version", json!(3)),
        ("limit", json!(0)),
        ("limit", json!(257)),
        ("limit", Value::Null),
        ("after", json!(25)),
        ("version", Value::Null),
    ] {
        let mut invalid = query.clone();
        invalid[key] = value;
        assert!(cli(p, &["query"], &invalid, false)["error"].is_string());
    }
    cli(p, &["status", "invalid-ref"], &Value::Null, false);
}

#[test]
fn offline_link_and_revision_bound_backlinks() {
    let fixture = new_repo();
    let p = &fixture.0;
    let link = "https://example.invalid/$(touch unwanted)";
    let mut body = json!({"base":git(p,&["rev-parse","HEAD"]),"branch":"links","version":2,
        "sources":{"1":link}, "labels":{"1":"Origin"},"nodes":[
        {"id":1,"payload":link,"metadata":{},"source":1,
          "context":{"labels":[1],"provenance":"link only","edges":[{"kind":"cites","target":2}]}},
        {"id":2,"payload":"second","metadata":{},"context":{"provenance":"archive","edges":[{"kind":"cites","target":3}]}},
        {"id":3,"payload":"third","metadata":{},"context":{"provenance":"archive","edges":[{"kind":"related","target":1}]}}
    ]});
    let mut invalid = body.clone();
    invalid["nodes"][0]["context"]["edges"] =
        json!([{"kind":"cites","target":2},{"kind":"cites","target":2}]);
    cli(p, &["capture"], &invalid, false);
    let rev = commit_data(p, body.take());
    let mut q = json!({"revision":rev,"hops":1,"filter":{"all":[]},"label":"Origin"});
    let forward = cli(p, &["query"], &q, true);
    assert_eq!(ids(&forward), [1, 2]);
    assert_eq!(forward["nodes"][0]["source"], link);
    assert_eq!(forward["nodes"][0]["payload"], link);
    assert!(!p.join("unwanted").exists());
    q["backlinks"] = json!(true);
    let reverse = cli(p, &["query"], &q, true);
    assert_eq!(ids(&reverse), [1, 3]);
    assert_eq!(
        reverse["nodes"][1]["edges"][0],
        json!({"kind":"related","target":1})
    );
    q["hops"] = json!(3);
    assert_eq!(ids(&cli(p, &["query"], &q, true)), [1, 2, 3]);
    commit_data(
        p,
        json!({"branch":"correction","nodes":[{"id":3,"replaces":true,"payload":"third","metadata":{},"context":{"provenance":"corrected"}}]}),
    );
    assert_eq!(ids(&cli(p, &["query"], &q, true)), [1, 2, 3]);
    q["revision"] = json!("HEAD");
    assert_eq!(ids(&cli(p, &["query"], &q, true)), [1]);
}

#[test]
fn numeric_labels_are_distinct_from_names_and_payload_terms() {
    let fixture = new_repo();
    let p = &fixture.0;
    let first = commit_data(
        p,
        json!({
        "branch":"terms", "labels":{"42":"Rust","7":"42"}, "sources":{"1":"Archive, February"},
        "nodes":[
            {"id":1,"payload":"Rust, café notes","metadata":{},"source":1,
             "context":{"labels":[42],"provenance":"author","edges":[{"kind":"see","target":3}]}},
            {"id":2,"payload":"Compiler internals","metadata":{},"context":{"labels":[42],"provenance":"agent"}},
            {"id":3,"payload":"42 rusty bolts","metadata":{},"context":{"labels":[7],"provenance":"inventory"}}
        ]}),
    );
    let second = commit_data(
        p,
        json!({"branch":"renamed","rename_labels":{"42":"Systems"},
        "nodes":[{"id":1,"replaces":true,"payload":"New notes","metadata":{},"source":1,
                  "context":{"labels":[42],"provenance":"correction"}}]}),
    );
    let mut q = json!({"revision":second, "hops":0, "label":42, "filter":{"all":[]}});
    let lookup = |q: &Value| cli(p, &["query"], q, true);
    let by_id = lookup(&q);
    assert_eq!(ids(&by_id), [1, 2]);
    for name in ["rust", "SYSTEMS"] {
        q["label"] = json!(name);
        assert_eq!(lookup(&q), by_id);
    }
    q["label"] = json!("42");
    assert_eq!(ids(&lookup(&q)), [3]);
    q["label"] = json!(99);
    cli(p, &["query"], &q, false);
    q["text"] = json!("CAFÉ rust");
    cli(p, &["query"], &q, false);
    q.as_object_mut().unwrap().remove("label");
    assert!(ids(&lookup(&q)).is_empty());
    q["revision"] = json!(first);
    q["hops"] = json!(1);
    let hits = lookup(&q);
    assert_eq!(ids(&hits), [1, 3]);
    assert!(hits["label_id"].is_null());
    assert_eq!(hits["nodes"][0]["source"], "Archive, February");
    assert_eq!(hits["nodes"][1]["direct"], false);
    assert!(hits["nodes"][1]["source"].is_null());
    q["hops"] = json!(0);
    q["text"] = json!("rust");
    assert_eq!(ids(&lookup(&q)), [1]);
    q["text"] = json!("!!");
    cli(p, &["query"], &q, false);
}
