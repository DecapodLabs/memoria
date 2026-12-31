//! Public qualifications must survive cloning without the operator's machine.
use memoria_core::codec::sha256_hex;
use std::{fs, path::Path, process::Command};

fn workstation_reference(line: &str) -> bool {
    // Normalize URL escapes, JSON-escaped slashes, and Windows separators.
    let line = line
        .to_ascii_lowercase()
        .replace("%3a", ":")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace("\\/", "/")
        .replace('\\', "/");
    let local = [
        "/users/",
        "/home/",
        "/tmp/",
        "/var/folders/",
        "/abs/path/",
        "/absolute/path/",
        "://localhost",
        "://127.0.0.1",
        "://[::1]",
        "](~/",
        "](<~/",
        "href=\"~/",
        "src=\"~/",
    ];
    local.iter().any(|needle| line.contains(needle))
        // A literal file scheme in a list of rejected protocols has no target.
        || line.split("file:/").skip(1).any(|tail| {
            tail.trim_start_matches('/').starts_with(|c: char| {
                !c.is_whitespace() && !matches!(c, '`' | '"' | '\'' | '>' | ')')
            })
        })
}

#[test]
fn detects_local_links_and_receipt_paths() {
    for location in [
        "[receipt](FiLe:///volume/result)",
        "<a href='FILE:%2F%2Fhost/summary'>",
        r"file:\/\/\/volume\/result",
        r"C:\Users\example\trial.csv",
        "[source]: /home/operator/qualification",
        "https://localhost:8000/results",
        "[matrix](~/research/summary.json)",
        "file:///tmp/output",
    ] {
        assert!(workstation_reference(location), "{location}");
    }
    assert!(!workstation_reference(
        "Supported protocols exclude `file://`."
    ));
    assert!(!workstation_reference("[results](benchmarks/report.md)"));
}

#[test]
fn public_corpus_uses_portable_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(files.status.success());
    let paths = String::from_utf8(files.stdout).unwrap();
    let mut scanned = 0;
    for file in paths.split_terminator('\0') {
        if file.starts_with("note-data/") {
            continue;
        }
        let ext = file.rsplit('.').next().unwrap().to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "md" | "mdx"
                | "adoc"
                | "rst"
                | "tex"
                | "txt"
                | "html"
                | "htm"
                | "json"
                | "jsonl"
                | "ipynb"
                | "csv"
                | "toml"
                | "yaml"
                | "yml"
        ) {
            continue;
        }
        scanned += 1;
        let source = root.join(file);
        assert!(
            source.is_file() && !source.is_symlink(),
            "expected a regular file at {file}"
        );
        let text = fs::read_to_string(&source).unwrap();
        for (i, line) in text.lines().enumerate() {
            assert!(
                !workstation_reference(line),
                "{file}:{} has a workstation reference",
                i + 1
            );
            if ext == "md" {
                for link in line.split("](").skip(1) {
                    let target = link.split([')', '#', '?', ' ']).next().unwrap();
                    if !target.is_empty() && !target.contains(':') {
                        let path = source.parent().unwrap().join(target);
                        assert!(
                            path.canonicalize().is_ok_and(|p| p.starts_with(root)),
                            "{file}:{} broken link to {target}",
                            i + 1
                        );
                    }
                }
            }
        }
    }
    assert!(scanned > 0);
    let design = sha256_hex(include_bytes!("../qualification138/design.json"));
    assert!(include_str!("../qualification138/README.md").contains(&design));
}

#[test]
fn qualification_links_pin_the_recovered_inventory() {
    let report = include_str!("../../docs/benchmarks/issue-212-omnigent-qualification.md");
    let bundle = concat!(
        "https://github.com/DecapodLabs/research/blob/",
        "58cee336d65b66c55dccf2539a4fc6166d035efb/",
        "studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/"
    );
    for file in [
        "README.md",
        "manifest.json",
        "SHA256SUMS",
        "replay.py",
        "fixtures/make_memoria_fixture.sh",
        "runs/memoria/cross_harness_complete.json",
        "runs/memoria/adversarial_matrix.json",
        "runs/memoria/adversarial_matrix_v2.json",
        "runs/memoria/native_mcp_qualification_182.json",
        "runs/memoria/native_mcp_release_qualification_182.json",
    ] {
        assert!(
            report.contains(&format!("]({bundle}{file})")),
            "missing or unpinned {file}"
        );
    }
    assert!(report.contains("b3d7a2b14ea35da13157cf27db890c6863776e9ee1ab20240ebcdcfcb79f6532"));
    for page in [
        "docs/book/src/workflows/clean-clone-continuity.md",
        "docs/conformance/observed-omnigent-host-qualification-v0.199.md",
    ] {
        assert!(report.contains(&format!(
            "](https://github.com/DecapodLabs/decapod/blob/25359ac60abc098d44448b404342f704c0a1f45f/{page})"
        )));
    }
}
