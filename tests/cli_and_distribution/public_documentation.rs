//! Public qualifications must survive cloning without the operator's machine.
use memoria_core::codec::sha256_hex;
use std::{fs, io, path::Path, process::Command};

const JOURNAL: &str = ".decapod/governance.json";

fn read_document(root: &Path, file: &str) -> io::Result<String> {
    let source = root.join(file);
    match fs::symlink_metadata(&source) {
        Ok(meta) if meta.is_file() => fs::read_to_string(source),
        Ok(_) => Err(io::Error::other("expected a regular file")),
        // Decapod preserves the Git index but omits bookkeeping from its proof checkout.
        Err(err) if err.kind() == io::ErrorKind::NotFound && file == JOURNAL => {
            let blob = Command::new("git")
                .args(["cat-file", "blob", &format!(":{file}")])
                .current_dir(root)
                .output()?;
            if !blob.status.success() {
                return Err(err);
            }
            String::from_utf8(blob.stdout).map_err(io::Error::other)
        }
        Err(err) => Err(err),
    }
}

#[test]
fn only_the_omitted_journal_can_be_read_from_the_index() {
    let root = std::env::temp_dir().join(format!("memoria-docs-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    git(&["init", "-q"]);
    let sentinel = r#"{"report":"file:///tmp/result"}"#;
    fs::write(root.join("fixture"), sentinel).unwrap();
    let hash = git(&["hash-object", "-w", "fixture"]);
    for file in [JOURNAL, "report.md"] {
        git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            "100644",
            hash.trim(),
            file,
        ]);
    }
    let journal = read_document(&root, JOURNAL).unwrap();
    assert_eq!(journal, sentinel);
    assert!(workstation_reference(&journal));
    assert_eq!(
        read_document(&root, "report.md").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    fs::remove_dir_all(root).unwrap();
}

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
        .args(["ls-files", "--stage", "-z"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(files.status.success());
    let paths = String::from_utf8(files.stdout).unwrap();
    let mut scanned = 0;
    for entry in paths.split_terminator('\0') {
        let (index, file) = entry.split_once('\t').unwrap();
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
            index.starts_with("100644 ") || index.starts_with("100755 "),
            "{file}"
        );
        let text = read_document(root, file).unwrap_or_else(|err| panic!("{file}: {err}"));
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
