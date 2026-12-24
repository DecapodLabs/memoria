//! Independent external Python oracle & expanded #222 negative-control qualification test.
//!
//! Invokes `tests/qualification222/oracle_verify.py` against the compiled `memoria` binary,
//! verifying 0 survivors across binary wire decoding, two-clone Git sync, independent graph
//! shortest-path/component/bridge/decoy-hub verification, and expanded #222–#227 negative
//! controls with unchanged canonical refs on rejected writes.
#![forbid(unsafe_code)]

use serde_json::Value;
use std::{path::PathBuf, process::Command};

#[test]
fn issue_222_independent_python_oracle_and_negative_controls() {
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
    let bin = env!("CARGO_BIN_EXE_memoria");

    let out = Command::new("python3")
        .arg(&script)
        .arg(bin)
        .output()
        .expect("python3 must be available to execute independent #222 oracle");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "independent oracle failed:\nstdout={stdout}\nstderr={stderr}"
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
