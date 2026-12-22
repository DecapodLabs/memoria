//! The Linux proof image deliberately omits general-purpose system directories
//! from PATH. A declared tool is useful only if a child can also resolve it.
#![cfg(target_os = "linux")]

use std::{env, os::unix::fs::PermissionsExt, path::Path};

#[test]
fn proof_container_resolves_reviewed_helpers() {
    let tools = Path::new("/opt/memoria-tools/bin");
    if !tools.exists() {
        // Ordinary development and GitHub-hosted Rust jobs use their own tools.
        return;
    }
    let path = env::var_os("PATH").expect("proof command search path");
    for name in [
        "cc", "ld", "sh", "git", "ssh-keygen", "head", "chmod", "decapod",
    ] {
        let resolved = env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file() && p.metadata().unwrap().permissions().mode() & 0o111 != 0)
            .unwrap_or_else(|| panic!("{name} missing from the proof command search path"));
        assert_eq!(resolved, tools.join(name), "unexpected provider for {name}");
    }
}
