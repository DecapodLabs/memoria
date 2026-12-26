"""Release from an existing stable tag on main. Run with Python 3.11+."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request

TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin",
           "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")
VERSION = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
TAG = "v" + VERSION
ALLOWED_SIGNERS_REL_PATH = "packaging/release-allowed-signers"
DEFAULT_POLICY_REF = "origin/main"
MAX_LINUX_GLIBC = "2.36"
POLL_ATTEMPTS = 36
POLL_INTERVAL_SECONDS = 5

GOOD_SSH_SIG_RE = re.compile(
    r'Good "git" signature for (?P<signer>\S+) with (?P<key_type>\S+) key (?P<fingerprint>\S+)'
)
CRATES_HTTP_403_RE = re.compile(
    r"(?:status\s+403\b|http\s+403\b|\b403\s+forbidden\b|api\s+errors\s*\(status\s+403\b)",
    re.IGNORECASE,
)
GLIBC_SYMBOL_RE = re.compile(r"\bGLIBC_([0-9]+(?:\.[0-9]+)*)\b")


class CratesAuthorizationError(PermissionError):
    """Raised promptly when crates.io returns a definitive HTTP 403 rejection."""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def redact_secret(text, secret):
    if not text or not secret:
        return text or ""
    return text.replace(secret, "[REDACTED]")


def check_core_pin(manifest):
    version = manifest["workspace"]["package"]["version"]
    require(manifest["dependencies"]["memoria-core"] == {
        "path": "crates/memoria-core", "version": "=" + version,
    }, "CLI must pin the exact workspace core")


def _update_workspace_and_core_pin(raw_toml, target_version):
    require(
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", target_version),
        f"Expected stable semantic version X.Y.Z (got {target_version!r})",
    )
    lines = raw_toml.splitlines(keepends=True)
    section = None
    ws_version_updated = 0
    core_pin_updated = 0
    out = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[["):
            section = stripped.split("#", 1)[0].strip()
            out.append(line)
            continue
        if section == "[workspace.package]" and re.match(r'^version\s*=\s*"[^"]*"', stripped):
            newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            out.append(f'version = "{target_version}"{newline}')
            ws_version_updated += 1
            continue
        if section == "[dependencies]" and re.match(r'^memoria-core\s*=\s*\{', stripped):
            newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            out.append(
                f'memoria-core = {{ path = "crates/memoria-core", version = "={target_version}" }}{newline}'
            )
            core_pin_updated += 1
            continue
        out.append(line)

    require(ws_version_updated == 1, f"Expected 1 [workspace.package] version line, found {ws_version_updated}")
    require(core_pin_updated == 1, f"Expected 1 [dependencies] memoria-core pin line, found {core_pin_updated}")
    updated = "".join(out)
    parsed = tomllib.loads(updated)
    require(parsed["workspace"]["package"]["version"] == target_version, "Workspace version update mismatch")
    check_core_pin(parsed)
    return updated


def prepare(version=None, *, repo_root=None, refresh_lockfile=True, emit_json=False):
    root = Path(repo_root) if repo_root is not None else Path(".")
    cargo_toml = root / "Cargo.toml"
    require(cargo_toml.is_file(), f"Cargo.toml not found at {cargo_toml}")
    raw_toml = cargo_toml.read_text(encoding="utf-8")
    manifest = tomllib.loads(raw_toml)
    target_version = version if version is not None else manifest["workspace"]["package"]["version"]
    updated_toml = _update_workspace_and_core_pin(raw_toml, target_version)

    changed_files = []
    if updated_toml != raw_toml:
        cargo_toml.write_text(updated_toml, encoding="utf-8")
        changed_files.append("Cargo.toml")

    cargo_lock = root / "Cargo.lock"
    if refresh_lockfile:
        lock_before = cargo_lock.read_bytes() if cargo_lock.is_file() else None
        subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--manifest-path",
                str(cargo_toml),
            ],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
        lock_after = cargo_lock.read_bytes() if cargo_lock.is_file() else None
        if lock_after != lock_before:
            changed_files.append("Cargo.lock")

    report = {
        "schema_version": "memoria.release-prepare.v1",
        "version": target_version,
        "tag": "v" + target_version,
        "core_pin": "=" + target_version,
        "changed": bool(changed_files),
        "changed_files": changed_files,
    }
    if emit_json:
        print(json.dumps(report, sort_keys=True))
    return report


def _parse_allowed_signers_entries(content):
    entries = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.append(line)
    return entries


def _resolve_trusted_allowed_signers(policy_ref=DEFAULT_POLICY_REF, allowed_signers_file=None):
    explicit_file = allowed_signers_file or os.environ.get("MEMORIA_RELEASE_ALLOWED_SIGNERS_FILE", "").strip()
    if explicit_file:
        path = Path(explicit_file)
        require(path.is_file(), f"Trusted allowed-signers file not found: {path}")
        content = path.read_text(encoding="utf-8")
        require(_parse_allowed_signers_entries(content),
                f"Trusted allowed-signers file contains no signer entries: {path}")
        return content, f"file:{path}"

    env_signers = os.environ.get("MEMORIA_RELEASE_ALLOWED_SIGNERS", "").strip()
    if env_signers:
        require(_parse_allowed_signers_entries(env_signers),
                "MEMORIA_RELEASE_ALLOWED_SIGNERS contains no signer entries")
        return env_signers + "\n", "env:MEMORIA_RELEASE_ALLOWED_SIGNERS"

    spec = f"{policy_ref}:{ALLOWED_SIGNERS_REL_PATH}"
    try:
        content = output("git", "show", spec)
    except subprocess.CalledProcessError as err:
        raise RuntimeError(f"Trusted release authority policy unavailable at {spec}") from err
    require(_parse_allowed_signers_entries(content),
            f"Trusted release authority policy at {spec} contains no signer entries")
    return content + "\n", spec


def _parse_annotated_tag_header(raw_tag):
    headers = {}
    for line in raw_tag.splitlines():
        if not line.strip():
            break
        if " " in line:
            key, value = line.split(" ", 1)
            headers.setdefault(key, value.strip())
    return headers


def verify_signed_tag(tag, *, policy_ref=DEFAULT_POLICY_REF, allowed_signers_file=None,
                      expected_target=None, ssh_program=None):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected stable release tag")
    tag_ref = f"refs/tags/{tag}"
    try:
        obj_type = output("git", "cat-file", "-t", tag_ref)
    except subprocess.CalledProcessError as err:
        raise ValueError(f"Release tag {tag} does not exist locally") from err
    require(obj_type == "tag",
            f"Release tag {tag} must be a signed annotated tag (got {obj_type}, lightweight tags are rejected)")

    tag_object = output("git", "rev-parse", "--verify", tag_ref)
    target_commit = output("git", "rev-parse", "--verify", f"{tag_ref}^{{commit}}")
    raw_tag = output("git", "cat-file", "-p", tag_ref)
    headers = _parse_annotated_tag_header(raw_tag)
    require(headers.get("object") == target_commit,
            f"Tag {tag} header object mismatch ({headers.get('object')} != {target_commit})")
    require(headers.get("type") == "commit",
            f"Tag {tag} must target a commit object (got {headers.get('type')})")
    require(headers.get("tag") == tag,
            f"Tag substitution detected: ref {tag} carries embedded tag {headers.get('tag')!r}")
    if expected_target:
        require(target_commit == expected_target,
                f"Tag {tag} target mismatch: verified target {target_commit} != expected {expected_target}")

    signers_content, policy_source = _resolve_trusted_allowed_signers(
        policy_ref=policy_ref,
        allowed_signers_file=allowed_signers_file,
    )

    program = ssh_program or os.environ.get("MEMORIA_SSH_KEYGEN", "").strip() or shutil.which("ssh-keygen")
    if not program or not Path(program).is_file() or not os.access(program, os.X_OK):
        raise RuntimeError(
            f"Tag signature verification unavailable for {tag}: ssh-keygen executable not found"
        )

    with tempfile.TemporaryDirectory() as tmp:
        signers_path = Path(tmp) / "allowed_signers"
        signers_path.write_text(signers_content, encoding="utf-8")
        os.chmod(signers_path, 0o600)
        try:
            result = subprocess.run(
                [
                    "git",
                    "-c", "gpg.format=ssh",
                    "-c", f"gpg.ssh.program={program}",
                    "-c", f"gpg.ssh.allowedSignersFile={signers_path}",
                    "verify-tag",
                    tag_ref,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as err:
            raise RuntimeError(f"Tag signature verification unavailable for {tag}: {err}") from err

    combined = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    lower = combined.lower()
    match = GOOD_SSH_SIG_RE.search(combined)
    if result.returncode != 0 or not match:
        if any(marker in lower for marker in (
            "cannot run", "no such file", "unable to", "not found", "permission denied",
            "allowed signers file", "unsupported",
        )):
            raise RuntimeError(f"Tag signature verification unavailable for {tag}: {combined}")
        if "no signature found" in lower:
            raise ValueError(f"Tag {tag} ({tag_object}) has no SSH signature")
        if "no principal matched" in lower or 'good "git" signature with ' in lower:
            raise ValueError(
                f"Tag {tag} ({tag_object}) signed by unapproved signer under trusted policy {policy_source}"
            )
        raise ValueError(
            f"Invalid SSH signature on tag {tag} ({tag_object}) under trusted policy {policy_source}: "
            f"{combined or f'exit {result.returncode}'}"
        )

    return {
        "schema_version": "memoria.release-plan.v1",
        "tag": tag,
        "version": tag.removeprefix("v"),
        "tag_object": tag_object,
        "target_commit": target_commit,
        "signer": match.group("signer"),
        "key_type": match.group("key_type"),
        "key_fingerprint": match.group("fingerprint"),
        "policy_source": policy_source,
        "signature_status": "verified",
    }


def verify_github_app_tag(tag, *, expected_target=None):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected stable release tag")
    tag_ref = f"refs/tags/{tag}"
    try:
        obj_type = output("git", "cat-file", "-t", tag_ref)
    except subprocess.CalledProcessError as err:
        raise ValueError(f"Release tag {tag} does not exist locally") from err
    require(obj_type in ("commit", "tag"),
            f"Release tag {tag} must reference a commit or tag object (got {obj_type})")

    tag_object = output("git", "rev-parse", "--verify", tag_ref)
    target_commit = output("git", "rev-parse", "--verify", f"{tag_ref}^{{commit}}")
    if obj_type == "tag":
        raw_tag = output("git", "cat-file", "-p", tag_ref)
        headers = _parse_annotated_tag_header(raw_tag)
        require(headers.get("object") == target_commit,
                f"Tag {tag} header object mismatch ({headers.get('object')} != {target_commit})")
        require(headers.get("type") == "commit",
                f"Tag {tag} must target a commit object (got {headers.get('type')})")
        require(headers.get("tag") == tag,
                f"Tag substitution detected: ref {tag} carries embedded tag {headers.get('tag')!r}")
    if expected_target:
        require(target_commit == expected_target,
                f"Tag {tag} target mismatch: verified target {target_commit} != expected {expected_target}")

    return {
        "schema_version": "memoria.release-plan.v1",
        "tag": tag,
        "version": tag.removeprefix("v"),
        "tag_object": tag_object,
        "target_commit": target_commit,
        "signer": "github-app-release",
        "key_type": "github-app",
        "key_fingerprint": "github-app-release",
        "policy_source": "workflow:release-cut",
        "signature_status": "github_app_release",
    }


def gate(tag, *, policy_ref=DEFAULT_POLICY_REF, allowed_signers_file=None,
         expected_target=None, evidence_path=None, emit_json=False, ssh_program=None,
         allow_github_app_release=False):
    if allow_github_app_release:
        evidence = verify_github_app_tag(
            tag,
            expected_target=expected_target,
        )
    else:
        evidence = verify_signed_tag(
            tag,
            policy_ref=policy_ref,
            allowed_signers_file=allowed_signers_file,
            expected_target=expected_target,
            ssh_program=ssh_program,
        )
    sha = evidence["target_commit"]
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, policy_ref], check=True)
    # GitHub also offers automatic source archives of the complete tag.
    private = output("git", "ls-tree", "-r", "--name-only", sha, "--",
                     "note-data", ".decapod/memoria", "memoria.json", ".env")
    require(not private, "Release tree contains private store or environment data")
    manifest = tomllib.loads(output("git", "show", sha + ":Cargo.toml"))
    require(tag == "v" + manifest["workspace"]["package"]["version"], "Tag/version mismatch")
    check_core_pin(manifest)
    # A note-only commit cannot authorize a new release.
    paths = output("git", "diff", "--name-only", sha + "^", sha).splitlines()
    require(any(p.startswith(("src/", "crates/memoria-core/src/")) or
                p in ("Cargo.lock", "Cargo.toml", "crates/memoria-core/Cargo.toml")
                for p in paths), "No package change at tag")
    if evidence_path:
        Path(evidence_path).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
    if emit_json:
        print(json.dumps(evidence, sort_keys=True))
    else:
        print(sha)
    return evidence


def indexed(package):
    url = "https://index.crates.io/me/mo/" + package
    try:
        response = urllib.request.urlopen(url, timeout=15)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    with response:
        entry = next((item for item in map(json.loads, response) if item["vers"] == VERSION), None)
    if entry is None:
        return False
    require(not entry["yanked"], f"{package} {VERSION} yanked")
    # Once indexed, a missing archive is a download failure, never permission to upload again.
    filename = f"{package}-{VERSION}"
    url = f"https://static.crates.io/crates/{package}/{filename}.crate"
    with urllib.request.urlopen(url, timeout=30) as download:
        data = download.read()
    require(hashlib.sha256(data).hexdigest() == entry["cksum"], filename)
    root = Path("crates/memoria-core" if package == "memoria-core" else ".")
    with tarfile.open(fileobj=io.BytesIO(data)) as crate:
        manifest = tomllib.loads(crate.extractfile(filename + "/Cargo.toml").read().decode())
        require(manifest["package"]["name"] == package and
                manifest["package"]["version"] == VERSION, filename)
        if package == "memoria-ai":
            require(manifest["dependencies"]["memoria-core"]["version"] == "=" + VERSION,
                    "Published CLI does not pin this core version")
            require(any(b["name"] == "memoria" for b in manifest["bin"]), "Missing memoria binary")
        sources = {m.name[len(filename)+1:]: crate.extractfile(m).read()
                   for m in crate if m.isfile() and m.name.startswith(filename + "/src/")}
    require(sources == {p.relative_to(root).as_posix(): p.read_bytes()
                        for p in (root / "src").rglob("*.rs")}, filename)
    return True


def is_crates_authorization_rejection(returncode, stdout, stderr):
    if returncode == 0:
        return False
    combined = f"{stdout or ''}\n{stderr or ''}"
    return bool(CRATES_HTTP_403_RE.search(combined))


def publish(package):
    if package == "memoria-ai":
        require(indexed("memoria-core"), "Core not indexed")
    if indexed(package):
        print(package, VERSION, "already indexed")
        return
    token = os.environ.pop("CARGO_REGISTRY_TOKEN", "")
    require(token, "Missing CARGO_REGISTRY_TOKEN")
    check_core_pin(tomllib.loads(Path("Cargo.toml").read_text()))
    upload(package, token)


def upload(package, token):
    args = ["--locked", "-p", package]
    for name in output("cargo", "package", "--list", *args).splitlines():
        require(name in ("Cargo.toml", "Cargo.toml.orig", "Cargo.lock", ".cargo_vcs_info.json",
                         "README.md") or re.fullmatch(r"src/(?:[\w-]+/)*[\w-]+\.rs", name), name)
    subprocess.run(["cargo", "publish", "--dry-run", *args], check=True)
    result = subprocess.run(
        ["cargo", "publish", *args],
        env=dict(os.environ, CARGO_REGISTRY_TOKEN=token),
        capture_output=True,
        text=True,
        check=False,
    )
    safe_stdout = redact_secret(result.stdout or "", token)
    safe_stderr = redact_secret(result.stderr or "", token)
    if safe_stdout:
        sys.stdout.write(safe_stdout)
    if safe_stderr:
        sys.stderr.write(safe_stderr)

    if is_crates_authorization_rejection(result.returncode, safe_stdout, safe_stderr):
        # Preserve one final read-only check in case a concurrent verified publication landed.
        if indexed(package):
            return
        raise CratesAuthorizationError(
            f"crates.io rejected cargo publish for {package} {VERSION} with HTTP 403 "
            f"(definitive authorization rejection); final read-only index check found no "
            f"concurrent verified publication. Inspect the CARGO_REGISTRY_TOKEN secret "
            f"for {package} (HTTP 403 alone does not identify which token restriction "
            f"rejected the request) and retry only the failed crates job on signed tag {TAG}."
        )

    # A lost response after upload is recoverable. Only the index confirms success.
    for attempt in range(POLL_ATTEMPTS):
        if indexed(package):
            return
        if attempt + 1 < POLL_ATTEMPTS:
            time.sleep(POLL_INTERVAL_SECONDS)
    if result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, result.args, output=safe_stdout, stderr=safe_stderr
        )
    raise TimeoutError(f"{package} {VERSION} missing from sparse index")


def parse_glibc_version(version):
    cleaned = version.removeprefix("GLIBC_").strip()
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", cleaned),
            f"Invalid GLIBC version token: {version!r}")
    return tuple(int(part) for part in cleaned.split("."))


def extract_glibc_versions(readelf_output):
    has_private = "GLIBC_PRIVATE" in readelf_output
    found = sorted(set(GLIBC_SYMBOL_RE.findall(readelf_output)), key=parse_glibc_version)
    return found, has_private


def verify_linux_binary_glibc(binary_path, max_glibc=MAX_LINUX_GLIBC, *, readelf_output=None):
    max_allowed = parse_glibc_version(max_glibc)
    if readelf_output is None:
        path = Path(binary_path)
        require(path.is_file(), f"Linux binary not found: {path}")
        try:
            readelf_output = output("readelf", "-V", str(path))
        except (OSError, subprocess.CalledProcessError) as err:
            raise RuntimeError(f"readelf -V failed for {path}: {err}") from err
    versions, has_private = extract_glibc_versions(readelf_output)
    require(not has_private, f"{binary_path} imports non-portable GLIBC_PRIVATE symbols")
    require(versions,
            f"No GLIBC_* symbol versions found in readelf -V output for {binary_path}")
    max_required = versions[-1]
    require(
        parse_glibc_version(max_required) <= max_allowed,
        f"{binary_path} requires GLIBC_{max_required}, exceeding maximum supported GLIBC_{max_glibc}",
    )
    return {
        "binary": str(binary_path),
        "max_allowed_glibc": max_glibc,
        "max_required_glibc": max_required,
        "glibc_versions": versions,
        "compatible": True,
    }


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def archives(tag):
    return [f"memoria-{tag}-{target}.tar.gz" for target in TARGETS]


def verify(directory, tag, assets):
    manifest = directory / "SHA256SUMS.txt"
    require("sha256:" + digest(manifest) == assets[manifest.name], manifest.name)
    lines = manifest.read_text().splitlines()
    sums = {}
    for name in archives(tag):
        sha = digest(directory / name)
        require("sha256:" + sha == assets[name], name)
        require(lines.count(f"{sha}  {name}") == 1, name)
        side = directory / (name + ".sha256")
        require("sha256:" + digest(side) == assets[side.name], side.name)
        require(side.read_text().strip() == f"{sha}  {name}", side.name)
        sums[name] = sha
    require(len(lines) == len(sums), "Unexpected checksum entries")
    return sums


def release_notes(tag):
    notes = "Verify downloads with SHA256SUMS.txt."
    if tag == "v0.1.1":
        notes += (
            "\n\n**Breaking write change.** Supply all 14 `classification` fields on each "
            "`memoria remember` request and each node in `memoria capture`. "
            "Run `memoria schema` for an example or see `classification_schema` in `memoria discover`."
            "\n\n`memoria rank` remains the default. The opt-in `memoria prism-relevance` "
            "command requires caller-supplied history."
        )
    else:
        notes += (
            f"\n\n**Linux compatibility.** Direct GNU/Linux archives (`aarch64-unknown-linux-gnu` "
            f"and `x86_64-unknown-linux-gnu`) are built and qualified against Debian 12 "
            f"(glibc {MAX_LINUX_GLIBC}). For older Linux distributions without local compilation, "
            f"use the signed Nix closure: "
            f"`nix run --accept-flake-config github:DecapodLabs/memoria/{tag} -- --version`."
        )
    return notes


def github(expected_tag_object=None, evidence_path=None):
    repo = "repos/DecapodLabs/memoria"
    tag_ref = f"refs/tags/{TAG}"
    head = output("git", "rev-parse", "HEAD")
    target = output("git", "rev-parse", "--verify", f"{tag_ref}^{{commit}}")
    require(head == target, TAG)
    tag_object = output("git", "rev-parse", "--verify", tag_ref)
    if expected_tag_object:
        require(tag_object == expected_tag_object,
                f"Tag object mismatch for {TAG}: {tag_object} != {expected_tag_object}")
    releases = json.loads(output("gh", "api", "--paginate", "--slurp", repo + "/releases"))
    existing = next((r for page in releases for r in page if r["tag_name"] == TAG), None)
    if not existing:
        subprocess.run(["gh", "release", "create", TAG, "--verify-tag", "--draft",
                        "--title", "Memoria " + TAG, "--notes", release_notes(TAG)], check=True)

    def metadata():
        return json.loads(output("gh", "release", "view", TAG, "--json", "assets,isDraft,isPrerelease"))

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        info = metadata()
        require(not info["isPrerelease"], TAG)
        names = {a["name"] for a in info["assets"]}
        # Recover interrupted drafts without replacing any existing archive.
        for name in archives(TAG):
            if name in names:
                subprocess.run(["gh", "release", "download", TAG, "-p", name, "-D", tmp], check=True)
            else:
                require(info["isDraft"], "Incomplete public release")
                (directory / name).write_bytes(Path("artifacts", name).read_bytes())
            (directory / (name + ".sha256")).write_text(f"{digest(directory / name)}  {name}\n")
        (directory / "SHA256SUMS.txt").write_text("".join(
            (directory / (n + ".sha256")).read_text() for n in sorted(archives(TAG))))
        missing = [p for p in directory.iterdir() if p.name not in names]
        if missing:
            require(info["isDraft"], "Incomplete public release")
            subprocess.run(["gh", "release", "upload", TAG, *missing], check=True)
        subprocess.run(["gh", "release", "download", TAG, "-D", tmp, "--clobber",
                        "-p", "memoria-*.tar.gz*", "-p", "SHA256SUMS.txt"], check=True)
        sums = verify(directory, TAG, {a["name"]: a["digest"] for a in metadata()["assets"]})
        if info["isDraft"]:
            subprocess.run(["gh", "release", "edit", TAG, "--draft=false"], check=True)
        path = Path("packaging/homebrew/memoria.rb")
        formula = path.read_text()
        old = re.search(r'  version "(.*?)"', formula)[1]
        formula = formula.replace(f'version "{old}"', f'version "{VERSION}"')
        for target_triple, sha in zip(TARGETS, sums.values()):
            pattern = rf'({target_triple}\.tar\.gz"\s+sha256 ")[a-f0-9]{{64}}"'
            formula, count = re.subn(pattern, lambda m: m[1] + sha + '"', formula)
            require(count == 1, target_triple)
        path.write_text(formula)

        evidence = {
            "schema_version": "memoria.release-evidence.v1",
            "tag": TAG,
            "version": VERSION,
            "tag_object": tag_object,
            "target_commit": target,
            "archives_sha256": sums,
        }
        if evidence_path:
            Path(evidence_path).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
        return evidence


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        raise SystemExit("Expected prepare, gate, github, check-glibc or a workspace package")
    command = argv[0]
    if command == "prepare":
        parser = argparse.ArgumentParser(prog="release.py prepare")
        parser.add_argument("version", nargs="?", default=None)
        parser.add_argument("--repo-root", default=".")
        parser.add_argument("--no-lockfile", action="store_true")
        parser.add_argument("--json", action="store_true", dest="emit_json")
        parsed = parser.parse_args(argv[1:])
        prepare(
            parsed.version,
            repo_root=parsed.repo_root,
            refresh_lockfile=not parsed.no_lockfile,
            emit_json=parsed.emit_json,
        )
    elif command == "gate":
        parser = argparse.ArgumentParser(prog="release.py gate")
        parser.add_argument("tag")
        parser.add_argument("--policy-ref", default=DEFAULT_POLICY_REF)
        parser.add_argument("--allowed-signers", default=None)
        parser.add_argument("--expected-target", default=None)
        parser.add_argument("--evidence", default=None)
        parser.add_argument("--json", action="store_true", dest="emit_json")
        parser.add_argument("--allow-github-app-release", action="store_true", default=False)
        parsed = parser.parse_args(argv[1:])
        gate(
            parsed.tag,
            policy_ref=parsed.policy_ref,
            allowed_signers_file=parsed.allowed_signers,
            expected_target=parsed.expected_target,
            evidence_path=parsed.evidence,
            emit_json=parsed.emit_json,
            allow_github_app_release=parsed.allow_github_app_release,
        )
    elif command == "github":
        parser = argparse.ArgumentParser(prog="release.py github")
        parser.add_argument("--tag-object", default=os.environ.get("TAG_OBJECT") or None)
        parser.add_argument("--evidence", default=os.environ.get("RELEASE_EVIDENCE_PATH") or None)
        parsed = parser.parse_args(argv[1:])
        github(expected_tag_object=parsed.tag_object, evidence_path=parsed.evidence)
    elif command == "check-glibc":
        parser = argparse.ArgumentParser(prog="release.py check-glibc")
        parser.add_argument("binary")
        parser.add_argument("--max-glibc", default=MAX_LINUX_GLIBC)
        parsed = parser.parse_args(argv[1:])
        report = verify_linux_binary_glibc(parsed.binary, max_glibc=parsed.max_glibc)
        print(json.dumps(report, sort_keys=True))
    elif command in ("memoria-core", "memoria-ai"):
        publish(command)
    else:
        raise SystemExit("Expected prepare, gate, github, check-glibc or a workspace package")


if __name__ == "__main__":
    main()
