"""Release from an existing stable tag on main. Run with Python 3.11+."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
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


def require(condition, message):
    if not condition:
        raise ValueError(message)


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def check_core_pin(manifest):
    version = manifest["workspace"]["package"]["version"]
    require(manifest["dependencies"]["memoria-core"] == {
        "path": "crates/memoria-core", "version": "=" + version,
    }, "CLI must pin the exact workspace core")


def gate(tag):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "Expected stable release tag")
    sha = output("git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"], check=True)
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
    print(sha)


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
    result = subprocess.run(["cargo", "publish", *args],
                            env=dict(os.environ, CARGO_REGISTRY_TOKEN=token))
    # A lost response after upload is recoverable. Only the index confirms success.
    for _ in range(36):
        if indexed(package):
            return
        time.sleep(5)
    result.check_returncode()
    raise TimeoutError(package + " missing from sparse index")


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
    return notes


def github():
    repo = "repos/DecapodLabs/memoria"
    require(output("git", "rev-parse", "HEAD") == output("git", "rev-parse", TAG + "^{commit}"), TAG)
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
        for target, sha in zip(TARGETS, sums.values()):
            pattern = rf'({target}\.tar\.gz"\s+sha256 ")[a-f0-9]{{64}}"'
            formula, count = re.subn(pattern, lambda m: m[1] + sha + '"', formula)
            require(count == 1, target)
        path.write_text(formula)


if __name__ == "__main__":
    if sys.argv[1] == "gate":
        gate(sys.argv[2])
    elif sys.argv[1] == "github":
        github()
    elif sys.argv[1] in ("memoria-core", "memoria-ai"):
        publish(sys.argv[1])
    else:
        raise SystemExit("Expected gate, github or a workspace package")
