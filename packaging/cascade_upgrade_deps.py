#!/usr/bin/env python3
"""Upstream Dependency Cascade Receiver & Auto-Upgrader for DecapodLabs/memoria.

Independently queries crates.io (`/api/v1/crates/dactyl-db`) and GitHub Releases
(`DecapodLabs/dactyl`) for the latest stable non-draft, non-prerelease `dactyl-db`
release (zero trust in external repository_dispatch payloads).

Enforces:
  - Cross-source parity: crates.io latest stable non-yanked version MUST equal the
    latest stable GitHub Release version (`vX.Y.Z` or `dactyl-db-vX.Y.Z`).
    Any missing, non-stable, yanked, or mismatched upstream returns exit 3
    (`status: "waiting_on_upstream"`) with zero file edits.
  - Strict monotonicity: refuses downgrades below the currently pinned `dactyl-db`
    version in `crates/memoria-core/Cargo.toml` -> exit 4
    (`status: "downgrade_refused"`), zero file edits.
  - Idempotency: already-converged pin -> exit 0 (`status: "converged"`), zero edits.
  - Atomic manifest update + `cargo update -p dactyl-db` on `--apply` (with rollback
    of `crates/memoria-core/Cargo.toml` if `cargo update` fails).

Python 3.9+ standard library only (zero third-party dependencies).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "memoria.cascade_upgrade.v1"
USER_AGENT = "DecapodLabs-Memoria-Cascade/1.0 (+https://github.com/DecapodLabs/memoria)"

GITHUB_API_BASE = "https://api.github.com"
CRATES_API_BASE = "https://crates.io/api/v1"

UPSTREAM_CRATE = "dactyl-db"
UPSTREAM_REPO = "DecapodLabs/dactyl"

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORE_MANIFEST = REPO_ROOT / "crates" / "memoria-core" / "Cargo.toml"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_WAITING_ON_UPSTREAM = 3
EXIT_DOWNGRADE_REFUSED = 4

SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
DACTYL_RELEASE_TAG_RE = re.compile(
    r"^(?:dactyl-db-)?v(?P<version>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$"
)
DACTYL_DEP_LINE_RE = re.compile(
    r'^(?P<indent>[ \t]*)dactyl-db\s*=\s*\{(?P<body>[^}]*)\}(?P<trailing>[ \t]*(?:#[^\r\n]*)?)(?P<nl>\r?\n?)$'
)
VERSION_FIELD_RE = re.compile(r'\bversion\s*=\s*["\'](?P<ver>[^"\']+)["\']')


class CascadeError(RuntimeError):
    """Raised on malformed manifests, fixtures, cargo failures, or API errors."""


def parse_semver(value: str) -> Tuple[int, int, int]:
    if not isinstance(value, str):
        raise ValueError(f"Invalid semver: {value!r}")
    match = SEMVER_RE.fullmatch(value.strip())
    if not match:
        raise ValueError(f"Invalid strict semver X.Y.Z: {value!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_dactyl_release_version(tag_name: str) -> Optional[str]:
    if not isinstance(tag_name, str):
        return None
    match = DACTYL_RELEASE_TAG_RE.fullmatch(tag_name.strip())
    return match.group("version") if match else None


def is_stable_dactyl_release(release: Dict[str, Any]) -> bool:
    if not isinstance(release, dict):
        return False
    if bool(release.get("draft", False)) or bool(release.get("prerelease", False)):
        return False
    tag = str(release.get("tag_name") or "").strip()
    return extract_dactyl_release_version(tag) is not None


def select_latest_stable_release(releases: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    stable = [rel for rel in releases if is_stable_dactyl_release(rel)]
    if not stable:
        return None
    return max(
        stable,
        key=lambda rel: parse_semver(str(extract_dactyl_release_version(str(rel["tag_name"])))),
    )


# ---------------------------------------------------------------------------
# crates/memoria-core/Cargo.toml reader & deterministic atomic updater
# ---------------------------------------------------------------------------


def _locate_dactyl_dep_lines(content: str) -> List[Tuple[int, re.Match[str]]]:
    matches: List[Tuple[int, re.Match[str]]] = []
    section: Optional[str] = None
    for idx, line in enumerate(content.splitlines(keepends=True)):
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[["):
            section = stripped.split("#", 1)[0].strip()
            continue
        if section == "[dependencies]":
            m = DACTYL_DEP_LINE_RE.match(line)
            if m:
                matches.append((idx, m))
    return matches


def read_dactyl_pin(manifest_path: Path) -> str:
    if not manifest_path.is_file():
        raise CascadeError(f"Cargo manifest not found: {manifest_path}")
    content = manifest_path.read_text(encoding="utf-8")
    matches = _locate_dactyl_dep_lines(content)
    if len(matches) != 1:
        raise CascadeError(
            f"Expected exactly 1 [dependencies] dactyl-db inline table in {manifest_path}, found {len(matches)}"
        )
    _, match = matches[0]
    body = match.group("body")
    ver_match = VERSION_FIELD_RE.search(body)
    if not ver_match:
        raise CascadeError(f"Could not locate version field in dactyl-db dependency in {manifest_path}")
    raw_ver = ver_match.group("ver").strip()
    cleaned = raw_ver.lstrip("=^~>< ")
    parse_semver(cleaned)
    return cleaned


read_dactyl_db_pin = read_dactyl_pin


def _atomic_write_preserving_mode(target: Path, content: str) -> None:
    st = target.stat()
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        shutil.copymode(target, tmp_path)
        os.chmod(tmp_path, st.st_mode)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def render_updated_core_manifest(content: str, target_version: str) -> str:
    parse_semver(target_version)
    lines = content.splitlines(keepends=True)
    matches = _locate_dactyl_dep_lines(content)
    if len(matches) != 1:
        raise CascadeError(
            f"Expected exactly 1 [dependencies] dactyl-db inline table, found {len(matches)}"
        )
    line_idx, match = matches[0]
    body = match.group("body")
    if "default-features = false" not in body or "optional = true" not in body:
        raise CascadeError(
            "dactyl-db dependency line must preserve `default-features = false, optional = true`"
        )
    indent = match.group("indent")
    trailing = match.group("trailing")
    nl = match.group("nl")
    lines[line_idx] = (
        f'{indent}dactyl-db = {{ version = "={target_version}", default-features = false, optional = true }}'
        f"{trailing}{nl}"
    )
    updated = "".join(lines)
    # Verify exact parse-back
    verify_matches = _locate_dactyl_dep_lines(updated)
    if len(verify_matches) != 1:
        raise CascadeError("Post-render verification failed for dactyl-db pin")
    ver_match = VERSION_FIELD_RE.search(verify_matches[0][1].group("body"))
    if not ver_match or ver_match.group("ver") != f"={target_version}":
        raise CascadeError("Post-render exact version verification failed for dactyl-db pin")
    return updated


render_updated_manifest = render_updated_core_manifest


def _default_cargo_update(cargo_cwd: Path) -> None:
    try:
        proc = subprocess.run(
            ["cargo", "update", "-p", UPSTREAM_CRATE],
            cwd=str(cargo_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise CascadeError(f"Failed to invoke cargo update -p {UPSTREAM_CRATE}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise CascadeError(
            f"`cargo update -p {UPSTREAM_CRATE}` failed (exit {proc.returncode}): {detail}"
        )


def apply_dactyl_pin(
    manifest_path: Path,
    target_version: str,
    *,
    repo_root: Optional[Path] = None,
    run_cargo_update: bool = True,
    cargo_updater: Optional[Callable[[Path], None]] = None,
) -> Dict[str, Any]:
    parse_semver(target_version)
    original_content = manifest_path.read_text(encoding="utf-8")
    updated_content = render_updated_core_manifest(original_content, target_version)

    cargo_cwd = repo_root if repo_root is not None else manifest_path.resolve().parent.parent.parent
    lockfile_path = cargo_cwd / "Cargo.lock"
    lock_before = lockfile_path.read_bytes() if lockfile_path.is_file() else None

    _atomic_write_preserving_mode(manifest_path, updated_content)

    # Read back manifest immediately
    verified = read_dactyl_pin(manifest_path)
    if verified != target_version:
        _atomic_write_preserving_mode(manifest_path, original_content)
        raise CascadeError(
            f"Post-write verification mismatch for {manifest_path}: expected {target_version}, got {verified}"
        )

    cargo_ran = False
    lockfile_updated = False
    if run_cargo_update:
        updater = cargo_updater if cargo_updater is not None else _default_cargo_update
        try:
            updater(cargo_cwd)
        except Exception:
            _atomic_write_preserving_mode(manifest_path, original_content)
            raise
        cargo_ran = True
        lock_after = lockfile_path.read_bytes() if lockfile_path.is_file() else None
        lockfile_updated = lock_after != lock_before

    return {
        "manifest_updated": updated_content != original_content,
        "cargo_update_ran": cargo_ran,
        "lockfile_updated": lockfile_updated,
    }


# ---------------------------------------------------------------------------
# Independent upstream resolvers (Live GitHub + crates.io, or Fixture JSON)
# ---------------------------------------------------------------------------


def _discover_github_token() -> Optional[str]:
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            return val
    gh_path = shutil.which("gh")
    if not gh_path:
        return None
    try:
        proc = subprocess.run(
            [gh_path, "auth", "token"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        return None
    return None


class UpstreamResolver:
    def fetch_releases(self, repo: str) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def fetch_crate_info(self, crate_name: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError


class LiveUpstreamResolver(UpstreamResolver):
    def __init__(
        self,
        github_api_base: str = GITHUB_API_BASE,
        crates_api_base: str = CRATES_API_BASE,
        token: Optional[str] = None,
        timeout: int = 20,
    ) -> None:
        self.github_api_base = github_api_base.rstrip("/")
        self.crates_api_base = crates_api_base.rstrip("/")
        self.token = token if token is not None else _discover_github_token()
        self.timeout = timeout

    def _github_headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _get_json(self, url: str, headers: Dict[str, str]) -> Any:
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_releases(self, repo: str) -> List[Dict[str, Any]]:
        url = f"{self.github_api_base}/repos/{repo}/releases?per_page=20"
        data = self._get_json(url, self._github_headers())
        if not isinstance(data, list):
            raise CascadeError(f"Unexpected GitHub releases payload for {repo}")
        return data

    def fetch_crate_info(self, crate_name: str) -> Optional[Dict[str, Any]]:
        quoted = urllib.parse.quote(crate_name, safe="")
        url = f"{self.crates_api_base}/crates/{quoted}"
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        try:
            data = self._get_json(url, headers)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
        if not isinstance(data, dict) or not isinstance(data.get("crate"), dict):
            return None
        return data


class FixtureUpstreamResolver(UpstreamResolver):
    """Offline deterministic resolver backed by --fixtures-json for unit tests."""

    def __init__(self, fixture_data: Dict[str, Any]) -> None:
        if not isinstance(fixture_data, dict):
            raise CascadeError("Fixtures JSON root must be an object")
        self.data = fixture_data

    @classmethod
    def from_path(cls, path: Path) -> "FixtureUpstreamResolver":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CascadeError(f"Failed to load fixtures JSON {path}: {exc}") from exc
        return cls(raw)

    def fetch_releases(self, repo: str) -> List[Dict[str, Any]]:
        releases_map = self.data.get("releases") or {}
        entries = releases_map.get(repo, [])
        if not isinstance(entries, list):
            raise CascadeError(f"Fixture releases for {repo} must be a list")
        return entries

    def fetch_crate_info(self, crate_name: str) -> Optional[Dict[str, Any]]:
        crates_map = self.data.get("crates") or {}
        val = crates_map.get(crate_name)
        if val is None:
            return None
        if isinstance(val, str):
            return {
                "crate": {
                    "name": crate_name,
                    "max_stable_version": val,
                    "max_version": val,
                },
                "versions": [{"num": val, "yanked": False}],
            }
        if isinstance(val, dict):
            if "crate" in val:
                return val
            version = val.get("max_stable_version") or val.get("version") or val.get("max_version")
            yanked = bool(val.get("yanked", False))
            versions = val.get("versions")
            if versions is None and version is not None:
                versions = [{"num": str(version), "yanked": yanked}]
            return {
                "crate": {
                    "name": crate_name,
                    "max_stable_version": version,
                    "max_version": val.get("max_version") or version,
                },
                "versions": versions or [],
            }
        raise CascadeError(f"Unsupported fixture crates entry for {crate_name}: {val!r}")


# ---------------------------------------------------------------------------
# Core evaluation & upgrade orchestration
# ---------------------------------------------------------------------------


def _extract_crate_stable_version(crate_payload: Optional[Dict[str, Any]]) -> Tuple[Optional[str], bool]:
    """Return (stable_version, is_yanked) from a crates.io `/api/v1/crates/<name>` payload."""
    if not crate_payload or not isinstance(crate_payload.get("crate"), dict):
        return None, False
    crate_meta = crate_payload["crate"]
    raw_ver = crate_meta.get("max_stable_version") or crate_meta.get("max_version")
    version = str(raw_ver).strip() if raw_ver else None
    if not version:
        return None, False

    yanked = False
    versions = crate_payload.get("versions")
    if isinstance(versions, list):
        for entry in versions:
            if isinstance(entry, dict) and str(entry.get("num") or "").strip() == version:
                yanked = bool(entry.get("yanked", False))
                break
    return version, yanked


def evaluate_upstream(resolver: UpstreamResolver) -> Tuple[Dict[str, Any], List[str]]:
    """Independently verify crates.io + GitHub Releases parity for `dactyl-db`."""
    blockers: List[str] = []

    releases = resolver.fetch_releases(UPSTREAM_REPO)
    latest_release = select_latest_stable_release(releases)
    github_tag = str(latest_release["tag_name"]) if latest_release else None
    github_version = extract_dactyl_release_version(github_tag) if github_tag else None
    published_at = latest_release.get("published_at") if latest_release else None

    crate_payload = resolver.fetch_crate_info(UPSTREAM_CRATE)
    crate_version, crate_yanked = _extract_crate_stable_version(crate_payload)

    if latest_release is None or github_version is None:
        blockers.append(
            f"{UPSTREAM_CRATE}: no stable non-draft, non-prerelease GitHub release found in {UPSTREAM_REPO}"
        )

    if crate_version is None:
        blockers.append(f"{UPSTREAM_CRATE}: crate not published on crates.io")
    elif not SEMVER_RE.fullmatch(crate_version):
        blockers.append(f"{UPSTREAM_CRATE}: non-stable crates.io version {crate_version!r}")
    elif crate_yanked:
        blockers.append(f"{UPSTREAM_CRATE}: crates.io version {crate_version} is yanked")

    if (
        github_version is not None
        and crate_version is not None
        and SEMVER_RE.fullmatch(crate_version)
        and not crate_yanked
        and github_version != crate_version
    ):
        blockers.append(
            f"{UPSTREAM_CRATE}: upstream parity mismatch "
            f"(crates.io {crate_version} != GitHub release {github_tag} / {github_version})"
        )

    upstream = {
        "crate": UPSTREAM_CRATE,
        "repo": UPSTREAM_REPO,
        "github_tag": github_tag,
        "github_version": github_version,
        "github_published_at": published_at,
        "crates_io_version": crate_version,
        "crates_io_yanked": crate_yanked,
        "verified": len(blockers) == 0,
        "resolved_version": github_version if len(blockers) == 0 else None,
    }
    return upstream, blockers


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return str(path)


def run_cascade_upgrade(
    resolver: UpstreamResolver,
    manifest_path: Path = DEFAULT_CORE_MANIFEST,
    *,
    repo_root: Optional[Path] = None,
    apply: bool = False,
    run_cargo_update: bool = True,
    cargo_updater: Optional[Callable[[Path], None]] = None,
) -> Tuple[Dict[str, Any], int]:
    """Run independent dactyl-db verification and optionally apply manifest/lockfile update.

    Returns ``(result_dict, exit_code)``.
    """
    root = repo_root if repo_root is not None else REPO_ROOT
    previous_version = read_dactyl_pin(manifest_path)
    upstream, upstream_blockers = evaluate_upstream(resolver)

    base_payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "checked_at": format_utc_now(),
        "manifest": _display_path(manifest_path, root),
        "dependency": UPSTREAM_CRATE,
        "applied": False,
        "changed": False,
        "cargo_update_ran": False,
        "lockfile_updated": False,
        "previous_version": previous_version,
        "upstream": upstream,
    }

    # 1. Fail closed on incomplete or mismatched upstream publication (exit 3, zero edits).
    if upstream_blockers:
        payload = dict(base_payload)
        payload.update(
            {
                "status": "waiting_on_upstream",
                "next_version": previous_version,
                "blockers": upstream_blockers,
            }
        )
        return payload, EXIT_WAITING_ON_UPSTREAM

    resolved_version = str(upstream["resolved_version"])

    # 2. Strictly refuse downgrades (exit 4, zero edits).
    if parse_semver(resolved_version) < parse_semver(previous_version):
        reason = (
            f"{UPSTREAM_CRATE}: refusing downgrade from {previous_version} to {resolved_version}"
        )
        payload = dict(base_payload)
        payload.update(
            {
                "status": "downgrade_refused",
                "next_version": previous_version,
                "blockers": [reason],
            }
        )
        return payload, EXIT_DOWNGRADE_REFUSED

    # 3. Idempotent no-op when already converged (exit 0, zero edits).
    if resolved_version == previous_version:
        payload = dict(base_payload)
        payload.update(
            {
                "status": "converged",
                "next_version": previous_version,
                "blockers": [],
            }
        )
        return payload, EXIT_OK

    # 4. Dry-run reports pending update without modifying files (exit 0).
    if not apply:
        payload = dict(base_payload)
        payload.update(
            {
                "status": "dry_run_update",
                "applied": False,
                "changed": True,
                "next_version": resolved_version,
                "blockers": [],
            }
        )
        return payload, EXIT_OK

    # 5. Apply atomic manifest update and refresh Cargo.lock via `cargo update -p dactyl-db`.
    apply_meta = apply_dactyl_pin(
        manifest_path,
        resolved_version,
        repo_root=repo_root,
        run_cargo_update=run_cargo_update,
        cargo_updater=cargo_updater,
    )
    payload = dict(base_payload)
    payload.update(
        {
            "status": "updated",
            "applied": True,
            "changed": True,
            "cargo_update_ran": bool(apply_meta["cargo_update_ran"]),
            "lockfile_updated": bool(apply_meta["lockfile_updated"]),
            "next_version": resolved_version,
            "blockers": [],
        }
    )
    return payload, EXIT_OK


def render_markdown_summary(result: Dict[str, Any]) -> str:
    status = result.get("status", "unknown")
    prev_ver = result.get("previous_version", "?")
    next_ver = result.get("next_version", "?")
    upstream = result.get("upstream") or {}
    blockers = result.get("blockers") or []

    lines: List[str] = [
        "## Memoria Dependency Cascade Evaluation (`dactyl-db`)",
        "",
        f"- **Status:** `{status}`",
        f"- **Applied:** `{str(bool(result.get('applied'))).lower()}`",
        f"- **Manifest:** `{result.get('manifest', 'crates/memoria-core/Cargo.toml')}`",
        f"- **Pinned Version (`=X.Y.Z`):** `{prev_ver}` -> `{next_ver}`",
        f"- **crates.io (`{UPSTREAM_CRATE}`):** `{upstream.get('crates_io_version')}` (yanked: `{str(bool(upstream.get('crates_io_yanked'))).lower()}`)",
        f"- **GitHub Release (`{UPSTREAM_REPO}`):** `{upstream.get('github_tag')}` (`{upstream.get('github_version')}`)",
        f"- **Cargo Lockfile Updated:** `{str(bool(result.get('lockfile_updated'))).lower()}`",
        "",
    ]

    if blockers:
        lines.append("### Blockers")
        lines.append("")
        for item in blockers:
            lines.append(f"- {item}")
        lines.append("")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Independently verify crates.io and GitHub Releases parity for dactyl-db and "
            "deterministically update crates/memoria-core/Cargo.toml and Cargo.lock."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Verify upstream parity and report planned update without editing files (default).",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Apply exact dactyl-db pin update to crates/memoria-core/Cargo.toml and run cargo update -p dactyl-db.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit structured JSON output on stdout.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_CORE_MANIFEST,
        help=f"Path to memoria-core Cargo.toml (default: {DEFAULT_CORE_MANIFEST})",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional workspace root directory for cargo update -p dactyl-db.",
    )
    parser.add_argument(
        "--skip-cargo-update",
        action="store_true",
        default=False,
        help="Skip invoking `cargo update -p dactyl-db` (for isolated offline manifest tests).",
    )
    parser.add_argument(
        "--fixtures-json",
        type=Path,
        default=None,
        help="Path to offline JSON fixture replacing live GitHub/crates.io API queries.",
    )
    parser.add_argument(
        "--github-api-base",
        default=os.environ.get("GITHUB_API_BASE") or GITHUB_API_BASE,
        help=f"GitHub API base URL (default: {GITHUB_API_BASE})",
    )
    parser.add_argument(
        "--crates-api-base",
        default=os.environ.get("CRATES_API_BASE") or CRATES_API_BASE,
        help=f"crates.io API base URL (default: {CRATES_API_BASE})",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Optional Markdown file path (e.g. $GITHUB_STEP_SUMMARY) to append a summary.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.fixtures_json is not None:
            resolver: UpstreamResolver = FixtureUpstreamResolver.from_path(args.fixtures_json)
        else:
            resolver = LiveUpstreamResolver(
                github_api_base=args.github_api_base,
                crates_api_base=args.crates_api_base,
            )

        result, exit_code = run_cascade_upgrade(
            resolver,
            manifest_path=args.manifest,
            repo_root=args.repo_root,
            apply=bool(args.apply),
            run_cargo_update=not bool(args.skip_cargo_update),
        )
    except Exception as exc:
        err_payload = {
            "schema_version": SCHEMA_VERSION,
            "checked_at": format_utc_now(),
            "status": "error",
            "applied": False,
            "error": str(exc),
        }
        if args.json:
            print(json.dumps(err_payload, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.summary_file is not None:
        summary_md = render_markdown_summary(result)
        with args.summary_file.open("a", encoding="utf-8") as handle:
            handle.write(summary_md)
            if not summary_md.endswith("\n"):
                handle.write("\n")

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_markdown_summary(result), end="")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
