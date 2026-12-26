#!/usr/bin/env python3
"""Unit tests for packaging/cascade_upgrade_deps.py and .github/workflows/cascade-upgrade.yml.

Run via:
  python3 -m unittest packaging/test_cascade_upgrade_deps.py -v
  python3 -m unittest discover -s packaging -v
"""
from __future__ import annotations

import http.server
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "packaging" / "cascade_upgrade_deps.py"
CORE_MANIFEST_SRC = REPO_ROOT / "crates" / "memoria-core" / "Cargo.toml"
CASCADE_UPGRADE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "cascade-upgrade.yml"


def _load_module():
    spec = importlib.util.spec_from_file_location("cascade_upgrade_deps", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cascade = _load_module()


def _make_fixture(
    *,
    github_tag: Optional[str] = "v0.31.0",
    crates_version: Optional[str] = "0.31.0",
    crates_yanked: bool = False,
    extra_releases: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    releases: List[Dict[str, Any]] = []
    if github_tag is not None:
        releases.append(
            {
                "tag_name": github_tag,
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-25T12:00:00Z",
            }
        )
    if extra_releases:
        releases.extend(extra_releases)

    crates_entry: Optional[Dict[str, Any]]
    if crates_version is None:
        crates_entry = None
    else:
        crates_entry = {
            "crate": {
                "id": "dactyl-db",
                "max_stable_version": crates_version,
                "max_version": crates_version,
            },
            "versions": [
                {"num": crates_version, "yanked": crates_yanked},
            ],
        }

    return {
        "releases": {
            "DecapodLabs/dactyl": releases,
        },
        "crates": {
            "dactyl-db": crates_entry,
        },
    }


def _copy_manifest(tmp_dir: Path, version: str = "0.30.0") -> Path:
    manifest_dir = tmp_dir / "crates" / "memoria-core"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    dst = manifest_dir / "Cargo.toml"
    raw = CORE_MANIFEST_SRC.read_text(encoding="utf-8")
    updated = cascade.render_updated_manifest(raw, version)
    dst.write_text(updated, encoding="utf-8")
    return dst


def _run_cli(args: List[str]) -> Tuple[int, Dict[str, Any], str]:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH)] + args,
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
    return proc.returncode, payload, proc.stderr


class TestCascadeUpgradeDeps(unittest.TestCase):
    def test_converged_idempotent_noop_makes_zero_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            before_bytes = manifest.read_bytes()

            fixture_path = tmp_dir / "converged.json"
            fixture_path.write_text(
                json.dumps(_make_fixture(github_tag="v0.30.0", crates_version="0.30.0")),
                encoding="utf-8",
            )

            rc, payload, stderr = _run_cli(
                [
                    "--apply",
                    "--json",
                    "--skip-cargo-update",
                    "--fixtures-json",
                    str(fixture_path),
                    "--manifest",
                    str(manifest),
                    "--repo-root",
                    str(tmp_dir),
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(payload["status"], "converged")
            self.assertFalse(payload["applied"])
            self.assertFalse(payload["changed"])
            self.assertEqual(payload["previous_version"], "0.30.0")
            self.assertEqual(payload["next_version"], "0.30.0")
            self.assertEqual(manifest.read_bytes(), before_bytes)

    def test_dry_run_reports_planned_upgrade_without_editing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            before_bytes = manifest.read_bytes()

            fixture_path = tmp_dir / "upgrade.json"
            fixture_path.write_text(
                json.dumps(_make_fixture(github_tag="v0.31.0", crates_version="0.31.0")),
                encoding="utf-8",
            )
            summary_path = tmp_dir / "summary.md"

            rc, payload, stderr = _run_cli(
                [
                    "--dry-run",
                    "--json",
                    "--summary-file",
                    str(summary_path),
                    "--fixtures-json",
                    str(fixture_path),
                    "--manifest",
                    str(manifest),
                    "--repo-root",
                    str(tmp_dir),
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(payload["status"], "dry_run_update")
            self.assertFalse(payload["applied"])
            self.assertTrue(payload["changed"])
            self.assertEqual(payload["previous_version"], "0.30.0")
            self.assertEqual(payload["next_version"], "0.31.0")
            self.assertEqual(manifest.read_bytes(), before_bytes)
            summary_text = summary_path.read_text(encoding="utf-8")
            self.assertIn("`dry_run_update`", summary_text)
            self.assertIn("`0.30.0` -> `0.31.0`", summary_text)

    def test_apply_updates_manifest_invokes_cargo_update_and_converges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            lockfile = tmp_dir / "Cargo.lock"
            lockfile.write_text('name = "dactyl-db"\nversion = "0.30.0"\n', encoding="utf-8")

            called_roots: List[Path] = []

            def fake_cargo_update(root: Path) -> None:
                called_roots.append(root)
                (root / "Cargo.lock").write_text(
                    'name = "dactyl-db"\nversion = "0.31.0"\n', encoding="utf-8"
                )

            resolver = cascade.FixtureUpstreamResolver(
                _make_fixture(github_tag="v0.31.0", crates_version="0.31.0")
            )
            payload, rc = cascade.run_cascade_upgrade(
                resolver,
                manifest_path=manifest,
                repo_root=tmp_dir,
                apply=True,
                cargo_updater=fake_cargo_update,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(payload["status"], "updated")
            self.assertTrue(payload["applied"])
            self.assertTrue(payload["lockfile_updated"])
            self.assertEqual(payload["previous_version"], "0.30.0")
            self.assertEqual(payload["next_version"], "0.31.0")
            self.assertEqual(called_roots, [tmp_dir])
            self.assertEqual(cascade.read_dactyl_db_pin(manifest), "0.31.0")
            self.assertIn(
                'dactyl-db = { version = "=0.31.0", default-features = false, optional = true }',
                manifest.read_text(encoding="utf-8"),
            )

            # Second apply run must be an idempotent converged no-op without re-running cargo update.
            before_second = manifest.read_bytes()
            called_roots.clear()
            payload2, rc2 = cascade.run_cascade_upgrade(
                resolver,
                manifest_path=manifest,
                repo_root=tmp_dir,
                apply=True,
                cargo_updater=fake_cargo_update,
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(payload2["status"], "converged")
            self.assertFalse(payload2["applied"])
            self.assertEqual(called_roots, [])
            self.assertEqual(manifest.read_bytes(), before_second)

    def test_apply_rolls_back_manifest_when_cargo_update_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            original_bytes = manifest.read_bytes()

            def failing_cargo_update(root: Path) -> None:
                raise cascade.CascadeError("simulated cargo update failure")

            resolver = cascade.FixtureUpstreamResolver(
                _make_fixture(github_tag="v0.31.0", crates_version="0.31.0")
            )
            with self.assertRaisesRegex(cascade.CascadeError, "simulated cargo update failure"):
                cascade.run_cascade_upgrade(
                    resolver,
                    manifest_path=manifest,
                    repo_root=tmp_dir,
                    apply=True,
                    cargo_updater=failing_cargo_update,
                )
            self.assertEqual(manifest.read_bytes(), original_bytes)

    def test_accepts_prefixed_tag_and_ignores_drafts_prereleases_and_unrelated_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            fixture = _make_fixture(
                github_tag="dactyl-db-v0.32.0",
                crates_version="0.32.0",
                extra_releases=[
                    {"tag_name": "v0.99.0", "draft": True, "prerelease": False},
                    {"tag_name": "v0.98.0", "draft": False, "prerelease": True},
                    {"tag_name": "v0.97.0-rc.1", "draft": False, "prerelease": False},
                    {"tag_name": "other-crate-v9.9.9", "draft": False, "prerelease": False},
                    {"tag_name": "v0.31.0", "draft": False, "prerelease": False},
                ],
            )
            fixture_path = tmp_dir / "prefixed.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")

            rc, payload, stderr = _run_cli(
                [
                    "--apply",
                    "--json",
                    "--skip-cargo-update",
                    "--fixtures-json",
                    str(fixture_path),
                    "--manifest",
                    str(manifest),
                    "--repo-root",
                    str(tmp_dir),
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(payload["status"], "updated")
            self.assertEqual(payload["next_version"], "0.32.0")
            self.assertEqual(payload["upstream"]["github_tag"], "dactyl-db-v0.32.0")
            self.assertEqual(cascade.read_dactyl_db_pin(manifest), "0.32.0")

    def test_incomplete_skewed_or_yanked_upstream_exits_3_with_zero_edits(self) -> None:
        cases = [
            ("missing_github", _make_fixture(github_tag=None, crates_version="0.31.0")),
            ("missing_crates", _make_fixture(github_tag="v0.31.0", crates_version=None)),
            ("parity_mismatch", _make_fixture(github_tag="v0.31.0", crates_version="0.30.0")),
            ("yanked_crate", _make_fixture(github_tag="v0.31.0", crates_version="0.31.0", crates_yanked=True)),
            (
                "only_prerelease_and_draft",
                _make_fixture(
                    github_tag=None,
                    crates_version="0.31.0",
                    extra_releases=[
                        {"tag_name": "v0.31.0", "draft": True, "prerelease": False},
                        {"tag_name": "v0.31.0-alpha.1", "draft": False, "prerelease": True},
                    ],
                ),
            ),
        ]
        for label, fixture in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                manifest = _copy_manifest(tmp_dir, version="0.30.0")
                before_bytes = manifest.read_bytes()
                fixture_path = tmp_dir / f"{label}.json"
                fixture_path.write_text(json.dumps(fixture), encoding="utf-8")

                rc, payload, stderr = _run_cli(
                    [
                        "--apply",
                        "--json",
                        "--skip-cargo-update",
                        "--fixtures-json",
                        str(fixture_path),
                        "--manifest",
                        str(manifest),
                        "--repo-root",
                        str(tmp_dir),
                    ]
                )
                self.assertEqual(rc, 3, msg=f"{label}: {stderr}")
                self.assertEqual(payload["status"], "waiting_on_upstream", msg=label)
                self.assertFalse(payload["applied"], msg=label)
                self.assertTrue(payload["blockers"], msg=label)
                self.assertEqual(manifest.read_bytes(), before_bytes, msg=label)

    def test_downgrade_refused_exits_4_with_zero_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest = _copy_manifest(tmp_dir, version="0.30.0")
            before_bytes = manifest.read_bytes()
            fixture_path = tmp_dir / "downgrade.json"
            fixture_path.write_text(
                json.dumps(_make_fixture(github_tag="v0.29.0", crates_version="0.29.0")),
                encoding="utf-8",
            )

            rc, payload, stderr = _run_cli(
                [
                    "--apply",
                    "--json",
                    "--skip-cargo-update",
                    "--fixtures-json",
                    str(fixture_path),
                    "--manifest",
                    str(manifest),
                    "--repo-root",
                    str(tmp_dir),
                ]
            )
            self.assertEqual(rc, 4, msg=stderr)
            self.assertEqual(payload["status"], "downgrade_refused")
            self.assertFalse(payload["applied"])
            self.assertEqual(manifest.read_bytes(), before_bytes)

    def test_live_resolver_queries_github_and_crates_http_endpoints(self) -> None:
        routes: Dict[str, Any] = {
            "/repos/DecapodLabs/dactyl/releases?per_page=20": [
                {"tag_name": "v0.31.0-rc.1", "draft": False, "prerelease": True},
                {"tag_name": "v0.31.0", "draft": False, "prerelease": False, "published_at": "2026-12-25T15:00:00Z"},
            ],
            "/api/v1/crates/dactyl-db": {
                "crate": {"id": "dactyl-db", "max_stable_version": "0.31.0", "max_version": "0.31.0"},
                "versions": [{"num": "0.31.0", "yanked": False}],
            },
        }

        class MockUpstreamHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = routes.get(self.path)
                if payload is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), MockUpstreamHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                manifest = _copy_manifest(tmp_dir, version="0.30.0")
                rc, payload, stderr = _run_cli(
                    [
                        "--dry-run",
                        "--json",
                        "--github-api-base",
                        base,
                        "--crates-api-base",
                        f"{base}/api/v1",
                        "--manifest",
                        str(manifest),
                        "--repo-root",
                        str(tmp_dir),
                    ]
                )
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(rc, 0, msg=stderr)
        self.assertEqual(payload["status"], "dry_run_update")
        self.assertEqual(payload["next_version"], "0.31.0")
        self.assertTrue(payload["upstream"]["verified"])


class TestCascadeWorkflowInvariants(unittest.TestCase):
    def test_cascade_upgrade_workflow_invariants(self) -> None:
        self.assertTrue(CASCADE_UPGRADE_WORKFLOW.is_file(), "Missing cascade-upgrade.yml")
        text = CASCADE_UPGRADE_WORKFLOW.read_text(encoding="utf-8")

        required_snippets = [
            "repository_dispatch:",
            "types: [upstream-release-published]",
            "schedule:",
            "cron: '13 */2 * * *'",
            "workflow_dispatch:",
            "dry_run:",
            "group: cascade-upgrade-deps",
            "cancel-in-progress: false",
            "github.repository == 'DecapodLabs/memoria'",
            "packaging/cascade_upgrade_deps.py",
            'if [ "$rc" -eq 3 ]',
            "waiting_on_upstream",
            "name: Cache cargo-binstall and Decapod",
            "~/.cargo/bin/cargo-binstall",
            "~/.cargo/bin/decapod",
            "key: ${{ runner.os }}-decapod-tools-v1-${{ hashFiles('AGENTS.md') }}",
            "uses: cargo-bins/cargo-binstall@main",
            "run: cargo binstall --no-confirm decapod",
            "cargo test --locked --all-features",
            "python3 -m unittest discover -s packaging -v",
            "cascade/deps-upgrade",
            'git commit -m "fix(deps): upgrade dactyl-db to v${NEXT_VERSION}"',
            'pr_title="fix(deps): upgrade dactyl-db to v${NEXT_VERSION}"',
            "CASCADE_APP_ID",
            "CASCADE_APP_PRIVATE_KEY",
            "GH_APP_ID",
            "GH_APP_PRIVATE_KEY",
            "github.token",
            "gh pr merge",
            "--auto --squash",
        ]
        for needle in required_snippets:
            self.assertIn(needle, text, msg=f"cascade-upgrade.yml missing required contract: {needle!r}")

        # Must use fix(deps) (not chore(deps)) so release-plz cuts a new memoria release on merge.
        self.assertNotIn("chore(deps): upgrade dactyl-db", text)

        import tomllib

        release_toml = tomllib.loads((REPO_ROOT / ".github" / "release.toml").read_text(encoding="utf-8"))
        release_commits_re = release_toml["workspace"]["release_commits"]
        self.assertRegex("fix(deps): upgrade dactyl-db to v0.31.0", release_commits_re)
        self.assertNotRegex("chore(deps): upgrade dactyl-db to v0.31.0", release_commits_re)

        # Decapod cache + binstall MUST run BEFORE cargo test --locked --all-features
        # so tests/epistemic_reconciliation_138_168.rs finds decapod in PATH.
        cache_pos = text.index("name: Cache cargo-binstall and Decapod")
        binstall_pos = text.index("name: Install cargo-binstall")
        install_pos = text.index("name: Install Decapod")
        test_pos = text.index("name: Run Rust full-feature test suite")
        self.assertLess(cache_pos, binstall_pos)
        self.assertLess(binstall_pos, install_pos)
        self.assertLess(install_pos, test_pos)

        # Security invariant: never interpolate untrusted inputs or event payloads directly inside run: blocks.
        for line in text.splitlines():
            stripped = line.strip()
            if "${{ inputs." in stripped or "${{ github.event." in stripped:
                self.assertRegex(
                    stripped,
                    r"^[A-Z0-9_]+:\s*\$\{\{",
                    msg=f"Unsafe inline expression outside env mapping in cascade-upgrade.yml: {line!r}",
                )

    def test_public_repo_hygiene_zero_private_references(self) -> None:
        files_to_scan = [
            SCRIPT_PATH,
            Path(__file__).resolve(),
            CASCADE_UPGRADE_WORKFLOW,
        ]
        forbidden_patterns = [
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
        ]
        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    msg=f"Forbidden pattern {pat.pattern!r} matched in {path.name}",
                )


if __name__ == "__main__":
    unittest.main()
