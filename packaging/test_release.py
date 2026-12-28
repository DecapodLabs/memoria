import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

import release


def build_crate_archive(package, version, *, manifest_override=None, source_override=None):
    """Build a valid in-memory .crate tarball matching the current checkout."""
    root = Path("crates/memoria-core" if package == "memoria-core" else ".")
    prefix = f"{package}-{version}"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        if manifest_override is not None:
            manifest_bytes = manifest_override.encode("utf-8")
        elif package == "memoria-core":
            manifest_bytes = (
                f'[package]\nname = "memoria-core"\nversion = "{version}"\n'
            ).encode("utf-8")
        else:
            manifest_bytes = (
                f'[package]\nname = "memoria-ai"\nversion = "{version}"\n\n'
                f'[[bin]]\nname = "memoria"\npath = "src/main.rs"\n\n'
                f'[dependencies]\nmemoria-core = {{ version = "={version}" }}\n'
            ).encode("utf-8")
        info = tarfile.TarInfo(f"{prefix}/Cargo.toml")
        info.size = len(manifest_bytes)
        tar.addfile(info, io.BytesIO(manifest_bytes))

        sources = {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted((root / "src").rglob("*.rs"))
        }
        if source_override:
            sources.update(source_override)
        for rel, content in sorted(sources.items()):
            entry = tarfile.TarInfo(f"{prefix}/{rel}")
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
    data = buf.getvalue()
    cksum = hashlib.sha256(data).hexdigest()
    return data, cksum


def _git(cwd, *args, check=True):
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=check,
        capture_output=True,
        text=True,
    )


def _generate_ssh_key(directory, name):
    key_path = Path(directory) / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    pubkey = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()
    return key_path, pubkey


def _create_signed_tag_fixture_repo(base_dir, *, version="0.2.0"):
    """Create a disposable Git repo with origin/main trusted policy and signed commits."""
    repo = Path(base_dir) / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Release Fixture")
    _git(repo, "config", "user.email", "release@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "tag.gpgsign", "false")

    approved_key, approved_pub = _generate_ssh_key(base_dir, "approved_ed25519")
    unapproved_key, unapproved_pub = _generate_ssh_key(base_dir, "unapproved_ed25519")
    policy_line = f'release-authority@example.invalid namespaces="git" {approved_pub}\n'

    (repo / "packaging").mkdir()
    (repo / "packaging" / "release-allowed-signers").write_text(policy_line, encoding="utf-8")
    (repo / "crates" / "memoria-core" / "src").mkdir(parents=True)
    (repo / "src").mkdir()
    cargo_toml = (
        f'[workspace]\nmembers = [".", "crates/memoria-core"]\n\n'
        f'[workspace.package]\nversion = "0.1.0"\n\n'
        f'[package]\nname = "memoria-ai"\nversion.workspace = true\n\n'
        f'[dependencies]\nmemoria-core = {{ path = "crates/memoria-core", version = "=0.1.0" }}\n'
    )
    (repo / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (repo / "crates" / "memoria-core" / "src" / "lib.rs").write_text("pub fn v() {}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Release commit changing Cargo.toml and src/main.rs
    release_cargo = cargo_toml.replace("0.1.0", version)
    (repo / "Cargo.toml").write_text(release_cargo, encoding="utf-8")
    (repo / "src" / "main.rs").write_text(f'fn main() {{ println!("{version}"); }}\n', encoding="utf-8")
    _git(repo, "add", "Cargo.toml", "src/main.rs")
    _git(repo, "commit", "-m", f"release v{version}")
    release_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    _git(repo, "update-ref", "refs/remotes/origin/main", release_sha)

    return {
        "repo": repo,
        "release_sha": release_sha,
        "approved_key": approved_key,
        "approved_pub": approved_pub,
        "unapproved_key": unapproved_key,
        "unapproved_pub": unapproved_pub,
    }


class ReleaseTests(unittest.TestCase):
    def test_manifest_and_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            lines = []
            for name in release.archives(release.TAG):
                archive = folder / name
                archive.write_text(name)
                line = f"{release.digest(archive)}  {name}\n"
                (folder / (name + ".sha256")).write_text(line)
                lines.append(line)
            manifest = folder / "SHA256SUMS.txt"
            manifest.write_text("".join(lines))
            assets = {p.name: "sha256:" + release.digest(p) for p in folder.iterdir()}
            self.assertEqual(len(release.verify(folder, release.TAG, assets)), 4)
            archive.write_text("tampered")
            with self.assertRaises(ValueError):
                release.verify(folder, release.TAG, assets)
            archive.write_text(name)
            manifest.write_text("".join(lines[:-1] + lines[:1]))
            assets[manifest.name] = "sha256:" + release.digest(manifest)
            with self.assertRaises(ValueError):
                release.verify(folder, release.TAG, assets)

    @patch("release.indexed", return_value=True)
    @patch("release.subprocess.run")
    def test_resume(self, run, indexed):
        release.publish("memoria-core")
        release.publish("memoria-ai")
        run.assert_not_called()

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.indexed", return_value=False)
    def test_cli_requires_indexed_core(self, indexed):
        with self.assertRaisesRegex(ValueError, "Core not indexed"):
            release.publish("memoria-ai")

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.indexed", side_effect=[False, False, True])
    @patch("release.output", return_value="src/lib.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    def test_wait_for_index(self, run, sleep, output, indexed):
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(["cargo", "publish"], 0, "Uploading memoria-core", ""),
        ]
        release.publish("memoria-core")
        sleep.assert_called_once()
        self.assertEqual(run.call_count, 2)
        dry_run, publish_call = run.call_args_list
        args = ["--locked", "-p", "memoria-core"]
        self.assertEqual(dry_run.args[0], ["cargo", "publish", "--dry-run", *args])
        self.assertEqual(publish_call.args[0], ["cargo", "publish", *args])
        self.assertEqual(publish_call.kwargs["env"]["CARGO_REGISTRY_TOKEN"], "fixture")

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.indexed", return_value=False)
    @patch("release.output", return_value="note-data/private.md")
    def test_private_file_rejected(self, output, indexed):
        with self.assertRaisesRegex(ValueError, "note-data"):
            release.publish("memoria-core")

    @patch("release.upload")
    @patch("release.urllib.request.urlopen")
    def test_indexed_but_unavailable_archive_must_not_republish(self, fetch, upload):
        entry = {"vers": release.VERSION, "yanked": False, "cksum": "pending"}
        fetch.side_effect = [
            io.BytesIO(json.dumps(entry).encode()),
            urllib.error.HTTPError("https://static.crates.io", 404, "pending", {}, None),
        ]
        with self.assertRaises(urllib.error.HTTPError) as caught:
            release.publish("memoria-core")
        caught.exception.close()
        upload.assert_not_called()

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.indexed", side_effect=[True, False])
    @patch("release.upload")
    def test_retry_after_core_uses_exact_pin_and_clean_checkout(self, upload, indexed):
        original = Path("Cargo.toml").read_bytes()
        release.publish("memoria-ai")
        upload.assert_called_once_with("memoria-ai", "fixture")
        self.assertEqual(Path("Cargo.toml").read_bytes(), original)
        self.assertEqual([call.args[0] for call in indexed.call_args_list],
                         ["memoria-core", "memoria-ai"])

    def test_rejects_loose_or_stale_sibling_pin(self):
        import tomllib
        spec = tomllib.loads(Path("Cargo.toml").read_text())
        release.check_core_pin(spec)
        for bad in (release.VERSION, "=0.0.1", "*"):
            spec["dependencies"]["memoria-core"]["version"] = bad
            with self.assertRaisesRegex(ValueError, "exact workspace core"):
                release.check_core_pin(spec)

    # --- Issue #183 check #1: single-version release preparation & idempotency ---

    def _create_prepare_workspace(self, base_dir, version="0.2.0", core_pin="=0.2.0"):
        root = Path(base_dir) / "ws"
        (root / "src").mkdir(parents=True)
        (root / "crates" / "memoria-core" / "src").mkdir(parents=True)
        (root / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (root / "crates" / "memoria-core" / "src" / "lib.rs").write_text(
            "pub const V: u8 = 2;\n", encoding="utf-8"
        )
        (root / "crates" / "memoria-core" / "Cargo.toml").write_text(
            '[package]\nname = "memoria-core"\nversion.workspace = true\nedition = "2021"\n',
            encoding="utf-8",
        )
        (root / "Cargo.toml").write_text(
            '[workspace]\n'
            'members = [".", "crates/memoria-core"]\n'
            'resolver = "2"\n\n'
            '[workspace.package]\n'
            f'version = "{version}"\n\n'
            '[package]\n'
            'name = "memoria-ai"\n'
            'version.workspace = true\n'
            'edition = "2021"\n\n'
            '[dependencies]\n'
            f'memoria-core = {{ path = "crates/memoria-core", version = "{core_pin}" }}\n',
            encoding="utf-8",
        )
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--offline", "--manifest-path", str(root / "Cargo.toml")],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
        return root

    def test_prepare_derives_exact_pin_and_lockfile_from_single_version_and_is_idempotent(self):
        import tomllib
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._create_prepare_workspace(tmp, version="0.2.0", core_pin="=0.2.0")
            first = release.prepare("0.3.0", repo_root=ws)
            self.assertTrue(first["changed"])
            self.assertEqual(first["version"], "0.3.0")
            self.assertEqual(first["tag"], "v0.3.0")
            self.assertEqual(first["core_pin"], "=0.3.0")
            self.assertEqual(first["changed_files"], ["Cargo.toml", "Cargo.lock"])

            manifest = tomllib.loads((ws / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertEqual(manifest["workspace"]["package"]["version"], "0.3.0")
            release.check_core_pin(manifest)

            lock = tomllib.loads((ws / "Cargo.lock").read_text(encoding="utf-8"))
            versions = {pkg["name"]: pkg["version"] for pkg in lock["package"]}
            self.assertEqual(versions["memoria-core"], "0.3.0")
            self.assertEqual(versions["memoria-ai"], "0.3.0")

            toml_after_first = (ws / "Cargo.toml").read_bytes()
            lock_after_first = (ws / "Cargo.lock").read_bytes()

            # Second preparation for the same version MUST be a byte-identical no-op.
            second = release.prepare("0.3.0", repo_root=ws)
            self.assertFalse(second["changed"])
            self.assertEqual(second["changed_files"], [])
            self.assertEqual((ws / "Cargo.toml").read_bytes(), toml_after_first)
            self.assertEqual((ws / "Cargo.lock").read_bytes(), lock_after_first)

    def test_prepare_without_arg_derives_pin_and_rejects_invalid_version(self):
        import tomllib
        with tempfile.TemporaryDirectory() as tmp:
            # Workspace version bumped manually, sibling pin stale: prepare() derives exact pin.
            ws = self._create_prepare_workspace(tmp, version="0.2.0", core_pin="=0.2.0")
            stale_toml = (ws / "Cargo.toml").read_text(encoding="utf-8").replace(
                'version = "0.2.0"', 'version = "0.2.1"', 1
            )
            (ws / "Cargo.toml").write_text(stale_toml, encoding="utf-8")
            repaired = release.prepare(repo_root=ws)
            self.assertTrue(repaired["changed"])
            self.assertEqual(repaired["version"], "0.2.1")
            manifest = tomllib.loads((ws / "Cargo.toml").read_text(encoding="utf-8"))
            release.check_core_pin(manifest)
            self.assertFalse(release.prepare(repo_root=ws)["changed"])

            before_toml = (ws / "Cargo.toml").read_bytes()
            before_lock = (ws / "Cargo.lock").read_bytes()
            for bad in ("v0.3.0", "0.3.0-rc.1", "0.3", ""):
                with self.assertRaisesRegex(ValueError, "semantic version"):
                    release.prepare(bad, repo_root=ws)
            self.assertEqual((ws / "Cargo.toml").read_bytes(), before_toml)
            self.assertEqual((ws / "Cargo.lock").read_bytes(), before_lock)

    # --- Issue #208 fixtures: 403 prompt reporting, lost response, delayed indexing,
    #     mismatched archive, partially published workspace ---

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="cio_super_secret_token_value")
    @patch("release.indexed", side_effect=[False, False])
    @patch("release.output", return_value="src/lib.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    def test_crates_403_fails_promptly_without_polling_or_token_leak(self, run, sleep, output, indexed):
        secret = "cio_super_secret_token_value"
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(
                ["cargo", "publish"],
                101,
                "",
                f"error: failed to publish to registry at https://crates.io\n"
                f"Caused by: the remote server responded with an error (status 403 Forbidden): "
                f"request rejected for token {secret}\n",
            ),
        ]
        captured_err = io.StringIO()
        with patch("sys.stderr", captured_err):
            with self.assertRaises(release.CratesAuthorizationError) as caught:
                release.publish("memoria-core")
        sleep.assert_not_called()
        # One pre-check in publish() + one final read-only check after 403 in upload().
        self.assertEqual(indexed.call_count, 2)
        message = str(caught.exception)
        self.assertIn("memoria-core", message)
        self.assertIn(release.VERSION, message)
        self.assertIn("cargo publish", message)
        self.assertIn("CARGO_REGISTRY_TOKEN", message)
        self.assertIn("does not identify which token restriction", message)
        self.assertNotIn(secret, message)
        self.assertNotIn(secret, captured_err.getvalue())
        self.assertIn("[REDACTED]", captured_err.getvalue())

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="cio_secret_concurrent")
    @patch("release.indexed", side_effect=[False, True])
    @patch("release.output", return_value="src/lib.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    def test_crates_403_accepts_concurrent_verified_publication_on_final_check(
        self, run, sleep, output, indexed
    ):
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(
                ["cargo", "publish"],
                101,
                "",
                "error: the remote server responded with an error (status 403 Forbidden)",
            ),
        ]
        with patch("sys.stderr", io.StringIO()):
            release.publish("memoria-core")
        sleep.assert_not_called()
        self.assertEqual(indexed.call_count, 2)

    def _http_404(self, url="https://index.crates.io"):
        err = urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        self.addCleanup(err.close)
        return err

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.output", return_value="src/lib.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    @patch("release.urllib.request.urlopen")
    def test_crates_lost_response_followed_by_valid_index_entry(
        self, fetch, run, sleep, output
    ):
        crate_bytes, cksum = build_crate_archive("memoria-core", release.VERSION)
        index_line = json.dumps({"vers": release.VERSION, "yanked": False, "cksum": cksum}).encode()
        fetch.side_effect = [
            # Pre-publish check: not yet indexed
            self._http_404(),
            # Poll 1 after lost response: still absent
            self._http_404(),
            # Poll 2: now present with valid archive matching checkout sources
            io.BytesIO(index_line),
            io.BytesIO(crate_bytes),
        ]
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(
                ["cargo", "publish"],
                101,
                "",
                "error: failed to publish: connection reset by peer before HTTP response",
            ),
        ]
        with patch("sys.stderr", io.StringIO()):
            release.publish("memoria-core")
        sleep.assert_called_once_with(release.POLL_INTERVAL_SECONDS)

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.output", return_value="src/lib.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    @patch("release.indexed", side_effect=[False, False, False, False, True])
    def test_crates_delayed_indexing_preserves_bounded_polling(
        self, indexed, run, sleep, output
    ):
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(["cargo", "publish"], 0, "Uploaded", ""),
        ]
        with patch("sys.stdout", io.StringIO()):
            release.publish("memoria-core")
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual(indexed.call_count, 5)

    @patch("release.upload")
    @patch("release.urllib.request.urlopen")
    def test_crates_mismatched_archive_checksum_and_sources_rejected(self, fetch, upload):
        # Case A: archive bytes do not match sparse index cksum
        crate_bytes, _ = build_crate_archive("memoria-core", release.VERSION)
        bad_entry = {"vers": release.VERSION, "yanked": False, "cksum": "0" * 64}
        fetch.side_effect = [io.BytesIO(json.dumps(bad_entry).encode()), io.BytesIO(crate_bytes)]
        with self.assertRaises(ValueError):
            release.publish("memoria-core")
        upload.assert_not_called()

        # Case B: archive cksum matches index, but source bytes differ from checkout
        tampered_bytes, tampered_cksum = build_crate_archive(
            "memoria-core",
            release.VERSION,
            source_override={"src/lib.rs": b"// tampered source\n"},
        )
        tampered_entry = {"vers": release.VERSION, "yanked": False, "cksum": tampered_cksum}
        fetch.side_effect = [
            io.BytesIO(json.dumps(tampered_entry).encode()),
            io.BytesIO(tampered_bytes),
        ]
        with self.assertRaises(ValueError):
            release.publish("memoria-core")
        upload.assert_not_called()

    @patch.dict(os.environ, CARGO_REGISTRY_TOKEN="fixture")
    @patch("release.output", return_value="src/main.rs")
    @patch("release.time.sleep")
    @patch("release.subprocess.run")
    @patch("release.urllib.request.urlopen")
    def test_crates_partially_published_workspace_skips_core_and_publishes_cli(
        self, fetch, run, sleep, output
    ):
        core_bytes, core_cksum = build_crate_archive("memoria-core", release.VERSION)
        core_entry = json.dumps({"vers": release.VERSION, "yanked": False, "cksum": core_cksum}).encode()
        cli_bytes, cli_cksum = build_crate_archive("memoria-ai", release.VERSION)
        cli_entry = json.dumps({"vers": release.VERSION, "yanked": False, "cksum": cli_cksum}).encode()

        # Step 1: publish("memoria-core") sees core already indexed -> skips upload completely
        fetch.side_effect = [io.BytesIO(core_entry), io.BytesIO(core_bytes)]
        release.publish("memoria-core")
        run.assert_not_called()

        # Step 2: publish("memoria-ai") verifies core indexed, sees CLI not yet indexed, uploads CLI
        fetch.side_effect = [
            io.BytesIO(core_entry),
            io.BytesIO(core_bytes),
            self._http_404(),
            io.BytesIO(cli_entry),
            io.BytesIO(cli_bytes),
        ]
        run.side_effect = [
            subprocess.CompletedProcess(["cargo", "publish", "--dry-run"], 0, "", ""),
            subprocess.CompletedProcess(["cargo", "publish"], 0, "Uploaded memoria-ai", ""),
        ]
        with patch("sys.stdout", io.StringIO()):
            release.publish("memoria-ai")
        self.assertEqual(run.call_count, 2)
        sleep.assert_not_called()

    # --- Issue #209 fixtures: signed tag authority verification & failure modes ---

    def test_gate_verifies_valid_signed_tag_and_records_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))
            _git(repo, "tag", "-s", "-m", "Release v0.2.0", "v0.2.0", fx["release_sha"])
            tag_oid = _git(repo, "rev-parse", "refs/tags/v0.2.0").stdout.strip()
            evidence_file = Path(tmp) / "evidence.json"

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with patch("sys.stdout", io.StringIO()) as out:
                    evidence = release.gate(
                        "v0.2.0",
                        policy_ref="origin/main",
                        expected_target=fx["release_sha"],
                        evidence_path=evidence_file,
                    )
            finally:
                os.chdir(prev_cwd)

            self.assertEqual(out.getvalue().strip(), fx["release_sha"])
            self.assertEqual(evidence["tag"], "v0.2.0")
            self.assertEqual(evidence["version"], "0.2.0")
            self.assertEqual(evidence["tag_object"], tag_oid)
            self.assertEqual(evidence["target_commit"], fx["release_sha"])
            self.assertEqual(evidence["signer"], "release-authority@example.invalid")
            self.assertEqual(evidence["policy_source"], "origin/main:packaging/release-allowed-signers")
            self.assertEqual(evidence["signature_status"], "verified")
            saved = json.loads(evidence_file.read_text(encoding="utf-8"))
            self.assertEqual(saved, evidence)

    def test_gate_rejects_unapproved_signer_even_if_working_tree_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            # Even if working tree adds the unapproved key, gate must use origin/main policy.
            (repo / "packaging" / "release-allowed-signers").write_text(
                f'rogue@example.invalid namespaces="git" {fx["unapproved_pub"]}\n',
                encoding="utf-8",
            )
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["unapproved_key"]))
            _git(repo, "tag", "-s", "-m", "Rogue release", "v0.2.0", fx["release_sha"])

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaisesRegex(ValueError, "unapproved signer"):
                    release.gate("v0.2.0", policy_ref="origin/main")
            finally:
                os.chdir(prev_cwd)

    def test_gate_rejects_invalid_and_unsigned_tag_signatures(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))
            _git(repo, "tag", "-s", "-m", "Release v0.2.0", "v0.2.0", fx["release_sha"])

            # Tamper the signed tag body while keeping the signature block intact.
            raw = _git(repo, "cat-file", "-p", "refs/tags/v0.2.0").stdout
            tampered = raw.replace("Release v0.2.0", "Tampered v0.2.0")
            bad_oid = subprocess.run(
                ["git", "hash-object", "-t", "tag", "-w", "--stdin"],
                cwd=repo,
                input=tampered,
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
            _git(repo, "update-ref", "refs/tags/v0.2.0", bad_oid)

            # Also create an unsigned annotated tag.
            _git(repo, "tag", "-a", "-m", "Unsigned", "v0.2.1", fx["release_sha"])

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaisesRegex(ValueError, "Invalid SSH signature"):
                    release.gate("v0.2.0", policy_ref="origin/main")
                with self.assertRaisesRegex(ValueError, "no SSH signature"):
                    release.gate("v0.2.1", policy_ref="origin/main")
            finally:
                os.chdir(prev_cwd)

    def test_gate_rejects_lightweight_tag_and_target_or_tag_substitution(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            # Lightweight tag pointing directly to commit
            _git(repo, "tag", "v0.2.0", fx["release_sha"])

            # Signed annotated tag whose embedded name is v0.2.9 but stored at refs/tags/v0.2.8
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))
            _git(repo, "tag", "-s", "-m", "Release v0.2.9", "v0.2.9", fx["release_sha"])
            signed_oid = _git(repo, "rev-parse", "refs/tags/v0.2.9").stdout.strip()
            _git(repo, "update-ref", "refs/tags/v0.2.8", signed_oid)

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaisesRegex(ValueError, "lightweight tags are rejected"):
                    release.gate("v0.2.0", policy_ref="origin/main")
                with self.assertRaisesRegex(ValueError, "Tag substitution detected"):
                    release.gate("v0.2.8", policy_ref="origin/main")
                with self.assertRaisesRegex(ValueError, "target mismatch"):
                    release.gate(
                        "v0.2.9",
                        policy_ref="origin/main",
                        expected_target="0" * 40,
                    )
            finally:
                os.chdir(prev_cwd)

    def test_gate_fails_closed_when_verification_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))
            _git(repo, "tag", "-s", "-m", "Release v0.2.0", "v0.2.0", fx["release_sha"])

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    release.gate(
                        "v0.2.0",
                        policy_ref="origin/main",
                        ssh_program=str(Path(tmp) / "missing-ssh-keygen"),
                    )
                with self.assertRaisesRegex(RuntimeError, "policy unavailable"):
                    release.gate("v0.2.0", policy_ref="refs/heads/nonexistent")
            finally:
                os.chdir(prev_cwd)

    def test_gate_checks_private_tree_note_only_and_version_after_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.2.0")
            repo = fx["repo"]
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))

            # Commit containing private store file
            (repo / "note-data").mkdir()
            (repo / "note-data" / "secret.md").write_text("private\n", encoding="utf-8")
            _git(repo, "add", "note-data/secret.md")
            _git(repo, "commit", "-m", "add private note")
            priv_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _git(repo, "update-ref", "refs/remotes/origin/main", priv_sha)
            _git(repo, "tag", "-s", "-m", "bad private", "v0.2.0", priv_sha)

            # Commit with non-package change only (docs/only.md)
            _git(repo, "rm", "-r", "note-data")
            (repo / "README.md").write_text("docs only\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "docs only")
            docs_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _git(repo, "update-ref", "refs/remotes/origin/main", docs_sha)
            _git(repo, "tag", "-s", "-m", "docs only", "v0.2.1", docs_sha)
            _git(repo, "tag", "-s", "-m", "version mismatch", "v0.9.9", fx["release_sha"])

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaisesRegex(ValueError, "private store"):
                    release.gate("v0.2.0", policy_ref="origin/main")
                with self.assertRaisesRegex(ValueError, "Tag/version mismatch"):
                    release.gate("v0.9.9", policy_ref="origin/main")
                # Fix tag/version match on docs_sha (version is 0.2.0) to hit No package change
                _git(repo, "tag", "-f", "-s", "-m", "docs only", "v0.2.0", docs_sha)
                with self.assertRaisesRegex(ValueError, "No package change"):
                    release.gate("v0.2.0", policy_ref="origin/main")
                for bad_tag in ("main", "v1.2.3-rc.1", "refs/tags/v1.2.3"):
                    with self.assertRaisesRegex(ValueError, "stable release tag"):
                        release.gate(bad_tag, policy_ref="origin/main")
            finally:
                os.chdir(prev_cwd)

    def test_documented_v011_tag_binding_when_present_in_repo(self):
        check = _git(".", "rev-parse", "--verify", "refs/tags/v0.1.1", check=False)
        if check.returncode != 0 or not shutil.which("ssh-keygen"):
            self.skipTest("v0.1.1 tag or ssh-keygen not available in test environment")
        evidence = release.verify_signed_tag(
            "v0.1.1",
            allowed_signers_file="packaging/release-allowed-signers",
        )
        self.assertEqual(evidence["tag_object"], "6c168e8f4338d635d3fadf3915003adc44093821")
        self.assertEqual(evidence["target_commit"], "bcaeaa747cb2665ce47af7cc3358edf155f4f270")
        self.assertEqual(evidence["signature_status"], "verified")

    # --- Issue #202 fixtures: Linux GLIBC symbol compatibility checks ---

    def test_glibc_check_accepts_debian_12_floor_and_orders_numerically(self):
        sample = """
Version needs section '.gnu.version_r' contains 1 entry:
  0x0000: Version: 1  File: libc.so.6  Cnt: 5
  0x0010:   Name: GLIBC_2.2.5  Flags: none  Version: 2
  0x0020:   Name: GLIBC_2.9    Flags: none  Version: 3
  0x0030:   Name: GLIBC_2.17   Flags: none  Version: 4
  0x0040:   Name: GLIBC_2.34   Flags: none  Version: 5
  0x0050:   Name: GLIBC_2.36   Flags: none  Version: 6
"""
        report = release.verify_linux_binary_glibc("memoria", max_glibc="2.36", readelf_output=sample)
        self.assertTrue(report["compatible"])
        self.assertEqual(report["max_required_glibc"], "2.36")
        self.assertEqual(report["glibc_versions"], ["2.2.5", "2.9", "2.17", "2.34", "2.36"])

    def test_glibc_check_rejects_glibc_239_private_and_missing_symbols(self):
        v011_sample = """
Version needs section '.gnu.version_r' contains 1 entry:
  0x0010:   Name: GLIBC_2.17  Flags: none  Version: 2
  0x0020:   Name: GLIBC_2.34  Flags: none  Version: 3
  0x0030:   Name: GLIBC_2.39  Flags: none  Version: 4
"""
        with self.assertRaisesRegex(ValueError, "GLIBC_2.39.*GLIBC_2.36"):
            release.verify_linux_binary_glibc("memoria", max_glibc="2.36", readelf_output=v011_sample)

        private_sample = "  0x0010:   Name: GLIBC_2.17\n  0x0020:   Name: GLIBC_PRIVATE\n"
        with self.assertRaisesRegex(ValueError, "GLIBC_PRIVATE"):
            release.verify_linux_binary_glibc("memoria", max_glibc="2.36", readelf_output=private_sample)

        with self.assertRaisesRegex(ValueError, "No GLIBC_\\* symbol versions"):
            release.verify_linux_binary_glibc("memoria", max_glibc="2.36", readelf_output="")

    def test_release_workflow_force_refreshes_existing_tag_ref_after_full_checkout(self):
        import re

        workflow = Path(".github/workflows/release.yml").read_text(encoding="utf-8")
        tag_fetch_lines = [
            line.strip()
            for line in workflow.splitlines()
            if "git fetch" in line and "refs/tags/$TAG:refs/tags/$TAG" in line
        ]
        self.assertGreaterEqual(
            len(tag_fetch_lines),
            2,
            f"Expected tag fetch steps in both plan and release jobs, found {tag_fetch_lines!r}",
        )
        for line in tag_fetch_lines:
            has_force = bool(re.search(r"(?:^|\s)(?:--force|-f)(?:\s|$)", line)) or (
                "+refs/tags/$TAG:refs/tags/$TAG" in line
            )
            self.assertTrue(
                has_force,
                f"Tag fetch after fetch-depth: 0 checkout must use --force or +refspec to avoid Git 2.20+ tag clobber rejection: {line!r}",
            )

        main_fetch_lines = [
            line.strip()
            for line in workflow.splitlines()
            if "git fetch" in line and "refs/remotes/origin/main" in line
        ]
        self.assertGreaterEqual(len(main_fetch_lines), 1)
        for line in main_fetch_lines:
            has_force = bool(re.search(r"(?:^|\s)(?:--force|-f)(?:\s|$)", line)) or (
                "+refs/heads/main:refs/remotes/origin/main" in line
            )
            self.assertTrue(has_force, f"Main ref refresh should use --force or +refspec: {line!r}")

        # Exercise the real Git 2.20+ tag-clobber scenario in a disposable clone with existing tag.
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.3.0")
            repo = fx["repo"]
            _git(repo, "config", "gpg.format", "ssh")
            _git(repo, "config", "user.signingkey", str(fx["approved_key"]))
            _git(repo, "tag", "-s", "-m", "Release v0.3.0", "v0.3.0", fx["release_sha"])
            expected_tag_oid = _git(repo, "rev-parse", "refs/tags/v0.3.0").stdout.strip()

            bare = Path(tmp) / "origin.git"
            _git(tmp, "clone", "--bare", str(repo), str(bare))
            checkout = Path(tmp) / "checkout"
            _git(tmp, "clone", str(bare), str(checkout))

            # Simulate an already-present local tag ref with a different OID (e.g., lightweight
            # tag or stale local ref after full checkout) triggering Git 2.20+ tag-clobber rejection.
            _git(checkout, "update-ref", "refs/tags/v0.3.0", fx["release_sha"])
            non_force = _git(
                checkout,
                "fetch",
                "--no-tags",
                "origin",
                "refs/tags/v0.3.0:refs/tags/v0.3.0",
                check=False,
            )
            self.assertNotEqual(non_force.returncode, 0)
            self.assertIn("would clobber existing tag", non_force.stderr)

            # Force-refreshing main and the existing tag succeeds (both when differing and when already current)
            # and restores the exact signed annotated tag verified by release.gate().
            _git(checkout, "fetch", "--no-tags", "--force", "origin", "refs/heads/main:refs/remotes/origin/main")
            _git(checkout, "fetch", "--no-tags", "--force", "origin", "refs/tags/v0.3.0:refs/tags/v0.3.0")
            _git(checkout, "fetch", "--no-tags", "--force", "origin", "refs/tags/v0.3.0:refs/tags/v0.3.0")
            self.assertEqual(_git(checkout, "rev-parse", "refs/tags/v0.3.0").stdout.strip(), expected_tag_oid)

            prev_cwd = os.getcwd()
            try:
                os.chdir(checkout)
                evidence = release.gate("v0.3.0", policy_ref="origin/main", expected_target=fx["release_sha"])
            finally:
                os.chdir(prev_cwd)
            self.assertEqual(evidence["tag_object"], expected_tag_oid)
            self.assertEqual(evidence["target_commit"], fx["release_sha"])
            self.assertEqual(evidence["signature_status"], "verified")

    # --- Automated release-plz cuts, GitHub App release gate, cascade emission & release-only PR validation ---

    def test_gate_allow_github_app_release_accepts_lightweight_and_annotated_tags_while_preserving_ssh_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.3.1")
            repo = fx["repo"]
            # Lightweight tag (as cut via GitHub API by release-plz)
            _git(repo, "tag", "v0.3.1", fx["release_sha"])

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                # Default strict mode MUST still reject lightweight tags.
                with self.assertRaisesRegex(ValueError, "lightweight tags are rejected"):
                    release.gate("v0.3.1", policy_ref="origin/main")

                evidence_file = Path(tmp) / "app-evidence.json"
                with patch("sys.stdout", io.StringIO()):
                    evidence = release.gate(
                        "v0.3.1",
                        policy_ref="origin/main",
                        expected_target=fx["release_sha"],
                        evidence_path=evidence_file,
                        allow_github_app_release=True,
                    )
                self.assertEqual(evidence["tag"], "v0.3.1")
                self.assertEqual(evidence["version"], "0.3.1")
                self.assertEqual(evidence["tag_object"], fx["release_sha"])
                self.assertEqual(evidence["target_commit"], fx["release_sha"])
                self.assertEqual(evidence["signer"], "github-app-release")
                self.assertEqual(evidence["policy_source"], "workflow:release-cut")
                self.assertEqual(evidence["signature_status"], "github_app_release")
                self.assertEqual(json.loads(evidence_file.read_text(encoding="utf-8")), evidence)

                # Unsigned annotated tag is rejected by default SSH gate, accepted with allow_github_app_release=True.
                _git(repo, "tag", "-f", "-a", "-m", "Release v0.3.1", "v0.3.1", fx["release_sha"])
                ann_oid = _git(repo, "rev-parse", "refs/tags/v0.3.1").stdout.strip()
                with self.assertRaisesRegex(ValueError, "no SSH signature"):
                    release.gate("v0.3.1", policy_ref="origin/main")
                with patch("sys.stdout", io.StringIO()):
                    ann_evidence = release.gate(
                        "v0.3.1",
                        policy_ref="origin/main",
                        allow_github_app_release=True,
                    )
                self.assertEqual(ann_evidence["tag_object"], ann_oid)
                self.assertEqual(ann_evidence["target_commit"], fx["release_sha"])
                self.assertEqual(ann_evidence["signature_status"], "github_app_release")
            finally:
                os.chdir(prev_cwd)

    def test_gate_allow_github_app_release_enforces_ancestry_pin_private_and_substitution(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = _create_signed_tag_fixture_repo(tmp, version="0.3.1")
            repo = fx["repo"]

            # 1. Commit not on origin/main
            _git(repo, "checkout", "-b", "side-branch")
            (repo / "src" / "main.rs").write_text('fn main() { println!("rogue"); }\n', encoding="utf-8")
            _git(repo, "add", "src/main.rs")
            _git(repo, "commit", "-m", "side commit")
            side_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _git(repo, "tag", "v0.3.1", side_sha)

            # 2. Tag substitution on annotated tag
            _git(repo, "checkout", "main")
            _git(repo, "tag", "-a", "-m", "Release v0.3.9", "v0.3.9", fx["release_sha"])
            sub_oid = _git(repo, "rev-parse", "refs/tags/v0.3.9").stdout.strip()
            _git(repo, "update-ref", "refs/tags/v0.3.8", sub_oid)

            # 3. Private note-data commit on origin/main
            (repo / "note-data").mkdir()
            (repo / "note-data" / "secret.md").write_text("private\n", encoding="utf-8")
            _git(repo, "add", "note-data/secret.md")
            _git(repo, "commit", "-m", "leak private")
            priv_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _git(repo, "update-ref", "refs/remotes/origin/main", priv_sha)
            _git(repo, "tag", "v0.3.2", priv_sha)

            # 4. Loose memoria-core pin on origin/main
            _git(repo, "rm", "-r", "note-data")
            bad_cargo = (repo / "Cargo.toml").read_text(encoding="utf-8").replace('"=0.3.1"', '"0.3.1"')
            (repo / "Cargo.toml").write_text(bad_cargo, encoding="utf-8")
            _git(repo, "add", "Cargo.toml")
            _git(repo, "commit", "-m", "loose pin")
            loose_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            _git(repo, "update-ref", "refs/remotes/origin/main", loose_sha)
            _git(repo, "tag", "v0.3.3", loose_sha)

            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaises(subprocess.CalledProcessError):
                    release.gate("v0.3.1", policy_ref="origin/main", allow_github_app_release=True)
                with self.assertRaisesRegex(ValueError, "Tag substitution detected"):
                    release.gate("v0.3.8", policy_ref="origin/main", allow_github_app_release=True)
                with self.assertRaisesRegex(ValueError, "private store"):
                    release.gate("v0.3.2", policy_ref="origin/main", allow_github_app_release=True)
                # Tag/version mismatch on v0.3.3 vs Cargo.toml 0.3.1
                with self.assertRaisesRegex(ValueError, "Tag/version mismatch"):
                    release.gate("v0.3.3", policy_ref="origin/main", allow_github_app_release=True)
                # Exact tag/version match with loose pin must fail check_core_pin
                _git(repo, "tag", "-f", "v0.3.1", loose_sha)
                with self.assertRaisesRegex(ValueError, "exact workspace core"):
                    release.gate("v0.3.1", policy_ref="origin/main", allow_github_app_release=True)
                # Expected target mismatch
                with self.assertRaisesRegex(ValueError, "target mismatch"):
                    release.gate(
                        "v0.3.1",
                        policy_ref="origin/main",
                        expected_target="0" * 40,
                        allow_github_app_release=True,
                    )
            finally:
                os.chdir(prev_cwd)

    def test_release_plz_config_and_release_workflows_invariants(self):
        import re
        import tomllib

        release_toml = tomllib.loads(Path(".github/release.toml").read_text(encoding="utf-8"))
        ws = release_toml["workspace"]
        self.assertTrue(ws["changelog_update"])
        self.assertEqual(ws["changelog_path"], "CHANGELOG.md")
        self.assertEqual(ws["git_tag_name"], "v{{ version }}")
        self.assertEqual(ws["pr_labels"], ["release"])
        self.assertTrue(ws["allow_dirty"])
        self.assertFalse(ws["release_always"])

        packages = {pkg["name"]: pkg for pkg in release_toml["package"]}
        self.assertEqual(set(packages), {"memoria-core", "memoria-ai"})
        self.assertEqual(packages["memoria-core"]["version_group"], "memoria")
        self.assertEqual(packages["memoria-ai"]["version_group"], "memoria")
        self.assertTrue(packages["memoria-core"]["publish"])
        self.assertFalse(packages["memoria-core"]["git_tag_enable"])
        self.assertFalse(packages["memoria-core"]["git_release_enable"])
        self.assertTrue(packages["memoria-ai"]["publish"])
        self.assertTrue(packages["memoria-ai"]["git_tag_enable"])
        self.assertTrue(packages["memoria-ai"]["git_release_enable"])
        self.assertTrue(packages["memoria-ai"]["git_release_draft"])

        release_cut = Path(".github/workflows/release-cut.yml").read_text(encoding="utf-8")
        for needle in (
            "release_pr_only:",
            "CASCADE_APP_ID",
            "CASCADE_APP_PRIVATE_KEY",
            "GH_APP_ID",
            "GH_APP_PRIVATE_KEY",
            "github.token",
            "release-plz/action@v0.5",
            "config: .github/release.toml",
            "CARGO_REGISTRY_TOKEN",
            "uses: ./.github/workflows/release.yml",
            "allow_github_app_release: true",
        ):
            self.assertIn(needle, release_cut, msg=f"release-cut.yml missing {needle!r}")

        release_yml = Path(".github/workflows/release.yml").read_text(encoding="utf-8")
        for needle in (
            "workflow_call:",
            "allow_github_app_release:",
            "--allow-github-app-release",
            'if [[ "$EVENT_NAME" == "push" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then',
            "emit-release-cascade:",
            "needs: [plan, release, crates]",
            "id: token_decapod",
            "id: token_darkmatter",
            "id: token_homebrew_tap",
            "continue-on-error: true",
            "repositories: decapod",
            "repositories: darkmatter",
            "repositories: homebrew-tap",
            "DecapodLabs/decapod",
            "DecapodLabs/darkmatter",
            "DecapodLabs/homebrew-tap",
            "upstream-release-published",
            "skipped_unconfigured",
            "CASCADE_APP_ID",
            "GH_APP_ID",
        ):
            self.assertIn(needle, release_yml, msg=f"release.yml missing {needle!r}")
        # Must NOT batch all three targets into a single create-github-app-token call
        # (a missing App installation on darkmatter/homebrew-tap would HTTP-422 decapod too).
        self.assertNotIn(
            "repositories: |\n            decapod\n            darkmatter\n            homebrew-tap",
            release_yml,
        )
        self.assertNotIn('if [[ "$EVENT_NAME" == "push" ]]; then', release_yml)

        decapod_validate = Path(".github/workflows/decapod-validate.yml").read_text(encoding="utf-8")
        for needle in (
            "release_only=",
            "release-plz-*|release-please--*",
            "cascade/deps-upgrade)",
            "Cargo.toml|crates/memoria-core/Cargo.toml|Cargo.lock|CHANGELOG.md",
            "crates/memoria-core/Cargo.toml|Cargo.lock",
            "git diff --exit-code \"${CHANGE_BASE}\" \"${CHANGE_HEAD}\" -- .decapod AGENTS.md CLAUDE.md CODEX.md GEMINI.md",
            "cargo test --locked",
            "python3 -m unittest discover -s packaging -v",
            "CHANGE_EVENT: ${{ github.event_name }}",
            "DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES: ${{ github.event_name == 'push' && '1' || '' }}",
        ):
            self.assertIn(needle, decapod_validate, msg=f"decapod-validate.yml missing {needle!r}")
        self.assertNotIn(
            "steps.classify.outputs.release_only == 'true' && 'push'",
            decapod_validate,
            msg="decapod-validate.yml must never spoof CHANGE_EVENT=push on a pull_request event",
        )

        # Security invariant: never interpolate untrusted inputs or event payloads inside run: blocks.
        for wf_path in (
            Path(".github/workflows/release-cut.yml"),
            Path(".github/workflows/release.yml"),
            Path(".github/workflows/decapod-validate.yml"),
        ):
            wf_text = wf_path.read_text(encoding="utf-8")
            for line in wf_text.splitlines():
                stripped = line.strip()
                if "${{ inputs." in stripped or "${{ github.event." in stripped:
                    self.assertRegex(
                        stripped,
                        r"^(?:[A-Z0-9_]+:|ref:|concurrency:|if:)",
                        msg=f"Unsafe inline expression in {wf_path.name}: {line!r}",
                    )

    def test_release_and_dependency_workflows_retain_full_governance(self):
        workflow = Path(".github/workflows/decapod-validate.yml").read_text(encoding="utf-8")
        steps = {}
        for block in workflow.split("\n      - name: ")[1:]:
            name, _, body = block.partition("\n")
            steps[name] = body

        # A generated change can pass the file allowlist while inheriting a
        # stale review. Enforce the same change context on both sides of merge.
        non_data = "if: steps.classify.outputs.data_only != 'true'"
        for step in ("Fetch full history only for full governance validation", "Decapod Validate"):
            self.assertEqual(steps[step].strip().splitlines()[0], non_data, step)
        self.assertEqual(
            steps["Ensure no spec or entrypoint drift"].strip().splitlines()[0],
            non_data + " && github.event_name == 'pull_request'",
        )
        validate = steps["Decapod Validate"]
        for expected in (
            "CHANGE_EVENT: ${{ github.event_name }}",
            "CHANGE_BASE: ${{ github.event.pull_request.base.sha || github.event.before }}",
            "CHANGE_HEAD: ${{ github.event.pull_request.head.sha || github.sha }}",
            "DECAPOD_VALIDATE_REQUIRE_CHANGE_CONTEXT: 1",
            "decapod validate --refresh-specs",
        ):
            self.assertIn(expected, [line.strip() for line in validate.splitlines()])
        for step in (
            "Verify governance and entrypoints untouched (verified release-only PR)",
            "Verify Rust and packaging tests (verified release-only PR)",
        ):
            self.assertEqual(
                steps[step].strip().splitlines()[0],
                "if: steps.classify.outputs.release_only == 'true'",
            )

    def test_decapod_validate_release_only_classifier_positive_and_negative_controls(self):
        wf_lines = Path(".github/workflows/decapod-validate.yml").read_text(encoding="utf-8").splitlines()
        classify_idx = next(i for i, line in enumerate(wf_lines) if "id: classify" in line)
        run_idx = next(i for i in range(classify_idx, len(wf_lines)) if wf_lines[i].strip() == "run: |")
        script_lines = []
        for line in wf_lines[run_idx + 1:]:
            if line.startswith("          "):
                script_lines.append(line[10:])
            elif line.strip() == "":
                script_lines.append("")
            else:
                break
        classify_script = "\n".join(script_lines) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Classifier Fixture")
            _git(repo, "config", "user.email", "ci@example.invalid")
            _git(repo, "config", "commit.gpgsign", "false")
            (repo / "crates" / "memoria-core").mkdir(parents=True)
            (repo / "src").mkdir()
            (repo / "Cargo.toml").write_text('version = "0.3.0"\n', encoding="utf-8")
            (repo / "crates" / "memoria-core" / "Cargo.toml").write_text('version = "0.3.0"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text("lock = 1\n", encoding="utf-8")
            (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit 1: strictly release-only allowlisted files
            (repo / "Cargo.toml").write_text('version = "0.3.1"\n', encoding="utf-8")
            (repo / "crates" / "memoria-core" / "Cargo.toml").write_text('version = "0.3.1"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text("lock = 2\n", encoding="utf-8")
            (repo / "CHANGELOG.md").write_text("## 0.3.1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: release v0.3.1")
            release_only_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit 2: release files + source file (must NOT classify as release_only)
            (repo / "src" / "main.rs").write_text("fn main() { println!(\"changed\"); }\n", encoding="utf-8")
            _git(repo, "add", "src/main.rs")
            _git(repo, "commit", "-m", "add code change")
            mixed_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Branch from base for cascade/deps-upgrade fixtures
            _git(repo, "checkout", "-b", "cascade-fixtures", base_sha)
            # Commit 3: cascade touching ONLY crates/memoria-core/Cargo.toml (100644 M)
            (repo / "crates" / "memoria-core" / "Cargo.toml").write_text('version = "0.3.0"\ndactyl-db = "=0.31.0"\n', encoding="utf-8")
            _git(repo, "add", "crates/memoria-core/Cargo.toml")
            _git(repo, "commit", "-m", "fix(deps): upgrade dactyl-db core manifest only")
            cascade_manifest_only_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit 4: cascade touching crates/memoria-core/Cargo.toml AND Cargo.lock (both 100644 M)
            (repo / "Cargo.lock").write_text("lock = 3\n", encoding="utf-8")
            _git(repo, "add", "Cargo.lock")
            _git(repo, "commit", "-m", "fix(deps): upgrade dactyl-db manifest and lock")
            cascade_both_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit 5: cascade deleting Cargo.lock (status D -> MUST fail closed)
            _git(repo, "rm", "Cargo.lock")
            _git(repo, "commit", "-m", "delete lock")
            cascade_delete_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit 6: cascade changing file mode to 100755 (MUST fail closed)
            _git(repo, "checkout", "-b", "cascade-exec-fixture", base_sha)
            (repo / "crates" / "memoria-core" / "Cargo.toml").write_text('version = "0.3.0"\ndactyl-db = "=0.31.0"\n', encoding="utf-8")
            os.chmod(repo / "crates" / "memoria-core" / "Cargo.toml", 0o755)
            _git(repo, "add", "crates/memoria-core/Cargo.toml")
            _git(repo, "commit", "-m", "chmod manifest")
            cascade_exec_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            def run_classify(event_name, head_ref, labels_json, head_sha):
                gh_out = Path(tmp) / "github_output.txt"
                gh_out.write_text("", encoding="utf-8")
                env = dict(
                    os.environ,
                    GITHUB_OUTPUT=str(gh_out),
                    EVENT_NAME=event_name,
                    PR_HEAD_REF=head_ref,
                    PR_LABELS_JSON=labels_json,
                    CHANGE_BASE=base_sha,
                    CHANGE_HEAD=head_sha,
                )
                proc = subprocess.run(
                    ["bash", "-c", classify_script],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc.returncode, 0)
                return dict(
                    item.split("=", 1)
                    for item in gh_out.read_text(encoding="utf-8").splitlines()
                    if "=" in item
                )

            # Positive controls (release-plz / release-please / release label)
            self.assertEqual(
                run_classify("pull_request", "release-plz-2026-12-25", "[]", release_only_sha),
                {"data_only": "false", "release_only": "true"},
            )
            self.assertEqual(
                run_classify("pull_request", "release-please--branches--main", "[]", release_only_sha),
                {"data_only": "false", "release_only": "true"},
            )
            self.assertEqual(
                run_classify("pull_request", "chore/manual-release", '["release"]', release_only_sha),
                {"data_only": "false", "release_only": "true"},
            )

            # Positive controls (verified cascade/deps-upgrade PRs)
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", cascade_manifest_only_sha),
                {"data_only": "false", "release_only": "true"},
            )
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", cascade_both_sha),
                {"data_only": "false", "release_only": "true"},
            )

            # Negative controls (release-plz & generic branches)
            self.assertEqual(
                run_classify("pull_request", "release-plz-2026-12-25", '["release"]', mixed_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("pull_request", "feat/deps-bump", "[]", release_only_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("push", "release-plz-2026-12-25", '["release"]', release_only_sha),
                {"data_only": "false", "release_only": "false"},
            )

            # Negative controls (cascade/deps-upgrade fail-closed invariants)
            # Must NOT touch root Cargo.toml / CHANGELOG.md (even if release label is set)
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", release_only_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", '["release"]', release_only_sha),
                {"data_only": "false", "release_only": "false"},
            )
            # Must NOT touch source files, delete files, or alter mode away from 100644
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", mixed_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", cascade_delete_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade", "[]", cascade_exec_sha),
                {"data_only": "false", "release_only": "false"},
            )
            # Must NOT accept spoofed branch prefixes or push events
            self.assertEqual(
                run_classify("pull_request", "cascade/deps-upgrade-spoof", "[]", cascade_both_sha),
                {"data_only": "false", "release_only": "false"},
            )
            self.assertEqual(
                run_classify("push", "cascade/deps-upgrade", "[]", cascade_both_sha),
                {"data_only": "false", "release_only": "false"},
            )

    def test_release_plan_expected_target_guard_for_workflow_call_vs_tag_push(self):
        wf_lines = Path(".github/workflows/release.yml").read_text(encoding="utf-8").splitlines()
        guard_line = next(
            line.strip()
            for line in wf_lines
            if 'EVENT_NAME' in line and 'GITHUB_REF_TYPE' in line and 'if [[' in line
        )
        script = (
            "set -euo pipefail\n"
            "gate_args=(gate v0.5.0)\n"
            f"{guard_line}\n"
            '  gate_args+=(--expected-target "$GITHUB_SHA")\n'
            "fi\n"
            'printf "%s\\n" "${gate_args[@]}"\n'
        )

        # workflow_call from release-cut.yml inherits EVENT_NAME=push on branch main (GITHUB_REF_TYPE=branch):
        # MUST NOT bind --expected-target to the merge commit SHA.
        proc_branch = subprocess.run(
            ["bash", "-c", script],
            env=dict(os.environ, EVENT_NAME="push", GITHUB_REF_TYPE="branch", GITHUB_SHA="a" * 40),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertNotIn("--expected-target", proc_branch.stdout)

        # Direct tag push (EVENT_NAME=push, GITHUB_REF_TYPE=tag):
        # MUST bind --expected-target to GITHUB_SHA.
        proc_tag = subprocess.run(
            ["bash", "-c", script],
            env=dict(os.environ, EVENT_NAME="push", GITHUB_REF_TYPE="tag", GITHUB_SHA="b" * 40),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("--expected-target", proc_tag.stdout)
        self.assertIn("b" * 40, proc_tag.stdout)

    def test_emit_release_cascade_per_target_dispatch_and_optional_notices(self):
        import http.server
        import threading

        wf_lines = Path(".github/workflows/release.yml").read_text(encoding="utf-8").splitlines()
        dispatch_idx = next(i for i, line in enumerate(wf_lines) if "id: dispatch" in line)
        run_idx = next(i for i in range(dispatch_idx, len(wf_lines)) if wf_lines[i].strip() == "run: |")
        script_lines = []
        for line in wf_lines[run_idx + 1:]:
            if line.startswith("          "):
                script_lines.append(line[10:])
            elif line.strip() == "":
                script_lines.append("")
            else:
                break
        dispatch_script = "\n".join(script_lines) + "\n"

        received = []
        status_by_path = {}

        class MockGitHubApi(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                received.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "payload": json.loads(raw),
                    }
                )
                code = status_by_path.get(self.path, 204)
                self.send_response(code)
                self.end_headers()
                if code >= 400:
                    self.wfile.write(f"error {code}".encode("utf-8"))

            def log_message(self, format, *args):  # noqa: A002
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), MockGitHubApi)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        api_base = f"http://127.0.0.1:{server.server_port}"

        def run_dispatch(**extra_env):
            with tempfile.TemporaryDirectory() as tmp:
                summary = Path(tmp) / "summary.md"
                summary.write_text("", encoding="utf-8")
                env = dict(
                    os.environ,
                    GITHUB_API_URL=api_base,
                    GITHUB_STEP_SUMMARY=str(summary),
                    CRED_SOURCE="cascade_app",
                    TOKEN_DECAPOD="",
                    TOKEN_DECAPOD_OUTCOME="skipped",
                    TOKEN_DARKMATTER="",
                    TOKEN_DARKMATTER_OUTCOME="skipped",
                    TOKEN_HOMEBREW_TAP="",
                    TOKEN_HOMEBREW_TAP_OUTCOME="skipped",
                    EVENT_NAME="push",
                    RELEASE_TAG="v0.5.1",
                    TARGET_COMMIT="c" * 40,
                    RUN_ID="12345",
                )
                env.update(extra_env)
                proc = subprocess.run(
                    ["bash", "-c", dispatch_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                return proc.returncode, proc.stdout, proc.stderr, summary.read_text(encoding="utf-8")

        try:
            # 1. Unconfigured App credentials -> skipped_unconfigured, exit 0, zero requests.
            received.clear()
            status_by_path.clear()
            rc, _, _, summary = run_dispatch(CRED_SOURCE="none")
            self.assertEqual(rc, 0)
            self.assertEqual(received, [])
            self.assertIn("skipped_unconfigured", summary)

            # 2. Required decapod token minted, darkmatter/homebrew-tap unavailable (HTTP 422 on mint) ->
            #    dispatches to decapod cleanly, exits 0, writes optional notices in summary!
            received.clear()
            status_by_path.clear()
            rc, stdout, stderr, summary = run_dispatch(
                CRED_SOURCE="cascade_app",
                TOKEN_DECAPOD="tok-decapod",
                TOKEN_DECAPOD_OUTCOME="success",
                TOKEN_DARKMATTER="",
                TOKEN_DARKMATTER_OUTCOME="failure",
                TOKEN_HOMEBREW_TAP="",
                TOKEN_HOMEBREW_TAP_OUTCOME="failure",
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["path"], "/repos/DecapodLabs/decapod/dispatches")
            self.assertEqual(received[0]["auth"], "Bearer tok-decapod")
            self.assertEqual(received[0]["payload"]["event_type"], "upstream-release-published")
            self.assertEqual(received[0]["payload"]["client_payload"]["tag"], "v0.5.1")
            self.assertEqual(received[0]["payload"]["client_payload"]["version"], "0.5.1")
            self.assertIn("dispatched (HTTP 204)", summary)
            self.assertIn("Optional Target Notices", summary)
            self.assertIn("DecapodLabs/darkmatter", summary)
            self.assertIn("DecapodLabs/homebrew-tap", summary)
            self.assertIn("::notice::", stdout)

            # 3. All 3 tokens minted -> dispatches to all 3 targets using each target's own token.
            received.clear()
            status_by_path.clear()
            rc, _, stderr, summary = run_dispatch(
                CRED_SOURCE="gh_app",
                TOKEN_DECAPOD="tok-d",
                TOKEN_DECAPOD_OUTCOME="success",
                TOKEN_DARKMATTER="tok-m",
                TOKEN_DARKMATTER_OUTCOME="success",
                TOKEN_HOMEBREW_TAP="tok-h",
                TOKEN_HOMEBREW_TAP_OUTCOME="success",
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertEqual(
                [(r["path"], r["auth"]) for r in received],
                [
                    ("/repos/DecapodLabs/decapod/dispatches", "Bearer tok-d"),
                    ("/repos/DecapodLabs/darkmatter/dispatches", "Bearer tok-m"),
                    ("/repos/DecapodLabs/homebrew-tap/dispatches", "Bearer tok-h"),
                ],
            )
            self.assertNotIn("Optional Target Notices", summary)

            # 4. Required decapod token mint failed when App creds are configured -> job MUST fail (exit 1).
            received.clear()
            status_by_path.clear()
            rc, _, stderr, summary = run_dispatch(
                CRED_SOURCE="cascade_app",
                TOKEN_DECAPOD="",
                TOKEN_DECAPOD_OUTCOME="failure",
                TOKEN_DARKMATTER="tok-m",
                TOKEN_DARKMATTER_OUTCOME="success",
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error::", stderr)
            self.assertIn("App token unavailable", summary)
            self.assertEqual([r["path"] for r in received], ["/repos/DecapodLabs/darkmatter/dispatches"])

            # 5. Required decapod HTTP 500 -> job MUST fail (exit 1).
            received.clear()
            status_by_path.clear()
            status_by_path["/repos/DecapodLabs/decapod/dispatches"] = 500
            rc, _, stderr, summary = run_dispatch(
                CRED_SOURCE="cascade_app",
                TOKEN_DECAPOD="tok-d",
                TOKEN_DECAPOD_OUTCOME="success",
            )
            self.assertEqual(rc, 1)
            self.assertIn("HTTP 500", stderr)
            self.assertIn("failed (HTTP 500)", summary)

            # 6. Required decapod succeeds (204), optional darkmatter returns HTTP 403 -> exit 0 with notice.
            received.clear()
            status_by_path.clear()
            status_by_path["/repos/DecapodLabs/darkmatter/dispatches"] = 403
            rc, _, stderr, summary = run_dispatch(
                CRED_SOURCE="cascade_app",
                TOKEN_DECAPOD="tok-d",
                TOKEN_DECAPOD_OUTCOME="success",
                TOKEN_DARKMATTER="tok-m",
                TOKEN_DARKMATTER_OUTCOME="success",
            )
            self.assertEqual(rc, 0)
            self.assertIn("::warning::", stderr)
            self.assertIn("Optional Target Notices", summary)
            self.assertIn("HTTP 403", summary)
        finally:
            server.shutdown()
            server.server_close()
