import io
import json
import urllib.error
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release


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
        release.publish("memoria-core")
        sleep.assert_called_once()
        self.assertEqual(run.call_count, 2)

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
    def test_retry_after_core_pins_dependency_and_restores_checkout(self, upload, indexed):
        import tomllib

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "Cargo.toml")
            original = Path("Cargo.toml").read_text()
            path.write_text(original)

            def fail_after_packaging(package, token, extra):
                spec = tomllib.loads(path.read_text())["dependencies"]["memoria-core"]
                self.assertEqual(spec["version"], "=" + release.VERSION)
                self.assertEqual(package, "memoria-ai")
                raise TimeoutError("upload interrupted")

            upload.side_effect = fail_after_packaging
            with patch("release.Path", return_value=path):
                with self.assertRaisesRegex(TimeoutError, "upload interrupted"):
                    release.publish("memoria-ai")
            self.assertEqual(path.read_text(), original)
            self.assertEqual([call.args[0] for call in indexed.call_args_list],
                             ["memoria-core", "memoria-ai"])

    @patch("release.subprocess.run")
    @patch("release.output")
    def test_release_rejects_private_tree_and_note_only_tag(self, output, run):
        output.side_effect = ["commit", "note-data/notes.txt"]
        with self.assertRaisesRegex(ValueError, "private store"):
            release.gate(release.TAG)
        output.side_effect = ["commit", "", Path("Cargo.toml").read_text(), "note-data/deleted"]
        with self.assertRaisesRegex(ValueError, "No package change"):
            release.gate(release.TAG)
