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
