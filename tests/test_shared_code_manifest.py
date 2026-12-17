"""Guard against silent divergence of code copied across the Hunter suite.

``hunter_common.py`` and ``hunter_bridge.py`` are duplicated in every Hunter
repository instead of being installed from a shared package (local-first,
clone-and-run). This test runs in the existing CI (``unittest discover``),
so no workflow change is needed. It fails when a shared file changes without
the manifest being updated in the same commit, which forces any change to be
a conscious, suite-wide decision: update the canonical hash in every
repository, or record a known divergence with a reason.

Hashes are SHA-256 over the file bytes with CRLF normalised to LF, so a
Windows checkout does not produce a false divergence.
"""

import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHARED_FILES = {"hunter_common.py", "hunter_bridge.py"}


def normalised_sha256(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


class SharedCodeManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(
            (ROOT / "shared_code_manifest.json").read_text(encoding="utf-8"))

    def test_manifest_covers_exactly_the_shared_files(self):
        self.assertEqual(self.manifest["schema_version"], 1)
        self.assertEqual(set(self.manifest["files"]), SHARED_FILES)

    def test_shared_files_match_manifest(self):
        for name, entry in sorted(self.manifest["files"].items()):
            with self.subTest(file=name):
                actual = normalised_sha256(ROOT / name)
                self.assertEqual(
                    actual, entry["local_sha256"],
                    f"{name} changed without updating shared_code_manifest.json; "
                    "if the change is intended for the whole suite, propagate it "
                    "to every Hunter repository and update the canonical hash "
                    "in each manifest in the same round of changes.")
                if entry["status"] == "canonical":
                    self.assertEqual(entry["local_sha256"],
                                     entry["canonical_sha256"])
                elif entry["status"] == "known-divergence":
                    self.assertNotEqual(entry["local_sha256"],
                                        entry["canonical_sha256"])
                    self.assertTrue(entry["note"].strip(),
                                    "known divergence needs a reason")
                else:
                    self.fail(f"unknown status {entry['status']!r} for {name}")

    def test_version_and_changelog_agree(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [Unreleased]", changelog)
        self.assertIn(f"## [{version}]", changelog)


if __name__ == "__main__":
    unittest.main()
