"""Guard the hunter-shared pin that replaced the vendored copies.

InfoHunter migrated to the shared package after the DetectionHunter
pilot: instead of hashing vendored ``hunter_common.py`` /
``hunter_bridge.py`` copies against a manifest, CI now checks that
the installed package is exactly the pinned version and that the pin
is a full commit SHA (reproducible even if a tag were moved).
Bumping the pin is a reviewed PR that updates both requirements
files, pyproject.toml, this version and the changelog.
"""

import re
import unittest
from pathlib import Path

import hunter_shared

ROOT = Path(__file__).resolve().parents[1]
PINNED_VERSION = "0.1.1"
PIN_RE = re.compile(
    r"^hunter-shared @ git\+https://github\.com/feedphantom/"
    r"hunter-shared\.git@([0-9a-f]{40})$", re.MULTILINE)


class HunterSharedPinTests(unittest.TestCase):
    def test_installed_version_matches_pin(self):
        self.assertEqual(hunter_shared.__version__, PINNED_VERSION)

    def test_requirements_pin_full_sha(self):
        for name in ("requirements.txt", "requirements-lock.txt"):
            with self.subTest(file=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertRegex(
                    text, PIN_RE,
                    f"{name} must pin hunter-shared by full 40-hex commit SHA")
                self.assertIn(f"# hunter-shared v{PINNED_VERSION}", text)
        # pyproject.toml mirrors the direct dependencies, pin included.
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(pyproject, r"hunter-shared @ git\+https://github\.com/"
                         r"feedphantom/hunter-shared\.git@([0-9a-f]{40})")

    def test_shims_reexport_package(self):
        from hunter_shared import bridge, common, ui

        import hunter_bridge
        import hunter_common
        self.assertIs(hunter_common.make_bundle, common.make_bundle)
        self.assertIs(hunter_common.BRAND, ui.BRAND)
        self.assertIs(hunter_bridge.index_bundle, bridge.index_bundle)
        self.assertIs(hunter_bridge.render_case_handoff,
                      ui.render_case_handoff)
        # Branding wrappers resolve this checkout's icon/VERSION.
        self.assertIsNotNone(hunter_common.brand_icon_path("InfoHunter"))
        self.assertEqual(
            hunter_common.app_version(),
            (ROOT / "VERSION").read_text(encoding="utf-8").strip())

    def test_version_and_changelog_agree(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [Unreleased]", changelog)
        self.assertIn(f"## [{version}]", changelog)


if __name__ == "__main__":
    unittest.main()
