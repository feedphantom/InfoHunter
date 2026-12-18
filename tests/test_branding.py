"""Branding/theme/README consistency (improvements 1, 2, 21, 29).

Synthetic and offline: reads only files in this repository.
"""
import unittest
from pathlib import Path

import hunter_common

ROOT = Path(__file__).resolve().parents[1]
NAME = "InfoHunter"


class BrandingTests(unittest.TestCase):
    def test_icon_asset_exists_and_is_svg(self):
        path = hunter_common.brand_icon_path(NAME)
        self.assertIsNotNone(path)
        text = path.read_text(encoding="utf-8")
        self.assertIn("<svg", text)
        self.assertIn(hunter_common.BRAND[NAME]["accent"], text)

    def test_all_seven_tools_have_brand_entries(self):
        self.assertEqual(len(hunter_common.BRAND), 7)

    def test_version_matches_version_file(self):
        self.assertEqual(hunter_common.app_version(),
                         (ROOT / "VERSION").read_text(encoding="utf-8").strip())

    def test_dark_theme_is_configured(self):
        config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn("[theme]", config)
        self.assertIn('base = "dark"', config)
        # UI accessibility (mejoras 3-5): #ff4b62 under white button text
        # is only 3.26:1, so the theme primary is the darker #d92b47.
        self.assertIn('primaryColor = "#d92b47"', config)
        self.assertIn("[theme.light]", config)
        self.assertIn("[theme.dark]", config)

    def test_launchers_and_lockfile_exist(self):
        for filename in ("run.sh", "run.ps1", "requirements-lock.txt"):
            self.assertTrue((ROOT / filename).is_file(), filename)
        self.assertIn("streamlit", (ROOT / "run.sh").read_text(encoding="utf-8"))

    def test_readme_says_seven_tools_and_links_releases(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("one of six", readme)
        self.assertNotIn("all six tools", readme)
        self.assertIn("seven", readme)
        self.assertIn(f"https://github.com/feedphantom/{NAME}/releases", readme)


if __name__ == "__main__":
    unittest.main()
