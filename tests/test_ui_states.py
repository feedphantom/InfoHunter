"""Synthetic tests for the shared UI states module (no network, no real data)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ui_states


class CatalogueTests(unittest.TestCase):
    def test_every_message_exists_in_spanish_and_english(self):
        for key, entry in ui_states.MESSAGES.items():
            with self.subTest(key=key):
                self.assertEqual(set(entry), {"es", "en"})
                self.assertTrue(all(text.strip() for text in entry.values()))

    def test_same_placeholders_in_both_languages(self):
        import string
        formatter = string.Formatter()
        for key, entry in ui_states.MESSAGES.items():
            with self.subTest(key=key):
                fields = [{name for _, name, _, _ in formatter.parse(text) if name}
                          for text in entry.values()]
                self.assertEqual(fields[0], fields[1])

    def test_messages_format_with_synthetic_source(self):
        self.assertIn("ExampleSource", ui_states.state_message(
            "source_unavailable", "es", source="ExampleSource"))
        self.assertIn("ExampleSource", ui_states.state_message(
            "loading", "en", source="ExampleSource"))
        self.assertIn("EXAMPLE_API_KEY", ui_states.state_message(
            "missing_key", "en", name="EXAMPLE_API_KEY"))

    def test_unknown_language_falls_back_to_spanish(self):
        self.assertEqual(ui_states.state_message("empty", "fr"),
                         ui_states.state_message("empty", "es"))

    def test_missing_field_stays_visible_instead_of_crashing(self):
        self.assertIn("{source}", ui_states.state_message("loading", "en"))


class ContrastTests(unittest.TestCase):
    def test_text_pairs_meet_wcag_aa(self):
        for theme, palette in ui_states.PALETTES.items():
            pairs = [("text", "background"), ("text", "surface"),
                     ("muted", "background"), ("muted", "surface"),
                     ("accent", "background"),
                     ("info_text", "info_bg"), ("warning_text", "warning_bg"),
                     ("error_text", "error_bg"), ("success_text", "success_bg")]
            for foreground, background in pairs:
                with self.subTest(theme=theme, pair=(foreground, background)):
                    self.assertGreaterEqual(
                        ui_states.contrast_ratio(palette[foreground],
                                                 palette[background]), 4.5)

    def test_focus_indicator_is_visible_on_both_surfaces(self):
        for theme, palette in ui_states.PALETTES.items():
            for surface in ("background", "surface"):
                with self.subTest(theme=theme, surface=surface):
                    self.assertGreaterEqual(
                        ui_states.contrast_ratio(palette["focus"],
                                                 palette[surface]), 3.0)

    def test_contrast_ratio_extremes(self):
        self.assertAlmostEqual(ui_states.contrast_ratio("#000000", "#ffffff"), 21.0)
        self.assertAlmostEqual(ui_states.contrast_ratio("#123456", "#123456"), 1.0)


class AppearanceTests(unittest.TestCase):
    def test_density_normalisation_and_row_height(self):
        self.assertEqual(ui_states.normalize_density("compact"), "compact")
        self.assertEqual(ui_states.normalize_density("huge"), "comfortable")
        self.assertLess(ui_states.table_row_height("compact"),
                        ui_states.table_row_height("comfortable"))

    def test_css_has_focus_reduced_motion_and_state_roles_palette(self):
        for theme in ("dark", "light"):
            css = ui_states.accessibility_css(theme, "compact")
            self.assertIn(":focus-visible", css)
            self.assertIn("prefers-reduced-motion", css)
            self.assertIn(ui_states.PALETTES[theme]["error_bg"], css)
        self.assertNotIn("stMetric", ui_states.accessibility_css("dark", "comfortable"))

    def test_shortcut_convention_avoids_reserved_keys(self):
        for shortcut in (ui_states.PRIMARY_SHORTCUT, ui_states.EXPORT_SHORTCUT):
            key = shortcut.rsplit("+", 1)[-1].lower()
            self.assertNotIn(key, {"c", "r"})
        documented = " ".join(keys for keys, _, _ in ui_states.SHORTCUTS)
        self.assertIn("Ctrl/Cmd+Enter", documented)
        self.assertIn("Ctrl/Cmd+Shift+E", documented)


if __name__ == "__main__":
    unittest.main()
