import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from osint.results import SourceResult


class BundleDashboardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hunter-info-ui-tests-")
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_completed_public_profile_renders_english_handoff(self):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.session_state["ui_language"] = "en"
        app.session_state["analysis_kind"] = "Usuario"
        app.session_state["analysis_target"] = "sample"
        app.session_state["analysis_sources_Usuario"] = ["github_profile"]
        app.session_state["analysis_result"] = {
            "kind": "Usuario", "target": "sample", "selected_sources": ["github_profile"],
            "result": {"github_profile": SourceResult.from_value("github_profile", {"found": True, "profile": {"login": "sample"}, "source_url": "https://github.com/sample"})},
            "started_at": "2026-12-02T00:00:00Z",
        }
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Add to case", [expander.label for expander in app.expander])

    def test_public_exposure_handoff_marks_only_matches(self):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.session_state["active_view"] = "🌐 Exposición pública"
        app.session_state["public_exposure_result"] = {
            "query": "Example", "alerts": {"items": [{"Aviso": "Example advisory", "Enlace": "https://example.org/advisory"}], "sources": ["Fixture"]},
            "ransomwhere": {"items": []}, "articles": [],
        }
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Añadir al expediente", [expander.label for expander in app.expander])
