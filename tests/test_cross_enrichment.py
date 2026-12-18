"""Cross-enrichment tests use a synthetic local index; no network access."""
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from streamlit.testing.v1 import AppTest

from hunter_bridge import find_prior_mentions, index_bundle, normalize_entity
from hunter_common import make_bundle
from osint.results import SourceResult


def seed(producer, finding_id, title, summary="", entity_values=(),
         case_id="", case_label=""):
    bundle = make_bundle(producer, [{
        "id": finding_id, "title": title, "summary": summary,
        "source": "Fixture", "entity_values": list(entity_values),
        "observed_at": "2026-12-01T00:00:00Z",
    }])
    index_bundle(bundle, case_id=case_id, case_label=case_label)


class CrossEnrichmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hunter-info-xref-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_hit_by_entity_with_case_and_producer(self):
        seed("WatchHunter", "w1", "Domain watch", entity_values=["Example.COM"],
             case_id="case-1", case_label="Caso fixture")
        seed("CaseHunter", "c1", "Note", summary="Saw example.com in a report")
        mentions = find_prior_mentions("example.com")
        self.assertEqual({row["producer"] for row in mentions},
                         {"WatchHunter", "CaseHunter"})
        by_producer = {row["producer"]: row for row in mentions}
        self.assertEqual(by_producer["WatchHunter"]["match"], "entity")
        self.assertEqual(by_producer["WatchHunter"]["case_label"], "Caso fixture")
        self.assertEqual(by_producer["CaseHunter"]["match"], "mention")

    def test_miss_and_substring_lookalikes_do_not_match(self):
        seed("WatchHunter", "w1", "Watch", entity_values=["evil-example.com", "banana"])
        self.assertEqual(find_prior_mentions("example.com"), [])
        self.assertEqual(find_prior_mentions("ana"), [])
        self.assertEqual(find_prior_mentions("absent.example.org"), [])
        self.assertEqual(find_prior_mentions(""), [])

    def test_absent_index_is_not_created(self):
        missing = self.directory / "not-created"
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(missing)}):
            self.assertEqual(find_prior_mentions("example.com"), [])
        self.assertFalse(missing.exists())

    def test_corrupt_or_incomplete_index_returns_empty_unchanged(self):
        database = self.directory / "exchange.sqlite3"
        database.write_bytes(b"not a sqlite database" * 8)
        before = database.read_bytes()
        self.assertEqual(find_prior_mentions("example.com"), [])
        self.assertEqual(database.read_bytes(), before)
        database.write_bytes(b"")  # Valid empty file, but no search_items table.
        self.assertEqual(find_prior_mentions("example.com"), [])
        self.assertEqual(database.read_bytes(), b"")

    def test_lookup_is_read_only(self):
        seed("WatchHunter", "w1", "Watch", entity_values=["example.com"])
        database = self.directory / "exchange.sqlite3"
        digest = hashlib.sha256(database.read_bytes()).hexdigest()
        listing = sorted(path.name for path in self.directory.iterdir())
        self.assertEqual(len(find_prior_mentions("example.com")), 1)
        self.assertEqual(hashlib.sha256(database.read_bytes()).hexdigest(), digest)
        self.assertEqual(sorted(path.name for path in self.directory.iterdir()), listing)

    def test_normalization_defang_case_handle_and_ip(self):
        seed("CaseHunter", "c1", "Mail", entity_values=["user[at]example[.]com"])
        seed("WatchHunter", "w1", "Domain", entity_values=["example[.]org"])
        seed("CaseHunter", "c2", "Handle", entity_values=["@SampleUser"])
        seed("DetectionHunter", "d1", "IP",
             entity_values=["2606:4700:4700:0:0:0:0:1111"])
        self.assertEqual(len(find_prior_mentions("USER@example.com.")), 1)
        self.assertEqual(len(find_prior_mentions("EXAMPLE.org")), 1)
        self.assertEqual(len(find_prior_mentions("example[.]org")), 1)
        self.assertEqual(len(find_prior_mentions("sampleuser")), 1)
        self.assertEqual(len(find_prior_mentions("2606:4700:4700::1111")), 1)
        self.assertEqual(normalize_entity("hxxps://Example[.]com/path"),
                         "example.com")
        self.assertEqual(normalize_entity("user at example dot com"),
                         "user@example.com")
        self.assertEqual(normalize_entity("user [at] example [.] com"),
                         "user@example.com")

    def test_exclude_own_findings_and_malformed_rows_are_tolerated(self):
        seed("InfoHunter", "own-1", "osint · example.com",
             entity_values=["example.com"])
        seed("WatchHunter", "w1", "Watch", entity_values=["example.com"])
        mentions = find_prior_mentions(
            "example.com", exclude={("InfoHunter", "own-1")})
        self.assertEqual([row["producer"] for row in mentions], ["WatchHunter"])
        # closing(): sqlite3's own context manager commits but stays open,
        # which would lock the file against temp-dir cleanup on Windows.
        with closing(sqlite3.connect(self.directory / "exchange.sqlite3")) as db:
            with db:
                db.execute("UPDATE search_items SET entity_values='not json',"
                           "entities='nope' WHERE producer='WatchHunter'")
        mentions = find_prior_mentions(
            "example.com", exclude={("InfoHunter", "own-1")})
        self.assertEqual([row["match"] for row in mentions], ["mention"])


class CrossEnrichmentUITests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hunter-info-xref-ui-")
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)
        adapter = ModuleType("hunter_osint")
        adapter.render_enrichment = Mock()
        adapter.lookup_bundle = lambda finding: make_bundle("Hunter OSINT", [finding])
        # Restore only this entry afterwards: patch.dict("sys.modules", ...)
        # would also drop modules first imported during the test (numpy via
        # st.dataframe), and numpy cannot be loaded twice in one process.
        previous = sys.modules.get("hunter_osint")
        sys.modules["hunter_osint"] = adapter
        self.addCleanup(
            lambda: sys.modules.pop("hunter_osint", None)
            if previous is None
            else sys.modules.__setitem__("hunter_osint", previous)
        )
        for name in ("index_bundle", "render_case_handoff"):
            mocked = patch(f"hunter_bridge.{name}")
            mocked.start()
            self.addCleanup(mocked.stop)

    def app(self):
        return AppTest.from_file(
            str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)

    def test_ip_tab_warns_about_prior_case_in_english(self):
        seed("CaseHunter", "c1", "IP in case", entity_values=["1.1.1.1"],
             case_id="case-9", case_label="Fixture case")
        app = self.app()
        app.session_state["selected_view"] = "🛡️ Reputación IP"
        app.session_state["ui_language"] = "en"
        app.session_state["ip_reputation_target"] = "1.1.1.1"
        app.run()
        self.assertFalse(app.exception)
        self.assertTrue(any("already appears" in item.value
                            for item in app.warning))

    def test_analysis_result_warns_about_prior_finding_in_spanish(self):
        seed("WatchHunter", "w1", "Handle watch", entity_values=["sample"])
        app = self.app()
        app.session_state["ui_language"] = "es"
        app.session_state["analysis_kind"] = "Usuario"
        app.session_state["analysis_target"] = "sample"
        app.session_state["analysis_sources_Usuario"] = ["github_profile"]
        app.session_state["analysis_result"] = {
            "kind": "Usuario", "target": "sample",
            "selected_sources": ["github_profile"],
            "result": {"github_profile": SourceResult.from_value(
                "github_profile", {"found": True})},
            "started_at": "2026-12-02T00:00:00Z",
        }
        app.run()
        self.assertFalse(app.exception)
        self.assertTrue(any("ya aparece" in item.value for item in app.warning))


if __name__ == "__main__":
    unittest.main()
