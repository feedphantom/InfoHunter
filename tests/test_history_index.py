"""History -> shared search index projection (tanda 3 cobertura)."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from osint.history_index import (
    NAMESPACE,
    enumerate_history_findings,
    sync_history_index,
)
from osint.query_history import delete_entry, record_query


class HistoryIndexTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.history = self.root / "query-history"
        self.suite = self.root / "suite"
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(self.suite)})
        env.start()
        self.addCleanup(env.stop)

    def record(self, kind="domain", target="example.test",
               registrar="Fixture Registrar"):
        return record_query(
            kind, target,
            {"dns": {"a_records": ["192.0.2.10"], "api_key": "sekret"},
             "whois": {"registrar": registrar}},
            selected_sources=["dns", "whois"], base_dir=self.history,
            observed_at="2026-12-01T10:00:00Z")

    def test_absent_directory_is_none_not_empty(self):
        self.assertIsNone(enumerate_history_findings(self.history))
        report = sync_history_index(self.history)
        self.assertEqual(report["status"], "skipped")
        self.assertEqual(report["removed"], 0)

    def test_findings_carry_facts_without_secrets(self):
        self.record()
        self.record("ip", "192.0.2.10")
        findings, entities, complete = enumerate_history_findings(
            self.history)
        self.assertTrue(complete)
        self.assertEqual(len(findings), 2)
        domain = next(f for f in findings
                      if f["evidence"]["query_kind"] == "domain")
        self.assertTrue(domain["id"].startswith(NAMESPACE))
        self.assertEqual(domain["kind"], "query-history")
        self.assertIn("192.0.2.10", domain["summary"])
        self.assertIn("Fixture Registrar", domain["summary"])
        self.assertNotIn("sekret", json.dumps(domain))
        self.assertEqual({e["type"] for e in entities}, {"domain", "ip"})

    def test_sync_indexes_then_prunes_deleted_ghosts_only(self):
        first = self.record()
        self.record("username", "demo-user",
                    registrar="Other Registrar")
        # A row from another route must survive the namespace prune.
        from hunter_bridge import index_bundle, search_index
        from hunter_common import make_bundle
        index_bundle(make_bundle("InfoHunter", [{
            "id": "report:fixture.pdf", "title": "fixture.pdf",
            "summary": "Informe PDF local", "source": "InfoHunter",
            "observed_at": "2026-12-01T10:00:00Z", "kind": "report",
            "entity_values": [], "severity": "info", "evidence": {}}]))
        report = sync_history_index(self.history)
        self.assertEqual((report["indexed"], report["removed"]), (2, 0))
        self.assertEqual(
            len(search_index("Fixture Registrar", ["InfoHunter"])), 1)
        self.assertTrue(delete_entry(first["entry"]["id"],
                                     base_dir=self.history))
        report = sync_history_index(self.history)
        self.assertEqual(report["removed"], 1)
        self.assertEqual(
            search_index("Fixture Registrar", ["InfoHunter"]), [])
        self.assertEqual(
            len(search_index("fixture.pdf", ["InfoHunter"])), 1)
        self.assertEqual(
            len(search_index("demo-user", ["InfoHunter"])), 1)

    def test_corrupt_file_marks_incomplete_and_blocks_prune(self):
        self.record()
        sync_history_index(self.history)
        self.history.joinpath("a" * 64 + ".json").write_text(
            "{not json", encoding="utf-8")
        findings, _entities, complete = enumerate_history_findings(
            self.history)
        self.assertFalse(complete)
        self.assertEqual(len(findings), 1)
        # Even with the real entry deleted, an incomplete enumeration
        # must not prune: the corrupt file might hold the keep-set.
        for path in self.history.glob("*.json"):
            if "a" * 64 not in path.name:
                path.unlink()
        report = sync_history_index(self.history)
        self.assertEqual(report["removed"], 0)
        from hunter_bridge import search_index
        self.assertEqual(
            len(search_index("Fixture Registrar", ["InfoHunter"])), 1)

    def test_disabled_history_skips_without_touching_index(self):
        with patch.dict(os.environ, {"INFOHUNTER_QUERY_HISTORY": "0"}):
            report = sync_history_index()
        self.assertEqual(report["status"], "skipped")
        self.assertIn("desactivado", report["detail"])


if __name__ == "__main__":
    unittest.main()
