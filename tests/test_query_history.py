import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from osint.query_history import (
    clear_history,
    compare_entries,
    delete_entry,
    delete_indicator,
    extract_facts,
    list_entries,
    record_query,
)


class QueryHistoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def test_record_compare_and_delete_username(self):
        first = record_query(
            "Usuario", "demo-user",
            {"github_profile": {"login": "demo-user", "followers": 3},
             "gitlab_profile": {"username": "demo-user"}},
            selected_sources=["github_profile", "gitlab_profile"],
            base_dir=self.base, observed_at="2026-12-01T10:00:00Z")
        self.assertTrue(first["saved"])
        self.assertIsNone(first["diff"])
        second = record_query(
            "username", "demo-user",
            {"github_profile": {"login": "demo-user", "followers": 5}},
            selected_sources=["github_profile"],
            base_dir=self.base, observed_at="2026-12-08T10:00:00Z")
        diff = second["diff"]
        self.assertTrue(diff["has_changes"])
        self.assertIn("followers=5",
                      diff["per_source"]["github_profile"]["added"])
        self.assertIn("followers=3",
                      diff["per_source"]["github_profile"]["removed"])
        # GitLab only in the first entry: not comparable, not "removed".
        self.assertEqual(diff["not_comparable_sources"], ["gitlab_profile"])
        self.assertTrue(diff["source_sets_differ"])
        entries = list_entries("username", "demo-user", base_dir=self.base)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["observed_at"], "2026-12-08T10:00:00Z")
        self.assertTrue(delete_entry(entries[0]["id"], base_dir=self.base))
        self.assertEqual(
            len(list_entries(base_dir=self.base)), 1)
        self.assertTrue(delete_indicator("username", "demo-user",
                                         base_dir=self.base))
        self.assertEqual(list_entries(base_dir=self.base), [])

    def test_email_and_ip_kinds_and_clear(self):
        record_query("Email", "demo@example.test",
                     {"gravatar_profile": {"display_name": "Demo"}},
                     base_dir=self.base)
        record_query("ip", "192.0.2.42",
                     {"ripestat": {"asn": 64500, "prefix": "192.0.2.0/24"}},
                     base_dir=self.base)
        entries = list_entries(base_dir=self.base)
        self.assertEqual({e["kind"] for e in entries}, {"email", "ip"})
        # Filenames are hashes: no target leaks into the listing.
        names = [path.name for path in self.base.iterdir()]
        self.assertFalse(any("example" in name or "192" in name
                             for name in names))
        self.assertEqual(clear_history(base_dir=self.base), 2)
        self.assertEqual(list_entries(base_dir=self.base), [])

    def test_secrets_and_errors_are_not_stored_as_facts(self):
        facts = extract_facts({
            "login": "demo", "api_key": "should-not-store",
            "nested": {"token": "nope", "plan": "free"}})
        self.assertIn("login=demo", facts)
        self.assertIn("nested.plan=free", facts)
        self.assertFalse(any("should-not-store" in fact or "nope" in fact
                             for fact in facts))
        summary = record_query(
            "domain", "example.test",
            {"whois": {"error": "boom"}, "dns": {"A": ["192.0.2.1"]}},
            base_dir=self.base)
        entry = summary["entry"]
        self.assertEqual(entry["sources"]["whois"]["state"], "error")
        self.assertEqual(entry["sources"]["whois"]["facts"], [])
        self.assertIn("A=192.0.2.1", entry["sources"]["dns"]["facts"])

    def test_disabled_history_stores_nothing(self):
        with patch.dict(os.environ, {"INFOHUNTER_QUERY_HISTORY": "0"}):
            summary = record_query("ip", "192.0.2.42",
                                   {"ripestat": {"asn": 64500}},
                                   base_dir=self.base)
        self.assertFalse(summary["saved"])
        self.assertEqual(summary["reason"], "disabled")
        self.assertEqual(list_entries(base_dir=self.base), [])

    def test_compare_rejects_different_indicators(self):
        first = record_query("ip", "192.0.2.1", {"s": {"a": 1}},
                             base_dir=self.base)["entry"]
        second = record_query("ip", "192.0.2.2", {"s": {"a": 2}},
                              base_dir=self.base)["entry"]
        with self.assertRaises(ValueError):
            compare_entries(first, second)

    def test_entries_per_indicator_are_bounded(self):
        for index in range(55):
            record_query("username", "demo-user",
                         {"github_profile": {"followers": index}},
                         base_dir=self.base,
                         observed_at=f"2026-12-01T10:{index:02d}:00Z")
        entries = list_entries("username", "demo-user",
                               base_dir=self.base, limit=100)
        self.assertEqual(len(entries), 50)


if __name__ == "__main__":
    unittest.main()
