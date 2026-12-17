"""Domain snapshot tests use synthetic results only; no network access."""
import os
from pathlib import Path
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from osint import domain_snapshots
from osint.domain_snapshots import (
    SnapshotStoreError,
    build_snapshot,
    diff_snapshots,
    load_snapshots,
    record_snapshot,
    snapshot_path,
)
from osint.results import SourceResult


def cert(cert_id, names, not_after, issuer="Synthetic CA"):
    return {
        "id": cert_id,
        "serial_number": f"serial-{cert_id}",
        "issuer_name": issuer,
        "common_name": names[0],
        "names": names,
        "not_before": "2026-01-01T00:00:00",
        "not_after": not_after,
    }


def results(subdomains, dns, certificates):
    return {
        "subdomains_crtsh": subdomains,
        "dns": dns,
        "certificates_crtsh": certificates,
    }


FIRST = results(
    ["WWW.Example.COM.", "api.example.com", "*.example.com", "other.test"],
    {"A": ["192.0.2.1"], "MX": ["10 Mail.Example.com."], "TXT": ["v=spf1 -all"]},
    [cert(1, ["example.com", "www.example.com"], "2027-01-01T00:00:00"),
     cert(2, ["api.example.com"], "2026-06-01T00:00:00")],
)
SECOND = results(
    ["www.example.com", "new.example.com", "*.example.com"],
    {"A": ["192.0.2.2"], "MX": ["10 mail.example.com"], "TXT": ["v=spf1 -all"]},
    [cert(1, ["example.com", "www.example.com"], "2027-01-01T00:00:00"),
     cert(3, ["new.example.com"], "2027-06-01T00:00:00")],
)


class DomainSnapshotDiffTests(unittest.TestCase):
    def test_diff_reports_subdomain_dns_and_certificate_changes(self):
        first = build_snapshot("Example.COM.", FIRST, observed_at="2026-05-01T00:00:00Z")
        second = build_snapshot("example.com", SECOND, observed_at="2026-07-01T00:00:00Z")
        # Foreign names are dropped and case/trailing dots are normalized.
        self.assertEqual(first["subdomains"],
                         ["*.example.com", "api.example.com", "www.example.com"])
        diff = diff_snapshots(first, second)
        self.assertTrue(diff["has_changes"])
        self.assertEqual(diff["subdomains"]["added"], ["new.example.com"])
        self.assertEqual(diff["subdomains"]["removed"], ["api.example.com"])
        # MX differs only by case/trailing dot, so only the A record changed.
        self.assertEqual(diff["dns"], {"A": {"added": ["192.0.2.2"],
                                             "removed": ["192.0.2.1"]}})
        self.assertEqual([item["id"] for item in diff["certificates"]["new"]], ["3"])
        self.assertEqual([item["id"] for item in diff["certificates"]["removed"]], ["2"])
        # Certificate 2 crossed its expiry between the two analyses.
        self.assertEqual([item["id"] for item in diff["certificates"]["expired"]], ["2"])
        self.assertEqual(diff["not_comparable"], [])

    def test_unavailable_section_is_not_a_mass_removal(self):
        first = build_snapshot("example.com", FIRST, observed_at="2026-05-01T00:00:00Z")
        failed = {
            "subdomains_crtsh": {"error": "crt.sh failed"},
            "certificates_crtsh": {"error": "crt.sh failed"},
        }
        second = build_snapshot("example.com", failed, observed_at="2026-07-01T00:00:00Z")
        diff = diff_snapshots(first, second)
        self.assertEqual(sorted(diff["not_comparable"]),
                         ["certificates", "dns", "subdomains"])
        self.assertEqual(diff["subdomains"], {"added": [], "removed": []})
        self.assertEqual(diff["certificates"]["removed"], [])
        self.assertFalse(diff["has_changes"])

    def test_source_set_change_is_flagged_and_structured_results_unwrap(self):
        first = build_snapshot("example.com", FIRST, observed_at="2026-05-01T00:00:00Z")
        structured = {
            "subdomains_sublist3r": SourceResult.from_value(
                "subdomains_sublist3r", ["www.example.com"]),
            "google_doh": SourceResult.from_value("google_doh", {
                "found": True,
                "records": [{"name": "example.com.", "type": 1, "data": "192.0.2.1"}],
            }),
        }
        second = build_snapshot("example.com", structured,
                                observed_at="2026-07-01T00:00:00Z")
        self.assertEqual(second["dns"], {"A": ["192.0.2.1"]})
        diff = diff_snapshots(first, second)
        self.assertTrue(diff["source_sets_differ"]["subdomains"])
        self.assertTrue(diff["source_sets_differ"]["dns"])
        self.assertIn("certificates", diff["not_comparable"])


class DomainSnapshotStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="infohunter-snapshots-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def test_record_first_then_diff_and_hashed_filename(self):
        first = record_snapshot("example.com", FIRST, base_dir=self.directory,
                                observed_at="2026-05-01T00:00:00Z")
        self.assertTrue(first["saved"])
        self.assertIsNone(first["diff"])
        second = record_snapshot("example.com", SECOND, base_dir=self.directory,
                                 observed_at="2026-07-01T00:00:00Z")
        self.assertTrue(second["saved"])
        self.assertEqual(second["previous_at"], "2026-05-01T00:00:00Z")
        self.assertEqual(second["diff"]["subdomains"]["added"], ["new.example.com"])
        path = snapshot_path("example.com", self.directory)
        self.assertNotIn("example", path.name)
        self.assertEqual(len(load_snapshots("example.com", self.directory)), 2)

    def test_history_and_domain_count_are_bounded(self):
        with patch.object(domain_snapshots, "MAX_SNAPSHOTS_PER_DOMAIN", 3):
            for day in range(1, 6):
                record_snapshot("example.com", FIRST, base_dir=self.directory,
                                observed_at=f"2026-05-0{day}T00:00:00Z")
            history = load_snapshots("example.com", self.directory)
        self.assertEqual([item["observed_at"] for item in history], [
            "2026-05-03T00:00:00Z", "2026-05-04T00:00:00Z", "2026-05-05T00:00:00Z"])
        with patch.object(domain_snapshots, "MAX_DOMAINS", 2):
            for domain in ("one.example.com", "two.example.com", "three.example.com"):
                record_snapshot(domain, FIRST, base_dir=self.directory,
                                observed_at="2026-05-01T00:00:00Z")
        histories = [path for path in self.directory.iterdir() if path.suffix == ".json"]
        self.assertLessEqual(len(histories), 3)  # example.com + two bounded domains
        self.assertEqual(load_snapshots("three.example.com", self.directory)[0]["domain"],
                         "three.example.com")

    def test_corrupt_history_raises_and_is_preserved(self):
        path = snapshot_path("example.com", self.directory)
        path.write_bytes(b"not json")
        with self.assertRaises(SnapshotStoreError):
            record_snapshot("example.com", FIRST, base_dir=self.directory)
        self.assertEqual(path.read_bytes(), b"not json")

    def test_disabled_and_empty_analyses_store_nothing(self):
        with patch.dict(os.environ, {"INFOHUNTER_DOMAIN_SNAPSHOTS": "0"}):
            summary = record_snapshot("example.com", FIRST, base_dir=self.directory)
        self.assertFalse(summary["saved"])
        self.assertEqual(summary["reason"], "disabled")
        summary = record_snapshot(
            "example.com", {"whois": {"domain_name": "example.com"}},
            base_dir=self.directory)
        self.assertFalse(summary["saved"])
        self.assertEqual(summary["reason"], "no_comparable_data")
        self.assertEqual(list(self.directory.iterdir()), [])


class CrtshCertificateSourceTests(unittest.TestCase):
    def test_certificates_allowlist_dedupe_and_shared_cache(self):
        from osint import domain_analyzer

        payload = [
            {"id": 10, "serial_number": "aa", "issuer_name": "Synthetic CA",
             "common_name": "www.example.com",
             "name_value": "www.example.com\napi.example.com\nother.test",
             "not_before": "2026-01-01T00:00:00", "not_after": "2027-01-01T00:00:00",
             "entry_timestamp": "2026-01-01T00:00:00"},
            {"id": 10, "serial_number": "aa", "issuer_name": "Synthetic CA",
             "common_name": "www.example.com", "name_value": "www.example.com",
             "not_before": "2026-01-01T00:00:00", "not_after": "2027-01-01T00:00:00"},
        ]
        response = Mock(status_code=200)
        response.json.return_value = payload
        domain_analyzer._crtsh_cache.clear()
        self.addCleanup(domain_analyzer._crtsh_cache.clear)
        with patch.object(domain_analyzer.requests, "get", return_value=response) as get:
            subdomains = domain_analyzer.get_crtsh_subdomains("example.com")
            certificates = domain_analyzer.get_crtsh_certificates("example.com")
        # Both sources share one crt.sh response instead of querying twice.
        get.assert_called_once()
        self.assertEqual(sorted(subdomains), ["api.example.com", "www.example.com"])
        self.assertEqual(len(certificates), 1)
        self.assertEqual(certificates[0]["names"],
                         ["api.example.com", "www.example.com"])
        self.assertNotIn("entry_timestamp", certificates[0])
        self.assertEqual(certificates[0]["not_after"], "2027-01-01T00:00:00")


class DomainSnapshotUITests(unittest.TestCase):
    def test_analysis_result_shows_diff_in_spanish(self):
        from streamlit.testing.v1 import AppTest

        directory = tempfile.TemporaryDirectory(prefix="infohunter-snapshot-ui-")
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name,
                                      "INFOHUNTER_SNAPSHOT_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)
        adapter = ModuleType("hunter_osint")
        adapter.render_enrichment = Mock()
        adapter.lookup_bundle = lambda finding: {"findings": [finding]}
        modules = patch.dict("sys.modules", {"hunter_osint": adapter})
        modules.start()
        self.addCleanup(modules.stop)
        for name in ("index_bundle", "render_case_handoff"):
            mocked = patch(f"hunter_bridge.{name}")
            mocked.start()
            self.addCleanup(mocked.stop)

        first = build_snapshot("example.com", FIRST, observed_at="2026-05-01T00:00:00Z")
        second = build_snapshot("example.com", SECOND, observed_at="2026-07-01T00:00:00Z")
        app = AppTest.from_file(
            str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.session_state["ui_language"] = "es"
        app.session_state["analysis_kind"] = "Dominio"
        app.session_state["analysis_target"] = "example.com"
        app.session_state["analysis_sources_Dominio"] = ["dns"]
        app.session_state["analysis_result"] = {
            "kind": "Dominio", "target": "example.com",
            "selected_sources": ["dns"],
            "result": {"dns": SourceResult.from_value("dns", SECOND["dns"])},
            "started_at": "2026-07-01T00:00:00Z",
            "cross_enrichment": [],
            "domain_snapshot": {
                "saved": True, "reason": None, "domain": "example.com",
                "observed_at": second["observed_at"],
                "previous_at": first["observed_at"],
                "diff": diff_snapshots(first, second),
                "counts": {"subdomains": 3, "dns_record_types": 3, "certificates": 2},
            },
        }
        app.run()
        self.assertFalse(app.exception)
        rendered = "\n".join(
            [item.value for item in app.markdown]
            + [item.value for item in app.caption]
            + [item.value for item in app.info]
            + [item.value for item in app.warning])
        self.assertIn("Cambios desde el último análisis", rendered)
        self.assertIn("new.example.com", rendered)
        self.assertIn("api.example.com", rendered)


if __name__ == "__main__":
    unittest.main()
