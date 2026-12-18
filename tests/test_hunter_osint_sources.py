"""Synthetic, network-free tests for the keyless/abuse.ch OSINT sources."""
import json
import os
import unittest
from unittest.mock import patch

import hunter_osint
from hunter_osint import LookupError, candidates, lookup, lookup_bundle, query_spec


class CandidateTests(unittest.TestCase):
    def test_candidates_cover_ip_domain_url_hash_and_reject_unsafe(self):
        options = candidates([
            "1.1.1.1", "Example.COM", "https://example.com/login#fragment",
            "a" * 64, "10.0.0.1", "hidden.onion", "https://user:pass@example.com/",
        ])
        providers = {(provider, value) for provider, value in options}
        for expected in [
            ("internetdb", "1.1.1.1"), ("bgpview", "1.1.1.1"), ("ripe", "1.1.1.1"),
            ("urlhaus", "example.com"), ("threatfox", "example.com"),
            ("urlhaus", "https://example.com/login"),
            ("openphish", "https://example.com/login"),
            ("threatfox", "a" * 64), ("urlhaus", "a" * 64),
        ]:
            self.assertIn(expected, providers)
        self.assertFalse(any("10.0.0.1" in value or "onion" in value or "pass" in value
                             for _, value in options))

    def test_query_spec_rejects_private_ip_and_credential_url(self):
        with self.assertRaises(LookupError):
            query_spec("internetdb", "192.168.1.1")
        with self.assertRaises(LookupError):
            query_spec("openphish", "https://user:secret@example.com/")


class InternetDBTests(unittest.TestCase):
    def test_found_and_not_found(self):
        finding = lookup("internetdb", "1.1.1.1", fetch=lambda url: (200, {
            "ip": "1.1.1.1", "ports": [443, 80, 443], "cpes": ["cpe:/a:example"],
            "hostnames": ["example.net"], "tags": ["cloud"], "vulns": ["CVE-0000-0001"],
            "unexpected": "dropped",
        }))
        context = finding["evidence"]["context"]
        self.assertEqual(context["ports"], [80, 443])
        self.assertNotIn("unexpected", json.dumps(finding))
        self.assertEqual(finding["evidence"]["status"], "found")
        missing = lookup("internetdb", "1.1.1.1", fetch=lambda url: (404, {}))
        self.assertEqual(missing["evidence"]["status"], "not_found")
        self.assertIn("does not prove", missing["summary"])

    def test_mismatched_ip_and_bad_ports_rejected(self):
        with self.assertRaises(LookupError):
            lookup("internetdb", "1.1.1.1", fetch=lambda url: (200, {"ip": "8.8.8.8"}))
        with self.assertRaises(LookupError):
            lookup("internetdb", "1.1.1.1",
                   fetch=lambda url: (200, {"ip": "1.1.1.1", "ports": [70000]}))


class BGPViewTests(unittest.TestCase):
    def test_prefix_context_allowlisted(self):
        finding = lookup("bgpview", "1.1.1.1", fetch=lambda url: (200, {
            "status": "ok", "data": {"ip": "1.1.1.1", "prefixes": [{
                "prefix": "1.1.1.0/24", "name": "EXAMPLE-NET",
                "asn": {"asn": 13335, "name": "EXAMPLE", "description": "Example ISP",
                        "country_code": "US", "secret_field": "dropped"},
            }], "rir_allocation": {"rir_name": "ARIN", "allocation_status": "assigned"}},
        }))
        context = finding["evidence"]["context"]
        self.assertEqual(context["prefixes"][0]["asn"], "13335")
        self.assertNotIn("secret_field", json.dumps(finding))
        self.assertIn("Routing context only", finding["summary"])

    def test_prefix_not_containing_ip_rejected(self):
        with self.assertRaises(LookupError):
            lookup("bgpview", "1.1.1.1", fetch=lambda url: (200, {
                "status": "ok", "data": {"ip": "1.1.1.1",
                                          "prefixes": [{"prefix": "8.8.8.0/24", "asn": {}}]}}))


class AbuseChTests(unittest.TestCase):
    def test_missing_key_is_clear_and_never_queries(self):
        calls = []
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(LookupError) as caught:
                lookup("urlhaus", "example.com",
                       fetch=lambda *args, **kwargs: calls.append(args) or (200, {}))
        self.assertIn("auth.abuse.ch", str(caught.exception))
        self.assertEqual(calls, [])

    def test_urlhaus_url_lookup_posts_form_with_auth_key(self):
        seen = {}

        def fetch(url, headers=None, data=None, content_type=None):
            seen.update(url=url, headers=headers, data=data, content_type=content_type)
            return 200, {"query_status": "ok", "id": "123", "url": "https://example.com/payload",
                         "url_status": "online", "host": "example.com",
                         "date_added": "2026-01-01 00:00:00 UTC", "threat": "malware_download",
                         "tags": ["example"], "payloads": [{"filename": "x.bin",
                         "file_type": "exe", "signature": "ExampleFamily",
                         "firstseen": "2026-01-01"}]}

        finding = lookup("urlhaus", "https://example.com/payload",
                         fetch=fetch, abusech_key="fixture-auth-key")
        self.assertEqual(seen["headers"], {"Auth-Key": "fixture-auth-key"})
        self.assertIn(b"url=https%3A%2F%2Fexample.com%2Fpayload", seen["data"])
        self.assertEqual(finding["evidence"]["status"], "found")
        self.assertNotIn("fixture-auth-key", json.dumps(finding))

    def test_urlhaus_host_and_no_results(self):
        finding = lookup("urlhaus", "example.com", abusech_key="fixture",
                         fetch=lambda url, **kwargs: (200, {"query_status": "ok", "urls": [
                             {"url": "https://example.com/a", "url_status": "offline",
                              "date_added": "2026-01-01", "threat": "malware_download",
                              "tags": []}]}))
        self.assertEqual(finding["evidence"]["context"]["url_count"], 1)
        missing = lookup("urlhaus", "example.com", abusech_key="fixture",
                         fetch=lambda url, **kwargs: (200, {"query_status": "no_results"}))
        self.assertEqual(missing["evidence"]["status"], "not_found")

    def test_threatfox_exact_search_and_family(self):
        seen = {}

        def fetch(url, headers=None, data=None, content_type=None):
            seen["payload"] = json.loads(data)
            return 200, {"query_status": "ok", "data": [{
                "id": "9", "ioc": "example.com", "ioc_type": "domain",
                "threat_type": "botnet_cc", "malware": "example_family",
                "malware_printable": "ExampleFamily", "confidence_level": 75,
                "first_seen": "2026-01-01 00:00:00 UTC", "tags": ["c2"]}]}

        finding = lookup("threatfox", "example.com", fetch=fetch, abusech_key="fixture")
        self.assertEqual(seen["payload"],
                         {"query": "search_ioc", "search_term": "example.com",
                          "exact_match": True})
        self.assertIn("ExampleFamily", finding["summary"])
        bundle = lookup_bundle(finding)
        self.assertEqual(bundle["entities"][0]["type"], "domain")

    def test_threatfox_hash_uses_search_hash_and_no_result(self):
        seen = {}

        def fetch(url, headers=None, data=None, content_type=None):
            seen["payload"] = json.loads(data)
            return 200, {"query_status": "no_result"}

        finding = lookup("threatfox", "b" * 64, fetch=fetch, abusech_key="fixture")
        self.assertEqual(seen["payload"]["query"], "search_hash")
        self.assertEqual(finding["evidence"]["status"], "not_found")
        self.assertIn("6 months", finding["summary"])


class OpenPhishTests(unittest.TestCase):
    FEED = "https://example.com/login\nhttps://example.com/other\nhttps://other.example/\n"

    def test_exact_match_is_local_and_url_never_sent(self):
        seen = {}

        def fetch(url, text=False):
            seen["url"] = url
            return 200, self.FEED

        finding = lookup("openphish", "https://example.com/login", fetch=fetch)
        self.assertEqual(finding["evidence"]["status"], "found")
        self.assertNotIn("example.com/login", seen["url"])
        self.assertTrue(finding["evidence"]["context"]["matched_locally"])

    def test_no_match_reports_host_matches_and_subset_limit(self):
        finding = lookup("openphish", "https://example.com/missing",
                         fetch=lambda url, text=False: (200, self.FEED))
        context = finding["evidence"]["context"]
        self.assertEqual(finding["evidence"]["status"], "not_found")
        self.assertEqual(context["host_matches"], 2)
        self.assertIn("small delayed subset", finding["summary"])


if __name__ == "__main__":
    unittest.main()
