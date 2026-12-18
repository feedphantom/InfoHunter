"""Synthetic, network-free tests for infrastructure pivots and keyed sources."""
import base64
import json
import os
import unittest
from unittest.mock import patch

import hunter_osint
from hunter_osint import LookupError, candidates, lookup, lookup_bundle, mmh3_32, query_spec


def fetch_router(routes):
    """routes: list of (url-substring, (status, data)); records calls."""
    calls = []

    def fetch(url, **kwargs):
        calls.append((url, kwargs))
        for marker, response in routes:
            if marker in url:
                return response
        raise AssertionError(f"unexpected fetch URL: {url}")

    fetch.calls = calls
    return fetch


class CandidateTests(unittest.TestCase):
    def test_new_providers_offered_and_organization_is_explicit_only(self):
        options = {(provider, value) for provider, value in candidates(
            ["example.com", "1.1.1.1", "https://example.com/login", "a" * 64])}
        for expected in [
                ("crtsh_domain", "example.com"), ("wayback_cdx", "example.com"),
                ("commoncrawl", "example.com"), ("favicon_tls", "example.com"),
                ("favicon_tls", "1.1.1.1"), ("asn_expansion", "1.1.1.1"),
                ("virustotal", "example.com"), ("virustotal", "a" * 64),
                ("urlscan_search", "https://example.com/login"),
                ("circl_pdns", "example.com"), ("circl_pdns", "1.1.1.1")]:
            self.assertIn(expected, options)
        self.assertFalse(any(provider == "crtsh_org" for provider, _ in options))
        self.assertEqual(candidates(["Example Ltd"], providers=["crtsh_org"]),
                         [("crtsh_org", "Example Ltd")])

    def test_favicon_probe_rejects_unsafe_targets(self):
        for value in ("10.0.0.1", "hidden.onion", "https://user:pass@example.com/",
                      "http://example.com/", "https://127.0.0.1/favicon.ico"):
            with self.assertRaises(LookupError, msg=value):
                query_spec("favicon_tls", value)
        # A URL contributes only its host; the path is never visited.
        self.assertEqual(query_spec("favicon_tls", "https://example.com/secret?x=1"),
                         ("example.com", "https://example.com/favicon.ico"))
        self.assertEqual(query_spec("favicon_tls", "https://example.com:8443/a")[0],
                         "example.com:8443")


class CrtshTests(unittest.TestCase):
    ROWS = [
        {"id": 1, "serial_number": "AA", "issuer_name": "C=US, O=Example CA",
         "common_name": "example.com",
         "name_value": "example.com\nwww.example.com\nsibling.example.net\n*.example.com",
         "not_before": "2025-01-01", "not_after": "2026-01-01"},
        {"id": 1, "serial_number": "AA", "issuer_name": "C=US, O=Example CA",
         "common_name": "example.com", "name_value": "example.com",
         "not_before": "2025-01-01", "not_after": "2026-01-01"},
        {"id": 2, "serial_number": "BB", "issuer_name": "C=US, O=Other CA",
         "common_name": "api.example.com", "name_value": "api.example.com\nnot a host",
         "not_before": "2025-06-01", "not_after": "2026-06-01"},
    ]

    def test_domain_expansion_deduplicates_and_finds_siblings(self):
        fetch = fetch_router([("crt.sh", (200, self.ROWS))])
        finding = lookup("crtsh_domain", "example.com", fetch=fetch)
        context = finding["evidence"]["context"]
        self.assertEqual(len(fetch.calls), 2)  # %.domain and exact domain
        self.assertEqual(context["certificate_count"], 2)
        self.assertIn("www.example.com", context["subdomains"])
        self.assertIn("*.example.com", context["subdomains"])
        self.assertEqual(context["sibling_names"], ["sibling.example.net"])
        self.assertIn("do not prove ownership", finding["summary"])

    def test_organization_expansion(self):
        fetch = fetch_router([("crt.sh", (200, self.ROWS))])
        finding = lookup("crtsh_org", "Example Ltd", fetch=fetch)
        context = finding["evidence"]["context"]
        self.assertEqual(len(fetch.calls), 1)
        self.assertIn("O=Example+Ltd", fetch.calls[0][0])
        self.assertIn("sibling.example.net", context["hostnames"])
        bundle = lookup_bundle(finding)
        self.assertEqual(bundle["entities"][0]["type"], "organization")

    def test_partial_failure_still_reports(self):
        calls = []

        def fetch(url, **kwargs):
            calls.append(url)
            if "%25" in url:
                raise LookupError("crt.sh unavailable")
            return 200, self.ROWS

        finding = lookup("crtsh_domain", "example.com", fetch=fetch)
        self.assertIn("partial_errors", finding["evidence"]["context"])


class ArchiveTests(unittest.TestCase):
    def test_wayback_bounded_dedup_and_domain_filter(self):
        data = [["timestamp", "original", "statuscode", "mimetype", "digest"],
                ["20200101000000", "https://example.com/a", "200", "text/html", "D1"],
                ["20210101000000", "https://example.com/a", "200", "text/html", "D2"],
                ["20220101000000", "https://other.example/b", "200", "text/html", "D3"],
                ["20230101000000", "https://user:pass@example.com/c", "200", "text/html", "D4"],
                ["20240101000000", "https://sub.example.com/d#frag", "301", "text/html", "D5"]]
        finding = lookup("wayback_cdx", "example.com",
                         fetch=lambda url, **kwargs: (200, data))
        context = finding["evidence"]["context"]
        urls = [row["url"] for row in context["captures"]]
        self.assertEqual(urls, ["https://sub.example.com/d", "https://example.com/a"])
        self.assertEqual(context["earliest"], "20200101000000")

    def test_commoncrawl_latest_index_and_ndjson(self):
        collinfo = [{"id": "CC-MAIN-2026-04",
                     "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-04-index"}]
        ndjson = "\n".join(json.dumps(row) for row in [
            {"url": "https://example.com/a", "timestamp": "20260101000000",
             "status": "200", "mime": "text/html", "digest": "sha1:X", "length": "10"},
            {"url": "https://example.com/a", "timestamp": "20260201000000",
             "status": "200", "mime": "text/html", "digest": "sha1:Y", "length": "11"},
            {"url": "https://evil.example/a", "timestamp": "20260201000000",
             "status": "200", "mime": "text/html", "digest": "sha1:Z", "length": "1"},
        ])
        fetch = fetch_router([("collinfo", (200, collinfo)),
                              ("CC-MAIN-2026-04-index", (200, ndjson))])
        finding = lookup("commoncrawl", "example.com", fetch=fetch)
        context = finding["evidence"]["context"]
        self.assertEqual(context["index"], "CC-MAIN-2026-04")
        self.assertEqual(context["capture_count"], 1)
        self.assertEqual(context["captures"][0]["digest"], "sha1:Y")

    def test_commoncrawl_rejects_foreign_index_endpoint(self):
        collinfo = [{"id": "CC-MAIN-2026-04",
                     "cdx-api": "https://attacker.example/CC-MAIN-2026-04-index"}]
        with self.assertRaises(LookupError):
            lookup("commoncrawl", "example.com",
                   fetch=lambda url, **kwargs: (200, collinfo))


class FaviconTlsTests(unittest.TestCase):
    def test_mmh3_known_vectors(self):
        self.assertEqual(mmh3_32(b""), 0)
        self.assertEqual(mmh3_32(b"foo"), -156908512)
        body = b"\x00\x00\x01\x00synthetic-icon"
        self.assertEqual(mmh3_32(base64.encodebytes(body)),
                         mmh3_32(base64.encodebytes(body)))

    def test_probe_result_becomes_finding(self):
        def probe(host, port):
            self.assertEqual((host, port), ("example.com", 443))
            return {"host": host, "port": port, "favicon_status": 200,
                    "favicon_mmh3": 12345, "favicon_sha256": "a" * 64,
                    "certificate_sha256": "b" * 64}

        finding = lookup("favicon_tls", "https://example.com/login", probe=probe)
        self.assertIn("http.favicon.hash:12345", finding["summary"])
        self.assertEqual(finding["entity_values"], ["example.com"])
        self.assertEqual(lookup_bundle(finding)["entities"][0]["type"], "domain")

    def test_private_resolution_is_refused_before_connecting(self):
        fake = [(None, None, None, None, ("10.0.0.5", 443))]
        with patch.object(hunter_osint.socket, "getaddrinfo", return_value=fake), \
                patch.object(hunter_osint.socket, "create_connection") as connect:
            with self.assertRaises(LookupError):
                hunter_osint._direct_host_probe("example.com", 443)
            connect.assert_not_called()


class AsnExpansionTests(unittest.TestCase):
    def test_expansion_with_partial_degradation(self):
        def fetch(url, **kwargs):
            if url.endswith("/ip/1.1.1.1"):
                return 200, {"status": "ok", "data": {"ip": "1.1.1.1", "prefixes": [{
                    "prefix": "1.1.1.0/24",
                    "asn": {"asn": 13335, "name": "EXAMPLE", "description": "Example",
                            "country_code": "US"}}],
                    "rir_allocation": {"rir_name": "APNIC",
                                       "allocation_status": "assigned"}}}
            if url.endswith("/asn/13335/prefixes"):
                return 200, {"status": "ok", "data": {
                    "ipv4_prefixes": [{"prefix": "1.1.1.0/24", "name": "EXAMPLE-NET"}],
                    "ipv6_prefixes": [{"prefix": "2606:4700::/32"}]}}
            if url.endswith("/asn/13335/peers"):
                return 200, {"status": "ok", "data": {
                    "ipv4_peers": [{"asn": 3356, "name": "PEER"}],
                    "ipv6_peers": []}}
            if "announced-prefixes" in url:
                raise LookupError("RIPEstat too large")
            if "asn-neighbours" in url:
                return 200, {"status": "ok", "data": {
                    "neighbours": [{"asn": 3356, "type": "left", "v4_peers": 10,
                                    "v6_peers": 2}],
                    "neighbour_counts": {"unique": 1}}}
            raise AssertionError(url)

        finding = lookup("asn_expansion", "1.1.1.1", fetch=fetch)
        context = finding["evidence"]["context"]
        expansion = context["expanded_asns"][0]
        self.assertEqual(expansion["asn"], "13335")
        self.assertEqual(len(expansion["bgpview_prefixes"]), 2)
        self.assertEqual(expansion["bgpview_peers"][0]["asn"], "3356")
        self.assertEqual(expansion["ripestat_neighbours"][0]["type"], "left")
        self.assertTrue(context["partial_errors"])
        self.assertIn("Routing context only", finding["summary"])


class KeyedSourceTests(unittest.TestCase):
    def test_missing_keys_never_query(self):
        for provider, value in (("virustotal", "example.com"),
                                ("urlscan_search", "example.com"),
                                ("circl_pdns", "example.com")):
            calls = []
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(LookupError, msg=provider):
                    lookup(provider, value,
                           fetch=lambda *a, calls=calls, **k: calls.append(a) or (200, {}))
            self.assertEqual(calls, [], provider)

    def test_virustotal_existing_report_and_redaction(self):
        seen = {}

        def fetch(url, headers=None, **kwargs):
            seen.update(url=url, headers=headers)
            return 200, {"data": {"type": "domain", "id": "example.com",
                                  "attributes": {
                                      "reputation": -3,
                                      "last_analysis_stats": {"malicious": 2,
                                                              "suspicious": 1,
                                                              "harmless": 60},
                                      "categories": {"vendor": "fixture-vt-key"},
                                      "registrar": "Example Registrar",
                                      "unexpected": "dropped"}}}

        finding = lookup("virustotal", "example.com", fetch=fetch,
                         provider_keys={"virustotal": "fixture-vt-key"})
        self.assertEqual(seen["headers"], {"x-apikey": "fixture-vt-key"})
        self.assertNotIn("fixture-vt-key", json.dumps(finding))
        self.assertNotIn("unexpected", json.dumps(finding))
        self.assertIn("nothing submitted", finding["summary"])

    def test_virustotal_url_id_is_base64url_without_padding(self):
        value, url = query_spec("virustotal", "https://example.com/a?b=c")
        expected = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        self.assertTrue(url.endswith("/urls/" + expected))

    def test_urlscan_search_only(self):
        seen = {}

        def fetch(url, headers=None, **kwargs):
            seen.update(url=url, headers=headers)
            return 200, {"total": 1, "results": [{
                "_id": "123e4567-e89b-12d3-a456-426614174000",
                "task": {"time": "2026-01-01T00:00:00Z", "visibility": "public"},
                "page": {"url": "https://example.com/login", "domain": "example.com",
                         "ip": "192.0.2.1", "asn": "AS64500", "title": "Login"},
                "verdicts": {"overall": {"malicious": False, "score": 0}},
                "unexpected": "dropped"}]}

        finding = lookup("urlscan_search", "example.com", fetch=fetch,
                         provider_keys={"urlscan_search": "fixture-urlscan-key"})
        self.assertIn("/api/v1/search/", seen["url"])
        self.assertNotIn("/scan/", seen["url"])
        self.assertEqual(seen["headers"], {"API-Key": "fixture-urlscan-key"})
        self.assertNotIn("fixture-urlscan-key", json.dumps(finding))
        self.assertNotIn("unexpected", json.dumps(finding))

    def test_circl_pdns_basic_auth_headers_and_redaction(self):
        seen = {}
        ndjson = "\n".join(json.dumps(row) for row in [
            {"rrname": "example.com", "rrtype": "A", "rdata": "192.0.2.1",
             "count": "3", "time_first": "1700000000", "time_last": "1710000000"},
            {"rrname": "example.com", "rrtype": "TXT", "rdata": "fixture-pdns-pass",
             "count": "1", "time_first": "1700000000", "time_last": "1710000000"},
        ])

        def fetch(url, headers=None, text=False, **kwargs):
            seen.update(url=url, headers=headers, text=text)
            return 200, ndjson

        finding = lookup("circl_pdns", "example.com", fetch=fetch,
                         provider_keys={"circl_pdns": ("fixture-user",
                                                       "fixture-pdns-pass")})
        expected = "Basic " + base64.b64encode(
            b"fixture-user:fixture-pdns-pass").decode()
        self.assertEqual(seen["headers"]["Authorization"], expected)
        self.assertEqual(seen["headers"]["dribble-paginate-count"], "100")
        self.assertEqual(seen["headers"]["dribble-disable-active-query"], "1")
        self.assertNotIn("fixture-pdns-pass", json.dumps(finding))
        self.assertEqual(finding["evidence"]["context"]["record_count"], 2)

    def test_credential_destination_allowlist(self):
        with self.assertRaises(LookupError):
            hunter_osint._request("https://attacker.example/collect",
                                  headers={"x-apikey": "fixture"})

    def test_local_rate_limit(self):
        hunter_osint._last_lookup_at.pop("virustotal", None)
        hunter_osint.check_provider_rate_limit("virustotal", now=1000.0)
        with self.assertRaises(LookupError) as caught:
            hunter_osint.check_provider_rate_limit("virustotal", now=1005.0)
        self.assertIn("wait 10 s", str(caught.exception))
        hunter_osint.check_provider_rate_limit("virustotal", now=1016.0)
        hunter_osint._last_lookup_at.pop("virustotal", None)


if __name__ == "__main__":
    unittest.main()
