import json
import unittest
from unittest.mock import Mock, patch

from osint.public_sources import google_doh, github_profile, _json_get
from osint.results import SourceResult, SourceState
from osint.bundles import analysis_bundle, exposure_bundle


class PublicSourceTests(unittest.TestCase):
    @patch("osint.public_sources._json_get")
    def test_dns_distinguishes_empty_failure_and_partial(self, fetch):
        fetch.return_value = (200, {"Status": 3})
        self.assertFalse(google_doh("example.com")["found"])
        self.assertEqual(fetch.call_args.kwargs["params"]["edns_client_subnet"], "0.0.0.0/0")
        fetch.return_value = (200, {"Status": 2})
        self.assertIn("error", google_doh("example.com"))
        fetch.return_value = (200, {"Status": 0, "TC": True, "Answer": [{"name": "example.com.", "type": 1, "TTL": 60, "data": "192.0.2.1"}]})
        result = google_doh("example.com")
        self.assertIsInstance(result, SourceResult)
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertTrue(result.has_findings)

    @patch("osint.public_sources._json_get")
    def test_github_uses_allowlist_and_does_not_infer_identity(self, fetch):
        fetch.return_value = (200, {"login": "Sample", "id": 123, "email": "private@example.org", "password": "never", "public_repos": 2})
        result = github_profile("sample")
        self.assertTrue(result["found"])
        self.assertEqual(result["profile"]["html_url"], "https://github.com/Sample")
        self.assertNotIn("email", result["profile"])
        self.assertNotIn("password", result["profile"])
        self.assertIn("not proof", result["scope"])
        fetch.return_value = (404, {})
        self.assertFalse(github_profile("missing")["found"])

    @patch("osint.public_sources._json_get")
    def test_invalid_github_handle_never_reaches_network(self, fetch):
        self.assertIn("error", github_profile("a/b"))
        fetch.assert_not_called()

    @patch("osint.public_sources.requests.get")
    def test_http_size_limit_rate_limit_redirect_and_tls(self, get):
        response = Mock(status_code=200)
        get.return_value.__enter__.return_value = response
        response.iter_content.return_value = [b"x" * 256001]
        with self.assertRaises(ValueError):
            _json_get("https://dns.google/resolve")
        self.assertNotEqual(get.call_args.kwargs.get("verify"), False)
        self.assertFalse(get.call_args.kwargs["allow_redirects"])
        for code in (302, 403, 429):
            response.status_code = code
            with self.assertRaises(ValueError):
                _json_get("https://dns.google/resolve")

    @patch("osint.public_sources.google_doh", return_value={"found": True, "records": ["192.0.2.1"]})
    def test_domain_analyzer_selects_only_new_source(self, lookup):
        from osint.domain_analyzer import analyze
        result = analyze("example.com", selected_sources={"google_doh"}, structured=True)
        self.assertEqual(set(result), {"google_doh"})
        self.assertEqual(result["google_doh"].state, SourceState.SUCCESS)
        lookup.assert_called_once_with("example.com")

    @patch.dict("os.environ", {"VT_API_KEY": "test-very-private-key"})
    def test_bundles_exclude_failures_credentials_and_known_keys(self):
        bundle = analysis_bundle("Email", "person@example.com", {
            "hibp": {"found": True, "preview": "person@example.com:password", "password": "never"},
            "intelx": {"records": [{"preview": "credential-value"}]},
            "virustotal": {"password": "never", "token": "never", "detail": "test-very-private-key", "nested": {"api_key": "never", "ok": 3}},
            "failed": {"error": "private-detail"},
        }, "2026-12-02T00:00:00Z")
        serialized = json.dumps(bundle)
        for secret in ("password", "credential-value", "test-very-private-key", "private-detail", "never"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(len(bundle["findings"]), 3)

    def test_exposure_bundle_excludes_fallbacks_and_marks_claims(self):
        bundle = exposure_bundle({"query": "Example", "alerts": {"items": [], "recent": [{"Aviso": "Unrelated"}]}, "ransomwhere": {"items": [{"Víctima / organización": "Example"}], "source_url": "https://ransomwhere.org/developers"}})
        self.assertEqual(len(bundle["findings"]), 1)
        self.assertEqual(bundle["findings"][0]["kind"], "unverified-public-claim")
        self.assertNotIn("Unrelated", json.dumps(bundle))
