import json
import unittest
from unittest.mock import Mock, patch

from osint import news


class NewsSearchTests(unittest.TestCase):
    def setUp(self):
        news._last_request_at = 0.0

    def test_formats_gdelt_utc_date_in_madrid_time(self):
        self.assertEqual(news.format_gdelt_seendate("20261201T013000Z"), "01/12/2026 02:30 CET")
        self.assertEqual(news.format_gdelt_seendate("20260701T123000Z"), "01/07/2026 14:30 CEST")
        self.assertEqual(news.format_gdelt_seendate("invalid"), "invalid")

    def test_rejects_empty_oversized_and_invalid_period_without_network(self):
        with patch("osint.news.urlopen") as urlopen_mock:
            for args in [("", "7d"), ("x" * 181, "7d"), ("APT29", "forever")]:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    news.search_news(*args)
            urlopen_mock.assert_not_called()

    @patch("osint.news.urlopen")
    def test_normalizes_and_deduplicates_article_metadata(self, urlopen_mock):
        payload = {"articles": [
            {"title": "Report", "url": "https://example.org/a", "domain": "example.org", "seendate": "20261201T120000Z"},
            {"title": "Duplicate", "url": "https://example.org/a"},
            {"title": "Unsafe", "url": "javascript:alert(1)"},
        ]}
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=None)
        response.read.return_value = json.dumps(payload).encode()
        urlopen_mock.return_value = response

        rows = news.search_news('"APT29"', "7d", 50)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Report")
        self.assertEqual(rows[0]["seendate"], "01/12/2026 13:00 CET")
        self.assertIn("timespan=7d", urlopen_mock.call_args.args[0].full_url)
        self.assertIsNotNone(urlopen_mock.call_args.kwargs["context"])

    @patch("osint.news.time.monotonic", side_effect=[100.0, 102.0])
    def test_applies_request_rate_limit(self, _monotonic):
        news._last_request_at = 99.0
        with patch("osint.news.urlopen") as urlopen_mock:
            with self.assertRaisesRegex(ValueError, "Espera"):
                news.search_news("APT29")
            urlopen_mock.assert_not_called()

    @patch("osint.news.requests.get")
    def test_searches_public_rss_and_atom_feeds_for_matching_titles(self, get_mock):
        payloads = [
            b"<rss><channel><item><title>Example Corp security advisory</title><link>https://cert.example/advisory</link><pubDate>2026-12-01</pubDate><description><![CDATA[<p>Review this alert.</p>]]></description></item></channel></rss>",
            b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Unrelated advisory</title><link href="https://ncsc.example/advisory"/><updated>2026-12-01</updated></entry></feed>',
        ]
        responses = []
        for payload in payloads:
            response = Mock()
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=None)
            response.iter_content.return_value = [payload]
            responses.append(response)
        get_mock.side_effect = responses

        with patch.object(news, "PUBLIC_ADVISORY_FEEDS", (("CERT-EU", "https://cert.example/feed"), ("NCSC UK", "https://ncsc.example/feed"))), patch.object(news, "PUBLIC_HTML_SOURCES", ()):
            result = news.search_public_advisories("Example Corp")

        self.assertEqual(result["sources"], ["CERT-EU", "NCSC UK"])
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(len(result["recent"]), 2)
        self.assertEqual(result["items"][0]["Aviso"], "Example Corp security advisory")
        self.assertEqual(result["items"][0]["Resumen"], "Review this alert.")
        self.assertEqual(result["errors"], [])

    @patch("osint.news.requests.get")
    def test_public_advisories_keep_recent_notices_when_query_has_no_match(self, get_mock):
        payloads = [
            b"<rss><channel><item><title>Recent security advisory</title><link>https://cert.example/advisory</link></item></channel></rss>",
            b"<rss><channel></channel></rss>",
        ]
        responses = []
        for payload in payloads:
            response = Mock()
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=None)
            response.iter_content.return_value = [payload]
            responses.append(response)
        get_mock.side_effect = responses

        with patch.object(news, "PUBLIC_ADVISORY_FEEDS", (("CERT-EU", "https://cert.example/feed"), ("NCSC UK", "https://ncsc.example/feed"))), patch.object(news, "PUBLIC_HTML_SOURCES", ()):
            result = news.search_public_advisories("NoMatchingCompany")

        self.assertEqual(result["items"], [])
        self.assertEqual(len(result["recent"]), 1)

    @patch("osint.news.requests.get")
    def test_public_advisories_reject_invalid_queries_without_network(self, get_mock):
        for query in ["", "x" * 181]:
            with self.subTest(query_length=len(query)), self.assertRaises(ValueError):
                news.search_public_advisories(query)
        get_mock.assert_not_called()

    def test_parses_incibe_public_advisory_cards(self):
        page = b'''<html><article class="node node--type-content-incibe-avisos">
          <h3><a href="/incibe-cert/alerta-temprana/avisos/example"><span>Vulnerabilidad en Example</span></a></h3>
          <div class="postedOnLabel">Publicado el 01/12/2026</div>
          <div class="field field__name-body">El fabricante ha publicado un aviso.</div>
        </article></html>'''

        items = news._parse_incibe_alerts(page)

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["Fuente"], "INCIBE-CERT · España")
        self.assertEqual(items[0]["Fecha"], "01/12/2026")
        self.assertEqual(items[0]["Aviso"], "Vulnerabilidad en Example")
        self.assertEqual(items[0]["Enlace"], "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/example")

    def test_sorts_public_advisories_by_date_across_feed_formats(self):
        data = {
            "sources": [],
            "errors": [],
            "items": [
                {"Fecha": "Mon, 30 Nov 2026 10:00:00 +0000", "Aviso": "Aviso de ayer", "Resumen": ""},
                {"Fecha": "01/12/2026", "Aviso": "Aviso de hoy", "Resumen": ""},
            ],
        }

        result = news.filter_public_advisories("Aviso", data)

        self.assertEqual(result["recent"][0]["Aviso"], "Aviso de hoy")


if __name__ == "__main__":
    unittest.main()
