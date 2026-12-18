import unittest
from unittest.mock import Mock, patch

from osint.email_analyzer import (
    analyze_breachdirectory,
    analyze_holehe,
    parse_breachdirectory_response,
)
from osint.results import SourceResult, SourceState


class BreachDirectoryParserTests(unittest.TestCase):
    def test_parses_successful_response_without_failing_on_debug_output(self):
        response = {
            "success": True,
            "found": 2,
            "result": [
                {"sources": ["Example Breach", "Other Breach"], "hash_password": True},
                {"sources": "Another Source", "has_password": False},
            ],
        }

        result = parse_breachdirectory_response("person@example.com", response)

        self.assertTrue(result["found"])
        self.assertEqual(result["total_leaks"], 2)
        self.assertEqual(len(result["leaks"]), 2)
        self.assertEqual(result["sources"], ["Another Source", "Example Breach, Other Breach"])
        self.assertEqual(result["leaks"][0]["has_password"], True)

    def test_rejects_malformed_results_without_raising(self):
        result = parse_breachdirectory_response(
            "person@example.com", {"success": True, "found": 1, "result": None}
        )

        self.assertIn("error", result)
        self.assertEqual(result["email"], "person@example.com")

    @patch("osint.email_analyzer.get_api_key", return_value="test-key")
    @patch("osint.email_analyzer.requests.get")
    def test_breachdirectory_404_is_a_successful_empty_result(self, request_get, _get_key):
        response = Mock(status_code=404, text="")
        request_get.return_value = response

        result = analyze_breachdirectory("person@example.com")

        self.assertFalse(result["found"])
        self.assertNotIn("error", result)
        self.assertEqual(SourceResult.from_value("breachdirectory", result).state, SourceState.SUCCESS)


class HoleheRemovedTests(unittest.TestCase):
    def test_holehe_is_removed_and_never_executes(self):
        # Holehe probes password-recovery flows (not passive), so the
        # source was removed; the stub must error without running tools.
        with patch("subprocess.run") as run:
            result = analyze_holehe("person@example.com")
        run.assert_not_called()
        source_result = SourceResult.from_value("holehe", result)
        self.assertEqual(source_result.state, SourceState.ERROR)
        self.assertIn("removed", result[0])


if __name__ == "__main__":
    unittest.main()
