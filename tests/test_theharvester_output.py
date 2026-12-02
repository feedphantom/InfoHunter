<<<<<<< HEAD
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from osint import domain_analyzer


class TheHarvesterOutputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        environment = patch.dict(os.environ, {"THEHARVESTER_API_KEYS_PATH": ""})
        environment.start()
        self.addCleanup(environment.stop)
        candidates = patch("osint.harvester_config.config_candidates", return_value=[Path(temporary.name) / "missing.yaml"])
        candidates.start()
        self.addCleanup(candidates.stop)
        resolver = patch("osint.domain_analyzer.require_tool", return_value=str(Path(temporary.name) / "theHarvester.exe"))
        resolver.start()
        self.addCleanup(resolver.stop)

    @patch("osint.domain_analyzer.subprocess.run")
    def test_reads_json_generated_from_report_prefix(self, run):
        def write_report(command, **kwargs):
            prefix = command[command.index("-f") + 1]
            with open(prefix + ".json", "w", encoding="utf-8") as handle:
                json.dump({"emails": ["contact@example.com"], "hosts": []}, handle)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        run.side_effect = write_report
        result = domain_analyzer.theharvester_search("example.com")
        command = run.call_args.args[0]
        report_prefix = command[command.index("-f") + 1]

        self.assertFalse(report_prefix.endswith(".json"))
        self.assertEqual(result["emails"], ["contact@example.com"])

    @patch("osint.domain_analyzer.subprocess.run")
    def test_preserves_partial_report_and_summarizes_missing_api_keys(self, run):
        def write_report(command, **kwargs):
            prefix = command[command.index("-f") + 1]
            with open(prefix + ".json", "w", encoding="utf-8") as handle:
                json.dump({"emails": ["contact@example.com"], "hosts": []}, handle)
            return SimpleNamespace(
                returncode=1,
                stdout="Source hunter skipped: missing credentials",
                stderr="",
            )

        run.side_effect = write_report

        result = domain_analyzer.theharvester_search("example.com")

        self.assertEqual(result["emails"], ["contact@example.com"])
        self.assertIn("api-keys.yaml", result["warnings"][0])

    def test_summarizes_certificate_errors_without_copying_raw_output(self):
        warnings = domain_analyzer._theharvester_warnings(
            "ssl CERTIFICATE_VERIFY_FAILED while requesting https://example.invalid"
        )

        self.assertEqual(len(warnings), 1)
        self.assertIn("TLS", warnings[0])
        self.assertNotIn("example.invalid", warnings[0])
=======
import json
import os
import unittest
from unittest.mock import patch

from osint import domain_analyzer


class TheHarvesterOutputTests(unittest.TestCase):
    @patch("osint.domain_analyzer.subprocess.run")
    def test_reads_json_generated_from_report_prefix(self, run):
        def write_report(command, **kwargs):
            prefix = command[command.index("-f") + 1]
            with open(prefix + ".json", "w", encoding="utf-8") as handle:
                json.dump({"emails": ["contact@example.com"], "hosts": []}, handle)
            return None

        run.side_effect = write_report
        result = domain_analyzer.theharvester_search("example.com")
        command = run.call_args.args[0]
        report_prefix = command[command.index("-f") + 1]

        self.assertFalse(report_prefix.endswith(".json"))
        self.assertEqual(result["emails"], ["contact@example.com"])
>>>>>>> origin/main
