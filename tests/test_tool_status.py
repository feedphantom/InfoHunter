<<<<<<< HEAD
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from osint.tool_status import harvester_key_file_status
from osint.harvester_config import CONFIG_PATH_ENV


class HarvesterKeyFileStatusTests(unittest.TestCase):
    def test_missing_file(self):
        self.assertEqual(harvester_key_file_status([]), "missing")

    def test_valid_yaml_structure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("apikeys:\n  github:\n    key: secret-value\n", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "valid")

    def test_invalid_yaml_does_not_return_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("apikeys: [unterminated", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "invalid_yaml")

    def test_unexpected_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("some: value\n", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "invalid_structure")

    def test_checks_selected_configuration_without_falling_back_if_it_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            selected = Path(directory) / "selected keys.yaml"
            with patch.dict("os.environ", {CONFIG_PATH_ENV: str(selected)}):
                self.assertEqual(harvester_key_file_status(), "missing")
                selected.write_text("apikeys: {github: {key: test-value}}", encoding="utf-8")
                self.assertEqual(harvester_key_file_status(), "valid")

    def test_duplicate_provider_keys_are_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("apikeys: {github: {key: first}, github: {key: second}}", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "invalid_yaml")
=======
import tempfile
import unittest
from pathlib import Path

from osint.tool_status import harvester_key_file_status


class HarvesterKeyFileStatusTests(unittest.TestCase):
    def test_missing_file(self):
        self.assertEqual(harvester_key_file_status([]), "missing")

    def test_valid_yaml_structure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("apikeys:\n  github:\n    key: secret-value\n", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "valid")

    def test_invalid_yaml_does_not_return_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("apikeys: [unterminated", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "invalid_yaml")

    def test_unexpected_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api-keys.yaml"
            path.write_text("some: value\n", encoding="utf-8")
            self.assertEqual(harvester_key_file_status([path]), "invalid_structure")
>>>>>>> origin/main
