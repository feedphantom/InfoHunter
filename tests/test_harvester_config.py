import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from osint import domain_analyzer, harvester_config
from osint.harvester_config import (
    CONFIG_PATH_ENV,
    HarvesterConfigError,
    config_candidates,
    read_config,
    resolve_config_path,
    subprocess_environment,
    update_config,
)


class HarvesterConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.path = self.directory / "claves privadas ñ.yaml"

    def write(self, text):
        self.path.write_text(text, encoding="utf-8")
        return read_config(self.path)

    def test_snapshot_contains_only_masked_field_metadata(self):
        snapshot = self.write("apikeys:\n  custom:\n    id: private-id\n    secret: private-value\n")
        fields = {field.path: field for field in snapshot.fields}
        self.assertTrue(fields[("custom", "secret")].configured)
        self.assertNotIn("private-id", repr(snapshot))
        self.assertNotIn("private-value", repr(snapshot))
        self.assertFalse(hasattr(snapshot, "config"))

    def test_numeric_or_boolean_credentials_are_present_and_can_be_cleared(self):
        for value in ("123456", "false", "0"):
            with self.subTest(value_type=value):
                snapshot = self.write(f"apikeys:\n  github: {{key: {value}}}\n  profundis: {{max_credits: 10}}\n")
                fields = {field.path: field for field in snapshot.fields}
                self.assertTrue(fields[("github", "key")].configured)
                self.assertNotIn(("profundis", "max_credits"), fields)
                self.assertNotIn("123456", repr(snapshot))
                updated = update_config(self.path, clear=[("github", "key")], expected_fingerprint=snapshot.fingerprint)
                self.assertFalse(next(field for field in updated.fields if field.path == ("github", "key")).configured)

    def test_provider_case_alias_uses_actual_spelling_without_empty_duplicate(self):
        snapshot = self.write("apikeys: {GitHub: {key: existing-value, custom: keep-me}}")
        github_fields = [field for field in snapshot.fields if field.path[0].casefold() == "github"]
        self.assertEqual({field.path[0] for field in github_fields}, {"GitHub"})
        self.assertTrue(next(field for field in github_fields if field.path == ("GitHub", "key")).configured)
        update_config(self.path, {("GitHub", "key"): "replacement"}, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(yaml.safe_load(self.path.read_text())["apikeys"],
                         {"GitHub": {"key": "replacement", "custom": "keep-me"}})

    def test_exact_canonical_provider_takes_precedence_for_template_fields(self):
        snapshot = self.write("apikeys: {GitHub: {custom: alias}, github: {key: canonical}}")
        fields = {field.path: field for field in snapshot.fields}
        self.assertTrue(fields[("github", "key")].configured)
        self.assertNotIn(("GitHub", "key"), fields)

    def test_missing_file_requires_explicit_creation_and_uses_blank_template(self):
        snapshot = read_config(self.path)
        self.assertFalse(snapshot.exists)
        self.assertTrue(snapshot.fields)
        self.assertFalse(any(field.configured for field in snapshot.fields))
        with self.assertRaises(HarvesterConfigError) as caught:
            update_config(self.path, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(caught.exception.code, "missing")
        created = update_config(self.path, {("github", "key"): "new-test-key"},
                                expected_fingerprint=snapshot.fingerprint, create=True)
        self.assertTrue(created.exists)
        self.assertEqual(yaml.safe_load(self.path.read_text())["apikeys"]["github"]["key"], "new-test-key")

    def test_explicit_creation_can_create_a_new_private_parent_directory(self):
        path = self.directory / "new home" / ".theHarvester" / "api-keys.yaml"
        snapshot = read_config(path)
        result = update_config(path, create=True, expected_fingerprint=snapshot.fingerprint)
        self.assertTrue(result.exists)
        if os.name != "nt":
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)

    def test_preserves_other_providers_unknown_metadata_and_blank_inputs(self):
        snapshot = self.write(
            "version: 2\napikeys:\n  github:\n    key: keep-me\n  tomba:\n"
            "    key: replace-me\n    secret: keep-secret\n  custom:\n"
            "    max_credits: 10\n    unknown: [one, two]\nextra: {nested: yes}\n"
        )
        before = yaml.safe_load(self.path.read_text())
        update_config(self.path, {("github", "key"): "", ("tomba", "key"): "new-value"},
                      expected_fingerprint=snapshot.fingerprint)
        after = yaml.safe_load(self.path.read_text())
        before["apikeys"]["tomba"]["key"] = "new-value"
        self.assertEqual(after, before)

    def test_explicit_clearing_does_not_remove_other_provider_fields(self):
        snapshot = self.write("apikeys:\n  tomba:\n    key: keep-me\n    secret: clear-me\n")
        updated = update_config(self.path, {("tomba", "secret"): "ignored"},
                                clear=[("tomba", "secret")], expected_fingerprint=snapshot.fingerprint)
        fields = {field.path: field.configured for field in updated.fields}
        self.assertTrue(fields[("tomba", "key")])
        self.assertFalse(fields[("tomba", "secret")])
        self.assertIsNone(yaml.safe_load(self.path.read_text())["apikeys"]["tomba"]["secret"])

    def test_lists_and_scalar_providers_are_editable_without_losing_structure(self):
        snapshot = self.write("apikeys:\n  custom: scalar-value\n  pool:\n    keys: [first, second]\n")
        updated = update_config(self.path, {("pool", "keys", "1"): "replacement"},
                                clear=[("custom",)], expected_fingerprint=snapshot.fingerprint)
        data = yaml.safe_load(self.path.read_text())["apikeys"]
        self.assertEqual(data, {"custom": None, "pool": {"keys": ["first", "replacement"]}})
        self.assertFalse(next(field for field in updated.fields if field.path == ("custom",)).configured)

    def test_changing_one_aliased_provider_leaves_the_other_untouched(self):
        snapshot = self.write("apikeys:\n  first: &shared {key: initial}\n  second: *shared\n")
        update_config(self.path, {("first", "key"): "replacement"}, expected_fingerprint=snapshot.fingerprint)
        data = yaml.safe_load(self.path.read_text())["apikeys"]
        self.assertEqual(data["second"]["key"], "initial")

    def test_invalid_yaml_duplicates_and_unsafe_tags_have_safe_errors(self):
        for contents in (
            "apikeys: [private-value",
            "apikeys:\n  github: {key: private-value, key: duplicate}\n",
            "apikeys: !!python/object/apply:os.system ['private-value']\n",
            "apikeys: {loop: &loop [*loop]}\n",
        ):
            with self.subTest(contents_type=contents[:12]):
                self.path.write_text(contents, encoding="utf-8")
                with self.assertRaises(HarvesterConfigError) as caught:
                    read_config(self.path)
                self.assertNotIn("private-value", str(caught.exception))
                self.assertIn(caught.exception.code, {"invalid_yaml", "invalid_structure"})

    def test_rejects_nonmapping_apikeys(self):
        for contents in ("[]", "apikeys: []", "other: value", "apikeys: null"):
            self.path.write_text(contents, encoding="utf-8")
            with self.assertRaises(HarvesterConfigError) as caught:
                read_config(self.path)
            self.assertEqual(caught.exception.code, "invalid_structure")

    def test_rejects_large_files_and_exponentially_expanding_aliases(self):
        self.path.write_bytes(b"apikeys: {}\n#" + b"x" * harvester_config.MAX_CONFIG_BYTES)
        with self.assertRaises(HarvesterConfigError) as caught:
            read_config(self.path)
        self.assertEqual(caught.exception.code, "invalid_structure")
        layers = ["apikeys:", "  layer0: &a0 [initial]"]
        for index in range(1, 16):
            layers.append(f"  layer{index}: &a{index} [*a{index - 1}, *a{index - 1}]")
        self.path.write_text("\n".join(layers), encoding="utf-8")
        with self.assertRaises(HarvesterConfigError) as caught:
            read_config(self.path)
        self.assertEqual(caught.exception.code, "invalid_structure")

    def test_stale_snapshot_does_not_overwrite_external_edits(self):
        snapshot = self.write("apikeys: {github: {key: initial}}")
        external = "apikeys: {github: {key: external}}"
        self.path.write_text(external, encoding="utf-8")
        with self.assertRaises(HarvesterConfigError) as caught:
            update_config(self.path, {("github", "key"): "stale"}, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(caught.exception.code, "conflict")
        self.assertEqual(self.path.read_text(), external)

    def test_edit_during_serialization_is_detected_before_replacement(self):
        snapshot = self.write("apikeys: {github: {key: initial}}")
        dump = yaml.safe_dump
        external = "apikeys: {github: {key: concurrent}}"
        def external_edit(*args, **kwargs):
            self.path.write_text(external, encoding="utf-8")
            return dump(*args, **kwargs)
        with patch("osint.harvester_config.yaml.safe_dump", side_effect=external_edit):
            with self.assertRaises(HarvesterConfigError) as caught:
                update_config(self.path, {("github", "key"): "stale"}, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(caught.exception.code, "conflict")
        self.assertEqual(self.path.read_text(), external)

    def test_replace_failure_preserves_original_and_removes_temporary_file(self):
        snapshot = self.write("apikeys: {github: {key: initial}}")
        original = self.path.read_bytes()
        with patch("osint.harvester_config.os.replace", side_effect=PermissionError):
            with self.assertRaises(HarvesterConfigError) as caught:
                update_config(self.path, {("github", "key"): "replacement"}, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(caught.exception.code, "write_failed")
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.directory.glob(".infohunter-keys-*")), [])

    def test_rejects_multiline_or_container_replacement_without_writing(self):
        snapshot = self.write("apikeys: {github: {key: initial}}")
        original = self.path.read_bytes()
        for changes in ({("github", "key"): "first\nprivate-value"}, {("github",): "erase-provider"}):
            with self.assertRaises(HarvesterConfigError) as caught:
                update_config(self.path, changes, expected_fingerprint=snapshot.fingerprint)
            self.assertEqual(caught.exception.code, "invalid_change")
            self.assertEqual(self.path.read_bytes(), original)

    def test_path_selection_expands_variables_spaces_home_and_relative_paths(self):
        with patch.dict(os.environ, {CONFIG_PATH_ENV: str(self.path), "INFOHUNTER_TEST_DIR": str(self.directory)}):
            self.assertEqual(resolve_config_path(), self.path.resolve())
            self.assertEqual(config_candidates()[0], self.path.resolve())
            self.assertEqual(resolve_config_path("%INFOHUNTER_TEST_DIR%/claves privadas ñ.yaml"), self.path.resolve())
            self.assertEqual(resolve_config_path("$INFOHUNTER_TEST_DIR/claves privadas ñ.yaml"), self.path.resolve())
        with patch.object(harvester_config, "ROOT", self.directory):
            self.assertEqual(resolve_config_path("relative keys.yaml"), (self.directory / "relative keys.yaml").resolve())
        self.assertEqual(resolve_config_path("~/.theHarvester/api-keys.yaml"), (Path.home() / ".theHarvester" / "api-keys.yaml").resolve())

    def test_rejects_foreign_absolute_paths(self):
        value = "/home/example/keys.yaml" if os.name == "nt" else "C:\\Users\\example\\keys.yaml"
        with self.assertRaises(HarvesterConfigError) as caught:
            resolve_config_path(value)
        self.assertEqual(caught.exception.code, "invalid_path")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_saved_files_are_private(self):
        snapshot = read_config(self.path)
        update_config(self.path, create=True, expected_fingerprint=snapshot.fingerprint)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)


class HarvesterRuntimeConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.path = self.directory / "selección con espacios ñ.yaml"
        self.path.write_text("apikeys: {github: {key: fixture-not-secret}}", encoding="utf-8")
        # Every automatic discovery in these tests stays inside the fixture;
        # neither local user credentials nor upstream user files are read.
        self.environment = patch.dict(os.environ, {CONFIG_PATH_ENV: ""})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.candidates = patch("osint.harvester_config.config_candidates", return_value=[self.directory / "empty-home" / ".theHarvester" / "api-keys.yaml"])
        self.candidates.start()
        self.addCleanup(self.candidates.stop)
        resolver = patch("osint.domain_analyzer.require_tool", return_value=str(self.directory / "theHarvester.exe"))
        resolver.start()
        self.addCleanup(resolver.stop)

    @unittest.skipUnless(importlib.util.find_spec("theHarvester"), "Optional theHarvester is not installed")
    def test_selected_file_is_consumed_by_installed_upstream_loader(self):
        environment_before = dict(os.environ)
        child_environment = subprocess_environment(self.path, self.directory / "run")
        result = subprocess.run(
            [sys.executable, "-c", "from theHarvester.lib.core import Core; Core.quiet=True; print(Core.api_keys()['github']['key']=='fixture-not-secret')"],
            env=child_environment, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, "Installed loader probe failed without exposing its output")
        self.assertEqual(result.stdout.strip(), "True")
        self.assertEqual(dict(os.environ), environment_before)
        self.assertEqual(self.path.read_text(), "apikeys: {github: {key: fixture-not-secret}}")

    @patch("osint.domain_analyzer.subprocess.run")
    def test_analysis_stages_selected_file_and_cleans_private_home(self, run):
        def fake_run(command, **kwargs):
            home = Path(kwargs["env"]["USERPROFILE"])
            staged = home / ".theHarvester" / "api-keys.yaml"
            self.assertEqual(staged.read_bytes(), self.path.read_bytes())
            self.assertNotIn("fixture-not-secret", repr(command))
            prefix = command[command.index("-f") + 1]
            Path(prefix + ".json").write_text(json.dumps({"emails": ["example@example.com"]}), encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")
        run.side_effect = fake_run
        with patch.dict(os.environ, {CONFIG_PATH_ENV: str(self.path)}):
            result = domain_analyzer.theharvester_search("example.com")
        self.assertEqual(result["emails"], ["example@example.com"])
        self.assertFalse(Path(run.call_args.kwargs["env"]["USERPROFILE"]).exists())

    @patch("osint.domain_analyzer.subprocess.run")
    def test_automatically_discovered_file_is_staged_with_no_explicit_environment(self, run):
        def fake_run(command, **kwargs):
            staged = Path(kwargs["env"]["USERPROFILE"]) / ".theHarvester" / "api-keys.yaml"
            self.assertEqual(staged.read_bytes(), self.path.read_bytes())
            prefix = command[command.index("-f") + 1]
            Path(prefix + ".json").write_text("{}", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")
        run.side_effect = fake_run
        with patch("osint.harvester_config.config_candidates", return_value=[self.directory / "missing.yaml", self.path]):
            result = domain_analyzer.theharvester_search("example.com")
        self.assertNotIn("error", result)
        self.assertIn("env", run.call_args.kwargs)

    @patch("osint.domain_analyzer.subprocess.run")
    def test_without_existing_discovered_file_preserves_upstream_default_creation(self, run):
        def fake_run(command, **kwargs):
            self.assertNotIn("env", kwargs)
            prefix = command[command.index("-f") + 1]
            Path(prefix + ".json").write_text("{}", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")
        run.side_effect = fake_run
        result = domain_analyzer.theharvester_search("example.com")
        self.assertNotIn("error", result)

    @patch("osint.domain_analyzer.subprocess.run")
    def test_missing_or_invalid_explicit_file_never_falls_back_to_defaults(self, run):
        missing = domain_analyzer.theharvester_search("example.com", config_path=self.directory / "missing.yaml")
        self.assertIn("error", missing)
        self.path.write_text("apikeys: [fixture-not-secret", encoding="utf-8")
        invalid = domain_analyzer.theharvester_search("example.com", config_path=self.path)
        self.assertIn("error", invalid)
        self.assertNotIn("fixture-not-secret", repr(invalid))
        run.assert_not_called()

    @patch("osint.domain_analyzer.subprocess.run", side_effect=subprocess.TimeoutExpired("theHarvester", 180))
    def test_timeout_removes_staged_credentials(self, run):
        result = domain_analyzer.theharvester_search("example.com", config_path=self.path)
        self.assertIn("timed out", result["error"])
        self.assertFalse(Path(run.call_args.kwargs["env"]["USERPROFILE"]).exists())

    def test_separate_runs_use_isolated_snapshots(self):
        other = self.directory / "second.yaml"
        other.write_text("apikeys: {github: {key: second-fixture}}", encoding="utf-8")
        first_env = subprocess_environment(self.path, self.directory / "first")
        second_env = subprocess_environment(other, self.directory / "second")
        self.assertNotEqual(first_env["HOME"], second_env["HOME"])
        self.assertEqual((Path(first_env["HOME"]) / ".theHarvester" / "api-keys.yaml").read_bytes(), self.path.read_bytes())
        self.assertEqual((Path(second_env["HOME"]) / ".theHarvester" / "api-keys.yaml").read_bytes(), other.read_bytes())
