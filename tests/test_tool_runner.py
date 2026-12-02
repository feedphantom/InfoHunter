"""CLI resolution tests use inert files, never run optional tools or the network."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from osint.tool_runner import require_tool, resolve_tool
from osint.tool_status import optional_tool_status


class ToolResolutionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.scripts = self.root / "environment with spaces" / "Scripts"
        self.scripts.mkdir(parents=True)
        self.configured = self.root / "configured scripts"
        self.configured.mkdir()
        self.stack.enter_context(patch("osint.tool_runner.sys.executable", str(self.scripts / "python.exe")))
        self.stack.enter_context(patch("osint.tool_runner.sysconfig.get_path", return_value=str(self.configured)))
        self.stack.enter_context(patch("osint.tool_runner._WINDOWS", True))
        self.which = self.stack.enter_context(patch("osint.tool_runner.shutil.which", return_value=None))

    def executable(self, directory, name):
        path = directory / name
        path.write_text("inert fixture", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def test_prefers_current_windows_environment_even_with_foreign_or_empty_path(self):
        local = self.executable(self.scripts, "sherlock.exe")
        foreign = self.executable(self.root, "foreign-sherlock.exe")
        self.which.return_value = foreign
        for path in ("", str(self.root / "another environment")):
            with patch.dict(os.environ, {"PATH": path}):
                before = dict(os.environ)
                self.assertEqual(require_tool("sherlock"), local)
                self.assertEqual(dict(os.environ), before)
        self.which.assert_not_called()

    def test_posix_environment_uses_bin_script_without_windows_suffix(self):
        scripts = self.root / "posix environment" / "bin"
        scripts.mkdir(parents=True)
        command = self.executable(scripts, "maigret")
        with patch("osint.tool_runner.sys.executable", str(scripts / "python")), patch("osint.tool_runner._WINDOWS", False):
            self.assertEqual(resolve_tool("maigret"), command)
        self.which.assert_not_called()

    def test_uses_active_sysconfig_script_directory_before_path(self):
        command = self.executable(self.configured, "holehe.exe")
        self.assertEqual(resolve_tool("holehe"), command)
        self.which.assert_not_called()

    def test_path_fallback_is_absolute_and_absence_is_explicit(self):
        foreign = self.executable(self.root, "external-tool.exe")
        self.which.return_value = foreign
        self.assertEqual(require_tool("sherlock"), foreign)
        self.which.assert_called_once_with("sherlock")
        self.which.return_value = None
        self.assertIsNone(resolve_tool("sherlock"))
        with self.assertRaises(FileNotFoundError):
            require_tool("sherlock")

    def test_path_and_command_injection_are_not_tool_names(self):
        for command in ("", "../sherlock", "a/b", "a\\b", "bad\0name"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                resolve_tool(command)

    def test_status_matches_environment_resolution_without_starting_tools(self):
        for command in ("sherlock", "maigret", "holehe", "theHarvester"):
            self.executable(self.scripts, command + ".exe")
        with patch("subprocess.run") as run:
            self.assertTrue(all(optional_tool_status().values()))
            run.assert_not_called()

    def test_harvester_importable_package_is_available_without_cli_shim(self):
        with patch("osint.tool_status.importlib.util.find_spec", return_value=object()) as spec:
            status = optional_tool_status()
        self.assertTrue(status.pop("theHarvester"))
        self.assertFalse(any(status.values()))
        spec.assert_called_once_with("theHarvester")
        for error in (ImportError("fixture"), ValueError("partial spec")):
            with patch("osint.tool_status.importlib.util.find_spec", side_effect=error):
                self.assertFalse(any(optional_tool_status().values()))

    def test_runners_use_environment_executables_with_no_path(self):
        from osint import domain_analyzer, email_analyzer, username_analyzer
        paths = {tool: self.executable(self.scripts, tool + ".exe")
                 for tool in ("sherlock", "maigret", "holehe", "theHarvester")}

        def fake_run(command, **kwargs):
            self.assertIn(command[0], paths.values())
            self.assertTrue(Path(command[0]).is_absolute())
            self.assertFalse(kwargs.get("shell", False))
            if command[0] == paths["sherlock"]:
                folder = Path(command[command.index("--folderoutput") + 1])
                (folder / "fixture-user.csv").write_text("exists,url_user\nClaimed,https://example.test/fixture-user\n")
            elif command[0] == paths["maigret"]:
                folder = Path(command[command.index("--folderoutput") + 1])
                (folder / "report_fixture-user.csv").write_text("exists,url_user\nClaimed,https://example.test/fixture-user\n")
            elif command[0] == paths["holehe"]:
                (Path(kwargs["cwd"]) / "holehe_fixture_person@example.com_results.csv").write_text("domain\nexample.test\n")
            else:
                prefix = command[command.index("-f") + 1]
                Path(prefix + ".json").write_text(json.dumps({"emails": ["person@example.test"]}))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.dict(os.environ, {"PATH": "", "THEHARVESTER_API_KEYS_PATH": ""}), patch("osint.harvester_config.config_candidates", return_value=[self.root / "missing.yaml"]), patch("osint.domain_analyzer.importlib.util.find_spec", return_value=None), patch("subprocess.run", side_effect=fake_run) as run:
            self.assertEqual(username_analyzer.analyze_with_sherlock("fixture-user"), ["https://example.test/fixture-user"])
            self.assertEqual(username_analyzer.analyze_with_maigret("fixture-user"), ["https://example.test/fixture-user"])
            self.assertEqual(email_analyzer.analyze_holehe("person@example.com"), ["example.test"])
            self.assertEqual(domain_analyzer.theharvester_search("example.test")["emails"], ["person@example.test"])
        self.assertEqual(run.call_count, 4)


if __name__ == "__main__":
    unittest.main()
