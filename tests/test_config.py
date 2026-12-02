<<<<<<< HEAD
import unittest
import tempfile
from pathlib import Path
from dotenv import dotenv_values

from osint.config import Settings, save_api_keys


class SettingsTests(unittest.TestCase):
    def test_reads_known_api_keys_from_injected_environment(self):
        settings = Settings.from_environment({"HIBP_API_KEY": "  test-secret  "})
        self.assertEqual(settings.api_key("HIBP_API_KEY"), "test-secret")
        self.assertIsNone(settings.api_key("VT_API_KEY"))

    def test_status_never_includes_secret_values(self):
        settings = Settings.from_environment({"HIBP_API_KEY": "private-secret"})
        self.assertEqual(settings.api_key_status()[0], {
            "Servicio": "Have I Been Pwned",
            "Estado": "Configurada",
        })
        self.assertNotIn("private-secret", repr(settings))
        self.assertNotIn("private-secret", repr(settings.api_key_status()))

    def test_unknown_key_is_a_programming_error(self):
        with self.assertRaises(KeyError):
            Settings.from_environment({}).api_key("UNKNOWN_KEY")

    def test_saves_and_removes_keys_without_overwriting_other_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            env_path = Path(directory) / ".env"
            env_path.write_text("OTHER_SETTING=keep\nHIBP_API_KEY=old\n", encoding="utf-8")

            save_api_keys(
                {"HIBP_API_KEY": "new secret", "VT_API_KEY": ""},
                remove=["HIBP_API_KEY"],
                env_path=env_path,
            )

            contents = env_path.read_text(encoding="utf-8")
            self.assertIn("OTHER_SETTING=keep", contents)
            self.assertNotIn("HIBP_API_KEY", contents)

            save_api_keys({"VT_API_KEY": "test-token"}, env_path=env_path)
            self.assertEqual(dotenv_values(env_path)["VT_API_KEY"], "test-token")

    def test_rejects_multiline_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                save_api_keys({"VT_API_KEY": "line1\nline2"}, env_path=Path(directory) / ".env")

    def test_abuseipdb_key_is_configurable_and_never_part_of_status(self):
        settings = Settings.from_environment({"ABUSEIPDB_API_KEY": "fixture-abuse-secret"})
        self.assertEqual(settings.api_key("ABUSEIPDB_API_KEY"), "fixture-abuse-secret")
        self.assertIn({"Servicio": "AbuseIPDB", "Estado": "Configurada"}, settings.api_key_status())
        self.assertNotIn("fixture-abuse-secret", repr(settings.api_key_status()))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            save_api_keys({"ABUSEIPDB_API_KEY": "fixture-abuse-secret"}, env_path=path)
            self.assertEqual(dotenv_values(path)["ABUSEIPDB_API_KEY"], "fixture-abuse-secret")
            save_api_keys({}, remove=["ABUSEIPDB_API_KEY"], env_path=path)
            self.assertNotIn("ABUSEIPDB_API_KEY", dotenv_values(path))


if __name__ == "__main__":
    unittest.main()
=======
import unittest

from osint.config import Settings


class SettingsTests(unittest.TestCase):
    def test_reads_known_api_keys_from_injected_environment(self):
        settings = Settings.from_environment({"HIBP_API_KEY": "  test-secret  "})
        self.assertEqual(settings.api_key("HIBP_API_KEY"), "test-secret")
        self.assertIsNone(settings.api_key("VT_API_KEY"))

    def test_status_never_includes_secret_values(self):
        settings = Settings.from_environment({"HIBP_API_KEY": "private-secret"})
        self.assertEqual(settings.api_key_status()[0], {
            "Servicio": "Have I Been Pwned",
            "Estado": "Configurada",
        })
        self.assertNotIn("private-secret", repr(settings))
        self.assertNotIn("private-secret", repr(settings.api_key_status()))

    def test_unknown_key_is_a_programming_error(self):
        with self.assertRaises(KeyError):
            Settings.from_environment({}).api_key("UNKNOWN_KEY")


if __name__ == "__main__":
    unittest.main()
>>>>>>> origin/main
