"""IP section tests use synthetic API values and a stubbed external adapter."""
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from dotenv import dotenv_values
from streamlit.testing.v1 import AppTest

from hunter_common import make_bundle
from osint.config import save_api_keys
from osint.ip_reputation import public_ip


class IPReputationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.directory = Path(directory)
        self.stack.enter_context(patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory, "ABUSEIPDB_API_KEY": "fixture-abuse-key"}))
        self.stack.enter_context(patch("dotenv.load_dotenv", return_value=False))
        self.adapter = ModuleType("hunter_osint")
        self.adapter.render_enrichment = Mock()
        self.adapter.lookup_bundle = lambda finding: make_bundle("Hunter OSINT", [finding], [{"type": "ip", "value": "1.1.1.1"}])
        # Restore only this entry afterwards: patch.dict("sys.modules", ...)
        # would also drop modules first imported during the test (numpy via
        # st.dataframe), and numpy cannot be loaded twice in one process.
        previous = sys.modules.get("hunter_osint")
        sys.modules["hunter_osint"] = self.adapter
        self.stack.callback(
            lambda: sys.modules.pop("hunter_osint", None)
            if previous is None
            else sys.modules.__setitem__("hunter_osint", previous)
        )
        self.index = self.stack.enter_context(patch("hunter_bridge.index_bundle"))
        self.handoff = self.stack.enter_context(patch("hunter_bridge.render_case_handoff"))

    def app(self, language="es", target=""):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.session_state["selected_view"] = "🛡️ Reputación IP"
        app.session_state["ui_language"] = language
        app.session_state["ip_reputation_target"] = target
        app.run()
        self.assertFalse(app.exception)
        return app

    def test_section_is_translated_and_does_not_query_on_entry(self):
        for language, heading, prompt in [("es", "Reputación de IP pública", "Dirección IP pública (IPv4 o IPv6)"), ("en", "Public IP reputation", "Public IP address (IPv4 or IPv6)")]:
            app = self.app(language)
            self.assertIn(heading, [item.value for item in app.subheader])
            self.assertIn(prompt, [item.label for item in app.text_input])
        self.adapter.render_enrichment.assert_not_called()
        self.index.assert_not_called()

    def test_exact_ip_normalization_and_nonpublic_addresses_rejected(self):
        self.assertEqual(public_ip(" 1.1.1.1 "), "1.1.1.1")
        self.assertEqual(public_ip("2606:4700:4700:0:0:0:0:1111"), "2606:4700:4700::1111")
        for target in ["127.0.0.1", "10.0.0.1", "203.0.113.1", "::1", "ff02::1", "fe80::1%12", "https://1.1.1.1", "example.com"]:
            app = self.app(target=target)
            self.assertTrue(app.error)
        self.adapter.render_enrichment.assert_not_called()

    def test_valid_ip_only_prepares_explicit_provider_controls(self):
        self.app("en", "1.1.1.1")
        call = self.adapter.render_enrichment.call_args
        self.assertEqual(call.args, (["1.1.1.1"],))
        self.assertEqual(call.kwargs["api_key"], "fixture-abuse-key")
        self.assertEqual(call.kwargs["language"], "en")
        self.index.assert_not_called()

    def test_results_enter_index_and_handoff_without_api_key(self):
        finding = {"id": "fixture-ip-1", "title": "AbuseIPDB · 1.1.1.1", "source": "AbuseIPDB", "source_url": "https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1&maxAgeInDays=30", "entity_values": ["1.1.1.1"], "evidence": {"provider_id": "abuseipdb", "query": "1.1.1.1", "context": {"abuseConfidenceScore": 0, "totalReports": 0}}}
        self.adapter.render_enrichment.side_effect = lambda *args, **kwargs: kwargs["on_finding"](finding)
        app = self.app("en", "1.1.1.1")
        bundle = self.index.call_args.args[0]
        self.assertEqual(bundle["producer"], "InfoHunter")
        self.assertEqual(bundle["entities"][0]["type"], "ip")
        self.assertEqual(bundle["findings"][0]["evidence"]["context"]["totalReports"], 0)
        self.assertNotIn("fixture-abuse-key", repr(bundle))
        self.assertNotIn("fixture-abuse-key", repr(app.session_state["ip_reputation_results"]))
        self.handoff.assert_called_once()
        app.text_input(key="ip_reputation_target").set_value("8.8.8.8")
        self.adapter.render_enrichment.side_effect = None
        self.index.reset_mock()
        self.handoff.reset_mock()
        app.run()
        self.assertFalse(app.exception)
        self.index.assert_not_called()
        self.handoff.assert_not_called()

    def test_removing_key_in_settings_disables_it_in_the_running_app(self):
        env_path = self.directory / ".env"
        env_path.write_text("ABUSEIPDB_API_KEY='fixture-abuse-key'\nHUNTER_API_KEY='keep-fixture'\n", encoding="utf-8")
        self.stack.enter_context(patch.dict(os.environ, {"HUNTER_API_KEY": "keep-fixture"}))
        self.stack.enter_context(patch("osint.harvester_config.config_candidates", return_value=[self.directory / "missing-api-keys.yaml"]))
        self.stack.enter_context(patch("osint.harvester_config._template", return_value={"apikeys": {"github": {"key": None}}}))
        self.stack.enter_context(patch("dashboard.save_api_keys", side_effect=lambda values, remove: save_api_keys(values, remove, env_path=env_path)))
        app = self.app(target="1.1.1.1")
        app.sidebar.radio[0].set_value("🔐 Configuración").run()
        self.assertFalse(app.exception)
        app.checkbox(key="api_key_clear_ABUSEIPDB_API_KEY").check()
        next(button for button in app.button if button.label == "Guardar API keys").click().run()
        self.assertFalse(app.exception)
        self.assertNotIn("ABUSEIPDB_API_KEY", dotenv_values(env_path))
        self.assertNotIn("ABUSEIPDB_API_KEY", os.environ)
        self.assertEqual(os.environ["HUNTER_API_KEY"], "keep-fixture")
        self.adapter.render_enrichment.reset_mock()
        app.sidebar.radio[0].set_value("🛡️ Reputación IP").run()
        app.text_input(key="ip_reputation_target").set_value("1.1.1.1").run()
        self.assertFalse(app.exception)
        self.assertIsNone(self.adapter.render_enrichment.call_args.kwargs["api_key"])

    def test_suite_link_prefills_ip_and_language_once_without_querying(self):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.query_params.update({"section": "ip-reputation", "ip": "2606:4700:4700:0:0:0:0:1111", "lang": "en", "keep": "fixture"})
        app.run()
        self.assertFalse(app.exception)
        self.assertEqual(app.sidebar.radio[0].value, "🛡️ Reputación IP")
        self.assertEqual(app.sidebar.selectbox[0].value, "en")
        self.assertEqual(app.text_input(key="ip_reputation_target").value, "2606:4700:4700::1111")
        self.assertEqual(set(app.query_params), {"keep"})
        self.assertEqual(self.adapter.render_enrichment.call_args.args, (["2606:4700:4700::1111"],))
        self.assertFalse(app.session_state.get("ip_reputation_results"))
        self.index.assert_not_called()
        app.text_input(key="ip_reputation_target").set_value("8.8.8.8").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.text_input(key="ip_reputation_target").value, "8.8.8.8")
        self.assertEqual(self.adapter.render_enrichment.call_args.args, (["8.8.8.8"],))
        self.index.assert_not_called()

    def test_invalid_suite_link_displays_error_without_provider_controls(self):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=45)
        app.query_params.update({"section": "ip-reputation", "ip": "http://127.0.0.1", "lang": "en", "keep": "fixture"})
        app.run()
        self.assertFalse(app.exception)
        self.assertTrue(any("valid IPv4 or IPv6" in item.value for item in app.markdown))
        self.assertEqual(app.text_input(key="ip_reputation_target").value, "")
        self.assertEqual(set(app.query_params), {"keep"})
        self.adapter.render_enrichment.assert_not_called()
        self.index.assert_not_called()


if __name__ == "__main__":
    unittest.main()
