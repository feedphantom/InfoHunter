import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest


class NewsDashboardTests(unittest.TestCase):
    def test_news_section_renders_without_making_a_search(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        app = AppTest.from_file(str(app_path), default_timeout=45).run()
        app.sidebar.radio[0].set_value("📰 Noticias").run()

        self.assertEqual(len(app.exception), 0)
        self.assertIn("Término, alias o grupo APT", [item.label for item in app.text_input])
        self.assertTrue(any("se envía a GDELT" in item.value for item in app.warning))

    def test_sidebar_matches_apthunter_navigation_pattern(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        app = AppTest.from_file(str(app_path), default_timeout=45).run()

        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.sidebar.radio[0].label, "Sección")
        # 9 sections: Historial (query history) and Importar CTI both landed.
        self.assertEqual(len(app.sidebar.radio[0].options), 9)
        self.assertIn("🗺️ Mapa de víctimas", app.sidebar.radio[0].options)
        self.assertIn("🕘 Historial", app.sidebar.radio[0].options)
        self.assertIn("📥 Importar CTI", app.sidebar.radio[0].options)
        self.assertEqual(len(app.metric), 4)

    def test_public_exposure_section_renders_without_searching(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        app = AppTest.from_file(str(app_path), default_timeout=45).run()
        app.sidebar.radio[0].set_value("🌐 Exposición pública").run()

        self.assertEqual(len(app.exception), 0)
        self.assertIn("Dominio, organización o grupo", [item.label for item in app.text_input])
        self.assertTrue(any("No introduzcas correos" in item.value for item in app.warning))

    def test_configuration_shows_masked_api_key_fields(self):
        app_path = Path(__file__).resolve().parents[1] / "app.py"
        app = AppTest.from_file(str(app_path), default_timeout=45).run()
        app.sidebar.radio[0].set_value("🔐 Configuración").run()

        self.assertEqual(len(app.exception), 0)
        self.assertIn("Guardar API keys", [button.label for button in app.button])
        provider_inputs = [item for item in app.text_input if str(item.key).startswith("api_key_input_")]
        self.assertEqual(len(provider_inputs), 11)
        for key_name in ("URLSCAN_API_KEY", "CIRCL_PDNS_USERNAME",
                         "CIRCL_PDNS_PASSWORD"):
            self.assertIn(f"api_key_input_{key_name}",
                          [str(item.key) for item in provider_inputs])
        self.assertIn("api_key_input_ABUSECH_AUTH_KEY", [str(item.key) for item in provider_inputs])
        self.assertIn("Ruta del YAML de theHarvester", [item.label for item in app.text_input])


if __name__ == "__main__":
    unittest.main()
