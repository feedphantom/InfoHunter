"""Synthetic, offline tests for the unified PDF template and TLP."""
import base64
import importlib.util as _ilu
import json
import re
import tempfile
import unittest
import zlib
from pathlib import Path

from osint.bundles import analysis_bundle, exposure_bundle
from osint.stix_export import export_stix
from osint.tlp import DEFAULT_TLP, normalize_tlp


def pdf_text(data: bytes) -> str:
    chunks = [data.decode("latin-1", "ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip()
        for candidate in (raw, None):
            try:
                if candidate is None:
                    candidate = base64.a85decode(raw, adobe=True)
                chunks.append(zlib.decompress(candidate)
                              .decode("latin-1", "ignore"))
                break
            except (zlib.error, ValueError):
                continue
    text = "\n".join(chunks)
    text = re.sub(r"\)\s*-?\d+(?:\.\d+)?\s*\(", "", text)
    return text.replace("\\(", "(").replace("\\)", ")")


class PdfTemplateTlpTests(unittest.TestCase):
    def test_normalize_tlp(self):
        self.assertEqual(normalize_tlp(None), DEFAULT_TLP)
        self.assertEqual(normalize_tlp("green"), "TLP:GREEN")
        with self.assertRaises(ValueError):
            normalize_tlp("TLP:PURPLE")

    @unittest.skipUnless(_ilu.find_spec("reportlab"), "reportlab not installed (optional extra [pdf])")
    def test_domain_pdf_tlp_contents_sources_unverified(self):
        from osint.pdf_domain import generate_osint_pdf_domain
        with tempfile.TemporaryDirectory() as output_dir:
            path = generate_osint_pdf_domain(
                "example.test", {}, {}, [], [], {}, {}, [], {}, {},
                output_dir=output_dir, language="es", tlp="TLP:RED",
                consulted_at="2026-12-18T08:00:00+00:00")
            data = Path(path).read_bytes()
        text = pdf_text(data)
        for needle in ("TLP:RED", "Resumen ejecutivo",
                       "Fuentes consultadas", "2026-12-18T08:00:00",
                       "verificar", "limitaciones"):
            self.assertIn(needle, text)
        self.assertIn(b"Keywords (TLP:RED", data)

    @unittest.skipUnless(_ilu.find_spec("reportlab"), "reportlab not installed (optional extra [pdf])")
    def test_email_pdf_omits_credential_values_and_previews(self):
        from osint.pdf_email import generate_osint_pdf_email
        with tempfile.TemporaryDirectory() as output_dir:
            path = generate_osint_pdf_email(
                "person@example.test",
                {"found": True, "breaches": [{
                    "Title": "Synthetic breach", "BreachDate": "2020-01-01",
                    "Domain": "example.test"}]},
                {"found": True, "total_leaks": 1, "leaks": [{
                    "source": "synthetic",
                    "password": "SHOULD-NOT-APPEAR"}]},
                ["example.test"],
                {"records": [{"systemid": "1", "type": "a", "media": "b",
                              "preview": "SECRET-PREVIEW"}]},
                output_dir=output_dir, language="en", tlp="TLP:GREEN")
            data = Path(path).read_bytes()
        text = pdf_text(data)
        self.assertIn("TLP:GREEN", text)
        self.assertIn("Unverified", text)
        self.assertIn("Sources consulted", text)
        self.assertNotIn("SHOULD-NOT-APPEAR", text)
        self.assertNotIn("SECRET-PREVIEW", text)

    @unittest.skipUnless(_ilu.find_spec("reportlab"), "reportlab not installed (optional extra [pdf])")
    def test_username_pdf_spanish_unverified(self):
        from osint.pdf_username import generate_osint_pdf_username
        with tempfile.TemporaryDirectory() as output_dir:
            path = generate_osint_pdf_username(
                "synthetic-user", ["https://example.test/u"], [],
                output_dir=output_dir, language="es", tlp="TLP:AMBER")
            text = pdf_text(Path(path).read_bytes())
        self.assertIn("TLP:AMBER", text)
        self.assertIn("Sin verificar", text)
        self.assertIn("example.test", text)

    def test_bundle_and_stix_carry_tlp(self):
        bundle = analysis_bundle(
            "Dominio", "example.test",
            {"dns": {"a_records": ["192.0.2.42"]}},
            observed_at="2026-01-15T10:00:00+00:00", tlp="TLP:RED")
        self.assertEqual(bundle["tlp"], "TLP:RED")
        self.assertEqual(bundle["classification"]["tlp"], "TLP:RED")
        # STIX inherits the bundle classification when none is passed.
        stix = json.loads(export_stix(bundle))
        marking = next(o for o in stix["objects"]
                       if o["type"] == "marking-definition")
        self.assertEqual(marking["name"], "TLP:RED")
        for obj in stix["objects"]:
            if obj["type"] != "marking-definition":
                self.assertEqual(obj["object_marking_refs"], [marking["id"]])
        exposure = exposure_bundle({"query": "Example", "alerts": {
            "items": [], "recent": []}, "ransomwhere": {"items": []}},
            tlp="TLP:CLEAR")
        self.assertEqual(exposure["tlp"], "TLP:CLEAR")


if __name__ == "__main__":
    unittest.main()
