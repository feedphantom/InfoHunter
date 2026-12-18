import importlib.util as _ilu
import unittest as _unittest

if _ilu.find_spec("reportlab") is None:  # optional extra [pdf]
    raise _unittest.SkipTest("reportlab not installed (optional extra [pdf])")
import tempfile
import unittest
from pathlib import Path

from osint.pdf_domain import _theharvester_ip_count, generate_osint_pdf_domain


class DomainPdfTests(unittest.TestCase):
    def test_counts_theharvester_ip_values(self):
        self.assertEqual(_theharvester_ip_count({"ips": ["192.0.2.1", "192.0.2.2"]}), 2)
        self.assertEqual(_theharvester_ip_count({"ips": "192.0.2.1"}), 1)
        self.assertEqual(_theharvester_ip_count({"ips": []}), 0)
        self.assertEqual(_theharvester_ip_count(None), 0)

    def test_generates_report_without_external_logo_fetch_or_temp_image(self):
        with tempfile.TemporaryDirectory() as output_dir:
            report_path = generate_osint_pdf_domain(
                "example.com",
                whois_results={},
                dns_results={},
                sublist3r_results=[],
                crtsh_results=[],
                hunter_results={},
                theharvester_results={"subdomains": [], "ips": ["192.0.2.1"]},
                wayback_results=[],
                shodan_results={},
                virustotal_results={},
                output_dir=output_dir,
            )

            self.assertTrue(Path(report_path).is_file())
            self.assertFalse((Path(output_dir) / "_logo_temp.png").exists())


if __name__ == "__main__":
    unittest.main()
