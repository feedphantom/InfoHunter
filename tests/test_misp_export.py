"""Synthetic, network-free tests for the MISP event export."""
import json
import unittest
import uuid

from hunter_common import make_bundle
from osint.bundles import analysis_bundle
from osint.misp_export import export_misp

EXPORTED_AT = "2026-01-20T12:00:00+00:00"
OBSERVED_AT = "2026-01-15T10:00:00+00:00"


def attributes_by_type(event):
    result = {}
    for attribute in event["Attribute"]:
        result.setdefault(attribute["type"], []).append(attribute)
    return result


class MispExportTests(unittest.TestCase):
    def assert_event_shape(self, event):
        uuid.UUID(event["uuid"])
        self.assertLessEqual(len(event["info"]), 256)
        self.assertNotIn("\n", event["info"])
        self.assertEqual(event["threat_level_id"], "4")  # undefined
        self.assertEqual(event["analysis"], "0")          # initial
        self.assertEqual(event["distribution"], "0")      # organisation only
        self.assertFalse(event["published"])
        self.assertEqual(event["attribute_count"], str(len(event["Attribute"])))
        uuids = [attribute["uuid"] for attribute in event["Attribute"]]
        self.assertEqual(len(uuids), len(set(uuids)))
        for attribute in event["Attribute"]:
            uuid.UUID(attribute["uuid"])
            self.assertTrue(attribute["category"])
            self.assertTrue(attribute["type"])
            self.assertTrue(attribute["value"])
            # Unverified OSINT is never marked for IDS/detection use.
            self.assertFalse(attribute["to_ids"])

    def test_analysis_bundle_export(self):
        bundle = analysis_bundle("Dominio", "example.test", {
            "dns": {"a_records": ["192.0.2.42"],
                    "path": "C:\\Users\\analyst\\file.txt",
                    "api_key": "synthetic-secret"},
            "hibp": {"found": True, "total_leaks": 2,
                     "preview": "password=synthetic-password"},
        }, observed_at=OBSERVED_AT)
        raw = export_misp(bundle, exported_at=EXPORTED_AT)
        event = json.loads(raw)["Event"]
        self.assert_event_shape(event)
        by_type = attributes_by_type(event)
        self.assertEqual(by_type["domain"][0]["value"], "example.test")
        self.assertEqual(by_type["domain"][0]["category"], "Network activity")
        self.assertIn("text", by_type)
        text = "\n".join(attribute["value"] for attribute in by_type["text"])
        self.assertIn("unverified", text)
        self.assertNotIn("synthetic-secret", raw.decode())
        self.assertNotIn("synthetic-password", raw.decode())
        self.assertNotIn("C:\\Users", raw.decode())

    def test_deterministic_ids(self):
        bundle = make_bundle("InfoHunter", [{
            "id": "osint:synthetic", "title": "crt.sh · example.test",
            "summary": "Names on certificates.", "source": "crt.sh",
            "source_url": "https://crt.sh/", "observed_at": OBSERVED_AT,
            "entity_values": ["example.test"], "severity": "info",
            "kind": "osint_context",
            "evidence": {"token": "synthetic-token", "names": ["www.example.test"]},
        }], entities=[{"type": "domain", "value": "example.test",
                       "label": "example.test"}])
        first = json.loads(export_misp(bundle, exported_at=EXPORTED_AT))["Event"]
        second = json.loads(export_misp(bundle, exported_at=EXPORTED_AT))["Event"]
        self.assertEqual(first["uuid"], second["uuid"])
        self.assertEqual([a["uuid"] for a in first["Attribute"]],
                         [a["uuid"] for a in second["Attribute"]])
        self.assertNotIn("synthetic-token", json.dumps(first))
        by_type = attributes_by_type(first)
        self.assertEqual(by_type["link"][0]["value"], "https://crt.sh/")

    def test_entity_type_mapping(self):
        entities = [
            {"type": "ip", "value": "192.0.2.42", "label": "ip"},
            {"type": "url", "value": "https://example.test/login", "label": "url"},
            {"type": "email", "value": "person@example.test", "label": "email"},
            {"type": "hash", "value": "a" * 64, "label": "hash"},
            {"type": "organization", "value": "Example Ltd", "label": "org"},
        ]
        bundle = make_bundle("InfoHunter", [], entities=entities)
        event = json.loads(export_misp(bundle, exported_at=EXPORTED_AT))["Event"]
        self.assert_event_shape(event)
        by_type = attributes_by_type(event)
        self.assertEqual(by_type["ip-dst"][0]["value"], "192.0.2.42")
        self.assertEqual(by_type["url"][0]["value"], "https://example.test/login")
        self.assertEqual(by_type["email-src"][0]["value"], "person@example.test")
        self.assertEqual(by_type["sha256"][0]["value"], "a" * 64)
        # Organisations stay plain text context, never attribution.
        self.assertEqual(by_type["text"][0]["value"], "Example Ltd")
        self.assertNotIn("threat-actor", by_type)

    def test_empty_bundle(self):
        bundle = make_bundle("InfoHunter", [])
        event = json.loads(export_misp(bundle, exported_at=EXPORTED_AT))["Event"]
        self.assert_event_shape(event)
        self.assertEqual(event["Attribute"], [])


if __name__ == "__main__":
    unittest.main()
