import json
import re
import unittest
import uuid

from hunter_common import make_bundle
from osint.bundles import analysis_bundle, exposure_bundle
from osint.stix_export import export_stix

EXPORTED_AT = "2026-01-20T12:00:00+00:00"
OBSERVED_AT = "2026-01-15T10:00:00+00:00"
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
SCO_TYPES = {"domain-name", "ipv4-addr", "ipv6-addr", "url", "email-addr",
             "user-account", "file"}


def objects_by_type(bundle):
    result = {}
    for obj in bundle["objects"]:
        result.setdefault(obj["type"], []).append(obj)
    return result


class StixExportTests(unittest.TestCase):
    def assert_valid_shape(self, bundle):
        self.assertEqual(bundle["type"], "bundle")
        ids = [obj["id"] for obj in bundle["objects"]]
        self.assertEqual(len(ids), len(set(ids)))
        for obj in bundle["objects"]:
            self.assertEqual(obj["spec_version"], "2.1", obj)
            self.assertTrue(obj["id"].startswith(obj["type"] + "--"), obj)
            if obj["type"] not in SCO_TYPES:
                self.assertRegex(obj["created"], TIMESTAMP)
                self.assertRegex(obj["modified"], TIMESTAMP)
                self.assertLessEqual(obj["created"], obj["modified"])
            for ref in obj.get("object_refs", []):
                self.assertIn(ref, ids)
            if obj.get("created_by_ref"):
                self.assertIn(obj["created_by_ref"], ids)

    def test_analysis_bundle_export(self):
        bundle = analysis_bundle("Dominio", "example.test", {
            "dns": {"a_records": ["192.0.2.42"],
                    "path": "C:\\Users\\analyst\\file.txt",
                    "api_key": "synthetic-secret"},
            "hibp": {"found": True, "total_leaks": 2,
                     "preview": "password=synthetic-password"},
        }, observed_at=OBSERVED_AT)
        raw = export_stix(bundle, exported_at=EXPORTED_AT)
        stix = json.loads(raw)
        self.assert_valid_shape(stix)
        by_type = objects_by_type(stix)
        for required in ("identity", "report", "indicator", "domain-name",
                         "observed-data", "note"):
            self.assertIn(required, by_type)
        report = by_type["report"][0]
        self.assertEqual(report["published"], "2026-01-20T12:00:00.000Z")
        self.assertIn("contains-unverified-findings", report["labels"])
        for note in by_type["note"]:
            self.assertIn("unverified", note["labels"])
            self.assertIn("confidence-unassessed", note["labels"])
            self.assertNotIn("confidence", note)
        for indicator in by_type["indicator"]:
            self.assertEqual(indicator["indicator_types"], ["unknown"])
            self.assertIn("unverified", indicator["labels"])
        patterns = {obj["pattern"] for obj in by_type["indicator"]}
        self.assertIn("[domain-name:value = 'example.test']", patterns)
        for leaked in (b"synthetic-secret", b"synthetic-password",
                       b"C:\\\\Users", b'"preview"'):
            self.assertNotIn(leaked, raw)
        self.assertNotIn(b"malicious-activity", raw)
        self.assertNotIn(b"attributed-to", raw)

    def test_deterministic_ids(self):
        bundle = analysis_bundle("Usuario", "synthetic-user", {
            "github_profile": {"login": "synthetic-user", "found": True},
        }, observed_at=OBSERVED_AT)
        first = json.loads(export_stix(bundle, exported_at=EXPORTED_AT))
        second = json.loads(export_stix(bundle, exported_at=EXPORTED_AT))
        self.assertEqual([obj["id"] for obj in first["objects"]],
                         [obj["id"] for obj in second["objects"]])
        # SCO ids follow the STIX 2.1 UUIDv5 contributing-properties rule.
        namespace = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
        account = objects_by_type(first)["user-account"][0]
        expected = "user-account--" + str(uuid.uuid5(
            namespace, json.dumps({"account_login": "synthetic-user"},
                                  sort_keys=True, separators=(",", ":"))))
        self.assertEqual(account["id"], expected)

    def test_exposure_and_ip_bundles(self):
        exposure = exposure_bundle({
            "query": "example.test", "observed_at": OBSERVED_AT,
            "alerts": {"items": [{"Aviso": "Synthetic advisory",
                                  "Resumen": "Fictional",
                                  "Enlace": "https://example.com/a"}]},
            "articles": [{"title": "Synthetic news",
                          "url": "https://example.com/n"}],
            "ransomwhere": {"items": [{"Víctima / organización": "Example Org"}],
                            "source_url": "https://example.com/r"},
        })
        stix = json.loads(export_stix(exposure, exported_at=EXPORTED_AT))
        self.assert_valid_shape(stix)
        by_type = objects_by_type(stix)
        self.assertEqual(len(by_type["note"]), 3)
        self.assertTrue(all("unverified" in note["labels"]
                            for note in by_type["note"]))
        kinds = {label for note in by_type["note"] for label in note["labels"]}
        self.assertIn("unverified-public-claim", kinds)

        ip_bundle = make_bundle("InfoHunter", [{
            "id": "ip:synthetic", "title": "RIPEstat · 192.0.2.42",
            "summary": "Routing context only.", "source": "RIPEstat",
            "source_url": "https://stat.ripe.net", "observed_at": OBSERVED_AT,
            "event_at": "", "entity_values": ["192.0.2.42"],
            "severity": "info", "kind": "osint-reference",
            "evidence": {"asn": "AS64500", "token": "synthetic-secret"},
        }], [{"type": "ip", "value": "192.0.2.42", "label": "192.0.2.42"}])
        raw = export_stix(ip_bundle, exported_at=EXPORTED_AT)
        stix = json.loads(raw)
        self.assert_valid_shape(stix)
        by_type = objects_by_type(stix)
        self.assertEqual(by_type["ipv4-addr"][0]["value"], "192.0.2.42")
        self.assertIn("[ipv4-addr:value = '192.0.2.42']",
                      {obj["pattern"] for obj in by_type["indicator"]})
        self.assertNotIn(b"synthetic-secret", raw)

    def test_pattern_escaping_and_unmappable_values(self):
        bundle = make_bundle("InfoHunter", [{
            "id": "synthetic:1", "title": "Synthetic finding",
            "summary": "Fictional.", "source": "Synthetic",
            "source_url": "", "observed_at": OBSERVED_AT, "event_at": "",
            "entity_values": ["o'brien\\synthetic", "free text query"],
            "severity": "info", "kind": "osint-reference", "evidence": {},
        }], [{"type": "username", "value": "o'brien\\synthetic",
               "label": "synthetic"}])
        stix = json.loads(export_stix(bundle, exported_at=EXPORTED_AT))
        self.assert_valid_shape(stix)
        patterns = {obj["pattern"]
                    for obj in objects_by_type(stix)["indicator"]}
        self.assertIn("[user-account:account_login = 'o\\'brien\\\\synthetic']",
                      patterns)

    def test_empty_bundle_still_valid_shape(self):
        stix = json.loads(export_stix(make_bundle("InfoHunter", []),
                                      exported_at=EXPORTED_AT))
        self.assert_valid_shape(stix)
        by_type = objects_by_type(stix)
        self.assertEqual(set(by_type), {"identity", "report",
                                       "marking-definition"})
        self.assertEqual(by_type["report"][0]["object_refs"],
                         [by_type["identity"][0]["id"]])


if __name__ == "__main__":
    unittest.main()
