import json
import unittest

from hunter_common import load_bundle
from osint.cti_import import CtiImportError, parse_cti_import
from osint.stix_export import export_stix

STIX_BUNDLE = {
    "type": "bundle",
    "id": "bundle--11111111-1111-4111-8111-111111111111",
    "objects": [
        {"type": "identity", "spec_version": "2.1",
         "id": "identity--22222222-2222-4222-8222-222222222222",
         "name": "Synthetic Producer", "identity_class": "organization"},
        {"type": "domain-name", "spec_version": "2.1",
         "id": "domain-name--33333333-3333-4333-8333-333333333333",
         "value": "Example.TEST"},
        {"type": "ipv4-addr", "spec_version": "2.1",
         "id": "ipv4-addr--44444444-4444-4444-8444-444444444444",
         "value": "192.0.2.42"},
        {"type": "threat-actor", "spec_version": "2.1",
         "id": "threat-actor--55555555-5555-4555-8555-555555555555",
         "name": "Synthetic Group", "confidence": 95,
         "labels": ["corroborated"]},
        {"type": "attack-pattern", "spec_version": "2.1",
         "id": "attack-pattern--66666666-6666-4666-8666-666666666666",
         "name": "PowerShell",
         "external_references": [{"source_name": "mitre-attack",
                                  "external_id": "T1059.001"}]},
        {"type": "indicator", "spec_version": "2.1",
         "id": "indicator--77777777-7777-4777-8777-777777777777",
         "created_by_ref": "identity--22222222-2222-4222-8222-222222222222",
         "created": "2026-01-15T10:00:00.000Z", "name": "Synthetic indicator",
         "description": "Seen at C:\\Users\\analyst\\evidence.txt with "
                        "token=synthetic-secret",
         "pattern": "[domain-name:value = 'example.test' AND "
                    "file:hashes.'SHA-256' = '" + "a" * 64 + "']",
         "pattern_type": "stix", "confidence": 90,
         "labels": ["malicious-activity", "corroborated"],
         "x_custom_secret": "must-not-be-copied"},
        {"type": "relationship", "spec_version": "2.1",
         "id": "relationship--88888888-8888-4888-8888-888888888888",
         "relationship_type": "attributed-to",
         "source_ref": "domain-name--33333333-3333-4333-8333-333333333333",
         "target_ref": "threat-actor--55555555-5555-4555-8555-555555555555"},
        {"type": "note", "spec_version": "2.1",
         "id": "note--99999999-9999-4999-8999-999999999999",
         "abstract": "Revoked note", "content": "gone", "revoked": True},
    ],
}

# Shape produced by CaseHunter's MISP export (unpublished event, to_ids
# false, source labels as Other/text), plus third-party variations.
MISP_EVENT = {"Event": {
    "uuid": "11111111-2222-4333-8444-555555555555",
    "info": "CaseHunter case: Synthetic case",
    "date": "2026-01-10", "published": False, "distribution": "0",
    "threat_level_id": "4", "analysis": "0",
    "Orgc": {"name": "CaseHunter"},
    "Tag": [{"name": "casehunter"},
            {"name": "casehunter:contains-not-corroborated-findings"}],
    "Attribute": [
        {"uuid": "aaaaaaaa-0000-4000-8000-000000000001",
         "category": "Network activity", "type": "domain",
         "value": "example.test", "to_ids": False,
         "comment": "Validation: unverified; analyst confidence: low."},
        {"category": "Network activity", "type": "ip-dst",
         "value": "192.0.2.42", "to_ids": True},
        {"category": "Other", "type": "text",
         "value": "MITRE ATT&CK technique T1059.001", "to_ids": False},
        {"category": "Other", "type": "text",
         "value": "Threat actor (source label, not verified "
                  "attribution): Synthetic Group", "to_ids": False},
        {"category": "Other", "type": "comment",
         "value": "⚠ NOT CORROBORATED — Finding: Synthetic observation\n\n"
                  "Fictional summary with password=hunter2 at "
                  "/home/analyst/notes.txt", "to_ids": False},
        {"category": "Payload delivery", "type": "malware-sample",
         "value": "synthetic.exe|" + "b" * 64, "data": "U1lOVEhFVElD",
         "to_ids": True},
        {"category": "Network activity", "type": "url",
         "value": "https://user:pass@example.test/x?token=abc",
         "to_ids": True},
        {"category": "Network activity", "type": "domain",
         "value": "deleted.example.test", "deleted": True},
    ],
    "Object": [{"name": "file", "Attribute": [
        {"type": "sha256", "value": "c" * 64},
        {"type": "filename", "value": "C:\\Users\\analyst\\synthetic.exe"},
    ]}],
    "Galaxy": [{"type": "mitre-attack-pattern", "GalaxyCluster": [
        {"value": "T1071.001"}]}],
}}


class CtiImportTests(unittest.TestCase):
    def test_stix_import_is_unverified_and_redacted(self):
        result = parse_cti_import(json.dumps(STIX_BUNDLE).encode(),
                                  "synthetic.stix.json")
        self.assertEqual(result["format"], "stix-2.1")
        bundle = result["bundle"]
        self.assertEqual(bundle["producer"], "stix-2.1-import")
        entities = {(row["type"], row["value"])
                    for row in bundle["entities"]}
        self.assertIn(("domain", "example.test"), entities)
        self.assertIn(("ip", "192.0.2.42"), entities)
        self.assertIn(("technique", "T1059.001"), entities)
        self.assertIn(("threat-actor", "Synthetic Group"), entities)
        self.assertIn(("hash_sha256", "a" * 64), entities)
        # The producer identity is provenance, not a case entity.
        self.assertNotIn(("organization", "Synthetic Producer"), entities)
        dumped = json.dumps(bundle)
        self.assertNotIn("synthetic-secret", dumped)
        self.assertNotIn("must-not-be-copied", dumped)
        self.assertNotIn("C:\\\\Users", dumped)
        self.assertEqual(result["stats"]["skipped"].get("revoked"), 1)
        for finding in bundle["findings"]:
            self.assertEqual(finding["severity"], "info")
            provenance = finding["evidence"]["cti_import"]
            self.assertEqual(provenance["validation"], "unverified")
            self.assertEqual(provenance["confidence"], "unknown")
        indicator = next(row for row in bundle["findings"]
                         if row["title"] == "Synthetic indicator")
        # Declared confidence/labels are provenance only, never adopted.
        self.assertEqual(
            indicator["evidence"]["cti_import"]["declared_confidence"], 90)
        self.assertIn("corroborated",
                      indicator["evidence"]["cti_import"]["declared_labels"])
        self.assertIn("example.test", indicator["entity_values"])
        relationship = next(row for row in bundle["findings"]
                            if row["title"].startswith("STIX relationship"))
        self.assertIn("not recreated as a case link",
                      relationship["summary"])

    def test_misp_import_matches_casehunter_export_shape(self):
        result = parse_cti_import(json.dumps(MISP_EVENT).encode(),
                                  "synthetic-misp.json")
        self.assertEqual(result["format"], "misp")
        bundle = result["bundle"]
        self.assertEqual(bundle["producer"], "misp-import")
        entities = {(row["type"], row["value"])
                    for row in bundle["entities"]}
        self.assertIn(("domain", "example.test"), entities)
        self.assertIn(("ip", "192.0.2.42"), entities)
        self.assertIn(("technique", "T1059.001"), entities)
        self.assertIn(("technique", "T1071.001"), entities)
        self.assertIn(("threat-actor", "Synthetic Group"), entities)
        self.assertIn(("hash_sha256", "b" * 64), entities)
        self.assertIn(("hash_sha256", "c" * 64), entities)
        self.assertIn(("keyword", "synthetic.exe"), entities)
        self.assertNotIn(("domain", "deleted.example.test"), entities)
        dumped = json.dumps(bundle)
        self.assertNotIn("U1lOVEhFVElD", dumped)  # attachment payload
        self.assertNotIn("hunter2", dumped)
        self.assertNotIn("user:pass", dumped)
        self.assertNotIn("/home/analyst", dumped)
        self.assertEqual(result["stats"]["skipped"].get("deleted"), 1)
        self.assertEqual(
            result["stats"]["skipped"].get("attachment-payload"), 1)
        self.assertEqual(result["stats"]["skipped"].get("unsafe-url"), 1)
        event = next(row for row in bundle["findings"]
                     if row["id"] == MISP_EVENT["Event"]["uuid"])
        self.assertIn("example.test", event["entity_values"])
        provenance = event["evidence"]["cti_import"]
        self.assertEqual(provenance["declared_distribution"], "0")
        self.assertFalse(provenance["declared_published"])
        ip_entity = next(row for row in bundle["entities"]
                         if row["value"] == "192.0.2.42")
        self.assertIn("to_ids (not adopted)", ip_entity["label"])

    def test_bundle_is_valid_for_casehunter_handoff(self):
        bundle = parse_cti_import(json.dumps(MISP_EVENT).encode())["bundle"]
        validated = load_bundle(json.dumps(bundle))
        self.assertEqual(validated["producer"], "misp-import")
        self.assertTrue(validated["findings"])
        self.assertTrue(validated["entities"])

    def test_infohunter_stix_export_round_trips_as_unverified(self):
        from hunter_common import make_bundle
        bundle = make_bundle("InfoHunter", [{
            "id": "osint:synthetic", "title": "domain · example.test",
            "summary": "Synthetic observation.", "source": "synthetic",
            "source_url": "", "observed_at": "2026-01-15T10:00:00+00:00",
            "event_at": "", "entity_values": ["example.test"],
            "severity": "info", "kind": "osint-reference",
            "evidence": {"synthetic": True}}],
            entities=[{"type": "domain", "value": "example.test",
                       "label": "Synthetic"}])
        imported = parse_cti_import(export_stix(bundle))["bundle"]
        self.assertIn("example.test",
                      {row["value"] for row in imported["entities"]})
        for finding in imported["findings"]:
            self.assertEqual(
                finding["evidence"]["cti_import"]["validation"],
                "unverified")

    def test_rejects_oversized_unknown_and_invalid_files(self):
        with self.assertRaises(CtiImportError):
            parse_cti_import(b"not json")
        with self.assertRaises(CtiImportError):
            parse_cti_import(b'{"hello": "world"}')
        with self.assertRaises(CtiImportError):
            parse_cti_import(b" " * (10 * 1024 * 1024 + 1))
        many = {"type": "bundle", "objects": [
            {"type": "domain-name", "value": f"d{index}.example.test"}
            for index in range(5001)]}
        with self.assertRaises(CtiImportError):
            parse_cti_import(json.dumps(many).encode())


if __name__ == "__main__":
    unittest.main()
