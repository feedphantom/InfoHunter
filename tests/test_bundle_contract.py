"""Bundle contract tests (hunter.bundle/v1), synthetic and offline.

The bundle is the glue of the suite: every producer must emit bundles
that CaseHunter accepts on import and HunterSuite can index/queue.
CaseHunter enforces entity types (``ENTITY_TYPES`` in its storage),
severities and timezone-aware timestamps; a producer inventing a new
entity type breaks the import of the whole bundle, which is exactly the
class of bug these tests exist to catch before release.

This file is intentionally duplicated per repository (each repo's CI
only checks out itself). The true cross-repo run lives in
HunterSuite/contract/bundle_contract.py.
"""

import json
import os
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

# Mirror of CaseHunter casehunter.storage.ENTITY_TYPES (the importer).
CASE_ENTITY_TYPES = {
    "domain",
    "ip",
    "organization",
    "actor",
    "threat-actor",
    "malware",
    "email",
    "username",
    "url",
    "hash",
    "hash_md5",
    "hash_sha1",
    "hash_sha256",
    "registry_key",
    "mutex",
    "keyword",
    "cve",
    "product",
    "technique",
    "other",
}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
OBSERVED = "2026-12-18T09:00:00+00:00"


def assert_contract(case, bundle, producer):
    from hunter_common import load_bundle

    clean = load_bundle(json.dumps(bundle, ensure_ascii=False))
    case.assertEqual(clean["schema"], "hunter.bundle/v1")
    case.assertEqual(clean["producer"], producer)
    case.assertGreaterEqual(len(clean["findings"]), 1)
    ids = [finding["id"] for finding in clean["findings"]]
    case.assertEqual(len(ids), len(set(ids)), "finding ids must be unique")
    for finding in clean["findings"]:
        case.assertTrue(finding["title"].strip())
        case.assertIn(finding["severity"], SEVERITIES)
        case.assertTrue(all(isinstance(v, str) for v in finding["entity_values"]))
        if finding["observed_at"]:
            parsed = datetime.fromisoformat(finding["observed_at"].replace("Z", "+00:00"))
            case.assertIsNotNone(parsed.tzinfo, "observed_at needs a timezone")
        url = finding["source_url"]
        case.assertTrue(not url or url.startswith(("http://", "https://")))
    for entity in clean["entities"]:
        case.assertIn(
            entity["type"], CASE_ENTITY_TYPES, f"entity type {entity['type']!r} would be rejected by CaseHunter"
        )
        case.assertTrue(entity["value"].strip())
    return clean


def assert_bridge_roundtrip(case, bundle, search_term):
    """Index + queue through the local hunter_bridge copy (HunterSuite)."""
    import hunter_bridge as bridge

    with tempfile.TemporaryDirectory() as tmp:
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": tmp}):
            bridge.upsert_cases(
                [
                    {
                        "id": "contract-case",
                        "title": "Contract synthetic case",
                        "status": "open",
                        "priority": "medium",
                        "updated_at": OBSERVED,
                    }
                ]
            )
            delivery = bridge.queue_bundle(bundle, "contract-case")
            case.assertTrue(delivery)
            pending = bridge.pending_deliveries()
            case.assertEqual(len(pending), 1)
            case.assertEqual(pending[0]["bundle"]["producer"], bundle["producer"])
            hits = bridge.search_index(search_term)
            case.assertTrue(
                any(hit["producer"] == bundle["producer"] for hit in hits),
                f"search for {search_term!r} found no {bundle['producer']} hit",
            )


class InfoHunterBundleContractTests(unittest.TestCase):
    def test_analysis_bundle_contract_and_bridge(self):
        from osint.bundles import analysis_bundle

        bundle = analysis_bundle(
            "Dominio",
            "gateway.example.test",
            {"dns": {"A": ["192.0.2.42"]}, "subdomains_crtsh": ["gateway.example.test"]},
            observed_at=OBSERVED,
        )
        assert_contract(self, bundle, "InfoHunter")
        self.assertEqual(bundle["entities"][0]["type"], "domain")
        assert_bridge_roundtrip(self, bundle, "gateway.example.test")

    def test_unknown_kind_uses_casehunter_entity_type(self):
        from osint.bundles import analysis_bundle

        bundle = analysis_bundle("Otro", "gateway.example.test", {"dns": {"A": ["192.0.2.42"]}}, observed_at=OBSERVED)
        assert_contract(self, bundle, "InfoHunter")


if __name__ == "__main__":
    unittest.main()
