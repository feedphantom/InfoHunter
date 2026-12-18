"""Keyless email/username sources: synthetic fixtures, no network."""
import hashlib
import json
import unittest

from osint.identity_sources import (
    disposable_domain,
    email_dns,
    github_email_search,
    gitlab_profile,
    gravatar_profile,
    keybase_profile,
    openpgp_key,
    whatsmyname_profiles,
)

EMAIL = "persona@example.com"
USERNAME = "synthetic_user"


class UsernameSourcesTest(unittest.TestCase):
    def test_gitlab_allowlist_and_missing(self):
        def fetch(url, params=None):
            self.assertEqual(params, {"username": USERNAME})
            return 200, [{"id": 7, "username": USERNAME, "name": "Synthetic",
                          "state": "active", "email": "hidden@example.com"}]
        result = gitlab_profile(USERNAME, fetch=fetch)
        self.assertTrue(result["found"])
        self.assertNotIn("email", result["profile"])
        self.assertFalse(gitlab_profile(USERNAME, fetch=lambda u, params=None: (200, []))["found"])

    def test_keybase_proofs_allowlist(self):
        payload = {"them": [{"basics": {"username": USERNAME, "id": "abc", "ctime": 123,
                                        "email": "hidden@example.com"},
                             "proofs_summary": {"by_presentation_group": {
                                 "social": [{"proof_type": "github", "nametag": USERNAME}]}}}]}
        result = keybase_profile(USERNAME, fetch=lambda u, params=None: (200, payload))
        self.assertTrue(result["found"])
        self.assertEqual(result["profile"]["proofs"], [{"service": "github", "username": USERNAME}])
        self.assertNotIn("hidden@example.com", json.dumps(result))

    def test_whatsmyname_bounded_detection_rules(self):
        dataset = json.dumps({"sites": [
            {"name": "FoundSite", "uri_check": "https://found.example/u/{account}",
             "e_code": 200, "e_string": "Profile of", "m_code": 404, "m_string": "", "valid": True},
            {"name": "MissingSite", "uri_check": "https://missing.example/u/{account}",
             "e_code": 200, "e_string": "Profile of", "m_code": 404, "m_string": "", "valid": True},
            {"name": "HttpSite", "uri_check": "http://plain.example/u/{account}",
             "e_code": 200, "e_string": "x", "m_code": 404, "m_string": "", "valid": True},
            {"name": "Ambiguous", "uri_check": "https://amb.example/u/{account}",
             "e_code": 200, "e_string": "", "m_code": 200, "m_string": "", "valid": True},
        ]})
        probed = []

        def probe(url):
            probed.append(url)
            if "found.example" in url:
                return 200, b"Profile of synthetic_user"
            return 404, b"nope"

        result = whatsmyname_profiles(USERNAME, dataset_text=dataset, probe=probe)
        self.assertTrue(result["found"])
        self.assertEqual([p["site"] for p in result["profiles"]], ["FoundSite"])
        self.assertEqual(result["sites_checked"], 2)  # http + ambiguous filtered out
        self.assertTrue(all(USERNAME in url for url in probed))

    def test_invalid_username_never_reaches_network(self):
        with self.assertRaises(ValueError):
            gitlab_profile("bad user!", fetch=lambda *a, **k: self.fail("network"))


class EmailSourcesTest(unittest.TestCase):
    def test_gravatar_sends_only_hash(self):
        seen = {}

        def fetch(url, params=None):
            seen["url"] = url
            return 200, {"entry": [{"displayName": "Synthetic", "preferredUsername": "syn",
                                     "profileUrl": "https://gravatar.com/syn",
                                     "thumbnailUrl": "https://example.com/a.png",
                                     "emails": [{"value": EMAIL}]}]}

        result = gravatar_profile(EMAIL, fetch=fetch)
        digest = hashlib.md5(EMAIL.encode()).hexdigest()
        self.assertIn(digest, seen["url"])
        self.assertNotIn(EMAIL, seen["url"])
        self.assertNotIn(EMAIL, json.dumps(result))
        self.assertTrue(result["profile"]["has_avatar"])

    def test_openpgp_presence_without_key_material(self):
        body = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic\n-----END PGP PUBLIC KEY BLOCK-----"
        result = openpgp_key(EMAIL, fetch=lambda url, **kw: (200, body))
        self.assertTrue(result["found"])
        self.assertNotIn("synthetic", json.dumps(result))
        self.assertFalse(openpgp_key(EMAIL, fetch=lambda url, **kw: (404, b""))["found"])

    def test_github_email_search_allowlist(self):
        payload = {"items": [{"login": "syn", "type": "User", "email": EMAIL}]}
        result = github_email_search(EMAIL, fetch=lambda u, params=None: (200, payload))
        self.assertTrue(result["found"])
        self.assertNotIn(EMAIL, json.dumps(result["accounts"]))

    def test_disposable_domain_matches_locally(self):
        result = disposable_domain("x@throwaway.example",
                                   list_text="throwaway.example\nother.example\n")
        self.assertTrue(result["found"])
        self.assertFalse(disposable_domain(EMAIL, list_text="throwaway.example\n")["found"])

    def test_email_dns_only_domain_leaves(self):
        seen = []

        def fetch(url, params=None):
            seen.append(params["name"])
            answers = {"MX": [{"data": "10 mail.example.com."}],
                       "TXT": [{"data": '"v=spf1 -all"'}]}
            if params["name"].startswith("_dmarc"):
                return 200, {"Status": 0, "Answer": [{"data": '"v=DMARC1; p=reject"'}]}
            return 200, {"Status": 0, "Answer": answers.get(params["type"], [])}

        result = email_dns(EMAIL, fetch=fetch)
        self.assertTrue(result["found"])
        self.assertEqual(result["spf"], ['"v=spf1 -all"'])
        self.assertEqual(result["dmarc"], ['"v=DMARC1; p=reject"'])
        self.assertTrue(all(EMAIL not in name for name in seen))

    def test_invalid_email_never_reaches_network(self):
        with self.assertRaises(ValueError):
            gravatar_profile("not-an-email", fetch=lambda *a, **k: self.fail("network"))


if __name__ == "__main__":
    unittest.main()
