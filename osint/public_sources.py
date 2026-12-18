"""Unauthenticated public lookups, requested only during an explicit analysis."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlencode

import requests

from osint.input_validation import validate_target
from osint.results import SourceResult, SourceState

GOOGLE_DOH_URL = "https://dns.google/resolve"
GITHUB_USERS_URL = "https://api.github.com/users/"
MAX_RESPONSE_BYTES = 256_000
PUBLIC_SOURCE_CATALOG = {
    "google_doh": {"name": "Google Public DNS · HTTPS", "target": "Dominio", "documentation": "https://developers.google.com/speed/public-dns/docs/doh/json", "api_key": False},
    "github_profile": {"name": "GitHub · Public profile", "target": "Usuario", "documentation": "https://docs.github.com/en/rest/users/users#get-a-user", "api_key": False},
    "gitlab_profile": {"name": "GitLab · Public profile", "target": "Usuario", "documentation": "https://docs.gitlab.com/api/users/", "api_key": False},
    "keybase_profile": {"name": "Keybase · Public proofs", "target": "Usuario", "documentation": "https://keybase.io/docs/api/1.0", "api_key": False},
    "whatsmyname_profiles": {"name": "WhatsMyName · Bounded site check", "target": "Usuario", "documentation": "https://whatsmyname.app/", "api_key": False},
    "gravatar_profile": {"name": "Gravatar · By email hash", "target": "Email", "documentation": "https://docs.gravatar.com/api/profiles/", "api_key": False},
    "openpgp_key": {"name": "keys.openpgp.org · Published key", "target": "Email", "documentation": "https://keys.openpgp.org/about/api", "api_key": False},
    "github_email": {"name": "GitHub · Public email search", "target": "Email", "documentation": "https://docs.github.com/en/rest/search/search#search-users", "api_key": False},
    "disposable_domain": {"name": "Disposable domains · Local list", "target": "Email", "documentation": "https://github.com/disposable-email-domains/disposable-email-domains", "api_key": False},
    "email_dns": {"name": "Email DNS · MX/SPF/DMARC", "target": "Email", "documentation": "https://developers.google.com/speed/public-dns/docs/doh/json", "api_key": False},
}


def _json_get(url: str, *, params=None) -> tuple[int, dict]:
    started = time.monotonic()
    with requests.get(url, params=params, headers={"User-Agent": "InfoHunter/1.0", "Accept": "application/json"},
                      timeout=(5, 12), stream=True, allow_redirects=False) as response:
        if response.status_code == 404:
            return 404, {}
        if response.status_code in {403, 429}:
            raise ValueError("Public source rate limit or access restriction; retry later.")
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected public source HTTP status; redirects are not followed.")
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=16384):
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES or time.monotonic() - started > 20:
                raise ValueError("Public source exceeded the response size or time limit.")
            chunks.append(chunk)
        data = json.loads(b"".join(chunks))
        if not isinstance(data, dict):
            raise ValueError("Public source returned an invalid object.")
        return response.status_code, data


def google_doh(domain: str):
    """One A query; NXDOMAIN is empty, DNS failure is an error, TC is partial."""
    from hunter_common import utc_now
    domain = validate_target("Dominio", domain)
    status, data = _json_get(GOOGLE_DOH_URL, params={"name": domain, "type": "A", "edns_client_subnet": "0.0.0.0/0"})
    rcode = data.get("Status")
    if status != 200 or type(rcode) is not int or rcode not in {0, 3}:
        return {"error": f"Google DNS returned a DNS failure (rcode {rcode})."}
    answers = data.get("Answer", [])
    if not isinstance(answers, list):
        raise ValueError("Google DNS returned invalid answers.")
    rows = [{"name": str(row.get("name", ""))[:255], "type": row.get("type"), "ttl": row.get("TTL"), "data": str(row.get("data", ""))[:2048]}
            for row in answers[:100] if isinstance(row, dict) and row.get("data")]
    payload = {"found": bool(rows), "domain": domain, "records": rows, "dnssec_validated": data.get("AD") is True,
               "rcode": rcode, "source_url": GOOGLE_DOH_URL + "?" + urlencode({"name": domain, "type": "A", "edns_client_subnet": "0.0.0.0/0"}), "observed_at": utc_now(),
               "scope": "A query only; no assertion about ownership or service exposure."}
    if data.get("TC") is True:
        return SourceResult("google_doh", SourceState.PARTIAL, payload, "Google DNS returned a truncated answer.")
    return payload


def github_profile(username: str):
    """Public account metadata for an exact handle, without identity attribution."""
    from hunter_common import utc_now
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", username):
        return {"error": "GitHub accepts handles of 1–39 letters, digits or hyphens, with no leading or trailing hyphen."}
    status, data = _json_get(GITHUB_USERS_URL + username)
    if status == 404:
        return {"found": False, "username": username, "observed_at": utc_now()}
    if not isinstance(data.get("login"), str) or data["login"].casefold() != username.casefold():
        raise ValueError("GitHub returned an unexpected account.")
    # Explicit allowlist: never transport emails, credentials or arbitrary API fields.
    profile = {key: data.get(key) for key in ("login", "id", "type", "public_repos", "followers", "created_at", "updated_at")}
    profile["html_url"] = "https://github.com/" + data["login"]
    return {"found": True, "username": username, "profile": profile, "source_url": profile["html_url"],
            "observed_at": utc_now(), "scope": "A matching handle is not proof of the identity behind accounts on other services."}
