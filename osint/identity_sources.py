"""Keyless email/username lookups, requested only during an explicit analysis.

Privacy contract, per source:
- WhatsMyName: the public dataset is downloaded once and cached locally;
  the username is then sent as a profile-page GET to each checked site.
  Nothing is registered and no password recovery is triggered. Bounded
  concurrency, per-request timeouts and a site cap keep it polite; a match
  is a lead to review, never proof of identity.
- GitLab / Keybase: public APIs receive the exact username.
- Gravatar: only the MD5 hash of the normalized email is sent, never the
  address in clear. A hash of a known address is still reversible by
  dictionary, so treat it as pseudonymous, not anonymous.
- keys.openpgp.org: the email is sent to look up a published public key.
  Only presence and size are retained, not the key material.
- GitHub search by email: the email is sent to the public search API
  (unauthenticated, heavily rate-limited); only accounts that publish that
  email can match.
- Disposable domains: the public blocklist is downloaded and cached; the
  email is matched locally and never sent anywhere.
- Email DNS: only the domain is sent to Google Public DNS (MX/SPF/DMARC).

Queried emails/usernames are not stored by these functions; they appear
only in the result the analyst chooses to export.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import time
from pathlib import Path
from urllib.parse import quote, urlencode

import requests

MAX_RESPONSE_BYTES = 1_000_000
CACHE_DIR = Path.home() / ".cache" / "infohunter"
CACHE_MAX_AGE_SECONDS = 7 * 24 * 3600
WHATS_MY_NAME_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
DISPOSABLE_URL = ("https://raw.githubusercontent.com/disposable-email-domains/"
                  "disposable-email-domains/main/disposable_email_blocklist.conf")
GITLAB_USERS_URL = "https://gitlab.com/api/v4/users"
KEYBASE_LOOKUP_URL = "https://keybase.io/_/api/1.0/user/lookup.json"
GRAVATAR_URL = "https://www.gravatar.com/"
OPENPGP_URL = "https://keys.openpgp.org/vks/v1/by-email/"
GITHUB_SEARCH_URL = "https://api.github.com/search/users"
GOOGLE_DOH_URL = "https://dns.google/resolve"
# Bounded so one explicit click never turns into hundreds of requests.
WMN_MAX_SITES = 150
WMN_WORKERS = 8
WMN_TIMEOUT = 6

_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _now() -> str:
    from hunter_common import utc_now
    return utc_now()


def _valid_email(email) -> str:
    if not isinstance(email, str) or len(email) > 254 or not _EMAIL.fullmatch(email.strip()):
        raise ValueError("A valid email address is required.")
    return email.strip().lower()


def _valid_username(username) -> str:
    if not isinstance(username, str) or not _USERNAME.fullmatch(username.strip()):
        raise ValueError("Username must be 1-64 letters, digits, dots, underscores or hyphens.")
    return username.strip()


def _get(url, *, params=None, timeout=(5, 12), max_bytes=MAX_RESPONSE_BYTES):
    """Bounded HTTPS GET, no redirects. Returns (status, bytes)."""
    started = time.monotonic()
    with requests.get(url, params=params,
                      headers={"User-Agent": "InfoHunter/1.0", "Accept": "application/json, text/plain"},
                      timeout=timeout, stream=True, allow_redirects=False) as response:
        if response.status_code in {403, 429}:
            raise ValueError("Public source rate limit or access restriction; retry later.")
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=16384):
            size += len(chunk)
            if size > max_bytes or time.monotonic() - started > 30:
                raise ValueError("Public source exceeded the response size or time limit.")
            chunks.append(chunk)
        return response.status_code, b"".join(chunks)


def _get_json(url, *, params=None):
    status, raw = _get(url, params=params, max_bytes=256_000)
    if status == 404:
        return 404, {}
    if status != 200:
        raise ValueError("Unexpected public source HTTP status; redirects are not followed.")
    return status, json.loads(raw)


def _cached_text(name: str, url: str, *, fetch=None, cache_dir=None) -> str:
    """Download a public list once and reuse the local cache for a week."""
    path = Path(cache_dir or CACHE_DIR) / name
    try:
        if path.is_file() and time.time() - path.stat().st_mtime < CACHE_MAX_AGE_SECONDS:
            return path.read_text(encoding="utf-8")
    except OSError:
        pass
    status, raw = (fetch or _get)(url, max_bytes=MAX_RESPONSE_BYTES)
    if status != 200:
        raise ValueError("Public list download failed; retry later.")
    text = raw.decode("utf-8", "strict")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError:
        pass  # cache is an optimization, never a requirement
    return text


# ---------- Username ----------

def gitlab_profile(username, *, fetch=None):
    username = _valid_username(username)
    status, data = (fetch or _get_json)(GITLAB_USERS_URL, params={"username": username})
    if status == 404 or not isinstance(data, list) or not data:
        return {"found": False, "username": username, "observed_at": _now()}
    row = data[0] if isinstance(data[0], dict) else {}
    if str(row.get("username", "")).casefold() != username.casefold():
        return {"found": False, "username": username, "observed_at": _now()}
    profile = {key: row.get(key) for key in ("id", "username", "name", "state")}
    profile["web_url"] = "https://gitlab.com/" + quote(str(row["username"]), safe="")
    return {"found": True, "username": username, "profile": profile,
            "source_url": profile["web_url"], "observed_at": _now(),
            "scope": "A matching handle is not proof of the identity behind accounts on other services."}


def keybase_profile(username, *, fetch=None):
    username = _valid_username(username)
    status, data = (fetch or _get_json)(KEYBASE_LOOKUP_URL, params={"username": username})
    them = data.get("them") if isinstance(data, dict) else None
    if status == 404 or not isinstance(them, list) or not them or not isinstance(them[0], dict):
        return {"found": False, "username": username, "observed_at": _now()}
    basics = them[0].get("basics") or {}
    if str(basics.get("username", "")).casefold() != username.casefold():
        return {"found": False, "username": username, "observed_at": _now()}
    proofs = []
    summary = them[0].get("proofs_summary") or {}
    for group in (summary.get("by_presentation_group") or {}).values():
        for proof in group if isinstance(group, list) else []:
            if isinstance(proof, dict) and proof.get("proof_type"):
                proofs.append({"service": str(proof["proof_type"])[:50],
                               "username": str(proof.get("nametag", ""))[:100]})
    profile = {"username": basics.get("username"), "id": basics.get("id"),
               "created_at_unix": basics.get("ctime"), "proofs": proofs[:30]}
    return {"found": True, "username": username, "profile": profile,
            "source_url": "https://keybase.io/" + quote(username, safe=""),
            "observed_at": _now(),
            "scope": "Keybase proofs are self-published claims; a matching handle does not establish identity."}


def _wmn_sites(dataset_text: str) -> list[dict]:
    data = json.loads(dataset_text)
    sites = data.get("sites") if isinstance(data, dict) else None
    if not isinstance(sites, list):
        raise ValueError("WhatsMyName dataset has an unexpected format.")
    usable = []
    for site in sites:
        if not isinstance(site, dict) or site.get("valid") is False:
            continue
        uri = site.get("uri_check") or ""
        # HTTPS profile pages only, with a detection rule we can apply.
        if not uri.startswith("https://") or "{account}" not in uri:
            continue
        if not isinstance(site.get("e_code"), int) or not isinstance(site.get("m_code"), int):
            continue
        if site["e_code"] == site["m_code"] and not site.get("e_string"):
            continue  # status alone cannot distinguish claimed from missing
        usable.append(site)
    return usable[:WMN_MAX_SITES]


def _wmn_probe(site: dict, username: str, probe) -> str:
    url = site["uri_check"].replace("{account}", quote(username, safe=""))
    try:
        status, body = probe(url)
    except Exception:  # noqa: BLE001 - one site must not sink the source
        return "error"
    text = body.decode("utf-8", "ignore") if isinstance(body, bytes) else str(body)
    e_string, m_string = site.get("e_string") or "", site.get("m_string") or ""
    if status == site["e_code"] and (not e_string or e_string in text):
        return "found"
    if status == site["m_code"] and (not m_string or m_string in text):
        return "missing"
    return "unknown"


def whatsmyname_profiles(username, *, dataset_text=None, fetch=None, probe=None,
                         cache_dir=None):
    """Check the username against a bounded slice of the WhatsMyName dataset.

    The username is sent to each checked site as a profile-page GET; that is
    stated in the UI before the analyst selects this source.
    """
    username = _valid_username(username)
    if dataset_text is None:
        dataset_text = _cached_text("wmn-data.json", WHATS_MY_NAME_URL,
                                    fetch=fetch, cache_dir=cache_dir)
    sites = _wmn_sites(dataset_text)
    probe = probe or (lambda url: _get(url, timeout=(4, WMN_TIMEOUT), max_bytes=65_536))
    found, checked, errors = [], 0, 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=WMN_WORKERS) as pool:
        outcomes = pool.map(lambda site: (site, _wmn_probe(site, username, probe)), sites)
        for site, outcome in outcomes:
            checked += 1
            if outcome == "found":
                found.append({"site": str(site.get("name", ""))[:100],
                              "url": site["uri_check"].replace("{account}", quote(username, safe=""))})
            elif outcome == "error":
                errors += 1
    return {"found": bool(found), "username": username, "profiles": found,
            "sites_checked": checked, "sites_errored": errors,
            "site_cap": WMN_MAX_SITES, "observed_at": _now(),
            "source_url": "https://whatsmyname.app/",
            "scope": ("Bounded WhatsMyName slice; detection rules can false-positive on "
                      "login walls and false-negative on bot checks. A matching handle "
                      "does not establish identity.")}


# ---------- Email ----------

def gravatar_profile(email, *, fetch=None):
    email = _valid_email(email)
    digest = hashlib.md5(email.encode()).hexdigest()  # noqa: S324 - Gravatar protocol
    status, data = (fetch or _get_json)(GRAVATAR_URL + digest + ".json")
    entries = data.get("entry") if isinstance(data, dict) else None
    if status == 404 or not isinstance(entries, list) or not entries:
        return {"found": False, "observed_at": _now(),
                "scope": "Only the MD5 hash of the email was sent to Gravatar, never the address in clear."}
    entry = entries[0] if isinstance(entries[0], dict) else {}
    profile = {key: entry.get(key) for key in ("displayName", "preferredUsername", "profileUrl")}
    profile["has_avatar"] = bool(entry.get("thumbnailUrl"))
    return {"found": True, "profile": profile,
            "source_url": profile.get("profileUrl") or "https://gravatar.com/",
            "observed_at": _now(),
            "scope": ("Only the MD5 hash of the email was sent to Gravatar, never the address "
                      "in clear; the hash is still dictionary-reversible.")}


def openpgp_key(email, *, fetch=None):
    email = _valid_email(email)
    status, raw = (fetch or _get)(OPENPGP_URL + quote(email, safe=""), max_bytes=256_000)
    if status == 404:
        return {"found": False, "observed_at": _now()}
    if status != 200 or b"BEGIN PGP PUBLIC KEY BLOCK" not in raw:
        raise ValueError("keys.openpgp.org returned an unexpected response.")
    return {"found": True, "key_bytes": len(raw), "observed_at": _now(),
            "source_url": "https://keys.openpgp.org/",
            "scope": "A published public key exists for this email; key material is not retained."}


def github_email_search(email, *, fetch=None):
    email = _valid_email(email)
    status, data = (fetch or _get_json)(
        GITHUB_SEARCH_URL, params={"q": f"{email} in:email", "per_page": 10})
    items = data.get("items") if isinstance(data, dict) else None
    if status == 404 or not isinstance(items, list) or not items:
        return {"found": False, "observed_at": _now(),
                "scope": "Only GitHub accounts that publish this email can match."}
    accounts = [{"login": str(item.get("login", ""))[:100],
                 "type": str(item.get("type", ""))[:20],
                 "html_url": "https://github.com/" + quote(str(item.get("login", "")), safe="")}
                for item in items[:10] if isinstance(item, dict) and item.get("login")]
    return {"found": bool(accounts), "accounts": accounts, "observed_at": _now(),
            "source_url": "https://github.com/search",
            "scope": "Only GitHub accounts that publish this email can match; no match proves nothing."}


def disposable_domain(email, *, list_text=None, fetch=None, cache_dir=None):
    email = _valid_email(email)
    domain = email.rsplit("@", 1)[1]
    if list_text is None:
        list_text = _cached_text("disposable_email_blocklist.conf", DISPOSABLE_URL,
                                 fetch=fetch, cache_dir=cache_dir)
    domains = {line.strip().lower() for line in list_text.splitlines() if line.strip()}
    return {"found": domain in domains, "domain": domain,
            "list_entries": len(domains), "observed_at": _now(),
            "source_url": "https://github.com/disposable-email-domains/disposable-email-domains",
            "scope": "Matched locally against the cached public blocklist; the email was not sent anywhere."}


def email_dns(email, *, fetch=None):
    email = _valid_email(email)
    domain = email.rsplit("@", 1)[1]
    fetch = fetch or _get_json

    def records(name, record_type):
        status, data = fetch(GOOGLE_DOH_URL, params={
            "name": name, "type": record_type, "edns_client_subnet": "0.0.0.0/0"})
        if status != 200 or not isinstance(data, dict) or data.get("Status") not in (0, 3):
            return None
        answers = data.get("Answer") or []
        return [str(row.get("data", ""))[:500] for row in answers[:20]
                if isinstance(row, dict) and row.get("data")]

    mx = records(domain, "MX")
    txt = records(domain, "TXT") or []
    dmarc = records("_dmarc." + domain, "TXT") or []
    spf = [row for row in txt if "v=spf1" in row.lower()]
    dmarc_rows = [row for row in dmarc if "v=dmarc1" in row.lower()]
    return {"found": bool(mx), "domain": domain, "mx": mx or [],
            "spf": spf, "dmarc": dmarc_rows, "observed_at": _now(),
            "source_url": GOOGLE_DOH_URL + "?" + urlencode({"name": domain, "type": "MX"}),
            "scope": "Only the domain was sent to Google Public DNS; MX/SPF/DMARC describe mail setup, not the mailbox owner."}
