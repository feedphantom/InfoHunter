"""Normalize completed OSINT results for local HunterSuite case handoff."""
from __future__ import annotations

import hashlib
import json
import re

from osint.config import API_KEYS, Settings
from osint.results import SourceResult
from osint.tlp import bundle_metadata, normalize_tlp

_SENSITIVE = re.compile(r"password|passwd|passphrase|secret|token|api.?key|authorization|cookie|credential|hash|salt|^raw$", re.I)
_PROVIDER_URLS = {
    "google_doh": "https://dns.google/resolve", "github_profile": "https://github.com",
    "whois": "https://lookup.icann.org", "dns": "https://www.dnspython.org",
    "subdomains_crtsh": "https://crt.sh", "certificates_crtsh": "https://crt.sh",
    "subdomains_sublist3r": "https://github.com/aboul3la/Sublist3r",
    "hunter": "https://hunter.io", "theharvester": "https://github.com/laramies/theHarvester",
    "wayback": "https://web.archive.org", "shodan": "https://www.shodan.io",
    "virustotal": "https://www.virustotal.com", "hibp": "https://haveibeenpwned.com",
    "breachdirectory": "https://breachdirectory.org", "holehe": "https://github.com/megadose/holehe",
    "intelx": "https://intelx.io", "sherlock_profiles": "https://github.com/sherlock-project/sherlock",
    "maigret_profiles": "https://github.com/soxoj/maigret",
    "gitlab_profile": "https://gitlab.com", "keybase_profile": "https://keybase.io",
    "whatsmyname_profiles": "https://whatsmyname.app",
    "gravatar_profile": "https://gravatar.com", "openpgp_key": "https://keys.openpgp.org",
    "github_email": "https://github.com/search",
    "disposable_domain": "https://github.com/disposable-email-domains/disposable-email-domains",
    "email_dns": "https://dns.google/resolve",
}


def _redact(value, secrets=(), depth=0):
    """Keep bounded structured evidence and remove sensitive keys and known secrets."""
    if depth > 5:
        return "[bounded]"
    if isinstance(value, dict):
        return {str(key)[:100]: _redact(item, secrets, depth + 1)
                for key, item in list(value.items())[:80] if not _SENSITIVE.search(str(key))}
    if isinstance(value, (list, tuple, set)):
        return [_redact(item, secrets, depth + 1) for item in list(value)[:100]]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    result = str(value)[:2000]
    for secret in secrets:
        result = result.replace(secret, "[redacted]")
    # URLs in raw provider output can contain credential query parameters.
    result = re.sub(r"(?i)([?&](?:key|api_key|apikey|token|access_token|password|secret)=)[^&\s]+", r"\1[redacted]", result)
    return result


def analysis_bundle(kind: str, target: str, results: dict, observed_at: str | None = None, tlp: str | None = None) -> dict:
    from hunter_common import make_bundle, safe_web_url, utc_now
    observed_at = observed_at or utc_now()
    settings = Settings.from_environment()
    secrets = tuple(value for name in API_KEYS if (value := settings.api_key(name)))
    findings = []
    for source, value in results.items():
        if source in {"email", "domain", "username"}:
            continue
        result = SourceResult.from_value(source, value)
        if not result.has_findings:
            continue
        payload = result.to_legacy()
        # Breach sources can return credentials in arbitrary preview strings. Retain
        # only counts/state; source bodies and previews never enter a shared bundle.
        if source in {"hibp", "breachdirectory", "intelx"}:
            evidence = {"state": result.state.value, "matches_reported": True}
            if isinstance(payload, dict):
                for key in ("total_leaks", "total", "count"):
                    if type(payload.get(key)) is int:
                        evidence[key] = payload[key]
        else:
            evidence = _redact(payload, secrets)
            if len(json.dumps(evidence, ensure_ascii=False).encode("utf-8")) > 64000:
                evidence = {"state": result.state.value, "matches_reported": True, "detail": "Evidence exceeded the export size limit; inspect the source result locally."}
        url = payload.get("source_url") if isinstance(payload, dict) else None
        identifier = hashlib.sha256(f"{kind}|{target}|{source}".encode()).hexdigest()
        findings.append({
            "id": f"osint:{identifier}", "title": f"{source} · {target}",
            "summary": f"Public OSINT source returned results for {target}. Verify original context; matching handles do not establish identity.",
            "source": source, "source_url": safe_web_url(_redact(url, secrets)) or _PROVIDER_URLS.get(source, ""),
            "observed_at": (payload.get("observed_at") or observed_at) if isinstance(payload, dict) else observed_at,
            "event_at": "", "entity_values": [target], "severity": "info", "kind": "osint-reference",
            "evidence": {"search_type": kind, "state": result.state.value, "data": evidence},
        })
    entities = [{"type": {"Dominio": "domain", "Email": "email", "Usuario": "username"}.get(kind, "indicator"), "value": target, "label": target}] if findings else []
    bundle = make_bundle("InfoHunter", findings, entities=entities)
    bundle.update(bundle_metadata(normalize_tlp(tlp)))
    return bundle


def exposure_bundle(result: dict, tlp: str | None = None) -> dict:
    """Only search matches; never include fallback recent advisories as matches."""
    from hunter_common import make_bundle, safe_web_url, utc_now
    observed_at = result.get("observed_at") or utc_now()
    query = str(result.get("query") or "")
    findings = []
    for item in result.get("alerts", {}).get("items", []):
        findings.append((str(item.get("Aviso") or "Aviso público"), str(item.get("Resumen") or ""), "Official advisory feed", item.get("Enlace"), "public-advisory", item))
    for item in result.get("articles", []):
        findings.append((str(item.get("title") or "Public news"), "Public news coverage; not a verified incident or attribution.", "GDELT", item.get("url"), "public-news", item))
    for item in result.get("ransomwhere", {}).get("items", []):
        findings.append((str(item.get("Víctima / organización") or "Public ransomware claim"), "Unverified public ransomware claim; does not establish an intrusion, leak or attribution.", "Ransomwhere.org", result.get("ransomwhere", {}).get("source_url"), "unverified-public-claim", item))
    normalized = []
    for title, summary, source, url, kind, evidence in findings[:250]:
        identity = json.dumps([query, title, source, url], ensure_ascii=False)
        normalized.append({"id": "exposure:" + hashlib.sha256(identity.encode()).hexdigest(), "title": title,
                           "summary": summary, "source": source, "source_url": safe_web_url(url),
                           "observed_at": observed_at, "event_at": "", "entity_values": [query],
                           "severity": "info", "kind": kind, "evidence": _redact(evidence)})
    bundle = make_bundle("InfoHunter", normalized)
    bundle.update(bundle_metadata(normalize_tlp(tlp)))
    return bundle
