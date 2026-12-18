"""MISP event export of an InfoHunter ``hunter.bundle/v1`` bundle.

The input is the same redacted bundle offered for CaseHunter handoff and
STIX 2.1 export, so this export inherits its limits: breach sources
contribute only state and counts, provider secrets never enter the bundle,
and every finding is an unverified public-source observation. The event is
therefore created unpublished, with ``distribution: "0"`` (your organisation
only), ``threat_level_id: "4"`` (undefined) and ``analysis: "0"`` (initial):
InfoHunter makes no analyst assessment, claims no maliciousness and invents
no attribution, so no attribute is marked ``to_ids`` and no threat-actor,
campaign or galaxy data is generated. Review the event in MISP, set its
distribution and tags deliberately, and only then publish or share it.

IDs are deterministic UUIDv5 values derived from the stable finding ids and
attribute values, so re-exporting the same results yields the same event and
attribute uuids (re-importing into the same MISP instance may therefore
collide with the earlier import instead of duplicating it). This is a
one-way export: InfoHunter does not import MISP events and never contacts a
MISP instance.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

from hunter_common import load_bundle, safe_web_url, utc_now
from osint.stix_export import _scrub, _scrub_evidence

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/feedphantom/InfoHunter/misp")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_MAX_TEXT_CHARS = 8000
_MAX_EVIDENCE_CHARS = 6000


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, ":".join(parts)))


def _moment(value, fallback: str) -> datetime:
    for candidate in (value, fallback):
        if isinstance(candidate, str) and candidate.strip():
            try:
                parsed = datetime.fromisoformat(candidate.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    return datetime(2025, 1, 1, tzinfo=timezone.utc)


def _attribute(category: str, type_: str, value: str, *, comment: str,
               observed: datetime, identity: str) -> dict:
    return {
        "uuid": _uuid("attribute", identity, category, type_, value),
        "category": category,
        "type": type_,
        "value": value,
        "to_ids": False,
        # 5 = inherit the event distribution ("0", organisation only).
        "distribution": "5",
        "comment": comment[:2000],
        "timestamp": str(int(observed.timestamp())),
    }


def _entity_attribute(entity_type: str, value: str, observed: datetime):
    """Map one typed entity to a MISP attribute, or None if it does not
    validate for its type; unmappable values stay visible in finding text."""
    value = value.strip()
    comment = ("InfoHunter OSINT target/result. A public source returning data "
               "about this entity does not establish that it is malicious, "
               "compromised, or attributable to any actor; unverified.")
    if entity_type == "domain" and _DOMAIN.match(value):
        return _attribute("Network activity", "domain", value.casefold(),
                          comment=comment, observed=observed, identity="entity")
    if entity_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        return _attribute("Network activity", "ip-dst", str(address),
                          comment=comment, observed=observed, identity="entity")
    if entity_type == "url":
        safe_url = safe_web_url(value)
        if not safe_url:
            return None
        return _attribute("Network activity", "url", _scrub(safe_url),
                          comment=comment, observed=observed, identity="entity")
    if entity_type == "email" and _EMAIL.match(value):
        return _attribute("Payload delivery", "email-src", value,
                          comment=comment, observed=observed, identity="entity")
    if entity_type == "hash" and re.fullmatch(r"[0-9a-fA-F]+", value) \
            and len(value) in _HASH_TYPES:
        return _attribute("Payload delivery", _HASH_TYPES[len(value)],
                          value.casefold(), comment=comment,
                          observed=observed, identity="entity")
    if value:
        # Usernames, organisations and anything else: plain text context,
        # never a detection indicator and never an attribution claim.
        return _attribute("External analysis", "text", _scrub(value)[:500],
                          comment=comment, observed=observed, identity="entity")
    return None


def _infer_attribute(value: str, observed: datetime):
    text = value.strip()
    if safe_web_url(text):
        return _entity_attribute("url", text, observed)
    try:
        ipaddress.ip_address(text)
        return _entity_attribute("ip", text, observed)
    except ValueError:
        pass
    if _EMAIL.match(text):
        return _entity_attribute("email", text, observed)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", text):
        return _entity_attribute("hash", text, observed)
    if _DOMAIN.match(text):
        return _entity_attribute("domain", text, observed)
    return None


def export_misp(bundle: dict, exported_at: str | None = None) -> bytes:
    """Build a MISP event (JSON bytes) from a hunter.bundle/v1 dict."""
    clean = load_bundle(json.dumps(bundle, ensure_ascii=False, allow_nan=False))
    exported = _moment(exported_at or utc_now(), utc_now())
    findings = clean.get("findings") or []
    entities = clean.get("entities") or []
    producer = str(clean.get("producer") or "InfoHunter")

    observed_by_value: dict[str, datetime] = {}
    for finding in findings:
        observed = _moment(finding.get("observed_at"), exported.isoformat())
        for value in finding.get("entity_values") or []:
            key = str(value).strip().casefold()
            if key and (key not in observed_by_value or observed < observed_by_value[key]):
                observed_by_value[key] = observed

    attributes: dict[str, dict] = {}

    def add(attribute) -> None:
        if attribute:
            attributes.setdefault(attribute["uuid"], attribute)

    targets = []
    for entity in entities:
        value = str(entity.get("value") or "").strip()
        if not value:
            continue
        targets.append(value)
        observed = observed_by_value.get(value.casefold(), exported)
        attribute = _entity_attribute(str(entity.get("type") or ""), value, observed)
        add(attribute or _infer_attribute(value, observed))

    for finding in findings:
        observed = _moment(finding.get("observed_at"), exported.isoformat())
        for value in finding.get("entity_values") or []:
            text = str(value).strip()
            if text:
                add(_infer_attribute(text, observed))
        provenance = [f"Producer: {_scrub(producer)}"]
        if finding.get("source"):
            provenance.append(f"Source: {_scrub(finding['source'])}")
        provenance.append(f"observed_at: {observed.strftime('%Y-%m-%dT%H:%M:%SZ')}")
        provenance.append("Validation: unverified. Public-source OSINT result; "
                          "verify the original context. A matching handle or "
                          "record does not establish identity, compromise or "
                          "attribution.")
        parts = [_scrub(finding.get("title") or "Finding").strip(),
                 _scrub(finding.get("summary")).strip(),
                 "\n".join(provenance)]
        evidence = _scrub_evidence(finding.get("evidence") or {})
        if evidence:
            rendered = json.dumps(evidence, ensure_ascii=False, indent=2,
                                  sort_keys=True)
            if len(rendered) > _MAX_EVIDENCE_CHARS:
                rendered = rendered[:_MAX_EVIDENCE_CHARS] + "\n[evidence truncated]"
            parts.append("Evidence (redacted and bounded; breach sources "
                         "contribute only state and counts):\n" + rendered)
        text_value = "\n\n".join(part for part in parts if part)[:_MAX_TEXT_CHARS]
        add(_attribute(
            "External analysis", "text", text_value,
            comment=f"InfoHunter finding {finding.get('id') or ''} "
                    f"({finding.get('kind') or 'osint-reference'}); unverified.",
            observed=observed, identity=f"finding:{finding.get('id')}"))
        source_url = safe_web_url(finding.get("source_url") or "")
        if source_url:
            add(_attribute(
                "External analysis", "link", _scrub(source_url),
                comment=f"Source reference for InfoHunter finding "
                        f"{finding.get('id') or ''}; not fetched for this export.",
                observed=observed, identity=f"finding-link:{finding.get('id')}"))

    if not targets:
        targets = list(dict.fromkeys(
            str(value).strip() for finding in findings
            for value in finding.get("entity_values") or [] if str(value).strip()))
    info = "InfoHunter OSINT export (unverified)"
    if targets:
        info += ": " + ", ".join(_scrub(target) for target in targets[:3])
    info = re.sub(r"\s+", " ", info).strip()[:256]
    fingerprint = hashlib.sha256(json.dumps(
        [producer, sorted(str(finding.get("id")) for finding in findings),
         sorted(targets)], ensure_ascii=False).encode("utf-8")).hexdigest()
    created = min(observed_by_value.values(), default=exported)
    event = {
        "uuid": _uuid("event", fingerprint),
        "info": info,
        "date": created.strftime("%Y-%m-%d"),
        "threat_level_id": "4",   # undefined: no analyst assessment
        "analysis": "0",          # initial
        "distribution": "0",      # your organisation only; review before sharing
        "published": False,
        "attribute_count": str(len(attributes)),
        "timestamp": str(int(exported.timestamp())),
        "Tag": [{"name": "infohunter:unverified"},
                {"name": "infohunter:osint"}],
        "Attribute": list(attributes.values()),
    }
    return json.dumps({"Event": event}, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")
