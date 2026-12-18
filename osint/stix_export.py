"""STIX 2.1 export of an InfoHunter ``hunter.bundle/v1`` bundle.

The input is the same redacted bundle offered for CaseHunter handoff, so the
STIX export inherits its limits: breach sources contribute only state and
counts, provider secrets never enter the bundle, and every finding is an
unverified public-source observation. Findings are labeled ``unverified``
with no STIX ``confidence`` (InfoHunter makes no analyst assessment), and
indicators use ``indicator_types: ["unknown"]`` — a domain, email, username
or IP that a public source returned data about is not thereby malicious, and
a matching handle does not establish identity or attribution.

IDs are deterministic: SCO ids follow the STIX 2.1 UUIDv5 contributing-
properties algorithm, and SDO ids are UUIDv5 values derived from the stable
finding ids and patterns, so re-exporting the same results yields the same
object ids. A TLP marking definition (from the bundle metadata or the
analyst-selected level, default TLP:AMBER) is applied to every object;
it is a sharing instruction, not a technical control.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

from hunter_common import load_bundle, safe_web_url, utc_now

from osint.tlp import normalize_tlp, stix_marking

_SPEC_VERSION = "2.1"
# STIX 2.1 deterministic SCO id namespace (spec section on SCO ids).
_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/feedphantom/InfoHunter/stix")
# The producer identity is a fixed tool identity, not a claim about a person,
# so it carries a fixed timestamp instead of changing on every export.
_IDENTITY_CREATED = "2025-01-01T00:00:00.000Z"
_HASH_ALGORITHMS = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SENSITIVE_KEY = re.compile(
    r"password|passwd|passphrase|secret|token|api.?key|authorization|cookie|credential|hash|salt|^raw$",
    re.I)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|token|password|passwd|secret|authorization)\b"
    r"(\s*[:=]\s*)(\S+)")
_CREDENTIAL_QUERY = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token|password|secret)=)[^&\s\"']+")
_LOCAL_PATHS = (
    re.compile(r"(?i)\bfile://[^\s\"'<>]+"),
    re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+"),
    re.compile(r"\\\\[^\s\"'<>]+"),
    re.compile(r"(?<![\w:/])/(?:home|Users|tmp|var|etc|opt|root|mnt|media)/[^\s\"'<>]+"),
)
_MAX_EVIDENCE_CHARS = 8000


def _scrub(value) -> str:
    """Remove local paths and credential-looking values from exported text."""
    text = "" if value is None else str(value)
    for pattern in _LOCAL_PATHS:
        text = pattern.sub("[local-path-redacted]", text)
    text = _CREDENTIAL_QUERY.sub(r"\1redacted", text)
    return _SENSITIVE_ASSIGNMENT.sub(r"\1\2[redacted]", text)


def _scrub_evidence(value, depth=0):
    """Bounded, redacted copy of finding evidence for a note's content.

    The hunter bundle already redacts provider secrets and breach previews;
    this second pass drops sensitive keys and local paths that a provider
    payload might still carry, and bounds the size.
    """
    if depth > 5:
        return "[bounded]"
    if isinstance(value, dict):
        return {str(key)[:100]: _scrub_evidence(item, depth + 1)
                for key, item in list(value.items())[:50]
                if not _SENSITIVE_KEY.search(str(key))}
    if isinstance(value, (list, tuple)):
        return [_scrub_evidence(item, depth + 1) for item in list(value)[:50]]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return _scrub(value)[:2000]


def _timestamp(value, fallback: str) -> str:
    """Normalize an ISO 8601 timestamp to STIX form (UTC, milliseconds, Z)."""
    for candidate in (value, fallback):
        if isinstance(candidate, str) and candidate.strip():
            try:
                parsed = datetime.fromisoformat(candidate.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return _IDENTITY_CREATED


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, ':'.join((kind, *parts)))}"


def _sco_id(kind: str, contributing: dict) -> str:
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(_SCO_NAMESPACE, canonical)}"


def _label(value) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", _scrub(value).strip().casefold()).strip("-")
    return text[:80]


def _labels(*values) -> list[str]:
    result = []
    for value in values:
        label = _label(value)
        if label and label not in result:
            result.append(label)
    return result


def _external_references(source: str, url: str, external_id: str = "") -> list[dict]:
    reference = {}
    if _scrub(source).strip():
        reference["source_name"] = _scrub(source).strip()[:200]
    safe_url = safe_web_url(url) if isinstance(url, str) else ""
    if safe_url:
        reference["url"] = _CREDENTIAL_QUERY.sub(r"\1redacted", safe_url)
    if external_id:
        reference["external_id"] = _scrub(external_id).strip()[:500]
    # STIX requires description, external_id or url in an external
    # reference; a bare source name is already kept in the note text.
    return [reference] if ("url" in reference or "external_id" in reference) else []


def _pattern_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _observable(entity_type: str, value: str):
    """Map one typed value to (SCO, pattern) or (None, "") if it does not
    validate for its type; unmappable values stay visible in finding notes."""
    value = value.strip()
    if entity_type == "domain" and _DOMAIN.match(value):
        sco = {"type": "domain-name", "value": value.casefold()}
        pattern = f"[domain-name:value = '{_pattern_escape(sco['value'])}']"
    elif entity_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None, ""
        kind = "ipv4-addr" if address.version == 4 else "ipv6-addr"
        sco = {"type": kind, "value": str(address)}
        pattern = f"[{kind}:value = '{sco['value']}']"
    elif entity_type == "url":
        safe_url = safe_web_url(value)
        if not safe_url:
            return None, ""
        sco = {"type": "url", "value": _CREDENTIAL_QUERY.sub(r"\1redacted", safe_url)}
        pattern = f"[url:value = '{_pattern_escape(sco['value'])}']"
    elif entity_type == "email" and _EMAIL.match(value):
        sco = {"type": "email-addr", "value": value}
        pattern = f"[email-addr:value = '{_pattern_escape(value)}']"
    elif entity_type == "username" and value:
        sco = {"type": "user-account", "account_login": value}
        pattern = f"[user-account:account_login = '{_pattern_escape(value)}']"
    elif entity_type == "hash":
        algorithm = _HASH_ALGORITHMS.get(len(value)) if re.fullmatch(r"[0-9a-fA-F]+", value) else None
        if not algorithm:
            return None, ""
        digest = value.casefold()
        sco = {"type": "file", "hashes": {algorithm: digest}}
        pattern = f"[file:hashes.'{algorithm}' = '{digest}']"
    else:
        return None, ""
    contributing = {key: sco[key] for key in ("value", "account_login", "hashes") if key in sco}
    sco = {"type": sco["type"], "spec_version": _SPEC_VERSION,
           "id": _sco_id(sco["type"], contributing),
           **{key: item for key, item in sco.items() if key != "type"}}
    return sco, pattern


def _infer_observable(value: str):
    """Infer an observable type for an untyped entity value."""
    text = value.strip()
    if safe_web_url(text):
        return _observable("url", text)
    try:
        ipaddress.ip_address(text)
        return _observable("ip", text)
    except ValueError:
        pass
    if _EMAIL.match(text):
        return _observable("email", text)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", text):
        return _observable("hash", text)
    if _DOMAIN.match(text):
        return _observable("domain", text)
    return None, ""


def _sdo(kind: str, object_id: str, created: str, modified: str, identity_id: str,
         **properties) -> dict:
    result = {"type": kind, "spec_version": _SPEC_VERSION, "id": object_id,
              "created_by_ref": identity_id, "created": created,
              "modified": max(created, modified)}
    result.update({key: value for key, value in properties.items()
                   if value not in (None, "", [], {})})
    return result


def export_stix(bundle: dict, exported_at: str | None = None,
                tlp: str | None = None) -> bytes:
    """Build a STIX 2.1 bundle (JSON bytes) from a hunter.bundle/v1 dict."""
    clean = load_bundle(json.dumps(bundle, ensure_ascii=False, allow_nan=False))
    exported = _timestamp(exported_at or utc_now(), utc_now())
    findings = clean.get("findings") or []
    entities = clean.get("entities") or []
    producer = str(clean.get("producer") or "InfoHunter")

    identity_id = _id("identity", "infohunter")
    identity = {
        "type": "identity", "spec_version": _SPEC_VERSION, "id": identity_id,
        "created": _IDENTITY_CREATED, "modified": _IDENTITY_CREATED,
        "name": "InfoHunter", "identity_class": "system",
        "description": "Local-first OSINT for domains, emails, usernames and "
                       "public exposure in the Hunter suite. Exports record "
                       "unverified public-source observations; they do not "
                       "establish identity or attribution.",
        "labels": ["hunter-suite"],
    }
    objects: dict[str, dict] = {identity_id: identity}

    def add(obj: dict) -> dict:
        objects.setdefault(obj["id"], obj)
        return objects[obj["id"]]

    # Earliest observation per entity value, for indicator valid_from.
    observed_by_value: dict[str, str] = {}
    for finding in findings:
        observed = _timestamp(finding.get("observed_at"), exported)
        for value in finding.get("entity_values") or []:
            key = str(value).strip().casefold()
            if key and (key not in observed_by_value or observed < observed_by_value[key]):
                observed_by_value[key] = observed

    indicators: dict[str, dict] = {}

    def add_observable(entity_type: str, value: str, typed: bool):
        sco, pattern = (_observable(entity_type, value) if typed
                        else _infer_observable(value))
        if sco is None:
            return None
        add(sco)
        if pattern not in indicators:
            display = (sco.get("value") or sco.get("account_login")
                       or next(iter(sco.get("hashes", {}).values()), value))
            valid_from = observed_by_value.get(value.strip().casefold(), exported)
            indicator = _sdo(
                "indicator", _id("indicator", pattern), valid_from, valid_from,
                identity_id,
                name=f"{entity_type if typed else sco['type']}: {display}"[:200],
                description="Pattern derived from an InfoHunter OSINT target or "
                            "result. A public source returning data about this "
                            "entity does not establish that it is malicious, "
                            "compromised, or attributable to any actor; the "
                            "finding is unverified.",
                indicator_types=["unknown"], pattern=pattern,
                pattern_type="stix", valid_from=valid_from,
                labels=["unverified"])
            indicators[pattern] = add(indicator)
        return sco["id"]

    value_objects: dict[str, str] = {}
    for entity in entities:
        value = str(entity.get("value") or "").strip()
        if not value:
            continue
        stix_id = add_observable(str(entity.get("type") or ""), value, typed=True)
        if stix_id is None:
            stix_id = add_observable("", value, typed=False)
        if stix_id:
            value_objects.setdefault(value.casefold(), stix_id)

    # --- Findings ---------------------------------------------------------
    for finding in findings:
        observed = _timestamp(finding.get("observed_at"), exported)
        labels = _labels("unverified", "confidence-unassessed",
                         f"severity-{finding.get('severity') or 'info'}",
                         finding.get("kind") or "osint-reference")
        references = _external_references(
            finding.get("source") or producer,
            finding.get("source_url") or "",
            str(finding.get("id") or ""))
        observable_ids = []
        for value in finding.get("entity_values") or []:
            text = str(value).strip()
            if not text:
                continue
            known = value_objects.get(text.casefold())
            if known:
                observable_ids.append(known)
                continue
            stix_id = add_observable("", text, typed=False)
            if stix_id:
                observable_ids.append(stix_id)
        observable_ids = list(dict.fromkeys(observable_ids))
        related = list(observable_ids)
        if observable_ids:
            observed_data = _sdo(
                "observed-data",
                _id("observed-data", producer, str(finding.get("id"))),
                observed, observed, identity_id,
                first_observed=observed, last_observed=observed,
                number_observed=1, object_refs=observable_ids,
                labels=labels, external_references=references)
            add(observed_data)
            related.append(observed_data["id"])
        provenance = [f"Producer: {_scrub(producer)}"]
        if finding.get("source"):
            provenance.append(f"Source: {_scrub(finding['source'])}")
        if finding.get("event_at"):
            provenance.append(f"event_at: {_timestamp(finding['event_at'], observed)}")
        provenance.append(f"observed_at: {observed}")
        provenance.append("Validation: unverified. Public-source OSINT result; "
                          "verify the original context. A matching handle or "
                          "record does not establish identity, compromise or "
                          "attribution.")
        parts = [_scrub(finding.get("summary")).strip(), "\n".join(provenance)]
        evidence = _scrub_evidence(finding.get("evidence") or {})
        if evidence:
            rendered = json.dumps(evidence, ensure_ascii=False, indent=2,
                                  sort_keys=True)
            if len(rendered) > _MAX_EVIDENCE_CHARS:
                rendered = rendered[:_MAX_EVIDENCE_CHARS] + "\n[evidence truncated]"
            parts.append("Evidence (redacted and bounded; breach sources "
                         "contribute only state and counts):\n" + rendered)
        add(_sdo(
            "note", _id("note", producer, "finding", str(finding.get("id"))),
            observed, observed, identity_id,
            abstract=_scrub(finding.get("title") or "Finding")[:200],
            content="\n\n".join(part for part in parts if part)
                    or _scrub(finding.get("title") or "Finding"),
            # A note must reference something; findings without mappable
            # observables reference the producer identity.
            object_refs=related or [identity_id],
            labels=labels, external_references=references))

    # --- Report -------------------------------------------------------------
    content_ids = [object_id for object_id in objects if object_id != identity_id]
    targets = list(dict.fromkeys(
        str(entity.get("value")).strip() for entity in entities
        if str(entity.get("value") or "").strip()))
    if not targets:
        targets = list(dict.fromkeys(
            str(value).strip() for finding in findings
            for value in finding.get("entity_values") or [] if str(value).strip()))
    title = "InfoHunter OSINT export"
    if targets:
        title += ": " + ", ".join(_scrub(target) for target in targets[:3])
    fingerprint = hashlib.sha256(json.dumps(
        [producer, sorted(str(finding.get("id")) for finding in findings)],
        ensure_ascii=False).encode("utf-8")).hexdigest()
    created = min((observed_by_value[value] for value in observed_by_value),
                  default=exported)
    report = _sdo(
        "report", _id("report", fingerprint), created, exported, identity_id,
        name=title[:200],
        description=f"{len(findings)} unverified public-source finding(s) from "
                    f"{_scrub(producer)}. Every finding is labeled unverified "
                    "and carries no confidence assessment; indicators use "
                    "type \"unknown\" and do not claim maliciousness. Verify "
                    "the original context before acting; nothing here "
                    "establishes identity or attribution. Provider secrets, "
                    "breach previews and local paths are not included.",
        report_types=["threat-report"], published=exported,
        object_refs=content_ids or [identity_id],
        labels=["infohunter-export", "contains-unverified-findings"]
               if findings else ["infohunter-export"])
    add(report)

    marking = stix_marking(
        normalize_tlp(tlp if tlp is not None else clean.get("tlp")),
        _NAMESPACE, exported)
    for obj in objects.values():
        obj["object_marking_refs"] = [marking["id"]]
    ordered = [marking, identity, report]
    ordered.extend(obj for object_id, obj in objects.items()
                   if object_id not in {identity_id, report["id"]})
    bundle_out = {"type": "bundle",
                  "id": _id("bundle", fingerprint, exported),
                  "objects": ordered}
    return json.dumps(bundle_out, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")
