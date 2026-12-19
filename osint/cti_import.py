"""Import third-party STIX 2.1 bundles and MISP events as a Hunter bundle.

Interoperability is bidirectional, but trust is not: everything parsed here
enters the suite as *unverified* with unassessed confidence, whatever the
source file claims (STIX ``confidence``, labels such as ``corroborated``, or
MISP ``to_ids`` / distribution / published flags are recorded as
source-declared provenance in the finding evidence and never adopted as a
local assessment). No automatic attribution is made: threat-actor and
malware names stay source labels.

The parser is deliberately defensive because the input is untrusted:

- size, object, finding and entity counts are capped before conversion;
- JSON is parsed with no evaluation, no network access and no URL fetching;
- local filesystem paths, credential-looking assignments, bearer tokens,
  private-key blocks and credential query parameters are redacted from
  every text field, and URLs with embedded credentials are dropped;
- unknown/custom properties are not copied (only their names are listed),
  MISP attachment payloads (``data``) are never imported, and revoked STIX
  objects / deleted MISP attributes are skipped;
- every finding carries provenance: source format, original object id,
  declared creator/organisation, timestamps and labels/tags.

The output is a validated ``hunter.bundle/v1`` dict, so CaseHunter can
import it through the same transactional, deduplicating path as suite
bundles (producer + external id), and InfoHunter can preview it and hand it
to a case. MISP input accepts the standard ``{"Event": {...}}`` export
(including the event/attribute shape CaseHunter's MISP export produces:
``Other``/``text`` attributes such as ``MITRE ATT&CK technique T1059.001``
and ``Threat actor (source label, ...): name`` are recognised), a bare
event object, MISP objects with nested attributes, and galaxy clusters.

This module is still vendored locally in CaseHunter and
InfoHunter (it is not part of ``hunter-shared``); keep the two
copies identical.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime

from hunter_common import make_bundle, safe_web_url, utc_now

MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_OBJECTS = 5_000
MAX_FINDINGS = 5_000
MAX_ENTITIES = 5_000
MAX_ENTITY_VALUES = 1_000
MAX_WARNINGS = 50

_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HASH_TYPES = {32: "hash_md5", 40: "hash_sha1", 64: "hash_sha256",
               128: "hash"}
_HASH_ALGORITHMS = {"MD5": "hash_md5", "SHA-1": "hash_sha1",
                    "SHA-256": "hash_sha256", "SHA-512": "hash",
                    "SHA1": "hash_sha1", "SHA256": "hash_sha256",
                    "SHA512": "hash"}
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?key|token|password|"
    r"passwd|secret|authorization|cookie)\b(\s*[:=]\s*)(\S+)")
_CREDENTIAL_QUERY = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token|authkey|password|"
    r"secret)=)[^&\s\"']+")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.S)
_LOCAL_PATHS = (
    re.compile(r"(?i)\bfile://[^\s\"'<>]+"),
    re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+"),
    re.compile(r"\\\\[^\s\"'<>]+"),
    re.compile(r"(?<![\w:/])/(?:home|Users|tmp|var|etc|opt|root|mnt|media)/"
               r"[^\s\"'<>]+"),
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_STIX_ID = re.compile(r"^[a-z][a-z0-9-]*--[0-9a-fA-F-]{36}$")
# Linear-time shape (no overlapping alternations): CodeQL flagged the
# naive version for exponential backtracking on hostile patterns.
_PATTERN_TERM = re.compile(
    r"([a-z][a-z0-9-]*):([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)?"
    r"(?:\.'[^']+')?)\s*=\s*'([^'\\]*(?:\\.[^'\\]*)*)'")


class CtiImportError(ValueError):
    """The file is not an importable STIX 2.1 bundle or MISP event."""


class _Scrubber:
    """Redact secrets/local paths from imported text, counting redactions."""

    def __init__(self):
        self.redactions = 0

    def text(self, value, limit: int) -> str:
        text = "" if value is None else str(value)
        text = _CONTROL.sub("", text)
        for pattern, replacement in (
                (_PRIVATE_KEY, "[private-key-redacted]"),
                (_BEARER, "Bearer [redacted]"),
                (_CREDENTIAL_QUERY, r"\1redacted"),
                (_SENSITIVE_ASSIGNMENT, r"\1\2[redacted]")):
            text, count = pattern.subn(replacement, text)
            self.redactions += count
        for pattern in _LOCAL_PATHS:
            text, count = pattern.subn("[local-path-redacted]", text)
            self.redactions += count
        return text.strip()[:limit]

    def url(self, value) -> str:
        """Safe http(s) URL with credential parameters redacted, or ''."""
        if not isinstance(value, str):
            return ""
        cleaned, count = _CREDENTIAL_QUERY.subn(r"\1redacted", value.strip())
        self.redactions += count
        return safe_web_url(cleaned)


def _timestamp(value, fallback: str) -> str:
    """Normalize ISO 8601 / epoch / date-only values to UTC ISO 8601."""
    candidates = []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        candidates.append(("epoch", value))
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if re.fullmatch(r"\d{9,11}(?:\.\d+)?", text):
            candidates.append(("epoch", float(text)))
        else:
            candidates.append(("iso", text))
    candidates.append(("iso", fallback))
    for kind, candidate in candidates:
        try:
            if kind == "epoch":
                parsed = datetime.fromtimestamp(candidate, tz=UTC)
            else:
                parsed = datetime.fromisoformat(
                    candidate.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC).isoformat(timespec="seconds")
        except (ValueError, OverflowError, OSError):
            continue
    return fallback


def _synthetic_id(prefix: str, payload) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                           default=str)
    return f"{prefix}:" + hashlib.sha256(canonical.encode()).hexdigest()


class _Collector:
    """Accumulate deduplicated entities/findings under the import caps."""

    def __init__(self, scrubber: _Scrubber):
        self.scrub = scrubber
        self.entities: dict[tuple[str, str], dict] = {}
        self.findings: list[dict] = []
        self._finding_ids: set[str] = set()
        self.skipped: dict[str, int] = {}
        self.warnings: list[str] = []

    def skip(self, reason: str, warning: str = ""):
        self.skipped[reason] = self.skipped.get(reason, 0) + 1
        if warning and len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(warning)

    def entity(self, entity_type: str, value, label="") -> str:
        """Add (or reuse) an entity; return its value or '' if rejected."""
        value = self.scrub.text(value, 2000)
        if not value or value in ("[local-path-redacted]",
                                  "[private-key-redacted]"):
            return ""
        if entity_type == "domain":
            if not _DOMAIN.match(value):
                return ""
            value = value.casefold()
        elif entity_type == "ip":
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                return ""
        elif entity_type == "email":
            if not _EMAIL.match(value):
                return ""
        elif entity_type == "url":
            value = self.scrub.url(value)
            if not value:
                self.skip("unsafe-url",
                          "A URL with embedded credentials or a non-http(s) "
                          "scheme was dropped.")
                return ""
        elif entity_type in ("hash", "hash_md5", "hash_sha1", "hash_sha256"):
            if not re.fullmatch(r"[0-9a-fA-F]+", value) \
                    or len(value) not in _HASH_TYPES:
                return ""
            entity_type = _HASH_TYPES[len(value)]
            value = value.casefold()
        elif entity_type == "cve":
            if not _CVE_ID.match(value):
                entity_type = "keyword"
            else:
                value = value.upper()
        elif entity_type == "technique":
            if _TECHNIQUE_ID.match(value):
                value = value.upper()
        key = (entity_type, value.casefold())
        existing = self.entities.get(key)
        if existing is None:
            if len(self.entities) >= MAX_ENTITIES:
                self.skip("entity-cap",
                          f"Entity cap ({MAX_ENTITIES}) reached; further "
                          "entities were skipped.")
                return value
            self.entities[key] = {
                "type": entity_type, "value": value,
                "label": self.scrub.text(label, 500)}
        elif label and not existing["label"]:
            existing["label"] = self.scrub.text(label, 500)
        return value

    def finding(self, *, external_id, title, summary="", source="",
                source_url="", observed_at="", event_at="",
                entity_values=(), kind="cti-import", provenance=None):
        if len(self.findings) >= MAX_FINDINGS:
            self.skip("finding-cap",
                      f"Finding cap ({MAX_FINDINGS}) reached; further "
                      "findings were skipped.")
            return
        external_id = self.scrub.text(external_id, 500) or _synthetic_id(
            kind, [title, summary])
        if external_id in self._finding_ids:
            self.skip("duplicate")
            return
        self._finding_ids.add(external_id)
        values = []
        for value in entity_values:
            cleaned = self.scrub.text(value, 2000)
            if cleaned and cleaned not in values:
                values.append(cleaned)
            if len(values) >= MAX_ENTITY_VALUES:
                break
        self.findings.append({
            "id": external_id,
            "title": self.scrub.text(title, 500) or "Imported CTI record",
            "summary": self.scrub.text(summary, 8000),
            "source": self.scrub.text(source, 1000),
            "source_url": self.scrub.url(source_url),
            "observed_at": observed_at, "event_at": event_at,
            "entity_values": values,
            # Source-declared severity/confidence/to_ids never raise a
            # local assessment: imported findings start at info severity,
            # unverified, with unassessed confidence (enforced again by
            # CaseHunter's bundle import).
            "severity": "info", "kind": kind,
            "evidence": {"cti_import": {
                "validation": "unverified", "confidence": "unknown",
                **(provenance or {})}},
        })


def _load_json(raw) -> object:
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, (bytes, bytearray)):
        raise CtiImportError("Expected the file contents as bytes or text.")
    if len(raw) > MAX_IMPORT_BYTES:
        raise CtiImportError(
            f"File exceeds the {MAX_IMPORT_BYTES // (1024 * 1024)} MiB "
            "import limit.")
    try:
        def invalid_constant(value):
            raise ValueError(value)
        return json.loads(bytes(raw).decode("utf-8-sig"),
                          parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise CtiImportError("File does not contain valid UTF-8 JSON.") \
            from error


# --- STIX 2.1 -----------------------------------------------------------------

_STIX_ENTITY_TYPES = {
    "threat-actor": "threat-actor", "intrusion-set": "threat-actor",
    "malware": "malware", "attack-pattern": "technique",
    "vulnerability": "cve", "tool": "product", "campaign": "keyword",
    "infrastructure": "keyword", "location": "keyword",
}
_STIX_SCO_TYPES = {
    "domain-name": "domain", "ipv4-addr": "ip", "ipv6-addr": "ip",
    "url": "url", "email-addr": "email",
}


def _stix_entity_value(collector: _Collector, obj: dict, label="") -> str:
    """Map one STIX object to a suite entity value ('' if not mappable)."""
    kind = str(obj.get("type") or "")
    scrub = collector.scrub
    if kind in _STIX_SCO_TYPES:
        return collector.entity(_STIX_SCO_TYPES[kind], obj.get("value"),
                                label)
    if kind == "user-account":
        return collector.entity("username", obj.get("account_login"), label)
    if kind == "software":
        return collector.entity("product", obj.get("name"), label)
    if kind == "windows-registry-key":
        return collector.entity("registry_key", obj.get("key"), label)
    if kind == "mutex":
        return collector.entity("mutex", obj.get("name"), label)
    if kind == "autonomous-system":
        number = obj.get("number")
        if isinstance(number, int):
            return collector.entity("keyword", f"AS{number}",
                                    obj.get("name") or label)
        return ""
    if kind in ("file", "artifact"):
        values = []
        hashes = obj.get("hashes")
        if isinstance(hashes, dict):
            for algorithm, digest in hashes.items():
                entity_type = _HASH_ALGORITHMS.get(
                    str(algorithm).upper().replace("_", "-"))
                if entity_type:
                    values.append(collector.entity(entity_type, digest,
                                                   label))
        name = scrub.text(obj.get("name"), 255)
        if name:
            # Display name only: a path in a file name never becomes a
            # local path reference.
            values.append(collector.entity(
                "keyword", name.replace("\\", "/").rsplit("/", 1)[-1],
                label))
        return next((value for value in values if value), "")
    if kind == "identity":
        entity_type = ("organization"
                       if obj.get("identity_class") == "organization"
                       else "actor")
        return collector.entity(entity_type, obj.get("name"), label)
    if kind in _STIX_ENTITY_TYPES:
        value = obj.get("name")
        for reference in obj.get("external_references") or []:
            if isinstance(reference, dict) \
                    and reference.get("external_id"):
                external = str(reference["external_id"]).strip()
                if kind == "attack-pattern" and _TECHNIQUE_ID.match(external):
                    value = external
                elif kind == "vulnerability" and _CVE_ID.match(external):
                    value = external
                break
        note = label or ("Source label, not verified attribution."
                         if kind in ("threat-actor", "intrusion-set",
                                     "malware") else "")
        return collector.entity(_STIX_ENTITY_TYPES[kind], value, note)
    return ""


def _pattern_values(collector: _Collector, pattern: str) -> list[str]:
    """Extract observable values from a simple STIX pattern expression."""
    values = []
    if not isinstance(pattern, str) or len(pattern) > 20_000:
        return values
    for sco_type, prop, raw_value in _PATTERN_TERM.findall(pattern):
        value = raw_value.replace("\\'", "'").replace("\\\\", "\\")
        if sco_type in _STIX_SCO_TYPES and prop == "value":
            mapped = collector.entity(_STIX_SCO_TYPES[sco_type], value)
        elif sco_type == "user-account" and prop == "account_login":
            mapped = collector.entity("username", value)
        elif sco_type == "file" and prop.startswith("hashes."):
            algorithm = prop.split("'", 2)[1] if "'" in prop else ""
            entity_type = _HASH_ALGORITHMS.get(algorithm.upper())
            mapped = collector.entity(entity_type, value) \
                if entity_type else ""
        elif sco_type == "windows-registry-key" and prop == "key":
            mapped = collector.entity("registry_key", value)
        elif sco_type == "mutex" and prop == "name":
            mapped = collector.entity("mutex", value)
        elif sco_type == "software" and prop == "name":
            mapped = collector.entity("product", value)
        else:
            mapped = ""
        if mapped and mapped not in values:
            values.append(mapped)
    return values


def _parse_stix(data, collector: _Collector, imported_at: str) -> dict:
    if isinstance(data, dict) and data.get("type") == "bundle":
        objects = data.get("objects")
        if not isinstance(objects, list):
            raise CtiImportError("STIX bundle has no objects list.")
    elif isinstance(data, dict) and data.get("type"):
        objects = [data]
    elif isinstance(data, list):
        objects = data
    else:
        raise CtiImportError("Not a STIX 2.1 bundle.")
    if len(objects) > MAX_OBJECTS:
        raise CtiImportError(
            f"STIX bundle has more than {MAX_OBJECTS} objects; split it "
            "before importing.")
    objects = [obj for obj in objects if isinstance(obj, dict)]
    by_id = {str(obj["id"]): obj for obj in objects
             if isinstance(obj.get("id"), str)}
    identities = {object_id: collector.scrub.text(obj.get("name"), 200)
                  for object_id, obj in by_id.items()
                  if obj.get("type") == "identity" and obj.get("name")}
    creator_refs = {str(obj["created_by_ref"]) for obj in objects
                    if obj.get("created_by_ref")}
    has_report = any(obj.get("type") == "report" for obj in objects)
    # First pass: entities, so references from findings resolve to values.
    # Identities referenced as creators are provenance, not case entities.
    entity_values: dict[str, str] = {}
    for obj in objects:
        if obj.get("revoked") is True:
            continue
        if obj.get("type") == "identity" \
                and str(obj.get("id")) in creator_refs:
            continue
        value = _stix_entity_value(collector, obj)
        if value and isinstance(obj.get("id"), str):
            entity_values[obj["id"]] = value

    def refs_values(obj) -> list[str]:
        values = []
        for key in ("object_refs", "sighting_of_ref", "observed_data_refs",
                    "src_ref", "dst_ref", "source_ref", "target_ref"):
            refs = obj.get(key)
            if isinstance(refs, str):
                refs = [refs]
            for ref in refs or []:
                value = entity_values.get(str(ref))
                if value and value not in values:
                    values.append(value)
        return values

    for obj in objects:
        kind = str(obj.get("type") or "")
        if obj.get("revoked") is True:
            collector.skip("revoked")
            continue
        if kind == "grouping" and has_report:
            continue  # container duplicate of the report finding
        if kind in _STIX_SCO_TYPES or kind in (
                "user-account", "software", "windows-registry-key", "mutex",
                "autonomous-system", "file", "artifact", "identity",
                "marking-definition", "language-content",
                "extension-definition") or kind in _STIX_ENTITY_TYPES:
            continue  # represented as an entity (or pure metadata)
        scrub = collector.scrub
        object_id = obj.get("id") if isinstance(obj.get("id"), str) \
            and _STIX_ID.match(obj["id"]) else _synthetic_id("stix", obj)
        creator = identities.get(str(obj.get("created_by_ref") or ""), "")
        references = [ref for ref in obj.get("external_references") or []
                      if isinstance(ref, dict)]
        source_url = ""
        for ref in references:
            source_url = scrub.url(ref.get("url"))
            if source_url:
                break
        source_name = next((scrub.text(ref.get("source_name"), 200)
                            for ref in references
                            if ref.get("source_name")), "")
        provenance = {
            "format": "stix-2.1", "object_type": kind,
            "object_id": object_id, "imported_at": imported_at,
            "declared_creator": creator,
            "declared_labels": [scrub.text(label, 100)
                                for label in (obj.get("labels") or [])[:20]
                                if isinstance(label, str)],
            "declared_confidence": obj.get("confidence")
            if isinstance(obj.get("confidence"), (int, float)) else None,
            "spec_version": scrub.text(obj.get("spec_version"), 20),
            "custom_properties": sorted(
                key for key in obj if key.startswith("x_"))[:20],
        }
        observed = _timestamp(obj.get("first_observed") or obj.get("created")
                              or obj.get("published"), imported_at)
        values = refs_values(obj)
        if kind == "indicator":
            values = list(dict.fromkeys(
                values + _pattern_values(collector, obj.get("pattern"))))
            title = obj.get("name") or "STIX indicator"
            summary = obj.get("description") or (
                "Indicator pattern imported as unverified; presence in the "
                "source bundle does not establish that the observable is "
                "malicious.")
        elif kind == "relationship":
            source_value = entity_values.get(str(obj.get("source_ref")), "")
            target_value = entity_values.get(str(obj.get("target_ref")), "")
            relation = scrub.text(obj.get("relationship_type"), 100) \
                or "related-to"
            title = (f"STIX relationship: {source_value or '?'} "
                     f"{relation} {target_value or '?'}")
            summary = (scrub.text(obj.get("description"), 2000)
                       + " Source-declared relationship; imported as "
                       "unverified and not recreated as a case link, and "
                       "it does not prove causation or attribution.").strip()
        elif kind in ("report", "grouping", "note", "opinion",
                      "observed-data", "sighting", "incident",
                      "course-of-action", "malware-analysis"):
            title = obj.get("name") or obj.get("abstract") \
                or f"STIX {kind}"
            summary = obj.get("description") or obj.get("content") or ""
            if kind == "observed-data":
                if values:
                    title = "STIX observed-data: " + ", ".join(values[:3])
                summary = summary or (
                    "Observation imported as unverified; the source "
                    "bundle's observation claim was not independently "
                    "checked.")
        else:
            collector.skip(f"stix-type:{kind or 'unknown'}")
            continue
        collector.finding(
            external_id=object_id, title=title, summary=summary,
            source=source_name or (f"STIX import · {creator}" if creator
                                   else "STIX import"),
            source_url=source_url, observed_at=observed,
            event_at=_timestamp(obj.get("valid_from"), "")
            if obj.get("valid_from") else "",
            entity_values=values, kind="stix-import",
            provenance=provenance)
    return {"objects": len(objects)}


# --- MISP ---------------------------------------------------------------------

_MISP_TEXT_PREFIXES = (
    (re.compile(r"^MITRE ATT&CK technique (T\d{4}(?:\.\d{3})?)$", re.I),
     "technique"),
    (re.compile(r"^Threat actor \(source label[^)]*\):\s*(.+)$", re.I),
     "threat-actor"),
    (re.compile(r"^Malware \(source label[^)]*\):\s*(.+)$", re.I), "malware"),
    (re.compile(r"^Organization:\s*(.+)$", re.I), "organization"),
    (re.compile(r"^Actor \(source label\):\s*(.+)$", re.I), "actor"),
    (re.compile(r"^Username:\s*(.+)$", re.I), "username"),
    (re.compile(r"^Product:\s*(.+)$", re.I), "product"),
    (re.compile(r"^Keyword:\s*(.+)$", re.I), "keyword"),
    (re.compile(r"^Technique \(no technique ID recorded\):\s*(.+)$", re.I),
     "technique"),
)
_MISP_ATTRIBUTE_TYPES = {
    "domain": "domain", "hostname": "domain", "ip-dst": "ip",
    "ip-src": "ip", "url": "url", "uri": "url", "link": "url",
    "email-dst": "email", "email-src": "email", "email": "email",
    "target-email": "email", "md5": "hash_md5", "sha1": "hash_sha1",
    "sha256": "hash_sha256", "sha512": "hash", "regkey": "registry_key",
    "mutex": "mutex", "vulnerability": "cve", "target-org": "organization",
    "target-user": "username", "threat-actor": "threat-actor",
    "campaign-name": "keyword", "filename": "keyword",
    "text": None, "comment": None, "other": None,
}


def _misp_events(data) -> list[dict]:
    if isinstance(data, dict) and isinstance(data.get("Event"), dict):
        return [data["Event"]]
    if isinstance(data, dict) and isinstance(data.get("response"), list):
        return [item["Event"] for item in data["response"]
                if isinstance(item, dict) and isinstance(item.get("Event"),
                                                         dict)]
    if isinstance(data, list):
        events = []
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("Event"), dict):
                events.append(item["Event"])
            elif isinstance(item, dict) and ("Attribute" in item
                                             or "info" in item):
                events.append(item)
        if events:
            return events
    if isinstance(data, dict) and ("Attribute" in data or "Object" in data
                                   or "info" in data):
        return [data]
    raise CtiImportError("Not a MISP event export.")


def _misp_attribute(collector: _Collector, attribute: dict, event: dict,
                    imported_at: str, context: str) -> list[str]:
    """Import one MISP attribute; return entity values it contributed."""
    scrub = collector.scrub
    if attribute.get("deleted") in (True, 1, "1"):
        collector.skip("deleted")
        return []
    if attribute.get("data"):
        # Attachment payloads are never imported or decoded.
        collector.skip("attachment-payload",
                       "A MISP attachment payload was not imported; only "
                       "its metadata/hash, if present, was kept.")
    attr_type = str(attribute.get("type") or "").strip().casefold()
    category = scrub.text(attribute.get("category"), 100)
    raw_value = attribute.get("value")
    if attr_type == "filename" and isinstance(raw_value, str):
        raw_value = raw_value.replace("\\", "/").rsplit("/", 1)[-1]
    value = scrub.text(raw_value, 4000)
    comment = scrub.text(attribute.get("comment"), 1000)
    if not value:
        collector.skip("empty-attribute")
        return []
    label_bits = [bit for bit in (context, category, attr_type) if bit]
    if attribute.get("to_ids") in (True, 1, "1"):
        label_bits.append("source declared to_ids (not adopted)")
    label = " · ".join(label_bits)
    if comment:
        label = f"{label} — {comment}" if label else comment
    values: list[str] = []

    def add(entity_type, raw):
        mapped = collector.entity(entity_type, raw, label)
        if mapped and mapped not in values:
            values.append(mapped)

    if "|" in attr_type:  # composite types: domain|ip, filename|sha256, ...
        parts = value.split("|")
        for part_type, part_value in zip(attr_type.split("|"), parts, strict=False):
            mapped_type = _MISP_ATTRIBUTE_TYPES.get(part_type.strip())
            if mapped_type:
                add(mapped_type, part_value.strip())
            elif part_type.strip() == "port":
                continue
            else:
                add("keyword", part_value.strip())
        return values
    if attr_type in ("malware-sample", "attachment"):
        # Value is typically "filename|hash"; keep only the hash.
        for part in value.split("|"):
            if re.fullmatch(r"[0-9a-fA-F]{32,128}", part.strip()):
                add("hash", part.strip())
        return values
    entity_type = _MISP_ATTRIBUTE_TYPES.get(attr_type, "keyword")
    if entity_type is None:  # text / comment / other
        for pattern, mapped_type in _MISP_TEXT_PREFIXES:
            match = pattern.match(value)
            if match:
                add(mapped_type, match.group(1))
                return values
        if attr_type == "text" and len(value) <= 300 \
                and "\n" not in value:
            add("keyword", value)
            return values
        org = scrub.text((event.get("Orgc") or {}).get("name")
                         if isinstance(event.get("Orgc"), dict) else "",
                         200)
        collector.finding(
            external_id=attribute.get("uuid") or _synthetic_id(
                "misp-attribute", [event.get("uuid"), value]),
            title=value.splitlines()[0][:200],
            summary=value + (f"\n\n{comment}" if comment else ""),
            source=f"MISP import · {org}" if org else "MISP import",
            observed_at=_timestamp(attribute.get("timestamp")
                                   or event.get("timestamp")
                                   or event.get("date"), imported_at),
            entity_values=[], kind="misp-import",
            provenance={
                "format": "misp", "object_type": f"attribute:{attr_type}",
                "object_id": scrub.text(attribute.get("uuid"), 100),
                "event_uuid": scrub.text(event.get("uuid"), 100),
                "category": category, "context": context,
                "declared_to_ids": bool(attribute.get("to_ids")),
                "imported_at": imported_at})
        return values
    if entity_type == "domain" and not _DOMAIN.match(value):
        entity_type = "keyword"
    add(entity_type, value)
    return values


def _parse_misp(data, collector: _Collector, imported_at: str) -> dict:
    events = _misp_events(data)
    total_attributes = 0
    for event in events:
        attributes = [item for item in event.get("Attribute") or []
                      if isinstance(item, dict)]
        objects = [item for item in event.get("Object") or []
                   if isinstance(item, dict)]
        total_attributes += len(attributes) + sum(
            len(item.get("Attribute") or []) for item in objects)
        if total_attributes > MAX_OBJECTS:
            raise CtiImportError(
                f"MISP export has more than {MAX_OBJECTS} attributes; "
                "split it before importing.")
        scrub = collector.scrub
        org = scrub.text((event.get("Orgc") or {}).get("name")
                         if isinstance(event.get("Orgc"), dict) else "", 200)
        tags = [scrub.text(tag.get("name"), 100)
                for tag in event.get("Tag") or []
                if isinstance(tag, dict) and tag.get("name")][:50]
        values: list[str] = []
        for attribute in attributes:
            for value in _misp_attribute(collector, attribute, event,
                                         imported_at, ""):
                if value not in values:
                    values.append(value)
        for obj in objects:
            context = scrub.text(obj.get("name") or obj.get("template_uuid"),
                                 100)
            for attribute in obj.get("Attribute") or []:
                if isinstance(attribute, dict):
                    for value in _misp_attribute(
                            collector, attribute, event, imported_at,
                            f"MISP object: {context}" if context else ""):
                        if value not in values:
                            values.append(value)
        for galaxy in event.get("Galaxy") or []:
            if not isinstance(galaxy, dict):
                continue
            galaxy_type = str(galaxy.get("type") or "").casefold()
            entity_type = ("threat-actor" if "threat-actor" in galaxy_type
                           else "malware" if "malware" in galaxy_type
                           else "technique" if "attack" in galaxy_type
                           else "keyword")
            for cluster in galaxy.get("GalaxyCluster") or []:
                if isinstance(cluster, dict) and cluster.get("value"):
                    mapped = collector.entity(
                        entity_type, cluster["value"],
                        "MISP galaxy cluster (source label, not verified "
                        "attribution)")
                    if mapped and mapped not in values:
                        values.append(mapped)
        info = scrub.text(event.get("info"), 500) or "MISP event"
        summary_bits = [
            "MISP event imported as unverified; its distribution, "
            "published state and to_ids flags were recorded as provenance "
            "and not adopted."]
        if tags:
            summary_bits.append("Tags: " + ", ".join(tags))
        collector.finding(
            external_id=event.get("uuid") or _synthetic_id(
                "misp-event", [info, event.get("date")]),
            title=info, summary="\n".join(summary_bits),
            source=f"MISP import · {org}" if org else "MISP import",
            observed_at=_timestamp(event.get("timestamp")
                                   or event.get("date"), imported_at),
            event_at=_timestamp(event.get("date"), "")
            if event.get("date") else "",
            entity_values=values, kind="misp-import",
            provenance={
                "format": "misp", "object_type": "event",
                "object_id": scrub.text(event.get("uuid"), 100),
                "declared_org": org, "declared_tags": tags,
                "declared_distribution": scrub.text(
                    event.get("distribution"), 20),
                "declared_published": bool(event.get("published")),
                "declared_threat_level_id": scrub.text(
                    event.get("threat_level_id"), 20),
                "declared_analysis": scrub.text(event.get("analysis"), 20),
                "imported_at": imported_at})
    return {"objects": total_attributes, "events": len(events)}


def parse_cti_import(raw, filename: str = "") -> dict:
    """Parse a STIX 2.1 bundle or MISP event into a Hunter bundle.

    Returns ``{"format", "bundle", "stats", "warnings"}``. Raises
    :class:`CtiImportError` for anything that is not recognisable STIX/MISP
    JSON within the size/object caps. Nothing is fetched and no source
    assessment is adopted: all findings are unverified.
    """
    data = _load_json(raw)
    scrubber = _Scrubber()
    collector = _Collector(scrubber)
    imported_at = utc_now()
    is_stix = isinstance(data, dict) and (
        data.get("type") == "bundle"
        or (isinstance(data.get("objects"), list) and data.get("type")))
    is_misp = isinstance(data, dict) and any(
        key in data for key in ("Event", "response", "Attribute", "Object"))
    if is_stix:
        stats = _parse_stix(data, collector, imported_at)
        format_name, producer = "stix-2.1", "stix-2.1-import"
    elif is_misp or isinstance(data, list):
        # A bare list may be MISP events; _misp_events raises otherwise.
        try:
            stats = _parse_misp(data, collector, imported_at)
        except CtiImportError:
            if isinstance(data, list) and data and all(
                    isinstance(item, dict) and item.get("type")
                    for item in data):
                stats = _parse_stix(data, collector, imported_at)
                format_name, producer = "stix-2.1", "stix-2.1-import"
            else:
                raise
        else:
            format_name, producer = "misp", "misp-import"
    else:
        raise CtiImportError(
            "Unrecognised file: expected a STIX 2.1 bundle "
            "({\"type\": \"bundle\", \"objects\": [...]}) or a MISP event "
            "export ({\"Event\": {...}}).")
    if not collector.findings and not collector.entities:
        raise CtiImportError(
            "No importable findings or entities were found in the file.")
    bundle = make_bundle(producer, collector.findings,
                         entities=list(collector.entities.values()))
    stats.update({
        "findings": len(collector.findings),
        "entities": len(collector.entities),
        "skipped": dict(collector.skipped),
        "redactions": scrubber.redactions,
        "filename": scrubber.text(filename, 255),
    })
    return {"format": format_name, "bundle": bundle, "stats": stats,
            "warnings": collector.warnings}
