"""Local domain snapshots and diffs between successive InfoHunter analyses.

After a domain analysis, a bounded snapshot (subdomains, DNS records and
certificate-transparency certificates) is stored locally, one JSON history
file per domain. Later analyses compare against the previous snapshot so the
dashboard and CLI can show what changed instead of only the latest picture.

Everything here is local-first and offline: this module never makes network
requests. It only normalizes results that an analysis already produced.
Snapshots are evidence of what the selected sources reported at that moment,
not proof that a subdomain, record or certificate appeared or disappeared in
reality; a source that fails or is not selected makes its section
non-comparable instead of reporting mass removals.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "infohunter.domain-snapshot/v1"
SNAPSHOT_DIR_ENV = "INFOHUNTER_SNAPSHOT_DIR"
SNAPSHOTS_ENABLED_ENV = "INFOHUNTER_DOMAIN_SNAPSHOTS"

# Storage is deliberately bounded: a snapshot history is a memory aid, not an
# archive. Oldest snapshots/domains are pruned once these caps are reached.
MAX_SNAPSHOTS_PER_DOMAIN = 20
MAX_DOMAINS = 100
MAX_SUBDOMAINS = 2000
MAX_CERTIFICATES = 500
MAX_DNS_RECORDS_PER_TYPE = 200
MAX_FILE_BYTES = 2 * 1024 * 1024

_SUBDOMAIN_SOURCES = ("subdomains_crtsh", "subdomains_sublist3r")
_HOSTNAME_RE = re.compile(r"^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                          r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HISTORY_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")


class SnapshotStoreError(RuntimeError):
    """The local snapshot history exists but cannot be trusted or written."""


def snapshots_enabled() -> bool:
    return os.environ.get(SNAPSHOTS_ENABLED_ENV, "1").strip().casefold() not in {
        "0", "false", "no", "off",
    }


def default_snapshot_dir() -> Path:
    override = os.environ.get(SNAPSHOT_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[1] / "data" / "domain-snapshots"


def normalize_domain(domain) -> str:
    from osint.input_validation import validate_target

    return validate_target("Dominio", str(domain or ""))


def _parse_datetime(value):
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value) -> str:
    parsed = _parse_datetime(value) or datetime.now(timezone.utc)
    return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")


def _legacy(value):
    to_legacy = getattr(value, "to_legacy", None)
    return to_legacy() if callable(to_legacy) else value


def _normalize_hostname(value, domain):
    if not isinstance(value, str):
        return None
    host = value.strip().casefold().rstrip(".")
    if not host or len(host) > 253 or not _HOSTNAME_RE.fullmatch(host):
        return None
    bare = host[2:] if host.startswith("*.") else host
    if bare != domain and not bare.endswith("." + domain):
        return None
    return host


def _extract_subdomains(domain, results):
    found = set()
    sources = []
    for key in _SUBDOMAIN_SOURCES:
        value = _legacy(results.get(key)) if key in results else None
        if isinstance(value, (list, tuple, set)):
            sources.append(key)
            for item in value:
                host = _normalize_hostname(item, domain)
                if host:
                    found.add(host)
    harvester = _legacy(results.get("theharvester")) if "theharvester" in results else None
    if isinstance(harvester, dict) and not harvester.get("error"):
        values = harvester.get("subdomains")
        if isinstance(values, (list, tuple, set)):
            sources.append("theharvester")
            for item in values:
                host = _normalize_hostname(item, domain)
                if host:
                    found.add(host)
    return sorted(found)[:MAX_SUBDOMAINS], sources


def _normalize_dns_record(record_type, value):
    if value is None:
        return None
    text = " ".join(str(value).split())
    if not text or len(text) > 2048:
        return None
    if record_type in {"NS", "MX", "CNAME"}:
        text = text.casefold().rstrip(".")
    return text


def _extract_dns(results):
    records = {}
    sources = []
    dns = _legacy(results.get("dns")) if "dns" in results else None
    if isinstance(dns, dict) and not dns.get("error"):
        sources.append("dns")
        for record_type, values in dns.items():
            if not isinstance(values, (list, tuple, set)):
                continue
            normalized_type = str(record_type).strip().upper()[:16]
            if not normalized_type:
                continue
            bucket = records.setdefault(normalized_type, set())
            for value in values:
                record = _normalize_dns_record(normalized_type, value)
                if record:
                    bucket.add(record)
    doh = _legacy(results.get("google_doh")) if "google_doh" in results else None
    if isinstance(doh, dict) and not doh.get("error") and isinstance(doh.get("records"), list):
        sources.append("google_doh")
        bucket = records.setdefault("A", set())
        for row in doh["records"]:
            if isinstance(row, dict) and row.get("type") in (1, "A"):
                record = _normalize_dns_record("A", row.get("data"))
                if record:
                    bucket.add(record)
    return (
        {kind: sorted(values)[:MAX_DNS_RECORDS_PER_TYPE]
         for kind, values in sorted(records.items())},
        sources,
    )


def _certificate_key(cert):
    if cert.get("id"):
        return "crtsh:" + str(cert["id"])
    if cert.get("serial_number"):
        return "serial:" + str(cert["serial_number"]).casefold() + "|" + str(
            cert.get("issuer_name") or "").casefold()
    material = "|".join([
        ",".join(cert.get("names") or []),
        str(cert.get("common_name") or ""),
        str(cert.get("not_before") or ""),
        str(cert.get("not_after") or ""),
    ])
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def _normalize_certificate(domain, entry):
    if not isinstance(entry, dict):
        return None
    names = set()
    raw_names = entry.get("names")
    if isinstance(raw_names, (list, tuple, set)):
        candidates = list(raw_names)
    elif isinstance(entry.get("name_value"), str):
        candidates = entry["name_value"].splitlines()
    else:
        candidates = []
    if entry.get("common_name"):
        candidates.append(entry["common_name"])
    for candidate in candidates:
        host = _normalize_hostname(candidate, domain)
        if host:
            names.add(host)
    cert = {
        "id": str(entry["id"]) if entry.get("id") not in (None, "") else "",
        "serial_number": str(entry.get("serial_number") or "")[:128],
        "issuer_name": str(entry.get("issuer_name") or "")[:300],
        "common_name": str(entry.get("common_name") or "")[:253],
        "names": sorted(names),
        "not_before": _iso(entry["not_before"]) if _parse_datetime(entry.get("not_before")) else "",
        "not_after": _iso(entry["not_after"]) if _parse_datetime(entry.get("not_after")) else "",
    }
    if not cert["names"] and not cert["id"] and not cert["serial_number"]:
        return None
    cert["key"] = _certificate_key(cert)
    return cert


def _extract_certificates(domain, results):
    if "certificates_crtsh" not in results:
        return [], []
    value = _legacy(results.get("certificates_crtsh"))
    if isinstance(value, dict) and not value.get("error"):
        value = value.get("certificates")
    if not isinstance(value, (list, tuple)):
        return [], []
    by_key = {}
    for entry in value:
        cert = _normalize_certificate(domain, entry)
        if cert:
            by_key.setdefault(cert["key"], cert)
    certificates = sorted(
        by_key.values(),
        key=lambda cert: (cert["not_after"], cert["key"]),
        reverse=True,
    )[:MAX_CERTIFICATES]
    return certificates, ["certificates_crtsh"]


def build_snapshot(domain, results, observed_at=None) -> dict:
    """Normalize one analysis result into a storable snapshot (no I/O)."""
    normalized = normalize_domain(domain)
    results = results if isinstance(results, dict) else {}
    subdomains, subdomain_sources = _extract_subdomains(normalized, results)
    dns, dns_sources = _extract_dns(results)
    certificates, certificate_sources = _extract_certificates(normalized, results)
    return {
        "schema": SCHEMA,
        "domain": normalized,
        "observed_at": _iso(observed_at),
        "subdomains": subdomains,
        "dns": dns,
        "certificates": certificates,
        "sections": {
            "subdomains": {"available": bool(subdomain_sources), "sources": subdomain_sources},
            "dns": {"available": bool(dns_sources), "sources": dns_sources},
            "certificates": {"available": bool(certificate_sources),
                             "sources": certificate_sources},
        },
    }


def _section(snapshot, name):
    sections = snapshot.get("sections") if isinstance(snapshot, dict) else None
    section = sections.get(name) if isinstance(sections, dict) else None
    if not isinstance(section, dict):
        return {"available": False, "sources": []}
    sources = section.get("sources")
    return {
        "available": section.get("available") is True,
        "sources": [str(source) for source in sources] if isinstance(sources, list) else [],
    }


def diff_snapshots(previous, current) -> dict:
    """Compare two snapshots; unavailable sections are never mass removals."""
    comparable = {}
    source_sets_differ = {}
    not_comparable = []
    for name in ("subdomains", "dns", "certificates"):
        before, after = _section(previous, name), _section(current, name)
        comparable[name] = before["available"] and after["available"]
        source_sets_differ[name] = set(before["sources"]) != set(after["sources"])
        if not comparable[name]:
            not_comparable.append(name)

    subdomains = {"added": [], "removed": []}
    if comparable["subdomains"]:
        before = set(previous.get("subdomains") or [])
        after = set(current.get("subdomains") or [])
        subdomains = {"added": sorted(after - before), "removed": sorted(before - after)}

    dns_changes = {}
    if comparable["dns"]:
        before_dns = previous.get("dns") if isinstance(previous.get("dns"), dict) else {}
        after_dns = current.get("dns") if isinstance(current.get("dns"), dict) else {}
        for record_type in sorted(set(before_dns) | set(after_dns)):
            before = set(before_dns.get(record_type) or [])
            after = set(after_dns.get(record_type) or [])
            if before != after:
                dns_changes[record_type] = {
                    "added": sorted(after - before),
                    "removed": sorted(before - after),
                }

    certificates = {"new": [], "expired": [], "removed": []}
    if comparable["certificates"]:
        before = {cert.get("key"): cert for cert in previous.get("certificates") or []
                  if isinstance(cert, dict) and cert.get("key")}
        after = {cert.get("key"): cert for cert in current.get("certificates") or []
                 if isinstance(cert, dict) and cert.get("key")}
        certificates["new"] = [after[key] for key in sorted(set(after) - set(before))]
        certificates["removed"] = [before[key] for key in sorted(set(before) - set(after))]
        previous_at = _parse_datetime(previous.get("observed_at"))
        current_at = _parse_datetime(current.get("observed_at"))
        if previous_at and current_at:
            for cert in before.values():
                not_after = _parse_datetime(cert.get("not_after"))
                if not_after and previous_at < not_after <= current_at:
                    certificates["expired"].append(cert)
            certificates["expired"].sort(key=lambda cert: cert.get("not_after") or "")

    has_changes = bool(
        subdomains["added"] or subdomains["removed"] or dns_changes
        or certificates["new"] or certificates["expired"] or certificates["removed"]
    )
    return {
        "domain": current.get("domain") or previous.get("domain") or "",
        "previous_at": previous.get("observed_at") or "",
        "current_at": current.get("observed_at") or "",
        "comparable": comparable,
        "source_sets_differ": source_sets_differ,
        "not_comparable": not_comparable,
        "subdomains": subdomains,
        "dns": dns_changes,
        "certificates": certificates,
        "has_changes": has_changes,
    }


def snapshot_path(domain, base_dir=None) -> Path:
    normalized = normalize_domain(domain)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    # The filename is a hash so a directory listing does not reveal targets.
    return Path(base_dir) / f"{digest}.json" if base_dir else default_snapshot_dir() / f"{digest}.json"


def load_snapshots(domain, base_dir=None) -> list:
    """Return stored snapshots oldest-first; corrupt history raises."""
    normalized = normalize_domain(domain)
    path = snapshot_path(normalized, base_dir)
    if not path.is_file():
        return []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise SnapshotStoreError("Domain snapshot history exceeds the size limit.")
        payload = json.loads(path.read_text(encoding="utf-8"))
    except SnapshotStoreError:
        raise
    except (OSError, ValueError) as error:
        raise SnapshotStoreError(
            f"Domain snapshot history is unreadable ({type(error).__name__})."
        ) from error
    if (not isinstance(payload, dict) or payload.get("schema") != SCHEMA
            or payload.get("domain") != normalized
            or not isinstance(payload.get("snapshots"), list)):
        raise SnapshotStoreError("Domain snapshot history has an unexpected format.")
    snapshots = [item for item in payload["snapshots"]
                 if isinstance(item, dict) and item.get("domain") == normalized]
    return snapshots[-MAX_SNAPSHOTS_PER_DOMAIN:]


def _prune_domain_files(directory: Path, keep: Path) -> None:
    histories = [path for path in directory.iterdir()
                 if path.is_file() and _HISTORY_FILE_RE.fullmatch(path.name)]
    excess = len(histories) - MAX_DOMAINS + (0 if keep in histories else 1)
    if excess <= 0:
        return
    oldest = sorted((path for path in histories if path != keep),
                    key=lambda path: path.stat().st_mtime)
    for path in oldest[:excess]:
        try:
            path.unlink()
        except OSError:
            pass


def _save_snapshots(domain, snapshots, base_dir=None) -> Path:
    path = snapshot_path(domain, base_dir)
    directory = path.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        _prune_domain_files(directory, path)
        payload = {"schema": SCHEMA, "domain": domain, "snapshots": snapshots}
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise SnapshotStoreError("Domain snapshot history exceeds the size limit.")
        handle, temporary = tempfile.mkstemp(
            prefix=".domain-snapshot-", suffix=".tmp", dir=str(directory))
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(text)
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
    except SnapshotStoreError:
        raise
    except OSError as error:
        raise SnapshotStoreError(
            f"Domain snapshot history could not be saved ({type(error).__name__})."
        ) from error
    return path


def record_snapshot(domain, results, base_dir=None, observed_at=None) -> dict:
    """Store a snapshot for this analysis and diff it against the previous one.

    Returns a JSON-friendly summary. Nothing is stored when snapshots are
    disabled or when no comparable section (subdomains, DNS or certificates)
    was produced, so a failed or unrelated analysis cannot pollute the diff.
    """
    normalized = normalize_domain(domain)
    snapshot = build_snapshot(normalized, results, observed_at=observed_at)
    summary = {
        "saved": False,
        "reason": None,
        "domain": normalized,
        "observed_at": snapshot["observed_at"],
        "previous_at": None,
        "diff": None,
        "counts": {
            "subdomains": len(snapshot["subdomains"]),
            "dns_record_types": len(snapshot["dns"]),
            "certificates": len(snapshot["certificates"]),
        },
    }
    if not snapshots_enabled():
        summary["reason"] = "disabled"
        return summary
    if not any(section["available"] for section in snapshot["sections"].values()):
        summary["reason"] = "no_comparable_data"
        return summary
    history = load_snapshots(normalized, base_dir)
    previous = history[-1] if history else None
    history = (history + [snapshot])[-MAX_SNAPSHOTS_PER_DOMAIN:]
    _save_snapshots(normalized, history, base_dir)
    summary["saved"] = True
    if previous:
        summary["previous_at"] = previous.get("observed_at")
        summary["diff"] = diff_snapshots(previous, snapshot)
    return summary
