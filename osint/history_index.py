"""Project the local query history into the shared Hunter search index.

Until now the suite refresh only indexed PDF report *names* for
InfoHunter; the real findings of past domain/email/username/IP
analyses entered the global search only when the dashboard happened
to index the current bundle. This module enumerates the deletable
local query history (``data/query-history/``, see
``osint.query_history``) and turns each entry into one searchable
finding under the stable ``info-history:`` id namespace, so:

- HunterSuite's refresh can re-index the same namespace by reading
  the same local files (it never imports this app), and
- pruning can drop ``info-history:`` rows whose history entry was
  deleted, without touching rows indexed through other routes
  (``report:`` PDFs, ``osint:`` dashboard bundles, case deliveries).

Everything is local and offline: no network, no new storage. Facts
were already bounded and secret-filtered when the history entry was
recorded; secret-shaped fact paths are filtered again here in case a
history file was edited by hand. Enumeration reports whether it is
*complete*: a missing history directory, an unreadable/corrupt file
or the findings cap all mean "do not prune against this keep-set"
(the tanda-2 pattern), never a blind wipe.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from osint.query_history import (
    MAX_FILE_BYTES,
    SCHEMA,
    default_history_dir,
    history_enabled,
)

NAMESPACE = "info-history:"
# 200 indicators x 50 entries is the history storage bound; the cap
# below only guards against a hand-grown directory. Hitting it marks
# the enumeration incomplete so pruning is skipped, not partial.
MAX_HISTORY_FINDINGS = 5000
MAX_SUMMARY_CHARS = 20000
_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")
_SECRET_PATH = re.compile(r"(api[_-]?key|token|password|passwd|secret|"
                          r"authorization|cookie|credential)", re.I)
_ENTITY_TYPES = {"domain": "domain", "email": "email",
                 "username": "username", "ip": "ip"}


def _entry_finding(entry: dict) -> dict | None:
    entry_id = str(entry.get("id") or "").strip()
    target = str(entry.get("target") or "").strip()
    kind = str(entry.get("kind") or "").strip().casefold()
    if not entry_id or not target or kind not in _ENTITY_TYPES:
        return None
    sources = entry.get("sources") if isinstance(
        entry.get("sources"), dict) else {}
    facts: list[str] = []
    states: dict[str, str] = {}
    for source in sorted(sources, key=str):
        value = sources[source] if isinstance(sources[source], dict) else {}
        states[str(source)] = str(value.get("state") or "")
        for fact in value.get("facts") or []:
            text = str(fact)
            path = text.split("=", 1)[0]
            if _SECRET_PATH.search(path):
                continue
            facts.append(f"{source}: {text}")
    summary = "\n".join(facts)[:MAX_SUMMARY_CHARS]
    if not summary:
        summary = ("Consulta local sin hechos comparables registrados "
                   f"({kind}: {target}).")
    return {
        "id": NAMESPACE + entry_id,
        "title": f"{kind} · {target}",
        "summary": summary,
        "source": "InfoHunter local query history",
        "source_url": "",
        "observed_at": str(entry.get("observed_at") or ""),
        "event_at": "",
        "entity_values": [target],
        "severity": "info",
        "kind": "query-history",
        "evidence": {
            "history_entry_id": entry_id,
            "query_kind": kind,
            "selected_sources": [str(s) for s in
                                 entry.get("selected_sources") or []],
            "source_states": states,
            "fact_count": entry.get("fact_count", len(facts)),
            "facts_indexed": len(facts),
            "summary_truncated": len("\n".join(facts)) > MAX_SUMMARY_CHARS,
        },
    }


def enumerate_history_findings(base_dir=None):
    """(findings, entities, complete) or None when history is absent.

    ``complete`` is False when any history file was unreadable or
    malformed, or the findings cap was hit: callers may still index
    what was found, but must not prune against the partial keep-set.
    A missing directory returns None (source absent), which is
    different from an existing empty history (complete, zero rows).
    """
    directory = Path(base_dir) if base_dir else default_history_dir()
    if not directory.is_dir():
        return None
    findings: list[dict] = []
    entities: dict[tuple[str, str], dict] = {}
    complete = True
    for path in sorted(directory.iterdir()):
        if not (path.is_file() and not path.is_symlink()
                and _FILE_RE.fullmatch(path.name)):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError("history file too large")
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            complete = False
            continue
        if (not isinstance(payload, dict)
                or payload.get("schema") != SCHEMA
                or not isinstance(payload.get("entries"), list)):
            complete = False
            continue
        for entry in payload["entries"]:
            if not isinstance(entry, dict):
                complete = False
                continue
            finding = _entry_finding(entry)
            if finding is None:
                complete = False
                continue
            findings.append(finding)
            kind = finding["evidence"]["query_kind"]
            target = finding["entity_values"][0]
            entities.setdefault(
                (_ENTITY_TYPES[kind], target),
                {"type": _ENTITY_TYPES[kind], "value": target,
                 "label": target})
            if len(findings) >= MAX_HISTORY_FINDINGS:
                return findings, list(entities.values()), False
    return findings, list(entities.values()), complete


def sync_history_index(base_dir=None) -> dict:
    """Index the local history and prune its namespace when complete.

    Returns a report dict: ``status`` is ``ok``/``skipped``,
    ``indexed``/``removed`` counts, and ``complete`` mirrors the
    enumeration. When history recording is disabled
    (``INFOHUNTER_QUERY_HISTORY=0``) or the directory is absent the
    index is left untouched and the skip is reported, never guessed.
    Rows outside the ``info-history:`` namespace are never pruned.
    """
    if base_dir is None and not history_enabled():
        return {"status": "skipped", "indexed": 0, "removed": 0,
                "complete": False,
                "detail": "historial local desactivado "
                          "(INFOHUNTER_QUERY_HISTORY=0)"}
    loaded = enumerate_history_findings(base_dir)
    if loaded is None:
        return {"status": "skipped", "indexed": 0, "removed": 0,
                "complete": False,
                "detail": "no hay directorio de historial local"}
    findings, entities, complete = loaded
    from hunter_bridge import index_bundle, prune_search_items
    from hunter_common import make_bundle

    indexed = 0
    for start in range(0, len(findings), 100):
        batch = findings[start:start + 100]
        values = {value for row in batch for value in row["entity_values"]}
        related = [entity for entity in entities
                   if entity["value"] in values]
        indexed += index_bundle(make_bundle("InfoHunter", batch, related))
    removed = 0
    if complete:
        # Keep every non-namespace row of this producer plus the
        # history ids that still exist; only ghosts are dropped.
        from hunter_bridge import connect, suite_data_dir

        keep = {finding["id"] for finding in findings}
        exchange = suite_data_dir() / "exchange.sqlite3"
        if exchange.is_file():
            with connect() as db:
                existing = {row[0] for row in db.execute(
                    "SELECT id FROM search_items WHERE producer=?",
                    ("InfoHunter",))}
            keep |= {item for item in existing
                     if not item.startswith(NAMESPACE)}
            removed = prune_search_items("InfoHunter", keep_ids=keep)
    return {"status": "ok", "indexed": indexed, "removed": removed,
            "complete": complete,
            "detail": "" if complete else
            "enumeración incompleta; indexado sin podar"}
