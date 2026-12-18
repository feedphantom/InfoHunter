"""Local, deletable query history and comparison for every indicator kind.

Domain analyses already keep bounded snapshots (``domain_snapshots``);
this module extends the same idea to IP, username and email analyses --
and records domain analyses too -- as a recent-queries history the
analyst can inspect, compare over time and delete.

Each entry stores bounded, comparable "facts" per source: flattened
``path=value`` scalars from the result the analysis already produced.
Secret-shaped keys (api keys, tokens, passwords) are never stored, error
payloads are recorded as source state rather than facts, and a source
that only appears in one of two compared entries is reported as not
comparable instead of showing all its facts as added/removed.

Everything is local and offline: this module never makes network
requests. History files are named by the SHA-256 of kind+target so a
directory listing does not reveal targets, but the target itself is
stored inside the file (the history screen has to show it) -- that is
why entries, indicators and the whole history are deletable from the UI
and why ``INFOHUNTER_QUERY_HISTORY=0`` disables recording entirely.
A change between entries reflects what the selected sources reported;
it is not proof the indicator itself changed, and a matching username
or email record never proves identity.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "infohunter.query-history/v1"
HISTORY_DIR_ENV = "INFOHUNTER_QUERY_HISTORY_DIR"
HISTORY_ENABLED_ENV = "INFOHUNTER_QUERY_HISTORY"
KINDS = ("domain", "email", "username", "ip")
MAX_ENTRIES_PER_INDICATOR = 50
MAX_INDICATORS = 200
MAX_FACTS_PER_SOURCE = 500
MAX_FACT_CHARS = 300
MAX_FILE_BYTES = 2 * 1024 * 1024

_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")
_SECRET_KEY = re.compile(r"(api[_-]?key|token|password|passwd|secret|"
                         r"authorization|cookie|credential)", re.I)
# Result metadata keys that are not source output.
_METADATA_KEYS = {"email", "username", "domain", "ip", "target"}


class QueryHistoryError(RuntimeError):
    """The local query history exists but cannot be trusted or written."""


def history_enabled() -> bool:
    return os.environ.get(HISTORY_ENABLED_ENV, "1").strip().casefold() \
        not in {"0", "false", "no", "off"}


def default_history_dir() -> Path:
    override = os.environ.get(HISTORY_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[1] / "data" / "query-history"


def normalize_kind(kind) -> str:
    aliases = {"dominio": "domain", "domain": "domain", "email": "email",
               "correo": "email", "usuario": "username",
               "username": "username", "user": "username", "ip": "ip"}
    normalized = aliases.get(str(kind or "").strip().casefold())
    if not normalized:
        raise ValueError(f"Unknown query kind: {kind!r}")
    return normalized


def _iso(value=None) -> str:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = datetime.now(timezone.utc)
    else:
        parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")


def _legacy(value):
    to_legacy = getattr(value, "to_legacy", None)
    return to_legacy() if callable(to_legacy) else value


def _source_state(value) -> str:
    state = getattr(value, "state", None)
    if state is not None:
        return str(getattr(state, "value", state))
    legacy = _legacy(value)
    if isinstance(legacy, dict) and legacy.get("error"):
        return "error"
    if legacy in (None, "", [], {}):
        return "empty"
    return "success"


def extract_facts(value, limit: int = MAX_FACTS_PER_SOURCE) -> list[str]:
    """Flatten one source result into bounded comparable fact strings."""
    facts: set[str] = set()

    def walk(node, path: str, depth: int) -> None:
        if len(facts) >= limit or depth > 6:
            return
        if isinstance(node, dict):
            if node.get("error"):
                return  # errors are state, not comparable facts
            for key in sorted(node, key=str):
                if _SECRET_KEY.search(str(key)):
                    continue
                walk(node[key], f"{path}.{key}" if path else str(key),
                     depth + 1)
        elif isinstance(node, (list, tuple, set)):
            for item in node:
                walk(item, path, depth + 1)
        elif isinstance(node, bool) or node is None:
            facts.add(f"{path}={node}"[:MAX_FACT_CHARS])
        elif isinstance(node, (int, float)):
            facts.add(f"{path}={node}"[:MAX_FACT_CHARS])
        elif isinstance(node, str):
            text = " ".join(node.split())
            if text:
                facts.add(f"{path}={text}"[:MAX_FACT_CHARS])

    walk(_legacy(value), "", 0)
    return sorted(facts)[:limit]


def build_entry(kind, target, result, selected_sources=None,
                observed_at=None) -> dict:
    """Normalize one analysis result into a storable history entry."""
    kind = normalize_kind(kind)
    target = str(target or "").strip()
    if not target:
        raise ValueError("Query target is required")
    result = result if isinstance(result, dict) else {}
    sources = {}
    for source, value in result.items():
        if source in _METADATA_KEYS:
            continue
        sources[str(source)] = {
            "state": _source_state(value),
            "facts": extract_facts(value),
        }
    return {
        "id": uuid.uuid4().hex,
        "kind": kind,
        "target": target,
        "observed_at": _iso(observed_at),
        "selected_sources": [str(s) for s in (selected_sources or [])],
        "sources": sources,
        "fact_count": sum(len(s["facts"]) for s in sources.values()),
    }


def _history_path(kind: str, target: str, base_dir=None) -> Path:
    digest = hashlib.sha256(
        f"{kind}\0{target.casefold()}".encode("utf-8")).hexdigest()
    directory = Path(base_dir) if base_dir else default_history_dir()
    return directory / f"{digest}.json"


def _load_file(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise QueryHistoryError("Query history file exceeds size limit.")
        payload = json.loads(path.read_text(encoding="utf-8"))
    except QueryHistoryError:
        raise
    except (OSError, ValueError) as error:
        raise QueryHistoryError(
            f"Query history is unreadable ({type(error).__name__}).") \
            from error
    if (not isinstance(payload, dict) or payload.get("schema") != SCHEMA
            or not isinstance(payload.get("entries"), list)):
        raise QueryHistoryError("Query history has an unexpected format.")
    return payload


def _save_file(path: Path, payload: dict) -> None:
    directory = path.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise QueryHistoryError("Query history file exceeds size limit.")
        handle, temporary = tempfile.mkstemp(
            prefix=".query-history-", suffix=".tmp", dir=str(directory))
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
    except QueryHistoryError:
        raise
    except OSError as error:
        raise QueryHistoryError(
            f"Query history could not be saved ({type(error).__name__}).") \
            from error


def _prune_indicators(directory: Path, keep: Path) -> None:
    if not directory.is_dir():
        return
    files = [path for path in directory.iterdir()
             if path.is_file() and _FILE_RE.fullmatch(path.name)]
    excess = len(files) - MAX_INDICATORS + (0 if keep in files else 1)
    if excess <= 0:
        return
    oldest = sorted((path for path in files if path != keep),
                    key=lambda path: path.stat().st_mtime)
    for path in oldest[:excess]:
        try:
            path.unlink()
        except OSError:
            pass


def record_query(kind, target, result, selected_sources=None,
                 base_dir=None, observed_at=None) -> dict:
    """Store one analysis in the local history; returns a summary.

    Nothing is stored when history is disabled. The previous entry for
    the same indicator (if any) is compared and returned as ``diff``.
    """
    entry = build_entry(kind, target, result, selected_sources, observed_at)
    summary = {"saved": False, "reason": None, "entry": entry,
               "previous_at": None, "diff": None}
    if not history_enabled():
        summary["reason"] = "disabled"
        return summary
    path = _history_path(entry["kind"], entry["target"], base_dir)
    payload = _load_file(path) or {
        "schema": SCHEMA, "kind": entry["kind"],
        "target": entry["target"], "entries": []}
    previous = payload["entries"][-1] if payload["entries"] else None
    payload["entries"] = (payload["entries"] + [entry])[
        -MAX_ENTRIES_PER_INDICATOR:]
    _prune_indicators(path.parent, path)
    _save_file(path, payload)
    summary["saved"] = True
    if previous:
        summary["previous_at"] = previous.get("observed_at")
        summary["diff"] = compare_entries(previous, entry)
    return summary


def list_entries(kind=None, target=None, base_dir=None,
                 limit: int = 200) -> list[dict]:
    """History entries newest-first, optionally filtered."""
    directory = Path(base_dir) if base_dir else default_history_dir()
    if kind and target:
        payload = _load_file(_history_path(normalize_kind(kind), target,
                                           base_dir))
        entries = list(payload["entries"]) if payload else []
    else:
        entries = []
        if directory.is_dir():
            for path in sorted(directory.iterdir()):
                if not (path.is_file() and _FILE_RE.fullmatch(path.name)):
                    continue
                try:
                    payload = _load_file(path)
                except QueryHistoryError:
                    continue  # one corrupt file must not hide the rest
                if payload:
                    entries.extend(payload["entries"])
    if kind:
        wanted = normalize_kind(kind)
        entries = [e for e in entries if e.get("kind") == wanted]
    if target:
        entries = [e for e in entries
                   if str(e.get("target", "")).casefold()
                   == str(target).casefold()]
    entries.sort(key=lambda e: e.get("observed_at", ""), reverse=True)
    return entries[:max(1, int(limit))]


def compare_entries(previous: dict, current: dict) -> dict:
    """Diff two entries for the same indicator, per source.

    Sources present in only one entry are not comparable (selection or
    failure differences must not read as mass additions/removals).
    """
    if (previous.get("kind") != current.get("kind")
            or str(previous.get("target", "")).casefold()
            != str(current.get("target", "")).casefold()):
        raise ValueError("Entries are for different indicators")
    before_sources = previous.get("sources") or {}
    after_sources = current.get("sources") or {}
    comparable = sorted(set(before_sources) & set(after_sources))
    not_comparable = sorted(set(before_sources) ^ set(after_sources))
    per_source = {}
    for source in comparable:
        before = set(before_sources[source].get("facts") or [])
        after = set(after_sources[source].get("facts") or [])
        if before != after:
            per_source[source] = {"added": sorted(after - before),
                                  "removed": sorted(before - after)}
    return {
        "kind": current.get("kind"), "target": current.get("target"),
        "previous_at": previous.get("observed_at", ""),
        "current_at": current.get("observed_at", ""),
        "comparable_sources": comparable,
        "not_comparable_sources": not_comparable,
        "source_sets_differ": bool(not_comparable) or (
            set(previous.get("selected_sources") or [])
            != set(current.get("selected_sources") or [])),
        "per_source": per_source,
        "has_changes": bool(per_source),
        "note": ("A change reflects what the selected sources reported; "
                 "verify the context before attributing it to a real "
                 "change. A matching record does not prove identity."),
    }


def delete_entry(entry_id: str, base_dir=None) -> bool:
    """Delete one history entry by id. Returns True when removed."""
    directory = Path(base_dir) if base_dir else default_history_dir()
    if not directory.is_dir():
        return False
    for path in sorted(directory.iterdir()):
        if not (path.is_file() and _FILE_RE.fullmatch(path.name)):
            continue
        payload = _load_file(path)
        if not payload:
            continue
        entries = [e for e in payload["entries"]
                   if e.get("id") != entry_id]
        if len(entries) == len(payload["entries"]):
            continue
        if entries:
            payload["entries"] = entries
            _save_file(path, payload)
        else:
            path.unlink()
        return True
    return False


def delete_indicator(kind, target, base_dir=None) -> bool:
    """Delete the whole history for one indicator."""
    path = _history_path(normalize_kind(kind), str(target), base_dir)
    try:
        path.unlink()
        return True
    except OSError:
        return False


def clear_history(base_dir=None) -> int:
    """Delete every history file; returns how many were removed."""
    directory = Path(base_dir) if base_dir else default_history_dir()
    removed = 0
    if directory.is_dir():
        for path in directory.iterdir():
            if path.is_file() and _FILE_RE.fullmatch(path.name):
                try:
                    path.unlink()
                    removed += 1
                except OSError:
                    pass
    return removed
