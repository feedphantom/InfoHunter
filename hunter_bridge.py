"""Compatibility shim: the interchange layer now lives in hunter-shared.

Existing imports keep working during the migration; new code should
import from ``hunter_shared.bridge`` / ``hunter_shared.ui`` directly.
The shim is removed once every tool imports the package directly.
"""
from hunter_shared.bridge import (  # noqa: F401
    connect,
    deliveries,
    find_prior_mentions,
    index_bundle,
    index_stats,
    list_cases,
    mark_delivery,
    normalize_entity,
    pending_deliveries,
    prune_search_items,
    queue_bundle,
    remove_search_items,
    search_index,
    suite_data_dir,
    upsert_cases,
)
from hunter_shared.ui import render_case_handoff, render_prior_mentions  # noqa: F401

__all__ = [
    "suite_data_dir", "connect", "upsert_cases", "list_cases", "queue_bundle",
    "pending_deliveries", "mark_delivery", "deliveries", "index_bundle",
    "search_index", "normalize_entity", "find_prior_mentions", "index_stats",
    "remove_search_items", "prune_search_items", "render_prior_mentions",
    "render_case_handoff",
]
