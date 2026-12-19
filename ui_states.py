"""Compatibility shim: ui_states now lives in hunter-shared v0.2.0.

Existing imports keep working; new code should import from
``hunter_shared.ui_states`` directly.
"""
from hunter_shared.ui_states import *  # noqa: F401,F403
from hunter_shared.ui_states import (  # noqa: F401
    DEFAULT_DENSITY,
    DENSITIES,
    EXPORT_SHORTCUT,
    MESSAGES,
    PALETTES,
    PRIMARY_SHORTCUT,
    SHORTCUTS,
    accessibility_css,
    active_theme_type,
    contrast_ratio,
    empty_state,
    error_state,
    loading,
    missing_key,
    normalize_density,
    normalize_lang,
    not_started_state,
    partial_state,
    render_state,
    render_ui_preferences,
    source_empty,
    source_progress,
    source_unavailable,
    state_message,
    table_row_height,
)
