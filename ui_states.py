"""Shared UI states, accessibility and appearance helpers for the Hunter suite.

Still vendored locally, identically, into every Hunter repository: it
has not moved into the ``hunter-shared`` package (unlike
``hunter_common.py`` / ``hunter_bridge.py``, which are now thin shims
re-exporting ``hunter_shared.*``), so keep the copies in sync. It is
vendored so each tool can be installed on its
own. Importing this module neither
creates data nor starts network requests, and Streamlit is only imported
inside the rendering helpers, so the message catalogue, palettes and
contrast maths stay testable without a Streamlit runtime.

What Streamlit 1.68 does and does not allow (validated 2026-12-18):

* Light/dark: there is no Python API to switch the theme at runtime. The
  supported route is ``[theme.light]`` / ``[theme.dark]`` in
  ``.streamlit/config.toml`` plus the viewer's own choice in the app menu
  (top right, Settings), which Streamlit persists in the browser.
  ``st.context.theme.type`` reports the active type, so custom CSS here
  can follow it instead of guessing.
* Density: no native density setting. ``render_ui_preferences`` offers a
  comfortable/compact selector persisted in the ``ui_density`` query
  parameter (bookmarkable, survives reloads) and applies CSS spacing;
  ``table_row_height`` feeds ``st.dataframe(row_height=...)``.
* Shortcuts: ``st.button``/``st.download_button``/``st.form_submit_button``
  accept ``shortcut=``. Suite convention: ``Mod+Enter`` for the primary
  action of a view (search/analyse/poll) and ``Mod+Shift+E`` for the main
  export. ``R`` (rerun) and ``C`` (clear cache) are Streamlit's own and
  reserved. Only one ``Mod+Enter`` button should be rendered per view.
"""
from __future__ import annotations

import html
from contextlib import contextmanager

PRIMARY_SHORTCUT = "Mod+Enter"
EXPORT_SHORTCUT = "Mod+Shift+E"
DENSITIES = ("comfortable", "compact")
DEFAULT_DENSITY = "comfortable"

# One language for the edges of every tool: empty, filtered-empty,
# not-started, source down, source answered with nothing, missing key,
# loading per source, partial results and actionable errors. Every state
# says what happened and, where it matters, what it does *not* prove and
# what to do next. Placeholders: {source}, {name}, {detail}.
MESSAGES = {
    "empty": {
        "es": "Sin resultados todavía.",
        "en": "No results yet.",
    },
    "empty_filtered": {
        "es": "Ningún resultado cumple los filtros actuales. Prueba a ampliarlos o a limpiarlos.",
        "en": "No results match the current filters. Try widening or clearing them.",
    },
    "not_started": {
        "es": "Aún no hay nada que mostrar: ejecuta primero la acción principal de esta vista.",
        "en": "Nothing to show yet: run this view's main action first.",
    },
    "source_unavailable": {
        "es": "{source}: fuente no disponible. El resto de fuentes no se ha visto afectado; reinténtalo más tarde.",
        "en": "{source}: source unavailable. Other sources are unaffected; try again later.",
    },
    "source_empty": {
        "es": "{source}: respuesta válida sin registros. No acredita ausencia de amenazas.",
        "en": "{source}: valid response with no records. This does not establish an absence of threats.",
    },
    "missing_key": {
        "es": "{name} no está configurada, así que esta fuente no se ha consultado. Configúrala en el entorno local si quieres activarla.",
        "en": "{name} is not configured, so this source was not queried. Set it in your local environment to enable it.",
    },
    "loading": {
        "es": "Consultando {source}…",
        "en": "Querying {source}…",
    },
    "loading_generic": {
        "es": "Trabajando en local…",
        "en": "Working locally…",
    },
    "partial": {
        "es": "Resultado parcial: {detail} Reduce el alcance y vuelve a intentarlo para completarlo.",
        "en": "Partial result: {detail} Narrow the scope and run it again to complete it.",
    },
    "error": {
        "es": "Algo ha fallado: {detail}",
        "en": "Something failed: {detail}",
    },
    "error_action": {
        "es": "Revisa los datos de entrada y reinténtalo; si se repite, conserva el detalle anterior para diagnosticarlo.",
        "en": "Check the input and try again; if it repeats, keep the detail above for diagnosis.",
    },
}

# Contrast-checked palettes (WCAG 2.1 AA: >= 4.5:1 for text pairs,
# >= 3:1 for the focus indicator). Enforced by tests/test_ui_states.py.
# The suite accent #ff4b62 only reaches 3.26:1 under white button text,
# so the primary colour in config.toml is #d92b47 (4.79:1) and links use
# their own colour per theme instead of the accent.
PALETTES = {
    "dark": {
        "background": "#0e1117", "surface": "#25262f",
        "text": "#f5f7fb", "muted": "#c3cad6",
        "accent": "#ff7584", "focus": "#ffd166", "border": "#4b5568",
        "info_bg": "#16283f", "info_text": "#dbeafe",
        "warning_bg": "#3a2a10", "warning_text": "#fde68a",
        "error_bg": "#3d1620", "error_text": "#fecdd3",
        "success_bg": "#123524", "success_text": "#bbf7d0",
    },
    "light": {
        "background": "#ffffff", "surface": "#eef1f6",
        "text": "#172033", "muted": "#3f4c63",
        "accent": "#b3122f", "focus": "#7c2d12", "border": "#8a94a6",
        "info_bg": "#dbeafe", "info_text": "#1e3a5f",
        "warning_bg": "#fef3c7", "warning_text": "#713f12",
        "error_bg": "#ffe4e6", "error_text": "#881337",
        "success_bg": "#dcfce7", "success_text": "#14532d",
    },
}

# (keys, Spanish, English). Documented in the sidebar and in
# docs/ui-accessibility.md; keep both in sync with this tuple.
SHORTCUTS = (
    ("Tab / Shift+Tab", "Moverse entre controles", "Move between controls"),
    ("Enter / Espacio", "Activar el control enfocado", "Activate the focused control"),
    ("Esc", "Cerrar diálogos y desplegables", "Close dialogs and dropdowns"),
    ("← → ↑ ↓", "Moverse dentro de radios, selectores y tablas",
     "Move inside radio groups, selectors and tables"),
    ("Ctrl/Cmd+Enter", "Acción principal de la vista (buscar, analizar, consultar)",
     "Primary action of the view (search, analyse, poll)"),
    ("Ctrl/Cmd+Shift+E", "Exportación principal de la vista",
     "Main export of the view"),
    ("R", "Volver a ejecutar la app (Streamlit, sin foco en un campo)",
     "Rerun the app (Streamlit, when not focused on a field)"),
    ("C", "Limpiar la caché (Streamlit, sin foco en un campo)",
     "Clear the cache (Streamlit, when not focused on a field)"),
)


def normalize_lang(lang: object) -> str:
    return "en" if lang == "en" else "es"


def _session_lang() -> str:
    try:
        import streamlit as st
        return normalize_lang(st.session_state.get("ui_language", "es"))
    except Exception:
        return "es"


def state_message(key: str, lang: object = None, **fields: object) -> str:
    """Catalogue message in ES/EN; unknown keys raise, missing fields stay visible."""
    entry = MESSAGES[key]
    template = entry[normalize_lang(lang) if lang is not None else _session_lang()]
    safe = {name: str(value) for name, value in fields.items()}
    try:
        return template.format(**safe)
    except (KeyError, IndexError):
        return template


def _luminance(hex_color: str) -> float:
    raw = hex_color.lstrip("#")
    channels = [int(raw[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
              for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(foreground: str, background: str) -> float:
    """WCAG 2.1 contrast ratio between two #rrggbb colours."""
    high, low = sorted((_luminance(foreground), _luminance(background)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def normalize_density(value: object) -> str:
    return value if value in DENSITIES else DEFAULT_DENSITY


def table_row_height(density: object = None) -> int:
    """Row height for st.dataframe; compact fits more rows per screen."""
    if density is None:
        try:
            import streamlit as st
            density = st.session_state.get("ui_density", DEFAULT_DENSITY)
        except Exception:
            density = DEFAULT_DENSITY
    return 28 if normalize_density(density) == "compact" else 35


def active_theme_type() -> str:
    """'dark'/'light' as reported by the browser, defaulting to the suite base."""
    try:
        import streamlit as st
        reported = st.context.theme.type
    except Exception:
        reported = None
    return reported if reported in PALETTES else "dark"


def accessibility_css(theme_type: str = "dark", density: object = DEFAULT_DENSITY) -> str:
    palette = PALETTES.get(theme_type, PALETTES["dark"])
    compact = normalize_density(density) == "compact"
    spacing = """
      .block-container {padding-top:1rem;padding-bottom:1.5rem;}
      [data-testid="stMetric"] {padding:.45rem .7rem!important;}
      [data-testid="stVerticalBlock"] {gap:.45rem;}
      .stButton button, .stDownloadButton button {min-height:2.1rem;padding:.15rem .7rem;}
    """ if compact else ""
    return f"""<style>
      :focus-visible {{outline:3px solid {palette['focus']}!important;
        outline-offset:2px;border-radius:.25rem;}}
      .hunter-state {{border:1px solid {palette['border']};border-left-width:.35rem;
        border-radius:.6rem;padding:.7rem .95rem;margin:.35rem 0;line-height:1.45;}}
      .hunter-state-info {{background:{palette['info_bg']};color:{palette['info_text']};}}
      .hunter-state-warning {{background:{palette['warning_bg']};color:{palette['warning_text']};}}
      .hunter-state-error {{background:{palette['error_bg']};color:{palette['error_text']};}}
      .hunter-state-success {{background:{palette['success_bg']};color:{palette['success_text']};}}
      .hunter-state .hunter-state-detail {{display:block;margin-top:.3rem;opacity:.92;}}
      @media (prefers-reduced-motion: reduce) {{
        *, *::before, *::after {{animation-duration:.01ms!important;
          transition-duration:.01ms!important;scroll-behavior:auto!important;}}
      }}
      {spacing}
    </style>"""


_STATE_ICONS = {"info": "ℹ️", "warning": "⚠️", "error": "⛔", "success": "✅"}


def render_state(kind: str, message: str, detail: str | None = None) -> None:
    """State box announced to assistive tech; never colour alone (icon + text)."""
    import streamlit as st
    kind = kind if kind in _STATE_ICONS else "info"
    role = "alert" if kind == "error" else "status"
    live = "assertive" if kind == "error" else "polite"
    detail_html = (f'<span class="hunter-state-detail">{html.escape(detail)}</span>'
                   if detail else "")
    st.markdown(
        f'<div class="hunter-state hunter-state-{kind}" role="{role}" '
        f'aria-live="{live}">{_STATE_ICONS[kind]} {html.escape(message)}{detail_html}</div>',
        unsafe_allow_html=True)


def empty_state(message: str | None = None, *, filtered: bool = False,
                lang: object = None) -> None:
    render_state("info", message or state_message(
        "empty_filtered" if filtered else "empty", lang))


def not_started_state(message: str | None = None, *, lang: object = None) -> None:
    render_state("info", message or state_message("not_started", lang))


def source_unavailable(source: str, detail: str | None = None,
                       *, lang: object = None) -> None:
    render_state("warning", state_message("source_unavailable", lang, source=source),
                 detail)


def source_empty(source: str, *, lang: object = None) -> None:
    render_state("info", state_message("source_empty", lang, source=source))


def missing_key(name: str, *, lang: object = None) -> None:
    render_state("warning", state_message("missing_key", lang, name=name))


def partial_state(detail: str, *, lang: object = None) -> None:
    render_state("warning", state_message("partial", lang, detail=detail))


def error_state(detail: object, *, action: bool = True, lang: object = None) -> None:
    """Actionable error: what failed, then what to do next."""
    render_state("error", state_message("error", lang, detail=str(detail)[:1000]),
                 state_message("error_action", lang) if action else None)


@contextmanager
def loading(source: str | None = None, *, lang: object = None):
    """Spinner that names the source being queried, same wording everywhere."""
    import streamlit as st
    text = (state_message("loading", lang, source=source) if source
            else state_message("loading_generic", lang))
    with st.spinner(text):
        yield


def source_progress(done: int, total: int, source: str | None = None,
                    *, lang: object = None) -> None:
    """Determinate progress while polling several sources, with a text label."""
    import streamlit as st
    fraction = min(1.0, max(0.0, done / total)) if total > 0 else 0.0
    label = state_message("loading", lang, source=source) if source else \
        state_message("loading_generic", lang)
    st.progress(fraction, text=f"{label} ({done}/{total})")


def render_ui_preferences() -> str:
    """Sidebar appearance controls; call once, after the language selector.

    Density is ours (CSS + table row height, persisted in the URL). The
    light/dark switch itself belongs to Streamlit's app menu because no
    Python API can change it; the caption says exactly where it is.
    Returns the active density.
    """
    import streamlit as st
    lang = _session_lang()
    if "ui_density" not in st.session_state:
        st.session_state["ui_density"] = normalize_density(
            st.query_params.get("ui_density"))
    with st.sidebar.expander(
            "🎨 Apariencia y accesibilidad" if lang == "es"
            else "🎨 Appearance and accessibility"):
        density = st.selectbox(
            "Densidad" if lang == "es" else "Density",
            list(DENSITIES), key="ui_density",
            format_func=lambda value: {
                "comfortable": "Cómoda" if lang == "es" else "Comfortable",
                "compact": "Compacta" if lang == "es" else "Compact",
            }[value],
            help=("La compacta reduce espaciados y altura de filas; se guarda "
                  "en la URL (?ui_density=compact)." if lang == "es" else
                  "Compact reduces spacing and row height; it is kept in the "
                  "URL (?ui_density=compact)."))
        st.caption(
            "Tema claro/oscuro: menú ⋮ (arriba a la derecha) → Settings → "
            "Choose app theme. Streamlit lo recuerda en este navegador; "
            "no hay API para cambiarlo desde la app." if lang == "es" else
            "Light/dark theme: ⋮ menu (top right) → Settings → Choose app "
            "theme. Streamlit remembers it in this browser; there is no "
            "API to change it from the app.")
        with st.expander("⌨️ Atajos de teclado" if lang == "es"
                         else "⌨️ Keyboard shortcuts"):
            for keys, spanish, english in SHORTCUTS:
                st.markdown(f"- `{keys}` — {spanish if lang == 'es' else english}")
    density = normalize_density(density)
    # Only the non-default density goes in the URL, so ordinary links and
    # suite deep-links keep their exact query parameters.
    if density == DEFAULT_DENSITY:
        if "ui_density" in st.query_params:
            del st.query_params["ui_density"]
    elif st.query_params.get("ui_density") != density:
        st.query_params["ui_density"] = density
    st.markdown(accessibility_css(active_theme_type(), density),
                unsafe_allow_html=True)
    return density
