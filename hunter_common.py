"""Small, vendored UI and interchange contract used by the Hunter suite.

Each application ships its own copy so it can be installed independently.
Importing this module neither creates data nor starts network requests.
"""
from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import os
from urllib.parse import urlsplit

SCHEMA = "hunter.bundle/v1"
MAX_BUNDLE_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 10_000
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_web_url(value: object) -> str:
    """Return a regular HTTP(S) URL, or an empty string for invalid input."""
    if not isinstance(value, str):
        return ""
    url = value.strip()
    if not url or len(url) > 4096 or any(ord(char) < 33 for char in url):
        return ""
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return ""
        if parsed.username is not None or parsed.password is not None:
            return ""
        if any(char in parsed.netloc for char in '\\<>"\''):
            return ""
        parsed.port  # Validate the optional port without accessing the network.
    except ValueError:
        return ""
    return url


def _text(value: object, field: str, limit: int, required: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"Campo no válido: {field} (texto, máximo {limit} caracteres).")
    return value


def load_bundle(raw: bytes | str) -> dict:
    """Validate and normalize a bundle; no values are evaluated or fetched."""
    if not isinstance(raw, (bytes, str)):
        raise ValueError("El intercambio debe ser un documento JSON UTF-8.")
    if len(raw.encode("utf-8") if isinstance(raw, str) else raw) > MAX_BUNDLE_BYTES:
        raise ValueError("El intercambio supera el límite de 10 MB.")
    try:
        def invalid_constant(value: str):
            raise ValueError(f"Constante JSON no válida: {value}")
        data = json.loads(raw, parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("El intercambio no contiene JSON UTF-8 válido.") from error
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"Se esperaba el formato {SCHEMA}.")
    _text(data.get("producer"), "producer", 120, True)
    findings = data.get("findings")
    entities = data.get("entities", [])
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("findings debe ser una lista de hasta 10000 hallazgos.")
    if not isinstance(entities, list) or len(entities) > MAX_FINDINGS:
        raise ValueError("entities debe ser una lista de hasta 10000 entidades.")
    normalized_findings = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Cada hallazgo debe ser un objeto JSON.")
        item = dict(finding)
        _text(item.get("id"), "id", 500, True)
        _text(item.get("title"), "title", 2000, True)
        for field, limit in {"summary": 100_000, "source": 1000, "source_url": 4096,
                             "observed_at": 200, "event_at": 200, "kind": 200}.items():
            item[field] = _text(item.get(field, ""), field, limit)
        if item["source_url"] and not safe_web_url(item["source_url"]):
            raise ValueError("source_url debe ser una URL HTTP(S) sin credenciales.")
        item["severity"] = item.get("severity", "info")
        if not isinstance(item["severity"], str) or item["severity"] not in SEVERITIES:
            raise ValueError("Nivel de severidad no válido.")
        values = item.get("entity_values", [])
        if not isinstance(values, list) or len(values) > 1000:
            raise ValueError("entity_values debe ser una lista de texto.")
        item["entity_values"] = [_text(value, "entity_values", 4096) for value in values]
        if not isinstance(item.get("evidence", {}), dict):
            raise ValueError("evidence debe ser un objeto JSON.")
        item.setdefault("evidence", {})
        normalized_findings.append(item)
    normalized_entities = []
    for entity in entities:
        if not isinstance(entity, dict):
            raise ValueError("Cada entidad debe ser un objeto JSON.")
        item = dict(entity)
        _text(item.get("type"), "entity.type", 80, True)
        _text(item.get("value"), "entity.value", 4096, True)
        item["label"] = _text(item.get("label", ""), "entity.label", 2000)
        normalized_entities.append(item)
    data.update(findings=normalized_findings, entities=normalized_entities)
    data["exported_at"] = _text(data.get("exported_at", ""), "exported_at", 200)
    return data


def make_bundle(producer: str, findings: list[dict], entities: list[dict] | None = None) -> dict:
    """Create a portable bundle with the same validation used for imports."""
    bundle = {"schema": SCHEMA, "producer": producer, "exported_at": utc_now(),
              "findings": findings, "entities": entities or []}
    try:
        raw = json.dumps(bundle, ensure_ascii=False, allow_nan=False)
    except (ValueError, TypeError, RecursionError) as error:
        raise ValueError("Los hallazgos deben contener valores JSON válidos.") from error
    return load_bundle(raw)


def t(spanish: str, english: str | None = None) -> str:
    import streamlit as st
    return (english or spanish) if st.session_state.get("ui_language", "es") == "en" else spanish

# --- Suite branding (improvement 1/2): one visual system for all seven apps.
# Each repository ships only its own assets/<slug>-icon.svg; the accent and
# letter differ per tool, the shape (rounded square + crosshair) is shared.
BRAND = {
    "HunterSuite": {"slug": "huntersuite", "accent": "#ff4b62"},
    "APTHunter": {"slug": "apthunter", "accent": "#a78bfa"},
    "InfoHunter": {"slug": "infohunter", "accent": "#38bdf8"},
    "WatchHunter": {"slug": "watchhunter", "accent": "#fbbf24"},
    "DetectionHunter": {"slug": "detectionhunter", "accent": "#34d399"},
    "CaseHunter": {"slug": "casehunter", "accent": "#fb7185"},
    "ReverseHunter": {"slug": "reversehunter", "accent": "#f97316"},
}
SUITE_URL = "https://github.com/feedphantom/HunterSuite"


def brand_icon_path(name: str):
    """Path to this app's SVG icon, or None when the asset is missing."""
    from pathlib import Path
    brand = BRAND.get(name)
    if not brand:
        return None
    path = Path(__file__).resolve().parent / "assets" / f"{brand['slug']}-icon.svg"
    return path if path.is_file() else None


def app_version() -> str:
    """Version from the VERSION file next to this module ('' if unreadable)."""
    from pathlib import Path
    try:
        return (Path(__file__).resolve().parent / "VERSION").read_text(
            encoding="utf-8").strip()
    except OSError:
        return ""


def brand_css(name: str) -> str:
    accent = BRAND.get(name, {}).get("accent", "#ff4b62")
    return f"""<style>
      .block-container {{max-width:1450px;padding-top:4.25rem;padding-bottom:3rem;}}
      h1 {{letter-spacing:-.04em;}} h2 {{letter-spacing:-.02em;}}
      [data-testid="stMetric"] {{background:#25262f;border:1px solid #34363f;
        border-top:3px solid {accent};padding:1rem 1.15rem;border-radius:.85rem;}}
      [data-testid="stMetricLabel"],[data-testid="stMetricValue"] {{color:#f5f7fb!important;}}
      [data-testid="stMetricLabel"] {{font-size:.9rem;}}
      [data-testid="stSidebar"] [role="radiogroup"] {{gap:.15rem;}}
      [data-testid="stSidebar"] [data-testid="stRadio"] label {{border-radius:.5rem;padding:.3rem .5rem;}}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {{
        background:rgba(248,75,92,.14);outline:1px solid rgba(248,75,92,.5);}}
      .hunter-eyebrow {{color:{accent};font-size:.78rem;letter-spacing:.15em;font-weight:650;}}
      .hunter-footer {{color:#9aa3b2;font-size:.82rem;border-top:1px solid #34363f;
        padding-top:.8rem;margin-top:2rem;}}
      @media(max-width:640px) {{.block-container{{padding:1rem .8rem 2rem;}}}}
    </style>"""


def render_brand_header(name: str, subtitle: str) -> None:
    """Common header: eyebrow, title, subtitle, version + suite link."""
    import streamlit as st
    version = app_version()
    st.markdown('<div class="hunter-eyebrow">HUNTER SUITE / LOCAL WORKSPACE</div>',
                unsafe_allow_html=True)
    st.title(name)
    if subtitle:
        st.caption(subtitle)
    meta = f"v{version} · " if version else ""
    st.caption(meta + t("Parte de la suite Hunter (siete herramientas locales).",
                        "Part of the Hunter suite (seven local-first tools).")
               + f" [HunterSuite]({SUITE_URL})")


def render_brand_footer(name: str) -> None:
    """Common footer. Call once at the end of the page."""
    import streamlit as st
    version = app_version()
    label = f"{name} v{version}" if version else name
    st.markdown(
        '<div class="hunter-footer">' + label + " · Hunter Suite · "
        + t("local-first · sin atribución automática · los datos de la demo son sintéticos",
            "local-first · no automatic attribution · demo data is synthetic")
        + "</div>", unsafe_allow_html=True)


def setup_page(name: str, subtitle: str, icon: str = "🔎") -> None:
    import streamlit as st
    # Trust the operating system CA store, including managed Windows roots.
    # TLS certificate validation stays enabled for every provider.
    import truststore
    truststore.inject_into_ssl()
    icon_path = brand_icon_path(name)
    st.set_page_config(page_title=f"{name} · Hunter Suite",
                       page_icon=str(icon_path) if icon_path else icon,
                       layout="wide", initial_sidebar_state="expanded")
    st.markdown(brand_css(name), unsafe_allow_html=True)
    st.sidebar.selectbox("🌐 Idioma / Language", ["es", "en"], key="ui_language",
                         format_func=lambda value: "Español" if value == "es" else "English")
    if icon_path:
        st.sidebar.image(str(icon_path), width=56)
    st.sidebar.title(name)
    version = app_version()
    st.sidebar.caption("Hunter Suite" + (f" · v{version}" if version else "") + " · "
                       + t("Espacio local de inteligencia", "Local intelligence workspace"))
    st.sidebar.divider()
    with st.sidebar.expander(t("Aplicaciones de la suite", "Suite applications")):
        for app, port in [("HunterSuite", 8500), ("APTHunter", 8501), ("InfoHunter", 8504), ("WatchHunter", 8510),
                          ("DetectionHunter", 8511), ("CaseHunter", 8512), ("ReverseHunter", 8513)]:
            if app != name:
                url = safe_web_url(os.environ.get(f"{app.upper()}_URL", f"http://localhost:{port}"))
                if url:
                    st.link_button(app, url, use_container_width=True)
        st.caption(t("Abre cada aplicación antes de seguir su enlace.", "Start each application before following its link."))
    st.sidebar.caption(t("local-first · datos sintéticos en la demo",
                         "local-first · synthetic demo data"))
    render_brand_header(name, subtitle)
