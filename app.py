<<<<<<< HEAD
import os
from pathlib import Path
from urllib.parse import urlsplit

import osint.tls  # Load the system CA store before importing request clients.
import streamlit as st
from dotenv import find_dotenv, load_dotenv

from dashboard import (
    render_analysis_tab,
    render_configuration_tab,
    render_reports_tab,
    render_news_tab,
    render_public_exposure_tab,
    render_victim_map_tab,
    SOURCE_OPTIONS,
)
from i18n import translate as tr
from osint.ip_reputation import public_ip, render_ip_reputation_tab


load_dotenv(find_dotenv())


def _consume_ip_reputation_link() -> None:
    """Use a suite link once to prefill the local UI; never start a lookup."""
    if st.query_params.get("section") != "ip-reputation":
        return
    language = st.query_params.get("lang")
    if language in {"es", "en"}:
        st.session_state["ui_language"] = language
    st.session_state["selected_view"] = "🛡️ Reputación IP"
    st.session_state["active_view"] = "🛡️ Reputación IP"
    try:
        target = public_ip(st.query_params.get("ip", ""))
    except ValueError as error:
        st.session_state["ip_reputation_target"] = ""
        st.session_state["ip_reputation_link_error"] = str(error)
    else:
        st.session_state["ip_reputation_target"] = target
        st.session_state.pop("ip_reputation_link_error", None)
    # Keep unrelated query parameters and avoid clobbering subsequent edits.
    for parameter in ("section", "ip", "lang"):
        st.query_params.pop(parameter, None)


def _suite_url(variable: str, default: str) -> str | None:
    """Accept only HTTP(S) links without embedded credentials."""
    url = os.getenv(variable, default).strip()
    if not url or any(char.isspace() or ord(char) < 32 for char in url) or "\\" in url:
        return None
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port == 0
        ):
            return None
    except ValueError:
        return None
    return url


st.set_page_config(
    page_title="InfoHunter OSINT Dashboard",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container {max-width: 1500px; padding-top: 2rem; padding-bottom: 3rem;}
      [data-testid="stMetric"] {
        background: #f5f7fb;
        border: 1px solid #e6eaf2;
        padding: 1rem 1.1rem;
        border-radius: .8rem;
      }
      [data-testid="stMetricLabel"], [data-testid="stMetricValue"] {color: #172033 !important;}
      [data-testid="stMetricLabel"] {font-size: .9rem; color: #475569 !important;}
      h1 {letter-spacing: -.03em;}
      [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {gap: .08rem;}
      [data-testid="stSidebar"] [data-testid="stRadio"] label {border-radius: .55rem; padding: .18rem .45rem;}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:hover {background: rgba(99,102,241,.12);}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
        background: rgba(239,68,68,.14); border: 1px solid rgba(248,113,113,.58);}
      @media (max-width: 640px) {
        .block-container {padding: 1rem .8rem 2rem;}
        [data-testid="stMetric"] {padding: .7rem;}
      }
    </style>
    """,
    unsafe_allow_html=True,
)

_consume_ip_reputation_link()

st.sidebar.selectbox(
    "🌐 Idioma / Language",
    ["es", "en"],
    format_func=lambda value: "Español" if value == "es" else "English",
    key="ui_language",
)
st.sidebar.title("🕵️ InfoHunter")
st.sidebar.caption(tr("Análisis OSINT local para dominios, emails y nombres de usuario."))
st.sidebar.divider()
st.sidebar.markdown(f"#### {tr('Navegación')}")
view_labels = {
    "🔎 Análisis": "🔎 Análisis",
    "🛡️ Reputación IP": "🛡️ Reputación IP",
    "🔐 Configuración": "🔐 Configuración",
    "📄 Informes": "📄 Informes",
    "📰 Noticias": "📰 Noticias",
    "🌐 Exposición pública": "🌐 Exposición pública",
    "🗺️ Mapa de víctimas": "🗺️ Mapa de víctimas",
}
def _remember_section():
    st.session_state["selected_view"] = st.session_state["active_view"]


view_options = list(view_labels)
view_display = {value: tr(view_labels[value]) for value in view_options}
remembered_view = st.session_state.get("selected_view", st.session_state.get("active_view", view_options[0]))
active_view = st.sidebar.radio(
    tr("Sección"),
    view_options,
    index=view_options.index(remembered_view) if remembered_view in view_options else 0,
    format_func=view_display.get,
    label_visibility="collapsed",
    key="active_view",
    on_change=_remember_section,
)
st.session_state["selected_view"] = active_view
st.sidebar.caption(tr("Elige una sección para explorar"))
st.sidebar.divider()
with st.sidebar.expander(tr("Aplicaciones de la suite")):
    st.caption(tr("Las aplicaciones deben estar iniciadas por separado."))
    for app_name, variable, default_url in (
        ("HunterSuite", "HUNTERSUITE_URL", "http://127.0.0.1:8500"),
        ("APTHunter", "APTHUNTER_URL", "http://127.0.0.1:8501"),
        ("WatchHunter", "WATCHHUNTER_URL", "http://127.0.0.1:8510"),
        ("DetectionHunter", "DETECTIONHUNTER_URL", "http://127.0.0.1:8511"),
        ("CaseHunter", "CASEHUNTER_URL", "http://127.0.0.1:8512"),
    ):
        suite_url = _suite_url(variable, default_url)
        if suite_url:
            st.link_button(app_name, suite_url, use_container_width=True)
        else:
            st.warning(tr("{app}: URL no válida. Usa HTTP(S) sin credenciales.").format(app=app_name))
st.sidebar.divider()
st.sidebar.markdown(f"#### {tr('Datos')}")
st.sidebar.caption(f"{tr('Tipos de análisis')}: {len(SOURCE_OPTIONS)}")
st.sidebar.caption(f"{tr('Fuentes disponibles')}: {sum(len(sources) for sources in SOURCE_OPTIONS.values())}")
st.sidebar.caption(tr("Los resultados y los informes se guardan localmente."))
st.sidebar.divider()
st.sidebar.warning(tr("Interfaz sin autenticación. Mantén InfoHunter en localhost."))

st.title("🕵️ InfoHunter")
st.caption(tr("Análisis OSINT local para dominios, emails y nombres de usuario."))
link_error = st.session_state.pop("ip_reputation_link_error", None)
if link_error:
    st.error(link_error)
st.info(tr("Esta interfaz no incluye autenticación: mantenla en localhost y no la expongas a Internet o a redes compartidas."))

exposure_result = st.session_state.get("public_exposure_result", {})
exposure_alerts = exposure_result.get("alerts", {}) if isinstance(exposure_result, dict) else {}
exposure_ransomwhere = exposure_result.get("ransomwhere", {}) if isinstance(exposure_result, dict) else {}
public_matches = (
    len(exposure_alerts.get("items", []))
    + len(exposure_result.get("articles", []))
    + len(exposure_ransomwhere.get("items", []))
)
reports_dir = Path(__file__).resolve().parent / "reports"
report_count = sum(
    1 for path in reports_dir.glob("*.pdf") if path.is_file() and not path.is_symlink()
) if reports_dir.exists() else 0
metric_cols = st.columns(4)
metric_cols[0].metric(tr("Tipos de análisis"), len(SOURCE_OPTIONS))
metric_cols[1].metric(tr("Fuentes"), sum(len(sources) for sources in SOURCE_OPTIONS.values()))
metric_cols[2].metric(tr("Informes locales"), report_count)
metric_cols[3].metric(tr("Coincidencias públicas"), public_matches)

if active_view == "🔎 Análisis":
    render_analysis_tab()
elif active_view == "🛡️ Reputación IP":
    render_ip_reputation_tab()
elif active_view == "🔐 Configuración":
    render_configuration_tab()
elif active_view == "📄 Informes":
    render_reports_tab()
elif active_view == "📰 Noticias":
    render_news_tab()
elif active_view == "🗺️ Mapa de víctimas":
    render_victim_map_tab()
else:
    render_public_exposure_tab()

st.divider()
st.caption(tr("InfoHunter · Usa estas herramientas solo con autorización y respeta la privacidad."))
=======
import streamlit as st
from dotenv import find_dotenv, load_dotenv

from dashboard import (
    render_analysis_tab,
    render_configuration_tab,
    render_reports_tab,
)


load_dotenv(find_dotenv())

st.set_page_config(
    page_title="InfoHunter OSINT Dashboard",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container {max-width: 1450px; padding-top: 2rem; padding-bottom: 3rem;}
      [data-testid="stMetric"] {
        background: var(--secondary-background-color);
        border: 1px solid var(--border-color);
        padding: .9rem 1rem;
        border-radius: .8rem;
      }
      h1 {letter-spacing: -.03em;}
      @media (max-width: 640px) {
        .block-container {padding: 1rem .8rem 2rem;}
        [data-testid="stMetric"] {padding: .7rem;}
      }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🕵️ InfoHunter")
st.caption("Análisis OSINT local para dominios, emails y nombres de usuario.")
st.info(
    "Esta interfaz no incluye autenticación: mantenla en localhost y no la expongas "
    "a Internet o a redes compartidas."
)

tab_analysis, tab_config, tab_reports = st.tabs(
    ["🔎 Análisis", "🔐 Configuración", "📄 Informes"]
)
with tab_analysis:
    render_analysis_tab()
with tab_config:
    render_configuration_tab()
with tab_reports:
    render_reports_tab()

st.divider()
st.caption("InfoHunter · Usa estas herramientas solo con autorización y respeta la privacidad.")
>>>>>>> origin/main
