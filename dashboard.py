<<<<<<< HEAD
"""Streamlit dashboard sections for InfoHunter."""

from datetime import datetime
from pathlib import Path
import json
import os
import sqlite3
import time

import streamlit as st

from osint.config import API_KEYS, Settings, save_api_keys
from osint.results import SourceResult
from osint import domain_analyzer, email_analyzer, report_generator, username_analyzer
from osint.input_validation import validate_target
from osint.news import (
    fetch_public_advisory_feeds,
    filter_public_advisories,
    search_news,
)
from osint.result_status import source_status
from osint.tool_status import harvester_key_file_status, optional_tool_status
from osint.ransomwhere import fetch_recent_victims, search_recent_victims
from i18n import translate as tr


ROOT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = ROOT_DIR / "reports"

# Approximate country centers used only to place country-level claims on the map.
COUNTRY_CENTROIDS = {
    "AE": (24.3, 54.4), "AR": (-38.4, -63.6), "AT": (47.5, 14.6),
    "AU": (-25.3, 133.8), "BE": (50.5, 4.5), "BG": (42.7, 25.5),
    "BR": (-10.8, -52.9), "CA": (56.1, -106.3), "CH": (46.8, 8.2),
    "CL": (-35.7, -71.5), "CN": (35.9, 104.2), "CO": (4.6, -74.1),
    "CR": (9.7, -83.8), "CZ": (49.8, 15.5), "DE": (51.2, 10.5),
    "DK": (56.3, 9.5), "DO": (18.7, -70.2), "EC": (-1.8, -78.2),
    "ES": (40.4, -3.7), "FI": (61.9, 25.7), "FR": (46.2, 2.2),
    "GB": (55.4, -3.4), "GR": (39.1, 21.8), "HK": (22.3, 114.2),
    "HU": (47.2, 19.5), "ID": (-0.8, 113.9), "IE": (53.1, -8.0),
    "IL": (31.0, 34.9), "IN": (20.6, 78.9), "IT": (41.9, 12.6),
    "JP": (36.2, 138.3), "KR": (36.0, 127.9), "MX": (23.6, -102.6),
    "MY": (4.2, 102.0), "NL": (52.1, 5.3), "NO": (60.5, 8.5),
    "NZ": (-40.9, 174.9), "PE": (-9.2, -75.0), "PH": (12.9, 121.8),
    "PL": (51.9, 19.1), "PT": (39.4, -8.2), "RO": (45.9, 24.9),
    "RU": (61.5, 105.3), "SA": (23.9, 45.1), "SE": (60.1, 18.6),
    "SG": (1.35, 103.8), "TH": (15.9, 100.9), "TR": (38.9, 35.2),
    "TW": (23.7, 121.0), "UA": (48.4, 31.2), "US": (39.8, -98.6),
    "VN": (14.1, 108.3), "ZA": (-30.6, 22.9),
}
COUNTRY_NAMES = {
    "AE": "Emiratos Árabes Unidos", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "BE": "Bélgica", "BG": "Bulgaria", "BR": "Brasil",
    "CA": "Canadá", "CH": "Suiza", "CL": "Chile", "CN": "China",
    "CO": "Colombia", "CR": "Costa Rica", "CZ": "Chequia", "DE": "Alemania",
    "DK": "Dinamarca", "DO": "República Dominicana", "EC": "Ecuador",
    "ES": "España", "FI": "Finlandia", "FR": "Francia", "GB": "Reino Unido",
    "GR": "Grecia", "HK": "Hong Kong", "HU": "Hungría", "ID": "Indonesia",
    "IE": "Irlanda", "IL": "Israel", "IN": "India", "IT": "Italia",
    "JP": "Japón", "KR": "Corea del Sur", "MX": "México", "MY": "Malasia",
    "NL": "Países Bajos", "NO": "Noruega", "NZ": "Nueva Zelanda",
    "PE": "Perú", "PH": "Filipinas", "PL": "Polonia", "PT": "Portugal",
    "RO": "Rumanía", "RU": "Rusia", "SA": "Arabia Saudí", "SE": "Suecia",
    "SG": "Singapur", "TH": "Tailandia", "TR": "Turquía", "TW": "Taiwán",
    "UA": "Ucrania", "US": "Estados Unidos", "VN": "Vietnam", "ZA": "Sudáfrica",
}


@st.cache_data(ttl=300, show_spinner=False)
def _search_news_cached(query: str, timespan: str) -> list[dict]:
    return search_news(query, timespan=timespan, max_records=50)


@st.cache_data(ttl=600, show_spinner=False)
def _public_advisory_feeds_cached() -> dict:
    return fetch_public_advisory_feeds()


@st.cache_data(ttl=120, show_spinner=False)
def _ransomwhere_victims_cached() -> list[dict]:
    return fetch_recent_victims()

ANALYZERS = {
    "Dominio": domain_analyzer.analyze,
    "Email": email_analyzer.analyze,
    "Usuario": username_analyzer.analyze,
}
SOURCE_OPTIONS = {
    "Dominio": [
        "google_doh",
        "whois", "dns", "subdomains_sublist3r", "subdomains_crtsh",
        "hunter", "theharvester", "wayback", "shodan", "virustotal",
    ],
    "Email": ["hibp", "breachdirectory", "holehe", "intelx"],
    "Usuario": ["github_profile", "sherlock_profiles", "maigret_profiles"],
}
METADATA_KEYS = {"email", "username", "domain"}


def _create_pdf(kind: str, target: str, result: dict, language: str = "es") -> str:
    if kind == "Usuario":
        return report_generator.generate_osint_pdf_username(
            target,
            result.get("sherlock_profiles", []),
            result.get("maigret_profiles", []),
            output_dir=str(REPORTS_DIR),
        )
    if kind == "Email":
        return report_generator.generate_osint_pdf_email(
            target,
            result.get("hibp", {}),
            result.get("breachdirectory", {}),
            result.get("holehe", []),
            result.get("intelx", {}),
            output_dir=str(REPORTS_DIR),
        )
    return report_generator.generate_osint_pdf_domain(
        target,
        result.get("whois", {}),
        result.get("dns", {}),
        result.get("subdomains_sublist3r", []),
        result.get("subdomains_crtsh", []),
        result.get("hunter", {}),
        result.get("theharvester", {}),
        result.get("wayback", []),
        result.get("shodan", {}),
        result.get("virustotal", {}),
        output_dir=str(REPORTS_DIR),
        language=language,
    )


def _render_source_details(source: str, value) -> None:
    status = source_status(value)
    if isinstance(value, SourceResult):
        value = value.to_legacy()
    has_problem = status in {"Error", "Parcial", "Falta configuración", "Herramienta no instalada"}
    with st.expander(f"{'⚠️ ' if has_problem else ''}{source} · {tr(status)}", expanded=has_problem):
        if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
            if value:
                st.dataframe(
                    {"Resultado": list(value)},
                    hide_index=True,
                    width="stretch",
                    column_config={
                        tr("Resultado"): st.column_config.LinkColumn(
                            tr("Resultado"), display_text=tr("Abrir ↗")
                        )
                    } if all(item.startswith(("https://", "http://")) for item in value) else None,
                )
            else:
                st.caption(tr("La fuente terminó sin resultados."))
        elif isinstance(value, dict):
            st.json(value, expanded=False)
        else:
            st.write(value)


def render_analysis_tab() -> None:
    st.subheader(tr("Nuevo análisis"))
    with st.form("analysis_form"):
        left, right = st.columns([1, 2])
        with left:
            kind = st.selectbox(tr("Tipo de búsqueda"), list(ANALYZERS), format_func=tr, key="analysis_kind")
        with right:
            target = st.text_input(
                tr("Dominio, email o usuario"),
                placeholder=tr("example.com, persona@example.com o username"),
                key="analysis_target",
            )
        selected_sources = st.multiselect(
            tr("Fuentes"),
            options=SOURCE_OPTIONS[kind],
            default=SOURCE_OPTIONS[kind],
            key=f"analysis_sources_{kind}",
            help=tr("Solo se consultarán las fuentes seleccionadas."),
        )
        submitted = st.form_submit_button(tr("🔍 Analizar"), type="primary")

    if submitted:
        try:
            normalized_target = validate_target(kind, target)
        except ValueError as error:
            st.warning(tr(str(error)))
            st.session_state.pop("analysis_result", None)
            st.session_state.pop("generated_pdf", None)
        else:
            if not selected_sources:
                st.warning(tr("Selecciona al menos una fuente."))
                st.session_state.pop("analysis_result", None)
                st.session_state.pop("generated_pdf", None)
            else:
                try:
                    started_at = datetime.now().astimezone()
                    started_clock = time.perf_counter()
                    with st.status(tr("Consultando las fuentes seleccionadas…"), expanded=True) as progress:
                        def on_source_done(source, value):
                            state = source_status(value)
                            icon = "✅" if state.startswith("Completado") else "⚠️"
                            elapsed = (
                                f" · {value.duration_seconds:.1f} s"
                                if isinstance(value, SourceResult) and value.duration_seconds is not None
                                else ""
                            )
                            progress.write(f"{icon} **{source}** — {tr(state)}{elapsed}")

                        result = ANALYZERS[kind](
                            normalized_target,
                            selected_sources=selected_sources,
                            progress_callback=on_source_done,
                            structured=True,
                        )
                        progress.update(label=tr("Análisis finalizado"), state="complete")
                    st.session_state["analysis_result"] = {
                        "kind": kind,
                        "target": normalized_target,
                        "selected_sources": list(selected_sources),
                        "result": result,
                        "started_at": started_at.isoformat(timespec="seconds"),
                        "duration_seconds": round(time.perf_counter() - started_clock, 1),
                    }
                    st.session_state.pop("generated_pdf", None)
                except Exception as error:
                    st.session_state.pop("analysis_result", None)
                    st.session_state.pop("generated_pdf", None)
                    st.error(
                        tr("El análisis falló ({error}). Revisa la configuración de fuentes y la salida del terminal.").format(error=type(error).__name__)
                    )

    saved = st.session_state.get("analysis_result")
    try:
        normalized_target = validate_target(kind, target)
    except ValueError:
        normalized_target = target.strip()
    matches_current_input = (
        saved is not None
        and saved.get("kind") == kind
        and saved.get("target") == normalized_target
        and set(saved.get("selected_sources", SOURCE_OPTIONS[kind])) == set(selected_sources)
    )

    if matches_current_input:
        st.markdown(f"### {tr('Resultado')}")
        result = saved["result"]
        source_values = {
            source: value for source, value in result.items()
            if source not in METADATA_KEYS
        }
        statuses = {source: source_status(value) for source, value in source_values.items()}
        problem_count = sum(
            status in {"Error", "Parcial", "Falta configuración", "Herramienta no instalada"}
            for status in statuses.values()
        )
        found_count = sum(
            isinstance(value, SourceResult) and value.has_findings
            for value in source_values.values()
        )

        duration_col, sources_col, findings_col = st.columns(3)
        duration_col.metric(tr("Duración"), f'{saved.get("duration_seconds", 0):.1f} s')
        sources_col.metric(tr("Fuentes consultadas"), len(source_values))
        findings_col.metric(tr("Fuentes con hallazgos"), found_count)
        if saved.get("started_at"):
            st.caption(f'{tr("Inicio")}: {saved["started_at"]}')
        if problem_count:
            message = tr("{count} fuente(s) requieren atención. Sus detalles aparecen abiertos debajo.").format(count=problem_count)
            st.warning(message)

        st.dataframe(
            [{tr("Fuente"): source, tr("Estado"): tr(statuses[source])} for source in source_values],
            hide_index=True,
            width="stretch",
            column_config={
                tr("Fuente"): st.column_config.TextColumn(tr("Fuente"), width="medium"),
                tr("Estado"): st.column_config.TextColumn(tr("Estado"), width="large"),
            },
        )
        for source, value in source_values.items():
            _render_source_details(source, value)

        from osint.bundles import analysis_bundle
        from hunter_bridge import index_bundle, render_case_handoff
        bundle = analysis_bundle(kind, normalized_target, result, saved.get("started_at"))
        if bundle.get("findings"):
            try:
                index_bundle(bundle)
            except (OSError, ValueError, sqlite3.Error):
                st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
            render_case_handoff(bundle, key="infohunter_analysis", language=st.session_state.get("ui_language", "es"))
            st.download_button(tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2), file_name="infohunter-osint.hunter.json", mime="application/json", key="analysis_bundle_download")

        report_language = "en"
        if kind == "Dominio":
            language_label = st.selectbox(
                tr("Idioma del informe PDF"),
                ["es", "en"],
                format_func=lambda value: "Español" if value == "es" else "English",
                key="domain_report_language",
            )
            report_language = language_label

        if st.button(tr("Crear informe PDF local"), key="create_pdf"):
            try:
                legacy_result = {
                    source: value.to_legacy() if isinstance(value, SourceResult) else value
                    for source, value in result.items()
                }
                pdf_path = _create_pdf(
                    kind, normalized_target, legacy_result, language=report_language
                )
                st.session_state["generated_pdf"] = {
                    "analysis_key": (kind, normalized_target, report_language),
                    "path": pdf_path,
                }
                st.success(tr("Informe generado."))
            except Exception as error:
                st.error(tr("No se pudo generar el informe ({error}).").format(error=type(error).__name__))

        generated_pdf = st.session_state.get("generated_pdf")
        if (
            generated_pdf
            and generated_pdf.get("analysis_key") == (kind, normalized_target, report_language)
            and Path(generated_pdf["path"]).is_file()
        ):
            pdf_path = Path(generated_pdf["path"])
            st.download_button(
                tr("Descargar informe PDF"),
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf",
                key="download_current_pdf",
            )
    elif saved:
        st.info(tr("El resultado anterior corresponde a {kind} y a {target}, o a otra selección de fuentes. Pulsa «Analizar» para actualizarlo.").format(kind=tr(saved["kind"]), target=saved["target"]))
    else:
        st.info(tr("Los resultados aparecerán aquí después de ejecutar un análisis."))


def render_configuration_tab() -> None:
    st.subheader(tr("Configuración de fuentes y API keys"))
    from osint.public_sources import PUBLIC_SOURCE_CATALOG
    st.caption(tr("Fuentes públicas sin clave: se consultan al analizar y envían únicamente el dominio o usuario indicado al proveedor."))
    for source in PUBLIC_SOURCE_CATALOG.values():
        st.link_button(source["name"] + " · " + tr("Documentación"), source["documentation"])
    st.write(tr("Añade o actualiza claves aquí. Se guardan en el archivo .env local, ignorado por Git; los campos nunca muestran los valores guardados. Déjalos vacíos para conservarlos."))
    with st.form("api_keys_form"):
        key_inputs = {}
        clear_inputs = {}
        for key_name, service in API_KEYS.items():
            status_col, input_col, clear_col = st.columns([1.2, 2.2, 1])
            configured = bool(Settings.from_environment().api_key(key_name))
            status_col.markdown(f"**{service}**")
            status_col.caption(tr("Configurada" if configured else "Sin configurar"))
            key_inputs[key_name] = input_col.text_input(
                f"API key — {service}",
                type="password",
                placeholder=tr("Dejar vacío para conservarla" if configured else "Pega la API key"),
                key=f"api_key_input_{key_name}",
                label_visibility="collapsed",
            )
            clear_inputs[key_name] = clear_col.checkbox(
                tr("Eliminar"),
                key=f"api_key_clear_{key_name}",
                disabled=not configured,
            )
        saved = st.form_submit_button(tr("Guardar API keys"), type="primary")

    if saved:
        try:
            removed_keys = [name for name, should_clear in clear_inputs.items() if should_clear]
            env_path = save_api_keys(
                key_inputs,
                remove=removed_keys,
            )
            from dotenv import load_dotenv

            load_dotenv(env_path, override=True)
            # dotenv does not unset process variables absent from the file.
            # Apply explicit removals only after the local save succeeds.
            for name in removed_keys:
                os.environ.pop(name, None)
            st.success(tr("API keys guardadas localmente. Las fuentes ya pueden utilizarlas."))
        except (OSError, ValueError, KeyError) as error:
            st.error(tr("No se pudieron guardar las claves ({error}).").format(error=type(error).__name__))

    st.caption(tr("El archivo .env contiene secretos en texto local. No compartas esta carpeta ni subas ese archivo. Si ejecutas InfoHunter en un servidor compartido, no uses este formulario."))
    key_status_rows = [
        {tr(key): tr(value) for key, value in row.items()}
        for row in Settings.from_environment().api_key_status()
    ]
    st.dataframe(
        key_status_rows,
        hide_index=True,
        width="stretch",
    )
    st.caption(tr("Las fuentes que no tengan clave devolverán su propio aviso; las demás seguirán ejecutándose. Reinicia la app después de cambiar el archivo .env."))

    st.markdown(f"#### {tr('Herramientas opcionales')}")
    st.caption(tr("Se comprueba primero el entorno de Python que ejecuta InfoHunter y después el PATH."))
    tool_rows = [
        {tr("Herramienta"): name, tr("Estado"): tr("Disponible" if installed else "No disponible en este entorno")}
        for name, installed in optional_tool_status().items()
    ]
    st.dataframe(tool_rows, hide_index=True, width="stretch")

    key_status = harvester_key_file_status()
    key_labels = {
        "valid": ("Correcto", "YAML válido"),
        "missing": ("No encontrado", "archivo api-keys.yaml no encontrado"),
        "invalid_yaml": ("Revisar", "YAML con sintaxis inválida"),
        "invalid_structure": ("Revisar", "estructura YAML inesperada"),
        "unreadable": ("Revisar", "archivo no legible"),
    }
    label, description = key_labels.get(key_status, ("Revisar", "estado desconocido"))
    st.write(f"**theHarvester API keys — {tr(label)}:** {tr(description)}")
    st.caption(tr("Se comprueba localmente la estructura YAML, sin mostrar valores de claves. theHarvester obtiene sus claves de api-keys.yaml, no del .env de InfoHunter."))
    from osint.harvester_editor import render_harvester_editor
    render_harvester_editor()


def render_reports_tab() -> None:
    st.subheader(tr("Informes locales"))
    st.caption(tr("Los PDFs se guardan en la carpeta reports del proyecto."))
    if not REPORTS_DIR.exists():
        st.info(tr("Todavía no hay informes generados."))
        return

    pdfs = sorted(
        (
            path for path in REPORTS_DIR.glob("*.pdf")
            if path.is_file() and not path.is_symlink()
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not pdfs:
        st.info(tr("Todavía no hay informes PDF."))
        return

    st.warning(tr("Revisa los informes antiguos: versiones previas podían incluir datos de credenciales en claro."))
    for pdf_path in pdfs:
        with st.container(border=True):
            col_name, col_download, col_delete = st.columns([4, 1, 1])
            col_name.write(pdf_path.name)
            col_download.download_button(
                tr("Descargar"),
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf",
                key=f"download_{pdf_path.name}",
                width="stretch",
            )
            if col_delete.button(
                tr("Eliminar"),
                key=f"delete_{pdf_path.name}",
                width="stretch",
            ):
                try:
                    resolved_path = pdf_path.resolve(strict=True)
                    if resolved_path.parent != REPORTS_DIR.resolve() or pdf_path.is_symlink():
                        raise ValueError(tr("Ruta del informe no válida."))
                    resolved_path.unlink()
                    st.rerun()
                except (OSError, ValueError) as error:
                    st.error(tr("No se pudo eliminar el informe ({error}).").format(error=type(error).__name__))


def render_news_tab() -> None:
    st.subheader(tr("Noticias y cobertura reciente"))
    st.caption(tr("Busca menciones recientes en medios públicos indexados por GDELT."))
    st.warning(tr("Los resultados son cobertura periodística, no incidentes ni atribuciones verificadas. Al buscar, el término se envía a GDELT; InfoHunter solo recibe metadatos y enlaces."))
    initial_query = st.query_params.get("news_query", "")
    if isinstance(initial_query, list):
        initial_query = initial_query[0] if initial_query else ""
    with st.form("news_search_form"):
        query = st.text_input(
            tr("Término, alias o grupo APT"),
            value=str(initial_query)[:180],
            max_chars=180,
            placeholder='"Cozy Bear" OR "APT29"',
            key="news_query_input",
        )
        period = st.selectbox(
            tr("Periodo"), ["24h", "7d", "30d", "3m"], index=1,
            format_func=lambda value: tr({"24h": "Últimas 24 horas", "7d": "Últimos 7 días", "30d": "Últimos 30 días", "3m": "Últimos 3 meses"}[value]),
        )
        submitted = st.form_submit_button(tr("Buscar cobertura"), type="primary")

    if submitted:
        if not query.strip():
            st.warning(tr("Escribe un término para iniciar la búsqueda."))
        else:
            try:
                with st.spinner(tr("Buscando artículos en GDELT…")):
                    articles = _search_news_cached(query.strip(), period)
                st.session_state["news_search_result"] = {
                    "query": query.strip(), "period": period, "articles": articles,
                }
                st.session_state.pop("news_search_error", None)
            except ValueError as error:
                st.session_state["news_search_error"] = str(error)
    if st.session_state.get("news_search_error"):
        st.error(tr(st.session_state["news_search_error"]))

    result = st.session_state.get("news_search_result")
    if result:
        articles = result.get("articles", [])
        st.metric(tr("Artículos"), len(articles))
        st.caption(f'{tr("Búsqueda")}: {result.get("query")} · {tr("Periodo")}: {result.get("period")} · {tr("Fuente")}: GDELT')
        if articles:
            st.dataframe(
                articles,
                hide_index=True,
                width="stretch",
                column_config={
                    "title": st.column_config.TextColumn(tr("Titular"), width="large"),
                    "url": st.column_config.LinkColumn(tr("Enlace"), display_text=tr("Abrir ↗")),
                    "domain": st.column_config.TextColumn(tr("Medio")),
                    "seendate": st.column_config.TextColumn(tr("Fecha y hora (Madrid)")),
                    "language": st.column_config.TextColumn(tr("Idioma")),
                    "sourcecountry": st.column_config.TextColumn(tr("País de la fuente")),
                },
            )
        else:
            st.info(tr("GDELT no encontró artículos para esta consulta y periodo."))
    st.caption(tr("GDELT indexa cobertura reciente (hasta 3 meses en la lista de artículos). Verifica las fuentes originales antes de tomar decisiones."))


def render_public_exposure_tab() -> None:
    st.subheader(tr("Alertas públicas y menciones"))
    st.caption(tr("Busca referencias en avisos oficiales abiertos y cobertura periodística, sin API keys."))
    st.warning(tr("Esto no consulta la dark web ni confirma filtraciones privadas. Una coincidencia es solo una mención pública; verifica el contexto en la fuente original. No introduzcas correos ni datos personales."))
    st.info(tr("El término se busca localmente en los feeds públicos de CERT-EU y NCSC UK. Ransomwhere.org permite buscar localmente entre sus reclamaciones recientes de ransomware. La búsqueda de noticias envía el término a GDELT. Solo se muestran metadatos y enlaces."))
    with st.form("public_exposure_form"):
        query = st.text_input(
            tr("Dominio, organización o grupo"),
            max_chars=180,
            placeholder=tr("example.com, Example Corp o APT29"),
            key="public_exposure_query",
        )
        period = st.selectbox(
            tr("Periodo de noticias"),
            ["24h", "7d", "30d", "3m"],
            index=1,
            format_func=lambda value: tr({"24h": "Últimas 24 horas", "7d": "Últimos 7 días", "30d": "Últimos 30 días", "3m": "Últimos 3 meses"}[value]),
        )
        submitted = st.form_submit_button(tr("Buscar referencias"), type="primary")

    if submitted:
        if not query.strip():
            st.warning(tr("Escribe un dominio, organización o grupo para buscar."))
        else:
            alerts = filter_public_advisories(
                query.strip(), _public_advisory_feeds_cached(), max_records=50
            )
            try:
                ransomware = search_recent_victims(query.strip(), _ransomwhere_victims_cached())
            except Exception as error:
                detail = str(error)[:180] if isinstance(error, ValueError) else type(error).__name__
                ransomware = {
                    "items": [],
                    "error": detail,
                    "searched": 0,
                    "source_url": "https://ransomwhere.org/developers",
                }
            try:
                with st.spinner(tr("Buscando menciones recientes en GDELT…")):
                    articles = _search_news_cached(query.strip(), period)
                news_error = ""
            except ValueError as error:
                articles = []
                news_error = str(error)
            st.session_state["public_exposure_result"] = {
                "observed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "query": query.strip(),
                "period": period,
                "alerts": alerts,
                "ransomwhere": ransomware,
                "articles": articles,
                "news_error": news_error,
            }

    result = st.session_state.get("public_exposure_result")
    if not result:
        return

    alerts = result.get("alerts", {})
    official_items = alerts.get("items", [])
    ransomware = result.get("ransomwhere", {})
    ransomware_items = ransomware.get("items", [])
    articles = result.get("articles", [])
    from osint.bundles import exposure_bundle
    from hunter_bridge import index_bundle, render_case_handoff
    bundle = exposure_bundle(result)
    if bundle.get("findings"):
        try:
            index_bundle(bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
        render_case_handoff(bundle, key="infohunter_public_exposure", language=st.session_state.get("ui_language", "es"))
        st.download_button(tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2), file_name="infohunter-exposicion.hunter.json", mime="application/json", key="exposure_bundle_download")
    metric_cols = st.columns(3)
    metric_cols[0].metric(tr("Avisos oficiales coincidentes"), len(official_items))
    metric_cols[1].metric(tr("Reclamaciones ransomware"), len(ransomware_items))
    metric_cols[2].metric(tr("Noticias relacionadas"), len(articles))
    st.caption(f'{tr("Búsqueda")}: {result.get("query")} · {tr("Fuentes oficiales")}: {", ".join(alerts.get("sources", [])) or tr("sin respuesta")}')
    if alerts.get("errors"):
        st.warning(tr("Algunos feeds no respondieron: ") + " · ".join(alerts["errors"]))

    st.markdown(f"#### {tr('Reclamaciones públicas de ransomware')}")
    st.caption(tr("La búsqueda se compara localmente con los últimos 100 registros publicados por Ransomwhere.org; el periodo elegido solo afecta a GDELT. No consulta sitios .onion ni descarga archivos."))
    if ransomware.get("error"):
        st.warning(f"{tr('No se pudo consultar Ransomwhere.org')}: {ransomware['error']}")
    elif ransomware_items:
        st.warning(tr("Una entrada es una reclamación atribuida a un grupo y no confirma por sí sola una intrusión o filtración."))
        st.caption(tr("Registros revisados: {count} · Fuente: Ransomwhere.org, con datos de Ransomware.live.").format(count=ransomware.get("searched", 0)))
        ransomware_rows = [
            {
                tr(key): tr(value) if value == "Ransomwhere.org (datos de Ransomware.live)" else value
                for key, value in item.items()
            }
            for item in ransomware_items
        ]
        st.dataframe(ransomware_rows, hide_index=True, width="stretch")
        st.link_button(tr("Metodología y API de la fuente"), ransomware.get("source_url", "https://ransomwhere.org/developers"))
    else:
        st.info(tr("No hay coincidencias en los últimos 100 registros consultados de Ransomwhere.org."))
        if ransomware.get("searched"):
            st.caption(tr("Registros revisados: {count} · Fuente: Ransomwhere.org, con datos de Ransomware.live.").format(count=ransomware.get("searched", 0)))

    if official_items:
        st.markdown(f"#### {tr('Avisos oficiales')}")
        st.dataframe(
            official_items,
            hide_index=True,
            width="stretch",
            column_config={
                "Aviso": st.column_config.TextColumn(tr("Aviso"), width="large"),
                "Resumen": st.column_config.TextColumn(tr("Resumen"), width="large"),
                "Enlace": st.column_config.LinkColumn(tr("Fuente"), display_text=tr("Abrir ↗")),
            },
        )
    else:
        st.info(tr("No hay coincidencias para «{query}» en los avisos oficiales. Te muestro los avisos recientes disponibles como referencia; no son coincidencias de tu búsqueda.").format(query=result.get("query")) if st.session_state.get("ui_language") == "en" else f'No hay coincidencias para «{result.get("query")}» en los avisos oficiales. Te muestro los avisos recientes disponibles como referencia; no son coincidencias de tu búsqueda.')
        recent_items = alerts.get("recent", [])
        if recent_items:
            st.markdown(f"#### {tr('Avisos oficiales recientes')}")
            st.dataframe(
                recent_items,
                hide_index=True,
                width="stretch",
                column_config={
                    "Aviso": st.column_config.TextColumn(tr("Aviso"), width="large"),
                    "Resumen": st.column_config.TextColumn(tr("Resumen"), width="large"),
                    "Enlace": st.column_config.LinkColumn(tr("Fuente"), display_text=tr("Abrir ↗")),
                },
            )
    if result.get("news_error"):
        st.warning(f'{tr("No se pudo consultar GDELT: ")}{result["news_error"]}')
    if articles:
        st.markdown(f"#### {tr('Cobertura periodística')}")
        st.dataframe(
            articles,
            hide_index=True,
            width="stretch",
            column_config={
                "title": st.column_config.TextColumn(tr("Titular"), width="large"),
                "url": st.column_config.LinkColumn(tr("Enlace"), display_text=tr("Abrir ↗")),
            },
        )


def render_victim_map_tab() -> None:
    st.subheader(tr("Mapa de víctimas recientes"))
    st.caption(tr("Distribución por país de las víctimas mencionadas en las reclamaciones ransomware más recientes."))
    st.warning(tr("El mapa señala el país de la víctima, no el origen del atacante. Son reclamaciones públicas no verificadas y la fuente solo ofrece sus 100 registros más recientes."))

    try:
        victims = _ransomwhere_victims_cached()
    except Exception as error:
        detail = str(error)[:180] if isinstance(error, ValueError) else type(error).__name__
        st.error(f"{tr('No se pudo consultar Ransomwhere.org')}: {detail}")
        st.link_button(tr("Metodología y API de la fuente"), "https://ransomwhere.org/developers")
        return

    if not victims:
        st.info(tr("La fuente no ha devuelto reclamaciones recientes."))
        return

    rows = []
    for item in victims:
        code = str(item.get("country") or "").upper()
        location = COUNTRY_CENTROIDS.get(code)
        victim = str(item.get("victim") or item.get("name") or item.get("organization") or "Sin datos")
        row = {
            tr("Víctima / organización"): victim[:200],
            tr("Grupo"): str(item.get("group") or item.get("gang") or "Sin datos")[:120],
            tr("País"): f"{COUNTRY_NAMES.get(code, code or tr('Sin datos'))} ({code})" if code else tr("Sin datos"),
            tr("Actividad / sector"): str(item.get("activity") or item.get("sector") or "Sin datos")[:120],
            tr("Fecha del ataque"): str(item.get("attackdate") or "Sin datos")[:40],
            tr("Fecha publicada"): str(item.get("discovered") or "Sin datos")[:40],
        }
        rows.append(row)
        if location:
            row.update({"lat": location[0], "lon": location[1], "country_code": code})

    located = [row for row in rows if "lat" in row]
    metrics = st.columns(3)
    metrics[0].metric(tr("Reclamaciones recientes"), len(rows))
    metrics[1].metric(tr("Países con ubicación"), len({row["country_code"] for row in located}))
    metrics[2].metric(tr("Sin coordenadas de país"), len(rows) - len(located))

    if located:
        import pydeck as pdk

        counts = {}
        names_by_country = {}
        for row in located:
            key = row["country_code"]
            counts[key] = counts.get(key, 0) + 1
            names_by_country.setdefault(key, []).append(row[tr("Víctima / organización")])
        map_rows = []
        for code, count in counts.items():
            lat, lon = COUNTRY_CENTROIDS[code]
            names = names_by_country[code]
            display_names = names[:8]
            if len(names) > 8:
                display_names.append(f"… {tr('y {count} más').format(count=len(names) - 8)}")
            map_rows.append({
                "lat": lat,
                "lon": lon,
                "country_code": code,
                "country": f"{COUNTRY_NAMES.get(code, code)} ({code})",
                "claims": count,
                "radius_m": 55_000 + count * 12_000,
                "victims": "\n".join(display_names),
            })

        deck = pdk.Deck(
            layers=[
                pdk.Layer(
                    "ScatterplotLayer",
                    data=map_rows,
                    id="victim-countries",
                    get_position="[lon, lat]",
                    get_radius="radius_m",
                    radius_units="meters",
                    radius_min_pixels=4,
                    radius_max_pixels=18,
                    get_fill_color=[255, 75, 75, 190],
                    get_line_color=[255, 255, 255, 210],
                    line_width_min_pixels=1,
                    stroked=True,
                    pickable=True,
                    auto_highlight=True,
                )
            ],
            initial_view_state=pdk.ViewState(
                latitude=20,
                longitude=5,
                zoom=0.8,
                pitch=0,
            ),
            tooltip={
                "text": "{country}\n{claims} reclamaciones\n{victims}",
            },
            map_style=None,
        )
        st.caption(tr("Pasa el cursor para ver víctimas y haz clic en un punto para abrir sus registros."))
        selection = st.pydeck_chart(
            deck,
            height=440,
            key="recent_victim_country_map",
            on_select="rerun",
            selection_mode="single-object",
        )
        selected_objects = selection.selection.objects.get("victim-countries", [])
        if selected_objects:
            selected_code = selected_objects[0].get("country_code")
            selected_names = [
                row for row in rows
                if row.get("country_code") == selected_code
            ]
            selected_country = COUNTRY_NAMES.get(selected_code, selected_code)
            st.markdown(f"#### {tr('Víctimas en {country}').format(country=selected_country)}")
            st.dataframe(
                [{key: value for key, value in row.items() if key not in {"lat", "lon", "country_code"}} for row in selected_names],
                hide_index=True,
                width="stretch",
            )
        st.caption(tr("Cada punto representa un país; el tamaño refleja el número de reclamaciones del conjunto mostrado."))
    else:
        st.info(tr("No hay códigos de país que se puedan ubicar en el mapa; puedes consultar los registros en la tabla."))

    st.markdown(f"#### {tr('Registros recientes')}")
    st.dataframe(
        [{key: value for key, value in row.items() if key not in {"lat", "lon", "country_code"}} for row in rows],
        hide_index=True,
        width="stretch",
    )
    st.link_button(tr("Metodología y API de la fuente"), "https://ransomwhere.org/developers")
=======
"""Streamlit dashboard sections for InfoHunter."""

from datetime import datetime
from pathlib import Path
import time

import streamlit as st

from osint.config import Settings
from osint.results import SourceResult
from osint import domain_analyzer, email_analyzer, report_generator, username_analyzer
from osint.input_validation import validate_target
from osint.result_status import source_status
from osint.tool_status import harvester_key_file_status, optional_tool_status


ROOT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = ROOT_DIR / "reports"

ANALYZERS = {
    "Dominio": domain_analyzer.analyze,
    "Email": email_analyzer.analyze,
    "Usuario": username_analyzer.analyze,
}
SOURCE_OPTIONS = {
    "Dominio": [
        "whois", "dns", "subdomains_sublist3r", "subdomains_crtsh",
        "hunter", "theharvester", "wayback", "shodan", "virustotal",
    ],
    "Email": ["hibp", "breachdirectory", "holehe", "intelx"],
    "Usuario": ["sherlock_profiles", "maigret_profiles"],
}
METADATA_KEYS = {"email", "username", "domain"}


def _create_pdf(kind: str, target: str, result: dict) -> str:
    if kind == "Usuario":
        return report_generator.generate_osint_pdf_username(
            target,
            result.get("sherlock_profiles", []),
            result.get("maigret_profiles", []),
            output_dir=str(REPORTS_DIR),
        )
    if kind == "Email":
        return report_generator.generate_osint_pdf_email(
            target,
            result.get("hibp", {}),
            result.get("breachdirectory", {}),
            result.get("holehe", []),
            result.get("intelx", {}),
            output_dir=str(REPORTS_DIR),
        )
    return report_generator.generate_osint_pdf_domain(
        target,
        result.get("whois", {}),
        result.get("dns", {}),
        result.get("subdomains_sublist3r", []),
        result.get("subdomains_crtsh", []),
        result.get("hunter", {}),
        result.get("theharvester", {}),
        result.get("wayback", []),
        result.get("shodan", {}),
        result.get("virustotal", {}),
        output_dir=str(REPORTS_DIR),
    )


def _render_source_details(source: str, value) -> None:
    status = source_status(value)
    if isinstance(value, SourceResult):
        value = value.to_legacy()
    has_problem = status in {"Error", "Parcial", "Falta configuración", "Herramienta no instalada"}
    with st.expander(f"{'⚠️ ' if has_problem else ''}{source} · {status}", expanded=has_problem):
        if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
            if value:
                st.dataframe(
                    {"Resultado": list(value)},
                    hide_index=True,
                    use_container_width=True,
                    column_config={
                        "Resultado": st.column_config.LinkColumn(
                            "Resultado", display_text="Abrir"
                        )
                    } if all(item.startswith(("https://", "http://")) for item in value) else None,
                )
            else:
                st.caption("La fuente terminó sin resultados.")
        elif isinstance(value, dict):
            st.json(value, expanded=False)
        else:
            st.write(value)


def render_analysis_tab() -> None:
    st.subheader("Nuevo análisis")
    with st.form("analysis_form"):
        left, right = st.columns([1, 2])
        with left:
            kind = st.selectbox("Tipo de búsqueda", list(ANALYZERS), key="analysis_kind")
        with right:
            target = st.text_input(
                "Dominio, email o usuario",
                placeholder="example.com, persona@example.com o username",
                key="analysis_target",
            )
        selected_sources = st.multiselect(
            "Fuentes",
            options=SOURCE_OPTIONS[kind],
            default=SOURCE_OPTIONS[kind],
            key=f"analysis_sources_{kind}",
            help="Solo se consultarán las fuentes seleccionadas.",
        )
        submitted = st.form_submit_button("🔍 Analizar", type="primary")

    if submitted:
        try:
            normalized_target = validate_target(kind, target)
        except ValueError as error:
            st.warning(str(error))
            st.session_state.pop("analysis_result", None)
            st.session_state.pop("generated_pdf", None)
        else:
            if not selected_sources:
                st.warning("Selecciona al menos una fuente.")
                st.session_state.pop("analysis_result", None)
                st.session_state.pop("generated_pdf", None)
            else:
                try:
                    started_at = datetime.now().astimezone()
                    started_clock = time.perf_counter()
                    with st.status("Consultando las fuentes seleccionadas…", expanded=True) as progress:
                        def on_source_done(source, value):
                            state = source_status(value)
                            icon = "✅" if state.startswith("Completado") else "⚠️"
                            elapsed = (
                                f" · {value.duration_seconds:.1f} s"
                                if isinstance(value, SourceResult) and value.duration_seconds is not None
                                else ""
                            )
                            progress.write(f"{icon} **{source}** — {state}{elapsed}")

                        result = ANALYZERS[kind](
                            normalized_target,
                            selected_sources=selected_sources,
                            progress_callback=on_source_done,
                            structured=True,
                        )
                        progress.update(label="Análisis finalizado", state="complete")
                    st.session_state["analysis_result"] = {
                        "kind": kind,
                        "target": normalized_target,
                        "selected_sources": list(selected_sources),
                        "result": result,
                        "started_at": started_at.isoformat(timespec="seconds"),
                        "duration_seconds": round(time.perf_counter() - started_clock, 1),
                    }
                    st.session_state.pop("generated_pdf", None)
                except Exception as error:
                    st.session_state.pop("analysis_result", None)
                    st.session_state.pop("generated_pdf", None)
                    st.error(
                        f"El análisis falló ({type(error).__name__}). "
                        "Revisa la configuración de fuentes y la salida del terminal."
                    )

    saved = st.session_state.get("analysis_result")
    try:
        normalized_target = validate_target(kind, target)
    except ValueError:
        normalized_target = target.strip()
    matches_current_input = (
        saved is not None
        and saved.get("kind") == kind
        and saved.get("target") == normalized_target
        and set(saved.get("selected_sources", SOURCE_OPTIONS[kind])) == set(selected_sources)
    )

    if matches_current_input:
        st.markdown("### Resultado")
        result = saved["result"]
        source_values = {
            source: value for source, value in result.items()
            if source not in METADATA_KEYS
        }
        statuses = {source: source_status(value) for source, value in source_values.items()}
        problem_count = sum(
            status in {"Error", "Parcial", "Falta configuración", "Herramienta no instalada"}
            for status in statuses.values()
        )
        found_count = sum(
            isinstance(value, SourceResult) and value.has_findings
            for value in source_values.values()
        )

        duration_col, sources_col, findings_col = st.columns(3)
        duration_col.metric("Duración", f'{saved.get("duration_seconds", 0):.1f} s')
        sources_col.metric("Fuentes consultadas", len(source_values))
        findings_col.metric("Fuentes con hallazgos", found_count)
        if saved.get("started_at"):
            st.caption(f'Inicio: {saved["started_at"]}')
        if problem_count:
            st.warning(
                f"{problem_count} fuente(s) requieren atención. "
                "Sus detalles aparecen abiertos debajo."
            )

        st.dataframe(
            [{"Fuente": source, "Estado": statuses[source]} for source in source_values],
            hide_index=True,
            use_container_width=True,
            column_config={
                "Fuente": st.column_config.TextColumn("Fuente", width="medium"),
                "Estado": st.column_config.TextColumn("Estado", width="large"),
            },
        )
        for source, value in source_values.items():
            _render_source_details(source, value)

        if st.button("Crear informe PDF local", key="create_pdf"):
            try:
                legacy_result = {
                    source: value.to_legacy() if isinstance(value, SourceResult) else value
                    for source, value in result.items()
                }
                pdf_path = _create_pdf(kind, normalized_target, legacy_result)
                st.session_state["generated_pdf"] = {
                    "analysis_key": (kind, normalized_target),
                    "path": pdf_path,
                }
                st.success("Informe generado.")
            except Exception as error:
                st.error(f"No se pudo generar el informe ({type(error).__name__}).")

        generated_pdf = st.session_state.get("generated_pdf")
        if (
            generated_pdf
            and generated_pdf.get("analysis_key") == (kind, normalized_target)
            and Path(generated_pdf["path"]).is_file()
        ):
            pdf_path = Path(generated_pdf["path"])
            st.download_button(
                "Descargar informe PDF",
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf",
                key="download_current_pdf",
            )
    elif saved:
        st.info(
            f"El resultado anterior corresponde a {saved['kind']} y a {saved['target']}, "
            "o a otra selección de fuentes. Pulsa «Analizar» para actualizarlo."
        )
    else:
        st.info("Los resultados aparecerán aquí después de ejecutar un análisis.")


def render_configuration_tab() -> None:
    st.subheader("Configuración de fuentes")
    st.write(
        "Las claves se leen desde el entorno o desde un archivo .env local. "
        "Esta pantalla solo muestra si cada clave está presente; no revela ni edita secretos."
    )
    st.dataframe(
        Settings.from_environment().api_key_status(),
        hide_index=True,
        use_container_width=True,
    )
    st.caption(
        "Las fuentes que no tengan clave devolverán su propio aviso; las demás "
        "seguirán ejecutándose. Reinicia la app después de cambiar el archivo .env."
    )

    st.markdown("#### Herramientas opcionales")
    tool_rows = [
        {"Herramienta": name, "Estado": "Disponible en PATH" if installed else "No encontrada en PATH"}
        for name, installed in optional_tool_status().items()
    ]
    st.dataframe(tool_rows, hide_index=True, use_container_width=True)

    key_status = harvester_key_file_status()
    key_labels = {
        "valid": ("Correcto", "YAML válido"),
        "missing": ("No encontrado", "archivo api-keys.yaml no encontrado"),
        "invalid_yaml": ("Revisar", "YAML con sintaxis inválida"),
        "invalid_structure": ("Revisar", "estructura YAML inesperada"),
        "unreadable": ("Revisar", "archivo no legible"),
    }
    label, description = key_labels.get(key_status, ("Revisar", "estado desconocido"))
    st.write(f"**theHarvester API keys — {label}:** {description}")
    st.caption(
        "Se comprueba localmente la estructura YAML, sin mostrar valores de claves. "
        "theHarvester obtiene sus claves de api-keys.yaml, no del .env de InfoHunter."
    )


def render_reports_tab() -> None:
    st.subheader("Informes locales")
    st.caption("Los PDFs se guardan en la carpeta reports del proyecto.")
    if not REPORTS_DIR.exists():
        st.info("Todavía no hay informes generados.")
        return

    pdfs = sorted(
        (
            path for path in REPORTS_DIR.glob("*.pdf")
            if path.is_file() and not path.is_symlink()
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not pdfs:
        st.info("Todavía no hay informes PDF.")
        return

    st.warning(
        "Revisa los informes antiguos: versiones previas podían incluir datos de "
        "credenciales en claro."
    )
    for pdf_path in pdfs:
        with st.container(border=True):
            col_name, col_download, col_delete = st.columns([4, 1, 1])
            col_name.write(pdf_path.name)
            col_download.download_button(
                "Descargar",
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf",
                key=f"download_{pdf_path.name}",
                use_container_width=True,
            )
            if col_delete.button(
                "Eliminar",
                key=f"delete_{pdf_path.name}",
                use_container_width=True,
            ):
                try:
                    resolved_path = pdf_path.resolve(strict=True)
                    if resolved_path.parent != REPORTS_DIR.resolve() or pdf_path.is_symlink():
                        raise ValueError("Ruta del informe no válida.")
                    resolved_path.unlink()
                    st.rerun()
                except (OSError, ValueError) as error:
                    st.error(f"No se pudo eliminar el informe ({type(error).__name__}).")
>>>>>>> origin/main
