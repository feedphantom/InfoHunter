"""Streamlit dashboard sections for InfoHunter."""

import json
import os
import sqlite3
import time
from datetime import datetime
from pathlib import Path

import streamlit as st

from i18n import translate as tr
from osint import domain_analyzer, email_analyzer, report_generator, username_analyzer
from osint.config import API_KEYS, Settings, save_api_keys
from osint.input_validation import validate_target
from osint.news import (
    fetch_public_advisory_feeds,
    filter_public_advisories,
    search_news,
)
from osint.ransomwhere import fetch_recent_victims, search_recent_victims
from osint.result_status import source_status
from osint.results import SourceResult
from osint.tlp import DEFAULT_TLP, TLP_LEVELS
from osint.tool_status import harvester_key_file_status, optional_tool_status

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
        "certificates_crtsh", "hunter", "theharvester", "wayback",
        "shodan", "virustotal",
    ],
    "Email": ["gravatar_profile", "openpgp_key", "github_email", "disposable_domain",
              "email_dns", "hibp", "breachdirectory", "intelx"],
    "Usuario": ["github_profile", "gitlab_profile", "keybase_profile",
                "whatsmyname_profiles", "sherlock_profiles", "maigret_profiles"],
}
METADATA_KEYS = {"email", "username", "domain"}


def _create_pdf(kind: str, target: str, result: dict, language: str = "es", tlp: str | None = None, consulted_at: str | None = None) -> str:
    if kind == "Usuario":
        return report_generator.generate_osint_pdf_username(
            target,
            result.get("sherlock_profiles", []),
            result.get("maigret_profiles", []),
            output_dir=str(REPORTS_DIR), language=language, tlp=tlp,
            consulted_at=consulted_at,
        )
    if kind == "Email":
        return report_generator.generate_osint_pdf_email(
            target,
            result.get("hibp", {}),
            result.get("breachdirectory", {}),
            result.get("holehe", []),
            result.get("intelx", {}),
            output_dir=str(REPORTS_DIR), language=language, tlp=tlp,
            consulted_at=consulted_at,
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
        language=language, tlp=tlp, consulted_at=consulted_at,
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


def _snapshot_lines(values, limit=50):
    lines = [f"- `{value}`" for value in values[:limit]]
    if len(values) > limit:
        lines.append(tr("y {count} más").format(count=len(values) - limit))
    return lines


def _render_domain_snapshot(snapshot_info) -> None:
    """Show the local snapshot diff captured when this analysis ran."""
    if not isinstance(snapshot_info, dict):
        return
    st.markdown(f"#### {tr('Cambios desde el último análisis')}")
    if not snapshot_info.get("saved"):
        reason = snapshot_info.get("reason")
        if reason == "disabled":
            st.caption(tr("Los snapshots locales de dominio están desactivados (INFOHUNTER_DOMAIN_SNAPSHOTS=0)."))
        elif reason == "no_comparable_data":
            st.caption(tr("No se guardó snapshot: este análisis no produjo subdominios, DNS ni certificados comparables."))
        else:
            st.warning(tr("No se pudo guardar el snapshot local de dominio; el resultado sigue disponible."))
        return
    diff = snapshot_info.get("diff")
    if not diff:
        counts = snapshot_info.get("counts") or {}
        st.info(tr("Primer snapshot local guardado para este dominio ({subdomains} subdominios, {certificates} certificados). El próximo análisis mostrará los cambios.").format(
            subdomains=counts.get("subdomains", 0),
            certificates=counts.get("certificates", 0),
        ))
        return
    st.caption(tr("Comparado con el snapshot del {date}. Solo se comparan las secciones disponibles en ambos análisis.").format(
        date=diff.get("previous_at") or snapshot_info.get("previous_at") or ""))
    if diff.get("not_comparable"):
        st.caption(tr("Sin comparar por falta de datos en uno de los análisis: {sections}.").format(
            sections=", ".join(diff["not_comparable"])))
    if any((diff.get("source_sets_differ") or {}).values()):
        st.caption(tr("Ojo: las fuentes seleccionadas difieren entre análisis; parte del cambio puede deberse a la selección, no al dominio."))
    if not diff.get("has_changes"):
        st.success(tr("Sin cambios en subdominios, DNS ni certificados desde el último análisis."))
        return
    subdomains = diff.get("subdomains") or {}
    if subdomains.get("added") or subdomains.get("removed"):
        st.markdown(f"**{tr('Subdominios')}**")
        if subdomains.get("added"):
            st.markdown(tr("Nuevos ({count}):").format(count=len(subdomains["added"])))
            st.markdown("\n".join(_snapshot_lines(subdomains["added"])))
        if subdomains.get("removed"):
            st.markdown(tr("Ya no aparecen ({count}):").format(count=len(subdomains["removed"])))
            st.markdown("\n".join(_snapshot_lines(subdomains["removed"])))
    dns_changes = diff.get("dns") or {}
    if dns_changes:
        st.markdown(f"**{tr('Registros DNS cambiados')}**")
        for record_type, change in dns_changes.items():
            st.markdown(f"**{record_type}**")
            for value in change.get("added", [])[:50]:
                st.markdown(f"- `+ {value}`")
            for value in change.get("removed", [])[:50]:
                st.markdown(f"- `- {value}`")
    certificates = diff.get("certificates") or {}

    def certificate_label(certificate):
        names = ", ".join(certificate.get("names") or []) or certificate.get("common_name") or ""
        return tr("{names} · caduca {date} · {issuer}").format(
            names=names, date=certificate.get("not_after") or "",
            issuer=certificate.get("issuer_name") or "")

    if certificates.get("new") or certificates.get("expired") or certificates.get("removed"):
        st.markdown(f"**{tr('Certificados (crt.sh)')}**")
        if certificates.get("new"):
            st.markdown(tr("Nuevos ({count}):").format(count=len(certificates["new"])))
            st.markdown("\n".join(_snapshot_lines(
                [certificate_label(item) for item in certificates["new"]])))
        if certificates.get("expired"):
            st.markdown(tr("Caducados desde el último análisis ({count}):").format(
                count=len(certificates["expired"])))
            st.markdown("\n".join(_snapshot_lines(
                [certificate_label(item) for item in certificates["expired"]])))
        if certificates.get("removed"):
            st.markdown(tr("Ya no aparecen ({count}):").format(
                count=len(certificates["removed"])))
            st.markdown("\n".join(_snapshot_lines(
                [certificate_label(item) for item in certificates["removed"]])))
    st.caption(tr("Un cambio refleja lo que devolvieron las fuentes seleccionadas; verifica el contexto antes de atribuirlo a un cambio real del dominio."))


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
            default=[source for source in SOURCE_OPTIONS[kind]
                     if source != "whatsmyname_profiles"],
            key=f"analysis_sources_{kind}",
            help=tr("Solo se consultarán las fuentes seleccionadas."),
        )
        st.caption(tr('Sin clave: GitHub/GitLab/Keybase reciben el username; Gravatar solo el hash MD5 del correo (nunca en claro); keys.openpgp.org y la búsqueda de GitHub reciben el correo; los dominios desechables se comparan en local contra una lista descargada y MX/SPF/DMARC solo envía el dominio. WhatsMyName (no seleccionado por defecto) envía el username como página de perfil a hasta 150 sitios del dataset público, con concurrencia acotada; no registra cuentas ni dispara recuperaciones. Un username coincidente no prueba identidad.'))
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
                    # Cross-enrichment is captured before analysis/indexing so
                    # this run's own findings never count as prior mentions.
                    from hunter_bridge import find_prior_mentions
                    prior_mentions = find_prior_mentions(normalized_target)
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
                    # Snapshot once, when the analysis runs: reruns must not
                    # append duplicates or diff the analysis against itself.
                    # Local, deletable query history for every kind
                    # (domain snapshots below stay the detailed view).
                    query_history = None
                    try:
                        from osint.query_history import record_query
                        query_history = record_query(
                            kind, normalized_target, result,
                            selected_sources=list(selected_sources))
                    except Exception as error:  # noqa: BLE001
                        query_history = {"saved": False, "reason": "error",
                                         "error": type(error).__name__}
                    domain_snapshot = None
                    if kind == "Dominio":
                        try:
                            from osint.domain_snapshots import record_snapshot
                            domain_snapshot = record_snapshot(normalized_target, result)
                        except Exception as error:  # noqa: BLE001 - keep result usable
                            domain_snapshot = {"saved": False, "reason": "error",
                                               "error": type(error).__name__}
                    st.session_state["analysis_result"] = {
                        "kind": kind,
                        "target": normalized_target,
                        "selected_sources": list(selected_sources),
                        "result": result,
                        "started_at": started_at.isoformat(timespec="seconds"),
                        "cross_enrichment": prior_mentions,
                        "domain_snapshot": domain_snapshot,
                        "query_history": query_history,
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

        export_tlp = st.selectbox(
            tr("Clasificación TLP de la exportación"), TLP_LEVELS,
            index=TLP_LEVELS.index(DEFAULT_TLP), key="analysis_export_tlp",
            help=tr("Se imprime en el PDF, en los metadatos del PDF y del bundle y como marking definition en STIX. Es una instrucción de compartición, no un control técnico: el fichero no va cifrado."))
        from hunter_bridge import find_prior_mentions, render_prior_mentions
        from osint.bundles import analysis_bundle
        bundle = analysis_bundle(kind, normalized_target, result, saved.get("started_at"), tlp=export_tlp)
        mentions = saved.get("cross_enrichment")
        if mentions is None:  # Result saved before cross-enrichment existed.
            mentions = find_prior_mentions(
                normalized_target,
                exclude={("InfoHunter", finding["id"]) for finding in bundle.get("findings", [])},
            )
        render_prior_mentions(normalized_target, mentions,
                              language=st.session_state.get("ui_language", "es"))
        if kind == "Dominio":
            _render_domain_snapshot(saved.get("domain_snapshot"))
        _render_query_history_summary(saved.get("query_history"))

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

        from hunter_bridge import index_bundle, render_case_handoff
        if bundle.get("findings"):
            try:
                index_bundle(bundle)
            except (OSError, ValueError, sqlite3.Error):
                st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
            render_case_handoff(bundle, key="infohunter_analysis", language=st.session_state.get("ui_language", "es"))
            st.download_button(tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2), file_name="infohunter-osint.hunter.json", mime="application/json", key="analysis_bundle_download")
            from osint.stix_export import export_stix
            st.download_button(tr("Descargar STIX 2.1"), export_stix(bundle, tlp=export_tlp), file_name="infohunter-osint.stix.json", mime="application/stix+json", key="analysis_stix_download")
            st.caption(tr("STIX 2.1 para herramientas CTI: identidad, informe, observables e indicadores de tipo «unknown» sin afirmar que sean maliciosos; todos los hallazgos quedan etiquetados como sin verificar, sin atribución automática ni claves de proveedor."))
            from osint.misp_export import export_misp
            st.download_button(tr("Descargar MISP"), export_misp(bundle), file_name="infohunter-osint.misp.json", mime="application/json", key="analysis_misp_download")
            st.caption(tr("Evento MISP sin publicar, distribución «solo tu organización», nivel de amenaza sin definir y atributos sin marcar para IDS: revísalo en MISP antes de compartirlo; nada afirma maliciosidad ni atribución."))

        report_language = st.selectbox(
            tr("Idioma del informe PDF"),
            ["es", "en"],
            index=0 if st.session_state.get("ui_language", "es") == "es" else 1,
            format_func=lambda value: "Español" if value == "es" else "English",
            key="report_language",
        )

        if st.button(tr("Crear informe PDF local"), key="create_pdf"):
            try:
                legacy_result = {
                    source: value.to_legacy() if isinstance(value, SourceResult) else value
                    for source, value in result.items()
                }
                pdf_path = _create_pdf(
                    kind, normalized_target, legacy_result,
                    language=report_language, tlp=export_tlp,
                    consulted_at=saved.get("started_at"),
                )
                st.session_state["generated_pdf"] = {
                    "analysis_key": (kind, normalized_target, report_language, export_tlp),
                    "path": pdf_path,
                }
                st.success(tr("Informe generado."))
            except Exception as error:
                st.error(tr("No se pudo generar el informe ({error}).").format(error=type(error).__name__))

        generated_pdf = st.session_state.get("generated_pdf")
        if (
            generated_pdf
            and generated_pdf.get("analysis_key") == (kind, normalized_target, report_language, export_tlp)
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


def _render_query_history_summary(history_info) -> None:
    if not isinstance(history_info, dict):
        return
    if not history_info.get("saved"):
        if history_info.get("reason") == "disabled":
            st.caption(tr("El historial local de consultas está desactivado (INFOHUNTER_QUERY_HISTORY=0)."))
        elif history_info.get("reason") == "error":
            st.warning(tr("No se pudo guardar la consulta en el historial local; el resultado sigue disponible."))
        return
    diff = history_info.get("diff")
    if not diff:
        st.caption(tr("Consulta guardada en el historial local. El próximo análisis del mismo indicador mostrará los cambios; puedes borrarla en Historial."))
        return
    if not diff.get("has_changes"):
        st.caption(tr("Sin cambios frente a la consulta anterior del historial local ({date}).").format(date=diff.get("previous_at") or ""))
        return
    added = sum(len(v["added"]) for v in diff["per_source"].values())
    removed = sum(len(v["removed"]) for v in diff["per_source"].values())
    st.info(tr("Cambios frente a la consulta anterior ({date}): {added} dato(s) nuevos y {removed} que ya no aparecen. Detalle y borrado en Historial.").format(
        date=diff.get("previous_at") or "", added=added, removed=removed))


def _sync_history_index_quietly() -> None:
    """Best-effort ghost cleanup after a history deletion.

    Deleting from the local history must also retire the entry from
    the shared search index; a failure here never blocks the delete
    (the suite refresh/prune applies the same keep-set later).
    """
    try:
        from osint.history_index import sync_history_index
        sync_history_index()
    except Exception:  # noqa: BLE001 - deletion already succeeded
        pass


def render_history_tab() -> None:
    """Recent local queries: compare two entries, delete entries/history."""
    st.subheader(tr("Historial local de consultas"))
    st.caption(tr(
        "Consultas recientes de dominio, correo, usuario e IP guardadas "
        "solo en este equipo (hechos acotados por fuente, sin claves). "
        "Puedes comparar dos análisis del mismo indicador y borrar una "
        "consulta, un indicador o todo el historial. Un cambio refleja lo "
        "que devolvieron las fuentes seleccionadas; una coincidencia de "
        "usuario o correo no prueba identidad."))
    from osint.query_history import (
        clear_history,
        compare_entries,
        delete_entry,
        delete_indicator,
        list_entries,
    )
    try:
        entries = list_entries(limit=200)
    except Exception as error:  # noqa: BLE001
        st.warning(tr("No se pudo leer el historial local ({error}).").format(error=type(error).__name__))
        return
    if not entries:
        st.info(tr("Todavía no hay consultas en el historial local."))
        return
    kind_labels = {"domain": tr("Dominio"), "email": tr("Email"),
                   "username": tr("Usuario"), "ip": "IP"}
    st.dataframe(
        [{tr("Fecha"): entry.get("observed_at", ""),
          tr("Tipo"): kind_labels.get(entry.get("kind"), entry.get("kind")),
          tr("Indicador"): entry.get("target", ""),
          tr("Fuentes"): ", ".join(sorted((entry.get("sources") or {}).keys())),
          tr("Datos"): entry.get("fact_count", 0)}
         for entry in entries],
        hide_index=True, width="stretch")
    by_id = {entry["id"]: entry for entry in entries}

    def entry_label(entry_id):
        entry = by_id[entry_id]
        return (f"{entry.get('observed_at', '')} · "
                f"{kind_labels.get(entry.get('kind'), entry.get('kind'))} · "
                f"{entry.get('target', '')}")

    st.markdown(f"#### {tr('Comparar dos consultas')}")
    indicators = {}
    for entry in entries:
        indicators.setdefault((entry.get("kind"), entry.get("target")),
                              []).append(entry)
    comparable = {key: value for key, value in indicators.items()
                  if len(value) >= 2}
    if not comparable:
        st.caption(tr("Analiza dos veces el mismo indicador para poder comparar."))
    else:
        choice = st.selectbox(
            tr("Indicador"), list(comparable),
            format_func=lambda key: f"{kind_labels.get(key[0], key[0])} · {key[1]}",
            key="history_indicator")
        options = [entry["id"] for entry in comparable[choice]]
        col_a, col_b = st.columns(2)
        first = col_a.selectbox(tr("Consulta anterior"), options,
                                index=min(1, len(options) - 1),
                                format_func=entry_label,
                                key="history_first")
        second = col_b.selectbox(tr("Consulta posterior"), options,
                                 index=0, format_func=entry_label,
                                 key="history_second")
        if first == second:
            st.caption(tr("Elige dos consultas distintas."))
        else:
            older, newer = sorted(
                (by_id[first], by_id[second]),
                key=lambda entry: entry.get("observed_at", ""))
            diff = compare_entries(older, newer)
            if diff["source_sets_differ"]:
                st.warning(tr("Las fuentes seleccionadas difieren entre consultas; parte del cambio puede deberse a la selección. Las fuentes presentes en una sola consulta no se comparan."))
            if not diff["has_changes"]:
                st.success(tr("Sin cambios en las fuentes comparables."))
            for source, changes in diff["per_source"].items():
                with st.expander(source):
                    if changes["added"]:
                        st.markdown(tr("Nuevos ({count}):").format(count=len(changes["added"])))
                        st.markdown("\n".join(_snapshot_lines(changes["added"])))
                    if changes["removed"]:
                        st.markdown(tr("Ya no aparecen ({count}):").format(count=len(changes["removed"])))
                        st.markdown("\n".join(_snapshot_lines(changes["removed"])))
            st.caption(tr("Un cambio refleja lo que devolvieron las fuentes seleccionadas; verifica el contexto antes de atribuirlo a un cambio real."))
    st.markdown(f"#### {tr('Indexar historial en el buscador global')}")
    st.caption(tr(
        "Indexa las consultas guardadas (hechos acotados, sin claves) "
        "en el índice compartido de la suite y retira del índice las "
        "consultas ya borradas. Todo local, sin red."))
    if st.button(tr("Indexar historial en el buscador global"),
                 key="history_index_sync"):
        try:
            from osint.history_index import sync_history_index
            report = sync_history_index()
            st.success(tr(
                "Historial indexado: {indexed} consulta(s), {removed} "
                "fantasma(s) retirado(s) del índice.").format(
                    indexed=report["indexed"], removed=report["removed"]))
        except Exception as error:  # noqa: BLE001 - keep history usable
            st.warning(tr(
                "No se pudo indexar el historial ({error}); el historial "
                "local no se ha tocado.").format(
                    error=type(error).__name__))
    st.markdown(f"#### {tr('Borrar historial')}")
    selected = st.selectbox(tr("Consulta"), list(by_id),
                            format_func=entry_label, key="history_delete")
    col_a, col_b, col_c = st.columns(3)
    if col_a.button(tr("Borrar esta consulta"), key="history_delete_one"):
        if delete_entry(selected):
            _sync_history_index_quietly()
            st.success(tr("Consulta borrada del historial local."))
            st.rerun()
    entry = by_id[selected]
    if col_b.button(tr("Borrar este indicador"), key="history_delete_indicator"):
        if delete_indicator(entry.get("kind"), entry.get("target")):
            _sync_history_index_quietly()
            st.success(tr("Historial del indicador borrado."))
            st.rerun()
    confirm = st.checkbox(tr("Confirmo borrar todo el historial local"),
                          key="history_clear_confirm")
    if col_c.button(tr("Borrar todo"), key="history_clear",
                    disabled=not confirm):
        removed = clear_history()
        _sync_history_index_quietly()
        st.success(tr("Historial local borrado ({count} archivo(s)).").format(count=removed))
        st.rerun()


def render_configuration_tab() -> None:
    st.subheader(tr("Configuración de fuentes y API keys"))
    from osint.public_sources import PUBLIC_SOURCE_CATALOG
    st.caption(tr("Fuentes públicas sin clave: se consultan al analizar; cada una recibe solo el dato indicado en Análisis (dominio, username, correo o su hash, según la fuente)."))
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


def render_cti_import_tab() -> None:
    """Preview a third-party STIX 2.1 / MISP file as an unverified bundle."""
    st.subheader(tr("Importar STIX 2.1 / MISP"))
    st.caption(tr("Lee un bundle STIX 2.1 o un evento MISP de terceros en local (máximo 10 MB) y lo convierte a hunter.bundle/v1 para revisarlo o enviarlo a un expediente de CaseHunter. Todo entra sin verificar y con confianza sin valorar, diga lo que diga el archivo: la confianza STIX y los to_ids/distribución MISP solo quedan como procedencia. Se redactan rutas locales y valores con pinta de credencial; no se descargan URLs, no se importan adjuntos MISP y ningún nombre de actor o malware se convierte en atribución."))
    upload = st.file_uploader(
        tr("Archivo STIX 2.1 o MISP (JSON) · máximo 10 MB"),
        type=["json"], key="cti_import_upload")
    if upload is None:
        return
    raw = upload.getvalue()
    if len(raw) > 10 * 1024 * 1024:
        st.error(tr("El archivo supera 10 MB."))
        return
    from osint.cti_import import parse_cti_import
    try:
        imported = parse_cti_import(raw, upload.name)
    except ValueError as error:
        st.error(str(error))
        return
    bundle, stats = imported["bundle"], imported["stats"]
    st.caption(tr("Formato detectado: {format} · {objects} objetos/atributos · {findings} hallazgos · {entities} entidades · {redactions} redacciones").format(
        format=imported["format"], objects=stats["objects"],
        findings=stats["findings"], entities=stats["entities"],
        redactions=stats["redactions"]))
    if stats["skipped"]:
        st.caption(tr("Omitidos: {skipped}").format(skipped=stats["skipped"]))
    for warning in imported["warnings"]:
        st.warning(warning)
    if bundle.get("entities"):
        st.dataframe(
            [{tr("Tipo"): entity["type"], tr("Valor"): entity["value"],
              tr("Etiqueta / procedencia"): entity.get("label", "")}
             for entity in bundle["entities"][:200]],
            hide_index=True, width="stretch")
    if bundle.get("findings"):
        st.dataframe(
            [{tr("Título"): finding["title"], tr("Fuente"): finding["source"],
              tr("Observado"): finding["observed_at"],
              tr("Entidades"): "; ".join(finding["entity_values"][:5])}
             for finding in bundle["findings"][:200]],
            hide_index=True, width="stretch")
    st.warning(tr("Previsualización sin verificar: revisa la procedencia de cada hallazgo antes de enviarlo a un expediente o actuar sobre un indicador."))
    from hunter_bridge import index_bundle, render_case_handoff
    if bundle.get("findings"):
        try:
            index_bundle(bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
        render_case_handoff(bundle, key="infohunter_cti_import",
                            language=st.session_state.get("ui_language", "es"))
    st.download_button(
        tr("Descargar hunter.bundle/v1"),
        json.dumps(bundle, ensure_ascii=False, indent=2),
        file_name="infohunter-cti-import.hunter.json",
        mime="application/json", key="cti_import_bundle_download")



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
    export_tlp = st.selectbox(
        tr("Clasificación TLP de la exportación"), TLP_LEVELS,
        index=TLP_LEVELS.index(DEFAULT_TLP), key="exposure_export_tlp",
        help=tr("Se imprime en el PDF, en los metadatos del PDF y del bundle y como marking definition en STIX. Es una instrucción de compartición, no un control técnico: el fichero no va cifrado."))
    from hunter_bridge import index_bundle, render_case_handoff
    from osint.bundles import exposure_bundle
    bundle = exposure_bundle(result, tlp=export_tlp)
    if bundle.get("findings"):
        try:
            index_bundle(bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
        render_case_handoff(bundle, key="infohunter_public_exposure", language=st.session_state.get("ui_language", "es"))
        st.download_button(tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2), file_name="infohunter-exposicion.hunter.json", mime="application/json", key="exposure_bundle_download")
        from osint.stix_export import export_stix
        st.download_button(tr("Descargar STIX 2.1"), export_stix(bundle, tlp=export_tlp), file_name="infohunter-exposicion.stix.json", mime="application/stix+json", key="exposure_stix_download")
        st.caption(tr("STIX 2.1 para herramientas CTI: identidad, informe, observables e indicadores de tipo «unknown» sin afirmar que sean maliciosos; todos los hallazgos quedan etiquetados como sin verificar, sin atribución automática ni claves de proveedor."))
        from osint.misp_export import export_misp
        st.download_button(tr("Descargar MISP"), export_misp(bundle), file_name="infohunter-exposicion.misp.json", mime="application/json", key="exposure_misp_download")
        st.caption(tr("Evento MISP sin publicar, distribución «solo tu organización», nivel de amenaza sin definir y atributos sin marcar para IDS: revísalo en MISP antes de compartirlo; nada afirma maliciosidad ni atribución."))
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
