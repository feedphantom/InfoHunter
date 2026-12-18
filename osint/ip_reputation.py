"""Explicit public-IP lookups with result-only suite handoff."""
from __future__ import annotations

import ipaddress
import json
import sqlite3

import streamlit as st

from i18n import translate as tr
from osint.config import Settings


def public_ip(value: str) -> str:
    """Normalize one exact public IP without DNS resolution or network access."""
    value = value.strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(tr("Introduce una dirección IPv4 o IPv6 válida, sin URL ni nombre de host.")) from None
    if "%" in value or not address.is_global or address.is_multicast:
        raise ValueError(tr("Solo se admiten IP públicas; no se consultan direcciones privadas, locales, reservadas ni multicast."))
    return str(address)


def render_ip_reputation_tab() -> None:
    st.subheader(tr("Reputación de IP pública"))
    st.caption(tr("AbuseIPDB aporta reportes comunitarios y puntuación de confianza de abuso. Configura su clave en Configuración → AbuseIPDB. RIPEstat y BGPView aportan prefijo/ASN y Shodan InternetDB puertos, CPE y vulnerabilidades observados, sin clave. La consulta sale a internet solo al pulsar el botón de la fuente elegida."))
    st.caption(tr("Una puntuación baja o cero reportes no garantiza que una IP sea segura; estos datos no identifican al atacante."))
    value = st.text_input(tr("Dirección IP pública (IPv4 o IPv6)"), placeholder="1.1.1.1", max_chars=64, key="ip_reputation_target")
    target = None
    if not value.strip():
        st.info(tr("Introduce una IP pública para elegir la fuente y consultar su contexto."))
    else:
        try:
            target = public_ip(value)
        except ValueError as error:
            st.error(str(error))

    if target:
        from hunter_bridge import find_prior_mentions, render_prior_mentions
        from hunter_osint import lookup_bundle, render_enrichment

        # Local cross-enrichment before any provider query; this session's own
        # findings for the IP are excluded so they never warn about themselves.
        own_ids = {
            ("InfoHunter", finding["id"])
            for bundle in st.session_state.get("ip_reputation_results", {}).values()
            for finding in bundle.get("findings", [])
            if finding.get("entity_values") == [target]
        }
        render_prior_mentions(target, find_prior_mentions(target, exclude=own_ids),
                              language=st.session_state.get("ui_language", "es"))

        def remember_finding(finding):
            # The adapter returns an allowlisted result, never request headers or keys.
            validated = lookup_bundle(finding)
            if not validated["findings"] or validated["findings"][0].get("entity_values") != [target]:
                raise ValueError("IP lookup returned a different indicator")
            results = st.session_state.setdefault("ip_reputation_results", {})
            results[finding["id"]] = validated
            # Local, deletable query history (same store as analyses).
            try:
                from osint.query_history import record_query
                record_query("ip", target,
                             {finding.get("source", "ip"): finding})
            except Exception:  # noqa: BLE001 - history must not break lookup
                pass
            while len(results) > 50:
                results.pop(next(iter(results)))

        render_enrichment(
            [target], key="infohunter_ip", language=st.session_state.get("ui_language", "es"),
            api_key=Settings.from_environment().api_key("ABUSEIPDB_API_KEY"),
            abusech_key=Settings.from_environment().api_key("ABUSECH_AUTH_KEY"),
            on_finding=remember_finding,
        )
        saved = [bundle for bundle in st.session_state.get("ip_reputation_results", {}).values()
                 if bundle["findings"][0].get("entity_values") == [target]]
        if saved:
            _render_result_bundle(saved, target, "ip", "infohunter_ip")
    render_indicator_section()


def _render_result_bundle(saved, target, entity_type, key_prefix):
    from hunter_bridge import index_bundle, render_case_handoff
    from hunter_common import make_bundle
    try:
        findings = [finding for bundle in saved for finding in bundle["findings"]]
        bundle = make_bundle("InfoHunter", findings,
                             [{"type": entity_type, "value": target, "label": target}])
    except (ValueError, KeyError, TypeError):
        st.error(tr("No se pudo preparar el resultado para el expediente; el contexto sigue disponible arriba."))
        return
    try:
        index_bundle(bundle)
    except (OSError, ValueError, sqlite3.Error):
        st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
    render_case_handoff(bundle, key=key_prefix + "_handoff",
                        language=st.session_state.get("ui_language", "es"))
    st.download_button(
        tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2),
        file_name=f"{key_prefix.replace('_', '-')}.hunter.json", mime="application/json",
        key=key_prefix + "_bundle_download",
    )
    from osint.stix_export import export_stix
    st.download_button(
        tr("Descargar STIX 2.1"), export_stix(bundle),
        file_name=f"{key_prefix.replace('_', '-')}.stix.json", mime="application/stix+json",
        key=key_prefix + "_stix_download",
    )
    st.caption(tr("STIX 2.1 para herramientas CTI: identidad, informe, observables e indicadores de tipo «unknown» sin afirmar que sean maliciosos; todos los hallazgos quedan etiquetados como sin verificar, sin atribución automática ni claves de proveedor."))


def render_indicator_section() -> None:
    """URL/domain/hash checks against abuse.ch feeds and OpenPhish."""
    st.divider()
    st.subheader(tr("Indicador URL, dominio o hash"))
    st.caption(tr("Comprueba el indicador contra URLhaus y ThreatFox de abuse.ch (Auth-Key gratuita en Configuración) y contra el feed público de OpenPhish, que se descarga y se compara en local sin enviar la URL. La URL nunca se visita."))
    value = st.text_input(tr("URL http/https, dominio o hash MD5/SHA-256"),
                          placeholder="https://example.com/path", max_chars=2048,
                          key="indicator_target")
    if not value.strip():
        st.info(tr("Introduce un indicador para elegir la fuente y consultarlo."))
        return
    from hunter_osint import indicator_kind, lookup_bundle, query_spec, render_enrichment
    try:
        kind = indicator_kind(value.strip())
        # Normalize through a provider that accepts every kind, so the value
        # shown, queried and bundled is the same exact indicator.
        target, _ = query_spec("threatfox", value.strip())
    except ValueError:
        st.error(tr("Indicador no válido: usa una URL http/https sin credenciales, un dominio o un hash MD5/SHA-1/SHA-256."))
        return

    def remember_finding(finding):
        validated = lookup_bundle(finding)
        if not validated["findings"] or validated["findings"][0].get("entity_values") != [target]:
            raise ValueError("Indicator lookup returned a different indicator")
        results = st.session_state.setdefault("indicator_results", {})
        results[finding["id"]] = validated
        while len(results) > 50:
            results.pop(next(iter(results)))

    render_enrichment(
        [target], key="infohunter_indicator",
        language=st.session_state.get("ui_language", "es"),
        api_key=Settings.from_environment().api_key("ABUSEIPDB_API_KEY"),
        abusech_key=Settings.from_environment().api_key("ABUSECH_AUTH_KEY"),
        on_finding=remember_finding,
    )
    saved = [bundle for bundle in st.session_state.get("indicator_results", {}).values()
             if bundle["findings"][0].get("entity_values") == [target]]
    if saved:
        _render_result_bundle(saved, target, kind, "infohunter_indicator")
