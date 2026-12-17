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
    st.caption(tr("AbuseIPDB aporta reportes comunitarios y puntuación de confianza de abuso. Configura su clave en Configuración → AbuseIPDB. RIPEstat aporta prefijo y ASN sin clave. La consulta se realiza únicamente al pulsar el botón del proveedor."))
    st.caption(tr("Una puntuación baja o cero reportes no garantiza que una IP sea segura; estos datos no identifican al atacante."))
    value = st.text_input(tr("Dirección IP pública (IPv4 o IPv6)"), placeholder="1.1.1.1", max_chars=64, key="ip_reputation_target")
    if not value.strip():
        st.info(tr("Introduce una IP pública para elegir la fuente y consultar su contexto."))
        return
    try:
        target = public_ip(value)
    except ValueError as error:
        st.error(str(error))
        return

    from hunter_common import make_bundle
    from hunter_bridge import (
        find_prior_mentions, index_bundle, render_case_handoff,
        render_prior_mentions,
    )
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
        while len(results) > 50:
            results.pop(next(iter(results)))

    render_enrichment(
        [target], key="infohunter_ip", language=st.session_state.get("ui_language", "es"),
        api_key=Settings.from_environment().api_key("ABUSEIPDB_API_KEY"), on_finding=remember_finding,
    )
    saved = [bundle for bundle in st.session_state.get("ip_reputation_results", {}).values()
             if bundle["findings"][0].get("entity_values") == [target]]
    if not saved:
        return
    try:
        findings = [finding for bundle in saved for finding in bundle["findings"]]
        bundle = make_bundle("InfoHunter", findings, [{"type": "ip", "value": target, "label": target}])
    except (ValueError, KeyError, TypeError):
        st.error(tr("No se pudo preparar el resultado para el expediente; el contexto sigue disponible arriba."))
        return
    try:
        index_bundle(bundle)
    except (OSError, ValueError, sqlite3.Error):
        st.warning(tr("No se pudo actualizar el índice compartido; el resultado sigue disponible."))
    render_case_handoff(bundle, key="infohunter_ip_handoff", language=st.session_state.get("ui_language", "es"))
    st.download_button(
        tr("Descargar hunter.bundle/v1"), json.dumps(bundle, ensure_ascii=False, indent=2),
        file_name="infohunter-ip.hunter.json", mime="application/json", key="ip_reputation_bundle_download",
    )
    from osint.stix_export import export_stix
    st.download_button(
        tr("Descargar STIX 2.1"), export_stix(bundle),
        file_name="infohunter-ip.stix.json", mime="application/stix+json", key="ip_reputation_stix_download",
    )
    st.caption(tr("STIX 2.1 para herramientas CTI: identidad, informe, observables e indicadores de tipo «unknown» sin afirmar que sean maliciosos; todos los hallazgos quedan etiquetados como sin verificar, sin atribución automática ni claves de proveedor."))
