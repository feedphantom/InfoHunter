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


def _provider_keys() -> dict:
    """Configured opt-in keys; values stay in memory and are never shown."""
    settings = Settings.from_environment()
    return {
        "virustotal": settings.api_key("VT_API_KEY"),
        "urlscan_search": settings.api_key("URLSCAN_API_KEY"),
        "circl_pdns": (settings.api_key("CIRCL_PDNS_USERNAME"),
                       settings.api_key("CIRCL_PDNS_PASSWORD")),
    }


def render_ip_reputation_tab() -> None:
    st.subheader(tr("Reputación de IP pública"))
    st.caption(tr("AbuseIPDB aporta reportes comunitarios y puntuación de confianza de abuso. Configura su clave en Configuración → AbuseIPDB. RIPEstat y BGPView aportan prefijo/ASN y Shodan InternetDB puertos, CPE y vulnerabilidades observados, sin clave. También sin clave: expansión ASN (rangos y vecinos) y sonda directa de favicon/TLS al host exacto. Con clave gratuita en Configuración: VirusTotal y urlscan.io (solo informes/escaneos existentes); CIRCL Passive DNS exige credenciales aprobadas por CIRCL. La consulta sale a internet solo al pulsar el botón de la fuente elegida."))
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
            provider_keys=_provider_keys(),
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
    from osint.misp_export import export_misp
    st.download_button(
        tr("Descargar MISP"), export_misp(bundle),
        file_name=f"{key_prefix.replace('_', '-')}.misp.json",
        mime="application/json", key=key_prefix + "_misp_download",
    )
    st.caption(tr("Evento MISP sin publicar, distribución «solo tu organización», nivel de amenaza sin definir y atributos sin marcar para IDS: revísalo en MISP antes de compartirlo; nada afirma maliciosidad ni atribución."))


def render_indicator_section() -> None:
    """URL/domain/hash checks against abuse.ch feeds and OpenPhish."""
    st.divider()
    st.subheader(tr("Indicador URL, dominio o hash"))
    st.caption(tr("Comprueba el indicador contra URLhaus y ThreatFox de abuse.ch (Auth-Key gratuita en Configuración) y contra el feed público de OpenPhish, que se descarga y se compara en local sin enviar la URL. Sin clave también: crt.sh expansivo, Wayback CDX, Common Crawl y sonda directa de favicon/TLS al host exacto. Con clave gratuita: VirusTotal y urlscan.io (solo informes/escaneos existentes, nunca se envía nada nuevo); CIRCL Passive DNS exige credenciales aprobadas por CIRCL. La URL nunca se visita, salvo la sonda directa explícita a su host."))
    value = st.text_input(tr("URL http/https, dominio o hash MD5/SHA-256"),
                          placeholder="https://example.com/path", max_chars=2048,
                          key="indicator_target")
    if not value.strip():
        st.info(tr("Introduce un indicador para elegir la fuente y consultarlo."))
        render_organization_section()
        return
    from hunter_osint import indicator_kind, lookup_bundle, query_spec, render_enrichment
    try:
        kind = indicator_kind(value.strip())
        # Normalize through a provider that accepts every kind, so the value
        # shown, queried and bundled is the same exact indicator.
        target, _ = query_spec("threatfox", value.strip())
    except ValueError:
        st.error(tr("Indicador no válido: usa una URL http/https sin credenciales, un dominio o un hash MD5/SHA-1/SHA-256."))
        render_organization_section()
        return

    def remember_finding(finding):
        validated = lookup_bundle(finding)
        # The direct favicon/TLS probe reports the entered host, not the
        # full URL whose path was deliberately never visited.
        from urllib.parse import urlsplit
        accepted = {target, urlsplit(target).hostname or target}
        if not validated["findings"] or validated["findings"][0].get("entity_values", [None])[0] not in accepted:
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
        provider_keys=_provider_keys(),
        on_finding=remember_finding,
    )
    from urllib.parse import urlsplit
    accepted = {target, urlsplit(target).hostname or target}
    saved = [bundle for bundle in st.session_state.get("indicator_results", {}).values()
             if bundle["findings"][0].get("entity_values", [None])[0] in accepted]
    if saved:
        _render_result_bundle(saved, target, kind, "infohunter_indicator")
    render_organization_section()


def render_organization_section() -> None:
    """Expansive crt.sh search by certificate organization name."""
    st.divider()
    st.subheader(tr("Organización en certificados (crt.sh)"))
    st.caption(tr("Busca en crt.sh certificados cuyo sujeto es la organización indicada (OV/EV) y lista los nombres que aparecen en ellos, acotado y deduplicado. Un nombre en un certificado no prueba propiedad ni despliegue actual; muchas organizaciones solo tienen certificados DV sin organización y no aparecerán. Solo el nombre de la organización sale hacia crt.sh al pulsar Consultar."))
    value = st.text_input(tr("Nombre de organización del certificado"),
                          placeholder="Example Ltd", max_chars=100,
                          key="organization_target")
    if not value.strip():
        st.info(tr("Introduce una organización para consultar crt.sh."))
        return
    from hunter_osint import lookup_bundle, query_spec, render_enrichment
    try:
        target, _ = query_spec("crtsh_org", value.strip())
    except ValueError:
        st.error(tr("Organización no válida: usa de 2 a 100 caracteres, sin URL."))
        return

    def remember_finding(finding):
        validated = lookup_bundle(finding)
        if not validated["findings"] or validated["findings"][0].get("entity_values") != [target]:
            raise ValueError("Organization lookup returned a different target")
        results = st.session_state.setdefault("organization_results", {})
        results[finding["id"]] = validated
        while len(results) > 50:
            results.pop(next(iter(results)))

    render_enrichment(
        [target], key="infohunter_organization",
        language=st.session_state.get("ui_language", "es"),
        providers=["crtsh_org"],
        on_finding=remember_finding,
    )
    saved = [bundle for bundle in st.session_state.get("organization_results", {}).values()
             if bundle["findings"][0].get("entity_values") == [target]]
    if saved:
        _render_result_bundle(saved, target, "organization",
                              "infohunter_organization")
