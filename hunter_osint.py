"""Small vendored OSINT adapters. Queries only fixed HTTPS APIs after a click.

CIRCL: known-file metadata, not a maliciousness verdict.
RIPEstat: announced prefix/ASN context, not reputation or host ownership.
AbuseIPDB: community abuse reports; no automatic attribution or blocking.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import ssl
import sqlite3
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
from datetime import datetime, timezone

from hunter_common import make_bundle, utc_now

MAX_RESPONSE = 256 * 1024
TIMEOUT = 8
PROVIDERS = {
    'circl': {'name': 'CIRCL Hashlookup', 'docs': 'https://www.circl.lu/services/hashlookup/', 'kind': 'hash'},
    'ripe': {'name': 'RIPEstat Network Info', 'docs': 'https://stat.ripe.net/docs/data-api/api-endpoints/network-info', 'kind': 'ip'},
    'abuseipdb': {'name': 'AbuseIPDB', 'docs': 'https://docs.abuseipdb.com/#check-endpoint', 'kind': 'ip'},
}


class LookupError(ValueError):
    """Readable provider failure; no synthetic finding is returned."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LookupError('Redirección rechazada / Provider redirect rejected')


def query_spec(provider: str, value: str) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > 256:
        raise LookupError('Indicador no válido / Invalid indicator')
    value = value.strip()
    if provider == 'circl':
        if not re.fullmatch(r'(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})', value):
            raise LookupError('Se requiere MD5, SHA-1 o SHA-256 hexadecimal / A hexadecimal MD5, SHA-1 or SHA-256 is required')
        value = value.lower()
        algorithm = {32: 'md5', 40: 'sha1', 64: 'sha256'}[len(value)]
        return value, 'https://hashlookup.circl.lu/lookup/' + algorithm + '/' + value
    if provider in ('ripe', 'abuseipdb'):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise LookupError('Se requiere una dirección IP pública / A public IP address is required') from None
        if '%' in value or not address.is_global or address.is_multicast:
            raise LookupError('No se consultan IP privadas, reservadas, multicast ni locales / Private, reserved, multicast and local IPs are not queried')
        value = str(address)
        if provider == 'abuseipdb':
            return value, 'https://api.abuseipdb.com/api/v2/check?' + urlencode({'ipAddress': value, 'maxAgeInDays': 30})
        return value, 'https://stat.ripe.net/data/network-info/data.json?' + urlencode({'resource': value})
    raise LookupError('Fuente desconocida / Unknown provider')


def candidates(values) -> list[tuple[str, str]]:
    """Only exact IP/hash values. URLs, commands and .onion are never followed."""
    result = set()
    for value in values:
        for provider in PROVIDERS:
            try:
                normalized, _ = query_spec(provider, value)
                result.add((provider, normalized))
            except LookupError:
                pass
    return sorted(result)


def _http_error(code: int) -> LookupError:
    descriptions = {
        401: 'Clave API ausente o no válida / Missing or invalid API key',
        403: 'Acceso denegado: revisa los permisos o el plan de la clave / Access denied: check API key permissions or plan',
        429: 'Cuota o límite de peticiones agotado; vuelve a intentarlo más tarde / API quota or rate limit reached; retry later',
    }
    return LookupError(f'HTTP {code}: ' + descriptions.get(code, 'Error de la fuente; vuelve a intentarlo más tarde / Provider error; retry later'))


def _request(url: str, *, headers=None) -> tuple[int, dict]:
    # Keep managed-network proxy settings. The destination is a fixed API,
    # and TLS still validates its certificate and hostname with the OS roots.
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    request_headers = {'Accept': 'application/json', 'User-Agent': 'HunterSuite-OSINT/1.0'}
    if headers:
        # A credential must never reach another API or follow a redirect.
        if not url.startswith('https://api.abuseipdb.com/api/v2/check?') or set(headers) != {'Key'}:
            raise LookupError('Destino de credenciales no permitido / Credential destination rejected')
        request_headers['Key'] = _validated_key(headers['Key'])
    req = Request(url, headers=request_headers)
    try:
        with opener.open(req, timeout=TIMEOUT) as response:
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise LookupError('Respuesta demasiado grande / Provider response exceeds 256 KiB')
            try:
                def invalid_constant(value):
                    raise ValueError('Non-JSON numeric constant')
                data = json.loads(raw, parse_constant=invalid_constant)
            except (ValueError, UnicodeError, RecursionError):
                raise LookupError('La fuente devolvió JSON no válido / Provider returned invalid JSON') from None
            if not isinstance(data, dict):
                raise LookupError('Formato de respuesta inesperado / Unexpected provider response')
            return response.status, data
    except HTTPError as error:
        code = error.code
        error.close()
        if code == 404:
            return 404, {}
        raise _http_error(code) from None
    except (URLError, TimeoutError, OSError):
        raise LookupError('No se pudo consultar la fuente (red, TLS o tiempo de espera) / Provider unavailable (network, TLS or timeout)') from None


def _validated_key(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LookupError('Configura ABUSEIPDB_API_KEY o introduce una clave temporal / Configure ABUSEIPDB_API_KEY or enter a temporary key')
    value = value.strip()
    if len(value) > 4096 or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise LookupError('La clave API debe ser texto ASCII sin espacios ni saltos de línea / API key must be ASCII without spaces or newlines')
    return value


def _abuse_context(data: dict, value: str, days: int, secret: str) -> dict:
    body = data.get('data')
    if data.get('errors') or not isinstance(body, dict):
        raise LookupError('AbuseIPDB devolvió un error o formato inesperado / AbuseIPDB returned an error or unexpected format')
    try:
        same_ip = ipaddress.ip_address(body.get('ipAddress')) == ipaddress.ip_address(value)
    except (ValueError, TypeError):
        same_ip = False
    if not same_ip or body.get('isPublic') is False:
        raise LookupError('AbuseIPDB no devolvió la IP pública consultada / AbuseIPDB did not return the queried public IP')
    context = {'ipAddress': value, 'maxAgeInDays': days}
    for name, maximum in [('abuseConfidenceScore', 100), ('totalReports', 2**63 - 1)]:
        item = body.get(name)
        if type(item) is not int or not 0 <= item <= maximum:
            raise LookupError('Métricas de AbuseIPDB no válidas / Invalid AbuseIPDB metrics')
        context[name] = item
    distinct = body.get('numDistinctUsers')
    if distinct is not None and (type(distinct) is not int or not 0 <= distinct <= 2**63 - 1):
        raise LookupError('Métricas de AbuseIPDB no válidas / Invalid AbuseIPDB metrics')
    context['numDistinctUsers'] = distinct
    for name in ('isTor', 'isWhitelisted'):
        item = body.get(name)
        if item is not None and type(item) is not bool:
            raise LookupError('Campo booleano de AbuseIPDB no válido / Invalid AbuseIPDB boolean field')
        context[name] = item
    for name in ('countryCode', 'isp', 'domain', 'usageType'):
        item = body.get(name)
        if item is not None and not isinstance(item, str):
            raise LookupError('Metadatos de AbuseIPDB no válidos / Invalid AbuseIPDB metadata')
        context[name] = (item or '').replace(secret, '[redacted]')[:500]
    stamp = body.get('lastReportedAt')
    if stamp is not None:
        try:
            if not isinstance(stamp, str) or len(stamp) > 50:
                raise ValueError()
            parsed = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                raise ValueError()
        except ValueError:
            raise LookupError('Fecha de AbuseIPDB no válida / Invalid AbuseIPDB timestamp') from None
    context['lastReportedAt'] = stamp
    names = body.get('hostnames')
    names = [] if names is None else names
    if not isinstance(names, list) or len(names) > 100 or any(not isinstance(item, str) for item in names):
        raise LookupError('Nombres de host de AbuseIPDB no válidos / Invalid AbuseIPDB hostnames')
    context['hostnames'] = [item.replace(secret, '[redacted]')[:253] for item in names[:30]]
    return context


def lookup(provider: str, value: str, *, fetch=None, api_key=None, max_age_days=30) -> dict:
    value, url = query_spec(provider, value)
    if provider == 'abuseipdb':
        if type(max_age_days) is not int or not 1 <= max_age_days <= 365:
            raise LookupError('El intervalo debe ser de 1 a 365 días / Window must be between 1 and 365 days')
        secret = _validated_key(api_key or os.getenv('ABUSEIPDB_API_KEY'))
        url = 'https://api.abuseipdb.com/api/v2/check?' + urlencode({'ipAddress': value, 'maxAgeInDays': max_age_days})
        try:
            status, data = (fetch or _request)(url, headers={'Key': secret})
        except LookupError as error:
            raise LookupError(str(error).replace(secret, '[redacted]')) from None
        except (URLError, OSError, ValueError):
            raise LookupError('No se pudo consultar AbuseIPDB (red, TLS o formato) / AbuseIPDB unavailable (network, TLS or format)') from None
        if status != 200:
            raise _http_error(status)
    else:
        status, data = (fetch or _request)(url)
    if status not in (200, 404) or not isinstance(data, dict):
        raise LookupError('Respuesta de fuente inesperada / Unexpected provider response')
    observed = utc_now()
    if provider == 'circl':
        if status == 404 or data.get('message') == 'Non existing hash':
            state, context = 'not_found', {}
            summary = 'Sin coincidencia en la base de archivos conocidos. La ausencia no indica que el archivo sea malicioso o seguro. / No known-file match; absence does not establish maliciousness or safety.'
        else:
            # A returned record must identify the queried digest, not a generic
            # HTTP-200 error object. Preserve bounded metadata with attribution.
            field = {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(value)]
            digest = data.get(field, data.get(field.replace('-', '')))
            if not isinstance(digest, str) or digest.lower() != value:
                raise LookupError('CIRCL no devolvió el hash consultado / CIRCL did not return the queried digest')
            state, context = 'found', data
            summary = 'Coincidencia de archivo conocido en CIRCL. Revisa los metadatos y la fuente; no es un veredicto de malware. / CIRCL known-file match. Review metadata and source; this is not a malware verdict.'
    elif provider == 'ripe':
        if status == 404:
            state, context = 'not_found', {}
        else:
            if data.get('status') != 'ok' or not isinstance(data.get('data'), dict):
                raise LookupError('RIPEstat devolvió un error o formato inesperado / RIPEstat returned an error or unexpected format')
            body = data['data']
            prefix, asns = body.get('prefix'), body.get('asns')
            if not isinstance(asns, list) or len(asns) > 100 or any(isinstance(asn, bool) or not str(asn).isdigit() or not (0 < int(asn) <= 4294967295) for asn in asns):
                raise LookupError('Lista ASN no válida / Invalid ASN list')
            if prefix:
                try:
                    network = ipaddress.ip_network(prefix)
                    if ipaddress.ip_address(value) not in network:
                        raise ValueError()
                except (ValueError, TypeError):
                    raise LookupError('Prefijo de red no válido / Invalid network prefix') from None
            elif prefix not in ('', None):
                raise LookupError('Prefijo de red no válido / Invalid network prefix')
            context = {'prefix': prefix or '', 'asns': [str(asn) for asn in asns], 'resource': value}
            state = 'found' if prefix else 'not_found'
        summary = ('Contexto de anuncio BGP: ' + context.get('prefix', '') + '; ASN ' + ', '.join(context.get('asns', [])) + '. No prueba propiedad del host, reputación ni atribución. / Routing context only; not host ownership, reputation or attribution.' if state == 'found' else 'Sin prefijo anunciado disponible en RIPEstat. No establece reputación o ausencia de actividad. / No announced prefix available in RIPEstat; this does not establish reputation or absence of activity.')
    else:
        context = _abuse_context(data, value, max_age_days, secret)
        state = 'found' if context['totalReports'] else 'not_found'
        summary = (f"AbuseIPDB: {context['abuseConfidenceScore']}/100; {context['totalReports']} reportes en {max_age_days} días. Reputación comunitaria, no atribución; cero reportes no garantiza seguridad. / Community abuse reputation, not attribution; zero reports does not establish safety.")
    evidence = {'provider': PROVIDERS[provider]['name'], 'provider_id': provider, 'query': value, 'query_url': url, 'documentation': PROVIDERS[provider]['docs'], 'retrieved_at': observed, 'status': state, 'context': context, 'scope': 'Public OSINT context; analyst review required; no automatic attribution'}
    # Observation time does not change content identity on repeat queries.
    token = json.dumps({'provider': provider, 'query': value, 'status': state, 'context': context}, ensure_ascii=False, sort_keys=True, allow_nan=False)
    identifier = 'osint-' + hashlib.sha256(token.encode()).hexdigest()[:32]
    return {'id': identifier, 'title': PROVIDERS[provider]['name'] + ' · ' + value[:80], 'summary': summary, 'source': PROVIDERS[provider]['name'], 'source_url': url, 'observed_at': observed, 'event_at': '', 'severity': 'info', 'kind': 'osint_context', 'entity_values': [value], 'confidence': 'unknown', 'validation': 'unverified', 'evidence': evidence}


def lookup_bundle(finding: dict) -> dict:
    provider = finding['evidence']['provider_id']
    return make_bundle('Hunter OSINT', [finding], [{'type': PROVIDERS[provider]['kind'], 'value': finding['evidence']['query'], 'label': 'Explicit OSINT query'}])


def _cached_finding_matches(finding, provider: str, value: str, days: int) -> bool:
    """Imported evidence is arbitrary JSON, not a trusted adapter response."""
    if not isinstance(finding, dict) or not isinstance(finding.get('summary'), str):
        return False
    evidence = finding.get('evidence')
    if not isinstance(evidence, dict) or evidence.get('provider_id') != provider or evidence.get('query') != value:
        return False
    context = evidence.get('context')
    if not isinstance(context, dict):
        return False
    if provider == 'abuseipdb':
        window = context.get('maxAgeInDays')
        if type(window) is not int or window != days:
            return False
        try:
            # Validate without replacing the imported record with normalized data
            # or treating a malformed record as a successful provider lookup.
            _abuse_context({'data': context}, value, days, '\x00')
        except LookupError:
            return False
        expected = 'found' if context['totalReports'] else 'not_found'
        if evidence.get('status') != expected:
            return False
    return True


def render_enrichment(values, *, key: str, language: str = 'es', store=None, case_id: str = '', on_finding=None, api_key=None):
    """UI has no I/O until the analyst chooses a query and clicks its button."""
    import streamlit as st
    def tr(es, en):
        return es if language == 'es' else en
    with st.expander(tr('Enriquecimiento OSINT explícito', 'Explicit OSINT enrichment')):
        st.caption(tr('Solo el indicador elegido se envía al proveedor al pulsar Consultar. CIRCL aporta metadatos de archivos conocidos y RIPEstat prefijo/ASN, sin clave. AbuseIPDB requiere una API key y aporta reputación comunitaria de IPs. Los resultados requieren revisión y no atribuyen ataques. Nunca se visitan URLs de indicadores ni .onion.', 'Only the selected indicator is sent to the provider when you click Query. CIRCL supplies known-file metadata and RIPEstat prefix/ASN without a key. AbuseIPDB requires an API key and supplies community IP reputation. Results require review and do not attribute attacks. Indicator URLs and .onion are never visited.'))
        st.markdown('[CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/) · [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) · [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint)')
        options = candidates(values)
        if not options:
            st.info(tr('Añade un hash MD5/SHA-1/SHA-256 o una IP pública para consultar. Las IP privadas/reservadas y los dominios no se envían a estas fuentes.', 'Add an MD5/SHA-1/SHA-256 hash or public IP to query. Private/reserved IPs and domains are not sent to these sources.'))
            return
        option = st.selectbox(tr('Indicador y fuente', 'Indicator and provider'), options, format_func=lambda item: PROVIDERS[item[0]]['name'] + ' · ' + item[1], key=key + '_indicator')
        days = 30
        selected_key = api_key or os.getenv('ABUSEIPDB_API_KEY')
        if option[0] == 'abuseipdb':
            days = int(st.number_input(tr('Ventana de reportes (días)', 'Report window (days)'), min_value=1, max_value=365, value=30, step=1, key=key + '_days'))
            override = st.text_input(tr('API key temporal de AbuseIPDB', 'Temporary AbuseIPDB API key'), type='password', key=key + '_abuse_key', help=tr('Se usa solo en esta sesión. Dejar vacío conserva la clave configurada mediante ABUSEIPDB_API_KEY.', 'Used only in this session. Leave empty to use the configured ABUSEIPDB_API_KEY.'))
            selected_key = override or selected_key
            if selected_key:
                st.caption(tr('Clave de AbuseIPDB disponible; su valor permanece oculto.', 'AbuseIPDB key available; its value remains hidden.'))
            else:
                st.info(tr('Introduce una clave temporal o configura ABUSEIPDB_API_KEY para consultar AbuseIPDB.', 'Enter a temporary key or configure ABUSEIPDB_API_KEY to query AbuseIPDB.'))
        cache = st.session_state.setdefault(key + '_cache', {})
        query_key = option[0] + ':' + option[1]
        if option[0] == 'abuseipdb':
            query_key += ':days:' + str(days)
        if query_key in cache and not _cached_finding_matches(cache[query_key], *option, days):
            cache.pop(query_key)
        if store is not None:
            # Persisted case evidence prevents duplicate network requests after
            # restarting the app. A deliberate refresh can query again.
            for existing in store.list_findings(case_id):
                if _cached_finding_matches(existing, *option, days):
                    cache.setdefault(query_key, existing)
        refresh = st.checkbox(tr('Volver a consultar esta fuente (actualizar contexto)', 'Query this provider again (refresh context)'), key=key + '_refresh')
        if st.button(tr('Consultar indicador elegido', 'Query selected indicator'), key=key + '_query', disabled=(query_key in cache and not refresh) or (option[0] == 'abuseipdb' and not selected_key)):
            try:
                with st.spinner(tr('Consultando fuente pública…', 'Querying public provider…')):
                    finding = lookup(*option, api_key=selected_key, max_age_days=days)
                if store is not None:
                    store.import_bundle(case_id, lookup_bundle(finding))
                if on_finding is not None:
                    on_finding(finding)
                cache[query_key] = finding
                st.rerun()
            except (LookupError, ValueError, OSError, sqlite3.Error) as error:
                st.error(str(error))
        if query_key in cache:
            finding = cache[query_key]
            st.write(finding['summary'])
            if option[0] == 'abuseipdb':
                context = finding['evidence']['context']
                score, reports, last = st.columns(3)
                score.metric(tr('Puntuación comunitaria', 'Community score'), str(context['abuseConfidenceScore']) + '/100')
                reports.metric(tr('Reportes', 'Reports'), context['totalReports'])
                reported = context.get('lastReportedAt')
                if reported:
                    reported_at = datetime.fromisoformat(reported.replace('Z', '+00:00')).astimezone(timezone.utc)
                    last.metric(tr('Último reporte', 'Last report'), reported_at.strftime(tr('%d/%m/%Y', '%Y-%m-%d')))
                    last.caption(reported_at.strftime('%H:%M UTC'))
                else:
                    last.metric(tr('Último reporte', 'Last report'), '—')
            st.json(finding['evidence'], expanded=False)
            st.caption(tr('Consulta ya guardada en este expediente o ejecución. Activa la casilla para una nueva petición.', 'Query already saved in this case or run. Enable refresh for a new request.'))
