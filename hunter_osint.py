"""Small local OSINT adapters (kept in this repository, not in
``hunter-shared``). Queries only fixed HTTPS APIs after a click.

CIRCL: known-file metadata, not a maliciousness verdict.
RIPEstat: announced prefix/ASN context, not reputation or host ownership.
AbuseIPDB: community abuse reports; no automatic attribution or blocking.
Shodan InternetDB: observed ports/CPEs/vulnerabilities, no key; a snapshot,
not proof of current exposure or of who operates the host.
BGPView: ASN/prefix routing context, no key; not ownership or reputation.
abuse.ch URLhaus/ThreatFox: community malware indicators. Since 2025-06-30
abuse.ch requires a free Auth-Key (ABUSECH_AUTH_KEY); without one these two
sources report that clearly instead of querying. A listing is a community
report to review, and absence does not establish safety.
OpenPhish: the public community feed is downloaded and matched locally, so
the queried URL itself is never sent to OpenPhish. The free feed is a small
delayed subset for personal/research use; absence proves nothing.
Infrastructure pivots (no key): expansive crt.sh by domain/organization,
Wayback CDX and Common Crawl URL history, ASN/prefix expansion through
BGPView + RIPEstat, and a direct favicon-hash/TLS-certificate probe of the
exact host the analyst entered (HTTPS only, no redirects followed, private
or reserved addresses refused). JARM is deliberately not included: a
faithful JARM needs several crafted TLS ClientHellos with non-standard
cipher/extension sets, which the standard library cannot emit safely; the
certificate fingerprint is offered instead.
Keyed, opt-in sources (never queried without a key): VirusTotal and
urlscan.io search (existing reports/scans only; nothing is ever submitted
for scanning) and CIRCL Passive DNS (access is restricted to trusted
partners approved by CIRCL, not a self-service free key). Keys are sent
only to their own provider, are redacted from evidence and errors, and a
local in-process rate limit guards the free quotas.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import sqlite3
import ssl
import time
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from hunter_common import make_bundle, utc_now

MAX_RESPONSE = 256 * 1024
TIMEOUT = 8
PROVIDERS = {
    'circl': {'name': 'CIRCL Hashlookup', 'docs': 'https://www.circl.lu/services/hashlookup/', 'kind': 'hash'},
    'ripe': {'name': 'RIPEstat Network Info', 'docs': 'https://stat.ripe.net/docs/data-api/api-endpoints/network-info', 'kind': 'ip'},
    'abuseipdb': {'name': 'AbuseIPDB', 'docs': 'https://docs.abuseipdb.com/#check-endpoint', 'kind': 'ip'},
    'internetdb': {'name': 'Shodan InternetDB', 'docs': 'https://internetdb.shodan.io/', 'kind': 'ip'},
    'bgpview': {'name': 'BGPView', 'docs': 'https://bgpview.docs.apiary.io/', 'kind': 'ip'},
    'urlhaus': {'name': 'abuse.ch URLhaus', 'docs': 'https://urlhaus-api.abuse.ch/', 'kind': 'other'},  # CaseHunter entity type; value may be URL/domain/hash
    'threatfox': {'name': 'abuse.ch ThreatFox', 'docs': 'https://threatfox.abuse.ch/api/', 'kind': 'other'},  # CaseHunter entity type; value may be URL/domain/hash
    'openphish': {'name': 'OpenPhish community feed', 'docs': 'https://openphish.com/', 'kind': 'url'},
    'crtsh_domain': {'name': 'crt.sh · Domain expansion', 'docs': 'https://crt.sh/', 'kind': 'domain'},
    'crtsh_org': {'name': 'crt.sh · Organization expansion', 'docs': 'https://crt.sh/', 'kind': 'organization', 'explicit_only': True},
    'wayback_cdx': {'name': 'Wayback CDX · URL history', 'docs': 'https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md', 'kind': 'domain'},
    'commoncrawl': {'name': 'Common Crawl · URL index', 'docs': 'https://index.commoncrawl.org/', 'kind': 'domain'},
    'favicon_tls': {'name': 'Favicon hash + TLS certificate (direct)', 'docs': 'https://blog.shodan.io/deep-dive-http-favicon/', 'kind': 'host'},
    'asn_expansion': {'name': 'ASN expansion · BGPView + RIPEstat', 'docs': 'https://stat.ripe.net/docs/data-api/api-endpoints/asn-neighbours', 'kind': 'ip'},
    'virustotal': {'name': 'VirusTotal', 'docs': 'https://docs.virustotal.com/reference/overview', 'kind': 'indicator'},
    'urlscan_search': {'name': 'urlscan.io · Past scans search', 'docs': 'https://urlscan.io/docs/api/', 'kind': 'indicator'},
    'circl_pdns': {'name': 'CIRCL Passive DNS', 'docs': 'https://www.circl.lu/services/passive-dns/', 'kind': 'indicator'},
}
OPENPHISH_FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
ABUSECH_PROVIDERS = ('urlhaus', 'threatfox')
# Providers that must never be queried without their own key. The value is
# the environment variable the key is read from when none is passed in.
KEYED_PROVIDERS = {
    'virustotal': 'VT_API_KEY',
    'urlscan_search': 'URLSCAN_API_KEY',
    'circl_pdns': 'CIRCL_PDNS_PASSWORD',
}
# Local, in-process courtesy limits (seconds between lookups of one
# provider). VirusTotal's free public API allows 4 requests/minute, hence
# 15 s; the others stay well inside their free/search quotas and avoid
# hammering keyless public indexes. This only guards this process: other
# tools or processes using the same key are not coordinated.
RATE_LIMIT_SECONDS = {
    'virustotal': 15.0,
    'urlscan_search': 2.0,
    'circl_pdns': 2.0,
    'crtsh_domain': 2.0,
    'crtsh_org': 2.0,
    'wayback_cdx': 2.0,
    'commoncrawl': 2.0,
    'favicon_tls': 2.0,
    'asn_expansion': 2.0,
}
_last_lookup_at: dict[str, float] = {}


def check_provider_rate_limit(provider: str, *, now: float | None = None) -> None:
    """Raise LookupError if this process queried the provider too recently."""
    interval = RATE_LIMIT_SECONDS.get(provider)
    if not interval:
        return
    moment = time.monotonic() if now is None else now
    last = _last_lookup_at.get(provider)
    if last is not None and moment - last < interval:
        wait = math.ceil(interval - (moment - last))
        raise LookupError(
            f'Límite local de cortesía para {PROVIDERS[provider]["name"]}: '
            f'espera {wait} s antes de otra consulta (cuota gratuita). / '
            f'Local courtesy rate limit for {PROVIDERS[provider]["name"]}: '
            f'wait {wait} s before querying again (free quota).')
    _last_lookup_at[provider] = moment


class LookupError(ValueError):
    """Readable provider failure; no synthetic finding is returned."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LookupError('Redirección rechazada / Provider redirect rejected')


def _public_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise LookupError('Se requiere una dirección IP pública / A public IP address is required') from None
    if '%' in value or not address.is_global or address.is_multicast:
        raise LookupError('No se consultan IP privadas, reservadas, multicast ni locales / Private, reserved, multicast and local IPs are not queried')
    return str(address)


def _domain(value: str) -> str:
    value = value.strip().rstrip('.').lower()
    if len(value) > 253 or '_' in value or '.' not in value:
        raise LookupError('Se requiere un dominio válido / A valid domain is required')
    try:
        ascii_domain = value.encode('idna').decode('ascii')
    except (UnicodeError, ValueError):
        raise LookupError('Se requiere un dominio válido / A valid domain is required') from None
    labels = ascii_domain.split('.')
    if len(labels) < 2 or not re.fullmatch(r'[a-z]{2,63}', labels[-1]) or any(
            not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise LookupError('Se requiere un dominio válido / A valid domain is required')
    if ascii_domain.endswith('.onion'):
        raise LookupError('No se consultan dominios .onion / .onion domains are not queried')
    return ascii_domain


def _url(value: str) -> str:
    if len(value) > 2048 or any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise LookupError('Se requiere una URL http/https válida sin espacios / A valid http/https URL without spaces is required')
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
        raise LookupError('Se requiere una URL http/https sin credenciales / An http/https URL without credentials is required')
    host = parts.hostname.lower()
    try:
        host = _public_ip(host)
    except LookupError:
        host = _domain(host)
    netloc = f'[{host}]' if ':' in host else host
    if parts.port:
        netloc += f':{parts.port}'
    # The fragment is never sent to a server; drop it so it cannot leak into
    # evidence or to a provider either.
    return urlunsplit((parts.scheme, netloc, parts.path or '/', parts.query, ''))


def _hash(value: str, lengths=(32, 40, 64)) -> str:
    if not re.fullmatch(r'[a-fA-F0-9]+', value) or len(value) not in lengths:
        raise LookupError('Se requiere un hash hexadecimal válido / A valid hexadecimal hash is required')
    return value.lower()


def _organization(value: str) -> str:
    value = ' '.join(value.split())
    if (not 2 <= len(value) <= 100 or '://' in value
            or not any(char.isalpha() for char in value)
            or any(not (char.isalnum() or char in " .,&'()-") for char in value)):
        raise LookupError('Se requiere un nombre de organización válido (2-100 caracteres, sin URL) / A valid organization name is required (2-100 characters, no URL)')
    return value


def _host_target(value: str) -> str:
    """Exact host (and non-443 port) the analyst entered, for the direct probe.

    A URL contributes only its host and port: its path is never visited.
    Private/reserved IPs, .onion and credential URLs are refused exactly as
    for the other providers.
    """
    value = value.strip()
    port = 443
    if '://' in value:
        normalized = _url(value)
        parts = urlsplit(normalized)
        if parts.scheme != 'https':
            raise LookupError('La sonda directa solo usa HTTPS: introduce un dominio o una URL https / The direct probe only uses HTTPS: enter a domain or an https URL')
        host, port = parts.hostname, parts.port or 443
    else:
        try:
            host = _public_ip(value)
        except LookupError:
            host = _domain(value)
    if not 1 <= port <= 65535:
        raise LookupError('Puerto no válido / Invalid port')
    if port == 443:
        return host
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _split_host_target(value: str) -> tuple[str, int]:
    if value.startswith('['):
        host, _, rest = value[1:].partition(']')
        return host, int(rest[1:]) if rest.startswith(':') else 443
    host, sep, port = value.rpartition(':')
    if sep and port.isdigit() and host.count(':') == 0:
        return host, int(port)
    return value, 443


def indicator_kind(value: str) -> str:
    """Classify one exact indicator without any network access."""
    value = value.strip()
    try:
        _public_ip(value)
        return 'ip'
    except LookupError:
        pass
    if re.fullmatch(r'(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})', value):
        return 'hash'
    if '://' in value:
        _url(value)
        return 'url'
    _domain(value)
    return 'domain'


def query_spec(provider: str, value: str) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > 2048:
        raise LookupError('Indicador no válido / Invalid indicator')
    value = value.strip()
    if provider == 'circl':
        value = _hash(value)
        algorithm = {32: 'md5', 40: 'sha1', 64: 'sha256'}[len(value)]
        return value, 'https://hashlookup.circl.lu/lookup/' + algorithm + '/' + value
    if provider in ('ripe', 'abuseipdb', 'internetdb', 'bgpview'):
        value = _public_ip(value)
        if provider == 'abuseipdb':
            return value, 'https://api.abuseipdb.com/api/v2/check?' + urlencode({'ipAddress': value, 'maxAgeInDays': 30})
        if provider == 'internetdb':
            return value, 'https://internetdb.shodan.io/' + value
        if provider == 'bgpview':
            return value, 'https://api.bgpview.io/ip/' + value
        return value, 'https://stat.ripe.net/data/network-info/data.json?' + urlencode({'resource': value})
    if provider == 'openphish':
        return _url(value), OPENPHISH_FEED_URL
    if provider == 'crtsh_domain':
        value = _domain(value)
        return value, 'https://crt.sh/?' + urlencode(
            {'q': f'%.{value}', 'deduplicate': 'Y', 'output': 'json'})
    if provider == 'crtsh_org':
        value = _organization(value)
        return value, 'https://crt.sh/?' + urlencode(
            {'O': value, 'deduplicate': 'Y', 'output': 'json'})
    if provider == 'wayback_cdx':
        value = _domain(value)
        return value, 'https://web.archive.org/cdx/search/cdx?' + urlencode({
            'url': value, 'matchType': 'domain', 'output': 'json',
            'fl': 'timestamp,original,statuscode,mimetype,digest',
            'collapse': 'urlkey', 'limit': 200})
    if provider == 'commoncrawl':
        return _domain(value), 'https://index.commoncrawl.org/collinfo.json'
    if provider == 'favicon_tls':
        value = _host_target(value)
        host, port = _split_host_target(value)
        authority = f'[{host}]' if ':' in host else host
        if port != 443:
            authority += f':{port}'
        return value, f'https://{authority}/favicon.ico'
    if provider == 'asn_expansion':
        value = _public_ip(value)
        return value, 'https://api.bgpview.io/ip/' + value
    if provider == 'virustotal':
        kind = indicator_kind(value)
        if kind == 'url':
            value = _url(value)
            url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
            return value, 'https://www.virustotal.com/api/v3/urls/' + url_id
        if kind == 'domain':
            value = _domain(value)
            return value, 'https://www.virustotal.com/api/v3/domains/' + value
        if kind == 'ip':
            value = _public_ip(value)
            return value, 'https://www.virustotal.com/api/v3/ip_addresses/' + value
        value = _hash(value)
        return value, 'https://www.virustotal.com/api/v3/files/' + value
    if provider == 'urlscan_search':
        kind = indicator_kind(value)
        if kind == 'hash':
            raise LookupError('urlscan.io se busca por dominio, IP o URL, no por hash / urlscan.io is searched by domain, IP or URL, not by hash')
        if kind == 'url':
            value = _url(value)
            query = 'page.url:"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
        elif kind == 'ip':
            value = _public_ip(value)
            query = f'page.ip:{value}'
        else:
            value = _domain(value)
            query = f'page.domain:{value}'
        return value, 'https://urlscan.io/api/v1/search/?' + urlencode(
            {'q': query, 'size': 20})
    if provider == 'circl_pdns':
        kind = indicator_kind(value)
        if kind == 'domain':
            value = _domain(value)
        elif kind == 'ip':
            value = _public_ip(value)
        else:
            raise LookupError('CIRCL Passive DNS se consulta por dominio o IP / CIRCL Passive DNS is queried by domain or IP')
        return value, 'https://www.circl.lu/pdns/query/' + quote(value, safe='')
    if provider == 'urlhaus':
        kind = indicator_kind(value)
        if kind == 'url':
            return _url(value), 'https://urlhaus-api.abuse.ch/v1/url/'
        if kind in ('domain', 'ip'):
            return (_domain(value) if kind == 'domain' else _public_ip(value)), 'https://urlhaus-api.abuse.ch/v1/host/'
        value = _hash(value, lengths=(32, 64))
        return value, 'https://urlhaus-api.abuse.ch/v1/payload/'
    if provider == 'threatfox':
        kind = indicator_kind(value)
        if kind == 'hash':
            return _hash(value, lengths=(32, 64)), 'https://threatfox-api.abuse.ch/api/v1/'
        if kind == 'url':
            return _url(value), 'https://threatfox-api.abuse.ch/api/v1/'
        if kind == 'domain':
            return _domain(value), 'https://threatfox-api.abuse.ch/api/v1/'
        return _public_ip(value), 'https://threatfox-api.abuse.ch/api/v1/'
    raise LookupError('Fuente desconocida / Unknown provider')


def candidates(values, providers=None) -> list[tuple[str, str]]:
    """Exact IP/hash/domain/URL values. Indicator URLs are never visited;
    they are only sent as text to the chosen feed provider, or matched
    locally for OpenPhish. Commands and .onion are never followed. The one
    exception is the explicit favicon/TLS probe, which connects only to the
    exact host entered. Providers marked explicit_only (organization
    search) are offered only when named in ``providers``."""
    selected = list(providers) if providers is not None else [
        name for name, spec in PROVIDERS.items() if not spec.get('explicit_only')]
    result = set()
    for value in values:
        for provider in selected:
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


def _request(url: str, *, headers=None, data: bytes | None = None,
             content_type: str | None = None, text: bool = False,
             json_array: bool = False, max_bytes: int = MAX_RESPONSE,
             timeout: int = TIMEOUT):
    # Keep managed-network proxy settings. The destination is a fixed API,
    # and TLS still validates its certificate and hostname with the OS roots.
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    request_headers = {'Accept': 'text/plain' if text else 'application/json',
                       'User-Agent': 'HunterSuite-OSINT/1.0'}
    if content_type:
        request_headers['Content-Type'] = content_type
    if headers:
        # A credential must never reach another API or follow a redirect.
        allowed = (
            (url.startswith('https://api.abuseipdb.com/api/v2/check?') and set(headers) == {'Key'})
            or (url in ('https://urlhaus-api.abuse.ch/v1/url/', 'https://urlhaus-api.abuse.ch/v1/host/',
                        'https://urlhaus-api.abuse.ch/v1/payload/', 'https://threatfox-api.abuse.ch/api/v1/')
                and set(headers) == {'Auth-Key'})
            or (url.startswith('https://www.virustotal.com/api/v3/')
                and set(headers) == {'x-apikey'})
            or (url.startswith('https://urlscan.io/api/v1/search/?')
                and set(headers) == {'API-Key'})
            or (url.startswith('https://www.circl.lu/pdns/query/')
                and set(headers) == {'Authorization', 'dribble-paginate-count',
                                     'dribble-disable-active-query'})
        )
        if not allowed:
            raise LookupError('Destino de credenciales no permitido / Credential destination rejected')
        for name, secret in headers.items():
            if name == 'Authorization':
                if not isinstance(secret, str) or not re.fullmatch(
                        r'Basic [A-Za-z0-9+/=]+', secret):
                    raise LookupError('Destino de credenciales no permitido / Credential destination rejected')
                request_headers[name] = secret
            elif name.startswith('dribble-'):
                if secret not in ('100', '1'):
                    raise LookupError('Destino de credenciales no permitido / Credential destination rejected')
                request_headers[name] = secret
            else:
                request_headers[name] = _validated_key(secret)
    req = Request(url, headers=request_headers, data=data,
                  method='POST' if data is not None else 'GET')
    try:
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise LookupError('Respuesta demasiado grande / Provider response exceeds the size limit')
            if text:
                try:
                    return response.status, raw.decode('utf-8', 'strict')
                except UnicodeError:
                    raise LookupError('La fuente devolvió texto no válido / Provider returned invalid text') from None
            try:
                def invalid_constant(value):
                    raise ValueError('Non-JSON numeric constant')
                data = json.loads(raw, parse_constant=invalid_constant)
            except (ValueError, UnicodeError, RecursionError):
                raise LookupError('La fuente devolvió JSON no válido / Provider returned invalid JSON') from None
            if json_array:
                if not isinstance(data, list):
                    raise LookupError('Formato de respuesta inesperado / Unexpected provider response')
            elif not isinstance(data, dict):
                raise LookupError('Formato de respuesta inesperado / Unexpected provider response')
            return response.status, data
    except HTTPError as error:
        code = error.code
        error.close()
        if code == 404:
            return 404, '' if text else ([] if json_array else {})
        raise _http_error(code) from None
    except (URLError, TimeoutError, OSError):
        raise LookupError('No se pudo consultar la fuente (red, TLS o tiempo de espera) / Provider unavailable (network, TLS or timeout)') from None


def _validated_key(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LookupError('Configura la clave de la fuente o introduce una clave temporal / Configure the provider key or enter a temporary key')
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


def _str_list(value, *, limit=50, length=300) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 1000 or any(not isinstance(item, str) for item in value):
        raise LookupError('Lista de la fuente no válida / Invalid provider list')
    return [item[:length] for item in value[:limit]]


def _bounded_text(value, length=500):
    if value is None:
        return ''
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise LookupError('Metadatos de la fuente no válidos / Invalid provider metadata')
    return str(value)[:length]


def _internetdb_context(data: dict, value: str) -> dict:
    if data.get('ip') != value:
        raise LookupError('InternetDB no devolvió la IP consultada / InternetDB did not return the queried IP')
    ports = data.get('ports') or []
    if not isinstance(ports, list) or len(ports) > 1000 or any(
            type(port) is not int or not 0 < port <= 65535 for port in ports):
        raise LookupError('Puertos de InternetDB no válidos / Invalid InternetDB ports')
    return {'ip': value, 'ports': sorted(set(ports))[:200],
            'cpes': _str_list(data.get('cpes')), 'hostnames': _str_list(data.get('hostnames')),
            'tags': _str_list(data.get('tags')), 'vulns': _str_list(data.get('vulns'))}


def _bgpview_context(data: dict, value: str) -> dict:
    if data.get('status') != 'ok' or not isinstance(data.get('data'), dict):
        raise LookupError('BGPView devolvió un error o formato inesperado / BGPView returned an error or unexpected format')
    body = data['data']
    if body.get('ip') not in (value, None):
        raise LookupError('BGPView no devolvió la IP consultada / BGPView did not return the queried IP')
    prefixes = body.get('prefixes') or []
    if not isinstance(prefixes, list) or len(prefixes) > 100:
        raise LookupError('Prefijos de BGPView no válidos / Invalid BGPView prefixes')
    rows = []
    for item in prefixes[:20]:
        if not isinstance(item, dict):
            raise LookupError('Prefijos de BGPView no válidos / Invalid BGPView prefixes')
        prefix = item.get('prefix')
        try:
            network = ipaddress.ip_network(prefix)
            if ipaddress.ip_address(value) not in network:
                raise ValueError()
        except (ValueError, TypeError):
            raise LookupError('Prefijo de red no válido / Invalid network prefix') from None
        asn = item.get('asn') if isinstance(item.get('asn'), dict) else {}
        rows.append({'prefix': prefix, 'asn': _bounded_text(asn.get('asn'), 20),
                     'asn_name': _bounded_text(asn.get('name')), 'asn_description': _bounded_text(asn.get('description')),
                     'country_code': _bounded_text(asn.get('country_code'), 10)})
    allocation = body.get('rir_allocation') if isinstance(body.get('rir_allocation'), dict) else {}
    return {'ip': value, 'prefixes': rows,
            'rir_name': _bounded_text(allocation.get('rir_name'), 100),
            'allocation_status': _bounded_text(allocation.get('allocation_status'), 100)}


def _urlhaus_rows(urls) -> list:
    if not isinstance(urls, list) or len(urls) > 5000:
        raise LookupError('Lista de URLhaus no válida / Invalid URLhaus list')
    rows = []
    for item in urls[:20]:
        if not isinstance(item, dict):
            raise LookupError('Lista de URLhaus no válida / Invalid URLhaus list')
        rows.append({name: _bounded_text(item.get(name), 2048 if name == 'url' else 300)
                     for name in ('url', 'url_status', 'date_added', 'threat')})
        rows[-1]['tags'] = _str_list(item.get('tags'), limit=20)
    return rows


def _urlhaus_context(data: dict, value: str, secret: str) -> tuple[str, dict]:
    status = data.get('query_status')
    if status in ('no_results', 'invalid_url', 'invalid_host', 'invalid_md5', 'invalid_sha256'):
        return 'not_found', {'query_status': status}
    if status != 'ok':
        raise LookupError('URLhaus devolvió un error o formato inesperado / URLhaus returned an error or unexpected format')
    if 'urls' in data:  # host lookup
        rows = _urlhaus_rows(data.get('urls'))
        return ('found' if rows else 'not_found'), {
            'host': value, 'url_count': len(data['urls']), 'urls': rows}
    if 'payloads' in data and 'url' not in data:  # payload lookup
        payloads = data.get('payloads')
        if not isinstance(payloads, list) or len(payloads) > 5000:
            raise LookupError('Lista de URLhaus no válida / Invalid URLhaus list')
        rows = []
        for item in payloads[:20]:
            if not isinstance(item, dict):
                raise LookupError('Lista de URLhaus no válida / Invalid URLhaus list')
            rows.append({name: _bounded_text(item.get(name))
                         for name in ('filename', 'file_type', 'signature', 'firstseen', 'urlhaus_download')})
        context = {'md5_hash': _bounded_text(data.get('md5_hash'), 64),
                   'sha256_hash': _bounded_text(data.get('sha256_hash'), 64),
                   'file_type': _bounded_text(data.get('file_type')),
                   'signature': _bounded_text(data.get('signature')),
                   'firstseen': _bounded_text(data.get('firstseen'), 50),
                   'payload_count': len(payloads), 'payloads': rows}
        return ('found' if rows or context['signature'] else 'not_found'), context
    context = {name: _bounded_text(data.get(name), 2048 if name == 'url' else 300)
               for name in ('id', 'url', 'url_status', 'host', 'date_added', 'threat', 'reporter')}
    context['tags'] = _str_list(data.get('tags'), limit=20)
    payloads = data.get('payloads')
    if isinstance(payloads, list):
        context['payloads'] = [
            {name: _bounded_text(item.get(name)) for name in ('filename', 'file_type', 'signature', 'firstseen')}
            for item in payloads[:10] if isinstance(item, dict)]
    return 'found', context


def _threatfox_context(data: dict, value: str) -> tuple[str, dict]:
    status = data.get('query_status')
    if status == 'no_result':
        return 'not_found', {'query_status': status}
    if status != 'ok' or not isinstance(data.get('data'), list) or len(data['data']) > 5000:
        raise LookupError('ThreatFox devolvió un error o formato inesperado / ThreatFox returned an error or unexpected format')
    rows = []
    for item in data['data'][:20]:
        if not isinstance(item, dict):
            raise LookupError('Lista de ThreatFox no válida / Invalid ThreatFox list')
        confidence = item.get('confidence_level')
        if confidence is not None and (type(confidence) is not int or not 0 <= confidence <= 100):
            raise LookupError('Confianza de ThreatFox no válida / Invalid ThreatFox confidence')
        row = {name: _bounded_text(item.get(name), 2048 if name in ('ioc', 'reference') else 300)
               for name in ('id', 'ioc', 'ioc_type', 'threat_type', 'malware', 'malware_printable',
                            'first_seen', 'last_seen', 'reference', 'reporter')}
        row['confidence_level'] = confidence
        row['tags'] = _str_list(item.get('tags'), limit=20)
        rows.append(row)
    return ('found' if rows else 'not_found'), {'ioc_count': len(data['data']), 'iocs': rows}


def _openphish_context(feed_text: str, value: str) -> tuple[str, dict]:
    lines = [line.strip() for line in feed_text.splitlines() if line.strip()]
    if len(lines) > 10000 or any(len(line) > 4096 for line in lines):
        raise LookupError('Feed de OpenPhish no válido / Invalid OpenPhish feed')
    host = urlsplit(value).hostname or ''
    exact = value in lines or (value.rstrip('/') in [line.rstrip('/') for line in lines])
    host_matches = sum(1 for line in lines if (urlsplit(line).hostname or '') == host)
    return ('found' if exact else 'not_found'), {
        'feed_entries': len(lines), 'exact_match': exact, 'host_matches': host_matches,
        'matched_locally': True}



# --- Infrastructure pivots and keyed sources ---------------------------------
# Every parser below allowlists fields, bounds list sizes and text lengths,
# deduplicates, and validates that returned rows actually belong to the
# queried target before they can enter evidence or a bundle.

def _valid_hostname(value) -> str:
    if not isinstance(value, str):
        return ''
    host = value.strip().casefold().rstrip('.')
    wildcard = host.startswith('*.')
    bare = host[2:] if wildcard else host
    try:
        _domain(bare)
    except LookupError:
        return ''
    return ('*.' if wildcard else '') + bare


def _crtsh_context(rows_list, value: str, *, organization: bool) -> tuple[str, dict]:
    certificates = {}
    total_rows = 0
    for rows in rows_list:
        if not isinstance(rows, list) or len(rows) > 20000:
            raise LookupError('crt.sh devolvió un formato inesperado / crt.sh returned an unexpected format')
        total_rows += len(rows)
        for entry in rows:
            if not isinstance(entry, dict):
                continue
            names = set()
            for candidate in str(entry.get('name_value') or '').split('\n'):
                host = _valid_hostname(candidate)
                if host:
                    names.add(host)
            common = _valid_hostname(entry.get('common_name'))
            if common:
                names.add(common)
            if not names:
                continue
            certificate = {
                'id': entry.get('id') if type(entry.get('id')) is int else None,
                'serial_number': _bounded_text(entry.get('serial_number'), 128),
                'issuer_name': _bounded_text(entry.get('issuer_name'), 300),
                'common_name': common,
                'names': sorted(names)[:50],
                'not_before': _bounded_text(entry.get('not_before'), 64),
                'not_after': _bounded_text(entry.get('not_after'), 64),
            }
            key = (str(certificate['id']) if certificate['id'] is not None
                   else certificate['serial_number'].casefold()
                   or json.dumps(certificate, sort_keys=True))
            certificates.setdefault(key, certificate)
    ordered = sorted(certificates.values(),
                       key=lambda item: (item['not_after'], str(item['id'] or '')),
                       reverse=True)
    all_names = sorted({name for cert in ordered for name in cert['names']})
    context = {
        'query': value,
        'certificate_count': len(ordered),
        'certificates': ordered[:100],
        'certificates_truncated': len(ordered) > 100,
        'rows_returned': total_rows,
        'scope': ('Certificate Transparency log entries only: a name on a '
                  'certificate does not prove current deployment, ownership '
                  'or control, and absence proves nothing.'),
    }
    if organization:
        context['hostnames'] = all_names[:200]
        context['hostname_count'] = len(all_names)
        context['hostnames_truncated'] = len(all_names) > 200
        context['issuers'] = sorted({cert['issuer_name'] for cert in ordered
                                      if cert['issuer_name']})[:50]
    else:
        def _bare(name):
            return name[2:] if name.startswith('*.') else name
        context['subdomains'] = [name for name in all_names
                                 if _bare(name) == value
                                 or _bare(name).endswith('.' + value)][:200]
        context['subdomain_count'] = sum(
            1 for name in all_names
            if _bare(name) == value or _bare(name).endswith('.' + value))
        # Sibling names share a certificate with the queried domain but sit
        # outside it: a pivot lead, not proof of common ownership.
        context['sibling_names'] = [name for name in all_names
                                    if not (_bare(name) == value
                                            or _bare(name).endswith('.' + value))][:200]
        context['sibling_count'] = len(all_names) - context['subdomain_count']
    return ('found' if ordered else 'not_found'), context


def _archive_url(value, domain: str) -> str:
    """Keep only http/https URLs on the queried domain, without credentials."""
    if not isinstance(value, str) or len(value) > 2048:
        return ''
    try:
        normalized = _url(value)
    except LookupError:
        return ''
    host = urlsplit(normalized).hostname or ''
    if host != domain and not host.endswith('.' + domain):
        return ''
    return normalized


def _wayback_context(data, domain: str) -> tuple[str, dict]:
    if not isinstance(data, list) or len(data) > 5000:
        raise LookupError('Wayback CDX devolvió un formato inesperado / Wayback CDX returned an unexpected format')
    rows = data[1:] if data and isinstance(data[0], list) else data
    captures = {}
    for row in rows:
        if not isinstance(row, list) or len(row) < 5:
            continue
        timestamp, original, status, mime, digest = (str(item)[:2048] for item in row[:5])
        url = _archive_url(original, domain)
        if not url or not re.fullmatch(r'\d{4,14}', timestamp):
            continue
        captures.setdefault(url, {
            'url': url, 'timestamp': timestamp,
            'statuscode': status[:10], 'mimetype': mime[:100],
            'digest': digest[:100]})
    ordered = sorted(captures.values(), key=lambda item: item['timestamp'],
                       reverse=True)
    context = {
        'domain': domain,
        'capture_count': len(ordered),
        'captures': ordered[:100],
        'captures_truncated': len(ordered) > 100 or len(rows) >= 200,
        'earliest': min((item['timestamp'] for item in ordered), default=''),
        'latest': max((item['timestamp'] for item in ordered), default=''),
        'scope': ('One collapsed CDX row per archived URL (first capture), '
                  'capped at 200 rows from the archive index. Archived URLs '
                  'are historical records, not current exposure, and the '
                  'archive is incomplete.'),
    }
    return ('found' if ordered else 'not_found'), context


def _commoncrawl_context(index_id: str, text: str, domain: str) -> tuple[str, dict]:
    if not isinstance(text, str):
        raise LookupError('Common Crawl devolvió un formato inesperado / Common Crawl returned an unexpected format')
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) > 5000:
        raise LookupError('Common Crawl devolvió demasiadas filas / Common Crawl returned too many rows')
    captures = {}
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        url = _archive_url(row.get('url'), domain)
        if not url:
            continue
        capture = {
            'url': url,
            'timestamp': _bounded_text(row.get('timestamp'), 32),
            'status': _bounded_text(row.get('status'), 10),
            'mime': _bounded_text(row.get('mime'), 100),
            'digest': _bounded_text(row.get('digest'), 100),
            'length': _bounded_text(row.get('length'), 32),
        }
        previous = captures.get(url)
        if previous is None or capture['timestamp'] > previous['timestamp']:
            captures[url] = capture
    ordered = sorted(captures.values(), key=lambda item: item['timestamp'],
                       reverse=True)
    context = {
        'domain': domain,
        'index': index_id,
        'capture_count': len(ordered),
        'captures': ordered[:100],
        'captures_truncated': len(ordered) > 100 or len(lines) >= 200,
        'scope': ('Latest Common Crawl index only, capped at 200 rows. A '
                  'crawled URL is a historical record, not current exposure; '
                  'absence from one crawl proves nothing.'),
    }
    return ('found' if ordered else 'not_found'), context


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32 as a signed 32-bit int (Shodan favicon style).

    Pure Python, so no extra dependency: Shodan hashes the RFC 2045
    base64 encoding of the favicon (76-character lines), not the raw bytes.
    """
    length = len(data)
    h = seed & 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593

    def rotl(value, bits):
        return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF

    for offset in range(0, length - length % 4, 4):
        block = int.from_bytes(data[offset:offset + 4], 'little')
        block = (block * c1) & 0xFFFFFFFF
        block = rotl(block, 15)
        block = (block * c2) & 0xFFFFFFFF
        h ^= block
        h = rotl(h, 13)
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[length - length % 4:]
    block = 0
    for index in range(len(tail) - 1, -1, -1):
        block = (block << 8) | tail[index]
    if tail:
        block = (block * c1) & 0xFFFFFFFF
        block = rotl(block, 15)
        block = (block * c2) & 0xFFFFFFFF
        h ^= block
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h


def _direct_host_probe(host: str, port: int) -> dict:
    """One bounded HTTPS connection to the exact host the analyst entered.

    DNS answers are validated before connecting and the connection goes to
    a validated public address with SNI/certificate verification for the
    entered host, so a name resolving to private/reserved space is refused
    instead of followed. Only ``GET /favicon.ico`` is requested, redirects
    are reported but never followed, and the body is capped.
    """
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        raise LookupError('No se pudo resolver el host introducido / The entered host could not be resolved') from None
    addresses = []
    for info in infos:
        address = info[4][0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            raise LookupError('El host resuelve a una dirección no válida / Host resolves to an invalid address') from None
        if not parsed.is_global or parsed.is_multicast:
            raise LookupError('El host resuelve a una IP privada/reservada: sonda rechazada / Host resolves to a private/reserved IP: probe refused')
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise LookupError('No se pudo resolver el host introducido / The entered host could not be resolved')
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    raw_socket = socket.create_connection((addresses[0], port), timeout=TIMEOUT)
    try:
        with context.wrap_socket(raw_socket, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True) or b''
            certificate = tls.getpeercert() or {}
            result = {
                'host': host, 'port': port,
                'resolved_addresses': addresses[:10],
                'tls_version': tls.version() or '',
                'cipher': (tls.cipher() or ('',))[0],
                'certificate_sha256': hashlib.sha256(der).hexdigest() if der else '',
                'certificate_subject': _bounded_text(
                    ', '.join(f'{key}={value}' for part in certificate.get('subject', ())
                              for key, value in part), 500),
                'certificate_issuer': _bounded_text(
                    ', '.join(f'{key}={value}' for part in certificate.get('issuer', ())
                              for key, value in part), 500),
                'certificate_sans': sorted({
                    name for kind, name in certificate.get('subjectAltName', ())
                    if kind == 'DNS' and _valid_hostname(name)})[:50],
                'certificate_not_before': _bounded_text(certificate.get('notBefore'), 64),
                'certificate_not_after': _bounded_text(certificate.get('notAfter'), 64),
                'certificate_serial': _bounded_text(certificate.get('serialNumber'), 128),
            }
            authority = f'[{host}]' if ':' in host else host
            if port != 443:
                authority += f':{port}'
            request = (
                f'GET /favicon.ico HTTP/1.1\r\nHost: {authority}\r\n'
                'User-Agent: HunterSuite-OSINT/1.0\r\nAccept: image/*,*/*;q=0.1\r\n'
                'Connection: close\r\n\r\n').encode('ascii', 'ignore')
            tls.sendall(request)
            chunks, size = [], 0
            deadline = time.monotonic() + TIMEOUT
            while size <= 512 * 1024 and time.monotonic() < deadline:
                chunk = tls.recv(16384)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            raw = b''.join(chunks)
    except LookupError:
        raise
    except (OSError, ssl.SSLError):
        raise LookupError('No se pudo conectar por HTTPS con el host introducido (red, TLS o tiempo de espera) / Could not connect over HTTPS to the entered host (network, TLS or timeout)') from None
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.decode('iso-8859-1', 'replace').split('\r\n')
    status_match = re.match(r'HTTP/\d(?:\.\d)? (\d{3})', lines[0]) if lines else None
    result['favicon_status'] = int(status_match.group(1)) if status_match else None
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(':')
        if sep:
            headers[name.strip().casefold()] = value.strip()
    result['favicon_content_type'] = headers.get('content-type', '')[:100]
    if result['favicon_status'] in (301, 302, 303, 307, 308):
        # Reported, never followed: the redirect target was not entered.
        result['favicon_redirect_location'] = headers.get('location', '')[:500]
        body = b''
    elif headers.get('transfer-encoding', '').casefold() == 'chunked':
        decoded, rest = b'', body
        while rest:
            size_line, sep, rest = rest.partition(b'\r\n')
            if not sep:
                break
            try:
                chunk_size = int(size_line.split(b';')[0].strip(), 16)
            except ValueError:
                break
            if chunk_size == 0:
                break
            decoded += rest[:chunk_size]
            rest = rest[chunk_size + 2:]
            if len(decoded) > 256 * 1024:
                break
        body = decoded
    elif headers.get('content-length', '').isdigit():
        body = body[:int(headers['content-length'])]
    if result['favicon_status'] == 200 and body:
        if len(body) > 256 * 1024:
            raise LookupError('El favicon supera el límite de 256 KiB / Favicon exceeds the 256 KiB limit')
        result['favicon_size'] = len(body)
        result['favicon_mmh3'] = mmh3_32(base64.encodebytes(body))
        result['favicon_md5'] = hashlib.md5(body).hexdigest()
        result['favicon_sha256'] = hashlib.sha256(body).hexdigest()
        result['shodan_query'] = f"http.favicon.hash:{result['favicon_mmh3']}"
    result['scope'] = ('Direct probe of the exact entered host only: one TLS '
                       'handshake and GET /favicon.ico, no redirects followed. '
                       'A shared favicon/certificate hash is a pivot lead, not '
                       'proof of common ownership or operation. JARM is not '
                       'included (see README).')
    return result


def _asn_rows(items, *, limit=50) -> list:
    rows = []
    if not isinstance(items, list):
        return rows
    for item in items[:5000]:
        if not isinstance(item, dict):
            continue
        asn = item.get('asn')
        if type(asn) is not int or not 0 < asn <= 4294967295:
            continue
        rows.append({'asn': str(asn),
                     'name': _bounded_text(item.get('name')),
                     'description': _bounded_text(item.get('description')),
                     'country_code': _bounded_text(item.get('country_code'), 10)})
        if len(rows) >= limit:
            break
    return rows


def _prefix_rows(items, *, limit=100) -> list:
    rows = []
    if not isinstance(items, list):
        return rows
    for item in items[:10000]:
        prefix = item.get('prefix') if isinstance(item, dict) else item
        try:
            network = ipaddress.ip_network(prefix)
        except (ValueError, TypeError):
            continue
        row = {'prefix': str(network)}
        if isinstance(item, dict):
            row['name'] = _bounded_text(item.get('name'))
            row['country_code'] = _bounded_text(item.get('country_code'), 10)
        if row not in rows:
            rows.append(row)
        if len(rows) >= limit:
            break
    return rows


def _virustotal_context(data: dict, value: str, kind: str) -> tuple[str, dict]:
    body = data.get('data')
    if not isinstance(body, dict) or not isinstance(body.get('attributes'), dict):
        raise LookupError('VirusTotal devolvió un error o formato inesperado / VirusTotal returned an error or unexpected format')
    attributes = body['attributes']
    stats = attributes.get('last_analysis_stats')
    stats = stats if isinstance(stats, dict) else {}
    clean_stats = {name: stats[name] for name in
                   ('harmless', 'malicious', 'suspicious', 'undetected', 'timeout')
                   if type(stats.get(name)) is int and 0 <= stats[name] <= 10000}
    categories = attributes.get('categories')
    category_rows = []
    if isinstance(categories, dict):
        category_rows = [f'{_bounded_text(name, 100)}: {_bounded_text(label, 100)}'
                         for name, label in list(categories.items())[:20]]
    context = {
        'indicator': value, 'indicator_kind': kind,
        'object_type': _bounded_text(body.get('type'), 50),
        'reputation': attributes.get('reputation')
        if type(attributes.get('reputation')) is int else None,
        'last_analysis_stats': clean_stats,
        'last_analysis_date': attributes.get('last_analysis_date')
        if type(attributes.get('last_analysis_date')) is int else None,
        'categories': category_rows,
        'scope': ('Existing VirusTotal report only; nothing was submitted '
                  'for scanning. Engine counts are third-party opinions to '
                  'review, not a verdict or attribution.'),
    }
    for name in ('registrar', 'as_owner', 'country', 'network',
                 'meaningful_name', 'type_description', 'title'):
        if attributes.get(name) is not None:
            context[name] = _bounded_text(attributes.get(name))
    for name in ('creation_date', 'asn', 'size', 'last_http_response_code'):
        if type(attributes.get(name)) is int:
            context[name] = attributes[name]
    return 'found', context


def _urlscan_context(data: dict, value: str) -> tuple[str, dict]:
    results = data.get('results')
    total = data.get('total')
    if not isinstance(results, list) or len(results) > 100 or type(total) is not int:
        raise LookupError('urlscan.io devolvió un error o formato inesperado / urlscan.io returned an error or unexpected format')
    rows = []
    for item in results[:20]:
        if not isinstance(item, dict):
            continue
        task = item.get('task') if isinstance(item.get('task'), dict) else {}
        page = item.get('page') if isinstance(item.get('page'), dict) else {}
        verdicts = item.get('verdicts') if isinstance(item.get('verdicts'), dict) else {}
        overall = verdicts.get('overall') if isinstance(verdicts.get('overall'), dict) else {}
        page_url = _bounded_text(page.get('url'), 2048)
        try:
            page_url = _url(page_url) if page_url else ''
        except LookupError:
            page_url = ''
        rows.append({
            'scan_time': _bounded_text(task.get('time'), 64),
            'visibility': _bounded_text(task.get('visibility'), 20),
            'page_url': page_url,
            'page_domain': _valid_hostname(page.get('domain')),
            'page_ip': _bounded_text(page.get('ip'), 64),
            'page_asn': _bounded_text(page.get('asn'), 20),
            'page_asn_name': _bounded_text(page.get('asnname')),
            'page_country': _bounded_text(page.get('country'), 10),
            'page_server': _bounded_text(page.get('server'), 200),
            'page_title': _bounded_text(page.get('title'), 300),
            'verdict_malicious': overall.get('malicious')
            if type(overall.get('malicious')) is bool else None,
            'verdict_score': overall.get('score')
            if type(overall.get('score')) is int else None,
            'result_url': ('https://urlscan.io/result/' + item['_id'] + '/')
            if isinstance(item.get('_id'), str)
            and re.fullmatch(r'[0-9a-f-]{36}', item['_id']) else '',
        })
    context = {
        'indicator': value, 'total': total, 'results': rows,
        'scope': ('Search of past urlscan.io scans only; no new scan was '
                  'submitted and the indicator was not visited. Free '
                  'accounts may only search recent history; absence proves '
                  'nothing.'),
    }
    return ('found' if rows else 'not_found'), context


def _circl_pdns_context(text: str, value: str) -> tuple[str, dict]:
    if not isinstance(text, str):
        raise LookupError('CIRCL Passive DNS devolvió un formato inesperado / CIRCL Passive DNS returned an unexpected format')
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) > 5000:
        raise LookupError('CIRCL Passive DNS devolvió demasiadas filas / CIRCL Passive DNS returned too many rows')
    records, seen = [], set()
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        record = {
            'rrname': _bounded_text(row.get('rrname'), 500),
            'rrtype': _bounded_text(row.get('rrtype'), 20),
            'rdata': _bounded_text(row.get('rdata'), 500),
            'count': _bounded_text(row.get('count'), 32),
            'time_first': _bounded_text(row.get('time_first'), 32),
            'time_last': _bounded_text(row.get('time_last'), 32),
        }
        token = json.dumps(record, sort_keys=True)
        if token in seen or not record['rrtype']:
            continue
        seen.add(token)
        records.append(record)
        if len(records) >= 100:
            break
    context = {
        'indicator': value, 'record_count': len(records), 'records': records,
        'records_truncated': len(lines) >= 100,
        'scope': ('Historical passive-DNS observations (active resolver '
                  'disabled, first 100 records). Old resolutions are not '
                  'current hosting, ownership or attribution.'),
    }
    return ('found' if records else 'not_found'), context


def _entity_type(provider: str, value: str) -> str:
    if provider == 'crtsh_org':
        return 'organization'
    if provider == 'favicon_tls':
        host, _port = _split_host_target(value)
        try:
            _public_ip(host)
            return 'ip'
        except LookupError:
            return 'domain'
    return indicator_kind(value)

def lookup(provider: str, value: str, *, fetch=None, api_key=None, max_age_days=30,
           abusech_key=None, provider_keys=None, probe=None,
           enforce_rate_limit=True) -> dict:
    value, url = query_spec(provider, value)
    secret = ''
    secrets = []
    state = context = summary = None
    if provider in ('crtsh_domain', 'crtsh_org', 'wayback_cdx', 'commoncrawl',
                    'favicon_tls', 'asn_expansion', 'virustotal',
                    'urlscan_search', 'circl_pdns'):
        if enforce_rate_limit and fetch is None and probe is None:
            check_provider_rate_limit(provider)
        request = fetch or _request
        if provider in ('crtsh_domain', 'crtsh_org'):
            organization = provider == 'crtsh_org'
            urls = [url]
            if not organization:
                urls.append('https://crt.sh/?' + urlencode(
                    {'q': value, 'deduplicate': 'Y', 'output': 'json'}))
            rows_list, errors = [], []
            for query_url in urls:
                try:
                    status, data = request(query_url, json_array=True,
                                           max_bytes=2 * 1024 * 1024, timeout=20)
                    if status != 200:
                        raise _http_error(status)
                    rows_list.append(data)
                except LookupError as error:
                    errors.append(str(error))
            if not rows_list:
                raise LookupError(errors[0])
            state, context = _crtsh_context(rows_list, value,
                                            organization=organization)
            if errors:
                context['partial_errors'] = errors
            if organization:
                summary = (f"crt.sh: {context['certificate_count']} certificados y "
                           f"{context['hostname_count']} nombres para la organización "
                           f"«{value}». Nombres en certificados CT: no prueban "
                           'propiedad ni despliegue actual. / '
                           f"crt.sh: {context['certificate_count']} certificates and "
                           f"{context['hostname_count']} names for organization "
                           f"\"{value}\". CT-log names do not prove ownership or "
                           'current deployment.')
            else:
                summary = (f"crt.sh: {context['subdomain_count']} nombres bajo "
                           f"{value}, {context['sibling_count']} nombres hermanos en "
                           f"los mismos certificados ({context['certificate_count']} "
                           'certificados). Registros CT históricos: no prueban '
                           'propiedad ni despliegue actual. / '
                           f"crt.sh: {context['subdomain_count']} names under "
                           f"{value}, {context['sibling_count']} sibling names on "
                           f"the same certificates ({context['certificate_count']} "
                           'certificates). Historical CT records do not prove '
                           'ownership or current deployment.')
            if state == 'not_found':
                summary = ('Sin certificados en crt.sh para esta consulta. La '
                           'ausencia en CT no prueba que no existan servicios. / '
                           'No crt.sh certificates for this query; CT absence '
                           'does not prove no services exist.')
        elif provider == 'wayback_cdx':
            status, data = request(url, json_array=True,
                                   max_bytes=1024 * 1024, timeout=20)
            if status != 200:
                raise _http_error(status)
            state, context = _wayback_context(data, value)
            summary = (f"Wayback CDX: {context['capture_count']} URL archivadas "
                       f"bajo {value}"
                       + (f" ({context['earliest'][:4]}–{context['latest'][:4]})"
                          if context['capture_count'] else '')
                       + '. Histórico acotado: no es exposición actual y el '
                         'archivo es incompleto. / '
                       f"Wayback CDX: {context['capture_count']} archived URLs "
                       f"under {value}. Bounded history: not current exposure, "
                       'and the archive is incomplete.')
        elif provider == 'commoncrawl':
            status, indexes = request(url, json_array=True,
                                      max_bytes=512 * 1024, timeout=20)
            if status != 200 or not isinstance(indexes, list) or not indexes \
                    or not isinstance(indexes[0], dict):
                raise LookupError('Common Crawl no devolvió su lista de índices / Common Crawl did not return its index list')
            index_id = _bounded_text(indexes[0].get('id'), 64)
            cdx_api = indexes[0].get('cdx-api')
            # The endpoint comes from the response, so pin it to the known
            # index host and collection shape before following it.
            if not re.fullmatch(r'CC-MAIN-\d{4}-\d{2}', index_id) or not isinstance(cdx_api, str) \
                    or not re.fullmatch(
                        r'https://index\.commoncrawl\.org/CC-MAIN-\d{4}-\d{2}-index',
                        cdx_api):
                raise LookupError('Common Crawl devolvió un índice no válido / Common Crawl returned an invalid index')
            query_url = cdx_api + '?' + urlencode({
                'url': value, 'matchType': 'domain', 'output': 'json',
                'limit': 200})
            status, data = request(query_url, text=True,
                                   max_bytes=1024 * 1024, timeout=20)
            if status == 404:
                state, context = _commoncrawl_context(index_id, '', value)
            elif status != 200:
                raise _http_error(status)
            else:
                state, context = _commoncrawl_context(index_id, data, value)
            context['index_url'] = query_url
            summary = (f"Common Crawl ({index_id}): {context['capture_count']} "
                       f"URL indexadas bajo {value}. Solo el rastreo más "
                       'reciente y acotado: no es exposición actual. / '
                       f"Common Crawl ({index_id}): {context['capture_count']} "
                       f"indexed URLs under {value}. Latest crawl only, "
                       'bounded: not current exposure.')
        elif provider == 'favicon_tls':
            host, port = _split_host_target(value)
            context = (probe or _direct_host_probe)(host, port)
            if not isinstance(context, dict) or context.get('host') != host:
                raise LookupError('La sonda directa devolvió un host inesperado / Direct probe returned an unexpected host')
            state = 'found'
            if 'favicon_mmh3' in context:
                summary = (f"Favicon de {value}: mmh3 {context['favicon_mmh3']} "
                           f"(Shodan http.favicon.hash:{context['favicon_mmh3']}), "
                           f"SHA-256 {context['favicon_sha256'][:16]}…; certificado "
                           f"TLS SHA-256 {context['certificate_sha256'][:16]}…. "
                           'Hashes compartidos son pistas de pivote, no prueba de '
                           'propiedad común. / '
                           f"Favicon for {value}: mmh3 {context['favicon_mmh3']} "
                           f"(Shodan http.favicon.hash:{context['favicon_mmh3']}); "
                           'shared hashes are pivot leads, not proof of common '
                           'ownership.')
            else:
                summary = (f"Sin favicon utilizable en {value} "
                           f"(HTTP {context.get('favicon_status')}; redirecciones "
                           'no seguidas), pero se obtuvo la huella del certificado '
                           f"TLS SHA-256 {context.get('certificate_sha256', '')[:16]}…. / "
                           f"No usable favicon at {value} "
                           f"(HTTP {context.get('favicon_status')}; redirects not "
                           'followed), but the TLS certificate fingerprint was '
                           'obtained.')
        elif provider == 'asn_expansion':
            status, data = request(url)
            if status == 404:
                state, context = 'not_found', {'ip': value, 'prefixes': []}
                summary = ('Sin prefijos anunciados en BGPView para esta IP; no '
                           'se expandió ningún ASN. / No announced BGPView '
                           'prefixes for this IP; no ASN was expanded.')
            else:
                if status != 200:
                    raise _http_error(status)
                context = _bgpview_context(data, value)
                context['ip'] = value
                errors = []
                asns = []
                for row in context['prefixes']:
                    if row['asn'].isdigit() and row['asn'] not in asns:
                        asns.append(row['asn'])
                context['expanded_asns'] = []
                for asn in asns[:3]:
                    expansion = {'asn': asn}
                    endpoints = {
                        'bgpview_prefixes': (
                            f'https://api.bgpview.io/asn/{asn}/prefixes', 'bgpview'),
                        'bgpview_peers': (
                            f'https://api.bgpview.io/asn/{asn}/peers', 'bgpview'),
                        'ripestat_announced_prefixes': (
                            'https://stat.ripe.net/data/announced-prefixes/data.json?'
                            + urlencode({'resource': f'AS{asn}'}), 'ripe'),
                        'ripestat_neighbours': (
                            'https://stat.ripe.net/data/asn-neighbours/data.json?'
                            + urlencode({'resource': f'AS{asn}'}), 'ripe'),
                    }
                    for name, (endpoint, _kind) in endpoints.items():
                        try:
                            sub_status, sub_data = request(
                                endpoint, max_bytes=2 * 1024 * 1024, timeout=20)
                            if sub_status != 200 or not isinstance(sub_data, dict) \
                                    or sub_data.get('status') not in ('ok', None) \
                                    or not isinstance(sub_data.get('data'), dict):
                                raise LookupError(f'{name}: HTTP {sub_status}')
                            body = sub_data['data']
                            if name == 'bgpview_prefixes':
                                expansion[name] = _prefix_rows(
                                    (body.get('ipv4_prefixes') or [])
                                    + (body.get('ipv6_prefixes') or []))
                            elif name == 'bgpview_peers':
                                expansion[name] = _asn_rows(
                                    (body.get('ipv4_peers') or [])
                                    + (body.get('ipv6_peers') or []))
                            elif name == 'ripestat_announced_prefixes':
                                expansion[name] = _prefix_rows(body.get('prefixes'))
                            else:
                                neighbours = []
                                for item in body.get('neighbours') or []:
                                    if isinstance(item, dict) \
                                            and type(item.get('asn')) is int:
                                        neighbours.append({
                                            'asn': str(item['asn']),
                                            'type': _bounded_text(item.get('type'), 20),
                                            'v4_peers': item.get('v4_peers')
                                            if type(item.get('v4_peers')) is int else None,
                                            'v6_peers': item.get('v6_peers')
                                            if type(item.get('v6_peers')) is int else None})
                                neighbours.sort(
                                    key=lambda row: -(row['v4_peers'] or 0))
                                expansion[name] = neighbours[:50]
                                counts = body.get('neighbour_counts')
                                if isinstance(counts, dict):
                                    expansion['ripestat_neighbour_counts'] = {
                                        key: counts[key] for key in
                                        ('left', 'right', 'uncertain', 'unique')
                                        if type(counts.get(key)) is int}
                        except LookupError as error:
                            errors.append(str(error)[:200])
                    context['expanded_asns'].append(expansion)
                if errors:
                    context['partial_errors'] = errors[:10]
                state = 'found' if context['prefixes'] else 'not_found'
                first = context['prefixes'][0] if context['prefixes'] else None
                summary = (
                    f"Expansión ASN de {value}: prefijo {first['prefix']}, "
                    f"AS{first['asn']} {first['asn_name']}; rangos anunciados y "
                    'vecinos BGP acotados de BGPView/RIPEstat'
                    + (' (con errores parciales)' if errors else '')
                    + '. Contexto de routing: no prueba propiedad, reputación '
                      'ni atribución. / '
                    f"ASN expansion for {value}: prefix {first['prefix']}, "
                    f"AS{first['asn']} {first['asn_name']}; bounded announced "
                    'ranges and BGP neighbours from BGPView/RIPEstat. Routing '
                    'context only; not ownership, reputation or attribution.'
                    if first else
                    'Sin prefijos anunciados para expandir. / No announced '
                    'prefixes to expand.')
        elif provider in KEYED_PROVIDERS:
            supplied = (provider_keys or {}).get(provider)
            if provider == 'virustotal':
                raw_key = supplied or os.getenv('VT_API_KEY')
                if not raw_key or not str(raw_key).strip():
                    raise LookupError('VirusTotal requiere su clave gratuita: configúrala como VT_API_KEY en Configuración o introduce una temporal. Sin clave no se consulta nada. / VirusTotal requires its free key: configure VT_API_KEY in Settings or enter a temporary key. Nothing is queried without one.')
                secret = _validated_key(raw_key)
                secrets.append(secret)
                try:
                    status, data = request(url, headers={'x-apikey': secret})
                except LookupError as error:
                    raise LookupError(str(error).replace(secret, '[redacted]')) from None
                if status == 404:
                    state, context = 'not_found', {'indicator': value}
                    summary = ('Sin informe en VirusTotal para este indicador. '
                               'La ausencia no garantiza que sea seguro. / No '
                               'VirusTotal report for this indicator; absence '
                               'does not establish safety.')
                elif status != 200:
                    raise _http_error(status)
                else:
                    kind = indicator_kind(value)
                    state, context = _virustotal_context(data, value, kind)
                    stats = context['last_analysis_stats']
                    summary = (f"VirusTotal: {stats.get('malicious', 0)} motores "
                               f"malicioso, {stats.get('suspicious', 0)} sospechoso, "
                               f"{stats.get('harmless', 0)} inofensivo"
                               + (f"; reputación {context['reputation']}"
                                  if context['reputation'] is not None else '')
                               + '. Informe existente, sin enviar nada a analizar; '
                                 'opiniones de terceros para revisar, no un '
                                 'veredicto ni atribución. / '
                               f"VirusTotal: {stats.get('malicious', 0)} engines "
                               f"malicious, {stats.get('suspicious', 0)} suspicious, "
                               f"{stats.get('harmless', 0)} harmless. Existing "
                               'report only, nothing submitted; third-party '
                               'opinions to review, not a verdict or attribution.')
            elif provider == 'urlscan_search':
                raw_key = supplied or os.getenv('URLSCAN_API_KEY')
                if not raw_key or not str(raw_key).strip():
                    raise LookupError('urlscan.io requiere su clave gratuita: configúrala como URLSCAN_API_KEY en Configuración o introduce una temporal. Sin clave no se consulta nada. / urlscan.io requires its free key: configure URLSCAN_API_KEY in Settings or enter a temporary key. Nothing is queried without one.')
                secret = _validated_key(raw_key)
                secrets.append(secret)
                try:
                    status, data = request(url, headers={'API-Key': secret})
                except LookupError as error:
                    raise LookupError(str(error).replace(secret, '[redacted]')) from None
                if status != 200:
                    raise _http_error(status)
                state, context = _urlscan_context(data, value)
                summary = (f"urlscan.io: {context['total']} escaneos pasados "
                           f"coinciden con {value} (se muestran "
                           f"{len(context['results'])}). Solo búsqueda de "
                           'escaneos existentes: no se envió ningún escaneo nuevo '
                           'ni se visitó el indicador. / '
                           f"urlscan.io: {context['total']} past scans match "
                           f"{value} ({len(context['results'])} shown). Search "
                           'of existing scans only; no new scan was submitted '
                           'and the indicator was not visited.')
            else:  # circl_pdns
                if isinstance(supplied, (list, tuple)) and len(supplied) == 2:
                    username, password = supplied
                elif isinstance(supplied, dict):
                    username = supplied.get('username')
                    password = supplied.get('password')
                else:
                    username = os.getenv('CIRCL_PDNS_USERNAME')
                    password = supplied or os.getenv('CIRCL_PDNS_PASSWORD')
                if not username or not str(username).strip() \
                        or not password or not str(password).strip():
                    raise LookupError('CIRCL Passive DNS requiere credenciales de acceso aprobado por CIRCL (socios de confianza, no una clave gratuita autoservicio): configura CIRCL_PDNS_USERNAME y CIRCL_PDNS_PASSWORD en Configuración. Sin credenciales no se consulta nada. / CIRCL Passive DNS requires CIRCL-approved access credentials (trusted partners, not a self-service free key): configure CIRCL_PDNS_USERNAME and CIRCL_PDNS_PASSWORD in Settings. Nothing is queried without credentials.')
                username = _validated_key(str(username))
                secret = _validated_key(str(password))
                token = base64.b64encode(
                    f'{username}:{secret}'.encode()).decode()
                secrets.extend([secret, token])
                try:
                    status, data = request(url, text=True, headers={
                        'Authorization': f'Basic {token}',
                        'dribble-paginate-count': '100',
                        'dribble-disable-active-query': '1'})
                except LookupError as error:
                    message = str(error).replace(secret, '[redacted]') \
                        .replace(token, '[redacted]')
                    raise LookupError(message) from None
                if status == 404:
                    state, context = _circl_pdns_context('', value)
                elif status != 200:
                    raise _http_error(status)
                else:
                    state, context = _circl_pdns_context(data, value)
                summary = (f"CIRCL Passive DNS: {context['record_count']} "
                           f"observaciones históricas para {value} (máx. 100, "
                           'sin resolvedor activo). Resoluciones antiguas no '
                           'prueban alojamiento actual ni atribución. / '
                           f"CIRCL Passive DNS: {context['record_count']} "
                           f"historical observations for {value} (max 100, "
                           'active resolver disabled). Old resolutions do not '
                           'prove current hosting or attribution.')
        status, data = 200, {}
    elif provider == 'abuseipdb':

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
    elif provider in ABUSECH_PROVIDERS:
        raw_key = abusech_key or os.getenv('ABUSECH_AUTH_KEY')
        if not raw_key or not str(raw_key).strip():
            raise LookupError('abuse.ch exige una Auth-Key gratuita desde 2025: crea una en auth.abuse.ch y configúrala como ABUSECH_AUTH_KEY o introduce una temporal. / abuse.ch requires a free Auth-Key since 2025: create one at auth.abuse.ch and configure ABUSECH_AUTH_KEY or enter a temporary key.')
        secret = _validated_key(raw_key)
        if provider == 'urlhaus':
            if url.endswith('/url/'):
                form = {'url': value}
            elif url.endswith('/host/'):
                form = {'host': value}
            else:
                form = {('md5_hash' if len(value) == 32 else 'sha256_hash'): value}
            body, content_type = urlencode(form).encode(), 'application/x-www-form-urlencoded'
        else:
            kind = indicator_kind(value)
            payload = ({'query': 'search_hash', 'hash': value} if kind == 'hash'
                       else {'query': 'search_ioc', 'search_term': value, 'exact_match': True})
            body, content_type = json.dumps(payload).encode(), 'application/json'
        try:
            status, data = (fetch or _request)(url, headers={'Auth-Key': secret},
                                               data=body, content_type=content_type)
        except LookupError as error:
            raise LookupError(str(error).replace(secret, '[redacted]')) from None
        except (URLError, OSError, ValueError):
            raise LookupError('No se pudo consultar abuse.ch (red, TLS o formato) / abuse.ch unavailable (network, TLS or format)') from None
        if status != 200:
            raise _http_error(status)
    elif provider == 'openphish':
        status, data = (fetch or _request)(url, text=True)
        if status != 200 or not isinstance(data, str):
            raise LookupError('No se pudo descargar el feed público de OpenPhish / OpenPhish public feed unavailable')
    else:
        status, data = (fetch or _request)(url)
    if provider != 'openphish' and (status not in (200, 404) or not isinstance(data, dict)):
        raise LookupError('Respuesta de fuente inesperada / Unexpected provider response')
    observed = utc_now()
    if summary is not None:
        pass  # pivot/keyed branches above already built state/context/summary
    elif provider == 'circl':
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
    elif provider == 'internetdb':
        if status == 404:
            state, context = 'not_found', {'ip': value}
            summary = 'Sin datos en Shodan InternetDB para esta IP. La ausencia no prueba que no exponga servicios. / No Shodan InternetDB data for this IP; absence does not prove it exposes no services.'
        else:
            context = _internetdb_context(data, value)
            state = 'found'
            summary = (f"InternetDB: {len(context['ports'])} puertos observados"
                       + (f" ({', '.join(map(str, context['ports'][:20]))})" if context['ports'] else '')
                       + f", {len(context['vulns'])} vulnerabilidades asociadas y {len(context['cpes'])} CPE. "
                       'Es una foto de escaneos pasados, no prueba exposición actual ni quién opera el host. / '
                       f"InternetDB: {len(context['ports'])} observed ports, {len(context['vulns'])} associated "
                       'vulnerabilities. A snapshot of past scans, not proof of current exposure or host operator.')
    elif provider == 'bgpview':
        if status == 404:
            state, context = 'not_found', {'ip': value, 'prefixes': []}
        else:
            context = _bgpview_context(data, value)
            state = 'found' if context['prefixes'] else 'not_found'
        if state == 'found':
            first = context['prefixes'][0]
            summary = (f"BGPView: prefijo {first['prefix']}, ASN {first['asn']} {first['asn_name']}. "
                       'Contexto de routing; no prueba propiedad, reputación ni atribución. / '
                       f"BGPView: prefix {first['prefix']}, ASN {first['asn']} {first['asn_name']}. "
                       'Routing context only; not ownership, reputation or attribution.')
        else:
            summary = 'Sin prefijos anunciados en BGPView para esta IP. No establece reputación ni ausencia de actividad. / No announced prefixes in BGPView for this IP; this does not establish reputation or absence of activity.'
    elif provider == 'urlhaus':
        state, context = _urlhaus_context(data, value, secret)
        if state == 'found':
            detail = context.get('threat') or context.get('signature') or (
                f"{context['url_count']} URLs" if 'url_count' in context else '')
            summary = (f'URLhaus registra este indicador como distribución de malware ({detail}). '
                       'Es un reporte comunitario de abuse.ch: revísalo antes de actuar; no atribuye al operador. / '
                       f'URLhaus lists this indicator for malware distribution ({detail}). '
                       'An abuse.ch community report: review before acting; it does not attribute the operator.')
        else:
            summary = 'Sin coincidencia en URLhaus. La ausencia no garantiza que sea seguro. / No URLhaus match; absence does not establish safety.'
    elif provider == 'threatfox':
        state, context = _threatfox_context(data, value)
        if state == 'found':
            families = sorted({row['malware_printable'] or row['malware'] for row in context['iocs']} - {''})
            summary = (f"ThreatFox: {context['ioc_count']} IOC asociados"
                       + (f" ({', '.join(families[:5])})" if families else '')
                       + '. Reporte comunitario de abuse.ch con nivel de confianza; revísalo, no atribuye al operador. / '
                       f"ThreatFox: {context['ioc_count']} associated IOCs"
                       + (f" ({', '.join(families[:5])})" if families else '')
                       + '. An abuse.ch community report with confidence levels; review it, it does not attribute the operator.')
        else:
            summary = 'Sin coincidencia en ThreatFox (la API solo expone IOC de los últimos 6 meses). La ausencia no garantiza que sea seguro. / No ThreatFox match (the API only exposes IOCs from the last 6 months); absence does not establish safety.'
    elif provider == 'openphish':
        state, context = _openphish_context(data, value)
        if state == 'found':
            summary = ('La URL exacta aparece en el feed comunitario de OpenPhish como phishing activo. '
                       'No la visites; es un reporte de terceros para revisar. / '
                       'The exact URL appears in the OpenPhish community feed as active phishing. '
                       'Do not visit it; it is a third-party report to review.')
        else:
            summary = (f"Sin coincidencia exacta en el feed comunitario de OpenPhish "
                       f"({context['feed_entries']} URLs, {context['host_matches']} del mismo host). "
                       'El feed gratuito es un subconjunto pequeño y con retraso: la ausencia no garantiza que sea seguro. '
                       'La URL no se envió a OpenPhish; la comparación fue local. / '
                       f"No exact match in the OpenPhish community feed ({context['feed_entries']} URLs, "
                       f"{context['host_matches']} on the same host). The free feed is a small delayed subset: "
                       'absence does not establish safety. The URL was not sent to OpenPhish; matching was local.')
    else:
        context = _abuse_context(data, value, max_age_days, secret)
        state = 'found' if context['totalReports'] else 'not_found'
        summary = (f"AbuseIPDB: {context['abuseConfidenceScore']}/100; {context['totalReports']} reportes en {max_age_days} días. Reputación comunitaria, no atribución; cero reportes no garantiza seguridad. / Community abuse reputation, not attribution; zero reports does not establish safety.")
    for secret_value in [secret, *secrets]:
        if secret_value:
            context = json.loads(json.dumps(context).replace(secret_value, '[redacted]'))
            summary = summary.replace(secret_value, '[redacted]')
    evidence = {'provider': PROVIDERS[provider]['name'], 'provider_id': provider, 'query': value, 'query_url': url, 'documentation': PROVIDERS[provider]['docs'], 'retrieved_at': observed, 'status': state, 'context': context, 'entity_type': _entity_type(provider, value), 'scope': 'Public OSINT context; analyst review required; no automatic attribution'}
    # Observation time does not change content identity on repeat queries.
    token = json.dumps({'provider': provider, 'query': value, 'status': state, 'context': context}, ensure_ascii=False, sort_keys=True, allow_nan=False)
    identifier = 'osint-' + hashlib.sha256(token.encode()).hexdigest()[:32]
    return {'id': identifier, 'title': PROVIDERS[provider]['name'] + ' · ' + value[:80], 'summary': summary, 'source': PROVIDERS[provider]['name'], 'source_url': url, 'observed_at': observed, 'event_at': '', 'severity': 'info', 'kind': 'osint_context', 'entity_values': [value], 'confidence': 'unknown', 'validation': 'unverified', 'evidence': evidence}


def lookup_bundle(finding: dict) -> dict:
    provider = finding['evidence']['provider_id']
    kind = finding['evidence'].get('entity_type') or PROVIDERS[provider]['kind']
    return make_bundle('Hunter OSINT', [finding], [{'type': kind, 'value': finding['evidence']['query'], 'label': 'Explicit OSINT query'}])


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


def render_enrichment(values, *, key: str, language: str = 'es', store=None, case_id: str = '', on_finding=None, api_key=None, abusech_key=None, provider_keys=None, providers=None):
    """UI has no I/O until the analyst chooses a query and clicks its button."""
    import streamlit as st
    def tr(es, en):
        return es if language == 'es' else en
    with st.expander(tr('Enriquecimiento OSINT explícito', 'Explicit OSINT enrichment')):
        st.caption(tr('Solo el indicador elegido sale a internet al pulsar Consultar, y solo hacia la fuente elegida. Sin clave: CIRCL Hashlookup, RIPEstat/BGPView (prefijo/ASN y expansión ASN), Shodan InternetDB, OpenPhish (comparación local, la URL no se envía), crt.sh (dominio/organización), Wayback CDX y Common Crawl (histórico de URL acotado). Con clave gratuita en Configuración, y solo si la configuras: VirusTotal (VT_API_KEY; solo informes existentes, nunca se envía nada a analizar), urlscan.io (URLSCAN_API_KEY; solo búsqueda de escaneos pasados, nunca se envía un escaneo nuevo) y abuse.ch/AbuseIPDB. CIRCL Passive DNS exige credenciales de acceso aprobado por CIRCL (CIRCL_PDNS_USERNAME/PASSWORD), no una clave autoservicio. A cada servicio solo sale el indicador elegido y su clave; las claves nunca entran en la evidencia. Los listados son reportes de terceros: requieren revisión, la ausencia no garantiza seguridad y nada atribuye ataques. Nunca se visitan URLs de indicadores ni .onion, con una única excepción explícita: la sonda «Favicon hash + TLS» conecta directamente por HTTPS al host exacto que introduces (GET /favicon.ico, sin seguir redirecciones; IP privadas/reservadas rechazadas), así que ese host verá tu IP.', 'Only the selected indicator leaves this machine when you click Query, and only to the chosen provider. No key needed: CIRCL Hashlookup, RIPEstat/BGPView (prefix/ASN and ASN expansion), Shodan InternetDB, OpenPhish (local matching, the URL is never sent), crt.sh (domain/organization), Wayback CDX and Common Crawl (bounded URL history). With a free key in Settings, and only if you configure one: VirusTotal (VT_API_KEY; existing reports only, nothing is ever submitted for scanning), urlscan.io (URLSCAN_API_KEY; past-scan search only, no new scan is ever submitted) and abuse.ch/AbuseIPDB. CIRCL Passive DNS requires CIRCL-approved access credentials (CIRCL_PDNS_USERNAME/PASSWORD), not a self-service key. Each service receives only the selected indicator and its own key; keys never enter the evidence. Listings are third-party reports: review them, absence does not establish safety, and nothing attributes attacks. Indicator URLs and .onion are never visited, with one explicit exception: the “Favicon hash + TLS” probe connects directly over HTTPS to the exact host you enter (GET /favicon.ico, no redirects followed; private/reserved IPs refused), so that host will see your IP.'))
        st.markdown('[CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/) · [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) · [BGPView](https://bgpview.docs.apiary.io/) · [Shodan InternetDB](https://internetdb.shodan.io/) · [URLhaus](https://urlhaus-api.abuse.ch/) · [ThreatFox](https://threatfox.abuse.ch/api/) · [OpenPhish](https://openphish.com/) · [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint) · [crt.sh](https://crt.sh/) · [Wayback CDX](https://web.archive.org/) · [Common Crawl](https://index.commoncrawl.org/) · [VirusTotal](https://docs.virustotal.com/reference/overview) · [urlscan.io](https://urlscan.io/docs/api/) · [CIRCL Passive DNS](https://www.circl.lu/services/passive-dns/)')
        options = candidates(values, providers=providers)
        if not options:
            st.info(tr('Añade una IP pública, un dominio, una URL http/https o un hash MD5/SHA-1/SHA-256 para consultar. Las IP privadas/reservadas y los .onion no se envían a estas fuentes.', 'Add a public IP, domain, http/https URL or MD5/SHA-1/SHA-256 hash to query. Private/reserved IPs and .onion are not sent to these sources.'))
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
        selected_abusech_key = abusech_key or os.getenv('ABUSECH_AUTH_KEY')
        if option[0] in ABUSECH_PROVIDERS:
            override = st.text_input(tr('Auth-Key temporal de abuse.ch', 'Temporary abuse.ch Auth-Key'), type='password', key=key + '_abusech_key', help=tr('Gratuita en auth.abuse.ch; se usa solo en esta sesión. Dejar vacío conserva ABUSECH_AUTH_KEY.', 'Free at auth.abuse.ch; used only in this session. Leave empty to use ABUSECH_AUTH_KEY.'))
            selected_abusech_key = override or selected_abusech_key
            if selected_abusech_key:
                st.caption(tr('Auth-Key de abuse.ch disponible; su valor permanece oculto.', 'abuse.ch Auth-Key available; its value remains hidden.'))
            else:
                st.info(tr('abuse.ch exige una Auth-Key gratuita desde 2025: crea una en auth.abuse.ch o configura ABUSECH_AUTH_KEY.', 'abuse.ch requires a free Auth-Key since 2025: create one at auth.abuse.ch or configure ABUSECH_AUTH_KEY.'))
        selected_provider_keys = dict(provider_keys or {})
        keyed_missing = False
        if option[0] in KEYED_PROVIDERS:
            env_name = KEYED_PROVIDERS[option[0]]
            if option[0] == 'circl_pdns':
                configured_user, configured_pass = selected_provider_keys.get(
                    'circl_pdns', (os.getenv('CIRCL_PDNS_USERNAME'),
                                   os.getenv('CIRCL_PDNS_PASSWORD')))
                temp_user = st.text_input(tr('Usuario temporal de CIRCL Passive DNS', 'Temporary CIRCL Passive DNS username'), key=key + '_circl_user', help=tr('Acceso aprobado por CIRCL; se usa solo en esta sesión. Dejar vacío conserva CIRCL_PDNS_USERNAME.', 'CIRCL-approved access; used only in this session. Leave empty to use CIRCL_PDNS_USERNAME.'))
                temp_pass = st.text_input(tr('Clave temporal de CIRCL Passive DNS', 'Temporary CIRCL Passive DNS password'), type='password', key=key + '_circl_pass', help=tr('Se usa solo en esta sesión. Dejar vacío conserva CIRCL_PDNS_PASSWORD.', 'Used only in this session. Leave empty to use CIRCL_PDNS_PASSWORD.'))
                selected_provider_keys['circl_pdns'] = (
                    temp_user or configured_user, temp_pass or configured_pass)
                keyed_missing = not all(selected_provider_keys['circl_pdns'])
                if keyed_missing:
                    st.info(tr('CIRCL Passive DNS requiere credenciales de acceso aprobado por CIRCL (socios de confianza): configúralas en Configuración o introduce unas temporales. Sin credenciales no se consulta nada.', 'CIRCL Passive DNS requires CIRCL-approved access credentials (trusted partners): configure them in Settings or enter temporary ones. Nothing is queried without credentials.'))
                else:
                    st.caption(tr('Credenciales de CIRCL Passive DNS disponibles; sus valores permanecen ocultos. Solo salen el dominio/IP elegido y estas credenciales hacia circl.lu.', 'CIRCL Passive DNS credentials available; their values remain hidden. Only the selected domain/IP and these credentials go to circl.lu.'))
            else:
                label = PROVIDERS[option[0]]['name']
                configured = selected_provider_keys.get(option[0]) or os.getenv(env_name)
                override = st.text_input(tr(f'API key temporal de {label}', f'Temporary {label} API key'), type='password', key=key + '_' + option[0] + '_key', help=tr(f'Gratuita con cuenta en el proveedor; se usa solo en esta sesión. Dejar vacío conserva {env_name}.', f'Free with a provider account; used only in this session. Leave empty to use {env_name}.'))
                selected_provider_keys[option[0]] = override or configured
                keyed_missing = not selected_provider_keys[option[0]]
                sent = (tr('Solo sale el indicador elegido hacia VirusTotal; nunca se envía nada a analizar.', 'Only the selected indicator goes to VirusTotal; nothing is ever submitted for scanning.')
                        if option[0] == 'virustotal' else
                        tr('Solo sale el indicador elegido hacia urlscan.io como búsqueda; nunca se envía un escaneo nuevo.', 'Only the selected indicator goes to urlscan.io as a search; no new scan is ever submitted.'))
                if keyed_missing:
                    st.info(tr(f'{label} requiere su clave gratuita: configúrala en Configuración ({env_name}) o introduce una temporal. Sin clave no se consulta nada.', f'{label} requires its free key: configure it in Settings ({env_name}) or enter a temporary one. Nothing is queried without a key.'))
                else:
                    st.caption(tr(f'Clave de {label} disponible; su valor permanece oculto. ', f'{label} key available; its value remains hidden. ') + sent)
        if option[0] == 'favicon_tls':
            st.warning(tr('Sonda directa: al consultar, InfoHunter conectará por HTTPS al host exacto mostrado (GET /favicon.ico y huella del certificado), sin seguir redirecciones. Ese host verá tu IP. No la uses con hosts que no quieras tocar directamente.', 'Direct probe: on Query, InfoHunter will connect over HTTPS to the exact host shown (GET /favicon.ico and certificate fingerprint), without following redirects. That host will see your IP. Do not use it for hosts you do not want to touch directly.'))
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
        if st.button(tr('Consultar indicador elegido', 'Query selected indicator'), key=key + '_query', disabled=(query_key in cache and not refresh) or (option[0] == 'abuseipdb' and not selected_key) or (option[0] in ABUSECH_PROVIDERS and not selected_abusech_key) or keyed_missing):
            try:
                with st.spinner(tr('Consultando fuente pública…', 'Querying public provider…')):
                    finding = lookup(*option, api_key=selected_key, max_age_days=days, abusech_key=selected_abusech_key, provider_keys=selected_provider_keys)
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
                    reported_at = datetime.fromisoformat(reported.replace('Z', '+00:00')).astimezone(UTC)
                    last.metric(tr('Último reporte', 'Last report'), reported_at.strftime(tr('%d/%m/%Y', '%Y-%m-%d')))
                    last.caption(reported_at.strftime('%H:%M UTC'))
                else:
                    last.metric(tr('Último reporte', 'Last report'), '—')
            st.json(finding['evidence'], expanded=False)
            st.caption(tr('Consulta ya guardada en este expediente o ejecución. Activa la casilla para una nueva petición.', 'Query already saved in this case or run. Enable refresh for a new request.'))
