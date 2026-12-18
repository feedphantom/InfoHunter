"""Small vendored OSINT adapters. Queries only fixed HTTPS APIs after a click.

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
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import ssl
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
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
}
OPENPHISH_FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
ABUSECH_PROVIDERS = ('urlhaus', 'threatfox')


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


def candidates(values) -> list[tuple[str, str]]:
    """Exact IP/hash/domain/URL values. Indicator URLs are never visited;
    they are only sent as text to the chosen feed provider, or matched
    locally for OpenPhish. Commands and .onion are never followed."""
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


def _request(url: str, *, headers=None, data: bytes | None = None,
             content_type: str | None = None, text: bool = False):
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
        )
        if not allowed:
            raise LookupError('Destino de credenciales no permitido / Credential destination rejected')
        for name, secret in headers.items():
            request_headers[name] = _validated_key(secret)
    req = Request(url, headers=request_headers, data=data,
                  method='POST' if data is not None else 'GET')
    try:
        with opener.open(req, timeout=TIMEOUT) as response:
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise LookupError('Respuesta demasiado grande / Provider response exceeds 256 KiB')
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
            if not isinstance(data, dict):
                raise LookupError('Formato de respuesta inesperado / Unexpected provider response')
            return response.status, data
    except HTTPError as error:
        code = error.code
        error.close()
        if code == 404:
            return 404, '' if text else {}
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


def lookup(provider: str, value: str, *, fetch=None, api_key=None, max_age_days=30,
           abusech_key=None) -> dict:
    value, url = query_spec(provider, value)
    secret = ''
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
    if secret:
        context = json.loads(json.dumps(context).replace(secret, '[redacted]'))
    evidence = {'provider': PROVIDERS[provider]['name'], 'provider_id': provider, 'query': value, 'query_url': url, 'documentation': PROVIDERS[provider]['docs'], 'retrieved_at': observed, 'status': state, 'context': context, 'entity_type': indicator_kind(value), 'scope': 'Public OSINT context; analyst review required; no automatic attribution'}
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


def render_enrichment(values, *, key: str, language: str = 'es', store=None, case_id: str = '', on_finding=None, api_key=None, abusech_key=None):
    """UI has no I/O until the analyst chooses a query and clicks its button."""
    import streamlit as st
    def tr(es, en):
        return es if language == 'es' else en
    with st.expander(tr('Enriquecimiento OSINT explícito', 'Explicit OSINT enrichment')):
        st.caption(tr('Solo el indicador elegido sale a internet al pulsar Consultar, y solo hacia la fuente elegida. Sin clave: CIRCL (archivos conocidos), RIPEstat y BGPView (prefijo/ASN), Shodan InternetDB (puertos/CPE/vulnerabilidades observados) y OpenPhish (el feed público se descarga y la URL se compara en local, sin enviarla). AbuseIPDB y abuse.ch (URLhaus/ThreatFox) requieren su clave gratuita. Los listados son reportes de terceros: requieren revisión, la ausencia no garantiza seguridad y nada atribuye ataques. Nunca se visitan URLs de indicadores ni .onion.', 'Only the selected indicator leaves this machine when you click Query, and only to the chosen provider. No key needed: CIRCL (known files), RIPEstat and BGPView (prefix/ASN), Shodan InternetDB (observed ports/CPEs/vulnerabilities) and OpenPhish (the public feed is downloaded and the URL matched locally, never sent). AbuseIPDB and abuse.ch (URLhaus/ThreatFox) require their free keys. Listings are third-party reports: review them, absence does not establish safety, and nothing attributes attacks. Indicator URLs and .onion are never visited.'))
        st.markdown('[CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/) · [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) · [BGPView](https://bgpview.docs.apiary.io/) · [Shodan InternetDB](https://internetdb.shodan.io/) · [URLhaus](https://urlhaus-api.abuse.ch/) · [ThreatFox](https://threatfox.abuse.ch/api/) · [OpenPhish](https://openphish.com/) · [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint)')
        options = candidates(values)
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
        if st.button(tr('Consultar indicador elegido', 'Query selected indicator'), key=key + '_query', disabled=(query_key in cache and not refresh) or (option[0] == 'abuseipdb' and not selected_key) or (option[0] in ABUSECH_PROVIDERS and not selected_abusech_key)):
            try:
                with st.spinner(tr('Consultando fuente pública…', 'Querying public provider…')):
                    finding = lookup(*option, api_key=selected_key, max_age_days=days, abusech_key=selected_abusech_key)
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
