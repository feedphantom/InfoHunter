"""Small, on-demand adapter for recent public news coverage via GDELT DOC."""

from __future__ import annotations

import json
import html
import re
import ssl
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlparse
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import requests


GDELT_DOC_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
ALLOWED_TIMESPANS = {"24h", "7d", "30d", "3m"}
MAX_RECORDS = 75
MIN_REQUEST_INTERVAL_SECONDS = 5
_last_request_at = 0.0
_request_lock = Lock()
PUBLIC_ADVISORY_FEEDS = (
    ("CERT-EU · Avisos", "https://cert.europa.eu/publications/security-advisories-rss"),
    ("CERT-EU · Guías", "https://cert.europa.eu/publications/security-guidance-rss"),
    ("CERT-EU · Inteligencia", "https://cert.europa.eu/publications/threat-intelligence-rss"),
    ("CISA · EE. UU.", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("CERT-FR · Alertas", "https://www.cert.ssi.gouv.fr/alerte/feed/"),
    ("CERT-FR · Avisos", "https://www.cert.ssi.gouv.fr/avis/feed/"),
    ("CERT-FR · Amenazas", "https://www.cert.ssi.gouv.fr/cti/feed/"),
    ("CERT-FR · Indicadores", "https://www.cert.ssi.gouv.fr/ioc/feed/"),
    ("CERT-FR · Actualidad", "https://www.cert.ssi.gouv.fr/actualite/feed/"),
    ("CERT.at · Austria", "https://www.cert.at/cert-at.de.warnings.rss_2.0.xml"),
    ("CERT.at · Resumen diario", "https://www.cert.at/cert-at.de.daily.rss_2.0.xml"),
    ("CERT.at · Actualidad", "https://www.cert.at/cert-at.de.current.rss_2.0.xml"),
    ("CERT Polska · Polonia", "https://cert.pl/rss"),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"),
)
PUBLIC_HTML_SOURCES = (
    ("INCIBE-CERT · España", "https://www.incibe.es/incibe-cert/alerta-temprana/avisos"),
)
MAX_FEED_BYTES = 1_000_000


def search_news(query: str, timespan: str = "7d", max_records: int = 50) -> list[dict]:
    """Return normalized article metadata; article bodies are never fetched."""
    global _last_request_at
    query = query.strip()
    if not query:
        raise ValueError("Escribe un término o grupo para buscar noticias.")
    if len(query) > 180:
        raise ValueError("La búsqueda no puede superar 180 caracteres.")
    if timespan not in ALLOWED_TIMESPANS:
        raise ValueError("El periodo debe ser 24h, 7d, 30d o 3m.")
    if not isinstance(max_records, int) or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError(f"El máximo de resultados permitido es {MAX_RECORDS}.")

    with _request_lock:
        now = time.monotonic()
        wait_for = MIN_REQUEST_INTERVAL_SECONDS - (now - _last_request_at)
        if _last_request_at and wait_for > 0:
            raise ValueError(f"Espera {wait_for:.1f} segundos antes de lanzar otra búsqueda en GDELT.")
        _last_request_at = now

    params = urlencode({
        "query": query,
        "mode": "ArtList",
        "format": "json",
        "maxrecords": max_records,
        "timespan": timespan,
        "sort": "DateDesc",
    })
    request = Request(
        f"{GDELT_DOC_URL}?{params}",
        headers={"Accept": "application/json", "User-Agent": "InfoHunter/1.0"},
    )
    try:
        with urlopen(request, timeout=25, context=ssl.create_default_context()) as response:
            raw = response.read(2_000_001)
    except HTTPError as error:
        if error.code == 429:
            raise ValueError("GDELT ha limitado temporalmente las consultas. Espera un poco y vuelve a intentarlo.") from error
        raise ValueError(f"GDELT respondió HTTP {error.code}.") from error
    except URLError as error:
        raise ValueError(f"No se pudo consultar GDELT: {error.reason}") from error
    if len(raw) > 2_000_000:
        raise ValueError("La respuesta de GDELT supera el límite de tamaño permitido.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("GDELT no devolvió JSON válido para esta búsqueda.") from error
    if not isinstance(data, dict) or not isinstance(data.get("articles", []), list):
        raise ValueError("La respuesta de GDELT no contiene una lista de artículos válida.")

    normalized = []
    seen_urls = set()
    for article in data.get("articles", []):
        if not isinstance(article, dict):
            continue
        url = article.get("url", "")
        if not isinstance(url, str) or not url.startswith(("https://", "http://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        normalized.append({
            "title": str(article.get("title") or "Sin título"),
            "url": url,
            "domain": str(article.get("domain") or ""),
            "seendate": format_gdelt_seendate(article.get("seendate")),
            "language": str(article.get("language") or ""),
            "sourcecountry": str(article.get("sourcecountry") or ""),
        })
    return normalized


def format_gdelt_seendate(value) -> str:
    """Convert GDELT's UTC timestamp to an explicit Europe/Madrid display value."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        timestamp = datetime.strptime(raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return raw
    try:
        local_time = timestamp.astimezone(ZoneInfo("Europe/Madrid"))
    except ZoneInfoNotFoundError:
        local_time = timestamp
    return local_time.strftime("%d/%m/%Y %H:%M %Z")


def search_public_advisories(query: str, max_records: int = 50) -> dict:
    """Search fixed official RSS feeds locally; only fetch public feed metadata."""
    query = query.strip()
    if not query:
        raise ValueError("Escribe un dominio, organización o grupo para buscar avisos.")
    if len(query) > 180:
        raise ValueError("La búsqueda no puede superar 180 caracteres.")
    if not isinstance(max_records, int) or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError(f"El máximo de resultados permitido es {MAX_RECORDS}.")

    return filter_public_advisories(query, fetch_public_advisory_feeds(), max_records)


def fetch_public_advisory_feeds() -> dict:
    """Fetch bounded metadata from the fixed set of public official RSS feeds."""
    items = []
    errors = []
    searched_sources = []
    seen_urls = set()

    sources = [*PUBLIC_ADVISORY_FEEDS, *PUBLIC_HTML_SOURCES]
    with ThreadPoolExecutor(max_workers=6) as executor:
        fetched = executor.map(_fetch_public_source, sources)
        for source, feed_items, error in fetched:
            if error:
                errors.append(f"{source}: {error}")
                continue
            searched_sources.append(source)
            for item in feed_items:
                if item["Enlace"] not in seen_urls:
                    seen_urls.add(item["Enlace"])
                    items.append(item)

    items.sort(key=_publication_date_sort_key, reverse=True)
    return {"items": items[:MAX_RECORDS * len(sources)], "sources": searched_sources, "errors": errors}


def _download_public_source(source_url):
    try:
        with requests.get(
            source_url,
            headers={
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
                "User-Agent": "InfoHunter/1.0 (+public RSS reader)",
            },
            timeout=12,
            stream=True,
        ) as response:
            response.raise_for_status()
            chunks = []
            size = 0
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                size += len(chunk)
                if size > MAX_FEED_BYTES:
                    raise ValueError("el feed supera el límite de tamaño")
                chunks.append(chunk)
        return b"".join(chunks)
    except requests.exceptions.SSLError:
        # urllib uses the Windows certificate store when available; keep TLS verification enabled.
        request = Request(
            source_url,
            headers={
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html",
                "User-Agent": "InfoHunter/1.0 (+public feed reader)",
            },
        )
        with urlopen(request, timeout=12, context=ssl.create_default_context()) as response:
            raw = response.read(MAX_FEED_BYTES + 1)
        if len(raw) > MAX_FEED_BYTES:
            raise ValueError("la fuente supera el límite de tamaño")
        return raw


def _fetch_public_source(source):
    source_name, source_url = source
    try:
        raw = _download_public_source(source_url)
        if source_name.startswith("INCIBE-CERT"):
            items = _parse_incibe_alerts(raw)
        else:
            root = ET.fromstring(raw)
            items = _parse_rss_items(source_name, root)
    except HTTPError as error:
        return source_name, [], f"HTTP {error.code}"
    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "desconocido"
        return source_name, [], f"HTTP {status}"
    except (requests.exceptions.RequestException, URLError, TimeoutError, ET.ParseError, ValueError) as error:
        detail = str(error) if isinstance(error, ValueError) else type(error).__name__
        return source_name, [], detail[:160]
    return source_name, items, ""


def _parse_rss_items(source_name, root):
    items = []
    for entry in _feed_entries(root):
        title = _entry_text(entry, {"title"}) or "Sin título"
        summary = _entry_text(entry, {"description", "summary", "content", "encoded"})
        url = _entry_link(entry)
        if not url.startswith(("https://", "http://")):
            continue
        items.append({
            "Fuente": source_name,
            "Fecha": _entry_text(entry, {"pubdate", "published", "updated", "date"}),
            "Aviso": title,
            "Resumen": _plain_text(summary)[:500],
            "Enlace": url,
        })
    return items


def _parse_incibe_alerts(raw):
    """Extract alert cards from INCIBE-CERT's public advisories listing."""
    page = raw.decode("utf-8", errors="replace")
    article_pattern = re.compile(
        r"<article\b(?=[^>]*node--type-content-incibe-avisos)[^>]*>(.*?)</article>",
        re.IGNORECASE | re.DOTALL,
    )
    items = []
    for article in article_pattern.findall(page)[:MAX_RECORDS]:
        title_match = re.search(
            r"<h3\b[^>]*>.*?<a\b[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
            article,
            re.IGNORECASE | re.DOTALL,
        )
        if not title_match:
            continue
        url = urljoin("https://www.incibe.es", html.unescape(title_match.group(1)))
        if urlparse(url).hostname not in {"incibe.es", "www.incibe.es"}:
            continue
        title = _plain_text(title_match.group(2))
        date_match = re.search(r"Publicado el\s*([^<\r\n]+)", article, re.IGNORECASE)
        summary_match = re.search(
            r"<div\b[^>]*field__name-body[^>]*>(.*?)</div>",
            article,
            re.IGNORECASE | re.DOTALL,
        )
        items.append({
            "Fuente": "INCIBE-CERT · España",
            "Fecha": _plain_text(date_match.group(1)) if date_match else "",
            "Aviso": title,
            "Resumen": _plain_text(summary_match.group(1))[:500] if summary_match else "",
            "Enlace": url,
        })
    return items


def filter_public_advisories(query: str, feed_data: dict, max_records: int = 50) -> dict:
    """Filter previously fetched official feed metadata without another request."""
    query = query.strip()
    if not query:
        raise ValueError("Escribe un dominio, organización o grupo para buscar avisos.")
    if len(query) > 180:
        raise ValueError("La búsqueda no puede superar 180 caracteres.")
    if not isinstance(max_records, int) or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError(f"El máximo de resultados permitido es {MAX_RECORDS}.")

    items = feed_data.get("items", []) if isinstance(feed_data, dict) else []
    needle = query.casefold()
    matches = [
        item for item in items
        if needle in f'{item.get("Aviso", "")} {item.get("Resumen", "")}'.casefold()
    ]
    matches.sort(key=_publication_date_sort_key, reverse=True)
    recent_items = sorted(items, key=_publication_date_sort_key, reverse=True)
    return {
        "items": matches[:max_records],
        "recent": recent_items[:max_records],
        "sources": feed_data.get("sources", []) if isinstance(feed_data, dict) else [],
        "errors": feed_data.get("errors", []) if isinstance(feed_data, dict) else [],
    }


def _feed_entries(root):
    entries = [node for node in root.iter() if _local_name(node.tag) in {"item", "entry"}]
    return entries[:500]


def _entry_text(entry, wanted_names):
    for node in list(entry):
        if _local_name(node.tag) in wanted_names:
            text = " ".join(node.itertext()).strip()
            if text:
                return text
    return ""


def _entry_link(entry):
    for node in list(entry):
        if _local_name(node.tag) != "link":
            continue
        href = node.attrib.get("href", "").strip()
        if href:
            return href
        if node.text and node.text.strip():
            return node.text.strip()
    return ""


def _local_name(tag):
    return tag.rsplit("}", 1)[-1].casefold() if isinstance(tag, str) else ""


def _plain_text(value):
    value = html.unescape(value)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", value)).strip()


def _publication_date_sort_key(item):
    raw = str(item.get("Fecha", "")).strip()
    if not raw:
        return datetime.min.replace(tzinfo=timezone.utc)
    for parser in (
        lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")),
        parsedate_to_datetime,
        lambda value: datetime.strptime(value, "%d/%m/%Y").replace(tzinfo=timezone.utc),
    ):
        try:
            parsed = parser(raw)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            continue
    return datetime.min.replace(tzinfo=timezone.utc)
