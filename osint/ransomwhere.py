"""Read-only search of recent public ransomware claims via Ransomwhere.org."""

import json

import requests


RANSOMWHERE_VICTIMS_URL = "https://ransomwhere.org/api/victims"
RANSOMWHERE_DOCS_URL = "https://ransomwhere.org/developers"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_QUERY_LENGTH = 180
MAX_VICTIMS = 100


def fetch_recent_victims() -> list[dict]:
    """Fetch only the provider's bounded recent-victims metadata endpoint."""
    with requests.get(
        RANSOMWHERE_VICTIMS_URL,
        headers={
            "Accept": "application/json",
            "User-Agent": "InfoHunter/1.0 (+public ransomware-claims lookup)",
        },
        timeout=(5, 15),
        stream=True,
    ) as response:
        response.raise_for_status()
        chunks = []
        size = 0
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise ValueError("La respuesta de Ransomwhere.org supera el límite permitido.")
            chunks.append(chunk)

    payload = json.loads(b"".join(chunks).decode("utf-8"))
    if isinstance(payload, dict):
        payload = payload.get("victims", payload.get("data", []))
    if not isinstance(payload, list):
        raise ValueError("Ransomwhere.org devolvió un formato de respuesta inesperado.")
    return [item for item in payload[:MAX_VICTIMS] if isinstance(item, dict)]


def search_recent_victims(query: str, victims: list[dict]) -> dict:
    """Filter recent public claims locally; never fetch victim files or onion URLs."""
    needle = str(query or "").strip().casefold()
    if not needle:
        raise ValueError("Escribe un dominio u organización para buscar.")
    if len(needle) > MAX_QUERY_LENGTH:
        raise ValueError(f"La búsqueda no puede superar {MAX_QUERY_LENGTH} caracteres.")

    results = []
    for item in victims[:MAX_VICTIMS]:
        fields = {
            "victim": item.get("victim") or item.get("name") or item.get("organization"),
            "group": item.get("group") or item.get("gang"),
            "country": item.get("country"),
            # Ransomwhere/Ransomware.live currently labels this field "activity".
            "sector": item.get("sector") or item.get("activity"),
            "discovered": item.get("discovered") or item.get("date") or item.get("published"),
        }
        searchable = " ".join(str(value) for value in fields.values() if value is not None).casefold()
        if needle not in searchable:
            continue
        results.append({
            "Víctima / organización": str(fields["victim"] or "Sin datos")[:200],
            "Grupo": str(fields["group"] or "Sin datos")[:120],
            "País": str(fields["country"] or "Sin datos")[:100],
            "Sector": str(fields["sector"] or "Sin datos")[:120],
            "Fecha publicada": str(fields["discovered"] or "Sin datos")[:80],
            "Fuente": "Ransomwhere.org (datos de Ransomware.live)",
        })

    return {
        "items": results,
        "searched": len(victims[:MAX_VICTIMS]),
        "source": "Ransomwhere.org",
        "source_url": RANSOMWHERE_DOCS_URL,
        "scope": "Últimos 100 registros públicos disponibles; coincidencia local por nombre, grupo, país o sector. El periodo de noticias no se aplica a esta fuente.",
        "notice": "La entrada refleja una reclamación publicada por un grupo de ransomware; no confirma que la intrusión o la filtración sean reales.",
    }
