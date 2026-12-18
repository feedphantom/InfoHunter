"""Traffic Light Protocol (TLP 2.0) classification for exports.

Local-first and explicit: the analyst picks a level at export time
(default ``TLP:AMBER``), and the label travels in the document banner,
the PDF metadata, the STIX marking definition and the bundle metadata.
The label is a sharing instruction, not a technical access control: it
does not encrypt or restrict the file, so review the contents before
sharing exactly as before.
"""
from __future__ import annotations

import uuid

TLP_LEVELS = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED")
DEFAULT_TLP = "TLP:AMBER"

# FIRST TLP 2.0 colours. Text colour chosen for print contrast.
_COLORS = {
    "TLP:CLEAR": ("#FFFFFF", "#000000"),
    "TLP:GREEN": ("#33FF00", "#000000"),
    "TLP:AMBER": ("#FFC000", "#000000"),
    "TLP:RED": ("#FF2B2B", "#FFFFFF"),
}
# STIX 2.1 predates TLP 2.0 and uses white/green/amber/red in the
# marking definition; TLP:CLEAR is the TLP 2.0 name for TLP:WHITE.
_STIX_VALUE = {"TLP:CLEAR": "white", "TLP:GREEN": "green",
               "TLP:AMBER": "amber", "TLP:RED": "red"}

_GUIDANCE = {
    "TLP:CLEAR": (
        "Puede compartirse sin restricciones, respetando las normas "
        "habituales de derechos de autor.",
        "May be shared without restriction, subject to standard "
        "copyright rules."),
    "TLP:GREEN": (
        "Puede compartirse dentro de la comunidad; no publicar ni "
        "difundir fuera de ella.",
        "May be shared within the community; do not publish or share "
        "outside it."),
    "TLP:AMBER": (
        "Compartir solo con quienes necesiten conocerlo, dentro de la "
        "organización y con clientes afectados que lo necesiten para "
        "protegerse.",
        "Share only on a need-to-know basis within the organisation and "
        "with affected clients who need it to protect themselves."),
    "TLP:RED": (
        "Solo para las personas destinatarias concretas; no compartir "
        "con nadie más.",
        "For the named recipients only; do not share with anyone else."),
}


def normalize_tlp(value: object) -> str:
    """Return a canonical ``TLP:*`` label or raise ``ValueError``.

    Accepts ``amber``, ``TLP:AMBER`` or ``tlp:amber``; ``None``/empty
    means the default. Anything else is rejected rather than silently
    downgraded, so a typo can never widen sharing.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return DEFAULT_TLP
    if not isinstance(value, str):
        raise ValueError(f"Invalid TLP classification: {value!r}")
    text = value.strip().upper()
    if not text.startswith("TLP:"):
        text = "TLP:" + text
    if text == "TLP:WHITE":  # TLP 1.0 name for CLEAR
        text = "TLP:CLEAR"
    if text not in TLP_LEVELS:
        raise ValueError(
            f"Invalid TLP classification: {value!r} "
            f"(expected one of {', '.join(TLP_LEVELS)})")
    return text


def tlp_colors(tlp: str) -> tuple[str, str]:
    """(background, text) hex colours for the banner."""
    return _COLORS[normalize_tlp(tlp)]


def tlp_guidance(tlp: str, language: str = "es") -> str:
    pair = _GUIDANCE[normalize_tlp(tlp)]
    return pair[0] if language == "es" else pair[1]


def bundle_metadata(tlp: str) -> dict:
    """Metadata block embedded in hunter.bundle/v1 exports.

    ``load_bundle`` preserves unknown top-level keys, so older suite
    versions import the bundle unchanged and simply ignore the label.
    """
    level = normalize_tlp(tlp)
    return {"tlp": level,
            "classification": {"tlp": level, "standard": "TLP 2.0 (FIRST)",
                               "guidance_en": _GUIDANCE[level][1]}}


def stix_marking(tlp: str, namespace: uuid.UUID, created: str) -> dict:
    """Deterministic STIX 2.1 TLP marking-definition object."""
    level = normalize_tlp(tlp)
    return {
        "type": "marking-definition", "spec_version": "2.1",
        "id": "marking-definition--" + str(
            uuid.uuid5(namespace, "tlp:" + level)),
        "created": created, "modified": created,
        "name": level, "definition_type": "tlp",
        "definition": {"tlp": _STIX_VALUE[level]},
    }
