"""Username PDF report on the shared Hunter template.

Profile matches are unverified leads: the same handle on a site does
not establish that it belongs to the same person.
"""
from __future__ import annotations

from datetime import datetime, timezone

from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer

from osint.pdf_common import _report_path
from osint.report_template import (build_report_pdf, bullets, data_table,
                                  esc, styles, warning_box)
from osint.tlp import normalize_tlp, tlp_guidance

_MAX_ROWS = 200


def _urls(results) -> list[str]:
    values = []
    for item in results or []:
        if isinstance(item, dict):
            values.append(str(item.get("url") or item.get("link")
                              or item.get("site") or item))
        else:
            values.append(str(item))
    return values


def generate_osint_pdf_username(username, sherlock_results, maigret_results,
                                output_dir="reports", language="es",
                                tlp=None, consulted_at=None):
    """Generate the username report PDF and return its path."""
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    consulted = consulted_at or generated
    st = styles()

    def tr(es, en):
        return es if lang == "es" else en

    sherlock = _urls(sherlock_results)
    maigret = _urls(maigret_results)

    def listing(values):
        return [data_table(
            [tr("Perfil comunicado", "Reported profile")],
            [[esc(value[:400])] for value in values[:_MAX_ROWS]],
            [170 * mm], st,
            empty_text=esc(tr("Sin perfiles comunicados.",
                              "No profiles reported.")))]

    summary = [
        warning_box(esc(tr(
            "(!) Sin verificar: que un alias exista en un sitio no "
            "demuestra que pertenezca a la misma persona. Verifica "
            "manualmente antes de atribuir nada.",
            "(!) Unverified: a handle existing on a site does not prove "
            "it belongs to the same person. Verify manually before "
            "attributing anything.")), st),
        Spacer(1, 3 * mm),
        data_table(
            [tr("Fuente", "Source"), tr("Perfiles", "Profiles")],
            [[esc("Sherlock"), esc(len(sherlock))],
             [esc("Maigret"), esc(len(maigret))]],
            [85 * mm, 85 * mm], st),
        Paragraph(esc(f"{tr('Usuario analizado', 'Username analysed')}: "
                      f"{username}"), st["muted"]),
    ]
    sources = [data_table(
        [tr("Fuente", "Source"), tr("Consultada", "Consulted")],
        [[esc("Sherlock"), esc(consulted)],
         [esc("Maigret"), esc(consulted)]],
        [85 * mm, 85 * mm], st)]
    limitations = [bullets([esc(text) for text in (
        tr("Falsos positivos y negativos son habituales en la búsqueda "
           "por alias; la ausencia no demuestra inexistencia.",
           "False positives and negatives are common in handle search; "
           "absence does not prove non-existence."),
        tr("Sin atribución automática: cada perfil es una pista por "
           "verificar.",
           "No automatic attribution: each profile is a lead to verify."),
        tlp_guidance(level, lang),
    )], st["body"])]

    pdf = build_report_pdf(
        tool="InfoHunter", title=str(username),
        subtitle=tr("Informe de análisis OSINT de usuario",
                    "OSINT username analysis report"),
        subject=tr("Análisis OSINT de usuario", "OSINT username analysis"),
        language=lang, tlp=level, generated_at=generated,
        sections=(
            (tr("Resumen ejecutivo", "Executive summary"), summary),
            ("Sherlock", listing(sherlock)),
            ("Maigret", listing(maigret)),
            (tr("Fuentes consultadas", "Sources consulted"), sources),
            (tr("Limitaciones", "Limitations"), limitations),
        ))
    path = _report_path(output_dir, username)
    path.write_bytes(pdf)
    return str(path)


def show_results_username(results, username):
    """Print a console summary and generate the PDF report."""
    print(f"\nResults for '{username}'\n")
    pdf_file = generate_osint_pdf_username(
        username, results.get("sherlock_profiles", []),
        results.get("maigret_profiles", []))
    print(f"PDF report generated: {pdf_file}")
