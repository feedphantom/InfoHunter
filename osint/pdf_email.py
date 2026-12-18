"""Email PDF report on the shared Hunter template.

Breach-source bodies and previews never enter the report: only counts,
source names, dates and whether a source reports exposed credential
data (values omitted). Every result is marked unverified.
"""
from __future__ import annotations

from datetime import datetime, timezone

from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer

from osint.pdf_common import _report_path
from osint.report_template import (build_report_pdf, bullets, data_table,
                                  esc, styles, warning_box)
from osint.tlp import normalize_tlp, tlp_guidance

_MAX_ROWS = 100


def generate_osint_pdf_email(email, hibp_results, breachdirectory_results,
                             holehe_results, intelx_results,
                             output_dir="reports", language="es",
                             tlp=None, consulted_at=None):
    """Generate the email report PDF and return its path."""
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    consulted = consulted_at or generated
    st = styles()

    def tr(es, en):
        return es if lang == "es" else en

    hibp = hibp_results if isinstance(hibp_results, dict) else {}
    breachdir = breachdirectory_results \
        if isinstance(breachdirectory_results, dict) else {}
    holehe = holehe_results if isinstance(holehe_results, list) else []
    intelx = intelx_results if isinstance(intelx_results, dict) else {}
    breaches = hibp.get("breaches") or []
    leaks = breachdir.get("leaks") or []
    records = intelx.get("records") or []

    def state(result, found):
        if isinstance(result, dict) and result.get("error"):
            return tr("Error", "Error")
        return tr("Con hallazgos", "Findings") if found else \
            tr("Sin hallazgos", "No findings")

    summary = [
        warning_box(esc(tr(
            "(!) Sin verificar: los resultados proceden de fuentes "
            "externas y no confirman por sí solos una exposición ni la "
            "identidad de nadie. Contrástalos antes de actuar.",
            "(!) Unverified: results come from external sources and do "
            "not by themselves confirm exposure or anyone's identity. "
            "Cross-check before acting.")), st),
        Spacer(1, 3 * mm),
        data_table(
            [tr("Fuente", "Source"), tr("Estado", "Status"),
             tr("Hallazgos", "Findings")],
            [[esc(name), esc(status), esc(count)]
             for name, status, count in (
                 ("Have I Been Pwned", state(hibp, breaches), len(breaches)),
                 ("BreachDirectory", state(breachdir, leaks),
                  breachdir.get("total_leaks", len(leaks))),
                 ("Holehe", state({}, holehe), len(holehe)),
                 ("Intelligence X", state(intelx, records), len(records)),
             )], [60 * mm, 55 * mm, 55 * mm], st),
        Paragraph(esc(f"{tr('Correo analizado', 'Email analysed')}: {email}"),
                  st["muted"]),
    ]

    hibp_rows = [[esc(b.get("Title", b.get("Name", "—"))),
                  esc(b.get("BreachDate", "—")), esc(b.get("Domain", "—"))]
                 for b in breaches[:_MAX_ROWS] if isinstance(b, dict)]
    hibp_section = [data_table(
        [tr("Filtración", "Breach"), tr("Fecha", "Date"),
         tr("Dominio", "Domain")], hibp_rows,
        [70 * mm, 35 * mm, 65 * mm], st,
        empty_text=esc(tr("Sin filtraciones comunicadas.",
                          "No breaches reported.")))]

    leak_rows = []
    for leak in leaks[:_MAX_ROWS]:
        if not isinstance(leak, dict):
            continue
        has_password = any("password" in str(key).lower() and leak.get(key)
                           for key in leak)
        leak_rows.append([
            esc(leak.get("source", "—")),
            esc(tr("La fuente comunica datos de credenciales expuestos; "
                   "valores omitidos." if has_password else
                   "La fuente no comunica datos de contraseña.",
                   "Source reports exposed credential data; values "
                   "omitted." if has_password else
                   "No password data reported by this source."))])
    leak_section = [data_table(
        [tr("Fuente", "Source"), tr("Detalle", "Detail")], leak_rows,
        [55 * mm, 115 * mm], st,
        empty_text=esc(tr("Sin fugas comunicadas.", "No leaks reported.")))]

    holehe_section = [data_table(
        [tr("Servicio / línea", "Service / line")],
        [[esc(str(item)[:300])] for item in holehe[:_MAX_ROWS]],
        [170 * mm], st,
        empty_text=esc(tr("Sin resultados.", "No results.")))]

    intelx_rows = [[esc(rec.get("systemid", "—")), esc(rec.get("type", "—")),
                    esc(rec.get("media", "—"))]
                   for rec in records[:_MAX_ROWS] if isinstance(rec, dict)]
    intelx_section = [
        Paragraph(esc(tr(
            "Solo metadatos: las vistas previas de Intelligence X no se "
            "incluyen porque pueden contener credenciales.",
            "Metadata only: Intelligence X previews are not included "
            "because they may contain credentials.")), st["muted"]),
        data_table(["System ID", tr("Tipo", "Type"), tr("Medio", "Media")],
                   intelx_rows, [70 * mm, 50 * mm, 50 * mm], st,
                   empty_text=esc(tr("Sin registros.", "No records.")))]

    sources = [data_table(
        [tr("Fuente", "Source"), tr("Estado", "Status"),
         tr("Consultada", "Consulted")],
        [[esc(name), esc(status), esc(consulted)]
         for name, status in (
             ("Have I Been Pwned", state(hibp, breaches)),
             ("BreachDirectory", state(breachdir, leaks)),
             ("Holehe", state({}, holehe)),
             ("Intelligence X", state(intelx, records)))],
        [60 * mm, 45 * mm, 65 * mm], st)]

    limitations = [bullets([esc(text) for text in (
        tr("La ausencia de hallazgos no demuestra que no exista exposición.",
           "No findings do not prove that no exposure exists."),
        tr("Un correo en una filtración no demuestra que la cuenta actual "
           "esté comprometida; verifica y rota credenciales por los "
           "canales oficiales.",
           "An email in a breach does not prove the current account is "
           "compromised; verify and rotate credentials through official "
           "channels."),
        tr("Sin atribución automática y sin valores de credenciales en "
           "este informe.",
           "No automatic attribution and no credential values in this "
           "report."),
        tlp_guidance(level, lang),
    )], st["body"])]

    pdf = build_report_pdf(
        tool="InfoHunter", title=str(email),
        subtitle=tr("Informe de análisis OSINT de correo",
                    "OSINT email analysis report"),
        subject=tr("Análisis OSINT de correo", "OSINT email analysis"),
        language=lang, tlp=level, generated_at=generated,
        sections=(
            (tr("Resumen ejecutivo", "Executive summary"), summary),
            ("Have I Been Pwned", hibp_section),
            ("BreachDirectory", leak_section),
            ("Holehe", holehe_section),
            ("Intelligence X", intelx_section),
            (tr("Fuentes consultadas", "Sources consulted"), sources),
            (tr("Limitaciones", "Limitations"), limitations),
        ))
    path = _report_path(output_dir, email)
    path.write_bytes(pdf)
    return str(path)


def show_results_email(results, email):
    """Print a console summary and generate the PDF report."""
    print(f"\nResults for email: '{email}'\n")
    pdf_file = generate_osint_pdf_email(
        email, results.get("hibp", {}), results.get("breachdirectory", {}),
        results.get("holehe", []), results.get("intelx", {}))
    print(f"PDF report generated: {pdf_file}")
