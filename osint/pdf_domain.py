<<<<<<< HEAD
"""Compact Spanish and English PDF reports for domain OSINT analyses."""

from html import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from osint.pdf_common import _report_path


BLUE = colors.HexColor("#174A73")
BLUE_LIGHT = colors.HexColor("#EAF2F8")
INK = colors.HexColor("#17212B")
MUTED = colors.HexColor("#5B6570")
RED = colors.HexColor("#A52A2A")
GREEN = colors.HexColor("#246B45")
AMBER = colors.HexColor("#8A5A00")
MAX_ITEMS_PER_SOURCE = 20


def format_whois_date(value, language="es"):
    """Format WHOIS date values, including the list form used by python-whois."""
    if isinstance(value, (list, tuple)):
        return ", ".join(format_whois_date(item, language) for item in value) or ("No data" if language == "en" else "Sin datos")
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M UTC" if language == "en" else "%d/%m/%Y %H:%M UTC")
    return str(value) if value not in (None, "") else ("No data" if language == "en" else "Sin datos")


def _items(value):
    if value is None or isinstance(value, dict):
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    try:
        return list(value)
    except TypeError:
        return [value]


def _source_error(value):
    return value.get("error") if isinstance(value, dict) else None


def _safe(value, language="es"):
    """Escape untrusted values before putting them in ReportLab Paragraphs."""
    no_data = "No data" if language == "en" else "Sin datos"
    return escape(str(value if value not in (None, "") else no_data))


def _paragraph(text, style):
    return Paragraph(_safe(text), style)


def _source_state(error, count, language="es"):
    if error:
        return ("Error" if language == "en" else "Error"), RED
    if count:
        return ("With findings" if language == "en" else "Con hallazgos"), GREEN
    return ("No findings" if language == "en" else "Sin hallazgos"), MUTED


def _local_timestamp(value):
    """Use a numeric UTC offset so Windows locale names do not leak into PDFs."""
    return value.strftime("%d/%m/%Y %H:%M (UTC%z)")


def _theharvester_ip_count(results):
    if not isinstance(results, dict):
        return 0
    return len(_items(results.get("ips")))
=======
"""Domain PDF report renderer."""

import os
from osint.pdf_common import (
    HexColor, Table, TableStyle, canvas, colors, datetime, inch, letter,
    stringWidth, col_widths, _fit_pdf_line, _report_path,
)

def format_whois_date(date):
    if isinstance(date, list):
        # Formatea cada fecha en la lista
        return ", ".join(
            d.strftime("%Y-%m-%d %H:%M:%S") if isinstance(d, datetime) else str(d)
            for d in date
        )
    elif isinstance(date, datetime):
        return date.strftime("%Y-%m-%d %H:%M:%S")
    else:
        return str(date)
>>>>>>> origin/main


def generate_osint_pdf_domain(
    domain,
    whois_results,
    dns_results,
    sublist3r_results,
    crtsh_results,
    hunter_results,
    theharvester_results,
    wayback_results,
    shodan_results,
    virustotal_results,
    output_dir="reports",
<<<<<<< HEAD
    language="es",
):
    """Create a readable report with bounded findings and explicit source status."""
    language = str(language).lower()
    if language not in {"es", "en"}:
        raise ValueError("language must be 'es' or 'en'")
    english = language == "en"

    def tr(spanish, english_text):
        return english_text if english else spanish

    output_path = _report_path(output_dir, domain, include_subject=True)
    generated_at = __import__("datetime").datetime.now().astimezone()

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=25, leading=31, textColor=BLUE, alignment=TA_CENTER, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        name="Section", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=14, leading=18, textColor=BLUE, spaceBefore=12, spaceAfter=6,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="Subsection", parent=styles["Heading3"], fontName="Helvetica-Bold",
        fontSize=10, leading=13, textColor=BLUE, spaceBefore=7, spaceAfter=3,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="BodySmall", parent=styles["BodyText"], fontName="Helvetica",
        fontSize=8.2, leading=9.5, textColor=INK, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="TableHeader", parent=styles["BodyText"], fontName="Helvetica-Bold",
        fontSize=8.2, leading=9.5, textColor=colors.white,
    ))
    styles.add(ParagraphStyle(
        name="Muted", parent=styles["BodyText"], fontName="Helvetica",
        fontSize=8, leading=10, textColor=MUTED,
    ))
    styles.add(ParagraphStyle(
        name="CoverDomain", parent=styles["BodyText"], fontName="Helvetica-Bold",
        fontSize=18, leading=23, textColor=colors.white, alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="CoverMeta", parent=styles["BodyText"], fontName="Helvetica",
        fontSize=10, leading=14, textColor=colors.HexColor("#DCEAF5"), alignment=TA_CENTER,
    ))

    def draw_cover(canvas, doc):
        canvas.saveState()
        width, height = letter
        canvas.setFillColor(BLUE)
        canvas.rect(0, 0, width, height, fill=1, stroke=0)
        canvas.setStrokeColor(colors.HexColor("#6E9AB8"))
        canvas.setLineWidth(1)
        canvas.line(1.0 * inch, height - 2.45 * inch, width - inch, height - 2.45 * inch)
        canvas.setFont("Helvetica-Bold", 15)
        canvas.setFillColor(colors.white)
        canvas.drawCentredString(width / 2, height - 1.65 * inch, "InfoHunter")
        canvas.setFont("Helvetica", 12)
        canvas.setFillColor(colors.HexColor("#DCEAF5"))
        canvas.drawCentredString(width / 2, height - 2.05 * inch, tr("Informe de análisis OSINT de dominio", "OSINT Domain Analysis Report"))
        canvas.setFont("Helvetica-Bold", 20)
        canvas.setFillColor(colors.white)
        canvas.drawCentredString(width / 2, height - 3.25 * inch, str(domain)[:75])
        canvas.setFont("Helvetica", 10)
        canvas.setFillColor(colors.HexColor("#DCEAF5"))
        canvas.drawCentredString(
            width / 2, height - 3.65 * inch,
            f"{tr('Generado el', 'Generated on')} {_local_timestamp(generated_at) if not english else generated_at.strftime('%Y-%m-%d %H:%M (UTC%z)')}",
        )
        canvas.setFont("Helvetica", 8)
        canvas.drawCentredString(width / 2, 0.65 * inch, tr("Uso autorizado · Fuentes públicas y proveedores configurados", "Authorized use · Public sources and configured providers"))
        canvas.restoreState()

    def draw_page(canvas, doc):
        canvas.saveState()
        width, height = letter
        canvas.setStrokeColor(colors.HexColor("#D6DEE5"))
        canvas.line(doc.leftMargin, height - 0.62 * inch, width - doc.rightMargin, height - 0.62 * inch)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(BLUE)
        canvas.drawString(doc.leftMargin, height - 0.48 * inch, tr("INFOHUNTER  /  INFORME DE DOMINIO", "INFOHUNTER  /  DOMAIN REPORT"))
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(width - doc.rightMargin, height - 0.48 * inch, str(domain)[:65])
        canvas.line(doc.leftMargin, 0.58 * inch, width - doc.rightMargin, 0.58 * inch)
        canvas.drawString(doc.leftMargin, 0.4 * inch, tr("Datos OSINT: verificar antes de tomar decisiones", "OSINT data: verify before making decisions"))
        canvas.drawRightString(width - doc.rightMargin, 0.4 * inch, f"{tr('Página', 'Page')} {doc.page - 1}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(output_path), pagesize=letter, rightMargin=0.7 * inch,
        leftMargin=0.7 * inch, topMargin=0.82 * inch, bottomMargin=0.78 * inch,
        title=f"{tr('Informe OSINT', 'OSINT Report')} - {domain}", author="InfoHunter",
        subject=tr("Análisis OSINT de dominio", "OSINT domain analysis"),
    )
    story = [Spacer(1, 7.25 * inch), PageBreak()]

    def section(title):
        story.extend([Paragraph(title, styles["Section"]), HRFlowable(width="100%", thickness=0.7, color=BLUE_LIGHT, spaceAfter=6)])

    def make_table(headers, rows, widths, font_size=8):
        if not rows:
            rows = [[tr("Sin datos disponibles", "No data available")] + [""] * (len(headers) - 1)]
        data = [[Paragraph(_safe(cell, language), styles["TableHeader"]) for cell in headers]]
        for row in rows:
            data.append([Paragraph(_safe(cell, language), styles["BodySmall"]) for cell in row])
        table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT", splitByRow=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BLUE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), font_size),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7F9")]),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D4DDE4")),
        ]))
        return table

    def show_list(title, raw, *, error=None, limit=MAX_ITEMS_PER_SOURCE, item_label="elemento"):
        values = _items(raw)
        heading = Paragraph(title, styles["Section"])
        separator = HRFlowable(width="100%", thickness=0.7, color=BLUE_LIGHT, spaceAfter=6)
        if error:
            story.append(KeepTogether([heading, separator, Paragraph(f"<b>{tr('Estado: error.', 'Status: error.')}</b> {_safe(error, language)}", styles["BodySmall"])]))
            story.append(Spacer(1, 4))
            return
        if not values:
            story.append(KeepTogether([heading, separator, Paragraph(tr("Estado: consulta completada sin hallazgos.", "Status: completed with no findings."), styles["Muted"])]))
            story.append(Spacer(1, 4))
            return
        shown = values[:limit]
        if english:
            labels = {"subdominio": ("subdomain", "subdomains"), "captura": ("snapshot", "snapshots"), "elemento": ("item", "items")}
            singular, plural = labels.get(item_label, (item_label, item_label + "s"))
            count_text = f"{len(values)} {singular if len(values) == 1 else plural} found. Showing {len(shown)}"
            if len(values) > len(shown):
                count_text += f"; omitting {len(values) - len(shown)} to keep the report concise."
            else:
                count_text += "."
        else:
            count_text = f"Estado: {len(values)} {item_label if len(values) == 1 else item_label + 's'}. Se muestran {len(shown)}"
            if len(values) > len(shown):
                count_text += f"; se omiten {len(values) - len(shown)} del listado para mantener el informe compacto."
            else:
                count_text += "."
        state = Paragraph(
            count_text,
            styles["Muted"],
        )
        story.append(KeepTogether([
            heading, separator, state, Spacer(1, 4),
            make_table([title], [[str(value)] for value in shown], [doc.width]),
        ]))
        story.append(Spacer(1, 4))

    # Resumen y cobertura
    whois_results = whois_results if isinstance(whois_results, dict) else {}
    dns_results = dns_results if isinstance(dns_results, dict) else {}
    hunter_results = hunter_results if isinstance(hunter_results, dict) else {}
    theharvester_results = theharvester_results if isinstance(theharvester_results, dict) else {}
    shodan_results = shodan_results if isinstance(shodan_results, dict) else {}
    virustotal_results = virustotal_results if isinstance(virustotal_results, dict) else {}
    sublist_values = _items(sublist3r_results)
    crtsh_values = _items(crtsh_results)
    wayback_values = _items(wayback_results)
    hunter_emails = _items(hunter_results.get("emails"))
    harvester_counts = {
        key: len(_items(theharvester_results.get(key)))
        for key in ("emails", "hosts", "subdomains", "ips", "asns")
    }
    coverage = [
        ("WHOIS", _source_error(whois_results), 1 if whois_results.get("registrar") else 0),
        ("DNS", _source_error(dns_results), sum(len(_items(dns_results.get(k))) for k in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"))),
        ("Sublist3r", _source_error(sublist3r_results), len(sublist_values)),
        ("crt.sh", _source_error(crtsh_results), len(crtsh_values)),
        ("Hunter.io", hunter_results.get("error"), len(hunter_emails)),
        ("theHarvester", theharvester_results.get("error"), sum(harvester_counts.values())),
        ("Wayback Machine", _source_error(wayback_results), len(wayback_values)),
        ("Shodan", shodan_results.get("error"), len(_items(shodan_results.get("ports")))),
        ("VirusTotal", virustotal_results.get("error"), 1 if virustotal_results.get("data") else 0),
    ]
    section(tr("Resumen ejecutivo", "Executive summary"))
    total_subdomains = len(set(str(v) for v in sublist_values + crtsh_values + _items(theharvester_results.get("subdomains"))))
    total_ips = harvester_counts["ips"]
    total_emails = len(set(str(v.get("value", v)) if isinstance(v, dict) else str(v) for v in hunter_emails + _items(theharvester_results.get("emails"))))
    metrics = [
        [Paragraph(f"<b>{tr('Subdominios únicos', 'Unique subdomains')}</b>", styles["BodySmall"]), Paragraph(f"<b>{tr('IPs reportadas', 'Reported IPs')}</b>", styles["BodySmall"]), Paragraph(f"<b>{tr('Emails públicos', 'Public emails')}</b>", styles["BodySmall"])],
        [str(total_subdomains), str(total_ips), str(total_emails)],
    ]
    metric_table = Table(metrics, colWidths=[doc.width / 3] * 3)
    metric_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BLUE_LIGHT), ("TEXTCOLOR", (0, 0), (-1, -1), INK),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("FONTSIZE", (0, 1), (-1, 1), 19), ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D4DDE4")),
    ]))
    story.extend([metric_table, Spacer(1, 8)])
    story.append(Paragraph(
        f"{tr('Dominio analizado', 'Domain analyzed')}: <b>{_safe(domain, language)}</b> · {tr('Generado', 'Generated')}: {_local_timestamp(generated_at) if not english else generated_at.strftime('%Y-%m-%d %H:%M (UTC%z)')}",
        styles["BodySmall"],
    ))
    story.append(Spacer(1, 6))
    status_rows = []
    for name, error, count in coverage:
        status, _ = _source_state(error, count, language)
        detail = (
            f"{count} {tr('hallazgo' if count == 1 else 'hallazgos', 'finding' if count == 1 else 'findings')}"
            if count else (str(error) if error else tr("Consulta completada; sin hallazgos", "Completed; no findings"))
        )
        status_rows.append([name, status, detail])
    story.append(make_table([tr("Fuente", "Source"), tr("Estado", "Status"), tr("Detalle", "Details")], status_rows, [doc.width * .22, doc.width * .20, doc.width * .58]))

    review_items = []
    raw_vt_data = virustotal_results.get("data", {}) if isinstance(virustotal_results, dict) else {}
    vt_attributes = raw_vt_data.get("attributes", {}) if isinstance(raw_vt_data, dict) else {}
    vt_reputation = vt_attributes.get("reputation")
    if isinstance(vt_reputation, (int, float)) and vt_reputation < 0:
        review_items.append(["VirusTotal", tr(f"Reputación comunicada: {vt_reputation}. Contrastar con el detalle y la fecha del análisis.", f"Reported reputation: {vt_reputation}. Cross-check the analysis details and date.")])
    vt_stats = vt_attributes.get("last_analysis_stats", {})
    flagged = sum(vt_stats.get(key, 0) for key in ("malicious", "suspicious") if isinstance(vt_stats.get(key, 0), (int, float)))
    if flagged:
        if english:
            finding_text = f"{flagged} {'engine' if flagged == 1 else 'engines'} flagged the domain as malicious or suspicious; this is not confirmation by itself."
        else:
            finding_text = f"{flagged} {'motor marcó' if flagged == 1 else 'motores marcaron'} el dominio como malicioso o sospechoso; no es una confirmación por sí sola."
        review_items.append(["VirusTotal", finding_text])
    ports = _items(shodan_results.get("ports"))
    if ports and not shodan_results.get("error"):
        review_items.append(["Shodan", tr(f"Puertos observados: {', '.join(map(str, ports[:15]))}" + (f" y {len(ports)-15} más" if len(ports) > 15 else "."), f"Observed ports: {', '.join(map(str, ports[:15]))}" + (f" and {len(ports)-15} more" if len(ports) > 15 else "."))])
    if review_items:
        section(tr("Elementos que conviene verificar", "Items to review"))
        story.append(Paragraph(tr("Son señales para revisar, no conclusiones automáticas de compromiso.", "These are signals to review, not automatic conclusions of compromise."), styles["Muted"]))
        story.append(Spacer(1, 4))
        story.append(make_table([tr("Fuente", "Source"), tr("Señal", "Signal")], review_items, [doc.width * .22, doc.width * .78]))

    # Datos técnicos
    section(tr("WHOIS y DNS", "WHOIS and DNS"))
    whois_rows = [
        [tr("Registrador", "Registrar"), whois_results.get("registrar", tr("Sin datos", "No data"))],
        [tr("Creación", "Created"), format_whois_date(whois_results.get("creation_date"), language)],
        [tr("Expiración", "Expires"), format_whois_date(whois_results.get("expiration_date"), language)],
        [tr("Servidores de nombres", "Name servers"), ", ".join(map(str, _items(whois_results.get("name_servers")))) or tr("Sin datos", "No data")],
    ]
    if whois_results.get("error"):
        whois_rows.append([tr("Estado", "Status"), f"{tr('Error', 'Error')}: {whois_results['error']}"])
    story.append(make_table([tr("Campo", "Field"), tr("Valor", "Value")], whois_rows, [doc.width * .25, doc.width * .75]))
    story.append(Spacer(1, 7))
    dns_rows = []
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        for record in _items(dns_results.get(record_type)):
            dns_rows.append([record_type, record])
    if dns_results.get("error"):
        dns_rows = [[tr("Estado", "Status"), f"{tr('Error', 'Error')}: {dns_results['error']}"]]
    story.append(make_table([tr("Tipo", "Type"), tr("Registro", "Record")], dns_rows, [doc.width * .16, doc.width * .84]))

    # Inventarios acotados, siempre con contador total.
    show_list(tr("Subdominios (Sublist3r)", "Subdomains (Sublist3r)"), sublist_values, error=_source_error(sublist3r_results), item_label="subdominio")
    show_list(tr("Subdominios de certificados (crt.sh)", "Certificate subdomains (crt.sh)"), crtsh_values, error=_source_error(crtsh_results), item_label="subdominio")

    section(tr("Emails públicos · Hunter.io", "Public emails · Hunter.io"))
    if hunter_results.get("error"):
        story.append(Paragraph(f"{tr('Estado: error.', 'Status: error.')} {_safe(hunter_results['error'], language)}", styles["BodySmall"]))
    elif hunter_emails:
        email_rows = []
        for item in hunter_emails[:MAX_ITEMS_PER_SOURCE]:
            if isinstance(item, dict):
                full_name = " ".join(filter(None, [str(item.get("first_name", "")).strip(), str(item.get("last_name", "")).strip()]))
                no_data = tr("Sin datos", "No data")
                email_rows.append([item.get("value", no_data), full_name or no_data, item.get("confidence", no_data), item.get("type", no_data)])
            else:
                no_data = tr("Sin datos", "No data")
                email_rows.append([str(item), no_data, no_data, no_data])
        story.append(Paragraph(tr(f"{len(hunter_emails)} correo(s); se muestran {len(email_rows)}.", f"{len(hunter_emails)} {'email' if len(hunter_emails) == 1 else 'emails'}; showing {len(email_rows)}."), styles["Muted"]))
        story.append(Spacer(1, 4))
        story.append(make_table(["Email", tr("Nombre", "Name"), tr("Confianza", "Confidence"), tr("Tipo", "Type")], email_rows, [doc.width*.34, doc.width*.30, doc.width*.18, doc.width*.18]))
        if len(hunter_emails) > len(email_rows):
            story.append(Paragraph(tr(f"Se omiten {len(hunter_emails)-len(email_rows)} resultados adicionales.", f"{len(hunter_emails)-len(email_rows)} additional results omitted."), styles["Muted"]))
    else:
        story.append(Paragraph(tr("Consulta completada sin emails encontrados.", "Completed; no emails found."), styles["Muted"]))

    section("theHarvester")
    if theharvester_results.get("error"):
        story.append(Paragraph(f"{tr('Estado: error.', 'Status: error.')} {_safe(theharvester_results['error'], language)}", styles["BodySmall"]))
    for warning in _items(theharvester_results.get("warnings")):
        warning = str(warning)
        warning_translations = {
            "Una o más fuentes fallaron la verificación TLS; comprueba el almacén de certificados del sistema.": "One or more sources failed TLS verification; check the system certificate store.",
            "Una o más fuentes requieren claves en el api-keys.yaml de theHarvester; las claves de InfoHunter no se comparten.": "One or more sources require keys in theHarvester's api-keys.yaml; InfoHunter keys are not shared.",
            "theHarvester terminó sin resultados; comprueba las fuentes disponibles y sus claves.": "theHarvester returned no results; check available sources and their API keys.",
        }
        if english:
            warning = warning_translations.get(warning, warning)
        story.append(Paragraph(f"{tr('Aviso', 'Warning')}: {_safe(warning, language)}", styles["BodySmall"]))
    harvester_names = {
        "emails": tr("Correos", "Emails"), "hosts": tr("Hosts", "Hosts"),
        "subdomains": tr("Subdominios", "Subdomains"),
        "ips": tr("Direcciones IP", "IP addresses"),
        "asns": tr("Números de sistema autónomo (ASN)", "Autonomous system numbers (ASNs)"),
    }
    for key, label in harvester_names.items():
        values = _items(theharvester_results.get(key))
        if not values:
            continue
        story.append(Paragraph(tr(f"{label}: {len(values)} · se muestran {min(len(values), MAX_ITEMS_PER_SOURCE)}", f"{label}: {len(values)} · showing {min(len(values), MAX_ITEMS_PER_SOURCE)}"), styles["Subsection"]))
        story.append(make_table([label], [[str(v)] for v in values[:MAX_ITEMS_PER_SOURCE]], [doc.width]))
        if len(values) > MAX_ITEMS_PER_SOURCE:
            story.append(Paragraph(tr(f"Se omiten {len(values)-MAX_ITEMS_PER_SOURCE} resultados adicionales.", f"{len(values)-MAX_ITEMS_PER_SOURCE} additional results omitted."), styles["Muted"]))
    if not any(harvester_counts.values()) and not theharvester_results.get("error"):
        story.append(Paragraph(tr("Consulta completada sin hallazgos.", "Completed; no findings."), styles["Muted"]))

    show_list(tr("Archivo web · Wayback Machine", "Web archive · Wayback Machine"), wayback_values, error=_source_error(wayback_results), item_label="captura")

    section(tr("Servicios expuestos · Shodan", "Exposed services · Shodan"))
    if shodan_results.get("error"):
        story.append(Paragraph(f"{tr('Estado: error.', 'Status: error.')} {_safe(shodan_results['error'], language)}", styles["BodySmall"]))
    elif shodan_results:
        services = _items(shodan_results.get("data"))
        no_data = tr("Sin datos", "No data")
        shodan_rows = [["IP", shodan_results.get("ip_str", no_data)], [tr("Organización", "Organization"), shodan_results.get("org", no_data)], [tr("País", "Country"), shodan_results.get("country_name", no_data)], [tr("Puertos", "Ports"), ", ".join(map(str, _items(shodan_results.get("ports")))) or no_data]]
        story.append(make_table([tr("Campo", "Field"), tr("Valor", "Value")], shodan_rows, [doc.width*.25, doc.width*.75]))
        if services:
            story.append(Spacer(1, 5))
            service_rows = [[entry.get("port", no_data), (entry.get("http", {}).get("title") or entry.get("data", ""))[:180]] for entry in services[:MAX_ITEMS_PER_SOURCE] if isinstance(entry, dict)]
            if service_rows:
                story.append(make_table([tr("Puerto", "Port"), tr("Servicio / banner", "Service / banner")], service_rows, [doc.width*.18, doc.width*.82]))
    else:
        story.append(Paragraph(tr("Sin datos de Shodan (la clave puede no estar configurada).", "No Shodan data (the API key may not be configured)."), styles["Muted"]))

    section(tr("Reputación · VirusTotal", "Reputation · VirusTotal"))
    vt_data = virustotal_results.get("data", {}) if isinstance(virustotal_results, dict) else {}
    if virustotal_results.get("error"):
        story.append(Paragraph(f"{tr('Estado: error.', 'Status: error.')} {_safe(virustotal_results['error'], language)}", styles["BodySmall"]))
    elif vt_data:
        attrs = vt_data.get("attributes", {}) if isinstance(vt_data, dict) else {}
        stats = attrs.get("last_analysis_stats", {})
        vt_rows = [[tr("Reputación", "Reputation"), attrs.get("reputation", tr("Sin datos", "No data"))]]
        vt_rows.extend([[str(key).capitalize(), value] for key, value in stats.items()])
        if attrs.get("categories"):
            vt_rows.append([tr("Categorías", "Categories"), "; ".join(f"{key}: {value}" for key, value in attrs["categories"].items())])
        story.append(make_table([tr("Indicador", "Indicator"), tr("Resultado", "Result")], vt_rows, [doc.width*.28, doc.width*.72]))
        positives = [(name, item.get("result")) for name, item in attrs.get("last_analysis_results", {}).items() if isinstance(item, dict) and item.get("result") not in (None, "clean", "unrated")]
        if positives:
            story.append(Paragraph(tr("Detecciones comunicadas por motores (no equivalen por sí solas a una confirmación):", "Engine detections (not confirmation on their own):"), styles["Muted"]))
            story.append(make_table([tr("Motor", "Engine"), tr("Resultado", "Result")], [[name, result] for name, result in positives[:MAX_ITEMS_PER_SOURCE]], [doc.width*.45, doc.width*.55]))
    else:
        story.append(Paragraph(tr("Sin datos de VirusTotal (la clave puede no estar configurada).", "No VirusTotal data (the API key may not be configured)."), styles["Muted"]))

    section(tr("Lectura y limitaciones", "Interpretation and limitations"))
    story.append(Paragraph(
        tr(
            "Los resultados proceden de fuentes públicas o proveedores externos y reflejan lo que estas devolvieron en el momento del análisis. "
            "La ausencia de hallazgos no demuestra que no exista exposición. Las IPs, subdominios, banners y detecciones deben validarse y contextualizarse antes de actuar.",
            "Results come from public sources or external providers and reflect what they returned at the time of analysis. "
            "No findings do not prove that no exposure exists. Validate and contextualize IPs, subdomains, banners, and detections before taking action.",
        ),
        styles["BodySmall"],
    ))
    story.append(Spacer(1, 5))
    story.append(Paragraph(tr("Próximos pasos sugeridos", "Suggested next steps"), styles["Subsection"]))
    recommendations = [
        tr("Validar los subdominios y registros DNS antes de tratarlos como activos actuales.", "Validate subdomains and DNS records before treating them as current assets."),
        tr("Revisar manualmente las señales de VirusTotal y Shodan en el contexto del dominio.", "Review VirusTotal and Shodan signals manually in the context of the domain."),
    ]
    failed_sources = [name for name, error, _count in coverage if error]
    if failed_sources:
        recommendations.insert(0, tr("Resolver la configuración o disponibilidad de estas fuentes antes de interpretar el informe: ", "Resolve configuration or availability issues for these sources before interpreting the report: ") + ", ".join(failed_sources) + ".")
    else:
        recommendations.insert(0, tr("Guardar este informe como referencia y comparar futuros análisis para identificar cambios.", "Keep this report as a baseline and compare future analyses to identify changes."))
    story.append(make_table([tr("Prioridad", "Priority"), tr("Acción", "Action")], [[str(index), text] for index, text in enumerate(recommendations, 1)], [doc.width * .12, doc.width * .88]))

    doc.build(story, onFirstPage=draw_cover, onLaterPages=draw_page)
    return str(output_path)


def _theharvester_ip_count(theharvester_results):
    """Backwards-compatible helper used by existing tests and callers."""
    if not isinstance(theharvester_results, dict):
        return 0
    return len(_items(theharvester_results.get("ips")))


def show_results_domain(results, domain):
    """Print results to console and generate a PDF report for the given domain."""
    print(f"\n🔎 Results for domain: '{domain}':\n")
    pdf_file = generate_osint_pdf_domain(
        domain,
        results.get("whois", {}), results.get("dns", {}),
        results.get("subdomains_sublist3r", []), results.get("subdomains_crtsh", []),
        results.get("hunter", {}), results.get("theharvester", {}),
        results.get("wayback", []), results.get("shodan", {}),
=======
):
    pdf_filename = str(_report_path(output_dir, domain))
    page_width, page_height = letter
    margin_top = inch
    margin_bottom = inch
    line_height = 15
    y = page_height - margin_top
    page_num = 1
    title = "OSINT Domain Analysis Report"
    header_text = "InfoHunter"
    date_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    copyright_text = "© 2025 InfoHunter | OSINT Project"
    logo_url = "https://img.icons8.com/ios-filled/100/1F4E79/hacker.png"

    c = canvas.Canvas(pdf_filename, pagesize=letter)

    def add_header_footer(page_num_local):
        c.setFont("Helvetica-Bold", 10)
        c.setFillColor(HexColor("#1F4E79"))
        c.drawRightString(page_width - inch / 2, page_height - 0.5 * inch, header_text)
        c.setFont("Helvetica", 9)
        c.setFillColor(HexColor("#666666"))
        c.drawCentredString(page_width / 2, 0.5 * inch, f"Page {page_num_local}")
        c.setFont("Helvetica-Oblique", 8)
        c.setFillColor(HexColor("#888888"))
        c.drawString(inch / 2, 0.5 * inch, copyright_text)

    def add_separator():
        nonlocal y
        c.setStrokeColor(HexColor("#1F4E79"))
        c.setLineWidth(1)
        c.line(inch, y, page_width - inch, y)
        y -= 32

    def add_table(data, col_names, col_widths=None):
        nonlocal y

        if not data:
            return
        check_page_space(len(data) + 2, 20)
        table_data = [col_names] + data
        if not col_widths:
            col_widths = [100] * len(col_names)
        t = Table(table_data, colWidths=col_widths)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E79")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F2F4F4")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#BFC9CA")),
                ]
            )
        )
        t.wrapOn(c, page_width - 2 * inch, y)
        t.drawOn(c, inch, y - (len(data) + 1) * 18)
        y -= (len(data) + 1) * 18 + 10

    # --- Portada ---
    c.setFillColor(HexColor("#1F4E79"))
    c.rect(0, 0, page_width, page_height, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 32)
    c.drawCentredString(page_width / 2, page_height - 2 * inch, "InfoHunter")
    c.setFont("Helvetica", 18)
    c.drawCentredString(page_width / 2, page_height - 2.7 * inch, title)
    c.setFont("Helvetica", 12)
    c.drawCentredString(page_width / 2, page_height - 3.3 * inch, f"Domain: {domain}")
    c.setFont("Helvetica-Oblique", 10)
    c.drawCentredString(page_width / 2, page_height - 3.7 * inch, f"Date: {date_str}")
    # Logo (opcional, solo si tienes PIL y requests)
    try:
        import requests
        from io import BytesIO
        from PIL import Image

        response = requests.get(logo_url)
        img = Image.open(BytesIO(response.content))
        img_path = os.path.join(output_dir, "_logo_temp.png")
        img.save(img_path)
        c.drawImage(
            img_path,
            page_width / 2 - 30,
            page_height - 1.3 * inch,
            width=60,
            height=60,
            mask="auto",
        )
        os.remove(img_path)
    except Exception:
        pass
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 12)
    c.drawCentredString(page_width / 2, inch, "© 2025 InfoHunter | OSINT Project")
    c.showPage()
    page_num += 1
    y = page_height - margin_top
    add_header_footer(page_num)

    # --- Índice ---
    c.setFont("Helvetica-Bold", 16)
    c.setFillColor(HexColor("#1F4E79"))
    c.drawString(inch, y, "Table of Contents")
    y -= 24
    toc = [
        "Executive Summary",
        "WHOIS",
        "DNS Records",
        "Sublist3r Subdomains",
        "crt.sh Subdomains",
        "Hunter.io Emails",
        "theHarvester Results",
        "Wayback Machine Snapshots",
        "Shodan Results",
        "VirusTotal Results",
        "Recommendations",
    ]
    c.setFont("Helvetica", 12)
    c.setFillColor(HexColor("#000000"))
    for i, section in enumerate(toc, 1):
        c.drawString(inch + 10, y, f"{i}. {section}")
        y -= 16
    c.showPage()
    page_num += 1
    y = page_height - margin_top
    add_header_footer(page_num)

    def check_page_space(lines_needed=1, extra_space=0):
        nonlocal y, page_num
        needed = lines_needed * line_height + extra_space
        if y - needed < margin_bottom:
            c.showPage()
            page_num += 1
            add_header_footer(page_num)
            y = page_height - margin_top

    def add_section_title(text):
        nonlocal y, page_num
        check_page_space(2)
        add_separator()
        c.setFont("Helvetica-Bold", 15)
        c.setFillColor(HexColor("#0B5394"))
        c.drawString(inch, y, text)
        y -= line_height * 2

    def add_text(text, color=HexColor("#000000")):
        nonlocal y, page_num
        check_page_space(1)
        c.setFont("Helvetica", 11)
        c.setFillColor(color)
        c.drawString(inch + 10, y, _fit_pdf_line(text, "Helvetica", 11, page_width - inch - (inch + 10)))
        y -= line_height

    def add_executive_summary():
        nonlocal y
        check_page_space(8)
        try:
            whois_registrar = whois_results.get("registrar", "N/A")
        except Exception:
            whois_registrar = "N/A"
        try:
            sublist3r_count = (
                len(sublist3r_results) if isinstance(sublist3r_results, list) else 0
            )
        except Exception:
            sublist3r_count = 0
        try:
            crtsh_count = len(crtsh_results) if isinstance(crtsh_results, list) else 0
        except Exception:
            crtsh_count = 0
        try:
            hunter_count = (
                len(hunter_results.get("emails", []))
                if hunter_results.get("found")
                else 0
            )
        except Exception:
            hunter_count = 0
        try:
            theharv_count = (
                len(theharvester_results.get("subdomains", []))
                if isinstance(theharvester_results, dict)
                else 0
            )
        except Exception:
            theharv_count = 0

        # ips theharvester
        try:
            theharvester_ips = (
                len(theharvester_results.get("ips", []))
                if isinstance(theharvester_ips, str)
                else 0
            )
        except Exception:
            theharvester_ips = 0

        summary = [
            "Executive Summary:",
            f"- Domain analyzed: {domain}",
            f"- Registrar: {whois_registrar}",
            f"- Sublist3r subdomains found: {sublist3r_count}",
            f"- crt.sh subdomains found: {crtsh_count}",
            f"- Hunter.io emails found: {hunter_count}",
            f"- theHarvester subdomains found: {theharv_count}",
            f"- theHarvester IPs found: {theharvester_ips}",
            "- See recommendations at the end of the report.",
        ]
        c.setFont("Helvetica-Bold", 14)
        c.setFillColor(HexColor("#2874A6"))
        c.drawString(inch, y, summary[0])
        y -= 16
        c.setFont("Helvetica", 12)
        c.setFillColor(HexColor("#000000"))
        for line in summary[1:]:
            c.drawString(inch + 10, y, line)
            y -= 14

    def add_recommendations():
        nonlocal y
        check_page_space(6)
        recs = [
            "Recommendations for Analysts:",
            "- Cross-check all subdomains and emails with other OSINT sources.",
            "- Monitor DNS and certificate changes for suspicious activity.",
            "- Document all findings, sources, and timestamps.",
            "- Consider privacy, legal, and ethical guidelines before action.",
        ]
        c.setFont("Helvetica-Bold", 14)
        c.setFillColor(HexColor("#D35400"))
        c.drawString(inch, y, recs[0])
        y -= 16
        c.setFont("Helvetica", 12)
        c.setFillColor(HexColor("#000000"))
        for rec in recs[1:]:
            c.drawString(inch + 10, y, rec)
            y -= 14

    # Title and first header/footer
    c.setFont("Helvetica-Bold", 24)
    c.setFillColor(HexColor("#0B3D91"))
    c.drawCentredString(page_width / 2, page_height - inch, title)
    c.setFont("Helvetica", 12)
    c.setFillColor(HexColor("#000000"))
    c.drawRightString(
        page_width - inch / 2, page_height - inch - 34, f"Date: {date_str}"
    )
    add_header_footer(page_num)
    y = page_height - 1.7 * inch

    # Executive Summary
    add_executive_summary()

    # Añadir más espacio
    y -= line_height * 2

    # --- Tabla de alertas/resumen de riesgos ---
    def get_risk_alerts():
        alerts = []
        # VirusTotal
        vt = virustotal_results.get("data", {})
        rep = vt.get("attributes", {}).get("reputation", 0)
        if isinstance(rep, int) and rep < 0:
            alerts.append(
                [
                    "Reputación negativa en VirusTotal",
                    f"{rep}",
                    f"https://www.virustotal.com/gui/domain/{domain}",
                ]
            )
        # Shodan puertos abiertos
        ports = shodan_results.get("ports", [])
        if ports:
            alerts.append(
                [
                    "Puertos abiertos detectados (Shodan)",
                    ", ".join(str(p) for p in ports),
                    f"https://www.shodan.io/search?query={domain}",
                ]
            )
        # Subdominios expuestos
        if sublist3r_results and len(sublist3r_results) > 10:
            alerts.append(
                [
                    "Muchos subdominios expuestos (Sublist3r)",
                    str(len(sublist3r_results)),
                    "",
                ]
            )
        if crtsh_results and len(crtsh_results) > 10:
            alerts.append(
                [
                    "Muchos subdominios expuestos (crt.sh)",
                    str(len(crtsh_results)),
                    f"https://crt.sh/?q=%25.{domain}",
                ]
            )
        # Emails públicos
        if hunter_results.get("emails"):
            alerts.append(
                [
                    "Emails públicos encontrados (Hunter.io)",
                    str(len(hunter_results["emails"])),
                    "",
                ]
            )
        # theHarvester subdominios
        if (
            theharvester_results.get("subdomains")
            and len(theharvester_results["subdomains"]) > 10
        ):
            alerts.append(
                [
                    "theHarvester: muchos subdominios",
                    str(len(theharvester_results["subdomains"])),
                    "",
                ]
            )
        # VirusTotal categorías
        cats = vt.get("attributes", {}).get("categories", {})
        if cats:
            for engine, cat in cats.items():
                if cat.lower() in ("malicious", "phishing", "suspicious"):
                    alerts.append(
                        [
                            f"Categoría VT: {cat}",
                            engine,
                            f"https://www.virustotal.com/gui/domain/{domain}",
                        ]
                    )
        return alerts

    alerts = get_risk_alerts()
    if alerts:
        add_section_title("\u26a0\ufe0f Alertas y puntos críticos")
        add_table(alerts, ["Alerta", "Detalle", "Fuente"], [200, 120, 150])

    # Añadir más espacio
    y -= line_height * 2

    # --- Visualización simple: distribución de subdominios por TLD ---
    def plot_subdomain_tld_chart(subdomains):
        from collections import Counter
        import matplotlib.pyplot as plt
        import io

        tlds = [s.split(".")[-1] for s in subdomains if "." in s]
        if not tlds:
            return None
        counter = Counter(tlds)
        labels, values = zip(*counter.most_common(6))
        fig, ax = plt.subplots(figsize=(4, 2))
        ax.bar(labels, values, color="#1F4E79")
        ax.set_title("Subdominios por TLD")
        buf = io.BytesIO()
        plt.tight_layout()
        plt.savefig(buf, format="png")
        plt.close(fig)
        buf.seek(0)
        return buf

    # Insertar gráfico de subdominios por TLD (si hay subdominios)
    if sublist3r_results and len(sublist3r_results) > 3:
        try:
            buf = plot_subdomain_tld_chart(sublist3r_results)
            if buf:
                check_page_space(8, 60)
                c.drawImage(buf, inch, y - 60, width=220, height=60)

                # Añadir más espacio
                y -= line_height * 2
        except Exception:
            pass

    # --- Visualización simple: línea de tiempo de snapshots de Wayback ---
    def plot_wayback_timeline(snapshots):
        import matplotlib.pyplot as plt
        import io
        from datetime import datetime

        if not snapshots:
            return None
        # Extraer años de los snapshots
        years = []
        for snap in snapshots:
            try:
                if isinstance(snap, str) and len(snap) >= 4:
                    year = int(snap[:4])
                    years.append(year)
            except Exception:
                continue
        if not years:
            return None
        from collections import Counter

        counter = Counter(years)
        labels, values = zip(*sorted(counter.items()))
        fig, ax = plt.subplots(figsize=(4, 2))
        ax.plot(labels, values, marker="o", color="#D35400")
        ax.set_title("Snapshots Wayback por año")
        ax.set_xlabel("Año")
        ax.set_ylabel("Capturas")
        buf = io.BytesIO()
        plt.tight_layout()
        plt.savefig(buf, format="png")
        plt.close(fig)
        buf.seek(0)
        return buf

    if wayback_results and len(wayback_results) > 3:
        try:
            buf = plot_wayback_timeline(wayback_results)
            if buf:
                check_page_space(8, 60)
                c.drawImage(buf, inch + 250, y - 60, width=220, height=60)

                # Añadir más espacio
                y -= line_height * 2
        except Exception:
            pass

    # WHOIS
    def format_whois_date(date):
        if isinstance(date, list):
            # format each date in the list
            return ", ".join(
                d.strftime("%Y-%m-%d %H:%M:%S") if isinstance(d, datetime) else str(d)
                for d in date
            )
        elif isinstance(date, datetime):
            return date.strftime("%Y-%m-%d %H:%M:%S")
        else:
            return str(date)

    add_section_title("WHOIS")
    try:
        if whois_results.get("error"):
            add_text(f"Error: {whois_results['error']}", color=HexColor("#FF0000"))
        else:
            whois_table = []
            whois_table.append(["Registrar", whois_results.get("registrar", "N/A")])
            creation = whois_results.get("creation_date", "N/A")
            if isinstance(creation, list) and creation:
                creation = creation[0]
            whois_table.append(["Creation Date", format_whois_date(creation)])
            whois_table.append(
                [
                    "Expiration Date",
                    format_whois_date(whois_results.get("expiration_date", "N/A")),
                ]
            )
            ns = whois_results.get("name_servers", "N/A")
            if isinstance(ns, list):
                ns = ", ".join(ns)
            whois_table.append(["Name Servers", ns])
            add_table(whois_table, ["Field", "Value"], [120, 350])
    except Exception:
        add_text("Error retrieving WHOIS data.", color=HexColor("#FF0000"))
    # Añadir más espacio
    y -= line_height * 2

    # DNS
    add_section_title("DNS Records")
    try:
        if dns_results.get("error"):
            add_text(f"Error: {dns_results['error']}", color=HexColor("#FF0000"))
        else:
            dns_table = []
            for rtype in ["A", "MX", "NS"]:
                records = dns_results.get(rtype, [])
                if records:
                    for rec in records:
                        dns_table.append([rtype, rec])
                else:
                    dns_table.append([rtype, "None"])
            add_table(dns_table, ["Type", "Value"], [60, 410])
    except Exception:
        add_text("Error retrieving DNS data.", color=HexColor("#FF0000"))
    y -= line_height * 2

    # Sublist3r
    add_section_title("Sublist3r Subdomains")
    try:
        if isinstance(sublist3r_results, dict) and sublist3r_results.get("error"):
            add_text(f"Error: {sublist3r_results['error']}", color=HexColor("#FF0000"))
        elif sublist3r_results:
            max_show = 20
            subdomains = sublist3r_results[:max_show]
            sub_table = [[s] for s in subdomains]
            add_table(sub_table, ["Subdomain"], [470])
            if len(sublist3r_results) > max_show:
                add_text(
                    f"...and {len(sublist3r_results)-max_show} more.",
                    color=HexColor("#888888"),
                )
        else:
            add_text("No subdomains found.", color=HexColor("#FF0000"))
    except Exception:
        add_text("Error retrieving Sublist3r data.", color=HexColor("#FF0000"))
    y -= line_height * 2

    # crt.sh
    add_section_title("crt.sh Subdomains")
    try:
        if isinstance(crtsh_results, dict) and crtsh_results.get("error"):
            add_text(f"Error: {crtsh_results['error']}", color=HexColor("#FF0000"))
        elif crtsh_results:
            max_show = 20
            crtsh = crtsh_results[:max_show]
            crtsh_table = [[s] for s in crtsh]
            add_table(crtsh_table, ["Subdomain"], [470])
            if len(crtsh_results) > max_show:
                add_text(
                    f"...and {len(crtsh_results)-max_show} more.",
                    color=HexColor("#888888"),
                )
        else:
            add_text("No subdomains found.", color=HexColor("#FF0000"))
    except Exception:
        add_text("Error retrieving crt.sh data.", color=HexColor("#FF0000"))
    y -= line_height * 2

    # Hunter.io (tabulado y sin solapamiento)
    add_section_title("Hunter.io Emails")
    try:
        if hunter_results.get("error"):
            add_text(f"Error: {hunter_results['error']}", color=HexColor("#FF0000"))
        elif hunter_results.get("found"):
            emails = hunter_results["emails"]
            if emails:
                for i, email in enumerate(emails):  # Muestra hasta 10 emails
                    add_text(
                        f"Email: {email.get('value', '')}", color=HexColor("#2874A6")
                    )
                    y -= 2  # pequeño espacio extra
                    add_text(f"  Confidence: {email.get('confidence', 'N/A')}")
                    add_text(f"  Type: {email.get('type', 'N/A')}")
                    name = f"{email.get('first_name', '')} {email.get('last_name', '')}".strip()
                    if name:
                        add_text(f"  Name: {name}")
                    if email.get("position"):
                        add_text(f"  Position: {email.get('position')}")
                    if email.get("department"):
                        add_text(f"  Department: {email.get('department')}")
                    if email.get("linkedin"):
                        add_text(f"  LinkedIn: {email.get('linkedin')}")
                    if email.get("verification"):
                        add_text(f"  Verification: {email.get('verification')}")
                    if email.get("sources"):
                        sources = email.get("sources")
                        if isinstance(sources, list):
                            add_text(f"  Sources:")
                            for src in sources:
                                add_text(f"    - {src}")
                        else:
                            add_text(f"  Sources: {sources}")
                    y -= 2  # espacio extra entre bloques de email
            else:
                add_text("No emails found.", color=HexColor("#FF0000"))
        else:
            add_text("No emails found.", color=HexColor("#FF0000"))
    except Exception as e:
        add_text(f"Error retrieving Hunter.io data: {e}", color=HexColor("#FF0000"))
    y -= line_height * 2

    # theHarvester (tabulado y sin solapamiento)
    add_section_title("theHarvester Results")
    try:
        if theharvester_results.get("error"):
            add_text(
                f"Error: {theharvester_results['error']}", color=HexColor("#FF0000")
            )
        else:
            # Emails
            emails = theharvester_results.get("emails", [])
            add_text("Emails:", color=HexColor("#2874A6"))
            if emails:
                for email in emails:
                    add_text(f"  {email}", color=HexColor("#2980B9"))
            else:
                add_text("  None")
            y -= 2

            # Hosts
            hosts = theharvester_results.get("hosts", [])
            add_text("Hosts:", color=HexColor("#2874A6"))
            if hosts:
                for host in hosts:
                    add_text(f"  {host}", color=HexColor("#2980B9"))
            else:
                add_text("  None")
            y -= 2

            # Subdomains
            subdomains = theharvester_results.get("subdomains", [])
            add_text("Subdomains:", color=HexColor("#2874A6"))
            if subdomains:
                for sub in subdomains:
                    add_text(f"  {sub}", color=HexColor("#2980B9"))
            else:
                add_text("  None")
            y -= 2

            # IPs
            ips = theharvester_results.get("ips", [])
            add_text("IPs:", color=HexColor("#2874A6"))
            if ips:
                for ip in ips:
                    add_text(f"  {ip}", color=HexColor("#2980B9"))
            else:
                add_text("  None")
            y -= 2

            # ASNs
            asns = theharvester_results.get("asns", [])
            add_text("ASNs:", color=HexColor("#2874A6"))
            if asns:
                for asn in asns:
                    add_text(f"  {asn}", color=HexColor("#2980B9"))
            else:
                add_text("  None")
            y -= 2

    except Exception as e:
        add_text(f"Error retrieving theHarvester data: {e}", color=HexColor("#FF0000"))
        y -= line_height * 2
    y -= line_height * 2

    # Wayback Machine
    add_section_title("Wayback Machine Snapshots")
    try:
        if isinstance(wayback_results, dict) and wayback_results.get("error"):
            add_text(f"Error: {wayback_results['error']}", color=HexColor("#FF0000"))
        elif wayback_results:
            add_text(f"Snapshots found: {len(wayback_results)}")
            for snap in wayback_results[:5]:
                add_text(f"- {snap}")
            if len(wayback_results) > 5:
                add_text(f"...and {len(wayback_results)-5} more.")
        else:
            add_text("No snapshots found.", color=HexColor("#FF0000"))
    except Exception:
        add_text("Error retrieving Wayback Machine data.", color=HexColor("#FF0000"))
    y -= line_height * 2

    # Shodan (tabulado y sin solapamiento)
    add_section_title("Shodan Results")
    try:
        if shodan_results.get("error"):
            add_text(f"Error: {shodan_results['error']}", color=HexColor("#FF0000"))
        elif shodan_results:

            def field(label, value, color=HexColor("#2874A6")):
                add_text(f"{label}: ", color=color)
                add_text(f"  {value}")

            field("IP", shodan_results.get("ip_str", "N/A"))
            field("Organization", shodan_results.get("org", "N/A"))
            field("Country", shodan_results.get("country_name", "N/A"))
            ports = ", ".join(str(p) for p in shodan_results.get("ports", []))
            field("Ports", ports if ports else "None")
            hostnames = ", ".join(shodan_results.get("hostnames", []))
            if hostnames:
                field("Hostnames", hostnames)
            data = shodan_results.get("data", [])
            if data:
                add_text("Open Services:", color=HexColor("#2874A6"))
                for entry in data:
                    port = entry.get("port", "")
                    banner = (
                        entry.get("http", {}).get("title") or entry.get("data", "")[:60]
                    )
                    add_text(f"  Port {port}: {banner}")
            else:
                add_text("Open Services: None")
        else:
            add_text("No Shodan data.", color=HexColor("#FF0000"))
    except Exception as e:
        add_text(f"Error retrieving Shodan data: {e}", color=HexColor("#FF0000"))
    y -= line_height * 2

    # VirusTotal (tabulado y bonito)
    add_section_title("VirusTotal Results")
    try:
        if virustotal_results.get("error"):
            add_text(f"Error: {virustotal_results['error']}", color=HexColor("#FF0000"))
        elif virustotal_results.get("data"):
            data = virustotal_results["data"]
            stats = data.get("attributes", {}).get("last_analysis_stats", {})
            rep = data.get("attributes", {}).get("reputation", "N/A")
            categories = data.get("attributes", {}).get("categories", {})

            # Reputation destacado por color
            rep_color = HexColor("#000000")
            if isinstance(rep, int):
                if rep > 0:
                    rep_color = HexColor("#27AE60")
                elif rep < 0:
                    rep_color = HexColor("#C0392B")
            add_text("Reputation: ", color=HexColor("#2874A6"))
            add_text(f"  {rep}", color=rep_color)

            # Stats
            add_text("Last analysis stats:", color=HexColor("#2874A6"))
            for k in ["malicious", "suspicious", "undetected", "harmless", "timeout"]:
                val = stats.get(k, 0)
                stat_color = (
                    HexColor("#27AE60")
                    if k in ("harmless", "undetected")
                    else (
                        HexColor("#C0392B")
                        if k in ("malicious", "suspicious")
                        else HexColor("#000000")
                    )
                )
                add_text(f"  {k.capitalize()}: {val}", color=stat_color)

            # Categories
            if categories:
                add_text("Categories:", color=HexColor("#2874A6"))
                for engine, category in categories.items():
                    add_text(f"  {engine}: {category}", color=HexColor("#2980B9"))
            else:
                add_text("Categories: None")

            # Motores AV
            analysis = data.get("attributes", {}).get("last_analysis_results", {})
            engines = list(analysis.keys())
            if engines:
                add_text("AV Engines:", color=HexColor("#2874A6"))
                for engine in engines[:10]:
                    result = analysis[engine].get("result")
                    res_color = (
                        HexColor("#27AE60")
                        if result in (None, "clean", "unrated")
                        else HexColor("#C0392B")
                    )
                    add_text(f"  {engine}: {result}", color=res_color)
                if len(engines) > 10:
                    add_text(f"  ...and {len(engines)-10} more engines.")
            else:
                add_text("No AV engines data.")
        else:
            add_text("No VirusTotal data.", color=HexColor("#FF0000"))
    except Exception as e:
        add_text(f"Error retrieving VirusTotal data: {e}", color=HexColor("#FF0000"))
    y -= line_height * 2

    # Recommendations
    add_recommendations()

    c.save()
    return pdf_filename


def show_results_domain(results, domain):
    """
    Print results to console and generate a PDF report for the given domain.
    """
    print(f"\n🔎 Results for domain: '{domain}':\n")
    # ... (puedes mostrar por consola como en ejemplos previos) ...
    # Generate PDF report
    pdf_file = generate_osint_pdf_domain(
        domain,
        results.get("whois", {}),
        results.get("dns", {}),
        results.get("subdomains_sublist3r", []),
        results.get("subdomains_crtsh", []),
        results.get("hunter", {}),
        results.get("theharvester", {}),
        results.get("wayback", []),
        results.get("shodan", {}),
>>>>>>> origin/main
        results.get("virustotal", {}),
    )
    print(f"\n📄 PDF report generated: {pdf_file}")
