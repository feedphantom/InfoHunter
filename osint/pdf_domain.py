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
from osint.tlp import normalize_tlp, tlp_colors, tlp_guidance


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
    language="es",
    tlp=None,
    consulted_at=None,
):
    """Create a readable report with bounded findings and explicit source status."""
    language = str(language).lower()
    if language not in {"es", "en"}:
        raise ValueError("language must be 'es' or 'en'")
    english = language == "en"
    level = normalize_tlp(tlp)
    tlp_bg, tlp_fg = tlp_colors(level)

    def tr(spanish, english_text):
        return english_text if english else spanish

    output_path = _report_path(output_dir, domain, include_subject=True)
    generated_at = __import__("datetime").datetime.now().astimezone()
    consulted = consulted_at or generated_at.isoformat(timespec="seconds")

    def draw_tlp_banner(canvas, y):
        width, _height = letter
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(tlp_bg))
        canvas.setStrokeColor(colors.black)
        canvas.rect(0, y, width, 0.42 * inch, fill=1, stroke=1)
        canvas.setFillColor(colors.HexColor(tlp_fg))
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawCentredString(width / 2, y + 0.15 * inch, level)
        canvas.restoreState()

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
        canvas.drawCentredString(width / 2, 0.85 * inch, tr("Uso autorizado · Fuentes públicas y proveedores configurados", "Authorized use · Public sources and configured providers"))
        canvas.restoreState()
        draw_tlp_banner(canvas, height - 0.42 * inch)
        draw_tlp_banner(canvas, 0)

    def draw_page(canvas, doc):
        width, height = letter
        canvas.saveState()
        canvas.translate(width / 2, height / 2)
        canvas.rotate(38)
        canvas.setFillColor(colors.HexColor("#E8EDF2"))
        canvas.setFont("Helvetica-Bold", 54)
        canvas.drawCentredString(0, 0, level)
        canvas.restoreState()
        draw_tlp_banner(canvas, height - 0.42 * inch)
        draw_tlp_banner(canvas, 0)
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#D6DEE5"))
        canvas.line(doc.leftMargin, height - 0.78 * inch, width - doc.rightMargin, height - 0.78 * inch)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(BLUE)
        canvas.drawString(doc.leftMargin, height - 0.64 * inch, tr("INFOHUNTER  /  INFORME DE DOMINIO", "INFOHUNTER  /  DOMAIN REPORT"))
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(width - doc.rightMargin, height - 0.64 * inch, str(domain)[:65])
        canvas.line(doc.leftMargin, 0.72 * inch, width - doc.rightMargin, 0.72 * inch)
        canvas.drawString(doc.leftMargin, 0.55 * inch, tr("Datos OSINT: verificar antes de tomar decisiones", "OSINT data: verify before making decisions"))
        canvas.drawRightString(width - doc.rightMargin, 0.55 * inch, f"{tr('Página', 'Page')} {doc.page - 1}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(output_path), pagesize=letter, rightMargin=0.7 * inch,
        leftMargin=0.7 * inch, topMargin=0.98 * inch, bottomMargin=0.92 * inch,
        title=f"{tr('Informe OSINT', 'OSINT Report')} - {domain} · {level}", author="InfoHunter",
        subject=tr("Análisis OSINT de dominio", "OSINT domain analysis") + f" · {level}",
        keywords=f"{level}, Hunter suite, InfoHunter",
    )
    story = [Spacer(1, 7.25 * inch), PageBreak()]
    _toc_items = [tr("Resumen ejecutivo", "Executive summary"),
                  tr("WHOIS y DNS", "WHOIS and DNS"),
                  tr("Subdominios y certificados", "Subdomains and certificates"),
                  tr("Emails públicos · Hunter.io", "Public emails · Hunter.io"),
                  "theHarvester", tr("Archivo web · Wayback Machine", "Web archive · Wayback Machine"),
                  tr("Servicios expuestos · Shodan", "Exposed services · Shodan"),
                  tr("Reputación · VirusTotal", "Reputation · VirusTotal"),
                  tr("Fuentes consultadas", "Sources consulted"),
                  tr("Lectura y limitaciones", "Interpretation and limitations")]
    story.append(Paragraph(tr("Índice", "Contents"), styles["Section"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BLUE, spaceAfter=6))
    for _item in _toc_items:
        story.append(Paragraph(_safe(_item, language), styles["BodySmall"]))
        story.append(Spacer(1, 4))
    story.append(Spacer(1, 10))
    story.append(Paragraph(_safe(level + " · " + tlp_guidance(level, language), language), styles["Muted"]))
    story.append(PageBreak())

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
    story.append(Paragraph(_safe(tr(
        "(!) Sin verificar: datos de fuentes externas en el momento de la consulta; no confirman exposición ni atribución. Contrástalos antes de actuar.",
        "(!) Unverified: external-source data at consultation time; it confirms neither exposure nor attribution. Cross-check before acting."), language), styles["BodySmall"]))
    story.append(Spacer(1, 6))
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

    section(tr("Fuentes consultadas", "Sources consulted"))
    story.append(make_table(
        [tr("Fuente", "Source"), tr("Estado", "Status"), tr("Consultada", "Consulted")],
        [[name, _source_state(error, count, language)[0], consulted]
         for name, error, count in coverage],
        [doc.width * .30, doc.width * .25, doc.width * .45]))
    story.append(Paragraph(_safe(tr(
        "Hora de inicio del análisis registrada por InfoHunter (o de generación del informe si no consta).",
        "Analysis start time recorded by InfoHunter (or report generation time when not recorded)."), language), styles["Muted"]))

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
        results.get("virustotal", {}),
    )
    print(f"\n📄 PDF report generated: {pdf_file}")
