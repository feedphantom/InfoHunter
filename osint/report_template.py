"""Shared Hunter-suite PDF report template (one copy per repository).

Cover page, contents with page numbers, consistent tables, header/footer
with pagination and date, a TLP banner on every page plus a light
watermark, and PDF metadata carrying the classification. The same module
ships in each suite repository that exports reports until the planned
``hunter-shared`` package replaces the copies; keep the copies in sync.

Everything is generated locally with ReportLab; no network, no external
fonts or images. Callers pass already-bounded, synthetic-or-analyst data
and mark unverified content themselves: this module only lays it out.
"""
from __future__ import annotations

import html
import io

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch, mm
from reportlab.platypus import (HRFlowable, ListFlowable, ListItem,
                                PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

from .tlp import normalize_tlp, tlp_colors, tlp_guidance

BLUE = colors.HexColor("#0B3D66")
BLUE_LIGHT = colors.HexColor("#2E6DA4")
INK = colors.HexColor("#192838")
MUTED = colors.HexColor("#526071")
GRID = colors.HexColor("#D4DDE4")
ROW_ALT = colors.HexColor("#F4F7F9")
WARN_BG = colors.HexColor("#FDF0D5")
WARN_INK = colors.HexColor("#8A5A00")


def esc(value) -> str:
    """Escape a value for a ReportLab paragraph (mini-HTML)."""
    return html.escape("" if value is None else str(value), quote=True)


def styles() -> dict:
    sheet = getSampleStyleSheet()
    def add(name, **kw):
        base = kw.pop("parent", sheet["BodyText"])
        sheet.add(ParagraphStyle(name=name, parent=base, **kw))
        return sheet[name]
    return {
        "cover_tool": add("CoverTool", fontName="Helvetica-Bold", fontSize=16,
                          leading=20, textColor=colors.white,
                          alignment=TA_CENTER),
        "cover_subtitle": add("CoverSubtitle", fontName="Helvetica",
                              fontSize=12, leading=16,
                              textColor=colors.HexColor("#DCEAF5"),
                              alignment=TA_CENTER),
        "cover_title": add("CoverTitle", fontName="Helvetica-Bold",
                           fontSize=21, leading=27, textColor=colors.white,
                           alignment=TA_CENTER, wordWrap="CJK"),
        "cover_meta": add("CoverMeta", fontName="Helvetica", fontSize=10,
                          leading=15, textColor=colors.HexColor("#DCEAF5"),
                          alignment=TA_CENTER),
        "section": add("ReportSection", parent=sheet["Heading1"],
                       fontName="Helvetica-Bold", fontSize=14, leading=18,
                       textColor=BLUE, spaceBefore=14, spaceAfter=4,
                       keepWithNext=True),
        "subsection": add("ReportSubsection", parent=sheet["Heading2"],
                          fontName="Helvetica-Bold", fontSize=11, leading=14,
                          textColor=BLUE, spaceBefore=10, spaceAfter=3,
                          keepWithNext=True),
        "body": add("ReportBody", fontName="Helvetica", fontSize=9.5,
                    leading=13.5, textColor=INK, spaceAfter=6,
                    alignment=TA_LEFT, wordWrap="CJK"),
        "small": add("ReportSmall", fontName="Helvetica", fontSize=8.5,
                     leading=11.5, textColor=INK, wordWrap="CJK"),
        "muted": add("ReportMuted", fontName="Helvetica", fontSize=8.5,
                     leading=11.5, textColor=MUTED, spaceAfter=6,
                     wordWrap="CJK"),
        "cell": add("ReportCell", fontName="Helvetica", fontSize=8.2,
                    leading=10.5, textColor=INK, wordWrap="CJK"),
        "cell_header": add("ReportCellHeader", fontName="Helvetica-Bold",
                           fontSize=8.2, leading=10.5,
                           textColor=colors.white, wordWrap="CJK"),
        "code": add("ReportCode", fontName="Courier", fontSize=7.8,
                    leading=10, textColor=INK, wordWrap="CJK",
                    leftIndent=6, spaceAfter=6),
        "toc": add("ReportToc", fontName="Helvetica", fontSize=10,
                   leading=16, textColor=INK),
    }


def para(text, style):
    return Paragraph(text, style)


def bullets(items, style):
    return ListFlowable(
        [ListItem(Paragraph(item, style), leftIndent=14) for item in items],
        bulletType="bullet", start="•", leftIndent=14)


def data_table(headers, rows, widths, st, empty_text="—"):
    """Consistent styled table; ``rows`` are pre-escaped strings."""
    if not rows:
        rows = [[empty_text] + [""] * (len(headers) - 1)]
    data = [[Paragraph(h, st["cell_header"]) for h in headers]]
    data += [[Paragraph(str(cell), st["cell"]) for cell in row]
             for row in rows]
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT",
                  splitByRow=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BLUE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.35, GRID),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def warning_box(text, st):
    table = Table([[Paragraph(text, st["small"])]], colWidths=[170 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WARN_BG),
        ("TEXTCOLOR", (0, 0), (-1, -1), WARN_INK),
        ("BOX", (0, 0), (-1, -1), 0.8, WARN_INK),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return table


class _ReportDoc(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and \
                flowable.style.name == "ReportSection":
            text = flowable.getPlainText()
            self.notify("TOCEntry", (0, text, self.page))
            key = f"section-{abs(hash(text)) % 10**8}-{self.page}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=0, closed=False)


def build_report_pdf(*, tool: str, title: str, subtitle: str,
                     subject: str, language: str = "es",
                     tlp: str | None = None, generated_at: str = "",
                     meta_rows=(), sections=()) -> bytes:
    """Render the common template and return PDF bytes.

    ``sections`` is a sequence of ``(heading, flowables)``; strings in
    the flowable list become body paragraphs (already escaped by the
    caller with :func:`esc` where they contain untrusted values).
    """
    level = normalize_tlp(tlp)
    bg, fg = tlp_colors(level)
    lang = "es" if language == "es" else "en"
    st = styles()
    buffer = io.BytesIO()
    doc = _ReportDoc(
        buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=20 * mm, bottomMargin=18 * mm,
        title=f"{title} · {level}", author=tool,
        subject=f"{subject} · {level}",
        keywords=f"{level}, Hunter suite, {tool}")
    width, height = A4

    def banner(canvas, y):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(bg))
        canvas.setStrokeColor(colors.black)
        canvas.setLineWidth(0.6)
        canvas.rect(0, y, width, 11 * mm, fill=1, stroke=1)
        canvas.setFillColor(colors.HexColor(fg))
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawCentredString(width / 2, y + 3.8 * mm, level)
        canvas.restoreState()

    def watermark(canvas):
        canvas.saveState()
        canvas.translate(width / 2, height / 2)
        canvas.rotate(38)
        canvas.setFillColor(colors.HexColor("#E8EDF2"))
        canvas.setFont("Helvetica-Bold", 54)
        canvas.drawCentredString(0, 0, level)
        canvas.restoreState()

    def cover(canvas, _doc):
        canvas.saveState()
        canvas.setFillColor(BLUE)
        canvas.rect(0, 0, width, height, fill=1, stroke=0)
        canvas.setStrokeColor(BLUE_LIGHT)
        canvas.setLineWidth(1)
        canvas.line(18 * mm, height - 62 * mm, width - 18 * mm,
                    height - 62 * mm)
        canvas.restoreState()
        banner(canvas, height - 11 * mm)
        banner(canvas, 0)

    def page(canvas, doc_):
        watermark(canvas)
        banner(canvas, height - 11 * mm)
        banner(canvas, 0)
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(BLUE)
        canvas.drawString(18 * mm, height - 16 * mm,
                          f"{tool.upper()}  /  {subtitle.upper()}"[:90])
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(width - 18 * mm, height - 16 * mm,
                               generated_at[:40])
        canvas.drawString(18 * mm, 13.5 * mm,
                          "Local-first · Hunter suite")
        canvas.drawRightString(
            width - 18 * mm, 13.5 * mm,
            f"{'Página' if lang == 'es' else 'Page'} {doc_.page - 1}")
        canvas.restoreState()

    story = [Spacer(1, 38 * mm),
             Paragraph(esc(tool), st["cover_tool"]),
             Spacer(1, 4 * mm),
             Paragraph(esc(subtitle), st["cover_subtitle"]),
             Spacer(1, 16 * mm),
             Paragraph(esc(title), st["cover_title"]),
             Spacer(1, 10 * mm)]
    cover_meta = [f"{name}: {value}" for name, value in meta_rows]
    cover_meta.append(f"{'Generado' if lang == 'es' else 'Generated'}: "
                      f"{generated_at}")
    cover_meta.append(level)
    story.append(Paragraph("<br/>".join(esc(line) for line in cover_meta),
                           st["cover_meta"]))
    story += [Spacer(1, 18 * mm),
              Paragraph(esc(tlp_guidance(level, lang)),
                        st["cover_meta"]),
              PageBreak()]

    toc = TableOfContents()
    toc.levelStyles = [st["toc"]]
    toc.dotsMinLevel = 0
    story += [Paragraph("Índice" if lang == "es" else "Contents",
                        st["section"]),
              HRFlowable(width="100%", thickness=0.7, color=BLUE_LIGHT,
                         spaceAfter=6),
              toc, PageBreak()]

    for heading, flowables in sections:
        story.append(Paragraph(esc(heading), st["section"]))
        story.append(HRFlowable(width="100%", thickness=0.7,
                                color=BLUE_LIGHT, spaceAfter=6))
        for item in flowables:
            story.append(Paragraph(item, st["body"])
                         if isinstance(item, str) else item)
        story.append(Spacer(1, 4 * mm))

    doc.multiBuild(story, onFirstPage=cover, onLaterPages=page)
    return buffer.getvalue()
