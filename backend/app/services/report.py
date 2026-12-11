"""PDF evidence report generator for SCAMNEX investigations."""
from html import escape
from io import BytesIO
import json
from pathlib import Path
import textwrap

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _resolve_fonts():
    """Register a Unicode-capable font (e.g. for Tamil script) when present on the host."""
    candidates = [
        ("Nirmala", "C:/Windows/Fonts/Nirmala.ttc", 0, "C:/Windows/Fonts/NirmalaB.ttf"),
        ("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", None,
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]
    for name, path, sub_idx, bold_path in candidates:
        if Path(path).exists():
            try:
                if name not in pdfmetrics.getRegisteredFontNames():
                    kwargs = {"subfontIndex": sub_idx} if sub_idx is not None else {}
                    pdfmetrics.registerFont(TTFont(name, path, **kwargs))
                bold_name = name
                if bold_path and Path(bold_path).exists():
                    bold_name = f"{name}-Bold"
                    if bold_name not in pdfmetrics.getRegisteredFontNames():
                        pdfmetrics.registerFont(TTFont(bold_name, bold_path))
                return name, bold_name
            except Exception:
                continue
    return "Helvetica", "Helvetica-Bold"


def build_report(analysis, indicators=None, feed_matches=None, campaigns=None,
                 evidence_records=None, reviews=None):
    """Generate a structured, XML-safe SCAMNEX investigation PDF report."""
    base_font, bold_font = _resolve_fonts()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=f"SCAMNEX Investigation SCX-{analysis.id:06d}",
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    styles = getSampleStyleSheet()
    heading = ParagraphStyle(
        "Heading", parent=styles["Title"], fontName=bold_font, fontSize=17,
        textColor=colors.HexColor("#0f172a"), spaceAfter=2,
    )
    sub = ParagraphStyle(
        "Sub", parent=styles["Normal"], fontName=base_font, fontSize=9,
        textColor=colors.HexColor("#475569"),
    )
    section_hdr = ParagraphStyle(
        "SectionHdr", parent=styles["Heading3"], fontName=bold_font, fontSize=11,
        textColor=colors.HexColor("#0f172a"), spaceBefore=8, spaceAfter=4,
    )
    body = ParagraphStyle(
        "Body", parent=styles["Normal"], fontName=base_font, fontSize=9, leading=13,
    )
    cell_style = ParagraphStyle(
        "Cell", parent=styles["Normal"], fontName=base_font, fontSize=7.5, leading=10,
    )

    def p(text, style=body):
        return Paragraph(escape(str(text or "")), style)

    risk_score = getattr(analysis, "risk_score", 0) or 0
    threat_prob = getattr(analysis, "threat_probability", 0.0) or 0.0
    explanation = getattr(analysis, "explanation", "") or ""
    raw_contributing = getattr(analysis, "contributing_indicators", "[]") or "[]"
    try:
        contributing = json.loads(raw_contributing)
    except (ValueError, TypeError):
        contributing = []

    story = [
        Paragraph("SCAMNEX Threat Intelligence Evidence Report", heading),
        Paragraph("Intelligent Digital Deception Detection &amp; Cross-Channel Correlation", sub),
        Spacer(1, 8),
        Paragraph(f"<b>Incident ID:</b> SCX-{analysis.id:06d}", body),
        Paragraph(f"<b>Analysis date:</b> {analysis.created_at:%Y-%m-%d %H:%M:%S} UTC", body),
        Paragraph(f"<b>Channel / type:</b> {escape(str(analysis.analysis_type))} | "
                  f"<b>Review status:</b> {escape(str(analysis.reviewer_status or 'pending'))}", body),
        Paragraph(f"<b>Submitted content:</b> {escape((analysis.submitted_content or '')[:1200])}", body),
        Spacer(1, 6),
        Paragraph("Risk Assessment &amp; Explainable AI Summary", section_hdr),
        Paragraph(
            f"<b>Classification:</b> {escape(str(analysis.result_category))} &nbsp;|&nbsp; "
            f"<b>Risk score:</b> {risk_score}/100 ({escape(str(analysis.risk_category))})",
            body,
        ),
        Paragraph(
            f"<b>Estimated threat probability:</b> {round(threat_prob * 100)}% &nbsp;|&nbsp; "
            f"<b>Evidence completeness / model confidence:</b> {round((analysis.model_confidence or 0.0) * 100)}%",
            body,
        ),
    ]
    if explanation:
        story.append(Paragraph(f"<b>Model explanation:</b> {escape(explanation)}", body))
    story.append(Paragraph(f"<b>Uncertainty note:</b> {escape(analysis.uncertainty or '')}", body))

    if contributing:
        story.append(Paragraph("Contributing Risk Indicators", section_hdr))
        ind_rows = [["Indicator", "Module", "Severity", "Impact", "Detail"]]
        for item in contributing[:15]:
            ind_rows.append([
                p(str(item.get("indicator", "")).replace("_", " "), cell_style),
                p(item.get("module", ""), cell_style),
                p(str(item.get("severity", "")).upper(), cell_style),
                p(f"+{item.get('score_delta', 0)}", cell_style),
                p(str(item.get("detail", ""))[:180], cell_style),
            ])
        ind_table = Table(ind_rows, colWidths=[85, 50, 48, 40, 275])
        ind_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), bold_font),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(ind_table)

    story.append(Paragraph("Extracted Indicators &amp; Evidence Summary", section_hdr))
    if indicators:
        for record in indicators[:20]:
            story.append(Paragraph(f"&bull; {escape(str(record))}", body))
    for line in textwrap.wrap(analysis.evidence_summary or "No structured evidence recorded.", 120):
        story.append(p(line))

    provenance_rows = [[
        "Evidence ID", "Type / source", "Collected", "Verification / origin", "Signal"
    ]]
    for record in (evidence_records or [])[:25]:
        collected = getattr(record, "collected_at", None) or getattr(record, "created_at", None)
        provenance_rows.append([
            p(str(record.evidence_id or "Unassigned")[:16], cell_style),
            p(f"{record.evidence_type} / {record.source}", cell_style),
            p(collected.strftime("%Y-%m-%d %H:%M UTC") if collected else "Unknown", cell_style),
            p(f"{record.verification_status} / {record.freshness_status} / {record.origin}", cell_style),
            p((record.evidence or "")[:180], cell_style),
        ])
    if len(provenance_rows) > 1:
        story.append(Paragraph("Evidence Provenance", section_hdr))
        provenance_table = Table(provenance_rows, colWidths=[68, 92, 76, 102, 160])
        provenance_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), bold_font),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(provenance_table)

    story.append(Paragraph("Threat Intelligence Evidence", section_hdr))
    feed_rows = [["Source", "Indicator", "Status", "Checked (UTC)", "Details"]]
    for f in (feed_matches or []):
        ts = getattr(f, "lookup_timestamp", None)
        feed_rows.append([
            p(f.source, cell_style),
            p((f.indicator or "")[:60], cell_style),
            p(f.match_status, cell_style),
            p(ts.strftime("%Y-%m-%d %H:%M") if ts else "Unknown", cell_style),
            p((f.verification_info or "")[:120], cell_style),
        ])
    if len(feed_rows) > 1:
        feed_table = Table(feed_rows, colWidths=[58, 130, 72, 72, 166])
        feed_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), bold_font),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(feed_table)
    else:
        story.append(Paragraph("No external threat-feed lookups were recorded for this submission.", body))

    story.append(Paragraph("Cross-Channel Campaign Relationships", section_hdr))
    if campaigns:
        for campaign in campaigns:
            story.append(Paragraph(
                f"&bull; <b>{escape(str(campaign['name']))}</b> "
                f"(confidence {campaign['confidence']:.2f}) &mdash; {escape(str(campaign['evidence'])[:400])}",
                body,
            ))
    else:
        story.append(Paragraph("No cross-channel campaign correlation was established for this incident.", body))

    if reviews:
        story.append(Paragraph("Analyst Verification Log", section_hdr))
        for rev in reviews[:5]:
            story.append(Paragraph(
                f"&bull; <b>{escape(str(rev.verified_label or rev.status))}</b> "
                f"(analyst #{rev.reviewer_id or 'N/A'}, {rev.created_at:%Y-%m-%d %H:%M UTC}): "
                f"{escape((rev.notes or '')[:250])}",
                body,
            ))

    story.append(Paragraph("Recommended Response Actions", section_hdr))
    for line in (analysis.recommendations or "").split(" | "):
        if line.strip():
            story.append(Paragraph(f"&bull; {escape(line.strip())}", body))

    story.append(Paragraph("Model &amp; Evidence Limitations", section_hdr))
    story.append(Paragraph(
        "SCAMNEX outputs combine lexical URL intelligence, a TF-IDF + Logistic Regression NLP baseline, "
        "brand-domain comparison, cross-channel indicator correlation, and external threat intelligence feeds "
        "(URLhaus / PhishTank when configured). Threat probability and evidence completeness are reported "
        "separately, and all high-impact verdicts should be confirmed by a qualified security analyst.",
        body,
    ))
    doc.build(story)
    return buffer.getvalue()
