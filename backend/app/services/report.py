import textwrap
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_report(analysis, indicators=None, feed_matches=None, campaigns=None,
                 evidence_records=None):
    """Generate the SCAMNEX investigation PDF report."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title=f"SCAMNEX Investigation {analysis.id}",
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    heading = ParagraphStyle("Heading", parent=styles["Title"], fontSize=17,
                             textColor=colors.HexColor("#0f172a"))
    sub = ParagraphStyle("Sub", parent=styles["Normal"], fontSize=9,
                         textColor=colors.HexColor("#475569"))
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=13)

    story = [
        Paragraph("SCAMNEX Investigation Report", heading),
        Paragraph("Detect. Correlate. Investigate. Protect.", sub),
        Spacer(1, 8),
        Paragraph(f"<b>Investigation ID:</b> SCX-{analysis.id:06d}", body),
        Paragraph(f"<b>Date and time:</b> {analysis.created_at:%Y-%m-%d %H:%M:%S} UTC", body),
        Paragraph(f"<b>Analysis type:</b> {analysis.analysis_type}", body),
        Paragraph(f"<b>Submitted indicator:</b> {escape(analysis.submitted_content[:600])}", body),
        Spacer(1, 6),
        Paragraph(f"<b>Detection result:</b> {analysis.result_category}", body),
        Paragraph(f"<b>Risk assessment:</b> {analysis.risk_category} "
                  f"(model confidence {analysis.model_confidence:.2f})", body),
        Paragraph(f"<b>Uncertainty:</b> {analysis.uncertainty}", body),
        Spacer(1, 6),
        Paragraph("<b>Evidence</b>", body),
    ]
    for record in (indicators or []):
        story.append(Paragraph(f"&bull; {record}", body))
    for line in textwrap.wrap(analysis.evidence_summary or "No structured evidence recorded.", 120):
        story.append(Paragraph(line, body))

    provenance_rows = [[
        "Evidence ID", "Type / source", "Collected", "Verification / origin", "Signal"
    ]]
    for record in (evidence_records or []):
        collected = getattr(record, "collected_at", None) or getattr(record, "created_at", None)
        provenance_rows.append([
            escape(str(record.evidence_id or "Unassigned")),
            escape(f"{record.evidence_type} / {record.source}"),
            escape(collected.strftime("%Y-%m-%d %H:%M UTC") if collected else "Unknown"),
            escape(f"{record.verification_status} / {record.freshness_status} / {record.origin}"),
            escape((record.evidence or "")[:180]),
        ])
    if len(provenance_rows) > 1:
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>Evidence provenance</b>", body))
        provenance_table = Table(provenance_rows, colWidths=[48, 98, 76, 108, 163])
        provenance_table.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(provenance_table)

    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>Threat intelligence sources</b>", body))
    feed_rows = [["Source", "Indicator", "Status", "Details"]]
    for f in (feed_matches or []):
        feed_rows.append([f.source, (f.indicator or "")[:60], f.match_status,
                          (f.verification_info or "")[:80]])
    feed_table = Table(feed_rows, colWidths=[60, 180, 70, 220])
    feed_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    if len(feed_rows) > 1:
        story.append(feed_table)
    else:
        story.append(Paragraph("No external threat-feed lookups were recorded.", body))

    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>Related campaigns</b>", body))
    if campaigns:
        for campaign in campaigns:
            story.append(Paragraph(f"&bull; {campaign['name']} "
                                   f"(confidence {campaign['confidence']:.2f}) — {campaign['evidence'][:200]}",
                                   body))
    else:
        story.append(Paragraph("No campaign correlation was established for this incident.", body))

    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>Recommended actions</b>", body))
    for line in (analysis.recommendations or "").split(" | "):
        if line.strip():
            story.append(Paragraph(f"&bull; {line}", body))
    story.append(Spacer(1, 8))
    story.append(Paragraph("<b>Model limitations</b>", body))
    story.append(Paragraph(
        "SCAMNEX outputs are evidence-aware assessments from lexical heuristics, a "
        "TF-IDF + Logistic Regression baseline, brand-domain comparison and external "
        "threat feeds. Probabilities are not scientifically calibrated and results "
        "must be confirmed by a qualified analyst before any enforcement action.",
        body))
    doc.build(story)
    return buffer.getvalue()
