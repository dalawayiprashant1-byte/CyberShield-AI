from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.models import ScanRecord


def _risk_hex(category: str) -> colors.Color:
    return {
        "LOW_RISK": colors.HexColor("#10b981"),
        "CAUTION": colors.HexColor("#84cc16"),
        "MEDIUM_RISK": colors.HexColor("#f59e0b"),
        "HIGH_RISK": colors.HexColor("#ef4444"),
        "CRITICAL_RISK": colors.HexColor("#991b1b"),
    }.get(category, colors.HexColor("#3b82f6"))


def generate_scan_pdf_bytes(scan: ScanRecord) -> bytes:
    """Render a clean, structured, professional PDF threat assessment report."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"CyberShield AI Report - {scan.scan_ref}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CS_Title",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CS_Sub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "CS_H2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CS_Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    disclaimer_style = ParagraphStyle(
        "CS_Disclaimer",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )

    story = []
    story.append(Paragraph("CyberShield AI — Threat Assessment Report", title_style))
    story.append(
        Paragraph(
            f"STOP. SCAN. VERIFY. STAY SAFE. | Reference: <b>{escape(scan.scan_ref)}</b> | "
            f"Generated: {scan.created_at.strftime('%Y-%m-%d %H:%M UTC')}",
            subtitle_style,
        )
    )

    risk_color = _risk_hex(scan.risk_category)
    meta_rows = [
        ["Scan Reference", escape(scan.scan_ref), "Risk Score", f"{scan.risk_score} / 100"],
        ["Content Type", escape(scan.scan_type.upper()), "Risk Category", escape(scan.risk_category.replace("_", " "))],
        ["Scam Pattern", escape(scan.scam_category.replace("_", " ").title()), "Confidence", escape(scan.confidence_level)],
        ["Submitted Item", escape(scan.input_summary[:180]), "External Intel", "Used (Consented)" if scan.external_intel_used else "Local / Disabled"],
    ]
    table = Table(meta_rows, colWidths=[34 * mm, 64 * mm, 32 * mm, 44 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
                ("TEXTCOLOR", (3, 1), (3, 1), risk_color),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTNAME", (3, 0), (3, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 8))

    story.append(Paragraph("Executive Summary", h2_style))
    story.append(Paragraph(escape(scan.summary_en), body_style))
    if scan.uncertainty_notice:
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"<i>Confidence & Uncertainty Note:</i> {escape(scan.uncertainty_notice)}", disclaimer_style))

    story.append(Paragraph("Detected Threat Indicators", h2_style))
    indicators = scan.indicators_json or []
    if not indicators:
        story.append(Paragraph("No high-risk indicators were flagged by completed analyzers.", body_style))
    else:
        for idx, ind in enumerate(indicators, start=1):
            sev = str(ind.get("severity", "info")).upper()
            title = escape(str(ind.get("title", "")))
            desc = escape(str(ind.get("description", "")))
            engine = escape(str(ind.get("engine", "")))
            story.append(
                Paragraph(
                    f"<b>{idx}. [{sev}] {title}</b> — {desc} <i>(Engine: {engine})</i>",
                    body_style,
                )
            )
            story.append(Spacer(1, 3))

    story.append(Paragraph("Threat Intelligence & Engine Coverage", h2_style))
    engines = scan.engines_json or []
    eng_rows = [["Engine", "Status", "Source", "Summary"]]
    for eng in engines:
        eng_rows.append(
            [
                Paragraph(escape(str(eng.get("engine_name", ""))), disclaimer_style),
                Paragraph(escape(str(eng.get("status", "")).upper()), disclaimer_style),
                Paragraph(escape(str(eng.get("source", ""))[:60]), disclaimer_style),
                Paragraph(escape(str(eng.get("raw_summary", ""))[:130]), disclaimer_style),
            ]
        )
    eng_table = Table(eng_rows, colWidths=[38 * mm, 24 * mm, 42 * mm, 70 * mm])
    eng_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(eng_table)

    story.append(Paragraph("Recommended Protective Actions", h2_style))
    rec_en = (scan.recommendations_json or {}).get("en", {})
    for label, key in (
        ("What Happened", "what_happened"),
        ("Why It Is Suspicious", "why_suspicious"),
    ):
        val = rec_en.get(key)
        if val:
            story.append(Paragraph(f"<b>{label}:</b> {escape(str(val))}", body_style))
            story.append(Spacer(1, 3))

    for label, key in (
        ("What To Avoid", "what_to_avoid"),
        ("Immediate Actions", "immediate_actions"),
        ("Whom To Contact", "whom_to_contact"),
        ("Where To Report", "where_to_report"),
    ):
        items = rec_en.get(key) or []
        if items:
            story.append(Paragraph(f"<b>{label}:</b>", body_style))
            for item in items:
                story.append(Paragraph(f"• {escape(str(item))}", body_style))
            story.append(Spacer(1, 3))

    story.append(Spacer(1, 8))
    story.append(Paragraph("Important Legal & Technical Disclaimer", h2_style))
    story.append(
        Paragraph(
            "Automated threat detection provides a probabilistic risk assessment based on available rules, "
            "structural checks, and configured intelligence sources at the time of analysis. It is NOT a "
            "guarantee of safety, does NOT establish conclusive media authenticity, and is NOT a legal determination. "
            "Never share OTPs, ATM/UPI PINs, or passwords. In case of financial fraud in India, call 1930 or "
            "report at https://cybercrime.gov.in/ immediately.",
            disclaimer_style,
        )
    )

    doc.build(story)
    return buf.getvalue()
