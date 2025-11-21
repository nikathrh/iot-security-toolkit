# ==================================================
# app/reports.py - Desktop Version
# ==================================================
import io
import csv
import json
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.units import cm
from datetime import datetime
from typing import List
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph,
    Spacer,
)

from .models import Scan

# ==================================================
# CSV REPORT GENERATION
# ==================================================
def generate_pdf_report(scans: List[Scan], output_path: str) -> None:
    """
    Generates a professional multi-page PDF report summarizing scan history.
    """

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=40,
        rightMargin=40,
        topMargin=50,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()
    story = []

    # ---------------- TITLE ----------------
    title_style = styles["Title"]
    story.append(Paragraph("IoT Device Security Evaluation Toolkit", title_style))
    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 20))

    # ===== TABLE TEXT WRAPPING STYLES =====
    wrap_style = styles["Normal"]
    wrap_style.fontSize = 10
    wrap_style.leading = 12
    wrap_style.alignment = TA_LEFT

    # ---------------- LOOP THROUGH SCANS ----------------
    for idx, s in enumerate(scans, start=1):

        story.append(
            Paragraph(
                f"<b>Scan {idx}:</b> {s.note or 'No description'}",
                styles["Heading2"],
            )
        )

        story.append(
            Paragraph(
                f"<b>Status:</b> {s.status or '-'} | "
                f"<b>Date:</b> {s.date.strftime('%Y-%m-%d %H:%M:%S') if s.date else '-'}",
                styles["Normal"],
            )
        )

        findings = s.findings or {}
        open_ports = findings.get("open_ports", [])

        if not open_ports:
            story.append(Paragraph("<i>No open ports found.</i>", styles["Normal"]))
            story.append(Spacer(1, 20))
            continue

        # ---------------- BUILD TABLE ----------------
        table_data = [
            ["Port", "Service", "Device IP", "Description", "Recommendation"]
        ]

        device_ip = findings.get("ip", s.note or "-")

        for p in open_ports:
            description = p.get("description") or p.get("banner") or "N/A"
            recommendation = p.get("recommendation", "No recommendation")

            table_data.append([
                str(p.get("port")),
                p.get("service", ""),
                device_ip,
                Paragraph(description, wrap_style),
                Paragraph(recommendation, wrap_style),
            ])

        # FIXED COLUMN WIDTHS — FIT A4 PAGE
        col_widths = [
            2 * cm,     # Port
            3 * cm,     # Service
            3 * cm,     # Device IP
            6.5 * cm,   # Description
            6.5 * cm,   # Recommendation
        ]

        table = Table(table_data, colWidths=col_widths, repeatRows=1)

        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.black),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ALIGN", (0, 0), (-1, 0), "CENTER"),
                    ("FONTSIZE", (0, 1), (-1, -1), 10),
                ]
            )
        )

        story.append(table)
        story.append(Spacer(1, 20))

    # ---------------- SUMMARY ----------------
    total_scans = len(scans)
    total_ports = sum(len(s.findings.get("open_ports", [])) if s.findings else 0 for s in scans)

    story.append(Paragraph("<b>Summary:</b>", styles["Heading3"]))
    story.append(Paragraph(f"Total scans performed: {total_scans}", styles["Normal"]))
    story.append(Paragraph(f"Total open ports detected: {total_ports}", styles["Normal"]))

    # ---------------- BUILD PDF ----------------
    doc.build(story)

    with open(output_path, "wb") as f:
        f.write(buffer.getvalue())

    buffer.close()
