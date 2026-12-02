
import os
import tempfile
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


NAVY = colors.HexColor("#0f172a")
BLUE = colors.HexColor("#0284c7")
LIGHT_BLUE = colors.HexColor("#dbeafe")
LIGHT_GREY = colors.HexColor("#f1f5f9")
DARK_TEXT = colors.HexColor("#172554")


def safe_text(value, default="N/A"):
    """Escape untrusted text before adding it to PDF paragraphs."""
    if value is None:
        value = default

    return escape(str(value))


def generate_pdf_report(assessment):

    reports_dir = os.path.abspath("reports")
    os.makedirs(reports_dir, exist_ok=True)

    # Generate a unique file without overwriting older reports.
    file_descriptor, file_path = tempfile.mkstemp(
        prefix="Security_Report_",
        suffix=".pdf",
        dir=reports_dir
    )
    os.close(file_descriptor)

    try:
        doc = SimpleDocTemplate(
            file_path,
            pagesize=A4,
            rightMargin=15 * mm,
            leftMargin=15 * mm,
            topMargin=25 * mm,
            bottomMargin=20 * mm
        )

        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontSize=22,
            textColor=BLUE,
            alignment=TA_CENTER,
            spaceAfter=8
        )

        subtitle_style = ParagraphStyle(
            "Subtitle",
            parent=styles["Normal"],
            fontSize=10,
            alignment=TA_CENTER,
            textColor=colors.grey
        )

        heading_style = ParagraphStyle(
            "SectionHeading",
            parent=styles["Heading2"],
            fontSize=13,
            textColor=BLUE,
            spaceBefore=16,
            spaceAfter=10
        )

        normal_style = ParagraphStyle(
            "NormalText",
            parent=styles["BodyText"],
            fontSize=9,
            leading=13
        )

        cell_style = ParagraphStyle(
            "CellStyle",
            parent=normal_style,
            fontSize=8,
            leading=11,
            wordWrap="CJK"
        )

        header_style = ParagraphStyle(
            "HeaderStyle",
            parent=cell_style,
            textColor=colors.white,
            fontName="Helvetica-Bold"
        )

        story = []

        # Branding
        branding = Table(
            [[
                Paragraph(
                    '<font color="white"><b>VULN LAB</b></font>',
                    ParagraphStyle(
                        "Brand",
                        parent=normal_style,
                        fontSize=17,
                        alignment=TA_CENTER
                    )
                )
            ]],
            colWidths=[180 * mm]
        )

        branding.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), NAVY),
            ("PADDING", (0, 0), (-1, -1), 14)
        ]))

        story.append(branding)
        story.append(Spacer(1, 15))

        story.append(Paragraph(
            "VULNERABILITY ASSESSMENT REPORT",
            title_style
        ))

        story.append(Paragraph(
            "Python Vulnerability Assessment Lab",
            subtitle_style
        ))

        story.append(Spacer(1, 20))

        # Assessment Summary
        story.append(Paragraph(
            "01. Assessment Summary",
            heading_style
        ))

        summary_data = [
            ["Report Generated", datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )]
        ]

        if assessment.get("id") is not None:
            summary_data.append([
                "Scan ID",
                safe_text(assessment.get("id"))
            ])

        if assessment.get("scan_time"):
            summary_data.append([
                "Scan Date",
                safe_text(assessment.get("scan_time"))
            ])

        if assessment.get("website_name"):
            summary_data.append([
                "Website",
                safe_text(assessment.get("website_name"))
            ])

        if assessment.get("website_url"):
            summary_data.append([
                "Website URL",
                safe_text(assessment.get("website_url"))
            ])

        summary_data.extend([
            [
                "HTTP Status Code",
                safe_text(assessment.get("status_code"))
            ],
            [
                "Issues Found",
                safe_text(assessment.get("issues"), "0")
            ],
            [
                "Risk Level",
                safe_text(assessment.get("risk_level"), "UNKNOWN")
            ]
        ])

        summary_table = Table(
            summary_data,
            colWidths=[50 * mm, 115 * mm]
        )

        risk_level = str(
            assessment.get("risk_level", "UNKNOWN")
        ).upper()

        risk_colors = {
            "HIGH": colors.HexColor("#fee2e2"),
            "MEDIUM": colors.HexColor("#fef3c7"),
            "LOW": colors.HexColor("#dcfce7")
        }

        risk_color = risk_colors.get(
            risk_level,
            LIGHT_GREY
        )

        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_BLUE),
            ("BACKGROUND", (1, -1), (1, -1), risk_color),
            ("TEXTCOLOR", (0, 0), (-1, -1), DARK_TEXT),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("PADDING", (0, 0), (-1, -1), 9),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (1, -1), (1, -1), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ]))

        story.append(summary_table)

        # Security Results
        story.append(Paragraph(
            "02. Security Assessment Results",
            heading_style
        ))

        results = assessment.get("results", [])

        if not isinstance(results, list):
            results = []

        results_data = [[
            Paragraph("Security Check", header_style),
            Paragraph("Status", header_style),
            Paragraph("Details", header_style)
        ]]

        status_backgrounds = {
            "WARNING": colors.HexColor("#fee2e2"),
            "INFO": colors.HexColor("#dbeafe"),
            "PASS": colors.HexColor("#dcfce7")
        }

        for item in results:

            if not isinstance(item, dict):
                continue

            name = safe_text(item.get("name"), "Unknown")
            status = str(item.get("status", "UNKNOWN")).upper()
            details = safe_text(
                item.get("details"),
                "No additional details"
            )

            results_data.append([
                Paragraph(name, cell_style),
                Paragraph(safe_text(status), cell_style),
                Paragraph(details, cell_style)
            ])

        if len(results_data) == 1:
            results_data.append([
                Paragraph("No security checks available", cell_style),
                Paragraph("N/A", cell_style),
                Paragraph(
                    "No assessment results were recorded.",
                    cell_style
                )
            ])

        results_table = Table(
            results_data,
            colWidths=[48 * mm, 25 * mm, 92 * mm],
            repeatRows=1
        )

        table_commands = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                LIGHT_GREY
            ])
        ]

        for row_number, item in enumerate(results, start=1):

            if not isinstance(item, dict):
                continue

            status = str(
                item.get("status", "UNKNOWN")
            ).upper()

            if status in status_backgrounds:
                table_commands.append((
                    "BACKGROUND",
                    (1, row_number),
                    (1, row_number),
                    status_backgrounds[status]
                ))

        results_table.setStyle(TableStyle(table_commands))
        story.append(results_table)

        # Disclaimer
        story.append(Paragraph(
            "03. Disclaimer",
            heading_style
        ))

        disclaimer = Table(
            [[Paragraph(
                "This report is generated by an educational "
                "cybersecurity lab for authorized security "
                "configuration assessment. Warnings represent "
                "scanner observations and do not necessarily "
                "confirm exploitable vulnerabilities. Further "
                "manual verification may be required.",
                normal_style
            )]],
            colWidths=[165 * mm]
        )

        disclaimer.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREY),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("PADDING", (0, 0), (-1, -1), 12)
        ]))

        story.append(disclaimer)

        # Header and Footer
        def add_header_footer(canvas, doc):

            canvas.saveState()

            canvas.setStrokeColor(BLUE)
            canvas.setLineWidth(1)

            canvas.line(
                15 * mm,
                A4[1] - 17 * mm,
                A4[0] - 15 * mm,
                A4[1] - 17 * mm
            )

            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.grey)

            canvas.drawString(
                15 * mm,
                12 * mm,
                "VULN LAB | Security Assessment"
            )

            canvas.drawRightString(
                A4[0] - 15 * mm,
                12 * mm,
                f"Page {doc.page}"
            )

            canvas.restoreState()

        doc.build(
            story,
            onFirstPage=add_header_footer,
            onLaterPages=add_header_footer
        )

        return file_path

    except Exception:
        # Remove only the newly created incomplete report.
        if os.path.exists(file_path):
            os.remove(file_path)
        raise
