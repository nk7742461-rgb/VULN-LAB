
import os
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


def generate_pdf_report(assessment):

    os.makedirs("reports", exist_ok=True)

    # Unique filename for individual scan reports
    scan_id = assessment.get("id")

    if scan_id is not None:
        file_name = f"Security_Report_Scan_{scan_id}.pdf"
    else:
        file_name = "Security_Report.pdf"

    file_path = os.path.join(
        "reports",
        file_name
    )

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
        leading=11
    )

    header_style = ParagraphStyle(
        "HeaderStyle",
        parent=cell_style,
        textColor=colors.white,
        fontName="Helvetica-Bold"
    )

    story = []

    # 1. Report Branding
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
        ("PADDING", (0, 0), (-1, -1), 14),
        ("BOX", (0, 0), (-1, -1), 0, NAVY)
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

    # 2. Assessment Summary
    story.append(Paragraph(
        "01. Assessment Summary",
        heading_style
    ))

    summary_data = [
        ["Report Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
    ]

    if assessment.get("id") is not None:
        summary_data.append([
            "Scan ID",
            str(assessment.get("id"))
        ])

    if assessment.get("scan_time"):
        summary_data.append([
            "Scan Date",
            str(assessment.get("scan_time"))
        ])

    summary_data.extend([
        ["HTTP Status Code", str(assessment.get("status_code", "N/A"))],
        ["Issues Found", str(assessment.get("issues", 0))],
        ["Risk Level", str(assessment.get("risk_level", "UNKNOWN"))]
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

    # 3. Security Assessment Results
    story.append(Paragraph(
        "02. Security Assessment Results",
        heading_style
    ))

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

    for item in assessment.get("results", []):

        name = escape(str(item.get("name", "Unknown")))
        status = str(item.get("status", "UNKNOWN")).upper()
        details = escape(str(
            item.get("details", "No additional details")
        ))

        results_data.append([
            Paragraph(name, cell_style),
            Paragraph(escape(status), cell_style),
            Paragraph(details, cell_style)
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

    for row_number, item in enumerate(
        assessment.get("results", []),
        start=1
    ):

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

    # 4. Disclaimer
    story.append(Paragraph(
        "03. Disclaimer",
        heading_style
    ))

    disclaimer = Table(
        [[Paragraph(
            "This report is generated by an educational cybersecurity "
            "lab for local security configuration assessment. "
            "Warnings represent scanner observations and do not "
            "necessarily confirm exploitable vulnerabilities. "
            "Further manual verification may be required.",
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

    # 5. Header and Footer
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
