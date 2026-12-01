
import os
import json
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Border, Side, Alignment
from openpyxl.utils import get_column_letter


def generate_excel_report(history_data, output_path=None):

    os.makedirs("reports", exist_ok=True)

    if output_path is None:
        output_path = os.path.join(
            "reports",
            "Security_Scan_History.xlsx"
        )

    file_path = output_path

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Security Scan Report"

    # Colors
    dark_blue = "17365D"
    light_blue = "D9EAF7"
    white = "FFFFFF"
    green = "70AD47"
    red = "C00000"
    yellow = "FFC000"

    # Styles
    thin_border = Border(
        left=Side(style="thin", color="B4C6E7"),
        right=Side(style="thin", color="B4C6E7"),
        top=Side(style="thin", color="B4C6E7"),
        bottom=Side(style="thin", color="B4C6E7")
    )

    # Report Title
    sheet.merge_cells("A1:O1")
    sheet["A1"] = "VULNERABILITY ASSESSMENT LAB"
    sheet["A1"].font = Font(
        bold=True, size=18, color=white
    )
    sheet["A1"].fill = PatternFill(
        "solid", fgColor=dark_blue
    )
    sheet["A1"].alignment = Alignment(
        horizontal="center"
    )
    sheet.row_dimensions[1].height = 35

    # Subtitle
    sheet.merge_cells("A2:O2")
    sheet["A2"] = "Professional Security Scan History Report"
    sheet["A2"].font = Font(
        bold=True, size=12, color=dark_blue
    )
    sheet["A2"].alignment = Alignment(
        horizontal="center"
    )

    # Report Information
    sheet["A4"] = "Report Generated:"
    sheet["B4"] = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    sheet["A5"] = "Total Scans:"
    sheet["B5"] = len(history_data)

    # Risk Summary
    risk_summary = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0
    }

    for row in history_data:
        risk_level = row[4]

        if risk_level in risk_summary:
            risk_summary[risk_level] += 1

    sheet["A7"] = "RISK SUMMARY"
    sheet["A7"].font = Font(
        bold=True, size=13, color=white
    )
    sheet["A7"].fill = PatternFill(
        "solid", fgColor=dark_blue
    )

    sheet.append(["Risk Level", "Total Scans"])

    for cell in sheet[8][:2]:
        cell.font = Font(bold=True, color=white)
        cell.fill = PatternFill(
            "solid", fgColor=dark_blue
        )

    for risk, count in risk_summary.items():
        sheet.append([risk, count])

    # Scan History Header
    headers = [
        "Scan ID",
        "Scan Time",
        "HTTP Status",
        "Issues",
        "Risk Level"
    ]

    security_checks = []


    for row in history_data:
        try:
            results = json.loads(row[5]) if row[5] else []
        except (json.JSONDecodeError, TypeError):
            results = []

        for item in results:
            name = item.get("name")

            if name and name not in security_checks:
                security_checks.append(name)

    headers.extend(security_checks)

    header_row = 13

    sheet.merge_cells(
        start_row=12,
        start_column=1,
        end_row=12,
        end_column=len(headers)
    )

    sheet.cell(
        row=12,
        column=1,
        value="DETAILED SCAN HISTORY"
    )

    sheet.cell(row=12, column=1).font = Font(
        bold=True, size=13, color=white
    )
    sheet.cell(row=12, column=1).fill = PatternFill(
        "solid", fgColor=dark_blue
    )

    for col, header in enumerate(headers, start=1):
        cell = sheet.cell(
            row=header_row,
            column=col,
            value=header
        )
        cell.font = Font(bold=True, color=white)
        cell.fill = PatternFill(
            "solid", fgColor=dark_blue
        )
        cell.alignment = Alignment(
            horizontal="center",
            wrap_text=True
        )
        cell.border = thin_border

    # Scan Data
    for row in history_data:

        try:
            results = json.loads(row[5]) if row[5] else []
        except (json.JSONDecodeError, TypeError):
            results = []

        result_map = {
            item.get("name"): item.get("status", "")
            for item in results
        }

        values = list(row[:5]) + [
            result_map.get(check, "")
            for check in security_checks
        ]

        sheet.append(values)

        current_row = sheet.max_row

        for cell in sheet[current_row]:
            cell.border = thin_border
            cell.alignment = Alignment(
                horizontal="center"
            )

        # Risk Level Formatting
        risk_cell = sheet.cell(
            row=current_row,
            column=5
        )

        if risk_cell.value == "HIGH":
            risk_cell.fill = PatternFill(
                "solid", fgColor="F4CCCC"
            )
        elif risk_cell.value == "MEDIUM":
            risk_cell.fill = PatternFill(
                "solid", fgColor="FFF2CC"
            )
        elif risk_cell.value == "LOW":
            risk_cell.fill = PatternFill(
                "solid", fgColor="D9EAD3"
            )

        # Security Status Formatting
        for col in range(6, len(headers) + 1):
            status_cell = sheet.cell(
                row=current_row,
                column=col
            )

            if status_cell.value == "WARNING":
                status_cell.fill = PatternFill(
                    "solid", fgColor="F4CCCC"
                )
            elif status_cell.value == "INFO":
                status_cell.fill = PatternFill(
                    "solid", fgColor="D9EAF7"
                )
            elif status_cell.value == "PASS":
                status_cell.fill = PatternFill(
                    "solid", fgColor="D9EAD3"
                )
    # Automatic Column Width
    for column in sheet.columns:
        max_length = 0
        column_letter = get_column_letter(
            column[0].column
        )

        for cell in column:
            if cell.value is not None:
                max_length = max(
                    max_length,
                    len(str(cell.value))
                )

        sheet.column_dimensions[column_letter].width = min(
            max_length + 4, 35
        )

    # Freeze Header
    sheet.freeze_panes = "A14"

    # Enable Filter
    sheet.auto_filter.ref = (
        f"A13:{get_column_letter(len(headers))}{sheet.max_row}"
    )

    # Save Excel File
    workbook.save(file_path)

    return file_path

def generate_individual_excel_report(scan_data):

    history_data = [(
        scan_data.get("id"),
        scan_data.get("scan_time"),
        scan_data.get("status_code"),
        scan_data.get("issues"),
        scan_data.get("risk_level"),
        json.dumps(scan_data.get("results", []))
    )]

    file_path = os.path.join(
        "reports",
        f"Security_Report_Scan_{scan_data.get('id')}.xlsx"
    )

    return generate_excel_report(history_data, file_path)