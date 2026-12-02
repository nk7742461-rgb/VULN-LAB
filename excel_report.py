
import os
import json
import tempfile
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import (
    Font,
    PatternFill,
    Border,
    Side,
    Alignment
)
from openpyxl.utils import get_column_letter


DARK_BLUE = "17365D"
LIGHT_BLUE = "D9EAF7"
WHITE = "FFFFFF"
LIGHT_GREY = "F2F5F9"


def safe_cell_value(value):
    """Prevent spreadsheet formula injection from untrusted text."""

    if value is None:
        return ""

    if isinstance(value, (int, float, bool)):
        return value

    value = str(value)

    if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value

    return value


def parse_results(raw_results):
    """Safely decode stored scan results."""

    if isinstance(raw_results, list):
        results = raw_results
    else:
        try:
            results = json.loads(raw_results or "[]")
        except (json.JSONDecodeError, TypeError):
            return []

    if not isinstance(results, list):
        return []

    return [
        item for item in results
        if isinstance(item, dict)
    ]


def generate_excel_report(history_data, output_path=None):

    history_data = list(history_data or [])

    reports_dir = os.path.abspath("reports")
    os.makedirs(reports_dir, exist_ok=True)

    generated_temp_file = output_path is None

    if generated_temp_file:
        file_descriptor, output_path = tempfile.mkstemp(
            prefix="Security_Scan_History_",
            suffix=".xlsx",
            dir=reports_dir
        )
        os.close(file_descriptor)

    else:
        output_path = os.path.abspath(output_path)

        parent_dir = os.path.dirname(output_path)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

    workbook = None

    try:
        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Security Scan Report"

        thin_border = Border(
            left=Side(style="thin", color="B4C6E7"),
            right=Side(style="thin", color="B4C6E7"),
            top=Side(style="thin", color="B4C6E7"),
            bottom=Side(style="thin", color="B4C6E7")
        )

        # Report title
        sheet.merge_cells("A1:O1")
        sheet["A1"] = "VULNERABILITY ASSESSMENT LAB"
        sheet["A1"].font = Font(
            bold=True,
            size=18,
            color=WHITE
        )
        sheet["A1"].fill = PatternFill(
            "solid",
            fgColor=DARK_BLUE
        )
        sheet["A1"].alignment = Alignment(
            horizontal="center",
            vertical="center"
        )
        sheet.row_dimensions[1].height = 35

        # Subtitle
        sheet.merge_cells("A2:O2")
        sheet["A2"] = "Professional Security Scan History Report"
        sheet["A2"].font = Font(
            bold=True,
            size=12,
            color=DARK_BLUE
        )
        sheet["A2"].alignment = Alignment(
            horizontal="center"
        )

        # Report information
        sheet["A4"] = "Report Generated:"
        sheet["B4"] = datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )

        sheet["A5"] = "Total Scans:"
        sheet["B5"] = len(history_data)

        # Risk summary
        risk_summary = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "UNKNOWN": 0
        }

        parsed_rows = []

        for row in history_data:

            try:
                row = tuple(row)
            except TypeError:
                continue

            if len(row) < 6:
                continue

            results = parse_results(row[5])
            parsed_rows.append((row, results))

            risk = str(row[4] or "UNKNOWN").upper()

            if risk in risk_summary:
                risk_summary[risk] += 1
            else:
                risk_summary["UNKNOWN"] += 1

        sheet["A7"] = "RISK SUMMARY"
        sheet["A7"].font = Font(
            bold=True,
            size=13,
            color=WHITE
        )
        sheet["A7"].fill = PatternFill(
            "solid",
            fgColor=DARK_BLUE
        )

        sheet["A8"] = "Risk Level"
        sheet["B8"] = "Total Scans"

        for cell in sheet[8][:2]:
            cell.font = Font(bold=True, color=WHITE)
            cell.fill = PatternFill(
                "solid",
                fgColor=DARK_BLUE
            )

        for risk, count in risk_summary.items():
            sheet.append([risk, count])

        # Discover security check columns
        headers = [
            "Scan ID",
            "Scan Time",
            "HTTP Status",
            "Issues",
            "Risk Level"
        ]

        security_checks = []

        for row, results in parsed_rows:

            for item in results:

                name = item.get("name")

                if name and str(name) not in security_checks:
                    security_checks.append(str(name))

        headers.extend(security_checks)

        # Detailed history heading
        last_column = max(len(headers), 1)

        sheet.merge_cells(
            start_row=12,
            start_column=1,
            end_row=12,
            end_column=last_column
        )

        sheet.cell(
            row=12,
            column=1,
            value="DETAILED SCAN HISTORY"
        )

        sheet.cell(row=12, column=1).font = Font(
            bold=True,
            size=13,
            color=WHITE
        )
        sheet.cell(row=12, column=1).fill = PatternFill(
            "solid",
            fgColor=DARK_BLUE
        )

        # Header row
        header_row = 13

        for column, header in enumerate(headers, start=1):

            cell = sheet.cell(
                row=header_row,
                column=column,
                value=safe_cell_value(header)
            )

            cell.font = Font(
                bold=True,
                color=WHITE
            )
            cell.fill = PatternFill(
                "solid",
                fgColor=DARK_BLUE
            )
            cell.alignment = Alignment(
                horizontal="center",
                vertical="center",
                wrap_text=True
            )
            cell.border = thin_border

        # Scan data
        for row, results in parsed_rows:

            result_map = {
                str(item.get("name")): str(
                    item.get("status", "")
                ).upper()
                for item in results
                if item.get("name")
            }

            values = [
                safe_cell_value(value)
                for value in row[:5]
            ]

            values.extend([
                safe_cell_value(result_map.get(check, ""))
                for check in security_checks
            ])

            sheet.append(values)

            current_row = sheet.max_row

            for cell in sheet[current_row]:
                cell.border = thin_border
                cell.alignment = Alignment(
                    horizontal="center",
                    vertical="center",
                    wrap_text=True
                )

            # Risk formatting
            risk_cell = sheet.cell(
                row=current_row,
                column=5
            )

            risk = str(risk_cell.value or "").upper()

            risk_colors = {
                "HIGH": "F4CCCC",
                "MEDIUM": "FFF2CC",
                "LOW": "D9EAD3"
            }

            if risk in risk_colors:
                risk_cell.fill = PatternFill(
                    "solid",
                    fgColor=risk_colors[risk]
                )

            # Security status formatting
            for column in range(6, len(headers) + 1):

                status_cell = sheet.cell(
                    row=current_row,
                    column=column
                )

                status_colors = {
                    "WARNING": "F4CCCC",
                    "INFO": "D9EAF7",
                    "PASS": "D9EAD3"
                }

                status = str(
                    status_cell.value or ""
                ).upper()

                if status in status_colors:
                    status_cell.fill = PatternFill(
                        "solid",
                        fgColor=status_colors[status]
                    )

        # Empty history message
        if not parsed_rows:
            sheet.cell(
                row=14,
                column=1,
                value="No scan history available."
            )

        # Column widths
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
                max(max_length + 4, 14),
                35
            )

        # Freeze headers
        sheet.freeze_panes = "A14"

        # Enable filtering only when records exist
        if parsed_rows:
            sheet.auto_filter.ref = (
                f"A13:{get_column_letter(len(headers))}{sheet.max_row}"
            )

        # Print settings
        sheet.sheet_view.showGridLines = False
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.fitToWidth = 1
        sheet.sheet_properties.pageSetUpPr.fitToPage = True

        workbook.save(output_path)

        return output_path

    except Exception:

        if generated_temp_file:
            try:
                if os.path.exists(output_path):
                    os.remove(output_path)
            except OSError:
                pass

        raise

    finally:
        if workbook is not None:
            workbook.close()


def generate_individual_excel_report(scan_data):

    history_data = [(
        scan_data.get("id"),
        scan_data.get("scan_time"),
        scan_data.get("status_code"),
        scan_data.get("issues"),
        scan_data.get("risk_level"),
        json.dumps(scan_data.get("results", []))
    )]

    return generate_excel_report(history_data)
