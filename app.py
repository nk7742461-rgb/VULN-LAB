
import csv
import io
import json
import logging

from datetime import datetime

from flask import Flask, make_response, render_template, send_file
from scanner import run_security_assessment
from report_generator import generate_pdf_report
from excel_report import (
    generate_excel_report,
    generate_individual_excel_report
)
from database import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_statistics,
    export_scan_history,
    get_scan_by_id
)


app = Flask(__name__)

logging.basicConfig(level=logging.ERROR)

# Initialize SQLite Database
init_db()

# Total scan counter
total_scans = 0
latest_assessment = None


def error_response(message, status_code):
    return f"""
    <html>
    <head>
        <title>VULN LAB - Error</title>
        <style>
            body {{
                background: #0b1120;
                color: #e2e8f0;
                font-family: Arial, sans-serif;
                text-align: center;
                padding: 100px 20px;
            }}
            h1 {{ color: #f87171; }}
            a {{
                color: #38bdf8;
                text-decoration: none;
            }}
        </style>
    </head>
    <body>
        <h1>{status_code} - Error</h1>
        <p>{message}</p>
        <a href="/dashboard">Back to Dashboard</a>
    </body>
    </html>
    """, status_code


# Home Route
@app.route("/")
def home():

    response = make_response("""
    <h1>Vulnerability Assessment Lab</h1>
    <p>My First Cybersecurity Project</p>
    <a href="/dashboard">Open Dashboard</a>
    """)

    response.set_cookie("lab_session", "demo-session")

    return response


# About Route
@app.route("/about")
def about():
    return "<h2>About My Security Lab</h2>"


# Dashboard Route
@app.route("/dashboard")
def dashboard():

    try:

        statistics = get_scan_statistics()

        return render_template(
            "dashboard.html",
            total_scans=statistics["total_scans"],
            total_issues=statistics["total_issues"],
            risk_counts=statistics["risk_counts"],
            assessment=None
        )

    except Exception:
        logging.exception("Dashboard error")

        return error_response(
            "Unable to load dashboard. Please try again.",
            500
        )


# Security Scan Route
@app.route("/scan", methods=["POST"])
def scan():

    global total_scans, latest_assessment

    try:

        assessment = run_security_assessment()

        latest_assessment = assessment

        if assessment.get("success"):

            save_scan(assessment)
            total_scans += 1

        statistics = get_scan_statistics()

        print("DASHBOARD RISK:", assessment.get("risk_level"))

        return render_template(
            "dashboard.html",
            assessment=assessment,
            total_scans=statistics["total_scans"],
            total_issues=statistics["total_issues"],
            risk_counts=statistics["risk_counts"]
        )

    except Exception:

        logging.exception("Security scan error")

        return error_response(
            "Security assessment could not be completed. Please check the Flask console and try again.",
            500
        )


# Download Latest PDF Report
@app.route("/download-report")
def download_report():

    try:

        if latest_assessment is None:
            return error_response(
                "Please run a security scan first.",
                400
            )

        if not latest_assessment.get("success"):
            return error_response(
                "No successful assessment available.",
                400
            )

        file_path = generate_pdf_report(latest_assessment)

        return send_file(
            file_path,
            as_attachment=True
        )

    except Exception:

        logging.exception("PDF report error")

        return error_response(
            "Unable to generate PDF report.",
            500
        )


# Scan History Route
@app.route("/history")
def history():

    try:

        history_data = get_scan_history()

        return render_template(
            "history.html",
            history=history_data
        )

    except Exception:

        logging.exception("Scan history error")

        return error_response(
            "Unable to load scan history.",
            500
        )


# Individual Scan Details
@app.route("/scan-details/<int:scan_id>")
def scan_details(scan_id):

    try:

        scan = get_scan_by_id(scan_id)

        if scan is None:
            return error_response(
                "Scan record not found.",
                404
            )

        return render_template(
            "scan_details.html",
            scan=scan
        )

    except Exception:

        logging.exception("Scan details error")

        return error_response(
            "Unable to load scan details.",
            500
        )


# Download Individual Scan PDF
@app.route("/download-scan-report/<int:scan_id>")
def download_scan_report(scan_id):

    try:

        scan = get_scan_by_id(scan_id)

        if scan is None:
            return error_response(
                "Scan record not found.",
                404
            )

        file_path = generate_pdf_report(scan)

        return send_file(
            file_path,
            as_attachment=True,
            download_name=f"Security_Report_Scan_{scan_id}.pdf"
        )

    except Exception:

        logging.exception("Individual PDF report error")

        return error_response(
            "Unable to generate individual PDF report.",
            500
        )


# Export Scan History to CSV
@app.route("/export-csv")
def export_csv():

    try:

        history_data = export_scan_history()

        output = io.StringIO()
        writer = csv.writer(output)

        # Collect unique security check names
        security_checks = []

        for row in history_data:

            try:
                results = json.loads(row[5]) if row[5] else []

                if not isinstance(results, list):
                    results = []

            except (json.JSONDecodeError, TypeError):
                results = []

            for item in results:

                if not isinstance(item, dict):
                    continue

                check_name = item.get("name")

                if check_name and check_name not in security_checks:
                    security_checks.append(check_name)

        # CSV Report Title
        writer.writerow(["VULNERABILITY ASSESSMENT LAB"])
        writer.writerow(["Scan History Report"])

        writer.writerow([
            "Report Generated:",
            datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        ])

        writer.writerow([
            "Total Scans:",
            len(history_data)
        ])

        writer.writerow([])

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

        writer.writerow(["Risk Summary"])
        writer.writerow(["Risk Level", "Total Scans"])

        writer.writerow(["LOW", risk_summary["LOW"]])
        writer.writerow(["MEDIUM", risk_summary["MEDIUM"]])
        writer.writerow(["HIGH", risk_summary["HIGH"]])

        writer.writerow([])

        # CSV Header
        writer.writerow([
            "Scan ID",
            "Scan Time",
            "HTTP Status",
            "Issues",
            "Risk Level"
        ] + security_checks)

        # CSV Data
        for row in history_data:

            try:

                results = json.loads(row[5]) if row[5] else []

                if not isinstance(results, list):
                    results = []

            except (json.JSONDecodeError, TypeError):
                results = []

            result_map = {
                item.get("name"): item.get("status", "")
                for item in results
                if isinstance(item, dict) and item.get("name")
            }

            writer.writerow(
                list(row[:5]) + [
                    result_map.get(check, "")
                    for check in security_checks
                ]
            )

        csv_data = io.BytesIO(
            output.getvalue().encode("utf-8-sig")
        )

        return send_file(
            csv_data,
            mimetype="text/csv",
            as_attachment=True,
            download_name="scan_history.csv"
        )

    except Exception:

        logging.exception("CSV export error")

        return error_response(
            "Unable to export CSV report.",
            500
        )


# Export Scan History to Excel
@app.route("/export-excel")
def export_excel():

    try:

        history_data = export_scan_history()

        file_path = generate_excel_report(history_data)

        return send_file(
            file_path,
            as_attachment=True,
            download_name="Security_Scan_History.xlsx"
        )

    except Exception:

        logging.exception("Excel export error")

        return error_response(
            "Unable to generate Excel report.",
            500
        )


# Download Individual Scan Excel
@app.route("/download-scan-excel/<int:scan_id>")
def download_scan_excel(scan_id):

    try:

        scan = get_scan_by_id(scan_id)

        if scan is None:
            return error_response(
                "Scan record not found.",
                404
            )

        file_path = generate_individual_excel_report(scan)

        return send_file(
            file_path,
            as_attachment=True,
            download_name=f"Security_Report_Scan_{scan_id}.xlsx"
        )

    except Exception:

        logging.exception("Individual Excel report error")

        return error_response(
            "Unable to generate individual Excel report.",
            500
        )


# 404 Error Handler
@app.errorhandler(404)
def page_not_found(error):

    return error_response(
        "The requested page could not be found.",
        404
    )


# 500 Error Handler
@app.errorhandler(500)
def internal_server_error(error):

    return error_response(
        "Something went wrong on the server.",
        500
    )


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
