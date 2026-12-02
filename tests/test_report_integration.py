import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from report_generator import generate_pdf_report


class ReportIntegrationTests(unittest.TestCase):

    def test_pdf_report_generates_valid_file(self):
        assessment = {
            "id": 101,
            "scan_time": "2026-12-02 20:00:00",
            "website_name": "<Test & Website>",
            "website_url": "https://example.com",
            "status_code": 200,
            "issues": 1,
            "risk_level": "HIGH",
            "results": [
                {
                    "name": "<script>Test</script>",
                    "status": "WARNING",
                    "details": "A & B"
                }
            ]
        }

        original_directory = os.getcwd()

        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                os.chdir(temp_dir)

                report_path = generate_pdf_report(assessment)

                self.assertTrue(os.path.isfile(report_path))

                with open(report_path, "rb") as report:
                    self.assertTrue(
                        report.read(5).startswith(b"%PDF-")
                    )
            finally:
                os.chdir(original_directory)

    def test_authenticated_csv_export_is_sanitized(self):
        project_root = Path(__file__).resolve().parents[1]

        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["DATABASE_PATH"] = str(
                Path(temp_dir) / "csv_test.db"
            )
            env["APP_ENV"] = "development"
            env["SECRET_KEY"] = "isolated-csv-test-secret"

            script = r"""
import csv
import io
import json

import app as app_module
import database

app = app_module.app
app.config["TESTING"] = True

database.create_user(
    "csvtester",
    "csvtester@example.com",
    "StrongPassword123!"
)

user = database.get_user_by_email("csvtester@example.com")
assert user is not None

app_module.export_scan_history = lambda user_id: [
    (
        1,
        "=FORMULA_TIME",
        200,
        1,
        "HIGH",
        json.dumps([
            {
                "name": "=FORMULA_HEADER",
                "status": "=1+1",
                "details": "Test detail"
            }
        ])
    )
]

client = app.test_client()

with client.session_transaction() as session:
    session["user_id"] = user["id"]

response = client.get("/export-csv")

assert response.status_code == 200, response.status_code
assert response.mimetype == "text/csv"
assert "attachment" in response.headers.get(
    "Content-Disposition", ""
)

content = response.data.decode("utf-8-sig")
rows = list(csv.reader(io.StringIO(content)))

header = next(
    row for row in rows
    if row and row[0] == "Scan ID"
)

data = next(
    row for row in rows
    if row and row[0] == "1"
)

assert "'=FORMULA_HEADER" in header, header
assert "'=FORMULA_TIME" in data, data
assert "'=1+1" in data, data

print("CSV AUTHENTICATION CHECK: PASS")
print("CSV FORMULA HEADER CHECK: PASS")
print("CSV FORMULA DATA CHECK: PASS")
print("CSV DOWNLOAD RESPONSE CHECK: PASS")
"""

            result = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=60
            )

            self.assertEqual(
                result.returncode,
                0,
                (
                    f"STDOUT:\n{result.stdout}\n"
                    f"STDERR:\n{result.stderr}"
                )
            )

            self.assertIn(
                "CSV FORMULA DATA CHECK: PASS",
                result.stdout
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
