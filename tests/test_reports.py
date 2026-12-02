import json
import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from report_generator import safe_text, generate_pdf_report
from excel_report import safe_cell_value, generate_excel_report


class ReportSecurityTests(unittest.TestCase):

    def test_pdf_safe_text_escapes_xml(self):
        self.assertEqual(
            safe_text("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        )

    def test_pdf_safe_text_handles_none(self):
        self.assertEqual(safe_text(None), "N/A")

    def test_pdf_safe_text_handles_ampersand(self):
        self.assertEqual(safe_text("A & B"), "A &amp; B")

    def test_excel_formula_protection(self):
        dangerous = [
            "=1+1",
            "+SUM(A1:A2)",
            "-1+2",
            "@SUM(A1)",
            "\t=1+1",
            "\r=1+1",
        ]

        for value in dangerous:
            with self.subTest(value=value):
                self.assertTrue(
                    safe_cell_value(value).startswith("'")
                )

    def test_excel_normal_values(self):
        self.assertEqual(safe_cell_value("Normal text"), "Normal text")
        self.assertEqual(safe_cell_value(None), "")
        self.assertEqual(safe_cell_value(123), 123)
        self.assertEqual(safe_cell_value(-5), -5)

    def test_excel_generated_file_contains_safe_values(self):
        history = [
            (
                1,
                "2026-12-02 20:00:00",
                200,
                2,
                "HIGH",
                json.dumps([
                    {
                        "name": "=FORMULA_TEST",
                        "status": "=1+1",
                        "details": "Normal detail"
                    }
                ])
            )
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.xlsx"

            result = generate_excel_report(
                history,
                output_path=str(output)
            )

            self.assertTrue(Path(result).is_file())

            workbook = load_workbook(result, data_only=False)
            sheet = workbook.active

            values = [
                cell.value
                for row in sheet.iter_rows()
                for cell in row
            ]

            self.assertIn("'=FORMULA_TEST", values)
            self.assertIn("'=1+1", values)

            workbook.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
