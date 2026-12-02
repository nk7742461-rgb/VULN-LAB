import unittest
from email.message import Message
from unittest.mock import patch

from modules import safe_scanner as scanner


class ScanResultCompatibilityTests(unittest.TestCase):

    def test_success_result_has_database_fields(self):
        headers = Message()
        headers["Content-Security-Policy"] = "default-src 'self'"
        headers["X-Frame-Options"] = "DENY"

        fake_response = {
            "status_code": 200,
            "status_message": "OK",
            "headers": headers,
            "body_size": 100,
        }

        with patch.object(
            scanner,
            "_fetch_safely",
            return_value=(
                "https://example.com",
                scanner.validate_target_url("https://example.com"),
                fake_response,
                0,
            ),
        ):
            result = scanner.run_safe_assessment("https://example.com")

        self.assertTrue(result["success"])

        required_fields = {
            "scan_time",
            "status_code",
            "issues",
            "risk_level",
            "results",
        }
        self.assertTrue(required_fields.issubset(result.keys()))

    def test_result_items_have_report_fields(self):
        headers = Message()
        headers["Content-Security-Policy"] = "default-src 'self'"

        response = {
            "status_code": 200,
            "status_message": "OK",
            "headers": headers,
            "body_size": 100,
        }

        with patch.object(
            scanner,
            "_fetch_safely",
            return_value=(
                "https://example.com",
                scanner.validate_target_url("https://example.com"),
                response,
                0,
            ),
        ):
            result = scanner.run_safe_assessment("https://example.com")

        for item in result["results"]:
            self.assertIn("name", item)
            self.assertIn("status", item)
            self.assertIn("details", item)

    def test_failed_scan_does_not_claim_success(self):
        result = scanner.run_safe_assessment("http://127.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["status_code"], None)
        self.assertEqual(result["issues"], 0)
        self.assertEqual(result["risk_level"], "NOT SCANNED")
        self.assertEqual(result["results"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
