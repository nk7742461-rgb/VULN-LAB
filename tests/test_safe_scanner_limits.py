import unittest
from email.message import Message
from unittest.mock import Mock, patch

from modules import safe_scanner as scanner


class ResponseLimitTests(unittest.TestCase):

    def test_redirect_limit_enforced(self):
        headers = Message()
        headers["Location"] = "/next"

        redirect_response = {
            "status_code": 302,
            "status_message": "Found",
            "headers": headers,
            "body_size": 0,
        }

        with patch.object(
            scanner,
            "_request_once",
            return_value=redirect_response,
        ) as mocked_request:
            with self.assertRaises(scanner.SafeScanError):
                scanner._fetch_safely("https://example.com")

        self.assertEqual(mocked_request.call_count, scanner.MAX_REDIRECTS + 1)

    def test_https_downgrade_redirect_blocked(self):
        headers = Message()
        headers["Location"] = "http://example.com/next"

        redirect_response = {
            "status_code": 302,
            "status_message": "Found",
            "headers": headers,
            "body_size": 0,
        }

        with patch.object(
            scanner,
            "_request_once",
            return_value=redirect_response,
        ) as mocked_request:
            with self.assertRaises(scanner.SafeScanError):
                scanner._fetch_safely("https://example.com")

        mocked_request.assert_called_once()

    def test_oversized_content_length_rejected(self):
        headers = Message()
        headers["Content-Length"] = str(scanner.MAX_RESPONSE_BYTES + 1)

        fake_response = Mock()
        fake_response.status = 200
        fake_response.reason = "OK"
        fake_response.headers = headers
        fake_response.getheader.return_value = headers.get("Content-Length")

        fake_connection = Mock()
        fake_connection.getresponse.return_value = fake_response

        with patch.object(
            scanner,
            "_resolve_public_addresses",
            return_value=[
                (
                    scanner.socket.AF_INET,
                    scanner.socket.SOCK_STREAM,
                    scanner.socket.IPPROTO_TCP,
                    ("8.8.8.8", 443),
                )
            ],
        ), patch.object(
            scanner,
            "_PinnedHTTPSConnection",
            return_value=fake_connection,
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._request_once(
                    scanner.validate_target_url("https://example.com")
                )

        fake_response.read1.assert_not_called()
        fake_connection.close.assert_called_once()

    def test_oversized_stream_without_length_rejected(self):
        headers = Message()

        fake_response = Mock()
        fake_response.status = 200
        fake_response.reason = "OK"
        fake_response.headers = headers
        fake_response.getheader.return_value = headers.get("Content-Length")
        fake_response.read1.return_value = (
            b"x" * (scanner.MAX_RESPONSE_BYTES + 1)
        )

        fake_connection = Mock()
        fake_connection.getresponse.return_value = fake_response

        with patch.object(
            scanner,
            "_resolve_public_addresses",
            return_value=[
                (
                    scanner.socket.AF_INET,
                    scanner.socket.SOCK_STREAM,
                    scanner.socket.IPPROTO_TCP,
                    ("8.8.8.8", 443),
                )
            ],
        ), patch.object(
            scanner,
            "_PinnedHTTPSConnection",
            return_value=fake_connection,
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._request_once(
                    scanner.validate_target_url("https://example.com")
                )

        fake_response.read1.assert_called()
        fake_connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
