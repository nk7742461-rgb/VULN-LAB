import unittest
from unittest.mock import patch

from modules import safe_scanner as scanner


class DeadlineTests(unittest.TestCase):

    def test_expired_deadline_is_rejected(self):
        with patch.object(scanner.time, "monotonic", return_value=100.0):
            with self.assertRaisesRegex(
                scanner.SafeScanError,
                "Overall scan time limit reached",
            ):
                scanner._remaining_time(99.0)

    def test_expired_dns_deadline_stops_before_resolver(self):
        with patch.object(
            scanner.time, "monotonic", return_value=100.0
        ), patch.object(scanner.dns.resolver, "Resolver") as resolver:
            with self.assertRaises(scanner.SafeScanError):
                scanner._resolve_public_addresses(
                    "example.com", 443, deadline=99.0
                )

            resolver.return_value.resolve.assert_not_called()

    def test_expired_request_deadline_stops_before_connection(self):
        addresses = [
            (
                scanner.socket.AF_INET,
                scanner.socket.SOCK_STREAM,
                scanner.socket.IPPROTO_TCP,
                ("8.8.8.8", 443),
            )
        ]

        target = scanner.validate_target_url("https://example.com")

        with patch.object(
            scanner, "_resolve_public_addresses", return_value=addresses
        ), patch.object(
            scanner.time, "monotonic", return_value=100.0
        ), patch.object(scanner, "_PinnedHTTPSConnection") as connection:
            with self.assertRaises(scanner.SafeScanError):
                scanner._request_once(target, deadline=99.0)

            connection.assert_not_called()

    def test_expired_redirect_deadline_stops_before_request(self):
        with patch.object(
            scanner.time, "monotonic", return_value=100.0
        ), patch.object(scanner, "_request_once") as request:
            with self.assertRaises(scanner.SafeScanError):
                scanner._fetch_safely(
                    "https://example.com", deadline=99.0
                )

            request.assert_not_called()

    def test_expired_connection_deadline_is_rejected(self):
        address_info = (
            scanner.socket.AF_INET,
            scanner.socket.SOCK_STREAM,
            scanner.socket.IPPROTO_TCP,
            ("8.8.8.8", 443),
        )

        with patch.object(
            scanner.time, "monotonic", return_value=100.0
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._PinnedHTTPConnection(
                    "example.com",
                    443,
                    address_info,
                    deadline=99.0,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
