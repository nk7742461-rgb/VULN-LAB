import socket
import ssl
import unittest
from unittest.mock import Mock, patch

from modules import safe_scanner as scanner


class DNSAndTLSTests(unittest.TestCase):

    def test_dns_timeout_is_rejected(self):
        fake_resolver = Mock()
        fake_resolver.resolve.side_effect = (
            scanner.dns.resolver.LifetimeTimeout()
        )

        with patch.object(
            scanner.dns.resolver,
            "Resolver",
            return_value=fake_resolver,
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._resolve_public_addresses("example.com", 443)

    def test_dns_no_nameservers_is_rejected(self):
        fake_resolver = Mock()
        fake_resolver.resolve.side_effect = (
            scanner.dns.resolver.NoNameservers()
        )

        with patch.object(
            scanner.dns.resolver,
            "Resolver",
            return_value=fake_resolver,
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._resolve_public_addresses("example.com", 443)

    def test_tls_failure_closes_raw_socket(self):
        address_info = (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            ("8.8.8.8", 443),
        )

        fake_socket = Mock()
        fake_context = Mock()
        fake_context.wrap_socket.side_effect = ssl.SSLError(
            "Mock certificate verification failure"
        )

        with patch.object(
            scanner.socket,
            "socket",
            return_value=fake_socket,
        ), patch.object(
            scanner.ssl,
            "create_default_context",
            return_value=fake_context,
        ):
            connection = scanner._PinnedHTTPSConnection(
                "example.com",
                443,
                address_info,
            )

            with self.assertRaises(ssl.SSLError):
                connection.connect()

        fake_socket.close.assert_called_once()
        self.assertIsNone(connection.sock)

    def test_socket_timeout_is_configured(self):
        address_info = (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            ("8.8.8.8", 443),
        )

        fake_socket = Mock()

        with patch.object(
            scanner.socket,
            "socket",
            return_value=fake_socket,
        ):
            connection = scanner._PinnedHTTPConnection(
                "example.com",
                443,
                address_info,
            )
            connection.connect()

        fake_socket.settimeout.assert_called_once_with(scanner.TIMEOUT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
