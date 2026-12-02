import unittest
from email.message import Message
from types import SimpleNamespace
from unittest.mock import Mock, patch

from modules import safe_scanner as scanner


class SafeScannerTests(unittest.TestCase):

    def test_valid_https_url(self):
        result = scanner.validate_target_url("https://example.com")
        self.assertEqual(result["scheme"], "https")
        self.assertEqual(result["hostname"], "example.com")
        self.assertEqual(result["port"], 443)

    def test_valid_http_url(self):
        result = scanner.validate_target_url("http://example.com")
        self.assertEqual(result["port"], 80)

    def test_private_and_local_urls_rejected(self):
        blocked = [
            "http://127.0.0.1",
            "http://192.168.1.1",
            "http://10.0.0.1",
            "http://localhost",
            "http://server.local",
        ]

        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(scanner.SafeScanError):
                    scanner.validate_target_url(url)

    def test_unsupported_scheme_and_port_rejected(self):
        blocked = [
            "ftp://example.com",
            "http://example.com:8080",
            "https://example.com:8443",
        ]

        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(scanner.SafeScanError):
                    scanner.validate_target_url(url)

    def test_credentials_rejected(self):
        with self.assertRaises(scanner.SafeScanError):
            scanner.validate_target_url(
                "https://user:password@example.com"
            )

    def test_mixed_public_and_private_dns_rejected(self):
        fake_resolver = Mock()
        fake_resolver.resolve.side_effect = [
            [SimpleNamespace(address="8.8.8.8")],
            [SimpleNamespace(address="::1")],
        ]

        with patch.object(
            scanner.dns.resolver,
            "Resolver",
            return_value=fake_resolver,
        ):
            with self.assertRaises(scanner.SafeScanError):
                scanner._resolve_public_addresses("example.com", 443)

    def test_public_dns_addresses_accepted(self):
        fake_resolver = Mock()
        fake_resolver.resolve.side_effect = [
            [SimpleNamespace(address="8.8.8.8")],
            [SimpleNamespace(address="2001:4860:4860::8888")],
        ]

        with patch.object(
            scanner.dns.resolver,
            "Resolver",
            return_value=fake_resolver,
        ):
            addresses = scanner._resolve_public_addresses(
                "example.com",
                443,
            )

        self.assertEqual(len(addresses), 2)

    def test_connection_uses_pinned_address(self):
        address_info = (
            scanner.socket.AF_INET,
            scanner.socket.SOCK_STREAM,
            scanner.socket.IPPROTO_TCP,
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

        fake_socket.connect.assert_called_once_with(("8.8.8.8", 443))
        self.assertIs(connection.sock, fake_socket)

    def test_private_redirect_blocked_before_second_request(self):
        headers = Message()
        headers["Location"] = "http://127.0.0.1/"

        fake_response = {
            "status_code": 302,
            "status_message": "Found",
            "headers": headers,
            "body_size": 0,
        }

        with patch.object(
            scanner,
            "_request_once",
            return_value=fake_response,
        ) as mocked_request:

            with self.assertRaises(scanner.SafeScanError):
                scanner._fetch_safely("https://example.com")

        self.assertEqual(mocked_request.call_count, 1)

    def test_https_certificate_verification_and_sni(self):
        address_info = (
            scanner.socket.AF_INET,
            scanner.socket.SOCK_STREAM,
            scanner.socket.IPPROTO_TCP,
            ("8.8.8.8", 443),
        )

        fake_socket = Mock()
        fake_tls_socket = Mock()
        fake_context = Mock()
        fake_context.wrap_socket.return_value = fake_tls_socket

        with patch.object(
            scanner.socket,
            "socket",
            return_value=fake_socket,
        ), patch.object(
            scanner.ssl,
            "create_default_context",
            return_value=fake_context,
        ) as context_factory:

            connection = scanner._PinnedHTTPSConnection(
                "example.com",
                443,
                address_info,
            )
            connection.connect()

        context_factory.assert_called_once_with(
            cafile=scanner.certifi.where()
        )
        fake_context.wrap_socket.assert_called_once_with(
            fake_socket,
            server_hostname="example.com",
        )
        self.assertIs(connection.sock, fake_tls_socket)


if __name__ == "__main__":
    unittest.main(verbosity=2)
