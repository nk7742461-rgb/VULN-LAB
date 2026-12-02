import http.client
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime
from urllib.parse import urljoin, urlsplit

import certifi
import dns.resolver


TIMEOUT = 5
DNS_TIMEOUT = 3
MAX_SCAN_SECONDS = 20
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 512 * 1024
READ_CHUNK_BYTES = 64 * 1024
USER_AGENT = "VULN-LAB-Passive-Scanner/2.0"


class SafeScanError(Exception):
    """Raised when a target fails a safety check."""


def _remaining_time(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SafeScanError("Overall scan time limit reached.")
    return remaining


def _failure(message):
    return {
        "success": False,
        "error": str(message),
        "status_code": None,
        "status_message": "Scan blocked",
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "results": [],
        "issues": 0,
        "risk_level": "NOT SCANNED",
    }


def validate_target_url(url):
    """Validate URL syntax and allowed scheme, host and port."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise SafeScanError("Invalid or oversized URL.")

    if any(ord(char) < 33 or ord(char) == 127 for char in url):
        raise SafeScanError("URL contains whitespace or control characters.")

    if "\\" in url:
        raise SafeScanError("Backslashes are not allowed in URLs.")

    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise SafeScanError("Malformed URL.") from exc

    if scheme not in ("http", "https"):
        raise SafeScanError("Only HTTP and HTTPS are allowed.")

    if not hostname or parsed.username or parsed.password:
        raise SafeScanError("URL must have a hostname and no credentials.")

    if "%" in hostname:
        raise SafeScanError("Scoped IP addresses are not allowed.")

    expected_port = 80 if scheme == "http" else 443

    if port is not None and port != expected_port:
        raise SafeScanError("Only ports 80 and 443 are allowed.")

    hostname = hostname.rstrip(".").lower()

    blocked_suffixes = (
        ".localhost",
        ".local",
        ".internal",
        ".test",
        ".invalid",
        ".example",
    )

    if hostname == "localhost" or hostname.endswith(blocked_suffixes):
        raise SafeScanError("Local or reserved hostname is blocked.")

    try:
        address = ipaddress.ip_address(hostname)
        if not address.is_global:
            raise SafeScanError("Non-public IP address is blocked.")
        normalized_host = address.compressed
    except ValueError:
        try:
            normalized_host = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SafeScanError("Invalid international hostname.") from exc

        if len(normalized_host) > 253:
            raise SafeScanError("Hostname is too long.")

        labels = normalized_host.split(".")
        if len(labels) < 2:
            raise SafeScanError("A fully qualified public hostname is required.")

        label_pattern = re.compile(
            r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        )

        if any(not label_pattern.fullmatch(label) for label in labels):
            raise SafeScanError("Invalid hostname format.")

    return {
        "scheme": scheme,
        "hostname": normalized_host,
        "port": expected_port,
        "path": parsed.path or "/",
        "query": parsed.query,
    }


def _resolve_public_addresses(hostname, port, deadline=None):
    """Resolve A and AAAA records and reject mixed/private answers."""
    if deadline is None:
        deadline = time.monotonic() + MAX_SCAN_SECONDS

    try:
        literal = ipaddress.ip_address(hostname)
        if not literal.is_global:
            raise SafeScanError("Non-public IP address is blocked.")

        if literal.version == 4:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     (literal.compressed, port))]
        return [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                 (literal.compressed, port, 0, 0))]

    except ValueError:
        pass

    resolver = dns.resolver.Resolver(configure=True)
    addresses = []
    lookup_succeeded = False

    for record_type in ("A", "AAAA"):
        remaining = _remaining_time(deadline)
        dns_lifetime = min(DNS_TIMEOUT, remaining)

        resolver.timeout = dns_lifetime
        resolver.lifetime = dns_lifetime

        try:
            answer = resolver.resolve(
                hostname,
                record_type,
                lifetime=dns_lifetime,
                search=False,
            )
            lookup_succeeded = True

            for record in answer:
                address = ipaddress.ip_address(record.address)

                if not address.is_global:
                    raise SafeScanError(
                        "DNS returned a non-public IP address; request blocked."
                    )

                if address.version == 4:
                    addresses.append((
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        (address.compressed, port),
                    ))
                else:
                    addresses.append((
                        socket.AF_INET6,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        (address.compressed, port, 0, 0),
                    ))

        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN as exc:
            raise SafeScanError("Hostname does not exist.") from exc
        except dns.resolver.LifetimeTimeout as exc:
            raise SafeScanError("DNS lookup timed out.") from exc
        except dns.resolver.NoNameservers as exc:
            raise SafeScanError("DNS lookup failed.") from exc

    _remaining_time(deadline)

    if not lookup_succeeded or not addresses:
        raise SafeScanError("No usable public DNS address was found.")

    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connect to a previously validated socket address."""

    def __init__(self, hostname, port, address_info, deadline=None):
        self.deadline = deadline or (time.monotonic() + MAX_SCAN_SECONDS)
        timeout = min(TIMEOUT, _remaining_time(self.deadline))
        super().__init__(hostname, port=port, timeout=timeout)
        self.address_info = address_info

    def connect(self):
        family, socktype, proto, sockaddr = self.address_info
        raw_socket = socket.socket(family, socktype, proto)

        try:
            raw_socket.settimeout(min(TIMEOUT, _remaining_time(self.deadline)))
            raw_socket.connect(sockaddr)
            self.sock = raw_socket
        except Exception:
            raw_socket.close()
            raise


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    """Pinned TCP connection with TLS verification and SNI."""

    def __init__(self, hostname, port, address_info, deadline=None):
        super().__init__(hostname, port, address_info, deadline)
        self.context = ssl.create_default_context(cafile=certifi.where())

    def connect(self):
        super().connect()
        raw_socket = self.sock

        try:
            raw_socket.settimeout(min(TIMEOUT, _remaining_time(self.deadline)))
            self.sock = self.context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            self.sock = None
            raise


def _request_once(target, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + MAX_SCAN_SECONDS

    addresses = _resolve_public_addresses(
        target["hostname"],
        target["port"],
        deadline,
    )

    _remaining_time(deadline)
    address_info = addresses[0]

    connection_class = (
        _PinnedHTTPSConnection
        if target["scheme"] == "https"
        else _PinnedHTTPConnection
    )

    connection = connection_class(
        target["hostname"],
        target["port"],
        address_info,
        deadline,
    )

    request_path = target["path"]
    if target["query"]:
        request_path += "?" + target["query"]

    try:
        _remaining_time(deadline)

        connection.timeout = min(TIMEOUT, _remaining_time(deadline))
        connection.request(
            "GET",
            request_path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )

        _remaining_time(deadline)
        if connection.sock:
            connection.sock.settimeout(
                min(TIMEOUT, _remaining_time(deadline))
            )

        response = connection.getresponse()

        content_length = response.getheader("Content-Length")
        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    raise SafeScanError("Response exceeds the configured size limit.")
            except ValueError:
                raise SafeScanError("Invalid response Content-Length.")

        body_size = 0

        while True:
            remaining = _remaining_time(deadline)

            if connection.sock:
                connection.sock.settimeout(min(TIMEOUT, remaining))

            chunk = response.read1(
                min(READ_CHUNK_BYTES, MAX_RESPONSE_BYTES + 1 - body_size)
            )

            _remaining_time(deadline)

            if not chunk:
                break

            body_size += len(chunk)

            if body_size > MAX_RESPONSE_BYTES:
                raise SafeScanError("Response exceeds the configured size limit.")

        return {
            "status_code": response.status,
            "status_message": response.reason,
            "headers": response.headers,
            "body_size": body_size,
        }

    finally:
        connection.close()


def _fetch_safely(start_url, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + MAX_SCAN_SECONDS

    current_url = start_url
    redirect_count = 0

    while True:
        _remaining_time(deadline)
        target = validate_target_url(current_url)

        response = _request_once(target, deadline)
        _remaining_time(deadline)

        status = response["status_code"]

        if status not in (301, 302, 303, 307, 308):
            return current_url, target, response, redirect_count

        location = response["headers"].get("Location")

        if not location:
            return current_url, target, response, redirect_count

        if redirect_count >= MAX_REDIRECTS:
            raise SafeScanError("Maximum redirect limit reached.")

        next_url = urljoin(current_url, location)
        next_target = validate_target_url(next_url)

        if target["scheme"] == "https" and next_target["scheme"] != "https":
            raise SafeScanError("HTTPS-to-HTTP redirect is blocked.")

        current_url = next_url
        redirect_count += 1


def _build_results(target, final_target, response, redirect_count):
    headers = response["headers"]
    results = []

    def add(name, status, details):
        results.append({
            "name": name,
            "status": status,
            "details": details,
        })

    if final_target["scheme"] == "https":
        add("HTTPS Encryption", "PASS", "Target uses HTTPS.")
    else:
        add("HTTPS Encryption", "WARNING", "Target uses HTTP instead of HTTPS.")

    if redirect_count:
        add(
            "HTTP Redirect",
            "PASS",
            f"Safely followed {redirect_count} validated redirect(s).",
        )
    else:
        add("HTTP Redirect", "INFO", "No redirect was followed.")

    server_header = headers.get("Server")
    if server_header:
        add(
            "Server Information Disclosure",
            "WARNING",
            f"Server header is exposed: {server_header[:200]}",
        )
    else:
        add(
            "Server Information Disclosure",
            "PASS",
            "No Server header was exposed.",
        )

    security_headers = (
        ("Strict-Transport-Security", "HSTS Security"),
        ("Content-Security-Policy", "Content Security Policy"),
        ("X-Frame-Options", "Clickjacking Protection"),
        ("X-Content-Type-Options", "MIME Sniffing Protection"),
    )

    for header_name, display_name in security_headers:
        if headers.get(header_name):
            add(display_name, "PASS", f"{header_name} header is present.")
        else:
            add(display_name, "WARNING", f"{header_name} header is missing.")

    cookies = headers.get_all("Set-Cookie") or []

    if not cookies:
        add("Cookie Security", "INFO", "No Set-Cookie header was observed.")
    else:
        for index, cookie in enumerate(cookies, start=1):
            cookie_lower = cookie.lower()
            cookie_label = f"Cookie {index}"

            add(
                f"{cookie_label} HttpOnly",
                "PASS" if "httponly" in cookie_lower else "WARNING",
                "HttpOnly flag is present."
                if "httponly" in cookie_lower
                else "HttpOnly flag is missing.",
            )

            add(
                f"{cookie_label} Secure",
                "PASS" if "secure" in cookie_lower else "WARNING",
                "Secure flag is present."
                if "secure" in cookie_lower
                else "Secure flag is missing.",
            )

            add(
                f"{cookie_label} SameSite",
                "PASS" if "samesite=" in cookie_lower else "WARNING",
                "SameSite attribute is present."
                if "samesite=" in cookie_lower
                else "SameSite attribute is missing.",
            )

    return results


def run_safe_assessment(url):
    """Run passive checks against one safely validated public HTTP(S) URL."""
    try:
        deadline = time.monotonic() + MAX_SCAN_SECONDS
        initial_target = validate_target_url(url)

        final_url, final_target, response, redirect_count = _fetch_safely(url, deadline)
        _remaining_time(deadline)

        results = _build_results(
            initial_target,
            final_target,
            response,
            redirect_count,
        )

        issues = sum(
            1 for item in results
            if item["status"] in ("WARNING", "HIGH")
        )

        if issues <= 2:
            risk_level = "LOW"
        elif issues <= 5:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        return {
            "success": True,
            "website_url": url,
            "final_url": final_url,
            "status_code": response["status_code"],
            "status_message": response["status_message"],
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "results": results,
            "issues": issues,
            "risk_level": risk_level,
            "redirects_followed": redirect_count,
        }

    except (SafeScanError, OSError, ssl.SSLError,
            http.client.HTTPException, dns.exception.DNSException,
            TimeoutError, ValueError) as exc:
        return _failure(exc)
