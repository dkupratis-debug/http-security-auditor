"""Safe HTTP/TLS collector with SSRF protections and redirect re-checks."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urljoin, urlparse, urlsplit

from http_security_auditor.models import HttpSnapshot, IssuedCookie, RedirectHop, TlsInfo

DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_REDIRECTS = 5
USER_AGENT = "http-security-auditor/0.1 (+defensive; authorized use only)"
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
ALLOWED_SCHEMES = {"http", "https"}


class FetchError(Exception):
    """Raised for invalid targets, blocked addresses, or network failures."""


def is_blocked_ip(address: str) -> bool:
    """Return True when an address is unsafe to contact by default."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Shared/CGNAT space (100.64.0.0/10) is not private or reserved, but it is
    # also not globally reachable. IPv4 multicast can still report is_global, so
    # keep the explicit special-purpose exclusions as well.
    return bool(
        not ip.is_global
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
    )


def parse_target_url(url: str) -> SplitResult:
    try:
        # urlparse separates semicolon parameters from the path. urlsplit keeps
        # the complete request path, including an empty trailing semicolon.
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise FetchError("URL has an invalid hostname or port.") from exc
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise FetchError(
            f"Unsupported URL scheme {parsed.scheme!r}. Only http and https are allowed."
        )
    if not parsed.hostname:
        raise FetchError("URL must include a hostname.")
    if parsed.username or parsed.password:
        raise FetchError("URLs with embedded credentials are not allowed.")
    if port is not None and not 1 <= port <= 65535:
        raise FetchError("URL port must be between 1 and 65535.")
    return parsed


def resolve_host(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FetchError(f"Could not resolve host {hostname!r}: {exc}") from exc
    addresses: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        address = sockaddr[0]
        if address not in seen:
            seen.add(address)
            addresses.append(address)
    if not addresses:
        raise FetchError(f"Host {hostname!r} did not resolve to any address.")
    return addresses


def assert_host_allowed(hostname: str, *, allow_private_ips: bool) -> list[str]:
    addresses = resolve_host(hostname)
    if allow_private_ips:
        return addresses
    blocked = [address for address in addresses if is_blocked_ip(address)]
    if blocked:
        raise FetchError(
            "Blocked non-public address for "
            f"{hostname!r}: {', '.join(blocked)}. "
            "Re-run with --allow-private-ips only for authorized local testing."
        )
    return addresses


def _decode_der_certificate(der: bytes) -> dict[str, Any]:
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
        handle.write(pem)
        path = handle.name
    try:
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        Path(path).unlink(missing_ok=True)


def _flatten_name(entries: Any) -> str | None:
    if not entries:
        return None
    parts: list[str] = []
    for rdn in entries:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def _parse_cert_time(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def tls_info_from_socket(
    sock: ssl.SSLSocket,
    *,
    verified: bool,
    verification_error: str | None,
) -> TlsInfo:
    protocol = sock.version()
    cipher_info = sock.cipher()
    cipher_name = cipher_info[0] if cipher_info else None
    cipher_bits = cipher_info[2] if cipher_info else None
    der = sock.getpeercert(binary_form=True)
    subject = issuer = not_before = not_after = None
    sans: tuple[str, ...] = ()
    days_remaining: int | None = None
    expired = False
    if der:
        decoded = _decode_der_certificate(der)
        subject = _flatten_name(decoded.get("subject"))
        issuer = _flatten_name(decoded.get("issuer"))
        not_before = decoded.get("notBefore")
        not_after = decoded.get("notAfter")
        sans = tuple(
            value for kind, value in decoded.get("subjectAltName", ()) if kind == "DNS"
        )
        expiry = _parse_cert_time(not_after)
        if expiry is not None:
            delta = expiry - datetime.now(UTC)
            days_remaining = delta.days
            expired = delta.total_seconds() <= 0
    return TlsInfo(
        protocol=protocol,
        cipher=cipher_name,
        cipher_bits=cipher_bits,
        subject=subject,
        issuer=issuer,
        sans=sans,
        not_before=not_before,
        not_after=not_after,
        days_remaining=days_remaining,
        expired=expired,
        verified=verified,
        verification_error=verification_error,
    )


def _request_path(parsed: Any) -> str:
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _redirect_target(base: str, location: str) -> str:
    """Resolve redirects without urljoin's legacy semicolon-parameter splitting."""
    def protect(value: str) -> str:
        # Escape percent first so original encoded semicolons remain encoded.
        return value.replace("%", "%25").replace(";", "%3B")

    joined = urljoin(protect(base), protect(location))
    # Restore only our reversible protection before normal target validation.
    return joined.replace("%3B", ";").replace("%25", "%")


def _headers_from_response(response: http.client.HTTPResponse) -> tuple[dict[str, str], list[str]]:
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for key, value in response.getheaders():
        lowered = key.lower()
        if lowered == "set-cookie":
            set_cookies.append(value)
            continue
        if lowered in headers:
            headers[lowered] = f"{headers[lowered]}, {value}"
        else:
            headers[lowered] = value
    return headers, set_cookies


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        pinned_ip: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _ssl_context(*, verify: bool) -> ssl.SSLContext:
    if verify:
        context = ssl.create_default_context()
        return context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Allow the auditor to observe legacy protocol versions when the platform still supports them.
    if hasattr(ssl, "TLSVersion"):
        try:
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        except ValueError:
            context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _open_https(
    hostname: str,
    pinned_ip: str,
    port: int,
    timeout: float,
) -> tuple[_PinnedHTTPSConnection, TlsInfo]:
    verify_error: str | None = None
    verified = True
    context = _ssl_context(verify=True)
    conn = _PinnedHTTPSConnection(hostname, pinned_ip, port, timeout, context)
    try:
        conn.connect()
    except ssl.SSLCertVerificationError as exc:
        verified = False
        verify_error = str(exc)
        conn.close()
        context = _ssl_context(verify=False)
        conn = _PinnedHTTPSConnection(hostname, pinned_ip, port, timeout, context)
        conn.connect()
    except ssl.SSLError as exc:
        conn.close()
        raise FetchError(f"TLS handshake failed for {hostname!r}: {exc}") from exc
    except OSError:
        conn.close()
        raise

    sock = conn.sock
    if not isinstance(sock, ssl.SSLSocket):
        conn.close()
        raise FetchError(f"TLS socket was not established for {hostname!r}.")
    tls = tls_info_from_socket(sock, verified=verified, verification_error=verify_error)
    return conn, tls


def _fetch_pinned(
    *,
    scheme: str,
    hostname: str,
    pinned_ip: str,
    port: int,
    path: str,
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, dict[str, str], list[str], str | None, TlsInfo | None]:
    tls: TlsInfo | None = None
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            conn, tls = _open_https(hostname, pinned_ip, port, timeout)
        else:
            conn = _PinnedHTTPConnection(hostname, pinned_ip, port, timeout)
            conn.connect()
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        # Read a tiny prefix only so the connection can close cleanly; never buffer the body.
        response.read(0)
        response_headers, set_cookies = _headers_from_response(response)
        location = response_headers.get("location")
        status = response.status
        return status, response_headers, set_cookies, location, tls
    finally:
        if conn is not None:
            conn.close()


def _fetch_once(
    url: str,
    *,
    timeout: float,
    allow_private_ips: bool,
) -> tuple[int, dict[str, str], list[str], str | None, TlsInfo | None]:
    parsed = parse_target_url(url)
    hostname = parsed.hostname
    assert hostname is not None
    addresses = assert_host_allowed(hostname, allow_private_ips=allow_private_ips)
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    path = _request_path(parsed)
    authority = f"[{hostname}]" if ":" in hostname else hostname
    headers = {
        "Host": authority if parsed.port is None else f"{authority}:{port}",
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }

    failures: list[str] = []
    last_error: BaseException | None = None
    for pinned_ip in addresses:
        try:
            return _fetch_pinned(
                scheme=parsed.scheme,
                hostname=hostname,
                pinned_ip=pinned_ip,
                port=port,
                path=path,
                headers=headers,
                timeout=timeout,
            )
        except FetchError:
            raise
        except TimeoutError as exc:
            last_error = exc
            failures.append(f"{pinned_ip}: timed out after {timeout}s")
        except OSError as exc:
            last_error = exc
            failures.append(f"{pinned_ip}: {exc}")
        except http.client.HTTPException as exc:
            raise FetchError(f"HTTP error fetching {url!r}: {exc}") from exc

    detail = "; ".join(failures) if failures else "no validated addresses"
    if isinstance(last_error, TimeoutError):
        raise FetchError(
            f"Timed out fetching {url!r} after {timeout}s "
            f"(tried {len(addresses)} validated address(es): {detail})."
        ) from last_error
    raise FetchError(
        f"Network error fetching {url!r}: all validated addresses failed ({detail})."
    ) from last_error


def collect(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_private_ips: bool = False,
) -> HttpSnapshot:
    """Fetch response headers and TLS posture, following a bounded redirect chain."""
    if timeout <= 0:
        raise FetchError("Timeout must be greater than zero.")
    if max_redirects < 0:
        raise FetchError("max_redirects must be zero or greater.")

    current = url
    requested = url
    chain: list[RedirectHop] = []
    issued_cookies: list[IssuedCookie] = []
    last_tls: TlsInfo | None = None
    parse_target_url(current)

    for _ in range(max_redirects + 1):
        status, headers, set_cookies, location, tls = _fetch_once(
            current,
            timeout=timeout,
            allow_private_ips=allow_private_ips,
        )
        if tls is not None:
            last_tls = tls
        for raw in set_cookies:
            issued_cookies.append(IssuedCookie(raw=raw, url=current))
        if status in REDIRECT_STATUSES and location:
            absolute = _redirect_target(current, location)
            chain.append(RedirectHop(url=current, status=status, location=absolute))
            # Re-validate scheme and resolved addresses on every hop.
            parse_target_url(absolute)
            next_host = urlparse(absolute).hostname
            if not next_host:
                raise FetchError(f"Redirect from {current!r} is missing a hostname.")
            assert_host_allowed(next_host, allow_private_ips=allow_private_ips)
            current = absolute
            continue
        return HttpSnapshot(
            requested_url=requested,
            final_url=current,
            status=status,
            headers=headers,
            set_cookies=[cookie.raw for cookie in issued_cookies],
            issued_cookies=issued_cookies,
            redirect_chain=chain,
            tls=last_tls if urlparse(current).scheme == "https" else None,
        )

    raise FetchError(f"Exceeded max redirects ({max_redirects}) while fetching {url!r}.")
