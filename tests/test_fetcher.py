"""Offline fetcher regressions for redirect cookies and multi-address failover."""

from __future__ import annotations

import socket

import pytest
from http_security_auditor.audit import audit_snapshot
from http_security_auditor.fetcher import FetchError, collect


class _FakeResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]]) -> None:
        self.status = status
        self._headers = headers

    def getheaders(self) -> list[tuple[str, str]]:
        return self._headers

    def read(self, _n: int) -> bytes:
        return b""


def _public_resolver(mapping: dict[str, list[str]]):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host not in mapping:
            raise socket.gaierror(f"unexpected host {host}")
        results = []
        for address in mapping[host]:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sockaddr = (address, port or 0, 0, 0) if family == socket.AF_INET6 else (address, port or 0)
            results.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return results

    return fake_getaddrinfo


def test_redirect_set_cookie_is_preserved_and_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    hops = {"count": 0}

    class FakeConn:
        def __init__(self, host, pinned_ip, port, timeout) -> None:
            self.host = host
            self.pinned_ip = pinned_ip
            self.sock = None

        def connect(self) -> None:
            return None

        def request(self, method, path, headers=None) -> None:
            assert headers is not None
            assert headers["Host"] == "login.test"

        def getresponse(self) -> _FakeResponse:
            hops["count"] += 1
            if hops["count"] == 1:
                return _FakeResponse(
                    302,
                    [
                        ("Location", "https://login.test/home"),
                        ("Set-Cookie", "session=abc; Path=/"),
                    ],
                )
            return _FakeResponse(
                200,
                [
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                ],
            )

        def close(self) -> None:
            return None

    def fake_open_https(hostname, pinned_ip, port, timeout):
        conn = FakeConn(hostname, pinned_ip, port, timeout)
        conn.connect()
        return conn, None

    monkeypatch.setattr(socket, "getaddrinfo", _public_resolver({"login.test": ["93.184.216.34"]}))
    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", FakeConn)
    monkeypatch.setattr("http_security_auditor.fetcher._open_https", fake_open_https)

    snapshot = collect("http://login.test/login", allow_private_ips=False)
    assert snapshot.status == 200
    assert snapshot.final_url == "https://login.test/home"
    assert snapshot.set_cookies == ["session=abc; Path=/"]
    assert len(snapshot.issued_cookies) == 1
    assert snapshot.issued_cookies[0].raw == "session=abc; Path=/"
    assert snapshot.issued_cookies[0].url == "http://login.test/login"

    report = audit_snapshot(snapshot)
    ids = {finding.id for finding in report.findings}
    assert "cookie.session.httponly" in ids
    assert "cookie.session.samesite" in ids
    # Cookie was issued on the HTTP hop, so Secure is judged in that transport context.
    assert "cookie.session.secure" not in ids
    assert report.cookies[0].name == "session"


def test_https_redirect_insecure_cookie_is_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    hops = {"count": 0}

    class FakeHttpsConn:
        def __init__(self, host, pinned_ip, port, timeout, context=None) -> None:
            self.host = host
            self.pinned_ip = pinned_ip
            self.sock = None

        def connect(self) -> None:
            return None

        def request(self, method, path, headers=None) -> None:
            assert headers is not None
            assert headers["Host"] == "secure-login.test"

        def getresponse(self) -> _FakeResponse:
            hops["count"] += 1
            if hops["count"] == 1:
                return _FakeResponse(
                    302,
                    [
                        ("Location", "/home"),
                        ("Set-Cookie", "session=abc; Path=/"),
                    ],
                )
            return _FakeResponse(200, [("X-Content-Type-Options", "nosniff")])

        def close(self) -> None:
            return None

    def fake_open_https(hostname, pinned_ip, port, timeout):
        conn = FakeHttpsConn(hostname, pinned_ip, port, timeout)
        conn.connect()
        return conn, None

    monkeypatch.setattr(
        socket, "getaddrinfo", _public_resolver({"secure-login.test": ["93.184.216.34"]})
    )
    monkeypatch.setattr("http_security_auditor.fetcher._open_https", fake_open_https)

    snapshot = collect("https://secure-login.test/login")
    assert snapshot.set_cookies == ["session=abc; Path=/"]
    assert snapshot.issued_cookies[0].url == "https://secure-login.test/login"

    report = audit_snapshot(snapshot)
    ids = {finding.id for finding in report.findings}
    assert "cookie.session.secure" in ids
    assert "cookie.session.httponly" in ids
    assert "cookie.session.samesite" in ids


def test_final_response_cookies_still_collected_without_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeConn:
        def __init__(self, *args, **kwargs) -> None:
            self.sock = None

        def connect(self) -> None:
            return None

        def request(self, *args, **kwargs) -> None:
            return None

        def getresponse(self) -> _FakeResponse:
            return _FakeResponse(200, [("Set-Cookie", "sid=ok; Path=/; HttpOnly")])

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "getaddrinfo", _public_resolver({"plain.test": ["8.8.8.8"]}))
    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", FakeConn)

    snapshot = collect("http://plain.test/")
    assert snapshot.set_cookies == ["sid=ok; Path=/; HttpOnly"]
    assert snapshot.issued_cookies[0].url == "http://plain.test/"


def test_first_validated_address_failure_falls_back_to_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[str] = []
    hosts: list[str] = []

    class FakeConn:
        def __init__(self, host, pinned_ip, port, timeout) -> None:
            self.host = host
            self.pinned_ip = pinned_ip
            self.sock = None
            attempts.append(pinned_ip)
            hosts.append(host)

        def connect(self) -> None:
            if self.pinned_ip == "2001:4860:4860::8888":
                raise OSError("Network is unreachable")

        def request(self, method, path, headers=None) -> None:
            assert headers is not None
            assert headers["Host"] == "dualstack.test"
            assert self.pinned_ip == "93.184.216.34"

        def getresponse(self) -> _FakeResponse:
            return _FakeResponse(200, [("X-Content-Type-Options", "nosniff")])

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _public_resolver({"dualstack.test": ["2001:4860:4860::8888", "93.184.216.34"]}),
    )
    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", FakeConn)

    snapshot = collect("http://dualstack.test/status")
    assert snapshot.status == 200
    assert snapshot.header("x-content-type-options") == "nosniff"
    assert attempts == ["2001:4860:4860::8888", "93.184.216.34"]
    assert hosts == ["dualstack.test", "dualstack.test"]


def test_all_validated_addresses_failing_raises_fetch_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[str] = []

    class FakeConn:
        def __init__(self, host, pinned_ip, port, timeout) -> None:
            self.pinned_ip = pinned_ip
            attempts.append(pinned_ip)

        def connect(self) -> None:
            raise OSError(f"unreachable {self.pinned_ip}")

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _public_resolver({"down.test": ["2001:4860:4860::8888", "93.184.216.34"]}),
    )
    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", FakeConn)

    with pytest.raises(FetchError, match="all validated addresses failed"):
        collect("http://down.test/")
    assert attempts == ["2001:4860:4860::8888", "93.184.216.34"]


def test_https_failover_preserves_sni_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[tuple[str, str]] = []

    class FakeHttpsConn:
        def __init__(self, host, pinned_ip, port, timeout) -> None:
            self.host = host
            self.pinned_ip = pinned_ip
            self.sock = None

        def connect(self) -> None:
            attempts.append((self.host, self.pinned_ip))
            if self.pinned_ip == "2001:4860:4860::8888":
                raise OSError("Network is unreachable")

        def request(self, method, path, headers=None) -> None:
            assert headers is not None
            assert headers["Host"] == "dualstack.test"
            assert self.host == "dualstack.test"
            assert self.pinned_ip == "93.184.216.34"

        def getresponse(self) -> _FakeResponse:
            return _FakeResponse(200, [("Strict-Transport-Security", "max-age=31536000")])

        def close(self) -> None:
            return None

    def fake_open_https(hostname, pinned_ip, port, timeout):
        conn = FakeHttpsConn(hostname, pinned_ip, port, timeout)
        conn.connect()
        return conn, None

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _public_resolver({"dualstack.test": ["2001:4860:4860::8888", "93.184.216.34"]}),
    )
    monkeypatch.setattr("http_security_auditor.fetcher._open_https", fake_open_https)

    snapshot = collect("https://dualstack.test/")
    assert snapshot.status == 200
    assert attempts == [
        ("dualstack.test", "2001:4860:4860::8888"),
        ("dualstack.test", "93.184.216.34"),
    ]
