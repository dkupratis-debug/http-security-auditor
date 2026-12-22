"""SSRF, scheme, and private-address blocking."""

from __future__ import annotations

import socket
from urllib.parse import urlparse

import pytest
from http_security_auditor.fetcher import (
    FetchError,
    assert_host_allowed,
    collect,
    is_blocked_ip,
    parse_target_url,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.8",
        "192.168.1.20",
        "172.16.5.4",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "100.64.0.1",
        "100.100.100.200",
        "::ffff:100.100.100.200",
    ],
)
def test_blocked_private_and_special_ips(address: str) -> None:
    assert is_blocked_ip(address) is True


def test_public_ip_is_not_blocked() -> None:
    assert is_blocked_ip("8.8.8.8") is False
    assert is_blocked_ip("1.1.1.1") is False
    assert is_blocked_ip("93.184.216.34") is False


@pytest.mark.parametrize(
    "address",
    [
        "100.64.0.1",
        "100.100.100.200",
        "100.127.255.255",
        "::ffff:100.64.0.1",
        "::ffff:100.100.100.200",
    ],
)
def test_shared_cgnat_address_space_is_blocked(address: str) -> None:
    assert is_blocked_ip(address) is True


def test_public_addresses_outside_shared_space_remain_allowed() -> None:
    assert is_blocked_ip("93.184.216.34") is False
    assert is_blocked_ip("100.63.255.255") is False
    assert is_blocked_ip("100.128.0.0") is False
    assert is_blocked_ip("::ffff:93.184.216.34") is False


def test_multicast_remains_blocked_even_when_marked_global() -> None:
    assert is_blocked_ip("224.0.0.1") is True
    assert is_blocked_ip("ff02::1") is True


def test_cgnat_hostname_blocked_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host != "cgnat.test":
            raise socket.gaierror(f"unexpected host {host}")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.100.100.200", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(FetchError, match="Blocked non-public"):
        assert_host_allowed("cgnat.test", allow_private_ips=False)
    with pytest.raises(FetchError, match="Blocked non-public"):
        collect("http://cgnat.test/", allow_private_ips=False)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/"])
def test_non_http_schemes_are_rejected(url: str) -> None:
    with pytest.raises(FetchError, match="scheme"):
        parse_target_url(url)


def test_loopback_hostname_blocked_by_default() -> None:
    with pytest.raises(FetchError, match="Blocked non-public"):
        assert_host_allowed("127.0.0.1", allow_private_ips=False)
    with pytest.raises(FetchError, match="Blocked non-public"):
        collect("http://127.0.0.1/", allow_private_ips=False)


def test_loopback_allowed_when_flag_set() -> None:
    addresses = assert_host_allowed("127.0.0.1", allow_private_ips=True)
    assert "127.0.0.1" in addresses


def test_redirect_to_private_ip_blocked_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host, port, *args, **kwargs):
        mapping = {
            "public.test": "8.8.8.8",
            "127.0.0.1": "127.0.0.1",
        }
        if host not in mapping:
            raise socket.gaierror(f"unexpected host {host}")
        ip = mapping[host]
        family = socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port or 0))]

    class FakeResponse:
        status = 302

        def getheaders(self):
            return [("Location", "http://127.0.0.1/secret")]

        def read(self, _n):
            return b""

    class FakeConn:
        def __init__(self, *args, **kwargs):
            self.sock = None

        def connect(self):
            return None

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", FakeConn)

    with pytest.raises(FetchError, match="Blocked non-public"):
        collect("http://public.test/", allow_private_ips=False)

    # The same redirect is permitted only when private targets are explicitly allowed.
    hops = {"count": 0}

    class SecondResponse:
        def __init__(self, status, headers):
            self.status = status
            self._headers = headers

        def getheaders(self):
            return self._headers

        def read(self, _n):
            return b""

    class AllowConn(FakeConn):
        def getresponse(self):
            hops["count"] += 1
            if hops["count"] == 1:
                return SecondResponse(302, [("Location", "http://127.0.0.1/secret")])
            return SecondResponse(200, [("X-Content-Type-Options", "nosniff")])

    monkeypatch.setattr("http_security_auditor.fetcher._PinnedHTTPConnection", AllowConn)
    snapshot = collect("http://public.test/", allow_private_ips=True)
    assert snapshot.final_url == "http://127.0.0.1/secret"
    assert snapshot.status == 200
    assert urlparse(snapshot.redirect_chain[0].location).hostname == "127.0.0.1"
