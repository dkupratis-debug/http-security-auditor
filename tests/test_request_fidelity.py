"""The requested HTTP resource must match the reported URL, without real traffic."""

import socket

import pytest
from http_security_auditor import fetcher


@pytest.fixture(autouse=True)
def block_real_network(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("Real DNS and connections are forbidden in these tests")

    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


@pytest.mark.parametrize(
    ("url", "path", "host", "port"),
    [
        ("http://fictional.test/check;mode=strict?view=full", "/check;mode=strict?view=full", "fictional.test", 80),
        ("http://fictional.test/check;", "/check;", "fictional.test", 80),
        ("http://fictional.test/;?a=b", "/;?a=b", "fictional.test", 80),
        ("http://fictional.test/one;a/two;b?c=d#part", "/one;a/two;b?c=d", "fictional.test", 80),
        ("http://fictional.test/check%3Bmode=strict?x=%3B", "/check%3Bmode=strict?x=%3B", "fictional.test", 80),
        ("http://[2606:4700:4700::1111]/check", "/check", "[2606:4700:4700::1111]", 80),
        ("https://[2606:4700:4700::1111]:8443/check", "/check", "[2606:4700:4700::1111]:8443", 8443),
        ("http://fictional.test:8080/check?view=full#part", "/check?view=full", "fictional.test:8080", 8080),
        ("https://fictional.test", "/", "fictional.test", 443),
        ("http://fictional.test:80/", "/", "fictional.test:80", 80),
    ],
)
def test_request_target_and_authority_match_input(monkeypatch, url, path, host, port):
    requests = []
    # Public addresses are fixture values only; _fetch_pinned never connects.
    monkeypatch.setattr(fetcher, "resolve_host", lambda hostname: ["8.8.8.8"])

    def fake_request(**kwargs):
        requests.append(kwargs)
        return 200, {"x-fictional-resource": kwargs["path"]}, [], None, None

    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_request)
    snapshot = fetcher.collect(url)
    assert len(requests) == 1
    assert requests[0]["path"] == path
    assert requests[0]["headers"]["Host"] == host
    assert requests[0]["port"] == port
    assert snapshot.final_url == url
    assert snapshot.headers["x-fictional-resource"] == path


@pytest.mark.parametrize("location", ["/next;mode=strict?view=full", "/next;"])
def test_redirect_request_keeps_semicolon_path(monkeypatch, location):
    paths = []
    monkeypatch.setattr(fetcher, "resolve_host", lambda hostname: ["8.8.8.8"])

    def fake_request(**kwargs):
        paths.append(kwargs["path"])
        if len(paths) == 1:
            return 302, {"location": location}, [], location, None
        return 200, {}, [], None, None

    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_request)
    snapshot = fetcher.collect("http://fictional.test/start")
    assert paths == ["/start", location]
    assert snapshot.final_url == "http://fictional.test" + location


@pytest.mark.parametrize("port", ["0", "abc", "65536", "-1"])
@pytest.mark.parametrize("redirected", [False, True])
def test_invalid_port_is_rejected_before_its_dns_lookup(monkeypatch, port, redirected):
    looked_up = []
    requests = []
    invalid = f"http://invalid.test:{port}/check"

    def resolver(hostname):
        looked_up.append(hostname)
        assert hostname == "fictional.test", "Invalid target must not reach DNS"
        return ["8.8.8.8"]

    def fake_request(**kwargs):
        requests.append(kwargs)
        return 302, {"location": invalid}, [], invalid, None

    monkeypatch.setattr(fetcher, "resolve_host", resolver)
    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_request)
    with pytest.raises(fetcher.FetchError):
        fetcher.collect("http://fictional.test/start" if redirected else invalid)
    assert looked_up == (["fictional.test"] if redirected else [])
    assert len(requests) == (1 if redirected else 0)


def test_redirect_to_non_public_address_still_stops_before_request(monkeypatch):
    requests = []
    monkeypatch.setattr(
        fetcher, "resolve_host", lambda hostname: ["8.8.8.8"] if hostname == "fictional.test" else ["127.0.0.1"]
    )

    def fake_request(**kwargs):
        requests.append(kwargs)
        return (
            302,
            {"location": "http://private.test/check;mode=strict"},
            [],
            "http://private.test/check;mode=strict",
            None,
        )

    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_request)
    with pytest.raises(fetcher.FetchError, match="Blocked non-public"):
        fetcher.collect("http://fictional.test/start")
    assert len(requests) == 1


@pytest.mark.parametrize(
    ("base", "location", "expected"),
    [
        ("http://fictional.test/a/base;?old", ";", "http://fictional.test/a/;"),
        ("http://fictional.test/a/base;?old", ";mode=strict", "http://fictional.test/a/;mode=strict"),
        ("http://fictional.test/a/base;?old", "?next", "http://fictional.test/a/base;?next"),
        ("http://fictional.test/a/base;?old", "#part", "http://fictional.test/a/base;?old#part"),
        ("http://fictional.test/a/base;?old", "../next;", "http://fictional.test/next;"),
        ("http://fictional.test/a/base;?old", "x;v/../next;", "http://fictional.test/a/next;"),
        (
            "http://fictional.test/a/base;?old",
            "x%3B;y%253B?q=%3B;%25#%3b;",
            "http://fictional.test/a/x%3B;y%253B?q=%3B;%25#%3b;",
        ),
        ("http://fictional.test/a/base;?old", "//second.test/check;", "http://second.test/check;"),
        ("http://fictional.test/a/base;?old", "https://second.test/check;", "https://second.test/check;"),
    ],
)
def test_redirect_resolution_preserves_opaque_path_and_encoded_values(base, location, expected):
    assert fetcher._redirect_target(base, location) == expected
