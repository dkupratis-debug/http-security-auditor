"""Clickjacking, cookie-origin, and related rule regressions."""

from __future__ import annotations

import pytest
from http_security_auditor.audit import audit_snapshot
from http_security_auditor.models import IssuedCookie
from http_security_auditor.rules import csp_frame_ancestors_protect, parse_csp

from tests.conftest import hardened_headers, make_snapshot


def _ids(snapshot) -> set[str]:
    return {finding.id for finding in audit_snapshot(snapshot).findings}


def _headers_without_xfo(csp: str) -> dict[str, str]:
    headers = hardened_headers()
    headers.pop("x-frame-options")
    headers["content-security-policy"] = csp
    return headers


@pytest.mark.parametrize(
    "csp",
    [
        "default-src 'self'; frame-ancestors 'none'",
        "default-src 'self'; frame-ancestors 'self'",
        "default-src 'self'; frame-ancestors https://trusted.example",
        "default-src 'self'; frame-ancestors 'self' https://partner.example",
    ],
)
def test_restrictive_frame_ancestors_covers_missing_xfo(csp: str) -> None:
    ids = _ids(make_snapshot(headers=_headers_without_xfo(csp)))
    assert "xfo.missing" not in ids
    report = audit_snapshot(make_snapshot(headers=_headers_without_xfo(csp)))
    assert report.score == 100
    assert report.grade == "A"


@pytest.mark.parametrize(
    "csp",
    [
        "default-src 'self'; frame-ancestors *",
        "default-src 'self'; frame-ancestors http:",
        "default-src 'self'; frame-ancestors https:",
        "default-src 'self'; frame-ancestors http: https:",
        "default-src 'self'; frame-ancestors 'self' *",
        "default-src 'self'; frame-ancestors https://*",
    ],
)
def test_unrestricted_frame_ancestors_is_not_clickjacking_protection(csp: str) -> None:
    snapshot = make_snapshot(headers=_headers_without_xfo(csp))
    report = audit_snapshot(snapshot)
    ids = {finding.id for finding in report.findings}
    assert "xfo.missing" in ids
    assert report.score < 100
    finding = next(item for item in report.findings if item.id == "xfo.missing")
    assert "frame-ancestors" in finding.evidence


def test_frame_ancestors_none_self_and_allowlist_are_protective() -> None:
    assert csp_frame_ancestors_protect(parse_csp("frame-ancestors 'none'")["frame-ancestors"])
    assert csp_frame_ancestors_protect(parse_csp("frame-ancestors 'self'")["frame-ancestors"])
    assert csp_frame_ancestors_protect(
        parse_csp("frame-ancestors https://trusted.example")["frame-ancestors"]
    )
    assert csp_frame_ancestors_protect(None) is False
    assert csp_frame_ancestors_protect([]) is False
    assert csp_frame_ancestors_protect(["*"]) is False
    assert csp_frame_ancestors_protect(["https:"]) is False


def test_xfo_still_protects_when_frame_ancestors_is_unrestricted() -> None:
    headers = hardened_headers()
    headers["content-security-policy"] = "default-src 'self'; frame-ancestors *"
    headers["x-frame-options"] = "DENY"
    ids = _ids(make_snapshot(headers=headers))
    assert "xfo.missing" not in ids


def test_legacy_set_cookies_without_issued_cookies_still_evaluated() -> None:
    snapshot = make_snapshot(
        set_cookies=["prefs=dark; Path=/"],
        issued_cookies=[],
    )
    ids = _ids(snapshot)
    assert "cookie.prefs.secure" in ids
    assert "cookie.prefs.httponly" in ids
    assert "cookie.prefs.samesite" in ids


def test_https_issued_cookie_requires_secure_even_if_final_url_differs() -> None:
    snapshot = make_snapshot(
        requested_url="https://example.test/login",
        final_url="https://example.test/home",
        set_cookies=["session=abc; Path=/"],
        issued_cookies=[IssuedCookie(raw="session=abc; Path=/", url="https://example.test/login")],
        redirect_chain=[
            {
                "url": "https://example.test/login",
                "status": 302,
                "location": "https://example.test/home",
            }
        ],
    )
    ids = _ids(snapshot)
    assert "cookie.session.secure" in ids
    assert "cookie.session.httponly" in ids
    assert "cookie.session.samesite" in ids


def test_http_issued_cookie_uses_http_transport_context() -> None:
    snapshot = make_snapshot(
        requested_url="http://example.test/login",
        final_url="https://example.test/home",
        set_cookies=["session=abc; Path=/"],
        issued_cookies=[IssuedCookie(raw="session=abc; Path=/", url="http://example.test/login")],
        redirect_chain=[
            {
                "url": "http://example.test/login",
                "status": 302,
                "location": "https://example.test/home",
            }
        ],
        tls=make_snapshot().tls,
    )
    ids = _ids(snapshot)
    # Secure is evaluated against the issuing HTTP hop, not the final HTTPS URL.
    assert "cookie.session.secure" not in ids
    assert "cookie.session.httponly" in ids
    assert "cookie.session.samesite" in ids
