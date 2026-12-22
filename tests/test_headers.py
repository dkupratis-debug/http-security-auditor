"""Security header, CSP, HSTS, cookie, and info-leak checks."""

from __future__ import annotations

from http_security_auditor.audit import audit_snapshot
from http_security_auditor.rules import parse_hsts, parse_set_cookie

from tests.conftest import hardened_headers, make_snapshot


def _ids(snapshot) -> set[str]:
    return {finding.id for finding in audit_snapshot(snapshot).findings}


def test_hardened_headers_have_no_header_failures() -> None:
    report = audit_snapshot(make_snapshot())
    header_failures = [
        finding
        for finding in report.findings
        if finding.category == "headers" and finding.severity != "info"
    ]
    assert header_failures == []
    assert report.score == 100
    assert report.grade == "A"


def test_missing_security_headers_are_reported() -> None:
    snapshot = make_snapshot(headers={"server": "edge"})
    ids = _ids(snapshot)
    assert "hsts.missing" in ids
    assert "csp.missing" in ids
    assert "xcto.missing" in ids
    assert "xfo.missing" in ids
    assert "referrer.missing" in ids
    assert "permissions.missing" in ids


def test_hsts_max_age_and_subdomains() -> None:
    headers = hardened_headers()
    headers["strict-transport-security"] = "max-age=600"
    ids = _ids(make_snapshot(headers=headers))
    assert "hsts.max-age" in ids
    assert "hsts.include-subdomains" in ids
    max_age, include = parse_hsts("max-age=31536000; includeSubDomains")
    assert max_age == 31536000
    assert include is True


def test_csp_unsafe_and_wildcard_tokens() -> None:
    headers = hardened_headers()
    headers["content-security-policy"] = (
        "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'"
    )
    ids = _ids(make_snapshot(headers=headers))
    assert "csp.unsafe-inline.script-src" in ids
    assert "csp.unsafe-eval.script-src" in ids
    assert "csp.wildcard.script-src" in ids
    assert "csp.wildcard.default-src" in ids


def test_csp_frame_ancestors_covers_missing_xfo() -> None:
    headers = hardened_headers()
    headers.pop("x-frame-options")
    headers["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
    ids = _ids(make_snapshot(headers=headers))
    assert "xfo.missing" not in ids


def test_xcto_must_be_nosniff() -> None:
    headers = hardened_headers()
    headers["x-content-type-options"] = "sniff"
    assert "xcto.missing" in _ids(make_snapshot(headers=headers))


def test_info_leak_headers() -> None:
    headers = hardened_headers()
    headers["server"] = "nginx/1.18.0"
    headers["x-powered-by"] = "Express"
    ids = _ids(make_snapshot(headers=headers))
    assert "info.server-version" in ids
    assert "info.x-powered-by" in ids


def test_multi_set_cookie_parsing_and_flags() -> None:
    cookies = [
        "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
        "prefs=dark; Path=/",
        "cross=1; Path=/; SameSite=None",
    ]
    parsed = [parse_set_cookie(raw) for raw in cookies]
    assert [cookie.name for cookie in parsed] == ["session", "prefs", "cross"]
    assert parsed[0].secure and parsed[0].httponly and parsed[0].samesite == "Lax"
    report = audit_snapshot(make_snapshot(set_cookies=cookies))
    ids = {finding.id for finding in report.findings}
    assert "cookie.prefs.secure" in ids
    assert "cookie.prefs.httponly" in ids
    assert "cookie.prefs.samesite" in ids
    assert "cookie.cross.secure" in ids
    assert "cookie.cross.samesite-none" in ids
    assert "cookie.session.secure" not in ids
