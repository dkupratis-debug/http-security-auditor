"""TLS protocol and certificate expiry evaluation."""

from __future__ import annotations

from http_security_auditor.audit import audit_snapshot

from tests.conftest import make_snapshot, make_tls


def _ids(tls) -> set[str]:
    return {finding.id for finding in audit_snapshot(make_snapshot(tls=tls)).findings}


def test_valid_tls_has_no_tls_failures() -> None:
    ids = _ids(make_tls())
    assert "tls.protocol" not in ids
    assert "tls.cert-expired" not in ids
    assert "tls.cert-expiring" not in ids
    assert "tls.cipher" in ids
    assert "tls.identity" in ids


def test_legacy_tls_protocol_is_critical() -> None:
    report = audit_snapshot(make_snapshot(tls=make_tls(protocol="TLSv1.1")))
    finding = next(item for item in report.findings if item.id == "tls.protocol")
    assert finding.severity == "critical"


def test_certificate_expiring_soon() -> None:
    ids = _ids(make_tls(days_remaining=30, expired=False))
    assert "tls.cert-expiring" in ids
    assert "tls.cert-expired" not in ids


def test_certificate_expired() -> None:
    report = audit_snapshot(
        make_snapshot(tls=make_tls(days_remaining=-2, expired=True, not_after="Jan  1 00:00:00 2020 GMT"))
    )
    finding = next(item for item in report.findings if item.id == "tls.cert-expired")
    assert finding.severity == "critical"


def test_tls_not_evaluated_for_http_final_url() -> None:
    snapshot = make_snapshot(
        requested_url="http://example.test/",
        final_url="http://example.test/",
        tls=None,
        headers={},
        set_cookies=[],
    )
    ids = {finding.id for finding in audit_snapshot(snapshot).findings}
    assert "tls.protocol" not in ids
    assert "https.missing" in ids
