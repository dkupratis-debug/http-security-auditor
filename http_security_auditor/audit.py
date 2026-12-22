"""High-level audit orchestration for live fetches and offline snapshots."""

from __future__ import annotations

from http_security_auditor.fetcher import FetchError, collect
from http_security_auditor.models import AuditReport, HttpSnapshot
from http_security_auditor.rules import evaluate_snapshot


def audit_snapshot(snapshot: HttpSnapshot) -> AuditReport:
    """Evaluate an already collected snapshot with deterministic rules."""
    return evaluate_snapshot(snapshot)


def audit_url(
    url: str,
    *,
    timeout: float = 5.0,
    max_redirects: int = 5,
    allow_private_ips: bool = False,
) -> AuditReport:
    """Collect headers and TLS posture for ``url`` and evaluate them."""
    snapshot = collect(
        url,
        timeout=timeout,
        max_redirects=max_redirects,
        allow_private_ips=allow_private_ips,
    )
    return evaluate_snapshot(snapshot)


__all__ = ["FetchError", "audit_snapshot", "audit_url"]
