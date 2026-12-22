"""Shared snapshot helpers for offline auditor tests."""

from __future__ import annotations

from http_security_auditor.models import HttpSnapshot, RedirectHop, TlsInfo


def make_tls(**overrides: object) -> TlsInfo:
    data = {
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "subject": "CN=example.test",
        "issuer": "CN=Test CA",
        "sans": ("example.test",),
        "not_before": "Jan  1 00:00:00 2026 GMT",
        "not_after": "Jan  1 00:00:00 2027 GMT",
        "days_remaining": 90,
        "expired": False,
        "verified": True,
        "verification_error": None,
    }
    data.update(overrides)
    return TlsInfo(**data)  # type: ignore[arg-type]


def hardened_headers() -> dict[str, str]:
    return {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
        "server": "edge",
    }


def make_snapshot(**overrides: object) -> HttpSnapshot:
    data: dict[str, object] = {
        "requested_url": "https://example.test/",
        "final_url": "https://example.test/",
        "status": 200,
        "headers": hardened_headers(),
        "set_cookies": ["sid=ok; Path=/; Secure; HttpOnly; SameSite=Lax"],
        "redirect_chain": [],
        "tls": make_tls(),
        "profile": None,
    }
    data.update(overrides)
    if "redirect_chain" in overrides and overrides["redirect_chain"] is not None:
        chain = overrides["redirect_chain"]
        if chain and isinstance(chain, list) and chain and isinstance(chain[0], dict):
            data["redirect_chain"] = [RedirectHop(**hop) for hop in chain]  # type: ignore[misc]
    return HttpSnapshot(**data)  # type: ignore[arg-type]
