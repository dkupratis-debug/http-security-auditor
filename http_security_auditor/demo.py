"""Offline fictional audit profiles. These never perform network calls."""

from __future__ import annotations

from http_security_auditor.models import HttpSnapshot, RedirectHop, TlsInfo

PROFILES = ("hardened", "legacy", "misconfigured")


def _hardened() -> HttpSnapshot:
    return HttpSnapshot(
        requested_url="https://hardened.example/",
        final_url="https://hardened.example/",
        status=200,
        headers={
            "content-type": "text/html; charset=utf-8",
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=(), geolocation=()",
            "server": "hardened-edge",
        },
        set_cookies=[
            "session=demo-hardened; Path=/; Secure; HttpOnly; SameSite=Lax",
        ],
        redirect_chain=[],
        tls=TlsInfo(
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            subject="CN=hardened.example",
            issuer="CN=Demo CA",
            sans=("hardened.example", "www.hardened.example"),
            not_before="Jan  1 00:00:00 2026 GMT",
            not_after="Jan  1 00:00:00 2027 GMT",
            days_remaining=120,
            expired=False,
            verified=True,
        ),
        profile="hardened",
    )


def _legacy() -> HttpSnapshot:
    return HttpSnapshot(
        requested_url="http://legacy.example/",
        final_url="https://legacy.example/",
        status=200,
        headers={
            "content-type": "text/html",
            "strict-transport-security": "max-age=86400",
            "content-security-policy": "default-src 'self' 'unsafe-inline'",
            "x-content-type-options": "nosniff",
            "server": "Apache/2.4.41 (Ubuntu)",
            "x-powered-by": "PHP/7.4.3",
        },
        set_cookies=[
            "legacy_session=abc123; Path=/",
            "prefs=dark; Path=/; HttpOnly",
        ],
        redirect_chain=[
            RedirectHop(
                url="http://legacy.example/",
                status=302,
                location="https://legacy.example/",
            )
        ],
        tls=TlsInfo(
            protocol="TLSv1.1",
            cipher="AES128-SHA",
            cipher_bits=128,
            subject="CN=legacy.example",
            issuer="CN=Legacy Demo CA",
            sans=("legacy.example",),
            not_before="Jan  1 00:00:00 2025 GMT",
            not_after="Jan 10 00:00:00 2026 GMT",
            days_remaining=18,
            expired=False,
            verified=True,
        ),
        profile="legacy",
    )


def _misconfigured() -> HttpSnapshot:
    return HttpSnapshot(
        requested_url="http://misconfigured.example/",
        final_url="http://misconfigured.example/app",
        status=200,
        headers={
            "content-type": "text/html",
            "content-security-policy": "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'",
            "x-frame-options": "ALLOWALL",
            "server": "nginx/1.18.0",
            "x-powered-by": "Express",
        },
        set_cookies=[
            "sid=plain; Path=/",
            "tracker=1; Path=/; SameSite=None",
        ],
        redirect_chain=[
            RedirectHop(
                url="http://misconfigured.example/",
                status=302,
                location="http://misconfigured.example/app",
            )
        ],
        tls=None,
        profile="misconfigured",
    )


_BUILDERS = {
    "hardened": _hardened,
    "legacy": _legacy,
    "misconfigured": _misconfigured,
}


def load_profile(name: str) -> HttpSnapshot:
    try:
        builder = _BUILDERS[name]
    except KeyError as exc:
        known = ", ".join(PROFILES)
        raise ValueError(f"Unknown demo profile {name!r}. Choose one of: {known}.") from exc
    return builder()
