"""Deterministic HTTP, cookie, redirect, and TLS evaluation rules."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from http_security_auditor.models import (
    SEVERITY_DEDUCTION,
    SEVERITY_ORDER,
    AuditReport,
    CookieRecord,
    Finding,
    Grade,
    HttpSnapshot,
    IssuedCookie,
)

HSTS_MIN_MAX_AGE = 31_536_000
CERT_EXPIRY_WARN_DAYS = 30
VERSION_IN_SERVER = re.compile(r"\d+\.\d+")
TLS_VERSION_RANK = {
    "sslv2": 0,
    "sslv3": 1,
    "tlsv1": 2,
    "tlsv1.0": 2,
    "tlsv1.1": 3,
    "tlsv1.2": 4,
    "tlsv1.3": 5,
}


def grade_for_score(score: int) -> Grade:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def score_findings(findings: list[Finding]) -> int:
    deduction = sum(SEVERITY_DEDUCTION[finding.severity] for finding in findings)
    return max(0, 100 - deduction)


def parse_set_cookie(raw: str) -> CookieRecord:
    parts = [part.strip() for part in raw.split(";") if part.strip()]
    name = ""
    if parts:
        name = parts[0].split("=", 1)[0].strip()
    secure = False
    httponly = False
    samesite: str | None = None
    for attribute in parts[1:]:
        if "=" in attribute:
            key, value = attribute.split("=", 1)
            key = key.strip().lower()
            value = value.strip()
        else:
            key = attribute.strip().lower()
            value = ""
        if key == "secure":
            secure = True
        elif key == "httponly":
            httponly = True
        elif key == "samesite":
            samesite = value
    return CookieRecord(
        name=name or "(unnamed)",
        raw=raw,
        secure=secure,
        httponly=httponly,
        samesite=samesite,
    )


def parse_hsts(value: str) -> tuple[int | None, bool]:
    max_age: int | None = None
    include_subdomains = False
    for part in value.split(";"):
        token = part.strip()
        if not token:
            continue
        lowered = token.lower()
        if lowered.startswith("max-age"):
            _, _, raw_age = token.partition("=")
            raw_age = raw_age.strip().strip('"')
            try:
                max_age = int(raw_age)
            except ValueError:
                max_age = None
        elif lowered == "includesubdomains":
            include_subdomains = True
    return max_age, include_subdomains


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_directive in value.split(";"):
        tokens = raw_directive.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def _csp_sources(directives: dict[str, list[str]], name: str) -> list[str] | None:
    if name not in directives:
        return None
    return [source.lower() for source in directives[name]]


def _has_csp_token(sources: list[str] | None, token: str) -> bool:
    if sources is None:
        return False
    needle = token.lower().strip("'")
    quoted = "'" + needle + "'"
    return any(source in (needle, quoted) for source in sources)


def _is_unrestricted_frame_source(source: str) -> bool:
    """Return True when a frame-ancestors source allows arbitrary framing."""
    token = source.strip().lower()
    if token in {"*", "http:", "https:", "http://*", "https://*", "*:*"}:
        return True
    # Scheme-only sources such as "http:" / "https:" / "ws:" allow every host.
    if token.endswith(":") and "://" not in token:
        scheme = token[:-1]
        if scheme and scheme.replace("+", "").replace("-", "").replace(".", "").isalnum():
            return True
    return False


def csp_frame_ancestors_protect(frame_ancestors: list[str] | None) -> bool:
    """Return True when CSP frame-ancestors actually restricts who may frame the page."""
    if not frame_ancestors:
        return False
    sources = [source.lower() for source in frame_ancestors]
    return not any(_is_unrestricted_frame_source(source) for source in sources)


def _finding(
    finding_id: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    remediation: str,
    evidence: str = "",
) -> Finding:
    return Finding(
        id=finding_id,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        category=category,
        description=description,
        remediation=remediation,
        evidence=evidence,
    )


def evaluate_redirects(snapshot: HttpSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    requested = urlparse(snapshot.requested_url)
    final = urlparse(snapshot.final_url)
    chain = snapshot.redirect_chain

    if requested.scheme == "http":
        upgraded = final.scheme == "https"
        first_redirect = chain[0] if chain else None
        if not upgraded:
            findings.append(
                _finding(
                    "https.missing",
                    "Site is not served over HTTPS",
                    "critical",
                    "transport",
                    "The requested HTTP URL did not finish on HTTPS, so traffic can be read or modified in transit.",
                    "Serve the site exclusively over HTTPS and redirect every HTTP URL to the matching HTTPS URL.",
                    evidence=snapshot.final_url,
                )
            )
        elif first_redirect is not None and first_redirect.status not in {301, 308}:
            findings.append(
                _finding(
                    "https.redirect-status",
                    "HTTP to HTTPS redirect is not permanent",
                    "high",
                    "transport",
                    (
                        f"The first redirect used status {first_redirect.status}. "
                        "Permanent 301 or 308 redirects are required so clients and caches upgrade reliably."
                    ),
                    "Redirect HTTP to HTTPS with a 301 or 308 response and a Location header that uses https://.",
                    evidence=f"{first_redirect.url} -> {first_redirect.status} {first_redirect.location}",
                )
            )

    for index, hop in enumerate(chain):
        hop_scheme = urlparse(hop.url).scheme
        next_url = hop.location or ""
        next_scheme = urlparse(next_url).scheme if next_url else ""
        if hop_scheme == "https" and next_scheme == "http":
            findings.append(
                _finding(
                    "https.downgrade",
                    "Redirect chain downgrades from HTTPS to HTTP",
                    "critical",
                    "transport",
                    "An HTTPS response redirected the client to an HTTP URL, exposing the next request.",
                    "Keep every hop on HTTPS and never emit Location headers that use http://.",
                    evidence=f"{hop.url} -> {next_url}",
                )
            )
        if index > 0 and hop_scheme == "http" and requested.scheme == "https":
            findings.append(
                _finding(
                    "https.insecure-hop",
                    "Redirect chain includes an insecure HTTP hop",
                    "high",
                    "transport",
                    "After starting on HTTPS, the client was sent through an HTTP URL.",
                    "Remove HTTP hops from the redirect chain and issue HTTPS locations only.",
                    evidence=hop.url,
                )
            )

    if final.scheme == "http" and requested.scheme == "https":
        findings.append(
            _finding(
                "https.final-insecure",
                "HTTPS request finished on HTTP",
                "critical",
                "transport",
                "The final URL uses HTTP even though the audit started on HTTPS.",
                "Terminate the redirect chain on HTTPS and enable HSTS on the HTTPS origin.",
                evidence=snapshot.final_url,
            )
        )
    return findings


def evaluate_headers(snapshot: HttpSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    final_https = urlparse(snapshot.final_url).scheme == "https"

    hsts = snapshot.header("strict-transport-security")
    if final_https:
        if not hsts:
            findings.append(
                _finding(
                    "hsts.missing",
                    "Strict-Transport-Security header is missing",
                    "high",
                    "headers",
                    "Without HSTS, browsers may still attempt HTTP on later visits.",
                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
                )
            )
        else:
            max_age, include_subdomains = parse_hsts(hsts)
            if max_age is None or max_age < HSTS_MIN_MAX_AGE:
                findings.append(
                    _finding(
                        "hsts.max-age",
                        "HSTS max-age is missing or shorter than one year",
                        "medium",
                        "headers",
                        f"HSTS max-age must be at least {HSTS_MIN_MAX_AGE} seconds.",
                        "Set max-age to 31536000 or greater.",
                        evidence=hsts,
                    )
                )
            if not include_subdomains:
                findings.append(
                    _finding(
                        "hsts.include-subdomains",
                        "HSTS does not include includeSubDomains",
                        "low",
                        "headers",
                        "Subdomains can still be reached over HTTP without includeSubDomains.",
                        "Add includeSubDomains to the Strict-Transport-Security header.",
                        evidence=hsts,
                    )
                )

    csp = snapshot.header("content-security-policy")
    directives: dict[str, list[str]] = parse_csp(csp) if csp else {}
    if not csp:
        findings.append(
            _finding(
                "csp.missing",
                "Content-Security-Policy header is missing",
                "high",
                "headers",
                "A CSP reduces the impact of XSS by restricting script and resource origins.",
                "Deploy a Content-Security-Policy that defaults to 'self' and avoids unsafe script sources.",
            )
        )
    else:
        script_src = _csp_sources(directives, "script-src")
        default_src = _csp_sources(directives, "default-src")
        inspected = [("script-src", script_src), ("default-src", default_src)]
        for directive_name, sources in inspected:
            if sources is None:
                continue
            if _has_csp_token(sources, "'unsafe-inline'") or _has_csp_token(sources, "unsafe-inline"):
                findings.append(
                    _finding(
                        f"csp.unsafe-inline.{directive_name}",
                        f"CSP {directive_name} allows unsafe-inline",
                        "medium",
                        "headers",
                        "unsafe-inline permits inline script execution and weakens XSS protection.",
                        "Remove 'unsafe-inline' and use nonces or hashes for required inline scripts.",
                        evidence=csp,
                    )
                )
            if _has_csp_token(sources, "'unsafe-eval'") or _has_csp_token(sources, "unsafe-eval"):
                findings.append(
                    _finding(
                        f"csp.unsafe-eval.{directive_name}",
                        f"CSP {directive_name} allows unsafe-eval",
                        "medium",
                        "headers",
                        "unsafe-eval permits eval-like APIs that are frequently abused by XSS payloads.",
                        "Remove 'unsafe-eval' and rewrite code that depends on eval or Function constructors.",
                        evidence=csp,
                    )
                )
            if "*" in sources:
                findings.append(
                    _finding(
                        f"csp.wildcard.{directive_name}",
                        f"CSP {directive_name} allows wildcard *",
                        "high",
                        "headers",
                        "A wildcard source lets scripts load from any origin.",
                        "Replace * with an explicit allow-list of trusted script origins.",
                        evidence=csp,
                    )
                )

    xcto = snapshot.header("x-content-type-options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        findings.append(
            _finding(
                "xcto.missing",
                "X-Content-Type-Options is missing or not nosniff",
                "medium",
                "headers",
                "Without nosniff, browsers may MIME-sniff responses and execute unexpected content.",
                "Send X-Content-Type-Options: nosniff on all responses.",
                evidence=xcto or "",
            )
        )

    xfo = snapshot.header("x-frame-options")
    frame_ancestors = directives.get("frame-ancestors")
    xfo_ok = xfo is not None and xfo.strip().upper() in {"DENY", "SAMEORIGIN"}
    csp_frame_ok = csp_frame_ancestors_protect(frame_ancestors)
    if not xfo_ok and not csp_frame_ok:
        evidence = xfo or ""
        description = "Neither X-Frame-Options DENY/SAMEORIGIN nor CSP frame-ancestors is present."
        if frame_ancestors:
            evidence = "frame-ancestors " + " ".join(frame_ancestors)
            description = (
                "CSP frame-ancestors is present but does not restrict framing "
                "(wildcard * or scheme-only sources such as http:/https: allow any origin)."
            )
        findings.append(
            _finding(
                "xfo.missing",
                "Clickjacking protection is missing",
                "medium",
                "headers",
                description,
                (
                    "Send X-Frame-Options: DENY or SAMEORIGIN, or set CSP frame-ancestors "
                    "to 'none', 'self', or an explicit origin allowlist."
                ),
                evidence=evidence,
            )
        )

    if not snapshot.header("referrer-policy"):
        findings.append(
            _finding(
                "referrer.missing",
                "Referrer-Policy header is missing",
                "low",
                "headers",
                "A missing Referrer-Policy can leak full URLs to third parties.",
                "Send Referrer-Policy: strict-origin-when-cross-origin or a stricter policy.",
            )
        )

    if not snapshot.header("permissions-policy"):
        findings.append(
            _finding(
                "permissions.missing",
                "Permissions-Policy header is missing",
                "low",
                "headers",
                "Permissions-Policy restricts powerful browser features such as camera and geolocation.",
                (
                    "Send a Permissions-Policy that disables unused features, "
                    "for example camera=(), microphone=(), geolocation=()."
                ),
            )
        )

    server = snapshot.header("server")
    if server and VERSION_IN_SERVER.search(server):
        findings.append(
            _finding(
                "info.server-version",
                "Server header discloses a version number",
                "low",
                "headers",
                "Versioned Server banners help attackers fingerprint vulnerable software.",
                "Remove version tokens from the Server header or omit the header.",
                evidence=server,
            )
        )

    powered = snapshot.header("x-powered-by")
    if powered:
        findings.append(
            _finding(
                "info.x-powered-by",
                "X-Powered-By header is present",
                "low",
                "headers",
                "X-Powered-By discloses application framework details.",
                "Disable the X-Powered-By header in the application server or framework.",
                evidence=powered,
            )
        )
    return findings


def _issued_cookies(snapshot: HttpSnapshot) -> list[IssuedCookie]:
    if snapshot.issued_cookies:
        return list(snapshot.issued_cookies)
    return [IssuedCookie(raw=raw, url=snapshot.final_url) for raw in snapshot.set_cookies]


def evaluate_cookies(snapshot: HttpSnapshot) -> tuple[list[CookieRecord], list[Finding]]:
    issued = _issued_cookies(snapshot)
    cookies = [parse_set_cookie(item.raw) for item in issued]
    findings: list[Finding] = []
    for cookie, origin in zip(cookies, issued, strict=True):
        prefix = f"cookie.{cookie.name}"
        issued_https = urlparse(origin.url).scheme == "https"
        if issued_https and not cookie.secure:
            findings.append(
                _finding(
                    f"{prefix}.secure",
                    f"Cookie {cookie.name} is missing the Secure flag",
                    "high",
                    "cookies",
                    "Cookies without Secure can be sent over HTTP and intercepted.",
                    f"Set the Secure attribute on cookie {cookie.name}.",
                    evidence=cookie.raw,
                )
            )
        if not cookie.httponly:
            findings.append(
                _finding(
                    f"{prefix}.httponly",
                    f"Cookie {cookie.name} is missing the HttpOnly flag",
                    "medium",
                    "cookies",
                    "Cookies without HttpOnly are readable from JavaScript and easier to steal via XSS.",
                    f"Set the HttpOnly attribute on cookie {cookie.name}.",
                    evidence=cookie.raw,
                )
            )
        if not cookie.samesite:
            findings.append(
                _finding(
                    f"{prefix}.samesite",
                    f"Cookie {cookie.name} is missing SameSite",
                    "low",
                    "cookies",
                    "Without SameSite, browsers may send the cookie on cross-site requests.",
                    f"Set SameSite=Lax or SameSite=Strict on cookie {cookie.name}.",
                    evidence=cookie.raw,
                )
            )
        elif cookie.samesite.lower() == "none" and not cookie.secure:
            findings.append(
                _finding(
                    f"{prefix}.samesite-none",
                    f"Cookie {cookie.name} uses SameSite=None without Secure",
                    "high",
                    "cookies",
                    "SameSite=None cookies are rejected or unsafe unless Secure is also set.",
                    f"Add the Secure attribute to cookie {cookie.name} or stop using SameSite=None.",
                    evidence=cookie.raw,
                )
            )
    return cookies, findings


def _protocol_rank(protocol: str | None) -> int | None:
    if not protocol:
        return None
    return TLS_VERSION_RANK.get(protocol.strip().lower())


def evaluate_tls(snapshot: HttpSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    if urlparse(snapshot.final_url).scheme != "https":
        return findings
    tls = snapshot.tls
    if tls is None:
        findings.append(
            _finding(
                "tls.missing",
                "TLS details could not be collected",
                "high",
                "tls",
                "The final URL is HTTPS but no TLS handshake information was recorded.",
                "Confirm the origin completes a TLS handshake and presents a certificate.",
            )
        )
        return findings

    rank = _protocol_rank(tls.protocol)
    if rank is None or rank < TLS_VERSION_RANK["tlsv1.2"]:
        findings.append(
            _finding(
                "tls.protocol",
                "TLS protocol is older than TLS 1.2",
                "critical",
                "tls",
                f"Negotiated protocol {tls.protocol or 'unknown'} is below TLS 1.2.",
                "Disable TLS 1.1 and earlier. Require TLS 1.2 or TLS 1.3.",
                evidence=tls.protocol or "",
            )
        )

    if tls.expired or (tls.days_remaining is not None and tls.days_remaining < 0):
        findings.append(
            _finding(
                "tls.cert-expired",
                "TLS certificate is expired",
                "critical",
                "tls",
                "Clients will reject the certificate or show trust errors.",
                "Renew and deploy a currently valid certificate immediately.",
                evidence=tls.not_after or "",
            )
        )
    elif tls.days_remaining is not None and tls.days_remaining <= CERT_EXPIRY_WARN_DAYS:
        findings.append(
            _finding(
                "tls.cert-expiring",
                "TLS certificate expires within 30 days",
                "high",
                "tls",
                f"The certificate has {tls.days_remaining} day(s) remaining.",
                "Renew the certificate before it expires and automate replacement.",
                evidence=tls.not_after or "",
            )
        )

    if not tls.verified:
        findings.append(
            _finding(
                "tls.unverified",
                "TLS certificate failed verification",
                "high",
                "tls",
                tls.verification_error or "The certificate chain or hostname could not be verified.",
                "Install a certificate from a trusted CA that matches the requested hostname.",
                evidence=tls.verification_error or "",
            )
        )

    if tls.cipher:
        findings.append(
            _finding(
                "tls.cipher",
                "Negotiated TLS cipher recorded",
                "info",
                "tls",
                f"The handshake negotiated {tls.cipher}"
                + (f" ({tls.cipher_bits} bits)." if tls.cipher_bits else "."),
                "Prefer modern AEAD cipher suites offered by TLS 1.2 and TLS 1.3.",
                evidence=tls.cipher,
            )
        )

    identity_bits = []
    if tls.subject:
        identity_bits.append(f"subject={tls.subject}")
    if tls.issuer:
        identity_bits.append(f"issuer={tls.issuer}")
    if tls.sans:
        identity_bits.append("SANs=" + ", ".join(tls.sans))
    if identity_bits:
        findings.append(
            _finding(
                "tls.identity",
                "TLS certificate identity recorded",
                "info",
                "tls",
                "Certificate subject, issuer, and subject alternative names were collected for review.",
                "Confirm the certificate names match the intended hostnames and issuing CA.",
                evidence="; ".join(identity_bits),
            )
        )
    return findings


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.category, finding.id),
    )


def evaluate_snapshot(snapshot: HttpSnapshot) -> AuditReport:
    cookies, cookie_findings = evaluate_cookies(snapshot)
    findings = sort_findings(
        [
            *evaluate_redirects(snapshot),
            *evaluate_headers(snapshot),
            *cookie_findings,
            *evaluate_tls(snapshot),
        ]
    )
    score = score_findings(findings)
    return AuditReport(
        target=snapshot.requested_url,
        final_url=snapshot.final_url,
        score=score,
        grade=grade_for_score(score),
        findings=findings,
        snapshot=snapshot,
        cookies=cookies,
    )
