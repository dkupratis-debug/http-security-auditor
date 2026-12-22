"""Shared dataclasses for collected evidence and audit results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]
Grade = Literal["A", "B", "C", "D", "F"]

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

SEVERITY_DEDUCTION: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}


@dataclass(frozen=True)
class Finding:
    """A single deterministic audit finding."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RedirectHop:
    url: str
    status: int
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CookieRecord:
    name: str
    raw: str
    secure: bool
    httponly: bool
    samesite: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IssuedCookie:
    """A Set-Cookie value together with the URL/scheme that issued it."""

    raw: str
    url: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TlsInfo:
    protocol: str | None
    cipher: str | None
    cipher_bits: int | None
    subject: str | None
    issuer: str | None
    sans: tuple[str, ...]
    not_before: str | None
    not_after: str | None
    days_remaining: int | None
    expired: bool
    verified: bool
    verification_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sans"] = list(self.sans)
        return data


@dataclass
class HttpSnapshot:
    """Headers-only collection result used by the auditor and demo profiles."""

    requested_url: str
    final_url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str] = field(default_factory=list)
    issued_cookies: list[IssuedCookie] = field(default_factory=list)
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    tls: TlsInfo | None = None
    profile: str | None = None

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status": self.status,
            "headers": dict(self.headers),
            "set_cookies": list(self.set_cookies),
            "issued_cookies": [cookie.to_dict() for cookie in self.issued_cookies],
            "redirect_chain": [hop.to_dict() for hop in self.redirect_chain],
            "tls": None if self.tls is None else self.tls.to_dict(),
            "profile": self.profile,
        }


@dataclass
class AuditReport:
    target: str
    final_url: str
    score: int
    grade: Grade
    findings: list[Finding]
    snapshot: HttpSnapshot
    cookies: list[CookieRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        counts = {level: 0 for level in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return {
            "target": self.target,
            "final_url": self.final_url,
            "score": self.score,
            "grade": self.grade,
            "finding_counts": counts,
            "findings": [finding.to_dict() for finding in self.findings],
            "cookies": [cookie.to_dict() for cookie in self.cookies],
            "snapshot": self.snapshot.to_dict(),
        }
