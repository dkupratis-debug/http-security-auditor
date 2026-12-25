"""Command-line interface for live audits and offline demo reports."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from http_security_auditor.audit import audit_snapshot, audit_url
from http_security_auditor.demo import PROFILES, load_profile
from http_security_auditor.fetcher import DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT, FetchError
from http_security_auditor.models import AuditReport
from http_security_auditor.reports import RENDERERS, render

GRADE_RANK = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
FORMATS = tuple(RENDERERS)


class CliError(Exception):
    """Invalid CLI usage."""


def parse_fail_under(value: str) -> tuple[str, int | str]:
    token = value.strip()
    grade = token.upper()
    if grade in GRADE_RANK:
        return ("grade", grade)
    try:
        score = int(token)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "fail-under must be a score 0-100 or a grade A-F"
        ) from exc
    if score < 0 or score > 100:
        raise argparse.ArgumentTypeError("fail-under score must be between 0 and 100")
    return ("score", score)


def meets_threshold(report: AuditReport, fail_under: tuple[str, int | str] | None) -> bool:
    if fail_under is None:
        return True
    kind, expected = fail_under
    if kind == "score":
        return report.score >= int(expected)
    return GRADE_RANK[report.grade] >= GRADE_RANK[str(expected)]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-security-auditor",
        description=(
            "Defensive auditor for HTTP security headers, cookies, redirects, and TLS posture."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Fetch a URL and write a security report")
    audit.add_argument("url", help="Target http or https URL")
    audit.add_argument("--format", choices=FORMATS, default="text")
    audit.add_argument("--output", help="Write the report to FILE instead of stdout")
    audit.add_argument(
        "--fail-under",
        type=parse_fail_under,
        help="Exit 1 when the score is below N or the grade is worse than G",
    )
    audit.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    audit.add_argument("--max-redirects", type=int, default=DEFAULT_MAX_REDIRECTS)
    audit.add_argument(
        "--allow-private-ips",
        action="store_true",
        help="Allow loopback and other non-public addresses (authorized local testing only)",
    )

    demo = sub.add_parser("demo", help="Render an offline fictional audit profile")
    demo.add_argument("--profile", choices=PROFILES, default="hardened")
    demo.add_argument("--format", choices=FORMATS, default="text")
    demo.add_argument("--output", help="Write the report to FILE instead of stdout")
    demo.add_argument(
        "--fail-under",
        type=parse_fail_under,
        help="Exit 1 when the score is below N or the grade is worse than G",
    )
    return parser


def _write_report(report: AuditReport, fmt: str, output: str | None) -> None:
    rendered = render(report, fmt)
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code in (0, None):
            return 0
        return 2

    try:
        if args.command == "demo":
            snapshot = load_profile(args.profile)
            report = audit_snapshot(snapshot)
            _write_report(report, args.format, args.output)
            if meets_threshold(report, args.fail_under):
                return 0
            return 1

        if args.command == "audit":
            if args.timeout <= 0:
                raise CliError("timeout must be greater than zero")
            if args.max_redirects < 0:
                raise CliError("max-redirects must be zero or greater")
            report = audit_url(
                args.url,
                timeout=args.timeout,
                max_redirects=args.max_redirects,
                allow_private_ips=args.allow_private_ips,
            )
            _write_report(report, args.format, args.output)
            if meets_threshold(report, args.fail_under):
                return 0
            return 1

        raise CliError("A command is required: audit or demo")
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FetchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
