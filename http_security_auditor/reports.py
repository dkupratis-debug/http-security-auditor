"""Report renderers: text, JSON, Markdown, HTML, and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
from collections.abc import Callable

from http_security_auditor import __version__
from http_security_auditor.models import AuditReport, Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_text(report: AuditReport) -> str:
    lines = [
        f"Target: {report.target}",
        f"Final URL: {report.final_url}",
        f"Score: {report.score}/100  Grade: {report.grade}",
        f"Findings: {len(report.findings)}",
        "",
    ]
    if not report.findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in report.findings:
        lines.append(f"[{finding.severity.upper()}] {finding.id}: {finding.title}")
        lines.append(f"  {finding.description}")
        lines.append(f"  Fix: {finding.remediation}")
        if finding.evidence:
            lines.append(f"  Evidence: {finding.evidence}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report: AuditReport) -> str:
    payload = {
        "tool": "http-security-auditor",
        "version": __version__,
        **report.to_dict(),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_markdown(report: AuditReport) -> str:
    lines = [
        f"# HTTP security audit: `{report.target}`",
        "",
        f"- **Final URL:** `{report.final_url}`",
        f"- **Score:** {report.score}/100",
        f"- **Grade:** {report.grade}",
        f"- **Findings:** {len(report.findings)}",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("No findings.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Severity | ID | Title | Remediation |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in report.findings:
            lines.append(
                f"| {finding.severity} | `{finding.id}` | {_md_cell(finding.title)} | {_md_cell(finding.remediation)} |"
            )
        lines.append("")
        for finding in report.findings:
            lines.append(f"### {finding.title}")
            lines.append("")
            lines.append(finding.description)
            lines.append("")
            lines.append(f"**Remediation:** {finding.remediation}")
            if finding.evidence:
                lines.append("")
                lines.append(f"**Evidence:** `{finding.evidence}`")
            lines.append("")
    snapshot = report.snapshot
    lines.extend(["## Redirect chain", ""])
    if snapshot.redirect_chain:
        for hop in snapshot.redirect_chain:
            lines.append(f"- `{hop.status}` `{hop.url}` → `{hop.location}`")
    else:
        lines.append("- No redirects.")
    lines.extend(["", "## Response headers", ""])
    if snapshot.headers:
        for key in sorted(snapshot.headers):
            lines.append(f"- `{key}`: `{snapshot.headers[key]}`")
    else:
        lines.append("- None recorded.")
    lines.append("")
    return "\n".join(lines)


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_html(report: AuditReport) -> str:
    def esc(value: object) -> str:
        return html.escape("" if value is None else str(value), quote=True)

    finding_rows = []
    for finding in report.findings:
        finding_rows.append(
            "<tr>"
            f"<td class='sev sev-{esc(finding.severity)}'>{esc(finding.severity)}</td>"
            f"<td><code>{esc(finding.id)}</code></td>"
            f"<td>{esc(finding.title)}</td>"
            f"<td>{esc(finding.description)}</td>"
            f"<td>{esc(finding.remediation)}</td>"
            f"<td><code>{esc(finding.evidence)}</code></td>"
            "</tr>"
        )
    if not finding_rows:
        finding_rows.append("<tr><td colspan='6'>No findings.</td></tr>")

    header_rows = []
    for key in sorted(report.snapshot.headers):
        header_rows.append(
            f"<tr><td><code>{esc(key)}</code></td><td><code>{esc(report.snapshot.headers[key])}</code></td></tr>"
        )
    if not header_rows:
        header_rows.append("<tr><td colspan='2'>None recorded.</td></tr>")

    cookie_rows = []
    for cookie in report.cookies:
        cookie_rows.append(
            "<tr>"
            f"<td><code>{esc(cookie.name)}</code></td>"
            f"<td>{esc(cookie.secure)}</td>"
            f"<td>{esc(cookie.httponly)}</td>"
            f"<td>{esc(cookie.samesite or '')}</td>"
            f"<td><code>{esc(cookie.raw)}</code></td>"
            "</tr>"
        )
    if not cookie_rows:
        cookie_rows.append("<tr><td colspan='5'>No Set-Cookie headers.</td></tr>")

    hop_items = []
    for hop in report.snapshot.redirect_chain:
        hop_items.append(
            f"<li><code>{esc(hop.status)}</code> {esc(hop.url)} → {esc(hop.location)}</li>"
        )
    hops_html = "<ul>" + "".join(hop_items) + "</ul>" if hop_items else "<p>No redirects.</p>"

    tls = report.snapshot.tls
    if tls is None:
        tls_html = "<p>No TLS session (final URL is not HTTPS or TLS was not collected).</p>"
    else:
        tls_html = (
            "<ul>"
            f"<li>Protocol: <code>{esc(tls.protocol)}</code></li>"
            f"<li>Cipher: <code>{esc(tls.cipher)}</code></li>"
            f"<li>Subject: <code>{esc(tls.subject)}</code></li>"
            f"<li>Issuer: <code>{esc(tls.issuer)}</code></li>"
            f"<li>SANs: <code>{esc(', '.join(tls.sans))}</code></li>"
            f"<li>Not after: <code>{esc(tls.not_after)}</code></li>"
            f"<li>Days remaining: <code>{esc(tls.days_remaining)}</code></li>"
            f"<li>Verified: <code>{esc(tls.verified)}</code></li>"
            "</ul>"
        )

    grade_class = f"grade-{esc(report.grade)}"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HTTP security audit: {esc(report.target)}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #111827;
      --text: #e5e7eb;
      --muted: #94a3b8;
      --line: #1f2937;
      --accent: #38bdf8;
    }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    main {{
      max-width: 1100px;
      margin: 0 auto;
      padding: 2rem 1.25rem 3rem;
    }}
    h1, h2 {{ margin: 0 0 0.75rem; }}
    p, li {{ color: var(--text); }}
    .muted {{ color: var(--muted); }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 0.75rem;
      margin: 1.25rem 0 2rem;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 1rem;
    }}
    .grade {{ font-size: 2rem; font-weight: 700; }}
    .grade-A {{ color: #4ade80; }}
    .grade-B {{ color: #a3e635; }}
    .grade-C {{ color: #facc15; }}
    .grade-D {{ color: #fb923c; }}
    .grade-F {{ color: #f87171; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--line);
      margin-bottom: 1.5rem;
    }}
    th, td {{
      border-bottom: 1px solid var(--line);
      text-align: left;
      vertical-align: top;
      padding: 0.6rem 0.7rem;
      font-size: 0.92rem;
    }}
    th {{ color: var(--muted); font-weight: 600; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .sev-critical {{ color: #f87171; }}
    .sev-high {{ color: #fb923c; }}
    .sev-medium {{ color: #facc15; }}
    .sev-low {{ color: #93c5fd; }}
    .sev-info {{ color: #94a3b8; }}
    footer {{ color: var(--muted); font-size: 0.85rem; }}
  </style>
</head>
<body>
  <main>
    <h1>HTTP security audit</h1>
    <p class="muted">Defensive report generated by http-security-auditor {esc(__version__)}</p>
    <div class="cards">
      <div class="card"><div class="muted">Score</div><div class="grade">{esc(report.score)}/100</div></div>
      <div class="card"><div class="muted">Grade</div><div class="grade {grade_class}">{esc(report.grade)}</div></div>
      <div class="card"><div class="muted">Findings</div><div class="grade">{esc(len(report.findings))}</div></div>
    </div>
    <p><strong>Target:</strong> <code>{esc(report.target)}</code></p>
    <p><strong>Final URL:</strong> <code>{esc(report.final_url)}</code></p>
    <h2>Findings</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>ID</th><th>Title</th><th>Description</th><th>Remediation</th><th>Evidence</th>
        </tr>
      </thead>
      <tbody>
        {''.join(finding_rows)}
      </tbody>
    </table>
    <h2>Redirect chain</h2>
    {hops_html}
    <h2>TLS posture</h2>
    {tls_html}
    <h2>Cookies</h2>
    <table>
      <thead>
        <tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Raw</th></tr>
      </thead>
      <tbody>
        {''.join(cookie_rows)}
      </tbody>
    </table>
    <h2>Response headers</h2>
    <table>
      <thead><tr><th>Header</th><th>Value</th></tr></thead>
      <tbody>
        {''.join(header_rows)}
      </tbody>
    </table>
    <footer>Authorized defensive use only. Header values are HTML-escaped.</footer>
  </main>
</body>
</html>
"""


def render_sarif(report: AuditReport) -> str:
    rules: dict[str, Finding] = {}
    results = []
    for finding in report.findings:
        rules.setdefault(finding.id, finding)
        results.append(
            {
                "ruleId": finding.id,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.final_url},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "category": finding.category,
                    "remediation": finding.remediation,
                    "evidence": finding.evidence,
                    "score": report.score,
                    "grade": report.grade,
                },
            }
        )
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "http-security-auditor",
                        "version": __version__,
                        "informationUri": "https://github.com/dkupratis-debug/http-security-auditor",
                        "rules": [
                            {
                                "id": finding.id,
                                "name": finding.id.replace(".", "_"),
                                "shortDescription": {"text": finding.title},
                                "fullDescription": {"text": finding.description},
                                "help": {"text": finding.remediation},
                                "defaultConfiguration": {
                                    "level": SARIF_LEVEL[finding.severity]
                                },
                                "properties": {
                                    "severity": finding.severity,
                                    "category": finding.category,
                                },
                            }
                            for finding in rules.values()
                        ],
                    }
                },
                "results": results,
                "properties": {
                    "target": report.target,
                    "finalUrl": report.final_url,
                    "score": report.score,
                    "grade": report.grade,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


RENDERERS: dict[str, Callable[[AuditReport], str]] = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "html": render_html,
    "sarif": render_sarif,
}


def render(report: AuditReport, fmt: str) -> str:
    try:
        renderer = RENDERERS[fmt]
    except KeyError as exc:
        raise ValueError(f"Unknown report format: {fmt}") from exc
    return renderer(report)
