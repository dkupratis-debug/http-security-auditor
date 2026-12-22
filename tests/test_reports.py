"""Renderer coverage for text, JSON, Markdown, HTML, and SARIF."""

from __future__ import annotations

import json

from http_security_auditor.audit import audit_snapshot
from http_security_auditor.reports import render

from tests.conftest import make_snapshot


def _xss_report():
    headers = {
        "server": "<script>alert(1)</script>",
        "x-powered-by": "<img src=x onerror=alert(1)>",
        "content-security-policy": "default-src 'self'",
    }
    snapshot = make_snapshot(
        headers=headers,
        set_cookies=["sid=<script>alert(2)</script>; Path=/"],
    )
    return audit_snapshot(snapshot)


def test_text_renderer_includes_score_and_grade() -> None:
    report = audit_snapshot(make_snapshot())
    text = render(report, "text")
    assert "Score:" in text
    assert f"Grade: {report.grade}" in text
    assert report.target in text


def test_json_renderer_is_structured() -> None:
    report = audit_snapshot(make_snapshot())
    payload = json.loads(render(report, "json"))
    assert payload["score"] == report.score
    assert payload["grade"] == report.grade
    assert payload["target"] == report.target
    assert isinstance(payload["findings"], list)


def test_markdown_renderer_has_table() -> None:
    report = _xss_report()
    markdown = render(report, "markdown")
    assert markdown.startswith("# HTTP security audit:")
    assert "| Severity | ID | Title | Remediation |" in markdown


def test_html_renderer_escapes_untrusted_header_values() -> None:
    report = _xss_report()
    html = render(report, "html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<script>alert(2)</script>" not in html
    assert "http-security-auditor" in html
    assert "cdn." not in html.lower()


def test_sarif_is_valid_2_1_0_structure() -> None:
    report = _xss_report()
    payload = json.loads(render(report, "sarif"))
    assert payload["version"] == "2.1.0"
    assert payload["$schema"]
    assert isinstance(payload["runs"], list) and payload["runs"]
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "http-security-auditor"
    assert isinstance(driver["rules"], list)
    assert isinstance(run["results"], list)
    assert run["results"]
    result = run["results"][0]
    assert "ruleId" in result
    assert result["level"] in {"error", "warning", "note", "none"}
    assert "text" in result["message"]
