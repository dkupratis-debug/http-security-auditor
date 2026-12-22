"""Deterministic score and letter-grade thresholds."""

from __future__ import annotations

from http_security_auditor.models import Finding
from http_security_auditor.rules import grade_for_score, score_findings


def test_grade_thresholds() -> None:
    assert grade_for_score(100) == "A"
    assert grade_for_score(90) == "A"
    assert grade_for_score(89) == "B"
    assert grade_for_score(80) == "B"
    assert grade_for_score(79) == "C"
    assert grade_for_score(70) == "C"
    assert grade_for_score(69) == "D"
    assert grade_for_score(60) == "D"
    assert grade_for_score(59) == "F"
    assert grade_for_score(0) == "F"


def test_score_deductions_are_deterministic() -> None:
    findings = [
        Finding("a", "A", "critical", "tls", "d", "r"),
        Finding("b", "B", "high", "headers", "d", "r"),
        Finding("c", "C", "medium", "headers", "d", "r"),
        Finding("d", "D", "low", "headers", "d", "r"),
        Finding("e", "E", "info", "tls", "d", "r"),
    ]
    assert score_findings(findings) == 100 - 25 - 15 - 8 - 3
    assert score_findings(findings) == score_findings(list(reversed(findings)))


def test_score_floors_at_zero() -> None:
    findings = [
        Finding(str(index), "x", "critical", "tls", "d", "r") for index in range(10)
    ]
    assert score_findings(findings) == 0
