"""Offline demo profiles never require network access."""

from __future__ import annotations

from http_security_auditor.audit import audit_snapshot
from http_security_auditor.demo import PROFILES, load_profile


def test_demo_profiles_are_offline_and_deterministic() -> None:
    grades = {}
    for name in PROFILES:
        first = audit_snapshot(load_profile(name))
        second = audit_snapshot(load_profile(name))
        assert first.score == second.score
        assert first.grade == second.grade
        assert [finding.id for finding in first.findings] == [
            finding.id for finding in second.findings
        ]
        grades[name] = first.grade
        assert first.snapshot.profile == name
        assert name in first.target
    assert grades["hardened"] == "A"
    assert grades["misconfigured"] == "F"
