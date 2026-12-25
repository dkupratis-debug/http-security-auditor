"""CLI demo, audit, output files, and exit codes."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from http_security_auditor.cli import main


class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        return


def test_demo_default_and_profiles(capsys) -> None:
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "hardened.example" in out
    assert "Grade: A" in out

    assert main(["demo", "--profile", "legacy", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["snapshot"]["profile"] == "legacy"
    assert payload["grade"] in {"C", "D", "F"}

    assert main(["demo", "--profile", "misconfigured", "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"


def test_demo_fail_under_exit_codes(capsys) -> None:
    assert main(["demo", "--profile", "hardened", "--fail-under", "A"]) == 0
    assert "Grade: A" in capsys.readouterr().out

    assert main(["demo", "--profile", "misconfigured", "--fail-under", "B"]) == 1
    failed = capsys.readouterr().out
    assert "Grade: F" in failed
    assert "misconfigured.example" in failed

    assert main(["demo", "--profile", "hardened", "--fail-under", "Z"]) == 2


def test_demo_output_file(tmp_path: Path) -> None:
    target = tmp_path / "demo.md"
    assert main(["demo", "--profile", "hardened", "--format", "markdown", "--output", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert "hardened.example" in text
    assert text.startswith("# HTTP security audit:")


def test_invalid_arguments_exit_2() -> None:
    assert main([]) == 2
    assert main(["audit"]) == 2
    assert main(["demo", "--profile", "unknown"]) == 2
    assert main(["demo", "--fail-under", "Z"]) == 2
    assert main(["audit", "https://example.com", "--fail-under", "Z"]) == 2
    assert main(["audit", "file:///etc/passwd"]) == 2


def test_audit_private_ip_blocked_exit_2() -> None:
    assert main(["audit", "http://127.0.0.1/"]) == 2


def test_audit_fail_under_exit_codes(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _host, port = server.server_address[:2]
        url = f"http://127.0.0.1:{port}/"
        output = tmp_path / "audit.json"
        code_ok = main(
            [
                "audit",
                url,
                "--allow-private-ips",
                "--format",
                "json",
                "--output",
                str(output),
            ]
        )
        assert code_ok == 0
        payload = json.loads(output.read_text(encoding="utf-8"))
        assert payload["final_url"].startswith("http://127.0.0.1:")
        assert payload["score"] < 90

        code_fail = main(
            [
                "audit",
                url,
                "--allow-private-ips",
                "--fail-under",
                "A",
            ]
        )
        assert code_fail == 1

        code_score = main(
            [
                "audit",
                url,
                "--allow-private-ips",
                "--fail-under",
                "100",
            ]
        )
        assert code_score == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
