"""Loopback HTTP end-to-end collection with private IPs explicitly allowed."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from http_security_auditor.audit import audit_url
from http_security_auditor.fetcher import collect


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=()")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Set-Cookie", "a=1; Path=/; HttpOnly; SameSite=Lax")
        self.send_header("Set-Cookie", "b=2; Path=/")
        self.send_header("Server", "e2e-test")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        return


def test_loopback_http_server_end_to_end() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        url = f"http://{host}:{port}/redirect"
        snapshot = collect(url, timeout=5, max_redirects=5, allow_private_ips=True)
        assert snapshot.status == 200
        assert snapshot.final_url.endswith("/final")
        assert snapshot.redirect_chain[0].status == 302
        assert snapshot.header("x-content-type-options") == "nosniff"
        assert snapshot.set_cookies == [
            "a=1; Path=/; HttpOnly; SameSite=Lax",
            "b=2; Path=/",
        ]
        report = audit_url(url, timeout=5, allow_private_ips=True)
        ids = {finding.id for finding in report.findings}
        assert "https.missing" in ids
        assert "cookie.b.httponly" in ids
        assert report.score < 100
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_real_request_and_redirect_keep_exact_semicolon_paths() -> None:
    received = []

    class ExactPathHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received.append((self.path, self.headers["Host"]))
            self.send_response(302 if self.path == "/start;mode=strict?view=full" else 200)
            if self.path == "/start;mode=strict?view=full":
                self.send_header("Location", "/final;")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A003
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), ExactPathHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        authority = f"{host}:{port}"
        snapshot = collect(f"http://{authority}/start;mode=strict?view=full", allow_private_ips=True)
        assert snapshot.final_url == f"http://{authority}/final;"
        assert received == [("/start;mode=strict?view=full", authority), ("/final;", authority)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
