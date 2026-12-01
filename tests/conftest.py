"""A deliberately-vulnerable local HTTP server used as a test fixture.

Runs on 127.0.0.1 so tests exercise the real HTTP path, crawler and checks
without ever touching an external host.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

import pytest


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test output
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(200, """
                <html><body>
                  <a href="/search?q=hello">search</a>
                  <a href="/item?id=1">item</a>
                  <form action="/login" method="post">
                    <input name="user"><input name="pass">
                  </form>
                </body></html>""", set_cookie=True)
        elif parsed.path == "/search":
            # Reflected XSS: echoes q without encoding.
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Results for {q}</body></html>")
        elif parsed.path == "/item":
            # SQLi: a quote produces a database error.
            val = qs.get("id", [""])[0]
            if "'" in val:
                self._send(200, "<html>You have an error in your SQL syntax; near</html>")
            else:
                self._send(200, "<html>Item 1</html>")
        elif parsed.path == "/.env":
            self._send(200, "SECRET_KEY=exposed")
        else:
            self._send(404, "not found")

    def _send(self, code: int, body: str, set_cookie: bool = False):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TestServer/1.2.3")
        if set_cookie:
            self.send_header("Set-Cookie", "session=abc123")
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture(scope="session")
def live_server():
    server = HTTPServer(("127.0.0.1", 0), VulnHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://{host}:{port}"
    server.shutdown()
