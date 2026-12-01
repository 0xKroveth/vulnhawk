"""A deliberately-vulnerable local HTTP server used as a test fixture.

Runs on 127.0.0.1 so tests exercise the real HTTP path, crawler and checks
without ever touching an external host. Each route models one vulnerability
class so the corresponding check has something to detect.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import pytest

# Seconds the fixture blocks for when it sees a time-based payload. Tests patch
# the checks' MARGIN below this so detection fires quickly.
SLEEP_SECONDS = 2.0


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test output
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path

        if path == "/":
            # Reflect any Origin header -> vulnerable CORS.
            origin = self.headers.get("Origin")
            extra = {}
            if origin:
                extra["Access-Control-Allow-Origin"] = origin
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(200, """
                <html><body>
                  <!-- Internal host: 10.0.0.5 -->
                  <a href="/search?q=hello">search</a>
                  <a href="/item?id=1">item</a>
                  <a href="/file?name=readme.txt">file</a>
                  <a href="/go?url=/home">go</a>
                  <a href="/ping?host=localhost">ping</a>
                  <a href="/user?id=1">user</a>
                  <a href="/greet?name=guest">greet</a>
                  <form action="/login" method="post">
                    <input name="user"><input name="pass">
                  </form>
                  <form action="/upload" method="post" enctype="multipart/form-data">
                    <input type="file" name="avatar"><input name="submit">
                  </form>
                </body></html>""", set_cookie=True, extra_headers=extra)

        elif path == "/search":  # reflected XSS
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Results for {q}</body></html>")

        elif path == "/item":  # error-based SQLi
            val = qs.get("id", [""])[0]
            if "'" in val:
                self._send(200, "<html>You have an error in your SQL syntax; near</html>")
            else:
                self._send(200, "<html>Item 1</html>")

        elif path == "/file":  # path traversal / LFI
            name = qs.get("name", [""])[0]
            if "etc/passwd" in name:
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n")
            else:
                self._send(200, "<html>file contents</html>")

        elif path == "/go":  # open redirect
            url = qs.get("url", [""])[0]
            self.send_response(302)
            self.send_header("Location", url)
            self.end_headers()

        elif path == "/ping":  # command injection (time-based)
            host = qs.get("host", [""])[0]
            if "sleep" in host or "ping -n" in host:
                time.sleep(SLEEP_SECONDS)
            self._send(200, f"<html>pinged {host}</html>")

        elif path == "/user":  # blind SQLi (boolean + time)
            raw = qs.get("id", [""])[0]
            if any(k in raw for k in ("SLEEP", "pg_sleep", "WAITFOR")):
                time.sleep(SLEEP_SECONDS)
                self._send(200, "<html>user profile: full record here padded padded</html>")
            elif "1=2" in raw or '"1"="2' in raw or "'1'='2" in raw:
                self._send(200, "<html>no user</html>")  # FALSE: short
            else:
                self._send(200, "<html>user profile: full record here padded padded</html>")

        elif path == "/greet":  # SSTI (arithmetic evaluated server-side)
            name = qs.get("name", [""])[0]
            m = re.search(r"(\d+)\s*\*\s*(\d+)", name)
            if m:
                name = str(int(m.group(1)) * int(m.group(2)))
            self._send(200, f"<html>Hello {name}</html>")

        elif path == "/.env":  # info disclosure
            self._send(200, "SECRET_KEY=exposed")

        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = parse_qs(self.rfile.read(length).decode())
        if self.path == "/login":
            user = data.get("user", [""])[0]
            if "'" in user or '"' in user:          # error-based SQLi on POST field
                self._send(200, "<html>You have an error in your SQL syntax; near</html>")
            else:                                     # reflected XSS on POST field
                self._send(200, f"<html>Welcome {user}</html>")
        else:
            self._send(200, "<html>ok</html>")

    def _send(self, code: int, body: str, set_cookie: bool = False,
              extra_headers: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TestServer/1.2.3")
        if set_cookie:
            self.send_header("Set-Cookie", "session=abc123")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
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


@pytest.fixture(scope="session")
def vh():
    """Load the single-file tool as an importable module named 'vh'."""
    path = Path(__file__).resolve().parent.parent / "vulnhawk.py"
    spec = importlib.util.spec_from_file_location("vh", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["vh"] = module      # needed so dataclasses resolve __module__
    spec.loader.exec_module(module)
    module.DELAY = 0.0              # no throttling in tests
    return module
