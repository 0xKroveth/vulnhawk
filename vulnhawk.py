#!/usr/bin/env python3
"""
VulnHawk - by 0xKroveth
Single-file web vulnerability scanner for AUTHORIZED security testing.

HOW TO USE
----------
1. Edit the CONFIG section below (set TARGET to the site you are allowed to test).
2. Run it:   python vulnhawk.py
   (no command-line arguments needed - everything is configured in the code)

Requirements:  pip install requests beautifulsoup4 rich

LEGAL: Scanning a system you do not own or lack written permission to test may
be illegal. Use this only on your own labs, CTFs, or engagements you are
authorized for. The author assumes no liability for misuse.
"""

from __future__ import annotations

# ======================================================================
#  CONFIG  -  edit these values, then run `python vulnhawk.py`
# ======================================================================

# The tool ASKS for the target when you run it. This value is only an optional
# default shown at the prompt (press Enter to accept it). Leave "" for no default.
TARGET = ""

# Authorization. By default the tool asks you to confirm at runtime. Set this to
# True only to skip that prompt in automation (you still must be authorized).
I_AM_AUTHORIZED = False

# Run active checks (send crafted input: SQLi, XSS, traversal, etc.).
# The tool also asks this at runtime; this is the default answer.
# False = passive only (read-only, safe).
ACTIVE = True

# Authenticated scan: extra headers / cookies applied to every request.
# e.g. HEADERS = {"Authorization": "Bearer eyJ..."}   COOKIES = {"session": "abc"}
HEADERS: dict[str, str] = {}
COOKIES: dict[str, str] = {}

# Crawl + request tuning.
MAX_PAGES = 50          # max pages to crawl
MAX_DEPTH = 3           # max crawl depth
DELAY = 0.3             # seconds between requests (be polite / low-and-slow)
TIMEOUT = 10.0          # per-request timeout
VERIFY_TLS = True       # set False to ignore TLS cert errors

# Output.
OUT_DIR = "vulnhawk-report"   # folder for report.html + report.json
DASHBOARD = True              # open interactive terminal dashboard after the scan

# ======================================================================
#  End of CONFIG. Implementation below.
# ======================================================================

import enum
import html
import json
import re
import sys
import time
from collections.abc import Iterator
from collections import deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import (urlparse, urljoin, parse_qs, urlencode, urlunparse)

try:
    import requests
    from bs4 import BeautifulSoup
    from rich.console import Console, Group
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.align import Align
    from rich.live import Live
except ImportError as e:
    sys.exit(f"Missing dependency: {e.name}. Run: pip install requests beautifulsoup4 rich")

__version__ = "0.2.0"
ACCENT = "#a855f7"
AUTHOR = "0xKroveth"
GITHUB = "https://github.com/0xKroveth"
console = Console()

HAWK = r"""
⠤⣤⣤⣤⣄⣀⣀⣀⣀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⣠⣤⠤⠤⠴⠶⠶⠶⠶
⢠⣤⣤⡄⣤⣤⣤⠄⣀⠉⣉⣙⠒⠤⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠴⠘⣉⢡⣤⡤⠐⣶⡆⢶⠀⣶⣶⡦
⣄⢻⣿⣧⠻⠇⠋⠀⠋⠀⢘⣿⢳⣦⣌⠳⠄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠞⣡⣴⣧⠻⣄⢸⣿⣿⡟⢁⡻⣸⣿⡿⠁
⠈⠃⠙⢿⣧⣙⠶⣿⣿⡷⢘⣡⣿⣿⣿⣷⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⣾⣿⣿⣿⣷⣝⡳⠶⠶⠾⣛⣵⡿⠋⠀⠀
⠀⠀⠀⠀⠉⠻⣿⣶⠂⠘⠛⠛⠛⢛⡛⠋⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠉⠛⠀⠉⠒⠛⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⢸⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⣾⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⢻⡁⠀⠀⠀⠀⠀⢸⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠘⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"""


# ----------------------------------------------------------------------
#  Findings
# ----------------------------------------------------------------------
class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass
class Finding:
    check: str
    title: str
    severity: Severity
    url: str
    description: str
    evidence: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


def grade(findings: list[Finding]) -> str:
    if not findings:
        return "A"
    worst = max(f.severity for f in findings)
    return {Severity.INFO: "A", Severity.LOW: "B", Severity.MEDIUM: "C",
            Severity.HIGH: "D", Severity.CRITICAL: "F"}[worst]


# ----------------------------------------------------------------------
#  Target + scope
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class Target:
    base_url: str
    host: str
    scheme: str

    @classmethod
    def from_url(cls, raw: str) -> "Target":
        if "://" not in raw:
            raw = "http://" + raw
        p = urlparse(raw)
        if not p.netloc:
            raise ValueError(f"Could not parse a host from: {raw!r}")
        if p.scheme not in ("http", "https"):
            raise ValueError(f"Only http/https supported, got {p.scheme!r}")
        return cls(f"{p.scheme}://{p.netloc}", p.netloc, p.scheme)

    def in_scope(self, url: str) -> bool:
        try:
            return urlparse(url).netloc == self.host
        except ValueError:
            return False

    def resolve(self, link: str) -> str:
        return urljoin(self.base_url + "/", link)


# ----------------------------------------------------------------------
#  HTTP client (rate-limited, auth-aware)
# ----------------------------------------------------------------------
class HttpClient:
    def __init__(self) -> None:
        self.session = requests.Session()
        self.session.headers["User-Agent"] = f"VulnHawk/{__version__} (+authorized-testing)"
        self.session.headers.update(HEADERS)
        self.session.cookies.update(COOKIES)
        self._last = 0.0
        self.request_count = 0

    def _throttle(self) -> None:
        wait = DELAY - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def request(self, method: str, url: str, **kw):
        self._throttle()
        self.request_count += 1
        kw.setdefault("timeout", TIMEOUT)
        kw.setdefault("verify", VERIFY_TLS)
        kw.setdefault("allow_redirects", True)
        try:
            return self.session.request(method, url, **kw)
        except requests.RequestException:
            return None

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)


def mutate_param(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    query = parse_qs(parts.query)
    query[param] = [value]
    return urlunparse(parts._replace(query=urlencode(query, doseq=True)))


# ----------------------------------------------------------------------
#  Crawler
# ----------------------------------------------------------------------
@dataclass
class Form:
    action: str
    method: str
    inputs: list[str] = field(default_factory=list)
    file_inputs: list[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    param_urls: dict[str, list[str]] = field(default_factory=dict)
    forms: list[Form] = field(default_factory=list)


class Crawler:
    def __init__(self, client: HttpClient, target: Target) -> None:
        self.client = client
        self.target = target

    def crawl(self) -> CrawlResult:
        result = CrawlResult()
        seen: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(self.target.base_url, 0)])
        while queue and len(result.pages) < MAX_PAGES:
            url, depth = queue.popleft()
            norm = url.split("#")[0]
            if norm in seen or depth > MAX_DEPTH:
                continue
            seen.add(norm)
            if not self.target.in_scope(norm):
                continue
            resp = self.client.get(norm)
            if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
                continue
            result.pages.append(norm)
            params = list(parse_qs(urlparse(norm).query).keys())
            if params:
                result.param_urls[norm] = params
            soup = BeautifulSoup(resp.text, "html.parser")
            self._forms(norm, soup, result)
            if depth < MAX_DEPTH:
                for a in soup.find_all("a", href=True):
                    link = self.target.resolve(a["href"])
                    if self.target.in_scope(link) and link.split("#")[0] not in seen:
                        queue.append((link, depth + 1))
        return result

    def _forms(self, page_url: str, soup, result: CrawlResult) -> None:
        for form in soup.find_all("form"):
            action = self.target.resolve(form.get("action") or page_url)
            if not self.target.in_scope(action):
                continue
            method = (form.get("method") or "get").lower()
            names, files = [], []
            for inp in form.find_all(("input", "textarea", "select")):
                name = inp.get("name")
                if not name:
                    continue
                names.append(name)
                if inp.name == "input" and (inp.get("type") or "").lower() == "file":
                    files.append(name)
            if names:
                result.forms.append(Form(action, method, names, files))


# ----------------------------------------------------------------------
#  Checks
# ----------------------------------------------------------------------
class Check:
    name = "check"

    def __init__(self, client: HttpClient, target: Target, crawl: CrawlResult) -> None:
        self.client, self.target, self.crawl = client, target, crawl

    def run(self) -> Iterator[Finding]:
        raise NotImplementedError


_SEC_HEADERS = {
    "content-security-policy": (Severity.MEDIUM, "Define a Content-Security-Policy."),
    "strict-transport-security": (Severity.MEDIUM, "Send HSTS to force HTTPS."),
    "x-frame-options": (Severity.LOW, "Set X-Frame-Options: DENY (clickjacking)."),
    "x-content-type-options": (Severity.LOW, "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": (Severity.INFO, "Set Referrer-Policy to limit URL leakage."),
}


class SecurityHeaders(Check):
    name = "security-headers"

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is None:
            return
        present = {k.lower() for k in resp.headers}
        for h, (sev, rem) in _SEC_HEADERS.items():
            if h not in present:
                yield Finding(self.name, f"Missing security header: {h}", sev,
                              self.target.base_url, f"The response does not set {h}.",
                              remediation=rem,
                              references=["https://owasp.org/www-project-secure-headers/"])
        if self.target.scheme == "http":
            yield Finding(self.name, "Site served over plaintext HTTP", Severity.MEDIUM,
                          self.target.base_url,
                          "Traffic is not encrypted; credentials/cookies can be sniffed.",
                          remediation="Serve over HTTPS and redirect HTTP to HTTPS.")


class CookieFlags(Check):
    name = "cookie-flags"

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is None:
            return
        for c in resp.cookies:
            flags = {k.lower() for k in c._rest.keys()}
            missing = []
            if not c.secure and self.target.scheme == "https":
                missing.append("Secure")
            if "httponly" not in flags:
                missing.append("HttpOnly")
            if "samesite" not in flags:
                missing.append("SameSite")
            if missing:
                yield Finding(self.name,
                              f"Cookie '{c.name}' missing flags: {', '.join(missing)}",
                              Severity.LOW, self.target.base_url,
                              f"Cookie '{c.name}' set without {', '.join(missing)}.",
                              evidence=f"Set-Cookie: {c.name}=...",
                              remediation="Add HttpOnly, Secure and SameSite.")


_VER_HEADERS = ("server", "x-powered-by", "x-aspnet-version")
_SENSITIVE = {
    "/.git/HEAD": ("Exposed .git directory", Severity.HIGH),
    "/.env": ("Exposed .env file", Severity.CRITICAL),
    "/.svn/entries": ("Exposed .svn directory", Severity.HIGH),
    "/backup.zip": ("Publicly accessible backup archive", Severity.HIGH),
    "/.DS_Store": ("Exposed .DS_Store", Severity.LOW),
    "/phpinfo.php": ("Exposed phpinfo() page", Severity.MEDIUM),
}


class InfoDisclosure(Check):
    name = "info-disclosure"

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is not None:
            for h in _VER_HEADERS:
                v = resp.headers.get(h)
                if v and any(ch.isdigit() for ch in v):
                    yield Finding(self.name, f"Version disclosed in '{h}' header",
                                  Severity.INFO, self.target.base_url,
                                  f"The {h} header reveals a software version.",
                                  evidence=f"{h}: {v}",
                                  remediation="Suppress or genericize version banners.")
        for path, (title, sev) in _SENSITIVE.items():
            url = self.target.base_url + path
            r = self.client.get(url)
            if r is not None and r.status_code == 200 and r.content:
                yield Finding(self.name, title, sev, url,
                              f"The path {path} is publicly reachable and returns 200.",
                              evidence=f"GET {path} -> 200 ({len(r.content)} bytes)",
                              remediation="Remove the file from the web root.")


_CSRF_HINTS = ("csrf", "token", "authenticity", "nonce", "_token", "xsrf")


class Csrf(Check):
    name = "csrf"

    def run(self) -> Iterator[Finding]:
        for form in self.crawl.forms:
            if form.method != "post":
                continue
            if not any(h in n.lower() for n in form.inputs for h in _CSRF_HINTS):
                yield Finding(self.name, "POST form without anti-CSRF token",
                              Severity.MEDIUM, form.action,
                              "A state-changing form has no recognisable CSRF token.",
                              evidence=f"action={form.action} inputs={form.inputs}",
                              remediation="Add a per-request CSRF token; set SameSite.")


class FileUpload(Check):
    name = "file-upload"

    def run(self) -> Iterator[Finding]:
        for form in self.crawl.forms:
            if form.file_inputs:
                yield Finding(self.name,
                              "File upload endpoint (review server-side validation)",
                              Severity.MEDIUM, form.action,
                              "Form accepts uploads; weak validation may allow web shells.",
                              evidence=f"action={form.action} file={form.file_inputs}",
                              remediation="Validate type by content, store outside web "
                                          "root, rename on save, cap size.")


_SQL_ERRORS = re.compile("|".join([
    r"you have an error in your sql syntax", r"warning:\s+mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated", r"pg_query\(\)",
    r"sqlite3?::", r"org\.hibernate\.exception", r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
]), re.IGNORECASE)


class SqlInjection(Check):
    name = "sql-injection"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            base = self.client.get(url)
            base_text = base.text.lower() if base is not None else ""
            for p in params:
                r = self.client.get(mutate_param(url, p, "'"))
                if r is None:
                    continue
                m = _SQL_ERRORS.search(r.text)
                if m and m.group(0).lower() not in base_text:
                    yield Finding(self.name, f"Possible SQL injection in '{p}'",
                                  Severity.HIGH, mutate_param(url, p, "'"),
                                  f"Injecting a quote into '{p}' triggered a DB error.",
                                  evidence=f"Matched signature: {m.group(0)!r}",
                                  remediation="Use parameterised queries.",
                                  references=["https://owasp.org/www-community/attacks/"
                                              "SQL_Injection"])


_BOOL_PAIRS = [("' AND '1'='1", "' AND '1'='2"),
               ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
               (" AND 1=1", " AND 1=2")]
_SQL_DELAY = 4
_SQL_MARGIN = _SQL_DELAY - 1.5
_TIME_PAYLOADS = [f"' AND SLEEP({_SQL_DELAY})-- -", f"'||pg_sleep({_SQL_DELAY})--",
                  f"'; WAITFOR DELAY '0:0:{_SQL_DELAY}'-- -", f" AND SLEEP({_SQL_DELAY})"]


class BlindSqlInjection(Check):
    name = "blind-sql-injection"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for p in params:
                f = self._boolean(url, p) or self._time(url, p)
                if f:
                    yield f

    def _boolean(self, url: str, p: str):
        base = self.client.get(mutate_param(url, p, "1"))
        if base is None:
            return None
        bl = len(base.text)
        for tp, fp in _BOOL_PAIRS:
            t = self.client.get(mutate_param(url, p, "1" + tp))
            fa = self.client.get(mutate_param(url, p, "1" + fp))
            if t is None or fa is None:
                continue
            tl, fl = len(t.text), len(fa.text)
            if abs(tl - bl) <= max(16, bl * 0.05) and abs(fl - tl) > max(16, tl * 0.10):
                return Finding(self.name, f"Possible boolean-based blind SQLi in '{p}'",
                               Severity.HIGH, mutate_param(url, p, "1" + tp),
                               f"'{p}' changes the response based on a true/false SQL "
                               "condition.",
                               evidence=f"base={bl} true={tl} false={fl}",
                               remediation="Use parameterised queries.",
                               references=["https://owasp.org/www-community/attacks/"
                                           "Blind_SQL_Injection"])
        return None

    def _time(self, url: str, p: str):
        base = self.client.get(mutate_param(url, p, "1"))
        if base is None:
            return None
        baseline = base.elapsed.total_seconds()
        for payload in _TIME_PAYLOADS:
            r = self.client.get(mutate_param(url, p, "1" + payload))
            if r is None:
                continue
            el = r.elapsed.total_seconds()
            if el >= baseline + _SQL_MARGIN:
                return Finding(self.name, f"Possible time-based blind SQLi in '{p}'",
                               Severity.HIGH, mutate_param(url, p, "1" + payload),
                               f"A SQL sleep in '{p}' delayed the response by "
                               f"~{el - baseline:.1f}s.",
                               evidence=f"baseline {baseline:.1f}s vs {el:.1f}s {payload!r}",
                               remediation="Use parameterised queries.")
        return None


_XSS_MARKER = "vhXSS9173"
_XSS_PROBE = f"<{_XSS_MARKER}>"


class ReflectedXss(Check):
    name = "reflected-xss"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for p in params:
                r = self.client.get(mutate_param(url, p, _XSS_PROBE))
                if r is not None and _XSS_PROBE in r.text:
                    yield Finding(self.name, f"Reflected input without encoding in '{p}'",
                                  Severity.HIGH, mutate_param(url, p, _XSS_PROBE),
                                  f"'{p}' is reflected with angle brackets intact.",
                                  evidence=f"Reflected marker {_XSS_PROBE!r} in body.",
                                  remediation="Context-aware output encoding + CSP.",
                                  references=["https://owasp.org/www-community/attacks/"
                                              "xss/"])


_LFI_PAYLOADS = ["../../../../../../etc/passwd",
                 "....//....//....//....//etc/passwd",
                 "../../../../../../windows/win.ini"]
_LFI_SIGS = [re.compile(r"root:.*:0:0:", re.I),
             re.compile(r"\[(fonts|extensions)\]", re.I)]


class PathTraversal(Check):
    name = "path-traversal"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for p in params:
                done = False
                for payload in _LFI_PAYLOADS:
                    if done:
                        break
                    r = self.client.get(mutate_param(url, p, payload))
                    if r is None:
                        continue
                    for sig in _LFI_SIGS:
                        m = sig.search(r.text)
                        if m:
                            done = True
                            yield Finding(self.name,
                                          f"Possible path traversal in '{p}'",
                                          Severity.HIGH, mutate_param(url, p, payload),
                                          f"A traversal payload in '{p}' returned a "
                                          "system file.",
                                          evidence=f"Matched: {m.group(0)!r}",
                                          remediation="Canonicalise paths, reject '..', "
                                                      "use an allow-list.",
                                          references=["https://owasp.org/www-community/"
                                                      "attacks/Path_Traversal"])
                            break


_REDIR_HINTS = ("url", "next", "return", "returnurl", "redirect", "dest",
                "destination", "continue", "goto", "r", "u")
_REDIR_SENTINEL = "vulnhawk-redirect-canary.example"


class OpenRedirect(Check):
    name = "open-redirect"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for p in params:
                if not self._candidate(url, p):
                    continue
                payload = f"https://{_REDIR_SENTINEL}/"
                r = self.client.get(mutate_param(url, p, payload), allow_redirects=False)
                if r is None or r.status_code not in (301, 302, 303, 307, 308):
                    continue
                loc = r.headers.get("Location", "")
                if _REDIR_SENTINEL in urlparse(loc).netloc:
                    yield Finding(self.name, f"Open redirect via '{p}'", Severity.MEDIUM,
                                  mutate_param(url, p, payload),
                                  f"'{p}' controls the redirect target (phishing risk).",
                                  evidence=f"HTTP {r.status_code}, Location: {loc}",
                                  remediation="Redirect only to an allow-list of paths.")

    def _candidate(self, url: str, p: str) -> bool:
        if p.lower() in _REDIR_HINTS:
            return True
        v = parse_qs(urlparse(url).query).get(p, [""])[0]
        return v.startswith(("http://", "https://", "//", "/"))


_CMD_DELAY = 4
_CMD_MARGIN = _CMD_DELAY - 1.5
_CMD_PAYLOADS = [f"; sleep {_CMD_DELAY}", f"| sleep {_CMD_DELAY}",
                 f"& sleep {_CMD_DELAY}", f"`sleep {_CMD_DELAY}`",
                 f"$(sleep {_CMD_DELAY})", f"& ping -n {_CMD_DELAY + 1} 127.0.0.1"]


class CommandInjection(Check):
    name = "command-injection"

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for p in params:
                base = self._timed(mutate_param(url, p, "vulnhawk"))
                if base is None:
                    continue
                for payload in _CMD_PAYLOADS:
                    el = self._timed(mutate_param(url, p, "vulnhawk" + payload))
                    if el is not None and el >= base + _CMD_MARGIN:
                        yield Finding(self.name,
                                      f"Possible command injection in '{p}'",
                                      Severity.CRITICAL,
                                      mutate_param(url, p, "vulnhawk" + payload),
                                      f"A timed command in '{p}' delayed the response by "
                                      f"~{el - base:.1f}s (reaches an OS shell).",
                                      evidence=f"base {base:.1f}s vs {el:.1f}s {payload!r}",
                                      remediation="Never pass input to a shell; use arg "
                                                  "arrays + allow-list.",
                                      references=["https://owasp.org/www-community/"
                                                  "attacks/Command_Injection"])
                        break

    def _timed(self, url: str):
        r = self.client.get(url)
        return None if r is None else r.elapsed.total_seconds()


PASSIVE = [SecurityHeaders, CookieFlags, InfoDisclosure, Csrf, FileUpload]
ACTIVE_CHECKS = [SqlInjection, BlindSqlInjection, ReflectedXss, PathTraversal,
                 OpenRedirect, CommandInjection]


# ----------------------------------------------------------------------
#  Scanner
# ----------------------------------------------------------------------
@dataclass
class ScanResult:
    target: Target
    crawl: CrawlResult
    findings: list[Finding] = field(default_factory=list)
    requests_sent: int = 0


def scan(client: HttpClient, target: Target, checks: list[type]) -> ScanResult:
    console.print(f"[dim]  Crawling {target.base_url} ...[/]")
    crawl = Crawler(client, target).crawl()
    console.print(f"[dim]  {len(crawl.pages)} pages, {len(crawl.param_urls)} "
                  f"param URLs, {len(crawl.forms)} forms.[/]")
    findings: list[Finding] = []
    for cls in checks:
        console.print(f"[dim]  Running: {cls.name}[/]")
        findings.extend(cls(client, target, crawl).run())
    findings.sort(key=lambda f: f.severity, reverse=True)
    return ScanResult(target, crawl, findings, client.request_count)


# ----------------------------------------------------------------------
#  Reports (JSON + HTML)
# ----------------------------------------------------------------------
_SEV_COLORS = {"Critical": "#b4232c", "High": "#d9534f", "Medium": "#e8a33d",
               "Low": "#4a90d9", "Info": "#7a7a7a"}


def report_json(r: ScanResult) -> str:
    counts: dict[str, int] = {}
    for f in r.findings:
        counts[f.severity.label] = counts.get(f.severity.label, 0) + 1
    return json.dumps({
        "target": r.target.base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "grade": grade(r.findings), "requests_sent": r.requests_sent,
        "pages_crawled": len(r.crawl.pages), "summary": counts,
        "findings": [f.to_dict() for f in r.findings],
    }, indent=2)


def report_html(r: ScanResult) -> str:
    rows = []
    for f in r.findings:
        color = _SEV_COLORS.get(f.severity.label, "#7a7a7a")
        refs = "".join(f'<a href="{html.escape(x)}">{html.escape(x)}</a><br>'
                       for x in f.references)
        rows.append(f"""<tr><td><span class="sev" style="background:{color}">
          {f.severity.label}</span></td><td><strong>{html.escape(f.title)}</strong><br>
          <span class="url">{html.escape(f.url)}</span><p>{html.escape(f.description)}</p>
          {f'<pre>{html.escape(f.evidence)}</pre>' if f.evidence else ''}
          {f'<p class="rem"><b>Fix:</b> {html.escape(f.remediation)}</p>' if f.remediation else ''}
          {f'<p class="refs">{refs}</p>' if refs else ''}</td></tr>""")
    body = "\n".join(rows) or '<tr><td colspan="2">No findings.</td></tr>'
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VulnHawk report - {html.escape(r.target.base_url)}</title><style>
:root{{color-scheme:light dark}}*{{box-sizing:border-box}}
body{{font-family:system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
header{{padding:2rem;background:#161a22;border-bottom:2px solid {ACCENT}}}
h1{{margin:0 0 .3rem;font-size:1.5rem}}h1 span{{color:{ACCENT}}}
.byline{{color:{ACCENT};font-size:.85rem;margin:0 0 .6rem}}.byline a{{color:#c084fc;text-decoration:none}}
.meta{{color:#9aa4b2;font-size:.9rem}}
.grade{{display:inline-block;font-size:2.4rem;font-weight:700;width:3.2rem;height:3.2rem;
line-height:3.2rem;text-align:center;border-radius:10px;margin-left:1rem;vertical-align:middle;
background:{ACCENT};color:#fff}}
.wrap{{padding:1.5rem 2rem;max-width:980px;margin:0 auto}}
table{{width:100%;border-collapse:collapse}}
td{{padding:1rem;border-bottom:1px solid #262c38;vertical-align:top}}td:first-child{{width:90px}}
.sev{{display:inline-block;color:#fff;padding:.15rem .5rem;border-radius:5px;font-size:.75rem;
font-weight:700;text-transform:uppercase}}
.url{{color:#c084fc;font-size:.82rem;word-break:break-all}}p{{margin:.5rem 0;line-height:1.5}}
pre{{background:#0b0d11;padding:.7rem;border-radius:6px;overflow-x:auto;font-size:.8rem;
border:1px solid #262c38}}.rem{{color:#a3d9a5}}.refs a{{color:#9aa4b2;font-size:.78rem}}
footer{{text-align:center;color:#6b7280;padding:2rem;font-size:.8rem}}
</style></head><body><header><div class="wrap" style="padding:0">
<h1>Vuln<span>Hawk</span> scan report <span class="grade">{grade(r.findings)}</span></h1>
<p class="byline">by {AUTHOR} · <a href="{GITHUB}">github.com/0xKroveth</a></p>
<div class="meta">Target: <strong>{html.escape(r.target.base_url)}</strong> · {gen}<br>
{len(r.findings)} findings · {len(r.crawl.pages)} pages · {r.requests_sent} requests</div>
</div></header><div class="wrap"><table><tbody>{body}</tbody></table></div>
<footer>Generated by VulnHawk · by <a href="{GITHUB}" style="color:#c084fc">{AUTHOR}</a>
· For authorized security testing only.</footer></body></html>"""


def write_reports(r: ScanResult) -> list[Path]:
    out = Path(OUT_DIR)
    out.mkdir(parents=True, exist_ok=True)
    jp, hp = out / "report.json", out / "report.html"
    jp.write_text(report_json(r), encoding="utf-8")
    hp.write_text(report_html(r), encoding="utf-8")
    return [jp, hp]


# ----------------------------------------------------------------------
#  Interactive terminal dashboard
# ----------------------------------------------------------------------
_TUI_SEV = {"Critical": "bright_red", "High": "red", "Medium": "yellow",
            "Low": "blue", "Info": "dim"}
_HELP = ("[b]↑/↓[/] move   [b]Enter[/] details   "
         "[b]1-5[/] filter severity   [b]a[/] all   [b]q[/] quit")


def _getch() -> str:
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            ch += sys.stdin.read(2)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    return ch


class Dashboard:
    def __init__(self, result: ScanResult) -> None:
        self.r = result
        self.sel = 0
        self.detail = False
        self.filter: str | None = None

    @property
    def visible(self):
        if self.filter is None:
            return self.r.findings
        return [f for f in self.r.findings if f.severity.label == self.filter]

    def _header(self) -> Panel:
        t = Text()
        t.append("VulnHawk", style=f"bold {ACCENT}")
        t.append(f"  web vulnerability scanner · by {AUTHOR}", style=ACCENT)
        m = Text()
        m.append(f"\nTarget: {self.r.target.base_url}   ")
        m.append(f"Grade: {grade(self.r.findings)}   ", style=f"bold {ACCENT}")
        m.append(f"{len(self.r.findings)} findings   {self.r.requests_sent} requests")
        if self.filter:
            m.append(f"   [filter: {self.filter}]", style="italic")
        return Panel(Group(t, m), border_style=ACCENT)

    def _table(self) -> Table:
        tbl = Table(expand=True, border_style="grey30")
        tbl.add_column("#", width=4)
        tbl.add_column("Severity", width=10)
        tbl.add_column("Finding", ratio=2)
        tbl.add_column("URL", ratio=3, overflow="fold", style="magenta")
        rows = self.visible
        for i, f in enumerate(rows):
            marker = "▶" if i == self.sel else " "
            tbl.add_row(f"{marker}{i + 1}",
                        Text(f.severity.label, style=_TUI_SEV.get(f.severity.label)),
                        f.title, f.url,
                        style="on grey19" if i == self.sel else "")
        if not rows:
            tbl.add_row("", "", "No findings for this filter.", "")
        return tbl

    def _detail(self):
        rows = self.visible
        if not self.detail or not rows:
            return None
        f = rows[min(self.sel, len(rows) - 1)]
        b = Text()
        b.append(f"{f.title}\n", style="bold")
        b.append(f"{f.severity.label}  ", style=_TUI_SEV.get(f.severity.label))
        b.append(f"[{f.check}]\n", style="dim")
        b.append(f"{f.url}\n\n", style="magenta")
        b.append(f.description + "\n")
        if f.evidence:
            b.append("\nEvidence:\n", style="bold")
            b.append(f.evidence + "\n", style="cyan")
        if f.remediation:
            b.append("\nFix: ", style="bold green")
            b.append(f.remediation + "\n", style="green")
        for ref in f.references:
            b.append(f"\n{ref}", style="dim blue")
        return Panel(b, title="Details", border_style=ACCENT)

    def _render(self) -> Group:
        parts = [self._header(), self._table()]
        d = self._detail()
        if d is not None:
            parts.append(d)
        parts.append(Align.center(Text.from_markup(_HELP)))
        return Group(*parts)

    def _clamp(self) -> None:
        n = len(self.visible)
        self.sel = 0 if n == 0 else max(0, min(self.sel, n - 1))

    def run(self) -> None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return
        with Live(self._render(), console=console, screen=True,
                  auto_refresh=False) as live:
            while True:
                key = _getch()
                if key in ("q", "\x03"):
                    break
                elif key in ("\x1b[A", "k"):
                    self.sel -= 1
                elif key in ("\x1b[B", "j"):
                    self.sel += 1
                elif key in ("\r", "\n", " "):
                    self.detail = not self.detail
                elif key == "a":
                    self.filter, self.sel = None, 0
                elif key in "12345":
                    self.filter = {"1": "Critical", "2": "High", "3": "Medium",
                                   "4": "Low", "5": "Info"}[key]
                    self.sel = 0
                self._clamp()
                live.update(self._render())
                live.refresh()


# ----------------------------------------------------------------------
#  Main
# ----------------------------------------------------------------------
def print_summary(r: ScanResult) -> None:
    table = Table(title="Findings")
    table.add_column("Severity", style="bold")
    table.add_column("Title")
    table.add_column("URL", style="magenta", overflow="fold")
    for f in r.findings:
        table.add_row(f"[{_TUI_SEV.get(f.severity.label,'white')}]{f.severity.label}[/]",
                      f.title, f.url)
    if r.findings:
        console.print(table)
    else:
        console.print("[green]No findings from the selected checks.[/]")
    console.print(f"\nGrade: [bold {ACCENT}]{grade(r.findings)}[/]  "
                  f"({len(r.findings)} findings, {r.requests_sent} requests sent)")


def ask_target() -> str | None:
    """Prompt the operator for the target URL (with the CONFIG value as default)."""
    default = TARGET.strip()
    suffix = f" [{default}]" if default else ""
    try:
        answer = console.input(f"[{ACCENT}]Target URL{suffix}: [/]").strip()
    except (EOFError, KeyboardInterrupt):
        return default or None
    return answer or default or None


def ask_authorized(target: Target) -> bool:
    if I_AM_AUTHORIZED:
        console.print("[dim]Authorization asserted via CONFIG (I_AM_AUTHORIZED).[/]")
        return True
    try:
        answer = console.input(
            f"[yellow]Confirm you are authorized to test [bold]{target.base_url}[/]. "
            "Type 'yes' to continue: [/]"
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("yes", "y", "i am authorized")


def ask_active() -> bool:
    default_label = "Y/n" if ACTIVE else "y/N"
    try:
        answer = console.input(
            f"Run active checks (SQLi, XSS, traversal, ...)? [{default_label}]: "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return ACTIVE
    if answer == "":
        return ACTIVE
    return answer in ("y", "yes")


def main() -> int:
    console.print(f"[bold {ACCENT}]{HAWK}[/]")
    console.print(f"[{ACCENT}]  VulnHawk · web vulnerability scanner · by {AUTHOR}[/]")
    console.print(f"[dim]  {GITHUB}[/]\n")

    raw_target = ask_target()
    if not raw_target:
        console.print("[red]No target provided. Aborting.[/]")
        return 2
    try:
        target = Target.from_url(raw_target)
    except ValueError as e:
        console.print(f"[red]Invalid target: {e}[/]")
        return 2

    if not ask_authorized(target):
        console.print("[red]Authorization not confirmed. Aborting.[/]")
        return 1

    active = ask_active()

    client = HttpClient()
    if HEADERS or COOKIES:
        console.print(f"[dim]Authenticated scan: {len(HEADERS)} header(s), "
                      f"{len(COOKIES)} cookie(s).[/]")
    checks = PASSIVE + ACTIVE_CHECKS if active else PASSIVE

    console.print(f"\n[{ACCENT}]  hunting...[/]\n")
    result = scan(client, target, checks)
    console.print()
    print_summary(result)

    for path in write_reports(result):
        console.print(f"[dim]Report written: {path}[/]")

    if DASHBOARD and result.findings:
        console.print(f"\n[{ACCENT}]Opening interactive dashboard (q to quit)...[/]")
        Dashboard(result).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
