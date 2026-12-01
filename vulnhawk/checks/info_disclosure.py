"""Passive check: server banners and sensitive files exposed over GET.

This only issues plain GET requests for well-known paths that should never be
public (version control metadata, environment files, backups). It sends no
payloads and does not attempt to read or parse secrets beyond confirming the
path exists.
"""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ..core.findings import Finding, Severity

VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version")

SENSITIVE_PATHS = {
    "/.git/HEAD": ("Exposed .git directory", Severity.HIGH),
    "/.env": ("Exposed .env file", Severity.CRITICAL),
    "/.svn/entries": ("Exposed .svn directory", Severity.HIGH),
    "/backup.zip": ("Publicly accessible backup archive", Severity.HIGH),
    "/.DS_Store": ("Exposed .DS_Store (directory listing leak)", Severity.LOW),
    "/phpinfo.php": ("Exposed phpinfo() page", Severity.MEDIUM),
}


class InfoDisclosureCheck(Check):
    name = "info-disclosure"
    description = "Looks for version banners and sensitive files left public."

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is not None:
            for header in VERSION_HEADERS:
                value = resp.headers.get(header)
                if value and any(ch.isdigit() for ch in value):
                    yield Finding(
                        check=self.name,
                        title=f"Version disclosed in '{header}' header",
                        severity=Severity.INFO,
                        url=self.target.base_url,
                        description=f"The {header} header reveals a software version.",
                        evidence=f"{header}: {value}",
                        remediation="Suppress or genericize version banners.",
                    )

        for path, (title, severity) in SENSITIVE_PATHS.items():
            url = self.target.base_url + path
            r = self.client.get(url)
            if r is not None and r.status_code == 200 and r.content:
                yield Finding(
                    check=self.name,
                    title=title,
                    severity=severity,
                    url=url,
                    description=f"The path {path} is publicly reachable and returns 200.",
                    evidence=f"GET {path} -> 200 ({len(r.content)} bytes)",
                    remediation="Remove the file from the web root or block it at the server.",
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                )
