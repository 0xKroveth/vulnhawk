"""Passive check: presence and quality of HTTP security headers."""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ..core.findings import Finding, Severity

# header -> (severity if missing, human remediation)
EXPECTED = {
    "content-security-policy": (
        Severity.MEDIUM,
        "Define a Content-Security-Policy to constrain where scripts/styles load from.",
    ),
    "strict-transport-security": (
        Severity.MEDIUM,
        "Send Strict-Transport-Security to force HTTPS (only meaningful over TLS).",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Set X-Frame-Options: DENY or a frame-ancestors CSP to prevent clickjacking.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Set X-Content-Type-Options: nosniff to stop MIME sniffing.",
    ),
    "referrer-policy": (
        Severity.INFO,
        "Set Referrer-Policy to limit how much URL data leaks to other origins.",
    ),
}


class SecurityHeadersCheck(Check):
    name = "security-headers"
    description = "Checks for missing or weak HTTP security headers."

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is None:
            return
        present = {k.lower(): v for k, v in resp.headers.items()}

        for header, (severity, remediation) in EXPECTED.items():
            if header not in present:
                yield Finding(
                    check=self.name,
                    title=f"Missing security header: {header}",
                    severity=severity,
                    url=self.target.base_url,
                    description=f"The response does not set the {header} header.",
                    remediation=remediation,
                    references=["https://owasp.org/www-project-secure-headers/"],
                )

        # HSTS over plain HTTP is pointless; flag the deeper problem instead.
        if self.target.scheme == "http":
            yield Finding(
                check=self.name,
                title="Site served over plaintext HTTP",
                severity=Severity.MEDIUM,
                url=self.target.base_url,
                description="Traffic is not encrypted; credentials and session cookies "
                            "can be read or modified on the wire.",
                remediation="Serve the site over HTTPS and redirect HTTP to HTTPS.",
                references=["https://owasp.org/www-community/controls/"
                            "SecureCookieAttribute"],
            )
