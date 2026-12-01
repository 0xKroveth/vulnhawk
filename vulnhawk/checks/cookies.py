"""Passive check: Secure / HttpOnly / SameSite flags on Set-Cookie."""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ..core.findings import Finding, Severity


class CookieFlagsCheck(Check):
    name = "cookie-flags"
    description = "Verifies cookies set Secure, HttpOnly and SameSite."

    def run(self) -> Iterator[Finding]:
        resp = self.client.get(self.target.base_url)
        if resp is None:
            return

        for cookie in resp.cookies:
            flags = {k.lower() for k in cookie._rest.keys()}  # type: ignore[attr-defined]
            missing = []
            if not cookie.secure and self.target.scheme == "https":
                missing.append("Secure")
            if "httponly" not in flags:
                missing.append("HttpOnly")
            if "samesite" not in flags:
                missing.append("SameSite")

            if missing:
                yield Finding(
                    check=self.name,
                    title=f"Cookie '{cookie.name}' missing flags: {', '.join(missing)}",
                    severity=Severity.LOW,
                    url=self.target.base_url,
                    description=f"The cookie '{cookie.name}' is set without "
                                f"{', '.join(missing)}.",
                    evidence=f"Set-Cookie: {cookie.name}=...",
                    remediation="Add the missing attributes. HttpOnly blocks JS access, "
                                "Secure restricts to HTTPS, SameSite mitigates CSRF.",
                    references=["https://owasp.org/www-community/controls/"
                                "SecureCookieAttribute"],
                )
