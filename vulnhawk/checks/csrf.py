"""Passive check: state-changing forms that lack an anti-CSRF token."""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ..core.findings import Finding, Severity

# Common names for a hidden CSRF token field.
TOKEN_HINTS = ("csrf", "token", "authenticity", "nonce", "_token", "xsrf")


class CsrfCheck(Check):
    name = "csrf"
    description = "Flags POST forms that carry no recognisable CSRF token."

    def run(self) -> Iterator[Finding]:
        for form in self.crawl.forms:
            if form.method != "post":
                continue
            has_token = any(
                hint in name.lower() for name in form.inputs for hint in TOKEN_HINTS
            )
            if not has_token:
                yield Finding(
                    check=self.name,
                    title="POST form without anti-CSRF token",
                    severity=Severity.MEDIUM,
                    url=form.action,
                    description="A state-changing form has no field that looks like a "
                                "CSRF token, so a forged cross-site request may succeed.",
                    evidence=f"Form action={form.action} inputs={form.inputs}",
                    remediation="Include a per-session/per-request CSRF token and verify "
                                "it server-side; set SameSite on session cookies.",
                    references=["https://owasp.org/www-community/attacks/csrf"],
                )
