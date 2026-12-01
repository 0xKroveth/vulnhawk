"""Active check: open redirect detection.

Approach (detection only):
  For parameters that look like redirect targets (named url/next/return/... or
  already holding a URL), substitute an external sentinel host. The scanner does
  NOT follow the redirect; it inspects the Location header. If the server would
  bounce the user to our external host, the parameter is an open redirect.
"""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import urlparse

from .base import Check
from ._util import mutate_param
from ..core.findings import Finding, Severity

# Parameter names commonly used for redirect targets.
REDIRECT_HINTS = ("url", "next", "return", "returnurl", "redirect", "dest",
                  "destination", "continue", "goto", "r", "u")

# A sentinel host we would never legitimately be redirected to.
SENTINEL = "vulnhawk-redirect-canary.example"
PAYLOAD = f"https://{SENTINEL}/"


class OpenRedirectCheck(Check):
    name = "open-redirect"
    description = "Detects parameters that redirect to an attacker-controlled host."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for param in params:
                if not self._is_candidate(url, param):
                    continue
                mutated = mutate_param(url, param, PAYLOAD)
                # Do not follow the redirect; read the Location header directly.
                resp = self.client.get(mutated, allow_redirects=False)
                if resp is None or resp.status_code not in (301, 302, 303, 307, 308):
                    continue
                location = resp.headers.get("Location", "")
                if SENTINEL in urlparse(location).netloc:
                    yield Finding(
                        check=self.name,
                        title=f"Open redirect via parameter '{param}'",
                        severity=Severity.MEDIUM,
                        url=mutated,
                        description=f"The '{param}' parameter controls the redirect "
                                    "target, allowing redirection to an external host. "
                                    "This aids phishing and OAuth token theft.",
                        evidence=f"HTTP {resp.status_code}, Location: {location}",
                        remediation="Redirect only to an allow-list of paths/hosts; "
                                    "reject absolute external URLs.",
                        references=["https://owasp.org/www-project-web-security-testing-"
                                    "guide/"],
                    )

    def _is_candidate(self, url: str, param: str) -> bool:
        if param.lower() in REDIRECT_HINTS:
            return True
        # Or the current value already looks like a URL / path.
        from urllib.parse import parse_qs
        value = parse_qs(urlparse(url).query).get(param, [""])[0]
        return value.startswith(("http://", "https://", "//", "/"))
