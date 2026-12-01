"""Active check: reflected XSS detection.

Approach (detection only):
  1. Inject a uniquely-identifiable, inert marker into each GET parameter.
  2. If the marker is reflected into the response *unencoded* (i.e. the raw
     angle brackets survive), the parameter is a candidate for reflected XSS.

The marker is a harmless tag that does not execute; the check confirms the
reflection path exists rather than delivering a working exploit.
"""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from .base import Check
from ..core.findings import Finding, Severity

# Unique token so we know the reflection came from us, plus raw markup that
# would only survive if output encoding is absent.
MARKER = "vhXSS9173"
PROBE = f"<{MARKER}>"


class ReflectedXssCheck(Check):
    name = "reflected-xss"
    description = "Detects GET parameters reflected into HTML without encoding."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for param in params:
                mutated = self._mutate(url, param, PROBE)
                resp = self.client.get(mutated)
                if resp is None:
                    continue
                # Unencoded reflection: the literal "<marker>" is echoed back.
                if PROBE in resp.text:
                    yield Finding(
                        check=self.name,
                        title=f"Reflected input without encoding in '{param}'",
                        severity=Severity.HIGH,
                        url=mutated,
                        description=f"The value of '{param}' is reflected into the "
                                    "response with angle brackets intact, so an "
                                    "attacker-supplied script could execute in the "
                                    "victim's browser.",
                        evidence=f"Reflected marker {PROBE!r} found in response body.",
                        remediation="Context-aware output encoding (HTML entity encode "
                                    "untrusted data) and a restrictive CSP.",
                        references=["https://owasp.org/www-community/attacks/xss/"],
                    )

    @staticmethod
    def _mutate(url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        query = parse_qs(parts.query)
        query[param] = [value]
        new_query = urlencode(query, doseq=True)
        return urlunparse(parts._replace(query=new_query))
