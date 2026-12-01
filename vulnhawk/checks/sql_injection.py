"""Active check: error-based SQL injection detection.

Approach (detection only, no exploitation):
  1. For each discovered GET parameter, substitute a value that is likely to
     break SQL syntax (a lone quote).
  2. Look for well-known database error signatures in the response that were
     not present in the baseline response.

A match is evidence that user input reaches a SQL query unsanitised. The check
never attempts to extract data; it stops at detection.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from .base import Check
from ..core.findings import Finding, Severity

# Signatures of a database complaining about broken syntax.
ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning:\s+mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\)",
    r"sqlite3?::",
    r"org\.hibernate\.exception",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
]
_SIGNATURE_RE = re.compile("|".join(ERROR_SIGNATURES), re.IGNORECASE)

# A single quote is the classic probe for breaking out of a string literal.
PROBE = "'"


class SqlInjectionCheck(Check):
    name = "sql-injection"
    description = "Error-based detection of SQL injection in GET parameters."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            baseline = self.client.get(url)
            baseline_text = baseline.text.lower() if baseline is not None else ""

            for param in params:
                mutated = self._mutate(url, param, PROBE)
                resp = self.client.get(mutated)
                if resp is None:
                    continue
                match = _SIGNATURE_RE.search(resp.text)
                # Only report if the error signature is newly introduced.
                if match and match.group(0).lower() not in baseline_text:
                    yield Finding(
                        check=self.name,
                        title=f"Possible SQL injection in parameter '{param}'",
                        severity=Severity.HIGH,
                        url=mutated,
                        description=f"Injecting a quote into '{param}' triggered a "
                                    "database error, indicating the input reaches a "
                                    "SQL query without proper handling.",
                        evidence=f"Matched signature: {match.group(0)!r}",
                        remediation="Use parameterised queries / prepared statements; "
                                    "never build SQL by string concatenation.",
                        references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                    )

    @staticmethod
    def _mutate(url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        query = parse_qs(parts.query)
        query[param] = [value]
        new_query = urlencode(query, doseq=True)
        return urlunparse(parts._replace(query=new_query))
