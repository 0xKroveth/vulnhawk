"""Active check: path traversal / local file inclusion detection.

Approach (detection only):
  For each GET parameter, substitute traversal sequences aimed at well-known
  OS files, then look for a signature of those files in the response
  (e.g. the root entry of /etc/passwd). A match means the parameter is used to
  build a filesystem path without proper sanitisation.

The check reads only enough of the response to confirm the signature; it does
not harvest file contents.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from .base import Check
from ._util import mutate_param
from ..core.findings import Finding, Severity

# Traversal payloads for both Unix and Windows targets.
PAYLOADS = [
    "../../../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
    "../../../../../../windows/win.ini",
]

# Signatures that a sensitive OS file was actually returned.
SIGNATURES = [
    re.compile(r"root:.*:0:0:", re.IGNORECASE),        # /etc/passwd
    re.compile(r"\[(fonts|extensions)\]", re.IGNORECASE),  # win.ini
]


class PathTraversalCheck(Check):
    name = "path-traversal"
    description = "Detects path traversal / LFI in GET parameters."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for param in params:
                found = False
                for payload in PAYLOADS:
                    if found:
                        break
                    mutated = mutate_param(url, param, payload)
                    resp = self.client.get(mutated)
                    if resp is None:
                        continue
                    for sig in SIGNATURES:
                        m = sig.search(resp.text)
                        if m:
                            found = True
                            yield Finding(
                                check=self.name,
                                title=f"Possible path traversal in parameter '{param}'",
                                severity=Severity.HIGH,
                                url=mutated,
                                description=f"A traversal payload in '{param}' returned "
                                            "the contents of a system file, so the "
                                            "parameter is used to build a file path "
                                            "without sanitisation.",
                                evidence=f"Matched file signature: {m.group(0)!r}",
                                remediation="Resolve and canonicalise paths, reject '..', "
                                            "and serve files from an allow-list, not from "
                                            "user-controlled paths.",
                                references=["https://owasp.org/www-community/attacks/"
                                            "Path_Traversal"],
                            )
                            break
