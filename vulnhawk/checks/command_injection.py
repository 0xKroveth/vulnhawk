"""Active check: OS command injection detection (time-based).

Approach (detection only):
  1. Measure the baseline response time for the parameter.
  2. Inject payloads that append a benign timed delay (a short sleep) using
     common shell separators.
  3. If the response is delayed by roughly the injected amount, the parameter
     is almost certainly passed to a shell.

Time-based detection is used because it needs no output reflection and is
unambiguous, while the injected command (a sleep) is harmless. The check never
runs data-exfiltration or destructive commands.
"""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ._util import mutate_param
from ..core.findings import Finding, Severity

# Seconds the injected sleep should block for. Kept short to limit noise.
DELAY = 4
# Only flag if the response is slower than baseline by at least this margin,
# leaving room for normal network jitter.
MARGIN = DELAY - 1.5

# Benign timed payloads across common shell separators (Unix + Windows).
PAYLOADS = [
    f"; sleep {DELAY}",
    f"| sleep {DELAY}",
    f"& sleep {DELAY}",
    f"`sleep {DELAY}`",
    f"$(sleep {DELAY})",
    f"& ping -n {DELAY + 1} 127.0.0.1",   # Windows equivalent delay
]


class CommandInjectionCheck(Check):
    name = "command-injection"
    description = "Time-based detection of OS command injection in GET parameters."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for param in params:
                baseline = self._timed(mutate_param(url, param, "vulnhawk"))
                if baseline is None:
                    continue
                for payload in PAYLOADS:
                    mutated = mutate_param(url, param, "vulnhawk" + payload)
                    elapsed = self._timed(mutated)
                    if elapsed is not None and elapsed >= baseline + MARGIN:
                        yield Finding(
                            check=self.name,
                            title=f"Possible command injection in parameter '{param}'",
                            severity=Severity.CRITICAL,
                            url=mutated,
                            description=f"Injecting a timed command into '{param}' "
                                        f"delayed the response by ~{elapsed - baseline:.1f}s, "
                                        "indicating the input reaches an OS shell.",
                            evidence=f"baseline {baseline:.1f}s vs injected {elapsed:.1f}s "
                                     f"with payload {payload!r}",
                            remediation="Never pass user input to a shell. Use APIs that "
                                        "take argument arrays, and validate against an "
                                        "allow-list.",
                            references=["https://owasp.org/www-community/attacks/"
                                        "Command_Injection"],
                        )
                        break  # one confirmation per parameter is enough

    def _timed(self, url: str) -> float | None:
        resp = self.client.get(url)
        if resp is None:
            return None
        return resp.elapsed.total_seconds()
