"""Active check: blind SQL injection (boolean-based and time-based).

Error-based SQLi (see sql_injection.py) only works when the app leaks database
errors. Blind SQLi detects injection even when it does not, by inferring from
app behaviour:

  Boolean-based: send a condition that is always TRUE and one that is always
    FALSE. If the TRUE response matches the baseline while the FALSE response
    differs markedly, the condition is being evaluated by the database.

  Time-based: inject a database sleep. If the response is delayed by about the
    sleep duration, the injection executed.

Detection only: the payloads prove the injection point exists (a tautology or a
sleep) and never read or modify data.
"""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ._util import mutate_param
from ..core.findings import Finding, Severity

# (true_payload, false_payload) pairs for string and numeric contexts.
BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
    (" AND 1=1", " AND 1=2"),
]

DELAY = 4
MARGIN = DELAY - 1.5
# Sleep payloads for MySQL, PostgreSQL and MSSQL.
TIME_PAYLOADS = [
    f"' AND SLEEP({DELAY})-- -",
    f"'||pg_sleep({DELAY})--",
    f"'; WAITFOR DELAY '0:0:{DELAY}'-- -",
    f" AND SLEEP({DELAY})",
]


class BlindSqlInjectionCheck(Check):
    name = "blind-sql-injection"
    description = "Boolean- and time-based detection of blind SQL injection."

    def run(self) -> Iterator[Finding]:
        for url, params in self.crawl.param_urls.items():
            for param in params:
                finding = self._test_boolean(url, param) or self._test_time(url, param)
                if finding:
                    yield finding

    def _test_boolean(self, url: str, param: str) -> Finding | None:
        base = self.client.get(mutate_param(url, param, "1"))
        if base is None:
            return None
        base_len = len(base.text)

        for true_p, false_p in BOOLEAN_PAIRS:
            t = self.client.get(mutate_param(url, param, "1" + true_p))
            f = self.client.get(mutate_param(url, param, "1" + false_p))
            if t is None or f is None:
                continue
            true_len, false_len = len(t.text), len(f.text)
            # TRUE looks like the baseline, FALSE diverges noticeably.
            true_like_base = abs(true_len - base_len) <= max(16, base_len * 0.05)
            false_differs = abs(false_len - true_len) > max(16, true_len * 0.10)
            if true_like_base and false_differs:
                return Finding(
                    check=self.name,
                    title=f"Possible boolean-based blind SQLi in '{param}'",
                    severity=Severity.HIGH,
                    url=mutate_param(url, param, "1" + true_p),
                    description=f"The '{param}' parameter changes the response depending "
                                "on a true/false SQL condition, so it is evaluated by the "
                                "database.",
                    evidence=f"len(base)={base_len}, len(TRUE)={true_len}, "
                             f"len(FALSE)={false_len} with {true_p!r}/{false_p!r}",
                    remediation="Use parameterised queries / prepared statements.",
                    references=["https://owasp.org/www-community/attacks/"
                                "Blind_SQL_Injection"],
                )
        return None

    def _test_time(self, url: str, param: str) -> Finding | None:
        base = self.client.get(mutate_param(url, param, "1"))
        if base is None:
            return None
        baseline = base.elapsed.total_seconds()

        for payload in TIME_PAYLOADS:
            resp = self.client.get(mutate_param(url, param, "1" + payload))
            if resp is None:
                continue
            elapsed = resp.elapsed.total_seconds()
            if elapsed >= baseline + MARGIN:
                return Finding(
                    check=self.name,
                    title=f"Possible time-based blind SQLi in '{param}'",
                    severity=Severity.HIGH,
                    url=mutate_param(url, param, "1" + payload),
                    description=f"A SQL sleep injected into '{param}' delayed the "
                                f"response by ~{elapsed - baseline:.1f}s, indicating the "
                                "input is executed by the database.",
                    evidence=f"baseline {baseline:.1f}s vs injected {elapsed:.1f}s "
                             f"with payload {payload!r}",
                    remediation="Use parameterised queries / prepared statements.",
                    references=["https://owasp.org/www-community/attacks/"
                                "Blind_SQL_Injection"],
                )
        return None
