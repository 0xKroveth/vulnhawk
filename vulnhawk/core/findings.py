"""Finding model and severity scale shared by every check."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from typing import Any


class Severity(enum.IntEnum):
    """Ordered so findings can be sorted most-critical first."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass
class Finding:
    """A single issue reported by a check."""

    check: str
    title: str
    severity: Severity
    url: str
    description: str
    evidence: str = ""
    remediation: str = ""
    # OWASP / CWE references help a reader (and a CV reviewer) trust the result.
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label
        return data


# Letter grade for the whole run, driven by the worst finding seen.
def grade(findings: list[Finding]) -> str:
    if not findings:
        return "A"
    worst = max(f.severity for f in findings)
    return {
        Severity.INFO: "A",
        Severity.LOW: "B",
        Severity.MEDIUM: "C",
        Severity.HIGH: "D",
        Severity.CRITICAL: "F",
    }[worst]
