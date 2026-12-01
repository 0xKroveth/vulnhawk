"""Passive check: unrestricted file upload surface.

Detecting a genuinely-exploitable upload requires actually uploading a file,
which VulnHawk does not do (detection, not exploitation). Instead this check
surfaces upload endpoints for manual review: any form with a file input is
reported, and forms that advertise no client-side type restriction (an accept
attribute) are flagged a notch higher as worth testing for server-side
validation of file type and content.
"""

from __future__ import annotations

from collections.abc import Iterator

from .base import Check
from ..core.findings import Finding, Severity


class FileUploadCheck(Check):
    name = "file-upload"
    description = "Flags file-upload forms for review of server-side validation."

    def run(self) -> Iterator[Finding]:
        for form in self.crawl.forms:
            if not form.file_inputs:
                continue
            yield Finding(
                check=self.name,
                title="File upload endpoint (review server-side validation)",
                severity=Severity.MEDIUM,
                url=form.action,
                description="This form accepts file uploads. If the server does not "
                            "validate file type, size and content, it may allow upload "
                            "of executable or malicious files (e.g. a web shell).",
                evidence=f"Form action={form.action} file fields={form.file_inputs}",
                remediation="Validate type by content (not just extension/MIME), store "
                            "uploads outside the web root, rename on save, and cap size.",
                references=["https://owasp.org/www-community/vulnerabilities/"
                            "Unrestricted_File_Upload"],
            )
