"""Render a ScanResult as JSON and as a standalone HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from ..core.scanner import ScanResult
from ..core.findings import Severity, grade

_SEVERITY_COLORS = {
    "Critical": "#b4232c",
    "High": "#d9534f",
    "Medium": "#e8a33d",
    "Low": "#4a90d9",
    "Info": "#7a7a7a",
}


def to_json(result: ScanResult) -> str:
    counts: dict[str, int] = {}
    for f in result.findings:
        counts[f.severity.label] = counts.get(f.severity.label, 0) + 1
    payload = {
        "target": result.target.base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "grade": grade(result.findings),
        "requests_sent": result.requests_sent,
        "pages_crawled": len(result.crawl.pages),
        "summary": counts,
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def to_html(result: ScanResult) -> str:
    g = grade(result.findings)
    rows = []
    for f in result.findings:
        color = _SEVERITY_COLORS.get(f.severity.label, "#7a7a7a")
        refs = "".join(
            f'<a href="{html.escape(r)}">{html.escape(r)}</a><br>' for r in f.references
        )
        rows.append(f"""
        <tr>
          <td><span class="sev" style="background:{color}">{f.severity.label}</span></td>
          <td>
            <strong>{html.escape(f.title)}</strong><br>
            <span class="url">{html.escape(f.url)}</span>
            <p>{html.escape(f.description)}</p>
            {f'<pre>{html.escape(f.evidence)}</pre>' if f.evidence else ''}
            {f'<p class="rem"><b>Fix:</b> {html.escape(f.remediation)}</p>' if f.remediation else ''}
            {f'<p class="refs">{refs}</p>' if refs else ''}
          </td>
        </tr>""")

    body_rows = "\n".join(rows) or (
        '<tr><td colspan="2">No findings. Nothing flagged by the selected checks.</td></tr>'
    )
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    template = Path(__file__).with_name("template.html").read_text(encoding="utf-8")
    return (
        template
        .replace("{{TARGET}}", html.escape(result.target.base_url))
        .replace("{{GRADE}}", g)
        .replace("{{GENERATED}}", generated)
        .replace("{{PAGES}}", str(len(result.crawl.pages)))
        .replace("{{REQUESTS}}", str(result.requests_sent))
        .replace("{{COUNT}}", str(len(result.findings)))
        .replace("{{ROWS}}", body_rows)
    )


def write_reports(result: ScanResult, out_dir: Path, basename: str = "report") -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    json_path = out_dir / f"{basename}.json"
    json_path.write_text(to_json(result), encoding="utf-8")
    written.append(json_path)
    html_path = out_dir / f"{basename}.html"
    html_path.write_text(to_html(result), encoding="utf-8")
    written.append(html_path)
    return written
