"""Interactive terminal dashboard for browsing scan findings.

A full-screen TUI built on rich + raw keyboard input (no extra dependency).
Navigate findings with the arrow keys, expand details, and filter by severity.
Falls back cleanly (does nothing) when stdin/stdout is not a TTY, so piped and
CI runs are unaffected.
"""

from __future__ import annotations

import sys

from rich.console import Console, Group
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.align import Align

from ..core.scanner import ScanResult
from ..core.findings import Severity, grade

ACCENT = "#a855f7"

SEV_STYLE = {
    "Critical": "bright_red",
    "High": "red",
    "Medium": "yellow",
    "Low": "blue",
    "Info": "dim",
}

HELP = ("[b]↑/↓[/] move   [b]Enter[/] details   "
        "[b]1-5[/] filter severity   [b]a[/] all   [b]q[/] quit")


def _getch() -> str:
    """Read a single keypress, decoding arrow-key escape sequences (Unix)."""
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            ch += sys.stdin.read(2)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    return ch


class Dashboard:
    def __init__(self, result: ScanResult, console: Console | None = None) -> None:
        self.result = result
        self.console = console or Console()
        self.selected = 0
        self.show_detail = False
        self.filter: str | None = None  # severity label or None for all

    @property
    def visible(self):
        if self.filter is None:
            return self.result.findings
        return [f for f in self.result.findings if f.severity.label == self.filter]

    def _header(self) -> Panel:
        g = grade(self.result.findings)
        title = Text()
        title.append("VulnHawk", style=f"bold {ACCENT}")
        title.append("  web vulnerability scanner · by 0xKroveth", style=ACCENT)
        meta = Text()
        meta.append(f"\nTarget: {self.result.target.base_url}   ")
        meta.append(f"Grade: {g}   ", style=f"bold {ACCENT}")
        meta.append(f"{len(self.result.findings)} findings   "
                    f"{self.result.requests_sent} requests")
        if self.filter:
            meta.append(f"   [filter: {self.filter}]", style="italic")
        return Panel(Group(title, meta), border_style=ACCENT)

    def _table(self) -> Table:
        table = Table(expand=True, show_lines=False, border_style="grey30")
        table.add_column("#", width=4)
        table.add_column("Severity", width=10)
        table.add_column("Finding", ratio=2)
        table.add_column("URL", ratio=3, overflow="fold", style="magenta")
        rows = self.visible
        for i, f in enumerate(rows):
            style = SEV_STYLE.get(f.severity.label, "white")
            marker = "▶" if i == self.selected else " "
            row_style = f"on grey19" if i == self.selected else ""
            table.add_row(
                f"{marker}{i + 1}",
                Text(f.severity.label, style=style),
                f.title,
                f.url,
                style=row_style,
            )
        if not rows:
            table.add_row("", "", "No findings for this filter.", "")
        return table

    def _detail(self) -> Panel | None:
        rows = self.visible
        if not self.show_detail or not rows:
            return None
        f = rows[min(self.selected, len(rows) - 1)]
        body = Text()
        body.append(f"{f.title}\n", style="bold")
        body.append(f"{f.severity.label}  ", style=SEV_STYLE.get(f.severity.label))
        body.append(f"[{f.check}]\n", style="dim")
        body.append(f"{f.url}\n\n", style="magenta")
        body.append(f.description + "\n")
        if f.evidence:
            body.append("\nEvidence:\n", style="bold")
            body.append(f.evidence + "\n", style="cyan")
        if f.remediation:
            body.append("\nFix: ", style="bold green")
            body.append(f.remediation + "\n", style="green")
        for ref in f.references:
            body.append(f"\n{ref}", style="dim blue")
        return Panel(body, title="Details", border_style=ACCENT)

    def _render(self) -> Group:
        parts = [self._header(), self._table()]
        detail = self._detail()
        if detail is not None:
            parts.append(detail)
        parts.append(Align.center(Text.from_markup(HELP)))
        return Group(*parts)

    def _clamp(self) -> None:
        n = len(self.visible)
        if n == 0:
            self.selected = 0
        else:
            self.selected = max(0, min(self.selected, n - 1))

    def run(self) -> None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return
        with Live(self._render(), console=self.console, screen=True,
                  auto_refresh=False) as live:
            while True:
                key = _getch()
                if key in ("q", "\x03"):  # q or Ctrl-C
                    break
                elif key in ("\x1b[A", "k"):
                    self.selected -= 1
                elif key in ("\x1b[B", "j"):
                    self.selected += 1
                elif key in ("\r", "\n", " "):
                    self.show_detail = not self.show_detail
                elif key == "a":
                    self.filter = None
                    self.selected = 0
                elif key in "12345":
                    label = {
                        "1": "Critical", "2": "High", "3": "Medium",
                        "4": "Low", "5": "Info",
                    }[key]
                    self.filter = label
                    self.selected = 0
                self._clamp()
                live.update(self._render())
                live.refresh()


def run_dashboard(result: ScanResult, console: Console | None = None) -> None:
    Dashboard(result, console).run()
