"""Command-line interface and the authorization gate.

VulnHawk will not send a single request until the operator has confirmed they
are authorized to test the target. Active checks (which send crafted input)
are opt-in on top of that.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import __version__
from .core.http import HttpClient, ClientConfig
from .core.target import Target
from .core.scanner import Scanner
from .core.findings import Severity, grade
from .checks import registry
from .report.reporter import write_reports

console = Console()

BANNER = r"""
 __     __    _       _   _                  _
 \ \   / /   | |     | | | |                | |
  \ \_/ /   _| |_ __ | |_| | __ ___      __ | | __
   \   / | | | | '_ \|  _  |/ _` \ \ /\ / / | |/ /
    | || |_| | | | | | | | | (_| |\ V  V /  |   <
    |_| \__,_|_|_| |_|_| |_|\__,_| \_/\_/   |_|\_\
"""

AUTHORIZATION_NOTICE = (
    "VulnHawk sends HTTP requests to the target you specify. Scanning a system "
    "you do not own or lack written permission to test may be illegal.\n"
    "Only continue if you are authorized to test this target."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnhawk",
        description="Educational web vulnerability scanner for authorized testing.",
    )
    p.add_argument("target", help="Target URL, e.g. http://localhost:8080")
    p.add_argument("--active", action="store_true",
                   help="Enable active checks (SQLi, XSS) that send crafted input.")
    p.add_argument("--only", metavar="CHECK", action="append",
                   help="Run only the named check(s). Repeatable. "
                        f"Available: {', '.join(registry.BY_NAME)}")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Skip the interactive authorization prompt (CI use).")
    p.add_argument("--max-pages", type=int, default=50, help="Crawl page cap.")
    p.add_argument("--max-depth", type=int, default=3, help="Crawl depth cap.")
    p.add_argument("--delay", type=float, default=0.3,
                   help="Seconds between requests (be polite).")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout.")
    p.add_argument("--insecure", action="store_true", help="Do not verify TLS certs.")
    p.add_argument("--out", type=Path, default=Path("vulnhawk-report"),
                   help="Output directory for reports.")
    p.add_argument("--fail-on", choices=[s.name.lower() for s in Severity],
                   help="Exit non-zero if a finding at/above this severity is found.")
    p.add_argument("--version", action="version", version=f"VulnHawk {__version__}")
    return p


def confirm_authorization(target: Target, assumed: bool) -> bool:
    console.print(f"[bold cyan]{BANNER}[/]")
    console.print(f"[yellow]{AUTHORIZATION_NOTICE}[/]\n")
    console.print(f"Target: [bold]{target.base_url}[/]\n")
    if assumed:
        console.print("[dim]Authorization asserted via --i-am-authorized.[/]")
        return True
    try:
        answer = console.input(
            "Type 'I am authorized' to continue: "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer == "i am authorized"


def select_checks(args) -> list[type]:
    if args.only:
        chosen = []
        for name in args.only:
            cls = registry.BY_NAME.get(name)
            if cls is None:
                console.print(f"[red]Unknown check: {name}[/]")
                sys.exit(2)
            chosen.append(cls)
        return chosen
    return registry.ALL if args.active else registry.PASSIVE


def print_summary(result) -> None:
    table = Table(title="Findings", show_lines=False)
    table.add_column("Severity", style="bold")
    table.add_column("Title")
    table.add_column("URL", style="cyan", overflow="fold")
    palette = {
        "Critical": "bright_red", "High": "red", "Medium": "yellow",
        "Low": "blue", "Info": "dim",
    }
    for f in result.findings:
        style = palette.get(f.severity.label, "white")
        table.add_row(f"[{style}]{f.severity.label}[/]", f.title, f.url)
    if result.findings:
        console.print(table)
    else:
        console.print("[green]No findings from the selected checks.[/]")
    console.print(f"\nGrade: [bold]{grade(result.findings)}[/]  "
                  f"({len(result.findings)} findings, "
                  f"{result.requests_sent} requests sent)")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        target = Target.from_url(args.target)
    except ValueError as e:
        console.print(f"[red]Invalid target: {e}[/]")
        return 2

    if not confirm_authorization(target, args.i_am_authorized):
        console.print("[red]Authorization not confirmed. Aborting.[/]")
        return 1

    client = HttpClient(ClientConfig(
        delay=args.delay,
        timeout=args.timeout,
        verify_tls=not args.insecure,
    ))
    checks = select_checks(args)
    scanner = Scanner(client, target, checks,
                      max_pages=args.max_pages, max_depth=args.max_depth)

    console.print()
    result = scanner.run(progress=lambda m: console.print(f"[dim]  {m}[/]"))
    console.print()
    print_summary(result)

    written = write_reports(result, args.out)
    for path in written:
        console.print(f"[dim]Report written: {path}[/]")

    if args.fail_on:
        threshold = Severity[args.fail_on.upper()]
        if any(f.severity >= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
