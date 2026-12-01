"""Scan engine: crawl the target, run the selected checks, collect findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Callable

from .http import HttpClient
from .target import Target
from .crawler import Crawler, CrawlResult
from .findings import Finding


@dataclass
class ScanResult:
    target: Target
    crawl: CrawlResult
    findings: list[Finding] = field(default_factory=list)
    requests_sent: int = 0


class Scanner:
    def __init__(self, client: HttpClient, target: Target, check_classes: list[type],
                 max_pages: int = 50, max_depth: int = 3) -> None:
        self.client = client
        self.target = target
        self.check_classes = check_classes
        self.max_pages = max_pages
        self.max_depth = max_depth

    def run(self, progress: Callable[[str], None] | None = None) -> ScanResult:
        def announce(msg: str) -> None:
            if progress:
                progress(msg)

        announce(f"Crawling {self.target.base_url} ...")
        crawl = Crawler(self.client, self.target, self.max_pages, self.max_depth).crawl()
        announce(f"Discovered {len(crawl.pages)} pages, "
                 f"{len(crawl.param_urls)} parameterised URLs, "
                 f"{len(crawl.forms)} forms.")

        findings: list[Finding] = []
        for cls in self.check_classes:
            announce(f"Running check: {cls.name}")
            check = cls(self.client, self.target, crawl)
            findings.extend(check.run())

        findings.sort(key=lambda f: f.severity, reverse=True)
        return ScanResult(
            target=self.target,
            crawl=crawl,
            findings=findings,
            requests_sent=self.client.request_count,
        )
