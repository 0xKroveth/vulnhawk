"""Base class every check extends.

A check receives the shared HTTP client, the target and the crawl result,
and yields Finding objects. Keeping the interface this small makes checks
easy to add, test and reason about in isolation.
"""

from __future__ import annotations

import abc
from collections.abc import Iterator

from ..core.http import HttpClient
from ..core.target import Target
from ..core.crawler import CrawlResult
from ..core.findings import Finding


class Check(abc.ABC):
    name: str = "check"
    description: str = ""

    def __init__(self, client: HttpClient, target: Target, crawl: CrawlResult) -> None:
        self.client = client
        self.target = target
        self.crawl = crawl

    @abc.abstractmethod
    def run(self) -> Iterator[Finding]:
        ...
