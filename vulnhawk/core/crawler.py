"""Discover in-scope pages, forms and injectable parameters.

A breadth-first crawl bounded by max_pages and max_depth. It records:
  - URLs that carry query-string parameters (GET injection points)
  - HTML forms with their action, method and input names (GET/POST points)

The crawler never leaves the target host; scope is enforced on every link.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from collections import deque
from urllib.parse import urlparse, parse_qs

from bs4 import BeautifulSoup

from .http import HttpClient
from .target import Target


@dataclass
class Form:
    action: str
    method: str                       # "get" or "post"
    inputs: list[str] = field(default_factory=list)
    # Names of <input type="file"> fields, for the file-upload check.
    file_inputs: list[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    # URL -> list of query parameter names
    param_urls: dict[str, list[str]] = field(default_factory=dict)
    forms: list[Form] = field(default_factory=list)


class Crawler:
    def __init__(self, client: HttpClient, target: Target,
                 max_pages: int = 50, max_depth: int = 3) -> None:
        self.client = client
        self.target = target
        self.max_pages = max_pages
        self.max_depth = max_depth

    def crawl(self) -> CrawlResult:
        result = CrawlResult()
        seen: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(self.target.base_url, 0)])

        while queue and len(result.pages) < self.max_pages:
            url, depth = queue.popleft()
            norm = url.split("#")[0]
            if norm in seen or depth > self.max_depth:
                continue
            seen.add(norm)

            if not self.target.in_scope(norm):
                continue

            resp = self.client.get(norm)
            if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            result.pages.append(norm)
            self._record_params(norm, result)

            soup = BeautifulSoup(resp.text, "html.parser")
            self._collect_forms(norm, soup, result)

            if depth < self.max_depth:
                for a in soup.find_all("a", href=True):
                    link = self.target.resolve(a["href"])
                    if self.target.in_scope(link) and link.split("#")[0] not in seen:
                        queue.append((link, depth + 1))

        return result

    def _record_params(self, url: str, result: CrawlResult) -> None:
        params = list(parse_qs(urlparse(url).query).keys())
        if params:
            result.param_urls[url] = params

    def _collect_forms(self, page_url: str, soup: BeautifulSoup, result: CrawlResult) -> None:
        for form in soup.find_all("form"):
            action = self.target.resolve(form.get("action") or page_url)
            if not self.target.in_scope(action):
                continue
            method = (form.get("method") or "get").lower()
            names = []
            file_inputs = []
            for inp in form.find_all(("input", "textarea", "select")):
                name = inp.get("name")
                if not name:
                    continue
                names.append(name)
                if inp.name == "input" and (inp.get("type") or "").lower() == "file":
                    file_inputs.append(name)
            if names:
                result.forms.append(
                    Form(action=action, method=method, inputs=names,
                         file_inputs=file_inputs)
                )
