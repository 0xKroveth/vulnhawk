"""Target definition and scope enforcement.

Scope is a safety control, not a convenience: the scanner must never send a
request to a host the operator did not name. Every candidate URL is checked
against the target host before any check touches it.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse, urljoin


@dataclass(frozen=True)
class Target:
    base_url: str
    host: str
    scheme: str

    @classmethod
    def from_url(cls, raw: str) -> "Target":
        if "://" not in raw:
            raw = "http://" + raw
        parsed = urlparse(raw)
        if not parsed.netloc:
            raise ValueError(f"Could not parse a host from: {raw!r}")
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Only http/https targets are supported, got {parsed.scheme!r}")
        base = f"{parsed.scheme}://{parsed.netloc}"
        return cls(base_url=base, host=parsed.netloc, scheme=parsed.scheme)

    def in_scope(self, url: str) -> bool:
        """True only when url points at exactly this host (same netloc)."""
        try:
            netloc = urlparse(url).netloc
        except ValueError:
            return False
        return netloc == self.host

    def resolve(self, link: str) -> str:
        """Turn a possibly-relative link into an absolute URL on this target."""
        return urljoin(self.base_url + "/", link)
