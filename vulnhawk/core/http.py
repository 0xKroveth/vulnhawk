"""Thin HTTP client wrapper with rate limiting and sane defaults.

Keeping every request behind one client lets us enforce a global delay
(low-and-slow is polite and avoids hammering a target) and a consistent
User-Agent and timeout. It also carries authentication state (custom headers
and cookies) so the scanner can be pointed at pages behind a login.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import requests

from .. import __version__


@dataclass
class ClientConfig:
    delay: float = 0.3          # seconds between requests
    timeout: float = 10.0
    verify_tls: bool = True
    user_agent: str = f"VulnHawk/{__version__} (+authorized-testing)"
    # Authentication: extra headers (e.g. Authorization) and cookies applied
    # to every request so authenticated areas can be scanned.
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


class HttpClient:
    def __init__(self, config: ClientConfig | None = None) -> None:
        self.config = config or ClientConfig()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = self.config.user_agent
        self.session.headers.update(self.config.headers)
        self.session.cookies.update(self.config.cookies)
        self._last_request = 0.0
        self.request_count = 0

    def _throttle(self) -> None:
        elapsed = time.monotonic() - self._last_request
        wait = self.config.delay - elapsed
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def request(self, method: str, url: str, **kwargs) -> requests.Response | None:
        self._throttle()
        self.request_count += 1
        kwargs.setdefault("timeout", self.config.timeout)
        kwargs.setdefault("verify", self.config.verify_tls)
        kwargs.setdefault("allow_redirects", True)
        try:
            return self.session.request(method, url, **kwargs)
        except requests.RequestException:
            return None

    def get(self, url: str, **kwargs) -> requests.Response | None:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response | None:
        return self.request("POST", url, **kwargs)
