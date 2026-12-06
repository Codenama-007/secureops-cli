"""Rate-limited, scope-enforced httpx client for Phase 2 black-box probing."""

from __future__ import annotations

import time
from urllib.parse import urlparse

import httpx


class ScopeViolationError(Exception):
    """Raised when a request targets a host outside the authorized scope."""


class ScopedHttpClient:
    """Thin wrapper around httpx.Client that enforces scope and rate limiting."""

    def __init__(
        self,
        allowed_host: str,
        requests_per_second: float = 5.0,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.allowed_host = allowed_host.lower()
        self.min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._last_request_time = 0.0
        self._client = httpx.Client(timeout=timeout, follow_redirects=False, transport=transport)

    def _check_scope(self, url: str) -> None:
        host = urlparse(url).netloc.lower()
        if host != self.allowed_host:
            raise ScopeViolationError(f"Out-of-scope host '{host}' (allowed: '{self.allowed_host}')")

    def _throttle(self) -> None:
        if self.min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_request_time = time.monotonic()

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Send a scope-checked, rate-limited HTTP request."""
        self._check_scope(url)
        self._throttle()
        return self._client.request(method, url, **kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ScopedHttpClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()
