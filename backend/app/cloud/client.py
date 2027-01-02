"""backend/app/cloud/client.py - authenticated HTTP link to the Cloudflare Worker, with retries."""
import asyncio
import logging
import time
from typing import Any

import httpx

from ..core.errors import ApiError

log = logging.getLogger("quillgate.cloud")

RETRY_DELAYS = (0.5, 1.0, 2.0)
RETRY_STATUS = frozenset({502, 503, 504})
REPORT_INTERVAL_SECONDS = 60.0


class CloudUnavailable(ApiError):
    """The Worker gave no usable answer. A write may or may not have been applied."""

    def __init__(self, message: str = "The cloud service cannot be reached. Try again in a moment.") -> None:
        super().__init__("CLOUD_UNAVAILABLE", message)


class CloudClient:
    """One pooled connection to the Worker. Callers make retried writes safe with an op_id."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.max_retries = max_retries
        self._http = httpx.AsyncClient(
            base_url=base_url.strip().rstrip("/"),
            headers={"Authorization": f"Bearer {token.strip()}"},
            timeout=timeout,
            transport=transport,
        )
        self.outage_pending = False
        self._last_report = float("-inf")

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Send one request; retry only when the Worker did not handle it."""
        reason = ""
        for attempt in range(self.max_retries + 1):
            if attempt:
                await asyncio.sleep(RETRY_DELAYS[min(attempt - 1, len(RETRY_DELAYS) - 1)])
            try:
                res = await self._http.request(method, path, **kwargs)
            except httpx.TransportError as exc:
                reason = type(exc).__name__
                continue
            if res.status_code in RETRY_STATUS:
                reason = f"HTTP {res.status_code}"
                continue
            if res.status_code == 401:
                log.error("cloud token rejected")
                raise ApiError("INTERNAL_ERROR", "The cloud service refused this server's credentials.")
            if res.status_code == 429:
                self._note_outage("HTTP 429")
                raise CloudUnavailable("The free daily cloud limit is used up. It resets at 00:00 UTC.")
            return res
        self._note_outage(reason)
        raise CloudUnavailable()

    def _note_outage(self, reason: str) -> None:
        log.error("cloud unavailable: %s", reason)
        self.outage_pending = True

    def take_outage_report(self) -> bool:
        """True when an outage should be recorded now; at most once a minute."""
        now = time.monotonic()
        if not self.outage_pending or now - self._last_report < REPORT_INTERVAL_SECONDS:
            return False
        self._last_report = now
        self.outage_pending = False
        return True

    async def health_ms(self) -> float:
        t0 = time.perf_counter()
        res = await self.request("GET", "/health")
        if res.status_code != 200:
            raise CloudUnavailable()
        return round((time.perf_counter() - t0) * 1000, 2)

    async def close(self) -> None:
        await self._http.aclose()
