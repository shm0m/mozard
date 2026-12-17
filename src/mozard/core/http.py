from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any

import httpx

from mozard import __version__
from mozard.core.config import LimitsConfig
from mozard.core.errors import BudgetExhaustedError, ConnectorError, ResponseTooLargeError
from mozard.core.logging import log_event
from mozard.core.scope import ScopeGuard

logger = logging.getLogger("mozard.http")
RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 10.0


@dataclass(frozen=True)
class HttpExchange:
    method: str
    url: str
    status: int
    headers: httpx.Headers
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            raise ConnectorError(f"{self.method} {self.url} returned non-JSON content") from None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class GuardedHttpClient:
    def __init__(
        self,
        guard: ScopeGuard,
        limits: LimitsConfig,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.guard = guard
        self.limits = limits
        self.requests_sent = 0
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(limits.timeout_seconds),
            follow_redirects=False,
            transport=transport,
            limits=httpx.Limits(
                max_connections=limits.concurrency * 2, max_keepalive_connections=limits.concurrency
            ),
            headers={"User-Agent": f"mozard/{__version__}"},
        )
        self._semaphore = asyncio.Semaphore(limits.concurrency)
        self._interval = 1.0 / limits.requests_per_second
        self._next_slot = 0.0
        self._rate_lock = asyncio.Lock()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        retry: bool = True,
        throttle: bool = True,
    ) -> HttpExchange:
        await self.guard.check(url)
        attempts = self.limits.max_retries + 1 if retry else 1
        for attempt in range(1, attempts + 1):
            self._consume_budget()
            if throttle:
                await self._throttle()
            try:
                async with self._semaphore:
                    exchange = await self._send(method, url, headers, json_body, content)
            except httpx.HTTPError as error:
                if attempt == attempts:
                    raise ConnectorError(f"{method} {url} failed: {type(error).__name__}") from None
                await asyncio.sleep(0.2 * 2**attempt)
                continue
            log_event(logger, logging.DEBUG, "http exchange", method=method, url=url, status=exchange.status)
            if exchange.status in RETRYABLE_STATUSES and attempt < attempts:
                await asyncio.sleep(self._retry_delay(exchange, attempt))
                continue
            return exchange
        raise ConnectorError(f"{method} {url} exhausted its retries")

    async def aclose(self) -> None:
        await self._client.aclose()

    def _consume_budget(self) -> None:
        if self.requests_sent >= self.limits.max_requests:
            raise BudgetExhaustedError(f"request budget of {self.limits.max_requests} exhausted")
        self.requests_sent += 1

    async def _throttle(self) -> None:
        loop = asyncio.get_running_loop()
        async with self._rate_lock:
            now = loop.time()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self._interval
        if wait > 0:
            await asyncio.sleep(wait)

    @staticmethod
    def _retry_delay(exchange: HttpExchange, attempt: int) -> float:
        retry_after = exchange.headers.get("retry-after", "")
        if retry_after.isdigit():
            return min(float(retry_after), MAX_RETRY_AFTER_SECONDS)
        return min(0.5 * 2**attempt, MAX_RETRY_AFTER_SECONDS)

    async def _send(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        json_body: Any,
        content: bytes | None,
    ) -> HttpExchange:
        limit = self.limits.max_response_bytes
        async with self._client.stream(
            method, url, headers=headers, json=json_body, content=content
        ) as response:
            declared = response.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > limit:
                raise ResponseTooLargeError(
                    f"{url} announced {declared} bytes, above the {limit} bytes limit"
                )
            buffer = bytearray()
            async for chunk in response.aiter_bytes():
                buffer.extend(chunk)
                if len(buffer) > limit:
                    raise ResponseTooLargeError(f"{url} exceeded the {limit} bytes response limit")
            return HttpExchange(method, url, response.status_code, response.headers, bytes(buffer))
