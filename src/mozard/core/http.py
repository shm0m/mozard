from __future__ import annotations

import asyncio
import json
import logging
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import httpcore
import httpx

from mozard import __version__
from mozard.core.config import LimitsConfig
from mozard.core.errors import (
    BudgetExhaustedError,
    ConnectorError,
    ResponseTooLargeError,
    ScopeViolationError,
)
from mozard.core.logging import log_event
from mozard.core.scope import ScopeGuard

logger = logging.getLogger("mozard.http")
PRIVATE_AUTHORITY_HINT = "to trust a private certificate authority, set SSL_CERT_FILE to its PEM file"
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


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, guard: ScopeGuard) -> None:
        self.guard = guard
        self.backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        addresses = self.guard.verified_addresses(host, port)
        for address in addresses[:-1]:
            try:
                return await self.backend.connect_tcp(
                    str(address), port, timeout, local_address, socket_options
                )
            except httpcore.ConnectError:
                continue
        return await self.backend.connect_tcp(
            str(addresses[-1]), port, timeout, local_address, socket_options
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise ScopeViolationError("unix sockets are outside the authorized scope")

    async def sleep(self, seconds: float) -> None:
        await self.backend.sleep(seconds)


def failure_reason(error: httpx.HTTPError) -> str:
    cause: BaseException | None = error
    while cause is not None:
        if isinstance(cause, ssl.SSLCertVerificationError):
            return f"TLS certificate refused ({cause.verify_message}); {PRIVATE_AUTHORITY_HINT}"
        cause = cause.__cause__ or cause.__context__
    return type(error).__name__


class PinnedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, guard: ScopeGuard, limits: httpx.Limits) -> None:
        super().__init__(limits=limits)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            network_backend=PinnedNetworkBackend(guard),
        )


class GuardedHttpClient:
    def __init__(
        self,
        guard: ScopeGuard,
        limits: LimitsConfig,
        transport: httpx.AsyncBaseTransport | None = None,
        proxy: str | None = None,
    ) -> None:
        self.guard = guard
        self.limits = limits
        self.requests_sent = 0
        self.budget: int | None = limits.max_requests
        pool_limits = httpx.Limits(
            max_connections=max(limits.concurrency * 2, limits.burst_size),
            max_keepalive_connections=limits.concurrency,
        )
        if transport is None:
            transport = (
                httpx.AsyncHTTPTransport(proxy=proxy, limits=pool_limits)
                if proxy
                else PinnedTransport(guard, pool_limits)
            )
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(limits.timeout_seconds),
            follow_redirects=False,
            transport=transport,
            trust_env=False,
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
            try:
                if throttle:
                    await self._throttle()
                    async with self._semaphore:
                        exchange = await self._send(method, url, headers, json_body, content)
                else:
                    exchange = await self._send(method, url, headers, json_body, content)
            except httpx.HTTPError as error:
                if attempt == attempts:
                    raise ConnectorError(f"{method} {url} failed: {failure_reason(error)}") from None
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
        if self.budget is not None and self.requests_sent >= self.budget:
            raise BudgetExhaustedError(f"request budget of {self.budget} exhausted")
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
