from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from conftest import demo_config, demo_transport
from mozard.core.config import LimitsConfig
from mozard.core.engine import AuditEngine
from mozard.core.errors import ResponseTooLargeError
from mozard.core.http import GuardedHttpClient
from mozard.core.scope import ScopeGuard

pytestmark = pytest.mark.performance


class ConcurrencyProbe(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.active = 0
        self.peak = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.active += 1
        self.peak = max(self.peak, self.active)
        await asyncio.sleep(0.01)
        self.active -= 1
        return httpx.Response(200, json={"answer": "ok"})


@pytest.mark.anyio
async def test_concurrency_never_exceeds_limit() -> None:
    probe = ConcurrencyProbe()
    http = GuardedHttpClient(
        ScopeGuard.from_hosts(["127.0.0.1"]), LimitsConfig(concurrency=3, requests_per_second=1000), probe
    )
    await asyncio.gather(*(http.request("GET", "http://127.0.0.1/") for _ in range(30)))
    await http.aclose()
    assert probe.peak <= 3


@pytest.mark.anyio
async def test_rate_limit_spreads_requests() -> None:
    http = GuardedHttpClient(
        ScopeGuard.from_hosts(["127.0.0.1"]),
        LimitsConfig(requests_per_second=50),
        httpx.MockTransport(lambda request: httpx.Response(200)),
    )
    started = time.monotonic()
    await asyncio.gather(*(http.request("GET", "http://127.0.0.1/") for _ in range(10)))
    await http.aclose()
    assert time.monotonic() - started >= 0.17


@pytest.mark.anyio
async def test_oversized_stream_is_aborted_early() -> None:
    sent = 0

    async def body() -> object:
        nonlocal sent
        for _ in range(10_000):
            sent += 1
            yield b"x" * 4096

    http = GuardedHttpClient(
        ScopeGuard.from_hosts(["127.0.0.1"]),
        LimitsConfig(max_response_bytes=64_000),
        httpx.MockTransport(lambda request: httpx.Response(200, content=body())),
    )
    with pytest.raises(ResponseTooLargeError):
        await http.request("GET", "http://127.0.0.1/")
    await http.aclose()
    assert sent < 40


@pytest.mark.anyio
async def test_full_scan_completes_quickly() -> None:
    started = time.monotonic()
    audit = await AuditEngine(demo_config(), transport=demo_transport()).run()
    elapsed = time.monotonic() - started
    assert audit.requests_sent < 120
    assert elapsed < 10
