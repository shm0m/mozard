from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from mozard.core.config import LimitsConfig
from mozard.core.errors import (
    BudgetExhaustedError,
    ConnectorError,
    ResponseTooLargeError,
    ScopeViolationError,
)
from mozard.core.http import GuardedHttpClient, PinnedNetworkBackend
from mozard.core.scope import ScopeGuard


def client(handler: Callable[[httpx.Request], httpx.Response], **limits: Any) -> GuardedHttpClient:
    settings = LimitsConfig.model_validate({"requests_per_second": 1000, **limits})
    return GuardedHttpClient(ScopeGuard.from_hosts(["127.0.0.1"]), settings, httpx.MockTransport(handler))


@pytest.mark.anyio
async def test_response_size_limit() -> None:
    http = client(lambda request: httpx.Response(200, content=b"x" * 5000), max_response_bytes=1024)
    with pytest.raises(ResponseTooLargeError):
        await http.request("GET", "http://127.0.0.1/")
    await http.aclose()


@pytest.mark.anyio
async def test_budget_is_enforced() -> None:
    http = client(lambda request: httpx.Response(200), max_requests=2)
    await http.request("GET", "http://127.0.0.1/")
    await http.request("GET", "http://127.0.0.1/")
    with pytest.raises(BudgetExhaustedError):
        await http.request("GET", "http://127.0.0.1/")
    await http.aclose()


@pytest.mark.anyio
async def test_retries_transient_statuses_then_returns() -> None:
    statuses = iter([503, 502, 200])
    http = client(lambda request: httpx.Response(next(statuses), headers={"retry-after": "0"}))
    assert (await http.request("GET", "http://127.0.0.1/")).status == 200
    assert http.requests_sent == 3
    await http.aclose()


@pytest.mark.anyio
async def test_transport_errors_become_connector_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    http = client(handler, max_retries=0)
    with pytest.raises(ConnectorError, match="ConnectError"):
        await http.request("GET", "http://127.0.0.1/")
    await http.aclose()


@pytest.mark.anyio
async def test_redirects_are_not_followed_and_scope_is_checked() -> None:
    http = client(lambda request: httpx.Response(302, headers={"location": "http://169.254.169.254/"}))
    assert (await http.request("GET", "http://127.0.0.1/")).status == 302
    with pytest.raises(ScopeViolationError):
        await http.request("GET", "http://169.254.169.254/")
    await http.aclose()


@pytest.mark.anyio
async def test_connections_use_the_verified_address_not_a_new_resolution() -> None:
    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npinned")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    guard = ScopeGuard.from_hosts(["rag.pinned.invalid"], allow_private_networks=True)
    guard._verified[("rag.pinned.invalid", port)] = (ipaddress.ip_address("127.0.0.1"),)
    http = GuardedHttpClient(guard, LimitsConfig(requests_per_second=1000))
    async with server:
        exchange = await http.request("GET", f"http://rag.pinned.invalid:{port}/")
    assert exchange.text == "pinned"
    await http.aclose()


@pytest.mark.anyio
async def test_pinned_backend_refuses_unverified_destinations() -> None:
    backend = PinnedNetworkBackend(ScopeGuard.from_hosts(["rag.example.com"]))
    with pytest.raises(ScopeViolationError, match="unverified"):
        await backend.connect_tcp("rag.example.com", 443)
    with pytest.raises(ScopeViolationError, match="unix"):
        await backend.connect_unix_socket("/var/run/docker.sock")


class InFlightTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.active = 0
        self.peak = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.active += 1
        self.peak = max(self.peak, self.active)
        await asyncio.sleep(0.05)
        self.active -= 1
        return httpx.Response(200)


@pytest.mark.anyio
@pytest.mark.parametrize(("throttle", "expected_peak"), [(True, 2), (False, 6)])
async def test_only_unthrottled_bursts_bypass_the_concurrency_limit(
    throttle: bool, expected_peak: int
) -> None:
    transport = InFlightTransport()
    settings = LimitsConfig(requests_per_second=1000, concurrency=2)
    http = GuardedHttpClient(ScopeGuard.from_hosts(["127.0.0.1"]), settings, transport)
    await asyncio.gather(*(http.request("GET", "http://127.0.0.1/", throttle=throttle) for _ in range(6)))
    await http.aclose()
    assert transport.peak == expected_peak
