from __future__ import annotations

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
from mozard.core.http import GuardedHttpClient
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
