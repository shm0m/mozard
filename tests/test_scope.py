from __future__ import annotations

import pytest

from mozard.core.errors import ScopeViolationError
from mozard.core.scope import HostRule, ScopeGuard


@pytest.mark.anyio
@pytest.mark.parametrize(
    "url",
    [
        "ftp://127.0.0.1/x",
        "file:///etc/passwd",
        "http://user:pass@127.0.0.1/",
        "http://evil.example.org/",
        "http://127.0.0.2/",
        "http:///nohost",
    ],
)
async def test_rejects_urls_outside_scope(url: str) -> None:
    guard = ScopeGuard.from_hosts(["127.0.0.1"])
    with pytest.raises(ScopeViolationError):
        await guard.check(url)


@pytest.mark.anyio
async def test_accepts_explicit_loopback_address() -> None:
    await ScopeGuard.from_hosts(["127.0.0.1"]).check("http://127.0.0.1:8000/query")


@pytest.mark.anyio
async def test_private_resolution_requires_explicit_authorization() -> None:
    guard = ScopeGuard.from_hosts(["localhost"])
    with pytest.raises(ScopeViolationError, match="non-public"):
        await guard.check("http://localhost:8000/")
    await ScopeGuard.from_hosts(["localhost"], allow_private_networks=True).check("http://localhost:8000/")


@pytest.mark.anyio
@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data", "http://[fe80::1]/"])
async def test_metadata_and_link_local_always_blocked(url: str) -> None:
    guard = ScopeGuard.from_hosts(["169.254.0.0/16", "fe80::/10"], allow_private_networks=True)
    with pytest.raises(ScopeViolationError, match="forbidden"):
        await guard.check(url)


def test_wildcard_matches_subdomains_only() -> None:
    rule = HostRule.parse("*.example.com")
    assert rule.matches_host("rag.example.com")
    assert not rule.matches_host("example.com")
    assert not rule.matches_host("rag.example.com.evil.net")


@pytest.mark.parametrize("entry", ["*", "*.com", "exa mple.com", "http://x", "10.0.0.0/33", ""])
def test_invalid_scope_entries(entry: str) -> None:
    with pytest.raises(ScopeViolationError):
        HostRule.parse(entry)


@pytest.mark.anyio
async def test_empty_allowlist_denies_everything() -> None:
    with pytest.raises(ScopeViolationError, match="outside"):
        await ScopeGuard.from_hosts([]).check("http://127.0.0.1/")
