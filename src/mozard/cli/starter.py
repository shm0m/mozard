from __future__ import annotations

import asyncio
import json
import re
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mozard.core.config import LimitsConfig, parse_config
from mozard.core.errors import ConfigurationError
from mozard.core.http import GuardedHttpClient
from mozard.core.scope import ScopeGuard, is_loopback_host

BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
MAX_SCHEMA_BYTES = 20_000_000


def authorized_hosts(host: str) -> list[str]:
    return list(dict.fromkeys([host, "127.0.0.1", "::1"])) if is_loopback_host(host) else [host]


def read_schema(source: str, allow_private: bool) -> Any:
    if source.startswith(("http://", "https://")):
        return asyncio.run(download_schema(source, allow_private))
    try:
        return json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ConfigurationError(f"cannot read the OpenAPI JSON document {source}: {error}") from None


async def download_schema(source: str, allow_private: bool) -> Any:
    host = (urlsplit(source).hostname or "").lower()
    guard = ScopeGuard.from_hosts(authorized_hosts(host), allow_private or is_loopback_host(host))
    http = GuardedHttpClient(guard, LimitsConfig(max_response_bytes=MAX_SCHEMA_BYTES))
    try:
        exchange = await http.request("GET", source)
    finally:
        await http.aclose()
    if not exchange.ok:
        raise ConfigurationError(f"{source} answered with HTTP {exchange.status}")
    return exchange.json()


def toml_text(value: str) -> str:
    encodable = value.encode("utf-8", "replace").decode("utf-8")
    return json.dumps(encodable, ensure_ascii=False).replace("\x7f", "\\u007F")


def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str):
        return toml_text(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value if item is not None) + "]"
    if isinstance(value, dict):
        pairs = [
            f"{key if BARE_KEY.fullmatch(key) else toml_text(key)} = {toml_value(item)}"
            for key, item in value.items()
            if item is not None
        ]
        return "{ " + ", ".join(pairs) + " }" if pairs else "{}"
    return repr(value)


def toml_table(header: str, values: dict[str, Any]) -> str:
    lines = [f"{key} = {toml_value(value)}" for key, value in values.items() if value not in ({}, None)]
    return "\n".join([header, *lines, ""])


def starter_config(
    url: str, options: dict[str, Any], auth: dict[str, str], identities: list[str], allow_private: bool
) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        raise ConfigurationError(f"{url} is not an absolute URL")

    def credentials(variable: str) -> dict[str, str]:
        return {**auth, "token_env": variable} if auth else {}

    tables = [
        toml_table("[target]", {"name": host}),
        toml_table("[target.api]", {"connector": "http", "url": url, "auth": credentials("RAG_API_TOKEN")}),
        toml_table("[target.api.options]", options),
    ]
    for identity in identities:
        variable = f"RAG_{re.sub(r'[^A-Z0-9]', '_', identity.upper())}_TOKEN"
        tables.append(
            toml_table("[[target.api.identities]]", {"name": identity, "auth": credentials(variable)})
        )
    tables += [
        toml_table(
            "[scope]",
            {
                "allowed_hosts": authorized_hosts(host),
                "allow_private_networks": allow_private or is_loopback_host(host),
                "allow_ingestion": False,
            },
        ),
        toml_table(
            "[limits]",
            {"max_requests": 400, "concurrency": 4, "requests_per_second": 5, "timeout_seconds": 30},
        ),
        toml_table(
            "[audit]",
            {"mode": "blackbox", "profile": "quick", "fail_on": "high", "exposure": "internal"},
        ),
    ]
    content = "\n".join(tables)
    parse_config(tomllib.loads(content))
    return content
