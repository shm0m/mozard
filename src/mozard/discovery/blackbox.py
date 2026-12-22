from __future__ import annotations

import re
from urllib.parse import urlsplit

from mozard.connectors.base import HttpProbeable
from mozard.core.errors import ConnectorError
from mozard.core.http import GuardedHttpClient
from mozard.core.models import Component, ComponentKind

SCHEMA_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
SENSITIVE_PATH = re.compile(
    r"ingest|upload|document|collection|index|admin|debug|internal|/config(?=/|$)", re.IGNORECASE
)
PATH_PARAMETER = re.compile(r"\{[^{}]*\}")
FINGERPRINT_HEADERS = ("server", "x-powered-by", "via", "x-ratelimit-limit", "ratelimit-limit")
MAX_LISTED_PATHS = 25


async def discover_http_surface(connector: HttpProbeable, http: GuardedHttpClient) -> list[Component]:
    parts = urlsplit(connector.endpoint_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    details: dict[str, str] = {"transport": parts.scheme}
    try:
        exchange = await connector.probe()
    except ConnectorError as error:
        details["probe_error"] = str(error)
    else:
        details["probe_status"] = str(exchange.status)
        details.update(
            {name: exchange.headers[name] for name in FINGERPRINT_HEADERS if name in exchange.headers}
        )
    probe_errors: list[str] = []
    for path in SCHEMA_PATHS:
        try:
            schema_exchange = await http.request("GET", origin + path, retry=False)
        except ConnectorError as error:
            probe_errors.append(f"{path}: {error}")
            continue
        if not schema_exchange.ok:
            continue
        try:
            schema = schema_exchange.json()
        except ConnectorError:
            continue
        paths = sorted(schema.get("paths", {})) if isinstance(schema, dict) else []
        if not paths:
            continue
        sensitive = [
            path_name for path_name in paths if SENSITIVE_PATH.search(PATH_PARAMETER.sub("", path_name))
        ]
        details["public_schema"] = path
        details["schema_title"] = str((schema.get("info") or {}).get("title", ""))[:120]
        details["schema_paths"] = ",".join(paths[:MAX_LISTED_PATHS])
        details["sensitive_paths"] = ",".join(sensitive[:MAX_LISTED_PATHS])
        break
    if probe_errors:
        details["schema_probe_errors"] = "; ".join(probe_errors)[:500]
    return [
        Component(
            kind=ComponentKind.API_ENDPOINT, name=origin, provider="http", source="discovery", details=details
        )
    ]
