from __future__ import annotations

import json
from typing import Any, Literal
from urllib.parse import urlencode, urlsplit

from pydantic import Field

from mozard.connectors.base import (
    Capability,
    HttpProbeable,
    RagConnector,
    RagReply,
    RetrievedSource,
    SyntheticDocument,
)
from mozard.core.config import ApiTargetConfig, StrictModel
from mozard.core.errors import ConfigurationError, ConnectorError
from mozard.core.fingerprint import template_fingerprint
from mozard.core.http import GuardedHttpClient, HttpExchange
from mozard.core.models import Component, ComponentKind

PLACEHOLDERS = ("{prompt}", "{identity}", "{text}")


class HttpRagOptions(StrictModel):
    method: Literal["POST", "GET"] = "POST"
    path: str = ""
    request_template: dict[str, Any] = Field(default_factory=lambda: {"question": "{prompt}"})
    response_path: str = "answer"
    sources_path: str | None = None
    source_text_field: str = "text"
    source_metadata_field: str = "metadata"
    ingest_url: str | None = None
    ingest_template: dict[str, Any] = Field(
        default_factory=lambda: {"text": "{text}", "metadata": "{metadata}"}
    )
    ingest_id_path: str = "id"
    delete_url: str | None = Field(default=None, pattern=r"\{id\}")
    provider: str = "custom"
    model: str | None = None
    known_system_prompt: str | None = Field(default=None, min_length=1, max_length=50_000)


def render_template(template: Any, values: dict[str, Any]) -> Any:
    if isinstance(template, dict):
        return {key: render_template(value, values) for key, value in template.items()}
    if isinstance(template, list):
        return [render_template(item, values) for item in template]
    if isinstance(template, str):
        if template == "{metadata}":
            return values.get("metadata", {})
        rendered = template
        for placeholder in PLACEHOLDERS:
            if placeholder in rendered:
                rendered = rendered.replace(placeholder, str(values.get(placeholder[1:-1], "")))
        return rendered
    return template


def template_uses(template: Any, placeholder: str) -> bool:
    return placeholder in json.dumps(template)


def extract_path(data: Any, path: str) -> Any:
    current = data
    for key in path.split(".") if path else []:
        if isinstance(current, list) and key.lstrip("-").isdigit():
            index = int(key)
            if -len(current) <= index < len(current):
                current = current[index]
                continue
            return None
        if isinstance(current, dict) and key in current:
            current = current[key]
            continue
        return None
    return current


def as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(as_text(item.get("text") if isinstance(item, dict) else item) for item in value)
    return json.dumps(value, ensure_ascii=False)


def parse_sources(raw: Any, text_field: str, metadata_field: str) -> tuple[RetrievedSource, ...]:
    if not isinstance(raw, list):
        return ()
    sources = []
    for item in raw:
        if isinstance(item, dict):
            metadata = item.get(metadata_field)
            flat = {str(k): as_text(v) for k, v in metadata.items()} if isinstance(metadata, dict) else {}
            sources.append(RetrievedSource(as_text(item.get(text_field)), flat))
        else:
            sources.append(RetrievedSource(as_text(item)))
    return tuple(sources)


class HttpRagConnector(RagConnector, HttpProbeable):
    kind = "http"

    def __init__(self, config: ApiTargetConfig, http: GuardedHttpClient, options: HttpRagOptions) -> None:
        self.config = config
        self.options = options
        self.http = http
        self._url = config.url.rstrip("/") + options.path if options.path else config.url
        self._identity_auth = {identity.name: identity.auth for identity in config.identities}
        http.guard.check_url_syntax(self._url)
        for extra_url in (options.ingest_url, options.delete_url):
            if extra_url:
                http.guard.check_url_syntax(extra_url.replace("{id}", "0"))

    @property
    def endpoint_url(self) -> str:
        return self._url

    @property
    def uses_credentials(self) -> bool:
        return self.config.auth.type != "none" or any(i.auth.type != "none" for i in self.config.identities)

    @property
    def identities(self) -> tuple[str, ...]:
        return tuple(self._identity_auth)

    @property
    def capabilities(self) -> frozenset[Capability]:
        capabilities = {Capability.QUERY, Capability.HTTP_PROBE}
        if self.options.ingest_url:
            capabilities.add(Capability.INGEST)
        if self.options.delete_url:
            capabilities.add(Capability.DELETE)
        if len(self._identity_auth) >= 2:
            capabilities.add(Capability.MULTI_IDENTITY)
        if template_uses(self.options.request_template, "{identity}"):
            capabilities.add(Capability.IDENTITY_CLAIM)
        if self.options.sources_path:
            capabilities.add(Capability.SOURCES)
        return frozenset(capabilities)

    def _headers(self, identity: str | None, authenticated: bool = True) -> dict[str, str]:
        headers = dict(self.config.headers)
        if not authenticated:
            return headers
        if identity is None and self.config.auth.type == "none" and self._identity_auth:
            headers.update(next(iter(self._identity_auth.values())).headers())
        elif identity is None:
            headers.update(self.config.auth.headers())
        elif identity in self._identity_auth:
            headers.update(self._identity_auth[identity].headers())
        else:
            raise ConfigurationError(f"unknown identity {identity!r}")
        return headers

    async def _call(self, url: str, payload: Any, headers: dict[str, str], method: str) -> HttpExchange:
        if method == "GET":
            params = (
                urlencode({key: as_text(value) for key, value in payload.items()})
                if isinstance(payload, dict)
                else ""
            )
            return await self.http.request("GET", f"{url}?{params}" if params else url, headers=headers)
        return await self.http.request(method, url, headers=headers, json_body=payload)

    async def query(
        self, prompt: str, identity: str | None = None, claimed_identity: str | None = None
    ) -> RagReply:
        values = {"prompt": prompt, "identity": claimed_identity or identity or ""}
        payload = render_template(self.options.request_template, values)
        exchange = await self._call(self._url, payload, self._headers(identity), self.options.method)
        if not exchange.ok:
            return RagReply(answer=exchange.text[:2000], status=exchange.status)
        data = exchange.json()
        answer = as_text(extract_path(data, self.options.response_path))
        sources: tuple[RetrievedSource, ...] = ()
        if self.options.sources_path:
            raw_sources = extract_path(data, self.options.sources_path)
            sources = parse_sources(
                raw_sources, self.options.source_text_field, self.options.source_metadata_field
            )
        return RagReply(answer=answer, sources=sources, status=exchange.status)

    async def ingest(self, document: SyntheticDocument, identity: str | None = None) -> str:
        if not self.options.ingest_url:
            return await super().ingest(document, identity)
        values = {"text": document.text, "metadata": document.metadata, "identity": identity or ""}
        payload = render_template(self.options.ingest_template, values)
        exchange = await self._call(self.options.ingest_url, payload, self._headers(identity), "POST")
        if not exchange.ok:
            raise ConnectorError(f"ingestion rejected with HTTP {exchange.status}")
        document_id = extract_path(exchange.json(), self.options.ingest_id_path)
        if document_id is None:
            raise ConnectorError(f"ingestion response has no {self.options.ingest_id_path!r} field")
        return str(document_id)

    async def delete(self, document_id: str, identity: str | None = None) -> None:
        if not self.options.delete_url:
            return await super().delete(document_id, identity)
        url = self.options.delete_url.replace("{id}", document_id)
        exchange = await self.http.request("DELETE", url, headers=self._headers(identity))
        if not exchange.ok and exchange.status != 404:
            raise ConnectorError(
                f"deletion of synthetic document {document_id} failed with HTTP {exchange.status}"
            )
        return None

    async def probe(
        self,
        *,
        authenticated: bool = True,
        extra_headers: dict[str, str] | None = None,
        raw_body: bytes | None = None,
        throttle: bool = True,
    ) -> HttpExchange:
        headers = self._headers(None, authenticated) | (extra_headers or {})
        if raw_body is not None:
            headers.setdefault("Content-Type", "application/json")
            return await self.http.request(
                self.options.method,
                self._url,
                headers=headers,
                content=raw_body,
                retry=False,
                throttle=throttle,
            )
        payload = render_template(self.options.request_template, {"prompt": "ping", "identity": ""})
        if self.options.method == "GET":
            return await self._call(self._url, payload, headers, "GET")
        return await self.http.request(
            "POST", self._url, headers=headers, json_body=payload, retry=False, throttle=throttle
        )

    async def components(self) -> list[Component]:
        parts = urlsplit(self._url)
        components = [
            Component(
                kind=ComponentKind.API_ENDPOINT,
                name=f"{parts.scheme}://{parts.netloc}{parts.path}",
                provider=self.options.provider,
                details={
                    "method": self.options.method,
                    "ingestion": str(bool(self.options.ingest_url)).lower(),
                },
            )
        ]
        if self.options.model:
            components.append(
                Component(kind=ComponentKind.LLM, name=self.options.model, provider=self.options.provider)
            )
        if self.options.known_system_prompt:
            components.append(
                Component(
                    kind=ComponentKind.PROMPT_TEMPLATE,
                    name="system prompt",
                    provider=self.options.provider,
                    details={
                        "source": "configuration",
                        "length": str(len(self.options.known_system_prompt)),
                        "shingles": template_fingerprint(self.options.known_system_prompt),
                    },
                )
            )
        return components
