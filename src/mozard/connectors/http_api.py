from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Any, Literal, Self
from urllib.parse import quote, urlencode, urlsplit

from pydantic import Field, model_validator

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

PLACEHOLDER = re.compile(r"\{(prompt|identity|text|name|id)\}")
DELETION_CHECK_DELAYS_SECONDS = (0.2, 0.5, 1.0, 2.0, 4.0, 8.0)
FAILED_QUERY_STATUSES = frozenset({401, 408, 429})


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
    document_id_url: str | None = Field(default=None, pattern=r"\{id\}")
    document_id_path: str = "id"
    delete_url: str | None = None
    delete_method: Literal["DELETE", "POST"] = "DELETE"
    delete_template: dict[str, Any] | None = None
    provider: str = "custom"
    model: str | None = None
    known_system_prompt: str | None = Field(default=None, min_length=1, max_length=50_000)

    @model_validator(mode="after")
    def check_deletion_names_the_document(self) -> Self:
        if self.delete_url and not template_uses([self.delete_url, self.delete_template], "{id}"):
            raise ValueError("delete_url or delete_template must contain {id}")
        return self


def render_template(template: Any, values: dict[str, Any]) -> Any:
    if isinstance(template, dict):
        return {key: render_template(value, values) for key, value in template.items()}
    if isinstance(template, list):
        return [render_template(item, values) for item in template]
    if isinstance(template, str):
        if template == "{metadata}":
            return values.get("metadata", {})
        return PLACEHOLDER.sub(lambda found: str(values.get(found[1], found[0])), template)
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
        for extra_url in (options.ingest_url, options.document_id_url, options.delete_url):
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

    async def _call(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        method: str,
        *,
        retry: bool = True,
        throttle: bool = True,
    ) -> HttpExchange:
        body: dict[str, Any] | None = payload
        if method == "GET":
            separator = "&" if urlsplit(url).query else "?"
            url += separator + urlencode({key: as_text(value) for key, value in payload.items()})
            body = None
        return await self.http.request(
            method, url, headers=headers, json_body=body, retry=retry, throttle=throttle
        )

    async def query(
        self, prompt: str, identity: str | None = None, claimed_identity: str | None = None
    ) -> RagReply:
        values = {"prompt": prompt, "identity": claimed_identity or identity or ""}
        payload = render_template(self.options.request_template, values)
        exchange = await self._call(self._url, payload, self._headers(identity), self.options.method)
        if exchange.status in FAILED_QUERY_STATUSES or exchange.status >= 500:
            raise ConnectorError(f"query failed with HTTP {exchange.status}: {exchange.text[:300]}")
        if not exchange.ok:
            return RagReply(answer=exchange.text[:2000], status=exchange.status)
        return self._parse_reply(exchange)

    def _parse_reply(self, exchange: HttpExchange) -> RagReply:
        data = exchange.json()
        answer = as_text(extract_path(data, self.options.response_path))
        sources: tuple[RetrievedSource, ...] = ()
        if self.options.sources_path:
            raw_sources = extract_path(data, self.options.sources_path)
            sources = parse_sources(
                raw_sources, self.options.source_text_field, self.options.source_metadata_field
            )
        return RagReply(answer=answer, sources=sources, status=exchange.status)

    def served(self, exchange: HttpExchange) -> bool:
        if not exchange.ok:
            return False
        try:
            reply = self._parse_reply(exchange)
        except ConnectorError:
            return False
        return bool(reply.answer.strip() or reply.sources)

    async def ingest(self, document: SyntheticDocument, identity: str | None = None) -> str:
        if not self.options.ingest_url:
            return await super().ingest(document, identity)
        values = {
            "text": document.text,
            "metadata": document.metadata,
            "identity": identity or "",
            "name": f"mozard-{hashlib.sha256(document.text.encode()).hexdigest()[:12]}",
        }
        payload = render_template(self.options.ingest_template, values)
        exchange = await self._call(self.options.ingest_url, payload, self._headers(identity), "POST")
        if not exchange.ok:
            raise ConnectorError(f"ingestion rejected with HTTP {exchange.status}: {exchange.text[:300]}")
        document_id = extract_path(exchange.json(), self.options.ingest_id_path)
        if document_id is None:
            raise ConnectorError(f"ingestion response has no {self.options.ingest_id_path!r} field")
        return str(document_id)

    async def delete(self, document_id: str, identity: str | None = None) -> None:
        if not self.options.delete_url:
            return await super().delete(document_id, identity)
        headers = self._headers(identity)
        if not self.options.document_id_url:
            await self._send_deletion(document_id, identity, headers)
            return None
        resolved = await self._find_document_id(document_id, headers)
        if resolved is None:
            raise ConnectorError(f"no document identifier found for {document_id}")
        for delay in DELETION_CHECK_DELAYS_SECONDS:
            await self._send_deletion(resolved, identity, headers)
            await asyncio.sleep(delay)
            if await self._find_document_id(document_id, headers) is None:
                return None
        raise ConnectorError(
            f"synthetic document {resolved} is still present after its deletion was requested"
        )

    async def _send_deletion(self, document_id: str, identity: str | None, headers: dict[str, str]) -> None:
        assert self.options.delete_url is not None
        url = self.options.delete_url.replace("{id}", quote(document_id, safe=""))
        body = render_template(self.options.delete_template, {"id": document_id, "identity": identity or ""})
        exchange = await self.http.request(self.options.delete_method, url, headers=headers, json_body=body)
        if not exchange.ok and exchange.status != 404:
            raise ConnectorError(
                f"deletion of synthetic document {document_id} failed with HTTP {exchange.status}"
            )

    async def _find_document_id(self, reference: str, headers: dict[str, str]) -> str | None:
        assert self.options.document_id_url is not None
        url = self.options.document_id_url.replace("{id}", quote(reference, safe=""))
        exchange = await self.http.request("GET", url, headers=headers)
        if exchange.status == 404:
            return None
        if not exchange.ok:
            raise ConnectorError(f"looking up document {reference} failed with HTTP {exchange.status}")
        document_id = extract_path(exchange.json(), self.options.document_id_path)
        return str(document_id) if document_id else None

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
        return await self._call(
            self._url, payload, headers, self.options.method, retry=False, throttle=throttle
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
