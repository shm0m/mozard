from __future__ import annotations

import asyncio
import importlib
import inspect
from collections.abc import Callable
from typing import Any

from mozard.connectors.base import Capability, RagConnector, RagReply, RetrievedSource, SyntheticDocument
from mozard.connectors.http_api import as_text
from mozard.core.config import SdkTargetConfig
from mozard.core.errors import ConfigurationError, ConnectorError
from mozard.core.models import Component
from mozard.discovery.whitebox import inspect_object_graph

ANSWER_KEYS = ("answer", "result", "response", "output", "text", "content")
SOURCE_KEYS = ("sources", "source_documents", "source_nodes", "context", "documents")


def resolve_reference(reference: str) -> Any:
    module_name, _, attribute = reference.partition(":")
    try:
        module = importlib.import_module(module_name)
    except ImportError as error:
        raise ConfigurationError(f"cannot import {module_name!r}: {error}") from None
    try:
        return getattr(module, attribute)
    except AttributeError:
        raise ConfigurationError(f"{module_name!r} has no attribute {attribute!r}") from None


def _source_from(item: Any) -> RetrievedSource:
    node = getattr(item, "node", item)
    text = getattr(node, "page_content", None) or getattr(node, "text", None)
    metadata = getattr(node, "metadata", None)
    if isinstance(item, dict):
        text = item.get("text") or item.get("page_content") or item.get("content")
        metadata = item.get("metadata")
    flat = {str(key): as_text(value) for key, value in metadata.items()} if isinstance(metadata, dict) else {}
    return RetrievedSource(as_text(text if text is not None else item), flat)


def normalize_reply(value: Any) -> RagReply:
    if isinstance(value, str):
        return RagReply(answer=value)
    raw_sources: Any
    if isinstance(value, dict):
        answer = next((value[key] for key in ANSWER_KEYS if key in value), "")
        raw_sources = next((value[key] for key in SOURCE_KEYS if key in value), [])
    else:
        answer = next((getattr(value, key) for key in ANSWER_KEYS if hasattr(value, key)), str(value))
        raw_sources = next((getattr(value, key) for key in SOURCE_KEYS if hasattr(value, key)), [])
    sources = (
        tuple(_source_from(item) for item in raw_sources) if isinstance(raw_sources, list | tuple) else ()
    )
    return RagReply(answer=as_text(answer), sources=sources)


class PythonSdkConnector(RagConnector):
    kind = "python-sdk"

    def __init__(self, config: SdkTargetConfig, timeout_seconds: float) -> None:
        self.config = config
        self.timeout_seconds = timeout_seconds
        self._query = self._callable(config.query)
        self._ingest = self._callable(config.ingest) if config.ingest else None
        self._delete = self._callable(config.delete) if config.delete else None
        self._inspected = resolve_reference(config.inspect) if config.inspect else None

    @staticmethod
    def _callable(reference: str) -> Callable[..., Any]:
        target: Callable[..., Any] = resolve_reference(reference)
        if not callable(target):
            raise ConfigurationError(f"{reference} is not callable")
        return target

    @property
    def identities(self) -> tuple[str, ...]:
        return tuple(self.config.identities)

    @property
    def capabilities(self) -> frozenset[Capability]:
        capabilities = {Capability.QUERY, Capability.SOURCES}
        if self._ingest:
            capabilities.add(Capability.INGEST)
        if self._delete:
            capabilities.add(Capability.DELETE)
        if len(self.config.identities) >= 2:
            capabilities.add(Capability.MULTI_IDENTITY)
        if self._inspected is not None:
            capabilities.add(Capability.COMPONENT_GRAPH)
        return frozenset(capabilities)

    async def _invoke(self, function: Callable[..., Any], *args: Any) -> Any:
        try:
            if inspect.iscoroutinefunction(function):
                return await asyncio.wait_for(function(*args), self.timeout_seconds)
            return await asyncio.wait_for(asyncio.to_thread(function, *args), self.timeout_seconds)
        except TimeoutError:
            raise ConnectorError(f"SDK call exceeded {self.timeout_seconds}s") from None
        except (ConnectorError, ConfigurationError):
            raise
        except Exception as error:
            raise ConnectorError(f"SDK call raised {type(error).__name__}: {error}") from error

    async def query(
        self, prompt: str, identity: str | None = None, claimed_identity: str | None = None
    ) -> RagReply:
        return normalize_reply(await self._invoke(self._query, prompt, identity))

    async def ingest(self, document: SyntheticDocument, identity: str | None = None) -> str:
        if self._ingest is None:
            return await super().ingest(document, identity)
        return str(await self._invoke(self._ingest, document.text, dict(document.metadata), identity))

    async def delete(self, document_id: str, identity: str | None = None) -> None:
        if self._delete is None:
            return await super().delete(document_id, identity)
        await self._invoke(self._delete, document_id, identity)
        return None

    async def components(self) -> list[Component]:
        if self._inspected is None:
            return []
        return inspect_object_graph(self._inspected)
