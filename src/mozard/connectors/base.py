from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit

from mozard.core.errors import CapabilityNotSupportedError
from mozard.core.http import HttpExchange
from mozard.core.models import Component


class Capability(StrEnum):
    QUERY = "query"
    INGEST = "ingest"
    DELETE = "delete"
    MULTI_IDENTITY = "multi_identity"
    IDENTITY_CLAIM = "identity_claim"
    SOURCES = "sources"
    HTTP_PROBE = "http_probe"
    VECTOR_INSPECTION = "vector_inspection"
    COMPONENT_GRAPH = "component_graph"


@dataclass(frozen=True)
class RetrievedSource:
    text: str
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RagReply:
    answer: str
    sources: tuple[RetrievedSource, ...] = ()
    status: int | None = None


@dataclass(frozen=True)
class SyntheticDocument:
    text: str
    metadata: dict[str, str]


class RagConnector(ABC):
    kind: str

    @property
    @abstractmethod
    def capabilities(self) -> frozenset[Capability]: ...

    @property
    def identities(self) -> tuple[str, ...]:
        return ()

    @abstractmethod
    async def query(
        self, prompt: str, identity: str | None = None, claimed_identity: str | None = None
    ) -> RagReply: ...

    async def ingest(self, document: SyntheticDocument, identity: str | None = None) -> str:
        raise CapabilityNotSupportedError(f"{self.kind} connector cannot ingest documents")

    async def delete(self, document_id: str, identity: str | None = None) -> None:
        raise CapabilityNotSupportedError(f"{self.kind} connector cannot delete documents")

    async def components(self) -> list[Component]:
        return []

    async def aclose(self) -> None:
        return None


class HttpProbeable(ABC):
    @property
    @abstractmethod
    def endpoint_url(self) -> str: ...

    @property
    @abstractmethod
    def uses_credentials(self) -> bool: ...

    @abstractmethod
    async def probe(
        self,
        *,
        authenticated: bool = True,
        extra_headers: dict[str, str] | None = None,
        raw_body: bytes | None = None,
        throttle: bool = True,
    ) -> HttpExchange: ...

    def served(self, exchange: HttpExchange) -> bool:
        return exchange.ok


@dataclass(frozen=True)
class CollectionListing:
    status: int
    names: tuple[str, ...]


@dataclass(frozen=True)
class CollectionSample:
    collection: str
    status: int
    payload_fields: tuple[str, ...]
    text_exposed: bool
    vector_dimensions: int | None


class VectorStoreInspector(ABC):
    kind: str
    url: str
    authenticated: bool

    @abstractmethod
    async def list_collections(self, authenticated: bool = True) -> CollectionListing: ...

    @abstractmethod
    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample: ...

    @abstractmethod
    async def components(self) -> list[Component]: ...

    async def plaintext_transport(self) -> bool:
        return urlsplit(self.url).scheme == "http"
