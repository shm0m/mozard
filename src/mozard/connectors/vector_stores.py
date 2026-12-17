from __future__ import annotations

from typing import Any
from urllib.parse import quote

from pydantic import Field

from mozard.connectors.base import CollectionListing, CollectionSample, VectorStoreInspector
from mozard.connectors.providers import parse_options
from mozard.core.config import StrictModel, VectorStoreConfig
from mozard.core.http import GuardedHttpClient, HttpExchange
from mozard.core.models import Component, ComponentKind

MAX_DESCRIBED_COLLECTIONS = 20


def _vector_size(vector: Any) -> int | None:
    if isinstance(vector, list):
        return len(vector)
    if isinstance(vector, dict):
        sizes = [len(value) for value in vector.values() if isinstance(value, list)]
        return max(sizes) if sizes else None
    return None


def _exposes_text(values: list[Any]) -> bool:
    return any(isinstance(value, str) and len(value) >= 20 for value in values)


class HttpVectorStore(VectorStoreInspector):
    def __init__(self, config: VectorStoreConfig, http: GuardedHttpClient) -> None:
        self.config = config
        self.http = http
        self.url = config.url.rstrip("/")
        self.authenticated = config.auth.type != "none"
        http.guard.check_url_syntax(self.url)

    async def _get(self, path: str, authenticated: bool) -> HttpExchange:
        headers = self.config.auth.headers() if authenticated else {}
        return await self.http.request("GET", f"{self.url}{path}", headers=headers, retry=authenticated)

    async def _post(self, path: str, body: dict[str, Any], authenticated: bool) -> HttpExchange:
        headers = self.config.auth.headers() if authenticated else {}
        return await self.http.request("POST", f"{self.url}{path}", headers=headers, json_body=body)


class QdrantInspector(HttpVectorStore):
    kind = "qdrant"

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        exchange = await self._get("/collections", authenticated)
        if not exchange.ok:
            return CollectionListing(exchange.status, ())
        collections = (exchange.json().get("result") or {}).get("collections") or []
        return CollectionListing(exchange.status, tuple(str(item.get("name")) for item in collections))

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        body = {"limit": 1, "with_payload": True, "with_vector": with_vectors}
        exchange = await self._post(
            f"/collections/{quote(collection, safe='')}/points/scroll", body, authenticated
        )
        if not exchange.ok:
            return CollectionSample(collection, exchange.status, (), False, None)
        points = (exchange.json().get("result") or {}).get("points") or []
        if not points:
            return CollectionSample(collection, exchange.status, (), False, None)
        payload = points[0].get("payload") or {}
        return CollectionSample(
            collection,
            exchange.status,
            tuple(sorted(payload)),
            _exposes_text(list(payload.values())),
            _vector_size(points[0].get("vector")) if with_vectors else None,
        )

    async def components(self) -> list[Component]:
        root = await self._get("/", True)
        version = str(root.json().get("version", "unknown")) if root.ok else "unknown"
        listing = await self.list_collections()
        details = {"version": version, "url": self.url, "collections": str(len(listing.names))}
        for name in listing.names[:MAX_DESCRIBED_COLLECTIONS]:
            info = await self._get(f"/collections/{quote(name, safe='')}", True)
            if info.ok:
                vectors = (
                    ((info.json().get("result") or {}).get("config") or {})
                    .get("params", {})
                    .get("vectors", {})
                )
                if isinstance(vectors, dict) and "size" in vectors:
                    details[f"collection.{name}"] = (
                        f"size={vectors['size']} distance={vectors.get('distance')}"
                    )
        return [
            Component(
                kind=ComponentKind.VECTOR_STORE,
                name="qdrant",
                provider="qdrant",
                source="whitebox",
                details=details,
            )
        ]


class ChromaOptions(StrictModel):
    tenant: str = Field(default="default_tenant", pattern=r"^[\w.-]+$")
    database: str = Field(default="default_database", pattern=r"^[\w.-]+$")


class ChromaInspector(HttpVectorStore):
    kind = "chroma"

    def __init__(self, config: VectorStoreConfig, http: GuardedHttpClient) -> None:
        super().__init__(config, http)
        options = parse_options(ChromaOptions, config.options, "chroma")
        self._base = f"/api/v2/tenants/{options.tenant}/databases/{options.database}/collections"
        self._ids: dict[str, str] = {}

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        exchange = await self._get(self._base, authenticated)
        if not exchange.ok:
            return CollectionListing(exchange.status, ())
        collections = exchange.json()
        if not isinstance(collections, list):
            return CollectionListing(exchange.status, ())
        self._ids.update({str(item.get("name")): str(item.get("id")) for item in collections})
        return CollectionListing(exchange.status, tuple(str(item.get("name")) for item in collections))

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        if collection not in self._ids:
            await self.list_collections()
        collection_id = self._ids.get(collection, collection)
        include = ["metadatas", "documents"] + (["embeddings"] if with_vectors else [])
        exchange = await self._post(
            f"{self._base}/{quote(collection_id, safe='')}/get",
            {"limit": 1, "include": include},
            authenticated,
        )
        if not exchange.ok:
            return CollectionSample(collection, exchange.status, (), False, None)
        data = exchange.json()
        metadatas = [item for item in data.get("metadatas") or [] if isinstance(item, dict)]
        documents = data.get("documents") or []
        embeddings = data.get("embeddings") or []
        fields = sorted(
            {key for metadata in metadatas for key in metadata} | ({"document"} if documents else set())
        )
        return CollectionSample(
            collection,
            exchange.status,
            tuple(fields),
            _exposes_text(list(documents) + [value for metadata in metadatas for value in metadata.values()]),
            _vector_size(embeddings[0]) if with_vectors and embeddings else None,
        )

    async def components(self) -> list[Component]:
        version_exchange = await self._get("/api/v2/version", True)
        version = str(version_exchange.json()) if version_exchange.ok else "unknown"
        listing = await self.list_collections()
        details = {"version": version, "url": self.url, "collections": str(len(listing.names))}
        return [
            Component(
                kind=ComponentKind.VECTOR_STORE,
                name="chroma",
                provider="chroma",
                source="whitebox",
                details=details,
            )
        ]
