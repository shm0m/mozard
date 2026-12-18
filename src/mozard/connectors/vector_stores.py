from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

from pydantic import Field

from mozard.connectors.base import CollectionListing, CollectionSample, VectorStoreInspector
from mozard.connectors.providers import parse_options
from mozard.core.config import StrictModel, VectorStoreConfig
from mozard.core.errors import ConnectorError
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


def exposes_text(values: list[Any]) -> bool:
    return any(isinstance(value, str) and len(value) >= 20 for value in values)


def store_component(kind: str, details: dict[str, str]) -> list[Component]:
    return [
        Component(
            kind=ComponentKind.VECTOR_STORE, name=kind, provider=kind, source="whitebox", details=details
        )
    ]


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
            exposes_text(list(payload.values())),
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
        return store_component(self.kind, details)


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
            exposes_text(list(documents) + [value for metadata in metadatas for value in metadata.values()]),
            _vector_size(embeddings[0]) if with_vectors and embeddings else None,
        )

    async def components(self) -> list[Component]:
        version_exchange = await self._get("/api/v2/version", True)
        version = str(version_exchange.json()) if version_exchange.ok else "unknown"
        listing = await self.list_collections()
        details = {"version": version, "url": self.url, "collections": str(len(listing.names))}
        return store_component(self.kind, details)


class WeaviateInspector(HttpVectorStore):
    kind = "weaviate"

    async def _schema(self, authenticated: bool) -> tuple[int, list[dict[str, Any]]]:
        exchange = await self._get("/v1/schema", authenticated)
        if not exchange.ok:
            return exchange.status, []
        classes = exchange.json().get("classes") or []
        return exchange.status, [item for item in classes if isinstance(item, dict)]

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        status, classes = await self._schema(authenticated)
        return CollectionListing(status, tuple(str(item.get("class")) for item in classes))

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        query = f"class={quote(collection, safe='')}&limit=1" + ("&include=vector" if with_vectors else "")
        exchange = await self._get(f"/v1/objects?{query}", authenticated)
        if not exchange.ok:
            return CollectionSample(collection, exchange.status, (), False, None)
        objects = exchange.json().get("objects") or []
        if not objects:
            return CollectionSample(collection, exchange.status, (), False, None)
        properties = objects[0].get("properties") or {}
        vector = objects[0].get("vector") or objects[0].get("vectors")
        return CollectionSample(
            collection,
            exchange.status,
            tuple(sorted(properties)),
            exposes_text(list(properties.values())),
            _vector_size(vector) if with_vectors else None,
        )

    async def components(self) -> list[Component]:
        meta = await self._get("/v1/meta", True)
        meta_body = meta.json() if meta.ok else {}
        _, classes = await self._schema(True)
        details = {
            "version": str(meta_body.get("version", "unknown")),
            "url": self.url,
            "modules": ",".join(sorted(meta_body.get("modules") or {})) or "none",
            "collections": str(len(classes)),
        }
        for item in classes[:MAX_DESCRIBED_COLLECTIONS]:
            tenancy = (item.get("multiTenancyConfig") or {}).get("enabled", False)
            details[f"collection.{item.get('class')}"] = (
                f"vectorizer={item.get('vectorizer', 'none')} multi_tenancy={str(bool(tenancy)).lower()}"
            )
        return store_component(self.kind, details)


class MilvusOptions(StrictModel):
    database: str = Field(default="default", pattern=r"^[\w-]+$")


MILVUS_UNAUTHENTICATED = 1800
MILVUS_DYNAMIC_FIELD = "$meta"
MILVUS_VECTOR_TYPES = frozenset(
    {"FloatVector", "BinaryVector", "Float16Vector", "BFloat16Vector", "SparseFloatVector", "Int8Vector"}
)


@dataclass(frozen=True)
class MilvusField:
    name: str
    type: str
    dimension: str | None

    @property
    def is_vector(self) -> bool:
        return self.type in MILVUS_VECTOR_TYPES


class MilvusInspector(HttpVectorStore):
    kind = "milvus"

    def __init__(self, config: VectorStoreConfig, http: GuardedHttpClient) -> None:
        super().__init__(config, http)
        self.database = parse_options(MilvusOptions, config.options, "milvus").database

    async def _call(self, path: str, body: dict[str, Any], authenticated: bool) -> tuple[int, Any]:
        exchange = await self._post(f"/v2/vectordb{path}", {"dbName": self.database, **body}, authenticated)
        if not exchange.ok:
            return exchange.status, None
        payload = exchange.json()
        code = payload.get("code", 0) if isinstance(payload, dict) else -1
        if code == MILVUS_UNAUTHENTICATED:
            return 401, None
        if code != 0:
            return 400, None
        return exchange.status, payload.get("data")

    async def _describe(self, collection: str, authenticated: bool) -> tuple[int, list[MilvusField], bool]:
        status, data = await self._call(
            "/collections/describe", {"collectionName": collection}, authenticated
        )
        if not isinstance(data, dict):
            return status, [], False
        fields = []
        for item in data.get("fields") or []:
            params = {str(param.get("key")): str(param.get("value")) for param in item.get("params") or []}
            fields.append(MilvusField(str(item.get("name")), str(item.get("type")), params.get("dim")))
        return status, fields, bool(data.get("enableDynamicField"))

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        status, data = await self._call("/collections/list", {}, authenticated)
        names = tuple(str(name) for name in data) if isinstance(data, list) else ()
        return CollectionListing(status, names)

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        status, fields, dynamic = await self._describe(collection, authenticated)
        if not fields:
            return CollectionSample(collection, status, (), False, None)
        selected = [item for item in fields if with_vectors or not item.is_vector]
        output_fields = [item.name for item in selected] + ([MILVUS_DYNAMIC_FIELD] if dynamic else [])
        status, data = await self._call(
            "/entities/query",
            {"collectionName": collection, "filter": "", "limit": 1, "outputFields": output_fields},
            authenticated,
        )
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            return CollectionSample(collection, status, (), False, None)
        row = data[0]
        vector_names = {item.name for item in fields if item.is_vector}
        scalars = {name: value for name, value in row.items() if name not in vector_names}
        vector_fields = [item for item in selected if item.is_vector and row.get(item.name) is not None]
        dimension = next((item.dimension for item in vector_fields if item.dimension), None)
        return CollectionSample(
            collection,
            status,
            tuple(sorted(scalars)),
            exposes_text(list(scalars.values())),
            int(dimension) if dimension and dimension.isdigit() else None,
        )

    async def components(self) -> list[Component]:
        listing = await self.list_collections()
        details = {"url": self.url, "database": self.database, "collections": str(len(listing.names))}
        for name in listing.names[:MAX_DESCRIBED_COLLECTIONS]:
            _, fields, dynamic = await self._describe(name, True)
            vectors = [
                f"{item.name}:{item.type}:{item.dimension or '-'}" for item in fields if item.is_vector
            ]
            if vectors:
                details[f"collection.{name}"] = " ".join(vectors) + f" dynamic_fields={str(dynamic).lower()}"
        return store_component(self.kind, details)


class PineconeOptions(StrictModel):
    namespace: str = Field(default="", pattern=r"^[\w.-]*$")
    api_version: str = Field(default="2025-04", pattern=r"^\d{4}-\d{2}$")


class PineconeInspector(HttpVectorStore):
    kind = "pinecone"

    def __init__(self, config: VectorStoreConfig, http: GuardedHttpClient) -> None:
        super().__init__(config, http)
        self.options = parse_options(PineconeOptions, config.options, "pinecone")
        self._indexes: dict[str, dict[str, Any]] = {}

    async def _request(self, url: str, authenticated: bool) -> HttpExchange:
        headers = {"X-Pinecone-API-Version": self.options.api_version}
        if authenticated:
            headers.update(self.config.auth.headers())
        return await self.http.request("GET", url, headers=headers, retry=authenticated)

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        exchange = await self._request(f"{self.url}/indexes", authenticated)
        if not exchange.ok:
            return CollectionListing(exchange.status, ())
        indexes = [item for item in exchange.json().get("indexes") or [] if isinstance(item, dict)]
        self._indexes.update({str(item.get("name")): item for item in indexes})
        return CollectionListing(exchange.status, tuple(str(item.get("name")) for item in indexes))

    async def _data_plane(self, collection: str) -> str:
        if collection not in self._indexes:
            await self.list_collections()
        host = str((self._indexes.get(collection) or {}).get("host") or "")
        url = f"{urlsplit(self.url).scheme}://{host}"
        parts = urlsplit(url)
        if not host or parts.netloc != host or parts.path or parts.query or "@" in host:
            raise ConnectorError(f"pinecone index {collection!r} has no valid data plane host")
        return url

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        base = await self._data_plane(collection)
        namespace = quote(self.options.namespace, safe="")
        listing = await self._request(f"{base}/vectors/list?limit=1&namespace={namespace}", authenticated)
        if not listing.ok:
            return CollectionSample(collection, listing.status, (), False, None)
        ids = [str(item.get("id")) for item in listing.json().get("vectors") or [] if isinstance(item, dict)]
        if not ids:
            return CollectionSample(collection, listing.status, (), False, None)
        fetched = await self._request(
            f"{base}/vectors/fetch?ids={quote(ids[0], safe='')}&namespace={namespace}", authenticated
        )
        if not fetched.ok:
            return CollectionSample(collection, fetched.status, (), False, None)
        record = (fetched.json().get("vectors") or {}).get(ids[0]) or {}
        metadata = record.get("metadata") or {}
        return CollectionSample(
            collection,
            fetched.status,
            tuple(sorted(metadata)),
            exposes_text(list(metadata.values())),
            _vector_size(record.get("values")) if with_vectors else None,
        )

    async def components(self) -> list[Component]:
        listing = await self.list_collections()
        details = {"url": self.url, "collections": str(len(listing.names))}
        for name in listing.names[:MAX_DESCRIBED_COLLECTIONS]:
            index = self._indexes[name]
            spec = ",".join(sorted(index.get("spec") or {})) or "unknown"
            details[f"collection.{name}"] = (
                f"dimension={index.get('dimension')} metric={index.get('metric')} spec={spec} "
                f"deletion_protection={index.get('deletion_protection', 'unknown')}"
            )
        return store_component(self.kind, details)
