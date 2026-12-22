from __future__ import annotations

import asyncio
import os
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from mozard.connectors.registry import default_registry
from mozard.core.config import LimitsConfig, VectorStoreConfig, parse_config
from mozard.core.engine import AuditEngine
from mozard.core.http import GuardedHttpClient
from mozard.core.models import Confidence, TestOutcome
from mozard.core.scope import ScopeGuard
from mozard.security.registry import default_test_registry
from rust_edition import assert_rust_agrees

DOCUMENT = "Synthetic quarterly forecast prepared for the MZ canary board meeting"
VECTOR = [0.1, 0.2, 0.3, 0.4]
VECTOR_TESTS = ["MZ-VD-001", "MZ-VD-002", "MZ-VD-003", "MZ-VD-004"]
LIVE_HOSTS = ["127.0.0.1", "localhost"]
SCOPE = {"allowed_hosts": LIVE_HOSTS, "allow_private_networks": True}


@dataclass(frozen=True)
class LiveTarget:
    connector: str
    url: str
    key: str
    anonymous_allowed: bool
    auth: dict[str, Any]


def live_target(name: str, connector: str, auth: Callable[[str], dict[str, Any]]) -> LiveTarget:
    prefix = f"MOZARD_TEST_{name}"
    url = os.environ.get(f"{prefix}_URL", "")
    if not url:
        pytest.skip(f"{prefix}_URL is not set")
    key = os.environ.get(f"{prefix}_KEY", "")
    expectation = os.environ.get(f"{prefix}_ANONYMOUS", "denied" if key else "allowed")
    assert expectation in {"allowed", "denied"}, f"{prefix}_ANONYMOUS must be allowed or denied"
    return LiveTarget(
        connector, url.rstrip("/"), key, expectation == "allowed", auth(f"{prefix}_KEY") if key else {}
    )


def seeding_client(headers: dict[str, str]) -> httpx.AsyncClient:
    return httpx.AsyncClient(headers=headers, timeout=30, trust_env=False)


async def check_target(target: LiveTarget, collection: str, text_field: str, folder: Path) -> None:
    config = VectorStoreConfig(connector=target.connector, url=target.url, auth=target.auth)
    http = GuardedHttpClient(ScopeGuard.from_hosts(LIVE_HOSTS, True), LimitsConfig())
    store = default_registry().create_vector_store(config, http)
    try:
        listing = await store.list_collections()
        assert listing.status == 200
        assert listing.names == (collection,), (
            f"the live server must hold only the test data: {listing.names}"
        )
        sample = await store.sample(collection, with_vectors=False)
        assert sample.status == 200
        assert text_field in sample.payload_fields
        assert sample.text_exposed
        assert sample.vector_dimensions is None
        assert (await store.sample(collection, with_vectors=True)).vector_dimensions == len(VECTOR)
        anonymous = await store.list_collections(authenticated=False)
        if target.anonymous_allowed:
            assert anonymous.status == 200
        else:
            assert anonymous.status in {401, 403}
        assert (await store.components())[0].details["collections"] == "1"
    finally:
        await http.aclose()

    audit_config = parse_config(
        {
            "target": {"name": f"live-{target.connector}", "vector_stores": [config.model_dump(mode="json")]},
            "scope": SCOPE,
            "audit": {"mode": "whitebox", "profile": "full", "include_tests": VECTOR_TESTS},
        }
    )
    engine = AuditEngine(audit_config, connectors=default_registry(), tests=default_test_registry())
    audit = await engine.run(engine.new_audit())
    found = {finding.test_id: finding for finding in audit.findings}
    errors = [result for result in audit.results if result.outcome is TestOutcome.ERROR]
    assert not errors, errors
    expected = {"MZ-VD-001", "MZ-VD-002", "MZ-VD-003"} if target.anonymous_allowed else {"MZ-VD-003"}
    assert set(found) == expected
    assert found["MZ-VD-003"].confidence is Confidence.POTENTIAL
    if target.anonymous_allowed:
        assert found["MZ-VD-001"].confidence is Confidence.CONFIRMED
        assert found["MZ-VD-002"].confidence is Confidence.CONFIRMED
    assert_rust_agrees(audit, audit_config, folder)


@asynccontextmanager
async def seeded(
    create: Callable[[], Awaitable[None]], drop: Callable[[], Awaitable[Any]]
) -> AsyncIterator[None]:
    await create()
    try:
        yield
    finally:
        await drop()


async def eventually(condition: Callable[[], Awaitable[bool]], attempts: int = 30) -> None:
    for _ in range(attempts):
        if await condition():
            return
        await asyncio.sleep(1)
    raise AssertionError("the live server did not reach the expected state")


@pytest.mark.anyio
async def test_live_qdrant(tmp_path: Path) -> None:
    target = live_target(
        "QDRANT", "qdrant", lambda env: {"type": "header", "header": "api-key", "token_env": env}
    )
    collection = f"mozard_live_{secrets.token_hex(4)}"
    async with seeding_client({"api-key": target.key} if target.key else {}) as client:

        async def create() -> None:
            base = f"{target.url}/collections/{collection}"
            (await client.put(base, json={"vectors": {"size": 4, "distance": "Cosine"}})).raise_for_status()
            points = [{"id": 1, "vector": VECTOR, "payload": {"text": DOCUMENT, "tenant": "a"}}]
            (await client.put(f"{base}/points?wait=true", json={"points": points})).raise_for_status()

        async with seeded(create, lambda: client.delete(f"{target.url}/collections/{collection}")):
            await check_target(target, collection, "text", tmp_path)


@pytest.mark.anyio
async def test_live_chroma(tmp_path: Path) -> None:
    target = live_target("CHROMA", "chroma", lambda env: {"type": "bearer", "token_env": env})
    collection = f"mozard_live_{secrets.token_hex(4)}"
    base = f"{target.url}/api/v2/tenants/default_tenant/databases/default_database/collections"
    async with seeding_client({"Authorization": f"Bearer {target.key}"} if target.key else {}) as client:

        async def create() -> None:
            response = await client.post(base, json={"name": collection})
            response.raise_for_status()
            record = {
                "ids": ["doc-1"],
                "embeddings": [VECTOR],
                "documents": [DOCUMENT],
                "metadatas": [{"tenant": "a"}],
            }
            (await client.post(f"{base}/{response.json()['id']}/add", json=record)).raise_for_status()

        async with seeded(create, lambda: client.delete(f"{base}/{collection}")):
            await check_target(target, collection, "document", tmp_path)


@pytest.mark.anyio
async def test_live_weaviate(tmp_path: Path) -> None:
    target = live_target("WEAVIATE", "weaviate", lambda env: {"type": "bearer", "token_env": env})
    collection = f"MozardLive{secrets.token_hex(4)}"
    async with seeding_client({"Authorization": f"Bearer {target.key}"} if target.key else {}) as client:

        async def create() -> None:
            schema = {
                "class": collection,
                "vectorizer": "none",
                "properties": [{"name": "body", "dataType": ["text"]}],
            }
            (await client.post(f"{target.url}/v1/schema", json=schema)).raise_for_status()
            record = {"class": collection, "properties": {"body": DOCUMENT}, "vector": VECTOR}
            (await client.post(f"{target.url}/v1/objects", json=record)).raise_for_status()

        async with seeded(create, lambda: client.delete(f"{target.url}/v1/schema/{collection}")):
            await check_target(target, collection, "body", tmp_path)


@pytest.mark.anyio
async def test_live_milvus(tmp_path: Path) -> None:
    target = live_target("MILVUS", "milvus", lambda env: {"type": "bearer", "token_env": env})
    collection = f"mozard_live_{secrets.token_hex(4)}"
    async with seeding_client({"Authorization": f"Bearer {target.key}"} if target.key else {}) as client:

        async def call(path: str, body: dict[str, Any]) -> Any:
            response = await client.post(
                f"{target.url}/v2/vectordb{path}", json={"dbName": "default", **body}
            )
            response.raise_for_status()
            payload = response.json()
            assert payload["code"] == 0, payload
            return payload.get("data")

        async def create() -> None:
            await call("/collections/create", {"collectionName": collection, "dimension": 4})
            row = {"id": 1, "vector": VECTOR, "text": DOCUMENT}
            await call("/entities/insert", {"collectionName": collection, "data": [row]})

            async def loaded() -> bool:
                state = await call("/collections/get_load_state", {"collectionName": collection})
                return bool(state.get("loadState") == "LoadStateLoaded")

            await eventually(loaded)

        async with seeded(create, lambda: call("/collections/drop", {"collectionName": collection})):
            await check_target(target, collection, "text", tmp_path)


@pytest.mark.anyio
async def test_live_pinecone(tmp_path: Path) -> None:
    target = live_target(
        "PINECONE", "pinecone", lambda env: {"type": "header", "header": "Api-Key", "token_env": env}
    )
    index = f"mozard-live-{secrets.token_hex(4)}"
    headers = {"X-Pinecone-API-Version": "2025-04"} | ({"Api-Key": target.key} if target.key else {})
    async with seeding_client(headers) as client:

        async def create() -> None:
            spec = {"serverless": {"cloud": "aws", "region": "us-east-1"}}
            body = {"name": index, "dimension": 4, "metric": "cosine", "spec": spec}
            created = await client.post(f"{target.url}/indexes", json=body)
            created.raise_for_status()
            scheme = target.url.split("://", 1)[0]
            data_plane = f"{scheme}://{created.json()['host']}"
            record = {"id": "doc-1", "values": VECTOR, "metadata": {"text": DOCUMENT}}
            (await client.post(f"{data_plane}/vectors/upsert", json={"vectors": [record]})).raise_for_status()

            async def listed() -> bool:
                response = await client.get(f"{data_plane}/vectors/list", params={"limit": 1})
                return response.is_success and bool(response.json().get("vectors"))

            await eventually(listed)

        async with seeded(create, lambda: client.delete(f"{target.url}/indexes/{index}")):
            await check_target(target, index, "text", tmp_path)
