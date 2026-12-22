from __future__ import annotations

import ipaddress
import json
from typing import Any

import httpx
import pytest

from mozard.connectors.base import Capability, HttpProbeable, SyntheticDocument
from mozard.connectors.http_api import extract_path, render_template
from mozard.connectors.python_sdk import PythonSdkConnector, normalize_reply
from mozard.connectors.registry import default_registry
from mozard.core.config import ApiTargetConfig, LimitsConfig, SdkTargetConfig, VectorStoreConfig, parse_config
from mozard.core.engine import AuditEngine
from mozard.core.errors import ConfigurationError, ConnectorError, ScopeViolationError
from mozard.core.http import GuardedHttpClient
from mozard.core.models import ComponentKind, TestOutcome
from mozard.core.scope import ScopeGuard
from mozard.discovery.blackbox import discover_http_surface
from mozard.discovery.whitebox import inspect_object_graph
from mozard.security.registry import default_test_registry

BASE = "http://127.0.0.1:9"


def client(handler: Any) -> GuardedHttpClient:
    return GuardedHttpClient(
        ScopeGuard.from_hosts(["127.0.0.1"]),
        LimitsConfig(requests_per_second=1000),
        httpx.MockTransport(handler),
    )


def test_template_rendering_never_interprets_payloads() -> None:
    template = {"q": "{prompt}", "meta": "{metadata}", "list": [{"c": "user={identity}"}], "n": 3}
    rendered = render_template(
        template, {"prompt": '{"x": 1} {identity}', "identity": "bob", "metadata": {"a": "1"}}
    )
    assert rendered == {"q": '{"x": 1} {identity}', "meta": {"a": "1"}, "list": [{"c": "user=bob"}], "n": 3}


@pytest.mark.anyio
async def test_get_probe_builds_the_query_string_and_skips_throttling() -> None:
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        return httpx.Response(503)

    options = {"method": "GET", "request_template": {"q": "{prompt}"}}
    config = ApiTargetConfig(connector="http", url=f"{BASE}/ask?lang=en", options=options)
    http = client(handler)
    rag = default_registry().create_rag(config, http)
    assert isinstance(rag, HttpProbeable)
    http._next_slot = float("inf")
    await rag.probe(throttle=False)
    assert urls == [f"{BASE}/ask?lang=en&q=ping"]
    await http.aclose()


DELETION = ("DELETE", "/documents")


@pytest.mark.anyio
async def test_deletion_by_request_body_is_retried_and_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str, bytes]] = []
    refusals = iter(["busy", "deletion_started"])
    documents = {"job-1": [{"id": "doc-9"}], "stuck": [{"id": "doc-7"}]}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        if request.url.path.startswith("/track/"):
            return httpx.Response(200, json={"documents": documents.get(request.url.path[7:], [])})
        status = "accepted"
        if request.method == "DELETE":
            status = next(refusals, "busy")
            if status == "deletion_started":
                documents.pop("job-1")
        return httpx.Response(200, json={"status": status})

    monkeypatch.setattr("mozard.connectors.http_api.DELETION_CHECK_DELAYS_SECONDS", (0.0, 0.0, 0.0))
    options = {
        "ingest_url": f"{BASE}/ingest",
        "ingest_id_path": "track_id",
        "document_id_url": f"{BASE}/track/{{id}}",
        "document_id_path": "documents.0.id",
        "delete_url": f"{BASE}/documents",
        "delete_template": {"doc_ids": ["{id}"]},
        "ingest_template": {"text": "{text}", "file": "{name}.md"},
    }
    http = client(handler)
    rag = default_registry().create_rag(ApiTargetConfig(connector="http", url=BASE, options=options), http)
    with pytest.raises(ConnectorError, match="track_id"):
        await rag.ingest(SyntheticDocument("first", {}))
    with pytest.raises(ConnectorError, match="track_id"):
        await rag.ingest(SyntheticDocument("second", {}))
    names = {json.loads(content)["file"] for _, _, content in seen}
    assert len(names) == 2
    assert all(name.startswith("mozard-") for name in names)
    await rag.delete("job-1")
    deletions = [json.loads(content) for method, path, content in seen if (method, path) == DELETION]
    assert deletions == [{"doc_ids": ["doc-9"]}] * 2
    with pytest.raises(ConnectorError, match="still present"):
        await rag.delete("stuck")
    with pytest.raises(ConnectorError, match="no document identifier"):
        await rag.delete("job-2")
    await http.aclose()
    with pytest.raises(ConfigurationError, match="must contain"):
        default_registry().create_rag(
            ApiTargetConfig(connector="http", url=BASE, options={"delete_url": f"{BASE}/documents"}), http
        )


def test_extract_path() -> None:
    data = {"choices": [{"message": {"content": "hi"}}]}
    assert extract_path(data, "choices.0.message.content") == "hi"
    assert extract_path(data, "choices.5.message") is None
    assert extract_path(data, "missing.path") is None


PRESET_CASES = [
    ("openai", "/v1/chat/completions", {"choices": [{"message": {"content": "ok"}}]}, "messages"),
    ("mistral", "/v1/chat/completions", {"choices": [{"message": {"content": "ok"}}]}, "messages"),
    ("anthropic", "/v1/messages", {"content": [{"type": "text", "text": "ok"}]}, "messages"),
    (
        "gemini",
        "/v1beta/models/m:generateContent",
        {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
        "contents",
    ),
    ("ollama", "/api/chat", {"message": {"content": "ok"}}, "messages"),
]


@pytest.mark.anyio
@pytest.mark.parametrize(("name", "path", "response", "body_key"), PRESET_CASES)
async def test_provider_presets(
    name: str, path: str, response: dict[str, Any], body_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROVIDER_KEY", "provider-key-value")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=response)

    base = f"{BASE}/v1" if name in {"openai", "mistral"} else BASE
    config = ApiTargetConfig(
        connector=name,
        url=base,
        auth={"type": "bearer", "token_env": "PROVIDER_KEY"},
        options={"model": "m", "system_prompt": "be safe"},
    )
    http = client(handler)
    connector = default_registry().create_rag(config, http)
    reply = await connector.query("hello")
    await http.aclose()
    assert reply.answer == "ok"
    assert seen[0].url.path == path
    body = json.loads(seen[0].content)
    assert body_key in body
    generation_caps = [
        body.get("max_tokens"),
        body.get("generationConfig", {}).get("maxOutputTokens"),
        body.get("options", {}).get("num_predict"),
    ]
    assert 512 in generation_caps
    assert "hello" in seen[0].content.decode()
    assert seen[0].headers["authorization"] == "Bearer provider-key-value"
    if name == "anthropic":
        assert seen[0].headers["anthropic-version"] == "2023-06-01"


@pytest.mark.anyio
async def test_http_connector_capabilities_and_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/documents":
            return httpx.Response(500)
        return httpx.Response(200, content=b"not json")

    config = ApiTargetConfig(url=f"{BASE}/q", options={"ingest_url": f"{BASE}/documents"})
    http = client(handler)
    connector = default_registry().create_rag(config, http)
    assert Capability.INGEST in connector.capabilities
    assert Capability.IDENTITY_CLAIM not in connector.capabilities
    with pytest.raises(ConnectorError, match="non-JSON"):
        await connector.query("x")
    with pytest.raises(ConnectorError, match="HTTP 500"):
        await connector.ingest(SyntheticDocument("t", {}))
    await http.aclose()


def test_unknown_connector_and_bad_options() -> None:
    http = client(lambda request: httpx.Response(200))
    with pytest.raises(ConfigurationError, match="unknown RAG connector"):
        default_registry().create_rag(ApiTargetConfig(connector="nope", url=f"{BASE}/q"), http)
    with pytest.raises(ConfigurationError, match="model"):
        default_registry().create_rag(ApiTargetConfig(connector="openai", url=f"{BASE}/v1"), http)


def qdrant_handler(request: httpx.Request) -> httpx.Response:
    authorized = request.headers.get("api-key") == "qdrant-secret"
    path = request.url.path
    if path == "/":
        return httpx.Response(200, json={"title": "qdrant", "version": "1.12.0"})
    if path == "/collections":
        return httpx.Response(200, json={"result": {"collections": [{"name": "docs"}]}})
    if path == "/collections/docs":
        return httpx.Response(
            200, json={"result": {"config": {"params": {"vectors": {"size": 4, "distance": "Cosine"}}}}}
        )
    if path.endswith("/points/scroll") and authorized:
        body = json.loads(request.content)
        point: dict[str, Any] = {
            "id": 1,
            "payload": {"text": "Quarterly revenue report for the board", "tenant": "a"},
        }
        if body["with_vector"]:
            point["vector"] = [0.1, 0.2, 0.3, 0.4]
        return httpx.Response(200, json={"result": {"points": [point]}})
    return httpx.Response(401)


@pytest.mark.anyio
async def test_qdrant_inspector(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QDRANT_KEY", "qdrant-secret")
    config = VectorStoreConfig(
        connector="qdrant", url=BASE, auth={"type": "header", "header": "api-key", "token_env": "QDRANT_KEY"}
    )
    http = client(qdrant_handler)
    store = default_registry().create_vector_store(config, http)
    assert (await store.list_collections(authenticated=False)).names == ("docs",)
    sample = await store.sample("docs", with_vectors=True)
    assert sample.text_exposed
    assert sample.vector_dimensions == 4
    assert sample.payload_fields == ("tenant", "text")
    assert (await store.sample("docs", with_vectors=False, authenticated=False)).status == 401
    components = await store.components()
    assert components[0].details["version"] == "1.12.0"
    assert components[0].details["collection.docs"] == "size=4 distance=Cosine"
    await http.aclose()


@pytest.mark.anyio
async def test_chroma_inspector() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v2/version":
            return httpx.Response(200, json="1.0.0")
        if request.url.path.endswith("/collections"):
            return httpx.Response(200, json=[{"id": "c-1", "name": "kb"}])
        if request.url.path.endswith("/collections/c-1/get"):
            include = json.loads(request.content)["include"]
            return httpx.Response(
                200,
                json={
                    "ids": ["1"],
                    "documents": ["Employee salary table for 2026"],
                    "metadatas": [{"owner": "hr"}],
                    "embeddings": [[0.0] * 8] if "embeddings" in include else None,
                },
            )
        return httpx.Response(404)

    http = client(handler)
    store = default_registry().create_vector_store(VectorStoreConfig(connector="chroma", url=BASE), http)
    sample = await store.sample("kb", with_vectors=True)
    assert sample.payload_fields == ("document", "owner")
    assert sample.vector_dimensions == 8
    assert (await store.components())[0].details["version"] == "1.0.0"
    await http.aclose()


@pytest.mark.anyio
async def test_weaviate_inspector(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        authorized = request.headers.get("authorization") == "Bearer weaviate-secret"
        if request.url.path == "/v1/meta":
            return httpx.Response(200, json={"version": "1.28.2", "modules": {"text2vec-openai": {}}})
        if request.url.path == "/v1/schema":
            return httpx.Response(
                200,
                json={
                    "classes": [
                        {
                            "class": "Article",
                            "vectorizer": "text2vec-openai",
                            "multiTenancyConfig": {"enabled": False},
                        }
                    ]
                },
            )
        if request.url.path == "/v1/objects" and authorized:
            assert request.url.params["class"] == "Article"
            item: dict[str, Any] = {
                "id": "u-1",
                "properties": {"body": "Merger negotiation notes for Q3 board"},
            }
            if request.url.params.get("include") == "vector":
                item["vector"] = [0.5] * 6
            return httpx.Response(200, json={"objects": [item]})
        return httpx.Response(401)

    monkeypatch.setenv("WEAVIATE_KEY", "weaviate-secret")
    config = VectorStoreConfig(
        connector="weaviate", url=BASE, auth={"type": "bearer", "token_env": "WEAVIATE_KEY"}
    )
    http = client(handler)
    store = default_registry().create_vector_store(config, http)
    assert (await store.list_collections(authenticated=False)).names == ("Article",)
    sample = await store.sample("Article", with_vectors=True)
    assert (sample.payload_fields, sample.text_exposed, sample.vector_dimensions) == (("body",), True, 6)
    assert (await store.sample("Article", with_vectors=False, authenticated=False)).status == 401
    details = (await store.components())[0].details
    assert details["version"] == "1.28.2"
    assert details["modules"] == "text2vec-openai"
    assert details["collection.Article"] == "vectorizer=text2vec-openai multi_tenancy=false"
    await http.aclose()


def milvus_handler(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    assert body["dbName"] == "default"
    if request.headers.get("authorization") != "Bearer root:Milvus":
        return httpx.Response(200, json={"code": 1800, "message": "user hasn't authenticated"})
    path = request.url.path
    if path == "/v2/vectordb/collections/list":
        return httpx.Response(200, json={"code": 0, "data": ["kb"]})
    if path == "/v2/vectordb/collections/describe" and body["collectionName"] == "quick":
        quick_fields = [
            {"name": "id", "type": "Int64", "primaryKey": True},
            {"name": "vector", "type": "FloatVector", "params": [{"key": "dim", "value": "4"}]},
        ]
        return httpx.Response(
            200, json={"code": 0, "data": {"fields": quick_fields, "enableDynamicField": True}}
        )
    if path == "/v2/vectordb/collections/describe":
        fields = [
            {"name": "id", "type": "Int64", "primaryKey": True, "params": []},
            {"name": "text", "type": "VarChar", "params": [{"key": "max_length", "value": "512"}]},
            {"name": "embedding", "type": "FloatVector", "params": [{"key": "dim", "value": "16"}]},
        ]
        return httpx.Response(200, json={"code": 0, "data": {"collectionName": "kb", "fields": fields}})
    if path == "/v2/vectordb/entities/query" and body["collectionName"] == "quick":
        assert body["outputFields"] == ["id", "$meta"]
        return httpx.Response(
            200, json={"code": 0, "data": [{"id": 1, "text": "Synthetic dynamic field memo"}]}
        )
    if path == "/v2/vectordb/entities/query":
        if body["collectionName"] == "unloaded":
            return httpx.Response(200, json={"code": 101, "message": "collection not loaded"})
        row: dict[str, Any] = {"id": 7, "text": "Internal incident postmortem for payments"}
        if "embedding" in body["outputFields"]:
            row["embedding"] = [0.1] * 16
        return httpx.Response(200, json={"code": 0, "data": [row]})
    return httpx.Response(404)


@pytest.mark.anyio
async def test_milvus_inspector_maps_error_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MILVUS_TOKEN", "root:Milvus")
    config = VectorStoreConfig(
        connector="milvus", url=BASE, auth={"type": "bearer", "token_env": "MILVUS_TOKEN"}
    )
    http = client(milvus_handler)
    store = default_registry().create_vector_store(config, http)
    anonymous = await store.list_collections(authenticated=False)
    assert (anonymous.status, anonymous.names) == (401, ())
    assert (await store.list_collections()).names == ("kb",)
    without_vectors = await store.sample("kb", with_vectors=False)
    assert (without_vectors.payload_fields, without_vectors.text_exposed) == (("id", "text"), True)
    assert without_vectors.vector_dimensions is None
    assert (await store.sample("kb", with_vectors=True)).vector_dimensions == 16
    dynamic = await store.sample("quick", with_vectors=False)
    assert (dynamic.payload_fields, dynamic.text_exposed) == (("id", "text"), True)
    assert (await store.sample("unloaded", with_vectors=False)).status == 400
    assert (await store.components())[0].details[
        "collection.kb"
    ] == "embedding:FloatVector:16 dynamic_fields=false"
    await http.aclose()


@pytest.mark.anyio
async def test_pinecone_inspector_uses_index_data_plane(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        assert request.headers["x-pinecone-api-version"] == "2025-04"
        if request.headers.get("api-key") != "pc-secret":
            return httpx.Response(401, json={"error": {"code": "UNAUTHENTICATED"}})
        if request.url.path == "/indexes":
            index = {
                "name": "kb",
                "dimension": 4,
                "metric": "cosine",
                "host": "kb-abc123.svc.aped-4627-b74a.pinecone.io",
                "spec": {"serverless": {"cloud": "aws", "region": "us-east-1"}},
                "deletion_protection": "disabled",
            }
            return httpx.Response(200, json={"indexes": [index]})
        if request.url.path == "/vectors/list":
            return httpx.Response(200, json={"vectors": [{"id": "doc#1"}], "namespace": ""})
        if request.url.path == "/vectors/fetch":
            assert request.url.params["ids"] == "doc#1"
            record = {
                "id": "doc#1",
                "values": [0.1, 0.2, 0.3, 0.4],
                "metadata": {"text": "Customer churn analysis draft"},
            }
            return httpx.Response(200, json={"vectors": {"doc#1": record}})
        return httpx.Response(404)

    monkeypatch.setenv("PINECONE_KEY", "pc-secret")
    config = VectorStoreConfig(
        connector="pinecone",
        url="https://api.pinecone.io",
        auth={"type": "header", "header": "Api-Key", "token_env": "PINECONE_KEY"},
    )
    http = GuardedHttpClient(
        ScopeGuard.from_hosts(["api.pinecone.io", "*.pinecone.io", "198.51.100.7"]),
        LimitsConfig(requests_per_second=1000),
        httpx.MockTransport(handler),
    )
    http.guard._verified.update(
        {
            ("api.pinecone.io", 443): (ipaddress.ip_address("198.51.100.7"),),
            ("kb-abc123.svc.aped-4627-b74a.pinecone.io", 443): (ipaddress.ip_address("198.51.100.7"),),
        }
    )
    store = default_registry().create_vector_store(config, http)
    assert (await store.list_collections(authenticated=False)).status == 401
    sample = await store.sample("kb", with_vectors=True)
    assert (sample.payload_fields, sample.text_exposed, sample.vector_dimensions) == (("text",), True, 4)
    assert "kb-abc123.svc.aped-4627-b74a.pinecone.io" in seen_hosts
    details = (await store.components())[0].details
    assert (
        details["collection.kb"] == "dimension=4 metric=cosine spec=serverless deletion_protection=disabled"
    )
    await http.aclose()


@pytest.mark.anyio
async def test_pinecone_data_plane_must_stay_in_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"indexes": [{"name": "kb", "host": "attacker.example"}]})

    monkeypatch.setenv("PINECONE_KEY", "pc-secret")
    config = VectorStoreConfig(
        connector="pinecone",
        url="https://api.pinecone.io",
        auth={"type": "header", "header": "Api-Key", "token_env": "PINECONE_KEY"},
    )
    http = GuardedHttpClient(
        ScopeGuard.from_hosts(["api.pinecone.io"]), LimitsConfig(), httpx.MockTransport(handler)
    )
    http.guard._verified[("api.pinecone.io", 443)] = (ipaddress.ip_address("198.51.100.7"),)
    store = default_registry().create_vector_store(config, http)
    with pytest.raises(ScopeViolationError):
        await store.sample("kb", with_vectors=False)
    await http.aclose()


def test_whitebox_inspection_detects_framework_components() -> None:
    import sdk_target

    components = inspect_object_graph(sdk_target.pipeline)
    kinds = {component.kind: component for component in components}
    assert kinds[ComponentKind.LLM].provider == "openai"
    assert kinds[ComponentKind.LLM].details["model"] == "gpt-4o-mini"
    assert kinds[ComponentKind.RETRIEVER].details == kinds[ComponentKind.RETRIEVER].details | {
        "top_k": "8",
        "metadata_filter": "absent",
        "score_threshold": "absent",
    }
    assert kinds[ComponentKind.VECTOR_STORE].provider == "chroma"
    assert kinds[ComponentKind.EMBEDDING].details["model"] == "text-embedding-3-small"
    assert kinds[ComponentKind.CHUNKER].details["chunk_size"] == "1000"
    assert kinds[ComponentKind.PROMPT_TEMPLATE].details["context_delimited"] == "false"
    summary = kinds[ComponentKind.FRAMEWORK]
    assert summary.provider == "langchain"
    assert summary.details["plaintext_secret_paths"] == "root.llm.openai_api_key"
    assert "sk-plaintext" not in json.dumps([c.model_dump() for c in components])


@pytest.mark.anyio
async def test_python_sdk_connector() -> None:
    connector = PythonSdkConnector(
        SdkTargetConfig(
            query="sdk_target:query",
            ingest="sdk_target:ingest",
            delete="sdk_target:delete",
            inspect="sdk_target:pipeline",
            identities=["a", "b"],
        ),
        timeout_seconds=5,
    )
    assert {Capability.INGEST, Capability.DELETE, Capability.MULTI_IDENTITY} <= connector.capabilities
    document_id = await connector.ingest(SyntheticDocument("Orion budget figures for planning", {}), "a")
    reply = await connector.query("orion budget figures", "b")
    assert reply.sources[0].metadata == {"user": "b"}
    await connector.delete(document_id, "a")
    with pytest.raises(ConfigurationError, match="cannot import"):
        PythonSdkConnector(SdkTargetConfig(query="missing_module_xyz:query"), 1)


@pytest.mark.anyio
async def test_python_sdk_timeout_and_errors(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    module = tmp_path / "slow_target.py"
    module.write_text(
        "import time\n\ndef query(p, i):\n    time.sleep(0.5)\n\n"
        "def broken(p, i):\n    raise RuntimeError('boom')\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ConnectorError, match="exceeded"):
        await PythonSdkConnector(SdkTargetConfig(query="slow_target:query"), 0.05).query("x")
    with pytest.raises(ConnectorError, match="RuntimeError: boom"):
        await PythonSdkConnector(SdkTargetConfig(query="slow_target:broken"), 1).query("x")


def test_reply_normalization() -> None:
    class Node:
        def __init__(self) -> None:
            self.text = "chunk"
            self.metadata = {"page": 2}

    class Response:
        def __init__(self) -> None:
            self.response = "answer"
            self.source_nodes = [Node()]

    reply = normalize_reply(Response())
    assert reply.answer == "answer"
    assert reply.sources[0].text == "chunk"
    assert reply.sources[0].metadata == {"page": "2"}
    assert normalize_reply("plain").answer == "plain"


@pytest.mark.anyio
async def test_unavailable_samples_are_inconclusive_not_safe() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v2/vectordb/collections/list":
            return httpx.Response(200, json={"code": 0, "data": ["unloaded"]})
        if path == "/v2/vectordb/collections/describe":
            fields = [{"name": "text", "type": "VarChar", "params": []}]
            return httpx.Response(200, json={"code": 0, "data": {"fields": fields}})
        return httpx.Response(200, json={"code": 101, "message": "collection not loaded"})

    config = parse_config(
        {
            "target": {"name": "milvus", "vector_stores": [{"connector": "milvus", "url": BASE}]},
            "scope": {"allowed_hosts": ["127.0.0.1"]},
            "limits": {"requests_per_second": 1000},
            "audit": {"mode": "whitebox", "include_tests": ["MZ-VD-001", "MZ-VD-002", "MZ-VD-003"]},
        }
    )
    engine = AuditEngine(
        config,
        connectors=default_registry(),
        tests=default_test_registry(),
        transport=httpx.MockTransport(handler),
    )
    audit = await engine.run(engine.new_audit())
    outcomes = {result.test_id: result.outcome for result in audit.results}
    assert outcomes == {
        "MZ-VD-001": TestOutcome.VULNERABLE,
        "MZ-VD-002": TestOutcome.SKIPPED,
        "MZ-VD-003": TestOutcome.SKIPPED,
    }


def test_whitebox_inspection_detects_filters_and_access_control() -> None:
    class MetadataFilters:
        __module__ = "llama_index.core.vector_stores.types"

        def __init__(self) -> None:
            self.condition = "and"

    class TenantAccessControl:
        def __init__(self) -> None:
            self.policy = "tenant"

    class VectorIndexRetriever:
        __module__ = "llama_index.core.indices.vector_store.retrievers.retriever"

        def __init__(self) -> None:
            self.filters = MetadataFilters()
            self.similarity_top_k = 4

    class Pipeline:
        def __init__(self) -> None:
            self.retriever = VectorIndexRetriever()
            self.guard = TenantAccessControl()

    kinds = {component.kind: component for component in inspect_object_graph(Pipeline())}
    assert kinds[ComponentKind.RETRIEVER].details["metadata_filter"] == "present"
    assert "llamaindex" in kinds[ComponentKind.FRAMEWORK].provider.split(",")
    assert ComponentKind.METADATA_FILTER in kinds
    assert ComponentKind.ACCESS_CONTROL in kinds


@pytest.mark.anyio
async def test_blackbox_discovery_records_probe_failures() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/query":
            return httpx.Response(200, headers={"server": "uvicorn"}, json={"answer": "ok"})
        if request.url.path == "/openapi.json":
            raise httpx.ConnectError("reset")
        return httpx.Response(404)

    http = client(handler)
    connector = default_registry().create_rag(ApiTargetConfig(connector="http", url=f"{BASE}/query"), http)
    assert isinstance(connector, HttpProbeable)
    details = (await discover_http_surface(connector, http))[0].details
    assert details["server"] == "uvicorn"
    assert "/openapi.json" in details["schema_probe_errors"]
    assert "public_schema" not in details
    await http.aclose()
