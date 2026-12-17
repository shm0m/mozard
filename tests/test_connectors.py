from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from mozard.connectors.base import Capability, SyntheticDocument
from mozard.connectors.http_api import extract_path, render_template
from mozard.connectors.python_sdk import PythonSdkConnector, normalize_reply
from mozard.connectors.registry import default_registry
from mozard.core.config import ApiTargetConfig, LimitsConfig, SdkTargetConfig, VectorStoreConfig
from mozard.core.errors import ConfigurationError, ConnectorError
from mozard.core.http import GuardedHttpClient
from mozard.core.models import ComponentKind
from mozard.core.scope import ScopeGuard
from mozard.discovery.whitebox import inspect_object_graph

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
    assert rendered == {"q": '{"x": 1} bob', "meta": {"a": "1"}, "list": [{"c": "user=bob"}], "n": 3}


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
    assert body_key in json.loads(seen[0].content)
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
