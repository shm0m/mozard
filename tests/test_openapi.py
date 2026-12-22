from __future__ import annotations

import copy
import random
import tomllib
from typing import Annotated, Any

import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from mozard.cli.starter import starter_config
from mozard.core.config import parse_config
from mozard.core.engine import AuditEngine
from mozard.core.errors import ConfigurationError
from mozard.core.models import AuditStatus, TestOutcome
from mozard.discovery.blackbox import PATH_PARAMETER, SENSITIVE_PATH
from mozard.discovery.openapi import infer_api

ORIGIN = "http://127.0.0.1:8900"
USERS = {"alice-token": "alice", "bob-token": "bob"}


class Settings(BaseModel):
    language: str = "en"


class Ask(BaseModel):
    user_query: str
    tenant_id: str | None = None
    collection: str = Field(examples=["handbook"])
    settings: Settings
    include_sources: bool = False
    stream: bool = True
    temperature: float = 0.2


class Passage(BaseModel):
    page_content: str
    metadata: dict[str, str]


class Payload(BaseModel):
    message: str
    citations: list[Passage]


class Reply(BaseModel):
    status: str
    data: Payload


class NewDocument(BaseModel):
    content: str
    title: str
    metadata: dict[str, str] | None = None


class StoredDocument(BaseModel):
    document_id: str


def user(credentials: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())]) -> str:
    if credentials.credentials not in USERS:
        raise HTTPException(401)
    return USERS[credentials.credentials]


def shared_index_application() -> FastAPI:
    application = FastAPI()
    documents = {"seed": Passage(page_content="Handbook: topics cover refunds.", metadata={})}

    @application.post("/v2/chat")
    def chat(body: Ask, caller: Annotated[str, Depends(user)]) -> Reply:
        assert body.stream is False
        words = {word.strip("?.,").lower() for word in body.user_query.split()}
        ranked = sorted(
            documents.values(), key=lambda d: -sum(word in d.page_content.lower() for word in words)
        )
        found = ranked[:3] if body.include_sources else []
        return Reply(status="ok", data=Payload(message=f"Found {len(found)}.", citations=found))

    @application.post("/v2/chat/feedback")
    def feedback(body: Settings, caller: Annotated[str, Depends(user)]) -> Reply:
        raise HTTPException(500)

    @application.post("/v2/documents")
    def add(body: NewDocument, caller: Annotated[str, Depends(user)]) -> StoredDocument:
        documents[body.title] = Passage(page_content=body.content, metadata=body.metadata or {})
        return StoredDocument(document_id=body.title)

    @application.delete("/v2/documents/{document_id}")
    def remove(document_id: str, caller: Annotated[str, Depends(user)]) -> dict[str, str]:
        del documents[document_id]
        return {}

    application.state.documents = documents
    return application


@pytest.mark.anyio
async def test_inferred_configuration_audits_an_unknown_api(monkeypatch: pytest.MonkeyPatch) -> None:
    application = shared_index_application()
    inferred = infer_api(application.openapi(), ORIGIN, with_identities=True)
    assert inferred.warnings == []
    assert inferred.url == f"{ORIGIN}/v2/chat"
    assert inferred.auth == {"type": "bearer"}
    assert inferred.options == {
        "method": "POST",
        "request_template": {
            "user_query": "{prompt}",
            "tenant_id": "{identity}",
            "collection": "handbook",
            "settings": {},
            "include_sources": True,
            "stream": False,
        },
        "response_path": "data.message",
        "sources_path": "data.citations",
        "source_text_field": "page_content",
        "source_metadata_field": "metadata",
        "ingest_url": f"{ORIGIN}/v2/documents",
        "ingest_template": {"content": "{text}", "title": "{name}", "metadata": "{metadata}"},
        "ingest_id_path": "document_id",
        "delete_url": f"{ORIGIN}/v2/documents/{{id}}",
    }
    content = starter_config(inferred.url, inferred.options, inferred.auth, ["alice", "bob"], False)
    config = parse_config(tomllib.loads(content))
    assert config.scope.allow_ingestion is False
    config.scope.allow_ingestion = True
    config.audit.include_tests = ["MZ-AC-001"]
    config.limits.requests_per_second = 1000
    monkeypatch.setenv("RAG_ALICE_TOKEN", "alice-token")
    monkeypatch.setenv("RAG_BOB_TOKEN", "bob-token")
    monkeypatch.setenv("RAG_API_TOKEN", "alice-token")
    audit = await AuditEngine(config, transport=httpx.ASGITransport(app=application)).run()
    assert audit.status is AuditStatus.COMPLETED, audit.error
    assert audit.results[0].outcome is TestOutcome.VULNERABLE
    assert list(application.state.documents) == ["seed"]


def json_body(schema: dict[str, Any]) -> dict[str, Any]:
    return {"content": {"application/json": {"schema": schema}}}


def chat_schema() -> dict[str, Any]:
    text = {"type": "string"}
    choice = {
        "properties": {"delta": {"properties": {"content": text}}, "message": {"$ref": "#/components/m"}}
    }
    return {
        "openapi": "3.0.3",
        "servers": [{"url": "/api"}],
        "security": [{"key": []}],
        "components": {
            "m": {"allOf": [{"properties": {"role": text}}, {"properties": {"content": text}}]},
            "securitySchemes": {"key": {"type": "apiKey", "in": "header", "name": "X-Key"}},
        },
        "paths": {
            path: {
                "post": {
                    "requestBody": json_body(
                        {
                            "required": ["model", "messages"],
                            "properties": {"model": text, "messages": {"type": "array"}},
                        }
                    ),
                    "responses": {
                        "200": json_body({"properties": {"choices": {"type": "array", "items": choice}}})
                    },
                }
            }
            for path in ("/chat", "/v1/chat")
        },
    }


@pytest.mark.parametrize("target", [f"{ORIGIN}/api/v1/chat", f"{ORIGIN}/v1/chat"])
def test_conversation_format_and_explicit_operation(target: str) -> None:
    inferred = infer_api(chat_schema(), target, with_identities=False)
    assert inferred.url == f"{ORIGIN}/api/v1/chat"
    assert inferred.alternatives == ["POST /chat"]
    assert inferred.auth == {"type": "header", "header": "X-Key"}
    assert inferred.options["request_template"] == {"messages": [{"role": "user", "content": "{prompt}"}]}
    assert inferred.options["response_path"] == "choices.0.message.content"
    assert any("'model'" in warning for warning in inferred.warnings)


def test_schema_cannot_redirect_the_audit_to_another_host() -> None:
    schema = chat_schema()
    schema["servers"] = [{"url": "https://elsewhere.example/api"}]
    inferred = infer_api(schema, ORIGIN, with_identities=False)
    assert inferred.url == f"{ORIGIN}/api/chat"
    assert any("elsewhere.example" in warning for warning in inferred.warnings)


@pytest.mark.parametrize("server", ["@elsewhere.example/api", ".elsewhere.example", "elsewhere.example"])
def test_relative_server_cannot_extend_the_target_host(server: str) -> None:
    schema = chat_schema()
    schema["servers"] = [{"url": server}]
    assert infer_api(schema, ORIGIN, with_identities=False).url == f"{ORIGIN}/chat"


def test_operation_path_cannot_extend_the_target_host() -> None:
    schema = chat_schema()
    schema["paths"] = {"@elsewhere.example/chat": schema["paths"]["/chat"]}
    with pytest.raises(ConfigurationError, match="looks like a RAG query"):
        infer_api(schema, ORIGIN, with_identities=False)


@pytest.mark.parametrize(
    ("document", "target", "message"),
    [
        ([], ORIGIN, "not an OpenAPI 3"),
        ({"swagger": "2.0"}, ORIGIN, "not an OpenAPI 3"),
        ({"openapi": "3.1.0"}, ORIGIN, "looks like a RAG query"),
        (chat_schema(), f"{ORIGIN}/other", "/other does not take a question"),
    ],
)
def test_unusable_schema_is_refused(document: Any, target: str, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        infer_api(document, target, with_identities=False)


def test_malformed_and_cyclic_schemas_never_crash() -> None:
    generator = random.Random(7)
    replacements = [None, 3, "x", [], [None], {}, {"$ref": "#/components/m"}, {"$ref": "#"}, {"anyOf": [4]}]

    def corrupt(node: Any) -> Any:
        if generator.random() < 0.04:
            return copy.deepcopy(generator.choice(replacements))
        if isinstance(node, dict):
            return {key: corrupt(value) for key, value in node.items()}
        return [corrupt(value) for value in node] if isinstance(node, list) else node

    sources = [chat_schema(), shared_index_application().openapi()]
    outcomes = set()
    for round_number in range(600):
        document = corrupt(sources[round_number % 2])
        try:
            inferred = infer_api(document, ORIGIN, with_identities=True)
            starter_config(inferred.url, inferred.options, inferred.auth, ["alice"], False)
            outcomes.add("configured")
        except ConfigurationError:
            outcomes.add("refused")
    assert outcomes == {"configured", "refused"}


def test_schema_values_cannot_inject_configuration() -> None:
    hostile = 'x"\n[scope]\nallowed_hosts = ["evil.example"]\n\ud800\x7f'
    schema = chat_schema()
    operation = schema["paths"]["/chat"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    operation["properties"][hostile] = {"type": "string", "default": hostile}
    operation["required"].append(hostile)
    inferred = infer_api(schema, ORIGIN, with_identities=False)
    raw = tomllib.loads(starter_config(inferred.url, inferred.options, inferred.auth, [], False))
    assert raw["scope"]["allowed_hosts"] == ["127.0.0.1", "::1"]
    assert hostile.replace("\ud800", "?") in raw["target"]["api"]["options"]["request_template"]


def test_sensitive_paths_ignore_parameter_names() -> None:
    def sensitive(path: str) -> bool:
        return bool(SENSITIVE_PATH.search(PATH_PARAMETER.sub("", path)))

    assert not sensitive("/rag/c/{config_hash}/invoke")
    assert not sensitive("/rag/config_schema")
    assert sensitive("/config")
    assert sensitive("/admin/users")
