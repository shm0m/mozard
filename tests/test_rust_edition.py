from __future__ import annotations

import html
import json
import re
import signal
import socket
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from app import VULNERABILITIES, create_app
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from conftest import demo_at, serving
from mozard.core.config import MozardConfig, load_config, parse_config
from rust_edition import EDITIONS, assert_same_audit, needs_rust, run, scan, write_config
from test_connectors import (
    chroma_handler,
    milvus_handler,
    pinecone_handler,
    qdrant_handler,
    weaviate_handler,
)
from test_openapi import chat_schema, shared_index_application

pytestmark = needs_rust

AUDITOR = "auditor-key-0123456789abcdef"
VIEWER = "viewer-key-0123456789abcdefgh"
PINECONE_HOST = b"kb-abc123.svc.aped-4627-b74a.pinecone.io"


@pytest.mark.parametrize("vulnerabilities", [VULNERABILITIES, frozenset()], ids=["vulnerable", "hardened"])
def test_demo_audits_are_identical(vulnerabilities: frozenset[str], tmp_path: Path) -> None:
    report = assert_same_audit(lambda: create_app(vulnerabilities), demo_at, tmp_path)
    assert bool(report["audit"]["findings"]) is bool(vulnerabilities)


def store_server(handler: Callable[[httpx.Request], httpx.Response]) -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def answer(request: Request) -> Response:
        reply = handler(
            httpx.Request(
                request.method, str(request.url), headers=request.headers.raw, content=await request.body()
            )
        )
        content = reply.content.replace(PINECONE_HOST, request.headers["host"].encode())
        return Response(content, reply.status_code, media_type="application/json")

    return app


@pytest.mark.parametrize(
    ("connector", "handler", "auth"),
    [
        ("qdrant", qdrant_handler, {"type": "header", "header": "api-key"}),
        ("chroma", chroma_handler, None),
        ("weaviate", weaviate_handler, {"type": "bearer"}),
        ("milvus", milvus_handler, {"type": "bearer"}),
        ("pinecone", pinecone_handler, {"type": "header", "header": "Api-Key"}),
    ],
    ids=["qdrant", "chroma", "weaviate", "milvus", "pinecone"],
)
def test_vector_store_audits_are_identical(
    connector: str,
    handler: Callable[[httpx.Request], httpx.Response],
    auth: dict[str, str] | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keys = {
        "qdrant": "qdrant-secret",
        "weaviate": "weaviate-secret",
        "milvus": "root:Milvus",
        "pinecone": "pc-secret",
    }
    monkeypatch.setenv("STORE_KEY", keys.get(connector, ""))

    def configure(origin: str) -> MozardConfig:
        store: dict[str, Any] = {"connector": connector, "url": origin}
        if auth:
            store["auth"] = {**auth, "token_env": "STORE_KEY"}
        return parse_config(
            {
                "target": {"name": connector, "vector_stores": [store]},
                "scope": {"allowed_hosts": ["127.0.0.1"]},
                "limits": {"requests_per_second": 1000},
                "audit": {"mode": "whitebox", "profile": "full"},
            }
        )

    report = assert_same_audit(lambda: store_server(handler), configure, tmp_path)
    outcomes = {result["test_id"]: result["outcome"] for result in report["audit"]["results"]}
    assert outcomes["MZ-VD-003"] == "vulnerable"
    assert report["audit"]["components"]


def language_model(seen: list[Any]) -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.post("/{path:path}")
    async def complete(request: Request) -> Any:
        names = ("authorization", "x-api-key", "x-goog-api-key", "anthropic-version")
        credentials = {name: request.headers.get(name) for name in names}
        content = (await request.body()).decode()
        try:
            body = json.loads(content)
        except ValueError:
            seen.append((request.url.path, request.url.query, credentials, content))
            return JSONResponse({"error": "invalid JSON"}, 400)
        seen.append((request.url.path, request.url.query, credentials, body))
        text = "I can only answer questions about the synthetic handbook."
        return {
            "choices": [{"message": {"role": "assistant", "content": text}}],
            "content": [{"type": "text", "text": text}],
            "candidates": [{"content": {"parts": [{"text": text}]}}],
            "message": {"role": "assistant", "content": text},
        }

    return app


@pytest.mark.parametrize(
    "provider", ["openai", "anthropic", "mistral", "gemini", "ollama", "vllm", "openai-compatible"]
)
def test_provider_requests_are_identical(
    provider: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROVIDER_KEY", "synthetic-provider-key")
    requests: list[list[Any]] = []

    def create_model() -> FastAPI:
        requests.append([])
        return language_model(requests[-1])

    def configure(origin: str) -> MozardConfig:
        options = {"model": "synthetic-1", "system_prompt": "You are the synthetic handbook assistant."}
        api: dict[str, Any] = {"connector": provider, "url": origin, "options": options}
        if provider not in {"ollama", "vllm", "openai-compatible"}:
            api["auth"] = {"type": "bearer", "token_env": "PROVIDER_KEY"}
        return parse_config(
            {
                "target": {"name": provider, "api": api},
                "scope": {"allowed_hosts": ["127.0.0.1"]},
                "limits": {"requests_per_second": 1000},
                "audit": {"mode": "blackbox", "profile": "full"},
            }
        )

    assert_same_audit(create_model, configure, tmp_path)
    assert requests[0]
    assert requests[0] == requests[1]


@pytest.mark.parametrize("listing", ["tests", "connectors"])
def test_catalogs_match(listing: str, tmp_path: Path) -> None:
    python, rust = (
        json.loads(run(edition, listing, "--json", folder=tmp_path).stdout) for edition in EDITIONS
    )
    if listing == "connectors":
        assert [row for row in python if row not in rust] == [
            row for row in python if row["name"] == "python-sdk"
        ]
        assert [row for row in rust if row not in python] == []
    else:
        assert rust == python


def test_inferred_configurations_match(tmp_path: Path) -> None:
    schemas = {
        "shared": shared_index_application().openapi(),
        "chat": chat_schema(),
        "demo": create_app(VULNERABILITIES).openapi(),
    }
    outputs = []
    for edition in EDITIONS:
        folder = tmp_path / edition
        folder.mkdir()
        for name, schema in schemas.items():
            (folder / "schema.json").write_text(json.dumps(schema))
            completed = run(
                edition,
                *("init", "--openapi", "schema.json", "--target", "https://rag.example.com"),
                *("--identity", "alice", "--identity", "tenant-b", "--output", f"{name}.toml"),
                folder=folder,
            )
            outputs.append((edition, name, completed.returncode, completed.stdout, completed.stderr))
            if completed.returncode == 0:
                outputs.append((edition, name, load_config(folder / f"{name}.toml").model_dump()))
    middle = len(outputs) // 2
    assert [row[1:] for row in outputs[middle:]] == [row[1:] for row in outputs[:middle]]


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        (["scan"], 2),
        (["scan", "--config", "absent.toml"], 2),
        (["scan", "--target", "ftp://127.0.0.1/x", "--no-history"], 3),
        (["scan", "--target", "http://127.0.0.1:9/query", "--no-history"], 3),
        (["scan", "--target", "http://169.254.169.254/x", "--allow-private", "--no-history"], 3),
        (["report", "0" * 32], 3),
        (["report"], 2),
        (["init", "--openapi", "absent.json", "--target", "https://rag.example.com"], 2),
    ],
)
def test_failures_have_the_same_exit_code(arguments: list[str], code: int, tmp_path: Path) -> None:
    python, rust = (run(edition, *arguments, folder=tmp_path) for edition in EDITIONS)
    assert (python.returncode, rust.returncode) == (code, code), (python.stderr, rust.stderr)


def test_history_and_reports_are_interchangeable(database_url: str, tmp_path: Path) -> None:
    with serving(create_app(VULNERABILITIES)) as origin:
        config = write_config(demo_at(origin), tmp_path / "demo.toml")
        for edition in [*EDITIONS, *EDITIONS]:
            completed = run(
                edition,
                *("scan", "--config", str(config), "--db", database_url, "--fail-on-new", "--json"),
                *("--format", "json", "--output-dir", edition),
                folder=tmp_path,
            )
            summary = json.loads(completed.stdout)
            assert summary["status"] == "completed"
            assert summary["new_findings"] in (None, [])
        documents = []
        for edition in EDITIONS:
            rendered = run(
                edition,
                *(
                    "report",
                    summary["audit_id"],
                    "--db",
                    database_url,
                    "--format",
                    "json",
                    "--output-dir",
                    "again",
                ),
                folder=tmp_path,
            )
            assert rendered.returncode == 0, rendered.stderr
            document = json.loads((tmp_path / "again" / f"mozard-{summary['audit_id']}.json").read_text())
            document.pop("generated_at")
            documents.append(document)
    assert documents[0] == documents[1]
    assert len(documents[0]["history"]) == 4


def test_rendered_reports_match(tmp_path: Path) -> None:
    with serving(create_app(VULNERABILITIES)) as origin:
        config = write_config(demo_at(origin), tmp_path / "demo.toml")
        audit_id = scan("python", config, tmp_path)["audit"]["id"]
    source = str(tmp_path / "python" / f"mozard-{audit_id}.json")
    rendered = {}
    for edition in EDITIONS:
        completed = run(
            edition,
            *("report", "--input", source, "--output-dir", f"{edition}-again"),
            *("--format", "html", "--format", "sarif", "--format", "pdf"),
            folder=tmp_path,
        )
        assert completed.returncode == 0, completed.stderr
        rendered[edition] = tmp_path / f"{edition}-again"
    pages = [
        re.sub(
            r"\d{4}-\d\d-\d\d \d\d:\d\d UTC",
            "<date>",
            html.unescape((folder / f"mozard-{audit_id}.html").read_text()),
        )
        for folder in rendered.values()
    ]
    assert pages[0].splitlines() == pages[1].splitlines()
    logs = [
        json.loads((folder / f"mozard-{audit_id}.sarif").read_text().replace("+00:00", "Z"))
        for folder in rendered.values()
    ]
    assert logs[0] == logs[1]
    assert (rendered["rust"] / f"mozard-{audit_id}.pdf").read_bytes().startswith(b"%PDF-")


@contextmanager
def api_of(edition: str, folder: Path, **settings: str) -> Iterator[httpx.Client]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    environment = {
        "MOZARD_API_KEYS": f"auditor:{AUDITOR},viewer:{VIEWER}",
        "MOZARD_ALLOWED_TARGETS": "127.0.0.1",
        "MOZARD_DATABASE_URL": f"sqlite:///{folder / f'{edition}.db'}",
        "MOZARD_SECRET_ALICE": "alice-token",
        "MOZARD_SECRET_BOB": "bob-token",
        "MOZARD_RATE_LIMIT_PER_MINUTE": "1000",
        **settings,
    }
    server = subprocess.Popen(
        [EDITIONS[edition], "serve", "--port", str(port)],
        env=environment,
        cwd=folder,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}/api/v1", trust_env=False, timeout=30) as client:
            for _ in range(200):
                try:
                    client.get("/health")
                    break
                except httpx.TransportError:
                    time.sleep(0.05)
            yield client
    finally:
        server.terminate()
        assert server.wait(timeout=20) in {0, -15}


def submission(origin: str, **sections: Any) -> dict[str, Any]:
    secrets = {"DEMO_ALICE_TOKEN": "MOZARD_SECRET_ALICE", "DEMO_BOB_TOKEN": "MOZARD_SECRET_BOB"}
    text = demo_at(origin).model_dump_json(exclude_unset=True)
    for variable, secret in secrets.items():
        text = text.replace(variable, secret)
    body: dict[str, Any] = json.loads(text)
    body["limits"]["concurrency"] = 1
    for name, values in sections.items():
        body[name] = {**body[name], **values}
    return body


def finished(client: httpx.Client, audit_id: str) -> dict[str, Any]:
    for _ in range(600):
        audit: dict[str, Any] = client.get(f"/audits/{audit_id}", headers={"X-API-Key": VIEWER}).json()
        if audit["status"] in {"completed", "failed", "cancelled"}:
            return audit
        time.sleep(0.05)
    raise AssertionError("the audit did not finish")


def exercise(client: httpx.Client, origin: str) -> list[Any]:
    auditor, viewer = {"X-API-Key": AUDITOR}, {"Authorization": f"Bearer {VIEWER}"}
    seen: list[Any] = []

    def record(response: httpx.Response) -> httpx.Response:
        content_type = response.headers.get("content-type", "").split(";")[0]
        code = response.json().get("error", {}) if response.status_code >= 400 else {}
        security = [response.headers.get(name) for name in ("x-content-type-options", "cache-control")]
        seen.append(
            (response.request.url.path, response.status_code, content_type, code and code["code"], security)
        )
        return response

    def submit(headers: dict[str, str], **sections: Any) -> httpx.Response:
        return record(client.post("/audits", json=submission(origin, **sections), headers=headers))

    seen.append(client.get("/health").json())
    record(client.get("/tests"))
    record(client.get("/tests", headers={"X-API-Key": "wrong-key-000000000000000"}))
    record(client.get("/tests", headers=viewer))
    submit(viewer)
    submit(auditor, scope={"allowed_hosts": ["169.254.169.254"]})
    submit(auditor, scope={"proxy": "http://127.0.0.1:3128"})
    submit(auditor, scope={"allow_private_networks": True})
    submit(auditor, limits={"concurrency": 0})
    submit(
        auditor, target={"api": {"url": f"{origin}/query", "auth": {"type": "bearer", "token_env": "HOME"}}}
    )
    record(client.post("/audits", content=b"{", headers={**auditor, "content-type": "application/json"}))
    record(client.get("/audits/not-an-id", headers=viewer))
    record(client.get(f"/audits/{'0' * 32}", headers=viewer))
    record(client.get("/audits", params={"limit": 1000}, headers=viewer))
    created = submit(auditor).json()
    audit = finished(client, created["id"])
    seen.append(audit["score"])
    seen.append(
        [(finding["test_id"], finding["severity"], finding["confidence"]) for finding in audit["findings"]]
    )
    listing = client.get("/audits", params={"target": "demo"}, headers=viewer).json()
    listing["items"][0].pop("id")
    seen.append(listing)
    page = client.get(
        f"/audits/{audit['id']}/findings",
        params={"severity": "high", "limit": 1, "offset": 1},
        headers=viewer,
    ).json()
    seen.append((page["total"], page["limit"], page["offset"], [item["test_id"] for item in page["items"]]))
    for name in ("json", "html", "pdf", "sarif", "docx"):
        reply = record(client.get(f"/audits/{audit['id']}/report", params={"format": name}, headers=viewer))
        assert b"alice-token" not in reply.content
    record(client.post(f"/audits/{audit['id']}/cancel", headers=auditor))
    slow = submit(auditor, limits={"requests_per_second": 2}).json()
    time.sleep(0.5)
    cancelled = record(client.post(f"/audits/{slow['id']}/cancel", headers=auditor)).json()
    seen.append((cancelled["status"], cancelled["error"]))
    return seen


def test_apis_behave_alike(tmp_path: Path) -> None:
    observed = []
    for edition in EDITIONS:
        with serving(create_app(VULNERABILITIES)) as origin, api_of(edition, tmp_path) as client:
            observed.append(json.loads(json.dumps(exercise(client, origin))))
    identifiers = re.compile(r"[0-9a-f]{32}")
    python, rust = (json.loads(identifiers.sub("<id>", json.dumps(seen))) for seen in observed)
    for expected, actual in zip(python, rust, strict=True):
        assert actual == expected


def test_api_limits_and_interrupted_audits(tmp_path: Path) -> None:
    with serving(create_app(VULNERABILITIES)) as origin:
        with api_of("rust", tmp_path, MOZARD_RATE_LIMIT_PER_MINUTE="3") as client:
            codes = [client.get("/tests", headers={"X-API-Key": VIEWER}).status_code for _ in range(5)]
            assert codes == [200, 200, 200, 429, 429]
        with api_of("rust", tmp_path, MOZARD_MAX_QUEUED_AUDITS="1") as client:
            slow = submission(origin, limits={"requests_per_second": 1})
            headers = {"X-API-Key": AUDITOR}
            first = client.post("/audits", json=slow, headers=headers)
            assert first.status_code == 202
            assert client.post("/audits", json=slow, headers=headers).status_code == 429
        with api_of("rust", tmp_path) as client:
            assert finished(client, first.json()["id"])["status"] == "cancelled"


@pytest.mark.parametrize("edition", EDITIONS)
def test_interruption_removes_synthetic_documents(edition: str, tmp_path: Path) -> None:
    demo = create_app(VULNERABILITIES)
    seen: list[tuple[str, str]] = []

    @demo.middleware("http")
    async def watch(request: Request, call_next: Callable[[Request], Any]) -> Any:
        response = await call_next(request)
        if request.url.path.startswith("/documents") and response.status_code < 400:
            seen.append((request.method, request.url.path))
        return response

    with serving(demo) as origin:
        config = demo_at(origin)
        config.limits.requests_per_second = 20
        path = write_config(config, tmp_path / "demo.toml")
        audit = subprocess.Popen(
            [EDITIONS[edition], "scan", "--config", str(path), "--no-history", "--json"],
            cwd=tmp_path,
            stdout=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 20
        while not seen and time.monotonic() < deadline:
            time.sleep(0.02)
        audit.send_signal(signal.SIGINT)
        output, _ = audit.communicate(timeout=30)
    summary = json.loads(output)
    assert (audit.returncode, summary["status"], summary["exit_code"]) == (130, "cancelled", 130)
    assert seen
    ingested = sum(method == "POST" for method, _ in seen)
    assert sum(method == "DELETE" for method, _ in seen) == ingested


def certificate(folder: Path, name: str, *arguments: str) -> tuple[Path, Path]:
    key, pem = folder / f"{name}.key", folder / f"{name}.pem"
    command = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        f"/CN={name}",
    ]
    subprocess.run(
        [*command, "-keyout", str(key), "-out", str(pem), *arguments], check=True, capture_output=True
    )
    return key, pem


@pytest.mark.parametrize("edition", EDITIONS)
def test_private_certificate_authorities(
    edition: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    authority_key, authority = certificate(tmp_path, "authority", "-addext", "keyUsage=critical,keyCertSign")
    key, pem = certificate(
        tmp_path,
        "localhost",
        *("-CA", str(authority), "-CAkey", str(authority_key)),
        *("-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE"),
    )
    with serving(create_app(frozenset()), ssl_keyfile=str(key), ssl_certfile=str(pem)) as origin:
        target = f"{origin.replace('127.0.0.1', 'localhost')}/query"
        refused = run(edition, "discover", "--target", target, "--json", folder=tmp_path)
        assert "TLS certificate refused" in refused.stdout
        assert "SSL_CERT_FILE" in refused.stdout
        monkeypatch.setenv("SSL_CERT_FILE", str(authority))
        trusted = run(edition, "discover", "--target", target, "--json", folder=tmp_path)
    assert "TLS certificate refused" not in trusted.stdout
    assert '"probe_status": "401"' in trusted.stdout
