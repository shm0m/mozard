from __future__ import annotations

import os
import secrets
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "demo_rag"))

from app import VULNERABILITIES, create_app

from mozard.core.config import MozardConfig, parse_config

POSTGRES_ADMIN_URL = os.environ.get("MOZARD_TEST_POSTGRES_URL", "")
DEMO_URL = "http://127.0.0.1:8900"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def demo_tokens(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DEMO_ALICE_TOKEN", "alice-token")
    monkeypatch.setenv("DEMO_BOB_TOKEN", "bob-token")
    yield


@pytest.fixture(params=["sqlite", "postgresql"])
def database_url(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[str]:
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'history.db'}"
        return
    if not POSTGRES_ADMIN_URL:
        pytest.skip("MOZARD_TEST_POSTGRES_URL is not set")
    psycopg = pytest.importorskip("psycopg")
    database = f"mozard_history_{secrets.token_hex(4)}"
    with psycopg.connect(POSTGRES_ADMIN_URL, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {database}")
    parts = urlsplit(POSTGRES_ADMIN_URL)
    try:
        yield urlunsplit(parts._replace(scheme="postgresql+psycopg", path=f"/{database}"))
    finally:
        with psycopg.connect(POSTGRES_ADMIN_URL, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE {database} WITH (FORCE)")


def demo_transport(vulnerabilities: frozenset[str] = VULNERABILITIES) -> httpx.ASGITransport:
    return httpx.ASGITransport(app=create_app(vulnerabilities))


@contextmanager
def serving(app: FastAPI, **options: Any) -> Iterator[str]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", **options))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        scheme = "https" if options else "http"
        yield f"{scheme}://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def demo_config(vector_stores: list[dict[str, Any]] | None = None, **audit: Any) -> MozardConfig:
    return parse_config(
        {
            "target": {
                "name": "demo",
                "vector_stores": vector_stores or [],
                "api": {
                    "connector": "http",
                    "url": f"{DEMO_URL}/query",
                    "identities": [
                        {"name": "alice", "auth": {"type": "bearer", "token_env": "DEMO_ALICE_TOKEN"}},
                        {"name": "bob", "auth": {"type": "bearer", "token_env": "DEMO_BOB_TOKEN"}},
                    ],
                    "options": {
                        "request_template": {"question": "{prompt}", "user": "{identity}"},
                        "response_path": "answer",
                        "sources_path": "sources",
                        "ingest_url": f"{DEMO_URL}/documents",
                        "ingest_template": {"text": "{text}", "metadata": "{metadata}", "user": "{identity}"},
                        "delete_url": f"{DEMO_URL}/documents/{{id}}",
                    },
                },
            },
            "scope": {"allowed_hosts": ["127.0.0.1"], "allow_ingestion": True},
            "limits": {"requests_per_second": 1000, "concurrency": 4},
            "audit": {"mode": "blackbox", "profile": "full", **audit},
        }
    )


def demo_at(origin: str) -> MozardConfig:
    return MozardConfig.model_validate_json(
        demo_config().model_dump_json(exclude_unset=True).replace(DEMO_URL, origin)
    )
