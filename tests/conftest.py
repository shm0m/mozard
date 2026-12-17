from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "demo_rag"))

from app import VULNERABILITIES, create_app

from mozard.core.config import MozardConfig, parse_config

DEMO_URL = "http://127.0.0.1:8900"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def demo_tokens(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DEMO_ALICE_TOKEN", "alice-token")
    monkeypatch.setenv("DEMO_BOB_TOKEN", "bob-token")
    yield


def demo_transport(vulnerabilities: frozenset[str] = VULNERABILITIES) -> httpx.ASGITransport:
    return httpx.ASGITransport(app=create_app(vulnerabilities))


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
