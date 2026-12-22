from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from conftest import DEMO_URL, demo_transport
from mozard.api.app import create_app
from mozard.api.settings import ApiSettings, parse_api_keys
from mozard.core.errors import ConfigurationError
from mozard.core.models import Audit
from mozard.persistence.repository import AuditRepository

AUDITOR = "auditor-key-0123456789abcdef"
VIEWER = "viewer-key-0123456789abcdefgh"


def audit_request(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "target": {
            "name": "api-demo",
            "api": {
                "url": f"{DEMO_URL}/query",
                "identities": [
                    {"name": "alice", "auth": {"type": "bearer", "token_env": "MOZARD_SECRET_ALICE"}},
                    {"name": "bob", "auth": {"type": "bearer", "token_env": "MOZARD_SECRET_BOB"}},
                ],
                "options": {
                    "request_template": {"question": "{prompt}", "user": "{identity}"},
                    "sources_path": "sources",
                },
            },
        },
        "scope": {"allowed_hosts": ["127.0.0.1"]},
        "limits": {"requests_per_second": 200},
        "audit": {"profile": "quick"},
    }
    body.update(overrides)
    return body


@pytest.fixture
def api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("MOZARD_SECRET_ALICE", "alice-token")
    monkeypatch.setenv("MOZARD_SECRET_BOB", "bob-token")
    settings = ApiSettings(
        api_keys=parse_api_keys(f"auditor:{AUDITOR},viewer:{VIEWER}"),
        allowed_targets=("127.0.0.1",),
        database_url=f"sqlite:///{tmp_path / 'api.db'}",
        rate_limit_per_minute=1000,
    )
    with TestClient(create_app(settings, transport=demo_transport())) as client:
        yield client


def headers(key: str = AUDITOR) -> dict[str, str]:
    return {"X-API-Key": key}


def wait_for(api: TestClient, audit_id: str, timeout: float = 30) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        audit = api.get(f"/api/v1/audits/{audit_id}", headers=headers(VIEWER)).json()
        if audit["status"] in {"completed", "failed", "cancelled"}:
            return audit
        time.sleep(0.05)
    raise AssertionError("audit did not finish")


def test_health_is_public(api: TestClient) -> None:
    assert api.get("/api/v1/health").json()["status"] == "ok"


def test_authentication_and_roles(api: TestClient) -> None:
    assert api.get("/api/v1/tests").status_code == 401
    assert api.get("/api/v1/tests", headers=headers("wrong-key-000000000000000")).status_code == 401
    assert api.get("/api/v1/tests", headers={"Authorization": f"Bearer {VIEWER}"}).status_code == 200
    denied = api.post("/api/v1/audits", json=audit_request(), headers=headers(VIEWER))
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "forbidden"


def test_audit_lifecycle(api: TestClient) -> None:
    created = api.post("/api/v1/audits", json=audit_request(), headers=headers())
    assert created.status_code == 202
    audit_id = created.json()["id"]
    audit = wait_for(api, audit_id)
    assert audit["status"] == "completed"
    assert audit["findings"]
    listing = api.get("/api/v1/audits", params={"limit": 1}, headers=headers(VIEWER)).json()
    assert listing["total"] == 1 and listing["items"][0]["id"] == audit_id
    findings = api.get(
        f"/api/v1/audits/{audit_id}/findings",
        params={"severity": "critical", "limit": 100},
        headers=headers(VIEWER),
    ).json()
    assert findings["items"] and all(item["severity"] == "critical" for item in findings["items"])
    for report_format, media in (
        ("json", "application/json"),
        ("html", "text/html"),
        ("pdf", "application/pdf"),
        ("sarif", "application/sarif+json"),
    ):
        response = api.get(
            f"/api/v1/audits/{audit_id}/report", params={"format": report_format}, headers=headers(VIEWER)
        )
        assert response.status_code == 200
        assert response.headers["content-type"].startswith(media)
        assert b"alice-token" not in response.content
    conflict = api.post(f"/api/v1/audits/{audit_id}/cancel", headers=headers())
    assert conflict.status_code == 409


def test_ssrf_and_unsafe_requests_are_rejected(api: TestClient) -> None:
    outside = audit_request(scope={"allowed_hosts": ["169.254.169.254"]})
    response = api.post("/api/v1/audits", json=outside, headers=headers())
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "scope_violation"
    proxied = audit_request(scope={"allowed_hosts": ["127.0.0.1"], "proxy": "http://127.0.0.1:3128"})
    rejected = api.post("/api/v1/audits", json=proxied, headers=headers())
    assert rejected.status_code == 422 and "proxy" in rejected.json()["error"]["message"]
    private = audit_request(scope={"allowed_hosts": ["127.0.0.1"], "allow_private_networks": True})
    assert api.post("/api/v1/audits", json=private, headers=headers()).status_code == 422
    sdk = audit_request(target={"sdk": {"query": "os:system"}}, audit={"mode": "whitebox"})
    assert (
        api.post("/api/v1/audits", json=sdk, headers=headers()).json()["error"]["code"]
        == "invalid_configuration"
    )
    body = audit_request()
    body["target"]["api"]["auth"] = {"type": "bearer", "token_env": "MOZARD_API_KEYS"}
    leak = api.post("/api/v1/audits", json=body, headers=headers())
    assert leak.status_code == 422 and "MOZARD_SECRET_" in leak.json()["error"]["message"]


def test_validation_errors_and_unknown_resources(api: TestClient) -> None:
    invalid = api.post("/api/v1/audits", json={"target": {"api": {"url": 3}}}, headers=headers())
    assert invalid.status_code == 422 and invalid.json()["error"]["code"] == "invalid_request"
    assert api.get("/api/v1/audits/not-an-id", headers=headers()).status_code == 422
    missing = api.get(f"/api/v1/audits/{'0' * 32}", headers=headers())
    assert missing.status_code == 404
    assert api.get("/api/v1/audits", params={"limit": 1000}, headers=headers()).status_code == 422


def test_catalog_endpoints(api: TestClient) -> None:
    connectors = {item["name"] for item in api.get("/api/v1/connectors", headers=headers()).json()}
    assert {"http", "openai", "anthropic", "gemini", "ollama", "qdrant", "chroma"} <= connectors
    assert len(api.get("/api/v1/tests", headers=headers()).json()) == 27
    assert "/api/v1/audits" in api.get("/openapi.json").json()["paths"]


def test_rate_limiting(tmp_path: Path) -> None:
    settings = ApiSettings(
        api_keys=parse_api_keys(f"viewer:{VIEWER}"),
        allowed_targets=("127.0.0.1",),
        database_url=f"sqlite:///{tmp_path / 'r.db'}",
        rate_limit_per_minute=3,
    )
    with TestClient(create_app(settings)) as client:
        codes = [client.get("/api/v1/tests", headers=headers(VIEWER)).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200]
    assert codes[3] == 429


def test_cancel_running_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOZARD_SECRET_ALICE", "alice-token")
    monkeypatch.setenv("MOZARD_SECRET_BOB", "bob-token")
    settings = ApiSettings(
        api_keys=parse_api_keys(f"auditor:{AUDITOR}"),
        allowed_targets=("127.0.0.1",),
        database_url=f"sqlite:///{tmp_path / 'c.db'}",
        rate_limit_per_minute=1000,
    )
    with TestClient(create_app(settings, transport=demo_transport())) as client:
        body = audit_request(limits={"requests_per_second": 2}, audit={"profile": "full"})
        audit_id = client.post("/api/v1/audits", json=body, headers=headers()).json()["id"]
        time.sleep(0.3)
        cancelled = client.post(f"/api/v1/audits/{audit_id}/cancel", headers=headers())
        assert cancelled.status_code == 202
        assert cancelled.json()["status"] == "cancelled"


def test_restart_fails_interrupted_audits(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'restart.db'}"
    interrupted = Audit(target_name="x", mode="blackbox", profile="quick", status="running")
    AuditRepository(url).save(interrupted)
    settings = ApiSettings(parse_api_keys(f"viewer:{VIEWER}"), ("127.0.0.1",), database_url=url)
    with TestClient(create_app(settings)) as client:
        audit = client.get(f"/api/v1/audits/{interrupted.id}", headers=headers(VIEWER)).json()
    assert audit["status"] == "failed"
    assert "interrupted" in audit["error"]


def test_full_queue_is_refused(tmp_path: Path) -> None:
    settings = ApiSettings(
        parse_api_keys(f"auditor:{AUDITOR}"),
        ("127.0.0.1",),
        database_url=f"sqlite:///{tmp_path / 'queue.db'}",
        max_queued_audits=0,
    )
    with TestClient(create_app(settings, transport=demo_transport())) as client:
        response = client.post("/api/v1/audits", json=audit_request(), headers=headers())
    assert response.status_code == 429
    assert "queued" in response.json()["error"]["message"]


@pytest.mark.parametrize("value", ["many", "0", "-1", ""])
def test_numeric_settings_are_validated(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOZARD_API_KEYS", f"viewer:{VIEWER}")
    monkeypatch.setenv("MOZARD_ALLOWED_TARGETS", "127.0.0.1")
    monkeypatch.setenv("MOZARD_RATE_LIMIT_PER_MINUTE", value)
    with pytest.raises(ConfigurationError, match="positive integer"):
        ApiSettings.from_env()


def test_settings_require_keys_and_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MOZARD_API_KEYS", raising=False)
    monkeypatch.setenv("MOZARD_ALLOWED_TARGETS", "127.0.0.1")
    with pytest.raises(ConfigurationError, match="empty"):
        ApiSettings.from_env()
    with pytest.raises(ConfigurationError, match="at least"):
        parse_api_keys("auditor:short")
    with pytest.raises(ConfigurationError, match="look like"):
        parse_api_keys("root:0123456789abcdef0123456789")
