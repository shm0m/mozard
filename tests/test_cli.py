from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import uvicorn
from app import create_app
from typer.testing import CliRunner

from mozard import __version__
from mozard.cli.main import app
from mozard.core.config import load_config
from mozard.core.models import Audit

runner = CliRunner()


@pytest.fixture(scope="module")
def live_target() -> Iterator[str]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/query"
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MOZARD_DATABASE_URL", raising=False)


def test_version_tests_and_connectors() -> None:
    assert runner.invoke(app, ["version"]).output.strip() == f"mozard {__version__}"
    listed = json.loads(runner.invoke(app, ["tests", "--json"]).output)
    assert len(listed) == 27
    assert "MZ-AC-001" in runner.invoke(app, ["tests"]).output
    names = {item["name"] for item in json.loads(runner.invoke(app, ["connectors", "--json"]).output)}
    assert {"http", "openai", "qdrant", "python-sdk"} <= names


def test_init_creates_valid_configuration(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", "--target", "https://rag.example.com/v1/query"])
    assert result.exit_code == 0
    content = (tmp_path / "mozard.toml").read_text()
    assert 'allowed_hosts = ["rag.example.com"]' in content
    assert runner.invoke(app, ["init"]).exit_code == 2


def test_init_from_openapi_document(live_target: str, tmp_path: Path) -> None:
    schema = {
        "openapi": "3.1.0",
        "paths": {
            "/ask": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}
        },
    }
    (tmp_path / "schema.json").write_text(json.dumps(schema))
    without_target = runner.invoke(app, ["init", "--openapi", "schema.json"])
    assert without_target.exit_code == 2
    assert "--target is required" in without_target.output
    result = runner.invoke(
        app, ["init", "--openapi", "schema.json", "--target", "https://rag.example.com", "--identity", "bob"]
    )
    assert result.exit_code == 0
    assert "set response_path" in result.output
    config = load_config(tmp_path / "mozard.toml")
    assert config.target.api is not None
    assert config.target.api.url == "https://rag.example.com/ask"
    assert [identity.name for identity in config.target.api.identities] == ["bob"]
    document_url = live_target.replace("/query", "/openapi.json")
    unusable = runner.invoke(app, ["init", "--openapi", document_url, "--force"])
    assert unusable.exit_code == 2
    assert "no operation of this schema looks like a RAG query" in unusable.output


def test_unusable_baseline_and_database_are_refused_before_scanning(tmp_path: Path) -> None:
    failed = Audit(target_name="x", mode="blackbox", profile="quick", status="failed", error="HTTP 401")
    (tmp_path / "failed.json").write_text(failed.model_dump_json())
    target = ["scan", "--target", "http://127.0.0.1:1/query"]
    result = runner.invoke(app, [*target, "--baseline", "failed.json"])
    assert result.exit_code == 2
    assert "did not complete" in result.output
    result = runner.invoke(app, [*target, "--db", "sqlite:////nonexistent/history.db"])
    assert result.exit_code == 2
    assert "cannot open the audit database" in result.output


def test_insufficient_coverage_fails_the_scan(
    live_target: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "strict.toml").write_text(
        f'[target.api]\nurl = "{live_target}"\n[scope]\nallowed_hosts = ["127.0.0.1"]\n[audit]\nmin_coverage = 1.0\n'
    )
    assert runner.invoke(app, ["scan", "-c", "strict.toml"]).exit_code == 3
    (tmp_path / "small.toml").write_text(
        f'[target.api]\nurl = "{live_target}"\n[scope]\nallowed_hosts = ["127.0.0.1"]\n'
        '[limits]\nmax_requests = 4\n[audit]\ninclude_tests = ["MZ-SD-001"]\n'
    )
    starved = runner.invoke(app, ["scan", "-c", "small.toml"])
    assert starved.exit_code == 3
    assert "not tested: MZ-SD-001 request budget of 4 exhausted" in starved.output


def test_fail_on_new_compares_with_stored_history(live_target: str) -> None:
    command = ["scan", "--target", live_target, "--fail-on-new", "--json"]
    first = runner.invoke(app, command)
    assert "no previous audit to compare with" in first.stderr
    second = json.loads(runner.invoke(app, command).stdout)
    assert second["new_findings"] == []


def test_scan_blackbox_with_reports_and_history(live_target: str, tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "scan",
            "--target",
            live_target,
            "--mode",
            "blackbox",
            "--profile",
            "quick",
            "--format",
            "json",
            "--format",
            "sarif",
            "--format",
            "html",
            "--json",
        ],
    )
    assert result.exit_code == 1, result.output
    summary = json.loads(result.output)
    assert summary["status"] == "completed"
    assert any(f["test_id"] == "MZ-PI-001" for f in summary["findings"])
    assert summary["new_findings"] is None
    assert all(Path(path).exists() for path in summary["reports"])
    sarif = json.loads(Path(next(p for p in summary["reports"] if p.endswith(".sarif"))).read_text())
    assert sarif["runs"][0]["results"]
    second = json.loads(
        runner.invoke(app, ["scan", "--target", live_target, "--json", "--fail-on", "critical"]).output
    )
    assert second["new_findings"] == []
    report_json = next(p for p in summary["reports"] if p.endswith(".json") and "sarif" not in p)
    rendered = runner.invoke(app, ["report", "--input", report_json, "--format", "pdf"])
    assert rendered.exit_code == 0 and rendered.output.strip().endswith(".pdf")
    history = runner.invoke(app, ["report", summary["audit_id"], "--baseline", second["audit_id"]])
    assert history.exit_code == 0
    assert (tmp_path / ".mozard" / "history.db").exists()


def test_scan_exit_codes(live_target: str) -> None:
    clean = runner.invoke(
        app,
        [
            "scan",
            "--target",
            live_target,
            "--no-history",
            "--fail-on",
            "critical",
            "--profile",
            "quick",
            "--json",
        ],
    )
    payload = json.loads(clean.output)
    assert clean.exit_code == (1 if any(f["severity"] == "critical" for f in payload["findings"]) else 0)
    invalid = runner.invoke(app, ["scan", "--target", "ftp://127.0.0.1/x", "--no-history"])
    assert invalid.exit_code == 3
    missing = runner.invoke(app, ["scan", "--config", "absent.toml"])
    assert missing.exit_code == 2
    assert "configuration file not found" in missing.output


def test_discover(live_target: str) -> None:
    result = runner.invoke(app, ["discover", "--target", live_target, "--json"])
    assert result.exit_code == 0
    components = json.loads(result.output)
    endpoint = next(c for c in components if c["source"] == "discovery")
    assert endpoint["details"]["public_schema"] == "/openapi.json"
    assert "/documents" in endpoint["details"]["sensitive_paths"]


def test_config_file_and_environment(
    live_target: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "mozard.toml").write_text(
        f'[target]\nname = "file"\n[target.api]\nurl = "{live_target}"\n'
        '[scope]\nallowed_hosts = ["127.0.0.1"]\n[audit]\ninclude_tests = ["MZ-IN-003"]\n'
    )
    monkeypatch.setenv("MOZARD_FAIL_ON", "medium")
    result = runner.invoke(app, ["scan", "--no-history", "--json"])
    payload = json.loads(result.output)
    assert [f["test_id"] for f in payload["findings"]] == ["MZ-IN-003"]
    assert result.exit_code == 1


def test_simple_commands_do_not_load_heavy_dependencies() -> None:
    script = (
        "import sys, mozard.cli.main; "
        "print([name for name in ('uvicorn', 'sqlalchemy', 'reportlab', 'httpx') if name in sys.modules])"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "[]"
