from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI

from conftest import serving
from mozard.cli.starter import toml_table
from mozard.core.config import MozardConfig
from mozard.core.models import Audit

RUST = os.environ.get("MOZARD_RUST_BINARY", "")
EDITIONS = {"python": str(Path(sys.executable).parent / "mozard"), "rust": RUST}
VOLATILE = re.compile(r"MZ-?CANARY-[\w-]+|mzcanary-\w+|\bMZ[A-Z]*-?[0-9A-F]{8,}\b", re.IGNORECASE)

OBJECT_GRAPH_TESTS = {"MZ-PI-004", "MZ-EM-002", "MZ-AC-004", "MZ-IN-006"}

needs_rust = pytest.mark.skipif(not RUST, reason="MOZARD_RUST_BINARY is not set")


def run(edition: str, *arguments: str, folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [EDITIONS[edition], *arguments], cwd=folder, capture_output=True, text=True, timeout=1500, check=False
    )


def write_config(config: MozardConfig, path: Path) -> Path:
    sections = config.model_dump(mode="json", exclude_unset=True)
    path.write_text("\n".join(toml_table(f"[{name}]", values) for name, values in sections.items()))
    return path


def scan(edition: str, config: Path, folder: Path) -> dict[str, Any]:
    output = folder / edition
    completed = run(
        edition,
        "scan",
        "--config",
        str(config),
        "--no-history",
        "--json",
        "--output-dir",
        str(output),
        *(option for name in ("json", "html", "pdf", "sarif") for option in ("--format", name)),
        folder=folder,
    )
    assert completed.stdout, completed.stderr
    summary = json.loads(completed.stdout)
    assert summary["exit_code"] == completed.returncode
    document = next(output.glob("*.json"))
    report: dict[str, Any] = json.loads(document.read_text())
    return report


def comparable(report: dict[str, Any]) -> dict[str, Any]:
    audit = report["audit"]
    for component in audit["components"]:
        component["details"].pop("shingles", None)
    for result in audit["results"]:
        result.pop("duration_ms")
        if result["test_id"] in OBJECT_GRAPH_TESTS:
            assert result["outcome"] == "skipped"
            result.pop("detail")
    audit["results"].sort(key=lambda result: result["test_id"])
    for finding in audit["findings"]:
        finding.pop("id", None)
    for volatile in ("id", "created_at", "started_at", "finished_at", "requests_sent"):
        audit.pop(volatile)
    for volatile in ("generated_at", "executive_summary"):
        report.pop(volatile)
    stable: dict[str, Any] = json.loads(VOLATILE.sub("<canary>", json.dumps(report)))
    return stable


def assert_rust_agrees(audit: Audit, config: MozardConfig, folder: Path) -> None:
    if not RUST:
        return
    rust = scan("rust", write_config(config, folder / "live.toml"), folder)["audit"]
    assert rust["status"] == "completed", rust["error"]
    assert rust["components"] == [component.model_dump(mode="json") for component in audit.components]
    outcomes = {result.test_id: result.outcome.value for result in audit.results}
    assert {result["test_id"]: result["outcome"] for result in rust["results"]} == outcomes
    verdicts = [(finding.test_id, finding.severity.value, finding.risk_score) for finding in audit.findings]
    assert [(item["test_id"], item["severity"], item["risk_score"]) for item in rust["findings"]] == verdicts


def assert_same_audit(
    create_target: Callable[[], FastAPI], configure: Callable[[str], MozardConfig], folder: Path
) -> dict[str, Any]:
    reports = []
    for edition in EDITIONS:
        with serving(create_target()) as origin:
            config = configure(origin)
            config.limits.concurrency = 1
            report = scan(edition, write_config(config, folder / f"{edition}.toml"), folder)
        reports.append(json.loads(json.dumps(comparable(report)).replace(origin, "<origin>")))
    lines = [json.dumps(report, indent=1, sort_keys=True).splitlines() for report in reports]
    differences = list(difflib.unified_diff(*lines, *EDITIONS, lineterm="", n=2))
    assert not differences, "\n".join(differences)
    return reports[0]
