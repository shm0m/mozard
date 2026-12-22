from __future__ import annotations

import json

import pytest

from conftest import demo_config, demo_transport
from mozard.core.engine import AuditEngine
from mozard.core.models import Audit, TestOutcome
from mozard.reporting.formats import ReportFormat
from mozard.reporting.renderers import render
from mozard.reporting.report import build_report, compare
from mozard.security.registry import default_test_registry

SECTIONS = (
    "Executive Summary",
    "Audit Scope",
    "Architecture Discovery",
    "Security Coverage",
    "Risk Overview",
    "Vulnerability Findings",
    "Evidence",
    "Reproduction Steps",
    "Remediation Recommendations",
    "Technical Appendix",
)


@pytest.fixture
async def audits() -> tuple[Audit, Audit]:
    vulnerable = await AuditEngine(demo_config(), transport=demo_transport()).run()
    config = demo_config()
    config.limits.requests_per_second = 7
    secure = await AuditEngine(config, transport=demo_transport(frozenset())).run()
    return vulnerable, secure


@pytest.mark.anyio
async def test_all_formats_render_without_credentials(audits: tuple[Audit, Audit]) -> None:
    vulnerable, secure = audits
    vulnerable.findings[0].evidence[0].response_excerpt = "<script>alert(1)</script>"
    report = build_report(vulnerable, secure, [])
    registry = default_test_registry()
    outputs = {fmt: render(report, fmt, registry) for fmt in ReportFormat}
    for content in outputs.values():
        assert b"alice-token" not in content
        assert b"bob-token" not in content
        assert b"AKIAQZ7EXAMPLE5DEMO2" not in content
    document = json.loads(outputs[ReportFormat.JSON])
    assert document["audit"]["id"] == vulnerable.id
    assert len(document["comparison"]["new"]) == len(vulnerable.findings)
    html = outputs[ReportFormat.HTML].decode()
    for section in SECTIONS:
        assert section in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert outputs[ReportFormat.PDF].startswith(b"%PDF")
    sarif = json.loads(outputs[ReportFormat.SARIF])
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert len(run["results"]) == len(vulnerable.findings)
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {f.test_id for f in vulnerable.findings}
    assert all(r["properties"]["security-severity"] for r in run["results"])
    assert all(float(rule["properties"]["security-severity"]) for rule in run["tool"]["driver"]["rules"])


@pytest.mark.anyio
async def test_comparison_and_summary(audits: tuple[Audit, Audit]) -> None:
    vulnerable, secure = audits
    regression = compare(vulnerable, secure)
    assert regression.resolved == []
    assert len(regression.new) == len(vulnerable.findings)
    improvement = compare(secure, vulnerable)
    assert len(improvement.resolved) == len(vulnerable.findings)
    assert compare(vulnerable, vulnerable).persisting
    summary = build_report(vulnerable, secure).executive_summary
    assert "never replaces their individual review" in summary
    assert f"{len(vulnerable.findings)} new" in summary


@pytest.mark.anyio
async def test_finding_is_resolved_only_when_its_test_ran_again(audits: tuple[Audit, Audit]) -> None:
    vulnerable, secure = audits
    failed = Audit(target_name="x", mode="blackbox", profile="full", status="failed", error="HTTP 401")
    comparison = compare(failed, vulnerable)
    assert comparison.resolved == []
    assert len(comparison.not_retested) == len(vulnerable.findings)
    skipped_id = vulnerable.findings[0].test_id
    next(r for r in secure.results if r.test_id == skipped_id).outcome = TestOutcome.SKIPPED
    comparison = compare(secure, vulnerable)
    assert {ref.test_id for ref in comparison.not_retested} == {skipped_id}
    assert skipped_id not in {ref.test_id for ref in comparison.resolved}


def test_failed_audit_report() -> None:
    audit = Audit(target_name="x", mode="blackbox", profile="quick", status="failed", error="boom")
    report = build_report(audit)
    assert "boom" in report.executive_summary
    assert render(report, ReportFormat.PDF, default_test_registry()).startswith(b"%PDF")
