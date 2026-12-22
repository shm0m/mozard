from __future__ import annotations

import json
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from mozard.core.models import Level, Severity
from mozard.reporting.formats import ReportFormat
from mozard.reporting.report import SEVERITY_ORDER, ReportDocument
from mozard.security.registry import TestRegistry

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


_templates = Environment(
    loader=PackageLoader("mozard.reporting", "templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)
_templates.filters["percent"] = "{:.0%}".format
_templates.filters["level"] = lambda level: Level(level).name.lower()


def render_json(report: ReportDocument) -> bytes:
    return report.model_dump_json(indent=2).encode()


def render_html(report: ReportDocument) -> bytes:
    template = _templates.get_template("report.html.j2")
    document = report.model_dump(mode="json")
    coverage = report.audit.coverage
    return template.render(
        report=document,
        audit=document["audit"],
        coverage_ratio=coverage.ratio if coverage else 0,
        severities=[severity.value for severity in SEVERITY_ORDER],
    ).encode()


def render_sarif(report: ReportDocument, registry: TestRegistry, artifact_uri: str = "mozard.toml") -> bytes:
    audit = report.audit
    rule_ids = sorted({finding.test_id for finding in audit.findings})
    rules = []
    for rule_id in rule_ids:
        test = registry.get(rule_id)
        rules.append(
            {
                "id": test.id,
                "name": test.name.title().replace(" ", ""),
                "shortDescription": {"text": test.name},
                "fullDescription": {"text": test.description},
                "help": {"text": test.remediation},
                "properties": {
                    "security-severity": max(
                        (SECURITY_SEVERITY[f.severity] for f in audit.findings if f.test_id == rule_id),
                        key=float,
                    ),
                    "category": test.category.value,
                    "tags": ["security", "rag", test.category.value],
                },
            }
        )
    results: list[dict[str, Any]] = [
        {
            "ruleId": finding.test_id,
            "ruleIndex": rule_ids.index(finding.test_id),
            "level": SARIF_LEVELS[finding.severity],
            "message": {
                "text": f"{finding.title} on {finding.affected_component}: {finding.evidence[0].summary}"
            },
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": 1}}}
            ],
            "partialFingerprints": {"mozard/v1": finding.fingerprint},
            "properties": {
                "security-severity": SECURITY_SEVERITY[finding.severity],
                "confidence": finding.confidence.value,
                "riskScore": finding.risk_score,
                "affectedComponent": finding.affected_component,
            },
        }
        for finding in audit.findings
    ]
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MOZARD",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/shm0m/mozard",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"mozard/{audit.target_name}/{audit.id}"},
                "invocations": [
                    {
                        "executionSuccessful": audit.status.value == "completed",
                        "startTimeUtc": audit.started_at.isoformat() if audit.started_at else None,
                        "endTimeUtc": audit.finished_at.isoformat() if audit.finished_at else None,
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2).encode()


def render(report: ReportDocument, report_format: ReportFormat, registry: TestRegistry) -> bytes:
    if report_format is ReportFormat.JSON:
        return render_json(report)
    if report_format is ReportFormat.HTML:
        return render_html(report)
    if report_format is ReportFormat.SARIF:
        return render_sarif(report, registry)
    from mozard.reporting.pdf import render_pdf

    return render_pdf(report)
