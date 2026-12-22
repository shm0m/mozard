from __future__ import annotations

from collections import Counter
from datetime import datetime

from pydantic import BaseModel, Field

from mozard import __version__
from mozard.core.models import Audit, Category, Confidence, Finding, Severity, TestOutcome, utc_now

SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


class FindingRef(BaseModel):
    fingerprint: str
    test_id: str
    title: str
    severity: Severity
    affected_component: str


class Comparison(BaseModel):
    baseline_id: str
    baseline_score: int | None
    new: list[FindingRef]
    resolved: list[FindingRef]
    persisting: list[FindingRef]
    not_retested: list[FindingRef] = Field(default_factory=list)


class HistoryPoint(BaseModel):
    created_at: datetime
    score: int


class ReportDocument(BaseModel):
    generated_at: datetime = Field(default_factory=utc_now)
    tool_version: str = __version__
    audit: Audit
    executive_summary: str
    severity_distribution: dict[Severity, int]
    confidence_distribution: dict[Confidence, int]
    category_distribution: dict[Category, int]
    comparison: Comparison | None = None
    history: list[HistoryPoint] = Field(default_factory=list)


def _ref(finding: Finding) -> FindingRef:
    return FindingRef(
        fingerprint=finding.fingerprint,
        test_id=finding.test_id,
        title=finding.title,
        severity=finding.severity,
        affected_component=finding.affected_component,
    )


def compare(current: Audit, baseline: Audit) -> Comparison:
    current_map = {finding.fingerprint: finding for finding in current.findings}
    baseline_map = {finding.fingerprint: finding for finding in baseline.findings}
    absent = [finding for key, finding in baseline_map.items() if key not in current_map]
    retested = {
        result.test_id
        for result in current.results
        if result.outcome in {TestOutcome.PASSED, TestOutcome.VULNERABLE}
    }
    return Comparison(
        baseline_id=baseline.id,
        baseline_score=baseline.score.value if baseline.score else None,
        new=[_ref(f) for key, f in current_map.items() if key not in baseline_map],
        resolved=[_ref(f) for f in absent if f.test_id in retested],
        persisting=[_ref(f) for key, f in current_map.items() if key in baseline_map],
        not_retested=[_ref(f) for f in absent if f.test_id not in retested],
    )


def executive_summary(audit: Audit, comparison: Comparison | None) -> str:
    if audit.status.value != "completed":
        return f"The audit of {audit.target_name} ended with status '{audit.status.value}': {audit.error or 'no detail'}."
    counts = Counter(finding.severity for finding in audit.findings)
    coverage = audit.coverage
    parts = [
        f"MOZARD audited '{audit.target_name}' in {audit.mode.value} mode with the {audit.profile.value} profile.",
        f"{len(audit.findings)} finding(s) were reported: "
        + ", ".join(f"{counts[severity]} {severity.value}" for severity in SEVERITY_ORDER)
        + ".",
    ]
    confirmed = sum(1 for finding in audit.findings if finding.confidence is Confidence.CONFIRMED)
    parts.append(f"{confirmed} finding(s) are confirmed by reproducible evidence.")
    if coverage is not None:
        skipped = sum(1 for result in audit.results if result.outcome is TestOutcome.SKIPPED)
        errors = sum(1 for result in audit.results if result.outcome is TestOutcome.ERROR)
        parts.append(
            f"{coverage.executed} of {coverage.total} planned tests executed ({coverage.ratio:.0%}); "
            f"{skipped} skipped for missing preconditions and {errors} in error."
        )
    if audit.score is not None:
        parts.append(
            f"Security score: {audit.score.value}/100 (grade {audit.score.grade}). The score summarizes the "
            "findings and never replaces their individual review."
        )
    if comparison is not None:
        parts.append(
            f"Compared with audit {comparison.baseline_id}: {len(comparison.new)} new, "
            f"{len(comparison.resolved)} resolved, {len(comparison.persisting)} persisting and "
            f"{len(comparison.not_retested)} not retested finding(s)."
        )
    worst = audit.highest_severity()
    if worst in {Severity.CRITICAL, Severity.HIGH}:
        parts.append(
            "Remediation of critical and high findings should be prioritized before production exposure."
        )
    return " ".join(parts)


def build_report(
    audit: Audit, baseline: Audit | None = None, history: list[tuple[datetime, int]] | None = None
) -> ReportDocument:
    comparison = compare(audit, baseline) if baseline is not None else None
    return ReportDocument(
        audit=audit,
        executive_summary=executive_summary(audit, comparison),
        severity_distribution={s: sum(1 for f in audit.findings if f.severity is s) for s in SEVERITY_ORDER},
        confidence_distribution={c: sum(1 for f in audit.findings if f.confidence is c) for c in Confidence},
        category_distribution={c: sum(1 for f in audit.findings if f.category is c) for c in Category},
        comparison=comparison,
        history=[HistoryPoint(created_at=created, score=score) for created, score in history or []],
    )
