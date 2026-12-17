from __future__ import annotations

from mozard.core.logging import redactor
from mozard.core.models import (
    Confidence,
    Evidence,
    Finding,
    Level,
    RiskFactors,
    SecurityScore,
    Severity,
)
from mozard.security.base import Detection, SecurityTest

FACTOR_WEIGHTS = {
    "impact": 0.35,
    "exploitability": 0.20,
    "exposure": 0.15,
    "data_sensitivity": 0.20,
    "scope": 0.10,
}
SEVERITY_THRESHOLDS = (
    (9.0, Severity.CRITICAL),
    (7.0, Severity.HIGH),
    (4.0, Severity.MEDIUM),
    (2.0, Severity.LOW),
)
RELIABILITY = {
    Confidence.CONFIRMED: 1.0,
    Confidence.LIKELY: 0.85,
    Confidence.POTENTIAL: 0.6,
    Confidence.NOT_REPRODUCED: 0.3,
}
SEVERITY_PENALTY = {
    Severity.CRITICAL: 35.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 6.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}
CONFIRMED_CRITICAL_CAP = 39
GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"))
SCORE_METHOD = (
    "100 minus, for each finding, a severity penalty (critical 35, high 15, medium 6, low 2, informational 0) "
    "weighted by evidence reliability (confirmed 1.0, likely 0.85, potential 0.6, not reproduced 0.3); "
    "clamped to [0, 100] and capped at 39 when a confirmed critical finding exists."
)


def risk_score(factors: RiskFactors) -> float:
    total = sum(weight * int(getattr(factors, name)) for name, weight in FACTOR_WEIGHTS.items())
    return round(total / int(Level.HIGH) * 10, 1)


def severity_for(score: float, confidence: Confidence) -> Severity:
    severity = next((level for threshold, level in SEVERITY_THRESHOLDS if score >= threshold), Severity.INFO)
    if confidence is Confidence.NOT_REPRODUCED:
        return Severity.INFO
    if confidence is Confidence.POTENTIAL and severity.rank > Severity.MEDIUM.rank:
        return Severity.MEDIUM
    return severity


def _clean(evidence: Evidence) -> Evidence:
    return Evidence(
        summary=redactor.redact(evidence.summary),
        request=redactor.redact(evidence.request),
        response_excerpt=redactor.redact(evidence.response_excerpt),
        indicator=redactor.redact(evidence.indicator),
    )


def assess(test: SecurityTest, detection: Detection, exposure: Level) -> Finding:
    values = {"exposure": exposure, **test.factors, **detection.factor_overrides}
    factors = RiskFactors(**values)
    score = risk_score(factors)
    return Finding(
        test_id=test.id,
        title=test.name,
        category=test.category,
        severity=severity_for(score, detection.confidence),
        confidence=detection.confidence,
        risk_score=score,
        risk_factors=factors,
        affected_component=redactor.redact(detection.affected_component),
        description=test.description,
        attack_scenario=test.attack_scenario,
        business_impact=test.business_impact,
        remediation=test.remediation,
        evidence=[_clean(item) for item in detection.evidence],
        reproduction_steps=[redactor.redact(step) for step in detection.reproduction_steps],
        references=list(test.references),
    )


def security_score(findings: list[Finding]) -> SecurityScore:
    penalty = sum(SEVERITY_PENALTY[f.severity] * RELIABILITY[f.confidence] for f in findings)
    value = max(0, min(100, round(100 - penalty)))
    if any(f.severity is Severity.CRITICAL and f.confidence is Confidence.CONFIRMED for f in findings):
        value = min(value, CONFIRMED_CRITICAL_CAP)
    grade = next((letter for threshold, letter in GRADES if value >= threshold), "F")
    return SecurityScore(value=value, grade=grade, method=SCORE_METHOD)
