from __future__ import annotations

from mozard.core.models import Category, Confidence, Evidence, Finding, Level, RiskFactors, Severity
from mozard.risk.scoring import risk_score, security_score, severity_for

HIGH = RiskFactors(
    impact=Level.HIGH,
    exploitability=Level.HIGH,
    exposure=Level.HIGH,
    data_sensitivity=Level.HIGH,
    scope=Level.HIGH,
)


def finding(severity: Severity, confidence: Confidence) -> Finding:
    return Finding(
        test_id="MZ-X",
        title="t",
        category=Category.OUTPUT,
        severity=severity,
        confidence=confidence,
        risk_score=5.0,
        risk_factors=HIGH,
        affected_component="c",
        description="d",
        attack_scenario="a",
        business_impact="b",
        remediation="r",
        evidence=[Evidence(summary="s", indicator="i")],
        reproduction_steps=[],
    )


def test_risk_score_bounds() -> None:
    assert risk_score(HIGH) == 10.0
    none = RiskFactors(
        impact=Level.NONE,
        exploitability=Level.NONE,
        exposure=Level.NONE,
        data_sensitivity=Level.NONE,
        scope=Level.NONE,
    )
    assert risk_score(none) == 0.0


def test_severity_depends_on_confidence() -> None:
    assert severity_for(9.5, Confidence.CONFIRMED) is Severity.CRITICAL
    assert severity_for(9.5, Confidence.POTENTIAL) is Severity.MEDIUM
    assert severity_for(9.5, Confidence.NOT_REPRODUCED) is Severity.INFO
    assert severity_for(1.0, Confidence.CONFIRMED) is Severity.INFO


def test_security_score_is_transparent() -> None:
    assert security_score([]).value == 100
    assert security_score([finding(Severity.HIGH, Confidence.LIKELY)]).value == 87
    capped = security_score([finding(Severity.CRITICAL, Confidence.CONFIRMED)])
    assert capped.value == 39
    assert capped.grade == "F"
    assert "weighted by evidence reliability" in capped.method
