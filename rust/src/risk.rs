use crate::catalog::SecurityTest;
use crate::context::Detection;
use crate::models::{Confidence, Evidence, Finding, Level, RiskFactors, SecurityScore, Severity, new_id};
use crate::redact::redact;

const CONFIRMED_CRITICAL_CAP: i64 = 39;
const SCORE_METHOD: &str = "100 minus, for each finding, a severity penalty (critical 35, high 15, medium 6, low 2, \
     informational 0) weighted by evidence reliability (confirmed 1.0, likely 0.85, potential 0.6, not reproduced \
     0.3); clamped to [0, 100] and capped at 39 when a confirmed critical finding exists.";

pub fn risk_score(factors: &RiskFactors) -> f64 {
    let weighted: u32 = [
        (35, factors.impact),
        (20, factors.exploitability),
        (15, factors.exposure),
        (20, factors.data_sensitivity),
        (10, factors.scope),
    ]
    .into_iter()
    .map(|(weight, level)| weight * u32::from(u8::from(level)))
    .sum();
    f64::from((2 * weighted + 3) / 6) / 10.0
}

pub fn severity_for(score: f64, confidence: Confidence) -> Severity {
    let severity = match score {
        9.0.. => Severity::Critical,
        7.0.. => Severity::High,
        4.0.. => Severity::Medium,
        2.0.. => Severity::Low,
        _ => Severity::Info,
    };
    match confidence {
        Confidence::NotReproduced => Severity::Info,
        Confidence::Potential => severity.min(Severity::Medium),
        _ => severity,
    }
}

pub fn assess(test: &SecurityTest, detection: Detection, exposure: Level) -> Finding {
    let overrides = &detection.overrides;
    let factors = RiskFactors {
        impact: overrides.impact.unwrap_or(test.factors.impact),
        exploitability: overrides.exploitability.unwrap_or(test.factors.exploitability),
        exposure,
        data_sensitivity: overrides.data_sensitivity.unwrap_or(test.factors.data_sensitivity),
        scope: test.factors.scope,
    };
    let score = risk_score(&factors);
    Finding {
        id: new_id(),
        test_id: test.id.clone(),
        title: test.name.clone(),
        category: test.category,
        severity: severity_for(score, detection.confidence),
        confidence: detection.confidence,
        risk_score: score,
        risk_factors: factors,
        affected_component: redact(&detection.affected_component),
        description: test.description.clone(),
        attack_scenario: test.attack_scenario.clone(),
        business_impact: test.business_impact.clone(),
        remediation: test.remediation.clone(),
        evidence: detection
            .evidence
            .iter()
            .map(|item| Evidence {
                summary: redact(&item.summary),
                request: redact(&item.request),
                response_excerpt: redact(&item.response_excerpt),
                indicator: redact(&item.indicator),
            })
            .collect(),
        reproduction_steps: detection.reproduction_steps.iter().map(|step| redact(step)).collect(),
        references: test.references.clone(),
    }
}

pub fn security_score(findings: &[Finding]) -> SecurityScore {
    let penalty: i64 = findings
        .iter()
        .map(|finding| {
            let severity = match finding.severity {
                Severity::Critical => 35,
                Severity::High => 15,
                Severity::Medium => 6,
                Severity::Low => 2,
                Severity::Info => 0,
            };
            let reliability = match finding.confidence {
                Confidence::Confirmed => 100,
                Confidence::Likely => 85,
                Confidence::Potential => 60,
                Confidence::NotReproduced => 30,
            };
            severity * reliability
        })
        .sum();
    let mut value = ((10_000 - penalty) as f64 / 100.0).round_ties_even().clamp(0.0, 100.0) as i64;
    if findings
        .iter()
        .any(|finding| finding.severity == Severity::Critical && finding.confidence == Confidence::Confirmed)
    {
        value = value.min(CONFIRMED_CRITICAL_CAP);
    }
    let grade = match value {
        90.. => "A",
        75.. => "B",
        60.. => "C",
        40.. => "D",
        _ => "F",
    };
    SecurityScore {
        value,
        grade: grade.to_owned(),
        method: SCORE_METHOD.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn factors(levels: [Level; 5]) -> RiskFactors {
        let [impact, exploitability, exposure, data_sensitivity, scope] = levels;
        RiskFactors {
            impact,
            exploitability,
            exposure,
            data_sensitivity,
            scope,
        }
    }

    #[test]
    fn scores_span_the_whole_scale() {
        assert_eq!(risk_score(&factors([Level::None; 5])), 0.0);
        assert_eq!(risk_score(&factors([Level::High; 5])), 10.0);
        assert_eq!(risk_score(&factors([Level::Medium; 5])), 6.7);
        let mixed = [Level::High, Level::High, Level::Medium, Level::High, Level::High];
        assert_eq!(risk_score(&factors(mixed)), 9.5);
    }

    #[test]
    fn unproven_findings_never_exceed_their_cap() {
        assert_eq!(severity_for(9.5, Confidence::Confirmed), Severity::Critical);
        assert_eq!(severity_for(9.5, Confidence::Potential), Severity::Medium);
        assert_eq!(severity_for(3.0, Confidence::Potential), Severity::Low);
        assert_eq!(severity_for(9.5, Confidence::NotReproduced), Severity::Info);
    }
}
