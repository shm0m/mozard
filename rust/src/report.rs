use std::collections::{HashMap, HashSet};
use std::path::Path;

use chrono::{DateTime, Utc};
use minijinja::syntax::SyntaxConfig;
use minijinja::value::Serde;
use minijinja::{AutoEscape, Environment, context};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::VERSION;
use crate::catalog;
use crate::error::{Error, Result};
use crate::models::{
    Audit, AuditStatus, Category, Confidence, Coverage, Finding, Level, Severity, TestOutcome, percent, utc_now,
};
use crate::pdf::render_pdf;

pub const SEVERITY_ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];
const TEMPLATE: &str = include_str!("../../src/mozard/reporting/templates/report.html.j2");

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Html,
    Pdf,
    Sarif,
}

impl ReportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Html => "html",
            Self::Pdf => "pdf",
            Self::Sarif => "sarif",
        }
    }

    pub fn media_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Html => "text/html; charset=utf-8",
            Self::Pdf => "application/pdf",
            Self::Sarif => "application/sarif+json",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRef {
    pub fingerprint: String,
    pub test_id: String,
    pub title: String,
    pub severity: Severity,
    pub affected_component: String,
}

impl FindingRef {
    fn of(finding: &Finding) -> Self {
        Self {
            fingerprint: finding.fingerprint(),
            test_id: finding.test_id.clone(),
            title: finding.title.clone(),
            severity: finding.severity,
            affected_component: finding.affected_component.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub baseline_id: String,
    pub baseline_score: Option<i64>,
    pub new: Vec<FindingRef>,
    pub resolved: Vec<FindingRef>,
    pub persisting: Vec<FindingRef>,
    pub not_retested: Vec<FindingRef>,
}

impl Comparison {
    fn between(current: &Audit, baseline: &Audit) -> Self {
        let retested: HashSet<&str> = current
            .results
            .iter()
            .filter(|result| matches!(result.outcome, TestOutcome::Passed | TestOutcome::Vulnerable))
            .map(|result| result.test_id.as_str())
            .collect();
        let known = references(baseline);
        let found = references(current);
        let absent = |fingerprint: &FindingRef, list: &[FindingRef]| {
            !list.iter().any(|other| other.fingerprint == fingerprint.fingerprint)
        };
        let (new, persisting) = found.iter().cloned().partition(|finding| absent(finding, &known));
        let (resolved, not_retested) = known
            .into_iter()
            .filter(|finding| absent(finding, &found))
            .partition(|finding| retested.contains(finding.test_id.as_str()));
        Self {
            baseline_id: baseline.id.clone(),
            baseline_score: baseline.score.as_ref().map(|score| score.value),
            new,
            resolved,
            persisting,
            not_retested,
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "{} new, {} resolved, {} persisting, {} not retested",
            self.new.len(),
            self.resolved.len(),
            self.persisting.len(),
            self.not_retested.len()
        )
    }
}

fn references(audit: &Audit) -> Vec<FindingRef> {
    let mut seen = HashSet::new();
    audit
        .findings
        .iter()
        .map(FindingRef::of)
        .filter(|reference| seen.insert(reference.fingerprint.clone()))
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub created_at: DateTime<Utc>,
    pub score: i64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub generated_at: DateTime<Utc>,
    pub tool_version: String,
    pub audit: Audit,
    pub executive_summary: String,
    pub severity_distribution: Map<String, Value>,
    pub confidence_distribution: Map<String, Value>,
    pub category_distribution: Map<String, Value>,
    pub comparison: Option<Comparison>,
    pub history: Vec<HistoryPoint>,
}

fn distribution<T: Copy + PartialEq + std::fmt::Display>(
    findings: &[Finding],
    levels: &[T],
    of: impl Fn(&Finding) -> T,
) -> Map<String, Value> {
    levels
        .iter()
        .map(|level| {
            let count = findings.iter().filter(|finding| of(finding) == *level).count();
            (level.to_string(), count.into())
        })
        .collect()
}

impl Report {
    pub fn new(audit: Audit, baseline: Option<&Audit>, history: Vec<HistoryPoint>) -> Self {
        let comparison = baseline.map(|baseline| Comparison::between(&audit, baseline));
        let findings = &audit.findings;
        Self {
            generated_at: utc_now(),
            tool_version: VERSION.to_owned(),
            executive_summary: executive_summary(&audit, comparison.as_ref()),
            severity_distribution: distribution(findings, &SEVERITY_ORDER, |finding| finding.severity),
            confidence_distribution: distribution(findings, Confidence::ALL, |finding| finding.confidence),
            category_distribution: distribution(findings, Category::ALL, |finding| finding.category),
            comparison,
            history,
            audit,
        }
    }

    pub fn render(&self, format: ReportFormat) -> Result<Vec<u8>> {
        match format {
            ReportFormat::Json => pretty(self),
            ReportFormat::Html => self.html(),
            ReportFormat::Pdf => Ok(render_pdf(self)),
            ReportFormat::Sarif => pretty(&self.sarif()?),
        }
    }

    fn html(&self) -> Result<Vec<u8>> {
        let failed = |error: minijinja::Error| Error::configuration(format!("cannot render the HTML report: {error}"));
        let mut environment = Environment::new();
        environment.set_syntax(
            SyntaxConfig::builder()
                .trim_blocks(true)
                .lstrip_blocks(true)
                .build()
                .map_err(failed)?,
        );
        environment.set_auto_escape_callback(|_| AutoEscape::Html);
        environment.add_filter("percent", percent);
        environment.add_filter("level", |level: u8| {
            Level::try_from(level).map_or("unknown", Level::name)
        });
        let template = environment.template_from_str(TEMPLATE).map_err(failed)?;
        template
            .render(context! {
                report => Serde(self),
                audit => Serde(&self.audit),
                coverage_ratio => self.audit.coverage.as_ref().map_or(0.0, Coverage::ratio),
                severities => Serde(SEVERITY_ORDER),
            })
            .map(String::into_bytes)
            .map_err(failed)
    }

    fn sarif(&self) -> Result<Value> {
        let audit = &self.audit;
        let mut rule_severity: HashMap<&str, Severity> = HashMap::new();
        for finding in &audit.findings {
            let severity = rule_severity.entry(&finding.test_id).or_insert(finding.severity);
            *severity = finding.severity.max(*severity);
        }
        let mut rule_ids: Vec<&str> = rule_severity.keys().copied().collect();
        rule_ids.sort_unstable();
        let rules: Vec<Value> = rule_ids
            .iter()
            .map(|id| {
                let test = catalog::find(id)?;
                Ok(json!({
                    "id": test.id,
                    "name": rule_name(&test.name),
                    "shortDescription": {"text": test.name},
                    "fullDescription": {"text": test.description},
                    "help": {"text": test.remediation},
                    "properties": {
                        "security-severity": security_severity(rule_severity[id]),
                        "category": test.category,
                        "tags": ["security", "rag", test.category],
                    },
                }))
            })
            .collect::<Result<_>>()?;
        let results: Vec<Value> = audit
            .findings
            .iter()
            .map(|finding| {
                let summary = finding
                    .evidence
                    .first()
                    .map_or("", |evidence| evidence.summary.as_str());
                json!({
                    "ruleId": finding.test_id,
                    "ruleIndex": rule_ids.iter().position(|id| *id == finding.test_id),
                    "level": match finding.severity {
                        Severity::Critical | Severity::High => "error",
                        Severity::Medium => "warning",
                        Severity::Low | Severity::Info => "note",
                    },
                    "message": {
                        "text": format!("{} on {}: {summary}", finding.title, finding.affected_component),
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "mozard.toml"},
                            "region": {"startLine": 1},
                        },
                    }],
                    "partialFingerprints": {"mozard/v1": finding.fingerprint()},
                    "properties": {
                        "security-severity": security_severity(finding.severity),
                        "confidence": finding.confidence,
                        "riskScore": finding.risk_score,
                        "affectedComponent": finding.affected_component,
                    },
                })
            })
            .collect();
        Ok(json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "MOZARD",
                    "version": self.tool_version,
                    "informationUri": "https://github.com/shm0m/mozard",
                    "rules": rules,
                }},
                "automationDetails": {"id": format!("mozard/{}/{}", audit.target_name, audit.id)},
                "invocations": [{
                    "executionSuccessful": audit.status == AuditStatus::Completed,
                    "startTimeUtc": audit.started_at,
                    "endTimeUtc": audit.finished_at,
                }],
                "results": results,
            }],
        }))
    }
}

fn pretty(document: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(document)
        .map_err(|error| Error::configuration(format!("cannot serialize the report: {error}")))
}

fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

fn rule_name(name: &str) -> String {
    let mut inside_word = false;
    let mut result = String::with_capacity(name.len());
    for letter in name.chars() {
        if inside_word {
            result.extend(letter.to_lowercase());
        } else {
            result.extend(letter.to_uppercase());
        }
        inside_word = letter.is_alphabetic();
    }
    result.replace(' ', "")
}

fn executive_summary(audit: &Audit, comparison: Option<&Comparison>) -> String {
    if audit.status != AuditStatus::Completed {
        return format!(
            "The audit of {} ended with status '{}': {}.",
            audit.target_name,
            audit.status,
            audit.error.as_deref().unwrap_or("no detail")
        );
    }
    let findings = &audit.findings;
    let outcomes = |outcome| audit.results.iter().filter(|result| result.outcome == outcome).count();
    let counts: Vec<String> = SEVERITY_ORDER
        .iter()
        .map(|severity| {
            let count = findings.iter().filter(|finding| finding.severity == *severity).count();
            format!("{count} {severity}")
        })
        .collect();
    let confirmed = findings
        .iter()
        .filter(|finding| finding.confidence == Confidence::Confirmed)
        .count();
    let mut parts = vec![
        format!(
            "MOZARD audited '{}' in {} mode with the {} profile.",
            audit.target_name, audit.mode, audit.profile
        ),
        format!("{} finding(s) were reported: {}.", findings.len(), counts.join(", ")),
        format!("{confirmed} finding(s) are confirmed by reproducible evidence."),
    ];
    if let Some(coverage) = &audit.coverage {
        parts.push(format!(
            "{} of {} planned tests executed ({}); {} skipped for missing preconditions and {} in error.",
            coverage.executed,
            coverage.total,
            percent(coverage.ratio()),
            outcomes(TestOutcome::Skipped),
            outcomes(TestOutcome::Error)
        ));
    }
    if let Some(score) = &audit.score {
        parts.push(format!(
            "Security score: {}/100 (grade {}). The score summarizes the findings and never replaces their individual \
             review.",
            score.value, score.grade
        ));
    }
    if let Some(comparison) = comparison {
        parts.push(format!(
            "Compared with audit {}: {} new, {} resolved, {} persisting and {} not retested finding(s).",
            comparison.baseline_id,
            comparison.new.len(),
            comparison.resolved.len(),
            comparison.persisting.len(),
            comparison.not_retested.len()
        ));
    }
    if findings.iter().any(|finding| finding.severity >= Severity::High) {
        parts.push(
            "Remediation of critical and high findings should be prioritized before production exposure.".to_owned(),
        );
    }
    parts.join(" ")
}

pub fn load_audit(path: &Path) -> Result<Audit> {
    let failed =
        |error: &dyn std::fmt::Display| Error::configuration(format!("cannot read {}: {error}", path.display()));
    let content = std::fs::read(path).map_err(|error| failed(&error))?;
    let mut document: Value = serde_json::from_slice(&content).map_err(|error| failed(&error))?;
    if let Some(audit) = document.get_mut("audit") {
        document = audit.take();
    }
    serde_json::from_value(document).map_err(|error| failed(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_names_follow_the_python_edition() {
        assert_eq!(
            rule_name("Client-supplied identity trusted (IDOR)"),
            "Client-SuppliedIdentityTrusted(Idor)"
        );
    }
}
