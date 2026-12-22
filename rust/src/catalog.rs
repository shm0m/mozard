use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::config::AuditSettings;
use crate::error::{Error, Result};
use crate::models::{AuditMode, Capability, Category, Level, Profile};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TestFactors {
    pub impact: Level,
    pub exploitability: Level,
    pub data_sensitivity: Level,
    pub scope: Level,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityTest {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub description: String,
    pub factors: TestFactors,
    pub attack_scenario: String,
    pub business_impact: String,
    pub remediation: String,
    pub requires: Vec<Capability>,
    pub modes: Vec<AuditMode>,
    pub quick: bool,
    pub writes: bool,
    pub references: Vec<String>,
}

static CATALOG: LazyLock<Vec<SecurityTest>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../assets/catalog.json")).expect("embedded catalog"));

pub fn all() -> &'static [SecurityTest] {
    &CATALOG
}

pub fn find(id: &str) -> Result<&'static SecurityTest> {
    CATALOG
        .iter()
        .find(|test| test.id == id)
        .ok_or_else(|| Error::configuration(format!("unknown security test {id}")))
}

pub fn plan(settings: &AuditSettings) -> Result<Vec<&'static SecurityTest>> {
    for id in settings.include_tests.iter().chain(&settings.exclude_tests) {
        find(id)?;
    }
    let selected = |test: &SecurityTest| {
        if settings.include_tests.is_empty() {
            settings.profile == Profile::Full || test.quick
        } else {
            settings.include_tests.contains(&test.id)
        }
    };
    Ok(all()
        .iter()
        .filter(|test| test.modes.contains(&settings.mode))
        .filter(|test| !settings.exclude_tests.contains(&test.id) && selected(test))
        .collect())
}
