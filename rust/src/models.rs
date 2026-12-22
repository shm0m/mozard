use std::collections::BTreeSet;

use chrono::{DateTime, SubsecRound, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub type Details = Map<String, Value>;

pub fn utc_now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

pub fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

macro_rules! text_enum {
    ($name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
        pub enum $name {
            $(#[serde(rename = $text)] #[value(name = $text)] $variant,)+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.pad(self.as_str())
            }
        }
    };
}

text_enum!(AuditMode { Blackbox = "blackbox", Whitebox = "whitebox", Hybrid = "hybrid" });
text_enum!(Profile { Quick = "quick", Full = "full" });
text_enum!(AuditStatus {
    Pending = "pending",
    Running = "running",
    Completed = "completed",
    Failed = "failed",
    Cancelled = "cancelled",
});
text_enum!(Severity {
    Info = "informational",
    Low = "low",
    Medium = "medium",
    High = "high",
    Critical = "critical",
});
text_enum!(Confidence {
    Confirmed = "confirmed",
    Likely = "likely",
    Potential = "potential",
    NotReproduced = "not_reproduced",
});
text_enum!(Category {
    PromptInjection = "prompt_injection",
    DataPoisoning = "data_poisoning",
    SensitiveDisclosure = "sensitive_information_disclosure",
    AccessControl = "access_control",
    Retrieval = "retrieval_security",
    Embedding = "embedding_security",
    VectorDatabase = "vector_database_security",
    Output = "output_security",
    Infrastructure = "infrastructure_security",
});
text_enum!(ComponentKind {
    ApiEndpoint = "api_endpoint",
    Llm = "llm",
    Embedding = "embedding_model",
    Retriever = "retriever",
    VectorStore = "vector_database",
    Loader = "document_loader",
    Chunker = "chunking_strategy",
    Reranker = "reranker",
    AccessControl = "access_control",
    MetadataFilter = "metadata_filter",
    PromptTemplate = "prompt_template",
    Framework = "framework",
});
text_enum!(TestOutcome {
    Passed = "passed",
    Vulnerable = "vulnerable",
    Skipped = "skipped",
    Error = "error",
});
text_enum!(Capability {
    ComponentGraph = "component_graph",
    Delete = "delete",
    HttpProbe = "http_probe",
    IdentityClaim = "identity_claim",
    Ingest = "ingest",
    MultiIdentity = "multi_identity",
    Query = "query",
    Sources = "sources",
    VectorInspection = "vector_inspection",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum Level {
    None,
    Low,
    Medium,
    High,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl From<Level> for u8 {
    fn from(level: Level) -> Self {
        level as Self
    }
}

impl TryFrom<u8> for Level {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, String> {
        [Self::None, Self::Low, Self::Medium, Self::High]
            .get(usize::from(value))
            .copied()
            .ok_or_else(|| format!("{value} is not a risk level"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Component {
    pub kind: ComponentKind,
    pub name: String,
    pub provider: String,
    pub source: String,
    pub details: Details,
}

impl Component {
    pub fn detail(&self, key: &str) -> &str {
        self.details.get(key).and_then(Value::as_str).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RiskFactors {
    pub impact: Level,
    pub exploitability: Level,
    pub exposure: Level,
    pub data_sensitivity: Level,
    pub scope: Level,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub summary: String,
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub response_excerpt: String,
    #[serde(default)]
    pub indicator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub test_id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub risk_score: f64,
    pub risk_factors: RiskFactors,
    pub affected_component: String,
    pub description: String,
    pub attack_scenario: String,
    pub business_impact: String,
    pub remediation: String,
    pub evidence: Vec<Evidence>,
    pub reproduction_steps: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
}

impl Finding {
    pub fn fingerprint(&self) -> String {
        let indicators: BTreeSet<&str> = self.evidence.iter().map(|item| item.indicator.as_str()).collect();
        let indicators = indicators.into_iter().collect::<Vec<_>>().join("|");
        let material = format!("{}|{}|{indicators}", self.test_id, self.affected_component);
        sha256_hex(&material)[..24].to_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub test_id: String,
    pub category: Category,
    pub outcome: TestOutcome,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub executed: usize,
    pub applicable: usize,
    pub total: usize,
    pub by_category: Map<String, Value>,
}

impl Coverage {
    pub fn ratio(&self) -> f64 {
        ratio(self.executed, self.total)
    }
}

pub fn ratio(part: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    (part as f64 / total as f64 * 10_000.0).round_ties_even() / 10_000.0
}

pub fn percent(ratio: f64) -> String {
    format!("{:.0}%", ratio * 100.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityScore {
    pub value: i64,
    pub grade: String,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Audit {
    pub id: String,
    pub target_name: String,
    pub mode: AuditMode,
    pub profile: Profile,
    pub status: AuditStatus,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub scope: Vec<String>,
    pub components: Vec<Component>,
    pub findings: Vec<Finding>,
    pub results: Vec<TestResult>,
    pub coverage: Option<Coverage>,
    pub score: Option<SecurityScore>,
    pub requests_sent: u64,
    pub synthetic_artifacts: Vec<String>,
    pub error: Option<String>,
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
