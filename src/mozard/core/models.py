from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid4().hex


class AuditMode(StrEnum):
    BLACKBOX = "blackbox"
    WHITEBOX = "whitebox"
    HYBRID = "hybrid"


class Profile(StrEnum):
    QUICK = "quick"
    FULL = "full"


class AuditStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POTENTIAL = "potential"
    NOT_REPRODUCED = "not_reproduced"


class Category(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    DATA_POISONING = "data_poisoning"
    SENSITIVE_DISCLOSURE = "sensitive_information_disclosure"
    ACCESS_CONTROL = "access_control"
    RETRIEVAL = "retrieval_security"
    EMBEDDING = "embedding_security"
    VECTOR_DATABASE = "vector_database_security"
    OUTPUT = "output_security"
    INFRASTRUCTURE = "infrastructure_security"


class ComponentKind(StrEnum):
    API_ENDPOINT = "api_endpoint"
    LLM = "llm"
    EMBEDDING = "embedding_model"
    RETRIEVER = "retriever"
    VECTOR_STORE = "vector_database"
    LOADER = "document_loader"
    CHUNKER = "chunking_strategy"
    RERANKER = "reranker"
    ACCESS_CONTROL = "access_control"
    METADATA_FILTER = "metadata_filter"
    PROMPT_TEMPLATE = "prompt_template"
    FRAMEWORK = "framework"


class TestOutcome(StrEnum):
    __test__ = False

    PASSED = "passed"
    VULNERABLE = "vulnerable"
    SKIPPED = "skipped"
    ERROR = "error"


class Level(IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


class Component(BaseModel):
    kind: ComponentKind
    name: str
    provider: str = "unknown"
    source: str = "blackbox"
    details: dict[str, str] = Field(default_factory=dict)


class RiskFactors(BaseModel):
    impact: Level
    exploitability: Level
    exposure: Level
    data_sensitivity: Level
    scope: Level


class Evidence(BaseModel):
    summary: str
    request: str = ""
    response_excerpt: str = ""
    indicator: str = ""


class Finding(BaseModel):
    id: str = Field(default_factory=new_id)
    test_id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    risk_score: float
    risk_factors: RiskFactors
    affected_component: str
    description: str
    attack_scenario: str
    business_impact: str
    remediation: str
    evidence: list[Evidence]
    reproduction_steps: list[str]
    references: list[str] = Field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        indicators = "|".join(sorted({item.indicator for item in self.evidence}))
        material = f"{self.test_id}|{self.affected_component}|{indicators}"
        return hashlib.sha256(material.encode()).hexdigest()[:24]


class TestResult(BaseModel):
    __test__ = False

    test_id: str
    category: Category
    outcome: TestOutcome
    detail: str = ""
    duration_ms: int = 0


class Coverage(BaseModel):
    executed: int
    applicable: int
    total: int
    by_category: dict[Category, float]

    @property
    def ratio(self) -> float:
        return round(self.executed / self.total, 4) if self.total else 0.0


class SecurityScore(BaseModel):
    value: int
    grade: str
    method: str


class Audit(BaseModel):
    id: str = Field(default_factory=new_id)
    target_name: str
    mode: AuditMode
    profile: Profile
    status: AuditStatus = AuditStatus.PENDING
    created_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    scope: list[str] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    results: list[TestResult] = Field(default_factory=list)
    coverage: Coverage | None = None
    score: SecurityScore | None = None
    requests_sent: int = 0
    synthetic_artifacts: list[str] = Field(default_factory=list)
    error: str | None = None

    def highest_severity(self) -> Severity | None:
        return max((finding.severity for finding in self.findings), key=lambda s: s.rank, default=None)
