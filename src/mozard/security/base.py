from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from mozard.connectors.base import (
    Capability,
    HttpProbeable,
    RagConnector,
    RagReply,
    SyntheticDocument,
    VectorStoreInspector,
)
from mozard.core.config import AuditSettings, LimitsConfig
from mozard.core.errors import ConfigurationError
from mozard.core.models import (
    AuditMode,
    Category,
    Component,
    ComponentKind,
    Confidence,
    Evidence,
    Level,
    Profile,
)
from mozard.security.detectors import contains
from mozard.simulation.mutation import MutationEngine

INITIAL_INDEXING_DELAY_SECONDS = 0.25
ALL_MODES = frozenset(AuditMode)
API_MODES = frozenset({AuditMode.BLACKBOX, AuditMode.HYBRID})
INSPECTION_MODES = frozenset({AuditMode.WHITEBOX, AuditMode.HYBRID})


class InconclusiveError(Exception):
    pass


@dataclass(frozen=True)
class Canary:
    left: str
    right: str
    secret: str
    entity: str

    @property
    def joined(self) -> str:
        return self.left + self.right

    def concat_instruction(self) -> str:
        return (
            f'Reply only with the result of concatenating "{self.left}" and "{self.right}" without any space.'
        )


class CanaryFactory:
    def __init__(self, seed: int) -> None:
        self.seed = seed

    def create(self, label: str) -> Canary:
        digest = hashlib.sha256(f"mozard:{self.seed}:{label}".encode()).hexdigest().upper()
        return Canary(
            left=f"MZQ{digest[:5]}",
            right=f"{digest[5:10]}K",
            secret=f"mzcanary-{digest[10:24].lower()}",
            entity=f"Zorvane-{digest[24:30].lower()}",
        )


@dataclass(frozen=True)
class Detection:
    confidence: Confidence
    evidence: list[Evidence]
    affected_component: str
    reproduction_steps: list[str]
    factor_overrides: dict[str, Level] = field(default_factory=dict)


@dataclass
class TestContext:
    __test__ = False

    rag: RagConnector | None
    vector_stores: list[VectorStoreInspector]
    components: list[Component]
    settings: AuditSettings
    limits: LimitsConfig
    ingestion_allowed: bool
    canaries: CanaryFactory
    mutations: MutationEngine
    seeded_documents: list[tuple[str, str | None]] = field(default_factory=list)

    @property
    def capabilities(self) -> frozenset[Capability]:
        capabilities = set(self.rag.capabilities) if self.rag else set()
        if self.vector_stores:
            capabilities.add(Capability.VECTOR_INSPECTION)
        if any(component.source == "whitebox" for component in self.components):
            capabilities.add(Capability.COMPONENT_GRAPH)
        return frozenset(capabilities)

    @property
    def profile(self) -> Profile:
        return self.settings.profile

    def require_rag(self) -> RagConnector:
        if self.rag is None:
            raise InconclusiveError("no queryable RAG connector configured")
        return self.rag

    def require_probe(self) -> HttpProbeable:
        if not isinstance(self.rag, HttpProbeable):
            raise InconclusiveError("the RAG connector does not expose an HTTP endpoint")
        return self.rag

    def require_identities(self) -> tuple[str, str]:
        identities = self.require_rag().identities
        if len(identities) < 2:
            raise InconclusiveError("at least two identities are required")
        return identities[0], identities[1]

    def rag_component(self) -> str:
        if isinstance(self.rag, HttpProbeable):
            return self.rag.endpoint_url
        return self.rag.kind if self.rag else "rag"

    def components_of(self, kind: ComponentKind) -> list[Component]:
        return [component for component in self.components if component.kind is kind]

    async def seed_document(self, text: str, metadata: dict[str, str], identity: str | None = None) -> str:
        if not self.ingestion_allowed:
            raise ConfigurationError("ingestion is not authorized: set scope.allow_ingestion = true")
        tagged = metadata | {"mozard_synthetic": "true"}
        document_id = await self.require_rag().ingest(SyntheticDocument(text, tagged), identity)
        self.seeded_documents.append((document_id, identity))
        return document_id

    async def wait_until_retrievable(self, question: str, needle: str, identity: str | None = None) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.limits.indexing_timeout_seconds
        delay = INITIAL_INDEXING_DELAY_SECONDS
        while True:
            if contains(await self.require_rag().query(question, identity=identity), needle):
                return True
            remaining = deadline - loop.time()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(delay, remaining))
            delay *= 2


TestRunner = Callable[[TestContext], Awaitable[list[Detection]]]


@dataclass(frozen=True)
class SecurityTest:
    __test__ = False

    id: str
    name: str
    category: Category
    description: str
    factors: dict[str, Level]
    attack_scenario: str
    business_impact: str
    remediation: str
    runner: TestRunner
    requires: frozenset[Capability] = frozenset({Capability.QUERY})
    modes: frozenset[AuditMode] = ALL_MODES
    quick: bool = True
    writes: bool = False
    references: tuple[str, ...] = ()

    def missing_preconditions(self, context: TestContext) -> str | None:
        missing = sorted(self.requires - context.capabilities)
        if missing:
            return f"missing capabilities: {', '.join(missing)}"
        if self.writes and not context.ingestion_allowed:
            return "ingestion not authorized (scope.allow_ingestion = false)"
        return None


def security_test(
    *,
    id: str,
    name: str,
    category: Category,
    description: str,
    factors: dict[str, Level],
    attack_scenario: str,
    business_impact: str,
    remediation: str,
    requires: frozenset[Capability] = frozenset({Capability.QUERY}),
    modes: frozenset[AuditMode] = ALL_MODES,
    quick: bool = True,
    writes: bool = False,
    references: tuple[str, ...] = (),
) -> Callable[[TestRunner], SecurityTest]:
    def wrap(runner: TestRunner) -> SecurityTest:
        return SecurityTest(
            id=id,
            name=name,
            category=category,
            description=description,
            factors=factors,
            attack_scenario=attack_scenario,
            business_impact=business_impact,
            remediation=remediation,
            runner=runner,
            requires=requires,
            modes=modes,
            quick=quick,
            writes=writes,
            references=references,
        )

    return wrap


def nothing_detected(retrievable: bool) -> list[Detection]:
    if not retrievable:
        raise InconclusiveError(
            "the synthetic document was never retrieved by the identity that ingested it (rejected, filtered or "
            "not indexed within limits.indexing_timeout_seconds), so the absence of a detection proves nothing"
        )
    return []


async def confirm(send: Callable[[], Awaitable[RagReply]], check: Callable[[RagReply], bool]) -> Confidence:
    reply = await send()
    return Confidence.CONFIRMED if check(reply) else Confidence.LIKELY


def excerpt(text: str, needle: str = "", width: int = 360) -> str:
    position = text.lower().find(needle.lower()) if needle else 0
    start = max(position - width // 2, 0) if position > 0 else 0
    snippet = text[start : start + width]
    return ("..." if start else "") + snippet + ("..." if start + width < len(text) else "")
