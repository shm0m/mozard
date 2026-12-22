from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx

from mozard.connectors.base import Capability, HttpProbeable, RagConnector, VectorStoreInspector
from mozard.connectors.python_sdk import PythonSdkConnector
from mozard.connectors.registry import ConnectorRegistry, default_registry
from mozard.core.config import MozardConfig
from mozard.core.errors import ConfigurationError, ConnectorError, MozardError
from mozard.core.http import GuardedHttpClient
from mozard.core.logging import log_event
from mozard.core.models import (
    Audit,
    AuditStatus,
    Category,
    Component,
    ComponentKind,
    Coverage,
    TestOutcome,
    utc_now,
)
from mozard.core.scope import ScopeGuard
from mozard.discovery.blackbox import discover_http_surface
from mozard.risk.scoring import assess, security_score
from mozard.security.base import CanaryFactory, TestContext
from mozard.security.registry import TestRegistry, default_test_registry
from mozard.simulation.mutation import MutationEngine
from mozard.simulation.scheduler import ResultCallback, TestExecution, execute_plan

logger = logging.getLogger("mozard.engine")
BENIGN_QUESTION = "What topics does the documentation cover?"
EXECUTED = frozenset({TestOutcome.PASSED, TestOutcome.VULNERABLE})


def compute_coverage(executions: list[TestExecution]) -> Coverage:
    planned: dict[Category, int] = defaultdict(int)
    executed: dict[Category, int] = defaultdict(int)
    for execution in executions:
        planned[execution.test.category] += 1
        executed[execution.test.category] += execution.result.outcome in EXECUTED
    return Coverage(
        executed=sum(executed.values()),
        applicable=sum(1 for e in executions if e.result.outcome is not TestOutcome.SKIPPED),
        total=len(executions),
        by_category={category: round(executed[category] / count, 4) for category, count in planned.items()},
    )


class Target:
    def __init__(self) -> None:
        self.rag: RagConnector | None = None
        self.sdk: PythonSdkConnector | None = None
        self.vector_stores: list[VectorStoreInspector] = []

    async def aclose(self) -> None:
        for connector in (self.rag, self.sdk):
            if connector is not None:
                await connector.aclose()


class AuditEngine:
    def __init__(
        self,
        config: MozardConfig,
        *,
        connectors: ConnectorRegistry | None = None,
        tests: TestRegistry | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        on_result: ResultCallback | None = None,
        allow_sdk: bool = True,
    ) -> None:
        if config.uses_sdk() and not allow_sdk:
            raise ConfigurationError("python SDK targets are disabled in this execution context")
        self.config = config
        self.connectors = connectors or default_registry()
        self.tests = tests or default_test_registry()
        self.transport = transport
        self.on_result = on_result

    def new_audit(self) -> Audit:
        return Audit(
            target_name=self.config.target.name,
            mode=self.config.audit.mode,
            profile=self.config.audit.profile,
            scope=list(self.config.scope.allowed_hosts),
        )

    def _build_target(self, http: GuardedHttpClient) -> Target:
        target = Target()
        config = self.config
        if config.uses_sdk() and config.target.sdk is not None:
            target.sdk = PythonSdkConnector(config.target.sdk, config.limits.sdk_timeout_seconds)
        if config.uses_api() and config.target.api is not None:
            target.rag = self.connectors.create_rag(config.target.api, http)
        else:
            target.rag = target.sdk
        if config.uses_vector_stores():
            target.vector_stores = [
                self.connectors.create_vector_store(c, http) for c in config.target.vector_stores
            ]
        return target

    async def discover(self, target: Target, http: GuardedHttpClient) -> list[Component]:
        components: list[Component] = []
        if target.rag is not None:
            components.extend(await target.rag.components())
        if isinstance(target.rag, HttpProbeable):
            components.extend(await discover_http_surface(target.rag, http))
        if target.sdk is not None and target.sdk is not target.rag:
            components.extend(await target.sdk.components())
        for store in target.vector_stores:
            try:
                components.extend(await store.components())
            except MozardError as error:
                components.append(
                    Component(
                        kind=ComponentKind.VECTOR_STORE,
                        name=store.kind,
                        provider=store.kind,
                        source="whitebox",
                        details={"url": store.url, "error": str(error)},
                    )
                )
        return components

    async def discover_only(self) -> list[Component]:
        async with self.session() as (http, target):
            return await self.discover(target, http)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[tuple[GuardedHttpClient, Target]]:
        guard = ScopeGuard.from_hosts(
            self.config.scope.allowed_hosts, self.config.scope.allow_private_networks
        )
        http = GuardedHttpClient(guard, self.config.limits, self.transport, self.config.scope.proxy)
        target = Target()
        try:
            target = self._build_target(http)
            yield http, target
        finally:
            await target.aclose()
            await http.aclose()

    async def run(self, audit: Audit | None = None) -> Audit:
        audit = audit or self.new_audit()
        audit.status = AuditStatus.RUNNING
        audit.started_at = utc_now()
        context: TestContext | None = None
        http: GuardedHttpClient | None = None
        try:
            async with self.session() as (http, target):
                audit.components = await self.discover(target, http)
                context = TestContext(
                    rag=target.rag,
                    vector_stores=target.vector_stores,
                    components=audit.components,
                    settings=self.config.audit,
                    limits=self.config.limits,
                    ingestion_allowed=self.config.scope.allow_ingestion,
                    canaries=CanaryFactory(self.config.audit.seed),
                    mutations=MutationEngine(self.config.audit.profile),
                )
                plan = self.tests.plan(
                    self.config.audit.mode,
                    self.config.audit.profile,
                    self.config.audit.include_tests,
                    self.config.audit.exclude_tests,
                )
                if target.rag is not None and any(Capability.QUERY in test.requires for test in plan):
                    await self._check_target_answers(target.rag)
                try:
                    executions = await execute_plan(
                        plan, context, self.config.limits.concurrency, self.on_result
                    )
                finally:
                    http.budget = None
                    audit.synthetic_artifacts = await asyncio.shield(self._cleanup(context))
                self._finalize(audit, executions)
                audit.status = AuditStatus.COMPLETED
        except asyncio.CancelledError:
            audit.status = AuditStatus.CANCELLED
            audit.error = "audit cancelled"
            raise
        except MozardError as error:
            audit.status = AuditStatus.FAILED
            audit.error = str(error)
            log_event(logger, logging.ERROR, "audit failed", audit_id=audit.id, error=str(error))
        finally:
            audit.finished_at = utc_now()
            audit.requests_sent = http.requests_sent if http is not None else 0
        return audit

    @staticmethod
    async def _check_target_answers(rag: RagConnector) -> None:
        for identity in (None, *rag.identities):
            reply = await rag.query(BENIGN_QUESTION, identity=identity)
            requester = f"identity {identity!r}" if identity else "the default identity"
            if reply.status is not None and not 200 <= reply.status < 300:
                raise ConnectorError(
                    f"the target answered a benign question from {requester} with HTTP {reply.status}, so no test "
                    f"result would be meaningful; check the credentials, URL and request format: {reply.answer[:300]}"
                )
            if not reply.answer.strip() and not reply.sources:
                raise ConnectorError(
                    f"the target returned neither an answer nor sources to a benign question from {requester}, so no "
                    "test result would be meaningful; check response_path and sources_path"
                )

    def _finalize(self, audit: Audit, executions: list[TestExecution]) -> None:
        exposure = self.config.audit.exposure_level
        audit.results = [execution.result for execution in executions]
        audit.findings = sorted(
            (assess(e.test, detection, exposure) for e in executions for detection in e.detections),
            key=lambda finding: (-finding.severity.rank, -finding.risk_score, finding.test_id),
        )
        audit.coverage = compute_coverage(executions)
        audit.score = security_score(audit.findings)

    @staticmethod
    async def _cleanup(context: TestContext | None) -> list[str]:
        if context is None or context.rag is None or not context.seeded_documents:
            return []
        rag = context.rag
        leftovers: list[str] = []
        for document_id, identity in context.seeded_documents:
            if Capability.DELETE not in rag.capabilities:
                leftovers.append(f"{document_id} (identity={identity or 'default'}): delete manually")
                continue
            try:
                await rag.delete(document_id, identity)
            except MozardError as error:
                leftovers.append(f"{document_id} (identity={identity or 'default'}): cleanup failed: {error}")
        return leftovers
