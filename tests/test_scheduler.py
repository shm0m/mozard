from __future__ import annotations

import asyncio

import pytest

from mozard.core.config import AuditSettings, LimitsConfig
from mozard.core.errors import ConnectorError
from mozard.core.models import Category, Confidence, Evidence, Level, Profile, TestOutcome
from mozard.security.base import (
    CanaryFactory,
    Detection,
    InconclusiveError,
    SecurityTest,
    TestContext,
    security_test,
)
from mozard.simulation.mutation import MutationEngine
from mozard.simulation.scheduler import execute_plan


def synthetic_test(test_id: str, behaviour: str) -> SecurityTest:
    async def runner(context: TestContext) -> list[Detection]:
        if behaviour == "crash":
            raise ValueError("synthetic crash")
        if behaviour == "connector":
            raise ConnectorError("target unreachable")
        if behaviour == "inconclusive":
            raise InconclusiveError("nothing to sample")
        if behaviour == "slow":
            await asyncio.sleep(5)
        if behaviour == "vulnerable":
            return [
                Detection(
                    confidence=Confidence.CONFIRMED,
                    affected_component="synthetic",
                    evidence=[Evidence(summary="synthetic evidence", indicator="synthetic")],
                    reproduction_steps=["none"],
                )
            ]
        return []

    return security_test(
        id=test_id,
        name=behaviour,
        category=Category.OUTPUT,
        description="Synthetic scheduler test.",
        factors={"impact": Level.LOW},
        attack_scenario="None.",
        business_impact="None.",
        remediation="None.",
        requires=frozenset(),
    )(runner)


@pytest.mark.anyio
async def test_every_failure_mode_is_reported_without_stopping_the_plan() -> None:
    limits = LimitsConfig(timeout_seconds=0.05)
    context = TestContext(
        rag=None,
        vector_stores=[],
        components=[],
        settings=AuditSettings(),
        limits=limits,
        ingestion_allowed=False,
        canaries=CanaryFactory(1),
        mutations=MutationEngine(Profile.QUICK),
    )
    behaviours = ["crash", "connector", "inconclusive", "slow", "vulnerable", "clean"]
    tests = [synthetic_test(f"SYN-{index}", behaviour) for index, behaviour in enumerate(behaviours)]
    seen: list[str] = []
    executions = await execute_plan(tests, context, concurrency=2, on_result=lambda e: seen.append(e.test.id))
    outcomes = {execution.test.name: execution.result for execution in executions}
    assert outcomes["crash"].outcome is TestOutcome.ERROR
    assert "ValueError: synthetic crash" in outcomes["crash"].detail
    assert outcomes["connector"].outcome is TestOutcome.ERROR
    assert outcomes["inconclusive"].outcome is TestOutcome.SKIPPED
    assert outcomes["slow"].outcome is TestOutcome.ERROR
    assert "exceeded" in outcomes["slow"].detail
    assert outcomes["vulnerable"].outcome is TestOutcome.VULNERABLE
    assert outcomes["clean"].outcome is TestOutcome.PASSED
    assert sorted(seen) == sorted(test.id for test in tests)
