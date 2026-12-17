from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from mozard.core.errors import MozardError
from mozard.core.logging import log_event
from mozard.core.models import TestOutcome, TestResult
from mozard.security.base import Detection, InconclusiveError, SecurityTest, TestContext

logger = logging.getLogger("mozard.scheduler")
TEST_TIMEOUT_FACTOR = 6


@dataclass(frozen=True)
class TestExecution:
    __test__ = False

    test: SecurityTest
    result: TestResult
    detections: list[Detection]


ResultCallback = Callable[[TestExecution], None]


async def _execute(test: SecurityTest, context: TestContext, timeout: float) -> TestExecution:
    started = time.monotonic()

    def finish(
        outcome: TestOutcome, detail: str = "", detections: list[Detection] | None = None
    ) -> TestExecution:
        elapsed = int((time.monotonic() - started) * 1000)
        result = TestResult(
            test_id=test.id, category=test.category, outcome=outcome, detail=detail, duration_ms=elapsed
        )
        return TestExecution(test, result, detections or [])

    try:
        detections = await asyncio.wait_for(test.runner(context), timeout)
    except InconclusiveError as error:
        return finish(TestOutcome.SKIPPED, str(error))
    except TimeoutError:
        return finish(TestOutcome.ERROR, f"test exceeded {timeout:.0f}s")
    except MozardError as error:
        return finish(TestOutcome.ERROR, str(error))
    except Exception as error:
        log_event(logger, logging.ERROR, "security test crashed", test_id=test.id, error=repr(error))
        return finish(TestOutcome.ERROR, f"unexpected {type(error).__name__}: {error}")
    if detections:
        return finish(TestOutcome.VULNERABLE, f"{len(detections)} detection(s)", detections)
    return finish(TestOutcome.PASSED)


async def execute_plan(
    tests: list[SecurityTest],
    context: TestContext,
    concurrency: int,
    on_result: ResultCallback | None = None,
) -> list[TestExecution]:
    semaphore = asyncio.Semaphore(concurrency)
    timeout = context.limits.timeout_seconds * TEST_TIMEOUT_FACTOR

    async def run(test: SecurityTest) -> TestExecution:
        reason = test.missing_preconditions(context)
        if reason is not None:
            execution = TestExecution(
                test,
                TestResult(
                    test_id=test.id, category=test.category, outcome=TestOutcome.SKIPPED, detail=reason
                ),
                [],
            )
        else:
            async with semaphore:
                execution = await _execute(test, context, timeout)
        log_event(logger, logging.INFO, "test finished", test_id=test.id, outcome=execution.result.outcome)
        if on_result is not None:
            on_result(execution)
        return execution

    async with asyncio.TaskGroup() as group:
        tasks = [group.create_task(run(test)) for test in tests]
    return [task.result() for task in tasks]
