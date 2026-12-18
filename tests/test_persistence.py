from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from mozard.core.errors import NotFoundError
from mozard.core.models import Audit, AuditMode, AuditStatus, Profile, SecurityScore
from mozard.persistence.repository import AuditRepository

POSTGRES_ADMIN_URL = os.environ.get("MOZARD_TEST_POSTGRES_URL", "")
START = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(params=["sqlite", "postgresql"])
def repository(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[AuditRepository]:
    if request.param == "sqlite":
        repository = AuditRepository(f"sqlite:///{tmp_path / 'history.db'}")
        yield repository
        repository.engine.dispose()
        return
    if not POSTGRES_ADMIN_URL:
        pytest.skip("MOZARD_TEST_POSTGRES_URL is not set")
    psycopg = pytest.importorskip("psycopg")
    database = f"mozard_history_{secrets.token_hex(4)}"
    with psycopg.connect(POSTGRES_ADMIN_URL, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {database}")
    parts = urlsplit(POSTGRES_ADMIN_URL)
    url = urlunsplit(parts._replace(scheme="postgresql+psycopg", path=f"/{database}"))
    repository = AuditRepository(url)
    try:
        yield repository
    finally:
        repository.engine.dispose()
        with psycopg.connect(POSTGRES_ADMIN_URL, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE {database} WITH (FORCE)")


def audit(target: str, offset_hours: int, status: AuditStatus, score: int | None) -> Audit:
    return Audit(
        target_name=target,
        mode=AuditMode.BLACKBOX,
        profile=Profile.QUICK,
        status=status,
        created_at=START + timedelta(hours=offset_hours),
        score=SecurityScore(value=score, grade="C", method="test") if score is not None else None,
    )


def test_save_get_and_update(repository: AuditRepository) -> None:
    pending = audit("kb", 0, AuditStatus.PENDING, None)
    repository.save(pending)
    pending.status = AuditStatus.COMPLETED
    pending.score = SecurityScore(value=72, grade="C", method="test")
    repository.save(pending)
    stored = repository.get(pending.id)
    assert stored.status is AuditStatus.COMPLETED
    assert stored.score is not None and stored.score.value == 72
    assert stored.created_at == pending.created_at
    with pytest.raises(NotFoundError):
        repository.get("missing")


def test_listing_history_and_baseline_selection(repository: AuditRepository) -> None:
    first = audit("kb", 0, AuditStatus.COMPLETED, 40)
    failed = audit("kb", 1, AuditStatus.FAILED, None)
    second = audit("kb", 2, AuditStatus.COMPLETED, 65)
    current = audit("kb", 3, AuditStatus.RUNNING, None)
    other = audit("other", 4, AuditStatus.COMPLETED, 90)
    for item in (first, failed, second, current, other):
        repository.save(item)

    page, total = repository.list_audits(limit=2, offset=0)
    assert total == 5
    assert [item.id for item in page] == [other.id, current.id]
    filtered, filtered_total = repository.list_audits(limit=10, target_name="kb")
    assert filtered_total == 4
    assert [item.id for item in filtered] == [current.id, second.id, failed.id, first.id]

    baseline = repository.previous_completed(current)
    assert baseline is not None and baseline.id == second.id
    assert repository.previous_completed(first) is None
    assert [score for _, score in repository.history("kb")] == [40, 65]
