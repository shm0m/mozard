from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, Integer, String, Text, create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from mozard.core.errors import ConfigurationError, NotFoundError
from mozard.core.models import Audit, AuditStatus, utc_now

DEFAULT_DATABASE_URL = "sqlite:///mozard.db"


class Base(DeclarativeBase):
    pass


class AuditRecord(Base):
    __tablename__ = "audits"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target_name: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    document: Mapped[str] = mapped_column(Text)


class AuditRepository:
    def __init__(self, database_url: str = DEFAULT_DATABASE_URL) -> None:
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        try:
            self.engine: Engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=True)
            Base.metadata.create_all(self.engine)
        except (SQLAlchemyError, ImportError) as error:
            raise ConfigurationError(f"cannot open the audit database: {error}") from None
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    def save(self, audit: Audit) -> None:
        with self._sessions.begin() as session:
            session.merge(
                AuditRecord(
                    id=audit.id,
                    target_name=audit.target_name,
                    status=audit.status.value,
                    created_at=audit.created_at,
                    score=audit.score.value if audit.score else None,
                    finding_count=len(audit.findings),
                    document=audit.model_dump_json(),
                )
            )

    def fail_interrupted(self) -> int:
        unfinished = (AuditStatus.PENDING.value, AuditStatus.RUNNING.value)
        with Session(self.engine) as session:
            records = session.scalars(select(AuditRecord).where(AuditRecord.status.in_(unfinished))).all()
        for record in records:
            audit = Audit.model_validate_json(record.document)
            audit.status = AuditStatus.FAILED
            audit.error = "interrupted by a server stop"
            audit.finished_at = utc_now()
            self.save(audit)
        return len(records)

    def get(self, audit_id: str) -> Audit:
        with Session(self.engine) as session:
            record = session.get(AuditRecord, audit_id)
            if record is None:
                raise NotFoundError(f"audit {audit_id} not found")
            return Audit.model_validate_json(record.document)

    def list_audits(
        self, limit: int = 20, offset: int = 0, target_name: str | None = None
    ) -> tuple[list[Audit], int]:
        query = select(AuditRecord)
        counter = select(func.count()).select_from(AuditRecord)
        if target_name:
            query = query.where(AuditRecord.target_name == target_name)
            counter = counter.where(AuditRecord.target_name == target_name)
        query = query.order_by(AuditRecord.created_at.desc()).limit(limit).offset(offset)
        with Session(self.engine) as session:
            total = session.scalar(counter) or 0
            audits = [Audit.model_validate_json(record.document) for record in session.scalars(query)]
        return audits, total

    def previous_completed(self, audit: Audit) -> Audit | None:
        query = (
            select(AuditRecord)
            .where(
                AuditRecord.target_name == audit.target_name,
                AuditRecord.status == AuditStatus.COMPLETED.value,
                AuditRecord.created_at < audit.created_at,
                AuditRecord.id != audit.id,
            )
            .order_by(AuditRecord.created_at.desc())
            .limit(1)
        )
        with Session(self.engine) as session:
            record = session.scalars(query).first()
            return Audit.model_validate_json(record.document) if record else None

    def history(self, target_name: str, limit: int = 10) -> list[tuple[datetime, int]]:
        query = (
            select(AuditRecord.created_at, AuditRecord.score)
            .where(AuditRecord.target_name == target_name, AuditRecord.status == AuditStatus.COMPLETED.value)
            .order_by(AuditRecord.created_at.desc())
            .limit(limit)
        )
        with Session(self.engine) as session:
            rows = session.execute(query).all()
        return [
            (created if created.tzinfo else created.replace(tzinfo=UTC), score)
            for created, score in reversed(rows)
            if score is not None
        ]
