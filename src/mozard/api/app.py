import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Path, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from mozard import __version__
from mozard.api.security import (
    AuthenticationError,
    Principal,
    RateLimitedError,
    SlidingWindowLimiter,
    authenticate,
    require_role,
)
from mozard.api.service import AuditService
from mozard.api.settings import ApiSettings, Role
from mozard.connectors.registry import default_registry
from mozard.core.config import MozardConfig
from mozard.core.errors import (
    AuthorizationError,
    ConfigurationError,
    ConflictError,
    MozardError,
    NotFoundError,
    ScopeViolationError,
)
from mozard.core.logging import log_event
from mozard.core.models import Audit, AuditMode, AuditStatus, Finding, Profile, Severity
from mozard.persistence.repository import AuditRepository
from mozard.plugins import load_plugins
from mozard.reporting.formats import ReportFormat
from mozard.reporting.renderers import render
from mozard.reporting.report import build_report
from mozard.security.registry import default_test_registry

logger = logging.getLogger("mozard.api")
AUDIT_ID = Path(pattern=r"^[0-9a-f]{32}$")
ERROR_STATUS: tuple[tuple[type[MozardError], int, str], ...] = (
    (AuthenticationError, status.HTTP_401_UNAUTHORIZED, "unauthenticated"),
    (AuthorizationError, status.HTTP_403_FORBIDDEN, "forbidden"),
    (NotFoundError, status.HTTP_404_NOT_FOUND, "not_found"),
    (ConflictError, status.HTTP_409_CONFLICT, "conflict"),
    (ScopeViolationError, status.HTTP_422_UNPROCESSABLE_CONTENT, "scope_violation"),
    (ConfigurationError, status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid_configuration"),
    (RateLimitedError, status.HTTP_429_TOO_MANY_REQUESTS, "rate_limited"),
)


class AuditSummary(BaseModel):
    id: str
    target_name: str
    mode: AuditMode
    profile: Profile
    status: AuditStatus
    score: int | None
    finding_count: int
    error: str | None

    @classmethod
    def of(cls, audit: Audit) -> "AuditSummary":
        return cls(
            id=audit.id,
            target_name=audit.target_name,
            mode=audit.mode,
            profile=audit.profile,
            status=audit.status,
            score=audit.score.value if audit.score else None,
            finding_count=len(audit.findings),
            error=audit.error,
        )


class Page[ItemT](BaseModel):
    items: list[ItemT]
    total: int
    limit: int
    offset: int


class ConnectorInfo(BaseModel):
    family: str
    name: str
    description: str


class TestInfo(BaseModel):
    __test__ = False

    id: str
    name: str
    category: str
    description: str
    quick: bool
    writes: bool
    modes: list[str]
    requires: list[str]


def error_body(
    code: str, message: str, status_code: int, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": message}}, status_code=status_code, headers=headers
    )


def create_app(
    settings: ApiSettings | None = None, transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    api_settings = settings or ApiSettings.from_env()
    connectors = default_registry()
    tests = default_test_registry()
    load_plugins(connectors, tests)
    repository = AuditRepository(api_settings.database_url)
    limiter = SlidingWindowLimiter(api_settings.rate_limit_per_minute)
    service_holder: dict[str, AuditService] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        interrupted = await asyncio.to_thread(repository.fail_interrupted)
        if interrupted:
            log_event(logger, logging.WARNING, "interrupted audits marked as failed", count=interrupted)
        service_holder["service"] = AuditService(api_settings, repository, connectors, tests, transport)
        yield
        await service_holder["service"].shutdown()

    app = FastAPI(
        title="MOZARD API",
        version=__version__,
        lifespan=lifespan,
        description="Universal RAG Security Scanner REST API",
    )

    def service() -> AuditService:
        return service_holder["service"]

    def principal(request: Request) -> Principal:
        client = request.client.host if request.client else "unknown"
        limiter.check(f"ip:{client}")
        identity = authenticate(request, api_settings)
        limiter.check(f"key:{identity.key_id}")
        return identity

    def auditor(identity: Annotated[Principal, Depends(principal)]) -> Principal:
        require_role(identity, Role.AUDITOR)
        return identity

    Viewer = Annotated[Principal, Depends(principal)]
    Auditor = Annotated[Principal, Depends(auditor)]
    Service = Annotated[AuditService, Depends(service)]

    @app.exception_handler(MozardError)
    async def mozard_error(_: Request, error: MozardError) -> JSONResponse:
        for error_type, status_code, code in ERROR_STATUS:
            if isinstance(error, error_type):
                headers = {"Retry-After": "60"} if status_code == status.HTTP_429_TOO_MANY_REQUESTS else None
                return error_body(code, str(error), status_code, headers)
        log_event(logger, logging.ERROR, "internal error", error=str(error))
        return error_body("internal_error", "internal error", status.HTTP_500_INTERNAL_SERVER_ERROR)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, error: RequestValidationError) -> JSONResponse:
        details = "; ".join(
            f"{'.'.join(str(part) for part in item['loc'])}: {item['msg']}" for item in error.errors()
        )
        return error_body("invalid_request", details, status.HTTP_422_UNPROCESSABLE_CONTENT)

    @app.middleware("http")
    async def access_log(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        started = time.monotonic()
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        log_event(
            logger,
            logging.INFO,
            "request",
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        return response

    @app.get("/api/v1/health", tags=["system"])
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/audits", status_code=status.HTTP_202_ACCEPTED, tags=["audits"])
    async def create_audit(config: MozardConfig, _: Auditor, audits: Service) -> AuditSummary:
        return AuditSummary.of(await audits.submit(config))

    @app.get("/api/v1/audits", tags=["audits"])
    async def list_audits(
        _: Viewer,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        offset: Annotated[int, Query(ge=0)] = 0,
        target: Annotated[str | None, Query(max_length=128)] = None,
    ) -> Page[AuditSummary]:
        items, total = await asyncio.to_thread(repository.list_audits, limit, offset, target)
        return Page(
            items=[AuditSummary.of(audit) for audit in items], total=total, limit=limit, offset=offset
        )

    @app.get("/api/v1/audits/{audit_id}", tags=["audits"])
    async def get_audit(audit_id: Annotated[str, AUDIT_ID], _: Viewer) -> Audit:
        return await asyncio.to_thread(repository.get, audit_id)

    @app.post("/api/v1/audits/{audit_id}/cancel", status_code=status.HTTP_202_ACCEPTED, tags=["audits"])
    async def cancel_audit(audit_id: Annotated[str, AUDIT_ID], _: Auditor, audits: Service) -> AuditSummary:
        return AuditSummary.of(await audits.cancel(audit_id))

    @app.get("/api/v1/audits/{audit_id}/findings", tags=["audits"])
    async def list_findings(
        audit_id: Annotated[str, AUDIT_ID],
        _: Viewer,
        severity: Severity | None = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> Page[Finding]:
        findings = (await asyncio.to_thread(repository.get, audit_id)).findings
        if severity is not None:
            findings = [finding for finding in findings if finding.severity is severity]
        return Page(items=findings[offset : offset + limit], total=len(findings), limit=limit, offset=offset)

    @app.get("/api/v1/audits/{audit_id}/report", tags=["audits"])
    async def get_report(
        audit_id: Annotated[str, AUDIT_ID],
        _: Viewer,
        report_format: Annotated[ReportFormat, Query(alias="format")] = ReportFormat.JSON,
        baseline: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
    ) -> Response:
        audit = await asyncio.to_thread(repository.get, audit_id)
        previous: Audit | None
        if baseline:
            previous = await asyncio.to_thread(repository.get, baseline)
        else:
            previous = await asyncio.to_thread(repository.previous_completed, audit)
        history = await asyncio.to_thread(repository.history, audit.target_name)
        content = await asyncio.to_thread(
            render, build_report(audit, previous, history), report_format, tests
        )
        disposition = f'attachment; filename="mozard-{audit_id}.{report_format.value}"'
        headers: dict[str, Any] = (
            {"Content-Disposition": disposition} if report_format is ReportFormat.PDF else {}
        )
        return Response(content, media_type=report_format.media_type, headers=headers)

    @app.get("/api/v1/connectors", tags=["catalog"])
    async def list_connectors(_: Viewer) -> list[ConnectorInfo]:
        rows = [
            ConnectorInfo(family="rag", name=s.name, description=s.description)
            for s in connectors.rag.values()
        ]
        rows += [
            ConnectorInfo(family="vector_store", name=s.name, description=s.description)
            for s in connectors.vector_stores.values()
        ]
        return rows

    @app.get("/api/v1/tests", tags=["catalog"])
    async def list_tests(_: Viewer) -> list[TestInfo]:
        return [
            TestInfo(
                id=t.id,
                name=t.name,
                category=t.category.value,
                description=t.description,
                quick=t.quick,
                writes=t.writes,
                modes=sorted(m.value for m in t.modes),
                requires=sorted(c.value for c in t.requires),
            )
            for t in tests.all()
        ]

    return app
