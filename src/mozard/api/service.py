from __future__ import annotations

import asyncio
import logging

import httpx

from mozard.api.security import RateLimitedError, host_authorized
from mozard.api.settings import ApiSettings
from mozard.connectors.registry import ConnectorRegistry
from mozard.core.config import AuthConfig, MozardConfig
from mozard.core.engine import AuditEngine
from mozard.core.errors import ConfigurationError, ConflictError, ScopeViolationError
from mozard.core.logging import log_event
from mozard.core.models import Audit, AuditStatus
from mozard.core.scope import HostRule
from mozard.persistence.repository import AuditRepository
from mozard.security.registry import TestRegistry

logger = logging.getLogger("mozard.api")
FINISHED = frozenset({AuditStatus.COMPLETED, AuditStatus.FAILED, AuditStatus.CANCELLED})


class AuditService:
    def __init__(
        self,
        settings: ApiSettings,
        repository: AuditRepository,
        connectors: ConnectorRegistry,
        tests: TestRegistry,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.repository = repository
        self.connectors = connectors
        self.tests = tests
        self.transport = transport
        self.server_rules = tuple(HostRule.parse(host) for host in settings.allowed_targets)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._slots = asyncio.Semaphore(settings.max_concurrent_audits)

    def _validate(self, config: MozardConfig) -> None:
        if config.target.sdk is not None:
            raise ConfigurationError("python SDK targets cannot be submitted through the API")
        unauthorized = [
            host for host in config.scope.allowed_hosts if not host_authorized(host, self.server_rules)
        ]
        if unauthorized:
            raise ScopeViolationError(f"hosts outside the server allowlist: {', '.join(unauthorized)}")
        if config.scope.proxy is not None:
            raise ScopeViolationError("an outbound proxy cannot be set through the API")
        if config.scope.allow_private_networks and not self.settings.allow_private_networks:
            raise ScopeViolationError("private network targets are disabled on this server")
        for auth in self._auth_configs(config):
            if auth.token_env and not auth.token_env.startswith(self.settings.env_reference_prefix):
                raise ConfigurationError(
                    f"token_env must start with {self.settings.env_reference_prefix} when submitted through the API"
                )

    @staticmethod
    def _auth_configs(config: MozardConfig) -> list[AuthConfig]:
        configs = [store.auth for store in config.target.vector_stores]
        if config.target.api is not None:
            configs.append(config.target.api.auth)
            configs.extend(identity.auth for identity in config.target.api.identities)
        return configs

    async def submit(self, config: MozardConfig) -> Audit:
        self._validate(config)
        if len(self._tasks) >= self.settings.max_queued_audits:
            raise RateLimitedError("too many audits are already queued")
        engine = AuditEngine(
            config, connectors=self.connectors, tests=self.tests, transport=self.transport, allow_sdk=False
        )
        audit = engine.new_audit()
        await asyncio.to_thread(self.repository.save, audit)
        self._tasks[audit.id] = asyncio.create_task(self._run(engine, audit), name=f"audit-{audit.id}")
        log_event(logger, logging.INFO, "audit submitted", audit_id=audit.id, target=audit.target_name)
        return audit

    async def _run(self, engine: AuditEngine, audit: Audit) -> None:
        try:
            async with self._slots:
                await asyncio.to_thread(
                    self.repository.save, audit.model_copy(update={"status": AuditStatus.RUNNING})
                )
                await engine.run(audit)
        except asyncio.CancelledError:
            audit.status = AuditStatus.CANCELLED
            audit.error = "audit cancelled"
        finally:
            await asyncio.shield(asyncio.to_thread(self.repository.save, audit))
            self._tasks.pop(audit.id, None)
            log_event(logger, logging.INFO, "audit finished", audit_id=audit.id, status=audit.status)

    async def cancel(self, audit_id: str) -> Audit:
        task = self._tasks.get(audit_id)
        if task is None:
            audit = await asyncio.to_thread(self.repository.get, audit_id)
            if audit.status in FINISHED:
                raise ConflictError(f"audit {audit_id} is already {audit.status.value}")
            raise ConflictError(f"audit {audit_id} is not running on this server instance")
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return await asyncio.to_thread(self.repository.get, audit_id)

    async def shutdown(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
