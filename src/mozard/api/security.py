from __future__ import annotations

import hmac
import time
from collections import deque
from dataclasses import dataclass

from fastapi import Request

from mozard.api.settings import ApiKey, ApiSettings, Role, digest
from mozard.core.errors import AuthorizationError, MozardError
from mozard.core.scope import HostRule


class AuthenticationError(MozardError):
    pass


class RateLimitedError(MozardError):
    pass


@dataclass(frozen=True)
class Principal:
    key_id: str
    role: Role


def authenticate(request: Request, settings: ApiSettings) -> Principal:
    header = request.headers.get("x-api-key") or request.headers.get("authorization", "").removeprefix(
        "Bearer "
    )
    if not header:
        raise AuthenticationError("missing API key")
    candidate = digest(header.strip())
    match: ApiKey | None = None
    for key in settings.api_keys:
        if hmac.compare_digest(candidate, key.digest):
            match = key
    if match is None:
        raise AuthenticationError("invalid API key")
    return Principal(key_id=match.digest.hex()[:12], role=match.role)


def require_role(principal: Principal, role: Role) -> None:
    if role is Role.AUDITOR and principal.role is not Role.AUDITOR:
        raise AuthorizationError("this operation requires the auditor role")


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> None:
        now = time.monotonic()
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] > self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            raise RateLimitedError("rate limit exceeded")
        hits.append(now)
        if len(self._hits) > 10_000:
            self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] <= self.window}


def host_authorized(requested: str, server_rules: tuple[HostRule, ...]) -> bool:
    candidate = HostRule.parse(requested)
    if any(rule.pattern == candidate.pattern for rule in server_rules):
        return True
    if candidate.network is None and not candidate.pattern.startswith("*."):
        return any(rule.matches_host(candidate.pattern) for rule in server_rules)
    return False
