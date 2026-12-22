from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from enum import StrEnum

from mozard.core.errors import ConfigurationError
from mozard.persistence.repository import DEFAULT_DATABASE_URL

MIN_KEY_LENGTH = 24


class Role(StrEnum):
    VIEWER = "viewer"
    AUDITOR = "auditor"


@dataclass(frozen=True)
class ApiKey:
    digest: bytes
    role: Role


@dataclass(frozen=True)
class ApiSettings:
    api_keys: tuple[ApiKey, ...]
    allowed_targets: tuple[str, ...]
    allow_private_networks: bool = False
    database_url: str = DEFAULT_DATABASE_URL
    max_concurrent_audits: int = 2
    max_queued_audits: int = 50
    rate_limit_per_minute: int = 120
    env_reference_prefix: str = "MOZARD_SECRET_"

    @classmethod
    def from_env(cls) -> ApiSettings:
        keys = parse_api_keys(os.environ.get("MOZARD_API_KEYS", ""))
        targets = tuple(
            item.strip() for item in os.environ.get("MOZARD_ALLOWED_TARGETS", "").split(",") if item.strip()
        )
        if not targets:
            raise ConfigurationError("MOZARD_ALLOWED_TARGETS must list the hosts the API may audit")
        return cls(
            api_keys=keys,
            allowed_targets=targets,
            allow_private_networks=os.environ.get("MOZARD_ALLOW_PRIVATE", "false").lower() == "true",
            database_url=os.environ.get("MOZARD_DATABASE_URL", DEFAULT_DATABASE_URL),
            max_concurrent_audits=positive_integer("MOZARD_MAX_CONCURRENT_AUDITS", 2),
            max_queued_audits=positive_integer("MOZARD_MAX_QUEUED_AUDITS", 50),
            rate_limit_per_minute=positive_integer("MOZARD_RATE_LIMIT_PER_MINUTE", 120),
        )


def positive_integer(variable: str, default: int) -> int:
    raw = os.environ.get(variable, str(default))
    if not raw.isdecimal() or int(raw) == 0:
        raise ConfigurationError(f"{variable} must be a positive integer")
    return int(raw)


def digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()


def parse_api_keys(raw: str) -> tuple[ApiKey, ...]:
    keys = []
    for entry in filter(None, (item.strip() for item in raw.split(","))):
        role, separator, key = entry.partition(":")
        if not separator or role not in Role.__members__.values():
            raise ConfigurationError(
                "MOZARD_API_KEYS entries must look like 'auditor:<key>' or 'viewer:<key>'"
            )
        if len(key) < MIN_KEY_LENGTH:
            raise ConfigurationError(f"API keys must contain at least {MIN_KEY_LENGTH} characters")
        keys.append(ApiKey(digest(key), Role(role)))
    if not keys:
        raise ConfigurationError("MOZARD_API_KEYS is empty: the API refuses to start without authentication")
    return tuple(keys)
