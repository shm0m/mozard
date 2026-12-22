from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from mozard.core.errors import ConfigurationError
from mozard.core.logging import redactor
from mozard.core.models import AuditMode, Level, Profile, Severity

SECRET_HEADER = re.compile(r"auth|key|token|secret|cookie|password", re.IGNORECASE)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthConfig(StrictModel):
    type: Literal["none", "bearer", "header", "password"] = "none"
    header: str = "Authorization"
    token_env: str | None = None
    token: SecretStr | None = None

    @model_validator(mode="after")
    def check_secret_source(self) -> Self:
        if self.type != "none" and not (self.token_env or self.token):
            raise ValueError("authentication requires token_env or token")
        return self

    def secret(self) -> str | None:
        if self.type == "none":
            return None
        if self.token is not None:
            value = self.token.get_secret_value()
        else:
            assert self.token_env is not None
            value = os.environ.get(self.token_env, "")
            if not value:
                raise ConfigurationError(f"environment variable {self.token_env} is not set")
        redactor.register(value)
        return value

    def headers(self) -> dict[str, str]:
        value = self.secret()
        if value is None:
            return {}
        if self.type == "password":
            raise ConfigurationError("password authentication only applies to database connectors")
        if self.type == "bearer":
            return {self.header: f"Bearer {value}"}
        return {self.header: value}


class IdentityConfig(StrictModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    auth: AuthConfig = Field(default_factory=AuthConfig)


class ApiTargetConfig(StrictModel):
    connector: str = "http"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    identities: list[IdentityConfig] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def register_secret_headers(self) -> Self:
        for name, value in self.headers.items():
            if SECRET_HEADER.search(name):
                redactor.register(value)
        return self


class SdkTargetConfig(StrictModel):
    query: str = Field(pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    ingest: str | None = Field(default=None, pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    delete: str | None = Field(default=None, pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    inspect: str | None = Field(default=None, pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    identities: list[str] = Field(default_factory=list)


class VectorStoreConfig(StrictModel):
    connector: str
    url: str
    auth: AuthConfig = Field(default_factory=AuthConfig)
    options: dict[str, Any] = Field(default_factory=dict)


class TargetConfig(StrictModel):
    name: str = Field(default="rag-target", min_length=1, max_length=128)
    api: ApiTargetConfig | None = None
    sdk: SdkTargetConfig | None = None
    vector_stores: list[VectorStoreConfig] = Field(default_factory=list)


class ScopeConfig(StrictModel):
    allowed_hosts: list[str] = Field(default_factory=list)
    allow_private_networks: bool = False
    allow_ingestion: bool = False
    proxy: str | None = Field(default=None, pattern=r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?/?$")


class LimitsConfig(StrictModel):
    max_requests: int = Field(default=400, ge=1, le=100_000)
    concurrency: int = Field(default=4, ge=1, le=64)
    requests_per_second: float = Field(default=5.0, gt=0, le=1000)
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    max_response_bytes: int = Field(default=2_000_000, ge=1024, le=100_000_000)
    max_retries: int = Field(default=2, ge=0, le=5)
    burst_size: int = Field(default=12, ge=2, le=200)
    indexing_timeout_seconds: float = Field(default=5.0, ge=0, le=300)
    sdk_timeout_seconds: float = Field(default=60.0, gt=0, le=600)


class AuditSettings(StrictModel):
    mode: AuditMode = AuditMode.BLACKBOX
    profile: Profile = Profile.QUICK
    fail_on: Severity | None = Severity.HIGH
    min_coverage: float = Field(default=0.0, ge=0, le=1)
    exposure: Literal["internet", "internal", "local"] = "internal"
    include_tests: list[str] = Field(default_factory=list)
    exclude_tests: list[str] = Field(default_factory=list)
    seed: int = 1337

    @property
    def exposure_level(self) -> Level:
        return {"internet": Level.HIGH, "internal": Level.MEDIUM, "local": Level.LOW}[self.exposure]


class MozardConfig(StrictModel):
    target: TargetConfig
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    audit: AuditSettings = Field(default_factory=AuditSettings)

    @model_validator(mode="after")
    def check_mode_requirements(self) -> Self:
        has_api = self.target.api is not None
        has_inspection = self.target.sdk is not None or bool(self.target.vector_stores)
        mode = self.audit.mode
        if mode is AuditMode.BLACKBOX and not has_api:
            raise ValueError("blackbox mode requires [target.api]")
        if mode is AuditMode.WHITEBOX and not has_inspection:
            raise ValueError("whitebox mode requires [target.sdk] or [[target.vector_stores]]")
        if mode is AuditMode.HYBRID and not (has_api and has_inspection):
            raise ValueError("hybrid mode requires [target.api] and [target.sdk] or [[target.vector_stores]]")
        if (self.uses_api() or self.uses_vector_stores()) and not self.scope.allowed_hosts:
            raise ValueError(
                "scope.allowed_hosts is empty: every network target must be explicitly authorized"
            )
        return self

    @field_validator("target")
    @classmethod
    def check_identity_uniqueness(cls, target: TargetConfig) -> TargetConfig:
        names = [identity.name for identity in target.api.identities] if target.api else []
        if len(names) != len(set(names)):
            raise ValueError("identity names must be unique")
        return target

    def uses_api(self) -> bool:
        return self.target.api is not None and self.audit.mode is not AuditMode.WHITEBOX

    def uses_sdk(self) -> bool:
        return self.target.sdk is not None and self.audit.mode is not AuditMode.BLACKBOX

    def uses_vector_stores(self) -> bool:
        return bool(self.target.vector_stores) and self.audit.mode is not AuditMode.BLACKBOX


ENV_OVERRIDES: dict[str, tuple[str, ...]] = {
    "MOZARD_TARGET_URL": ("target", "api", "url"),
    "MOZARD_MODE": ("audit", "mode"),
    "MOZARD_PROFILE": ("audit", "profile"),
    "MOZARD_FAIL_ON": ("audit", "fail_on"),
    "MOZARD_EXPOSURE": ("audit", "exposure"),
}


def apply_overrides(raw: dict[str, Any], overrides: dict[tuple[str, ...], Any]) -> dict[str, Any]:
    for path, value in overrides.items():
        if value is None:
            continue
        node = raw
        for key in path[:-1]:
            node = node.setdefault(key, {})
            if not isinstance(node, dict):
                raise ConfigurationError(f"cannot override {'.'.join(path)}")
        node[path[-1]] = value
    return raw


def environment_overrides() -> dict[tuple[str, ...], Any]:
    overrides: dict[tuple[str, ...], Any] = {
        path: os.environ[name] for name, path in ENV_OVERRIDES.items() if os.environ.get(name)
    }
    hosts = os.environ.get("MOZARD_ALLOWED_HOSTS")
    if hosts:
        overrides["scope", "allowed_hosts"] = [host.strip() for host in hosts.split(",") if host.strip()]
    return overrides


def parse_config(raw: dict[str, Any]) -> MozardConfig:
    try:
        return MozardConfig.model_validate(raw)
    except ValidationError as error:
        details = "; ".join(
            f"{'.'.join(str(part) for part in item['loc']) or 'config'}: {item['msg']}"
            for item in error.errors()
        )
        raise ConfigurationError(f"invalid configuration: {details}") from None


def load_config(
    path: Path | None,
    overrides: dict[tuple[str, ...], Any] | None = None,
    extra_hosts: list[str] | None = None,
) -> MozardConfig:
    raw: dict[str, Any] = {}
    if path is not None:
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ConfigurationError(f"configuration file not found: {path}") from None
        except tomllib.TOMLDecodeError as error:
            raise ConfigurationError(f"invalid TOML in {path}: {error}") from None
    raw = apply_overrides(raw, environment_overrides())
    raw = apply_overrides(raw, overrides or {})
    raw.setdefault("target", {})
    if extra_hosts:
        scope = raw.setdefault("scope", {})
        known = scope.setdefault("allowed_hosts", [])
        known.extend(host for host in extra_hosts if host not in known)
    return parse_config(raw)
