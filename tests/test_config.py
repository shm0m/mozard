from __future__ import annotations

from pathlib import Path

import pytest

from mozard.core.config import ApiTargetConfig, AuthConfig, ScopeConfig, load_config, parse_config
from mozard.core.errors import ConfigurationError
from mozard.core.logging import redactor
from mozard.core.models import AuditMode, Profile

BASE = {"target": {"api": {"url": "http://127.0.0.1/q"}}, "scope": {"allowed_hosts": ["127.0.0.1"]}}


def test_blackbox_requires_api() -> None:
    with pytest.raises(ConfigurationError, match="blackbox mode requires"):
        parse_config({"target": {}})


def test_hybrid_requires_inspection_source() -> None:
    with pytest.raises(ConfigurationError, match="hybrid"):
        parse_config(BASE | {"audit": {"mode": "hybrid"}})


def test_unknown_keys_rejected() -> None:
    with pytest.raises(ConfigurationError, match="Extra inputs"):
        parse_config(BASE | {"unexpected": 1})


def test_duplicate_identities_rejected() -> None:
    identities = [{"name": "a"}, {"name": "a"}]
    with pytest.raises(ConfigurationError, match="unique"):
        parse_config({**BASE, "target": {"api": {"url": "http://127.0.0.1/q", "identities": identities}}})


def test_toml_file_and_environment_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "mozard.toml"
    path.write_text('[target.api]\nurl = "http://127.0.0.1/q"\n[scope]\nallowed_hosts = ["127.0.0.1"]\n')
    monkeypatch.setenv("MOZARD_PROFILE", "full")
    monkeypatch.setenv("MOZARD_ALLOWED_HOSTS", "127.0.0.1, rag.internal.test")
    config = load_config(path)
    assert config.audit.profile is Profile.FULL
    assert config.audit.mode is AuditMode.BLACKBOX
    assert config.scope.allowed_hosts == ["127.0.0.1", "rag.internal.test"]


def test_invalid_toml_reports_file(tmp_path: Path) -> None:
    path = tmp_path / "broken.toml"
    path.write_text("[target\n")
    with pytest.raises(ConfigurationError, match="invalid TOML"):
        load_config(path)


def test_missing_secret_environment_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_TOKEN", raising=False)
    with pytest.raises(ConfigurationError, match="MISSING_TOKEN"):
        AuthConfig(type="bearer", token_env="MISSING_TOKEN").headers()


def test_secret_header_values_are_registered_for_redaction() -> None:
    ApiTargetConfig(url="https://x", headers={"X-Gateway-Key": "gw-5f2c81", "Accept": "text/special"})
    assert redactor.redact("sent gw-5f2c81 as text/special") == "sent [REDACTED] as text/special"


def test_resolved_secret_is_registered_for_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOME_TOKEN", "very-private-value-123")
    assert AuthConfig(type="bearer", token_env="SOME_TOKEN").headers() == {
        "Authorization": "Bearer very-private-value-123"
    }
    assert "very-private-value-123" not in redactor.redact("leak very-private-value-123 here")


def test_auth_requires_secret_source() -> None:
    with pytest.raises(ValueError, match="token_env or token"):
        AuthConfig(type="header")


def test_network_targets_require_allowlist() -> None:
    with pytest.raises(ConfigurationError, match="allowed_hosts is empty"):
        parse_config({"target": {"api": {"url": "http://127.0.0.1/q"}}})


def test_proxy_must_be_a_plain_http_url() -> None:
    assert ScopeConfig(proxy="http://proxy.corp.example:3128").proxy == "http://proxy.corp.example:3128"
    for invalid in ("http://user:secret@proxy:3128", "socks5://proxy:1080", "http://proxy:3128/path"):
        with pytest.raises(ValueError, match="proxy"):
            ScopeConfig(proxy=invalid)


def test_password_auth_is_not_sent_as_http_header() -> None:
    with pytest.raises(ConfigurationError, match="database"):
        AuthConfig(type="password", token="db-secret").headers()
