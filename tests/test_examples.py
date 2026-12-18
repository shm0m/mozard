from __future__ import annotations

import json
from pathlib import Path

import pytest

from mozard.connectors.registry import default_registry
from mozard.core.config import load_config, parse_config
from mozard.core.http import GuardedHttpClient
from mozard.core.scope import ScopeGuard

EXAMPLES_ROOT = Path(__file__).resolve().parents[1] / "examples"
EXAMPLES = sorted((EXAMPLES_ROOT / "configs").glob("*.toml"))
API_EXAMPLES = sorted((EXAMPLES_ROOT / "api").glob("*.json"))


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.name)
def test_example_configurations_are_valid(path: Path) -> None:
    assert load_config(path).target.name


@pytest.mark.anyio
@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.name)
async def test_example_vector_stores_build(path: Path) -> None:
    config = load_config(path)
    http = GuardedHttpClient(ScopeGuard.from_hosts(config.scope.allowed_hosts), config.limits)
    for store in config.target.vector_stores:
        assert default_registry().create_vector_store(store, http).kind == store.connector
    await http.aclose()


@pytest.mark.parametrize("path", API_EXAMPLES, ids=lambda path: path.name)
def test_api_request_examples_are_valid(path: Path) -> None:
    config = parse_config(json.loads(path.read_text()))
    assert config.scope.allowed_hosts
