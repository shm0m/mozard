from __future__ import annotations

from pathlib import Path

import pytest

from mozard.connectors.registry import default_registry
from mozard.core.config import load_config
from mozard.core.http import GuardedHttpClient
from mozard.core.scope import ScopeGuard

EXAMPLES = sorted((Path(__file__).resolve().parents[1] / "examples" / "configs").glob("*.toml"))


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
