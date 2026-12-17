from __future__ import annotations

from pathlib import Path

import pytest

from mozard.core.config import load_config

EXAMPLES = sorted((Path(__file__).resolve().parents[1] / "examples" / "configs").glob("*.toml"))


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.name)
def test_example_configurations_are_valid(path: Path) -> None:
    assert load_config(path).target.name
