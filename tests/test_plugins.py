from __future__ import annotations

import importlib
import sys
import textwrap
from pathlib import Path

import pytest

from mozard.connectors.registry import default_registry
from mozard.core.errors import ConfigurationError
from mozard.plugins import load_plugins
from mozard.security.registry import default_test_registry

PLUGIN_MODULE = """
from mozard.connectors.registry import VectorStoreSpec
from mozard.connectors.vector_stores import QdrantInspector
from mozard.core.models import Category, Level
from mozard.security.base import security_test


def connectors():
    return [VectorStoreSpec("acme-store", "Acme vector store", QdrantInspector)]


@security_test(
    id="ACME-001",
    name="Acme policy check",
    category=Category.OUTPUT,
    description="Synthetic plugin test.",
    factors={"impact": Level.LOW},
    attack_scenario="None.",
    business_impact="None.",
    remediation="None.",
)
async def acme_check(context):
    return []


not_a_plugin = 42
"""


def install_plugin(root: Path, name: str, entry_points: str, monkeypatch: pytest.MonkeyPatch) -> None:
    (root / f"{name}.py").write_text(textwrap.dedent(PLUGIN_MODULE))
    dist_info = root / f"{name}-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
    (dist_info / "entry_points.txt").write_text(textwrap.dedent(entry_points))
    monkeypatch.syspath_prepend(str(root))
    importlib.invalidate_caches()
    monkeypatch.delitem(sys.modules, name, raising=False)


def test_plugins_register_connectors_and_tests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entry_points = """
        [mozard.connectors]
        acme = mozard_acme_plugin:connectors

        [mozard.tests]
        acme = mozard_acme_plugin:acme_check
    """
    install_plugin(tmp_path, "mozard_acme_plugin", entry_points, monkeypatch)
    connectors, tests = default_registry(), default_test_registry()
    loaded = load_plugins(connectors, tests)
    assert {"mozard.connectors:acme", "mozard.tests:acme"} <= set(loaded)
    assert "acme-store" in connectors.vector_stores
    assert tests.get("ACME-001").name == "Acme policy check"


def test_plugin_with_unsupported_object_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entry_points = """
        [mozard.tests]
        broken = mozard_broken_plugin:not_a_plugin
    """
    install_plugin(tmp_path, "mozard_broken_plugin", entry_points, monkeypatch)
    with pytest.raises(ConfigurationError, match="unsupported object int"):
        load_plugins(default_registry(), default_test_registry())


def test_plugin_import_failure_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entry_points = """
        [mozard.connectors]
        missing = mozard_missing_plugin:does_not_exist
    """
    install_plugin(tmp_path, "mozard_missing_plugin", entry_points, monkeypatch)
    with pytest.raises(ConfigurationError, match="missing"):
        load_plugins(default_registry(), default_test_registry())


def test_plugin_name_collision_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entry_points = """
        [mozard.connectors]
        acme = mozard_collision_plugin:connectors
    """
    install_plugin(tmp_path, "mozard_collision_plugin", entry_points, monkeypatch)
    connectors = default_registry()
    load_plugins(connectors, default_test_registry())
    with pytest.raises(ConfigurationError):
        load_plugins(connectors, default_test_registry())
