from __future__ import annotations

from collections.abc import Iterable
from importlib.metadata import entry_points
from typing import Any

from mozard.connectors.registry import ConnectorRegistry, RagConnectorSpec, VectorStoreSpec
from mozard.core.errors import ConfigurationError
from mozard.security.base import SecurityTest
from mozard.security.registry import TestRegistry

CONNECTOR_GROUP = "mozard.connectors"
TEST_GROUP = "mozard.tests"


def _items(value: Any) -> Iterable[Any]:
    if callable(value) and not isinstance(value, RagConnectorSpec | VectorStoreSpec | SecurityTest):
        value = value()
    if isinstance(value, RagConnectorSpec | VectorStoreSpec | SecurityTest):
        return [value]
    if isinstance(value, Iterable):
        return list(value)
    return [value]


def load_plugins(connectors: ConnectorRegistry, tests: TestRegistry) -> list[str]:
    loaded: list[str] = []
    for group in (CONNECTOR_GROUP, TEST_GROUP):
        for entry_point in entry_points(group=group):
            try:
                items = _items(entry_point.load())
            except Exception as error:
                raise ConfigurationError(f"plugin {entry_point.name!r} failed to load: {error}") from error
            for item in items:
                if group == CONNECTOR_GROUP and isinstance(item, RagConnectorSpec | VectorStoreSpec):
                    connectors.register(item)
                elif group == TEST_GROUP and isinstance(item, SecurityTest):
                    tests.register(item)
                else:
                    raise ConfigurationError(
                        f"plugin {entry_point.name!r} in {group} provided an unsupported object {type(item).__name__}"
                    )
            loaded.append(f"{group}:{entry_point.name}")
    return loaded
