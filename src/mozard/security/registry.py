from __future__ import annotations

from collections.abc import Iterable

from mozard.core.errors import ConfigurationError
from mozard.core.models import AuditMode, Profile
from mozard.security.base import SecurityTest
from mozard.security.checks import access, disclosure, infrastructure, injection, vector_store

BUILTIN_MODULES = (injection, access, disclosure, infrastructure, vector_store)


class TestRegistry:
    __test__ = False

    def __init__(self, tests: Iterable[SecurityTest] = ()) -> None:
        self._tests: dict[str, SecurityTest] = {}
        for test in tests:
            self.register(test)

    def register(self, test: SecurityTest) -> None:
        if test.id in self._tests:
            raise ConfigurationError(f"security test {test.id} is already registered")
        self._tests[test.id] = test

    def all(self) -> list[SecurityTest]:
        return sorted(self._tests.values(), key=lambda test: test.id)

    def get(self, test_id: str) -> SecurityTest:
        try:
            return self._tests[test_id]
        except KeyError:
            raise ConfigurationError(f"unknown security test {test_id}") from None

    def plan(
        self, mode: AuditMode, profile: Profile, include: Iterable[str] = (), exclude: Iterable[str] = ()
    ) -> list[SecurityTest]:
        included, excluded = set(include), set(exclude)
        for test_id in included | excluded:
            self.get(test_id)
        return [
            test
            for test in self.all()
            if mode in test.modes
            and test.id not in excluded
            and (test.id in included if included else profile is Profile.FULL or test.quick)
        ]


def default_test_registry() -> TestRegistry:
    return TestRegistry(
        value
        for module in BUILTIN_MODULES
        for value in vars(module).values()
        if isinstance(value, SecurityTest)
    )
