from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from mozard.core.errors import ScopeViolationError

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

ALWAYS_BLOCKED = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("192.0.0.192/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
)
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})
HOSTNAME = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*")


def destinations(address: IpAddress) -> tuple[IpAddress, ...]:
    if isinstance(address, ipaddress.IPv4Address):
        return (address,)
    if address.ipv4_mapped is not None:
        return (address.ipv4_mapped,)
    if address.sixtofour is not None:
        return (address, address.sixtofour)
    if address in NAT64_PREFIX:
        return (address, ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return (address,)


def is_loopback_host(host: str) -> bool:
    if host.lower() in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def authorized_hosts(host: str) -> list[str]:
    return list(dict.fromkeys([host, "127.0.0.1", "::1"])) if is_loopback_host(host) else [host]


@dataclass(frozen=True)
class HostRule:
    pattern: str
    network: IpNetwork | None = None

    @classmethod
    def parse(cls, raw: str) -> HostRule:
        value = raw.strip().lower().rstrip(".")
        if "/" in value or _looks_like_ip(value):
            try:
                return cls(value, ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise ScopeViolationError(f"invalid network in scope: {raw!r}") from None
        domain = value.removeprefix("*.")
        wildcard = domain != value
        if not HOSTNAME.fullmatch(domain) or (wildcard and "." not in domain):
            raise ScopeViolationError(f"invalid scope entry: {raw!r}")
        return cls(value)

    def matches_host(self, host: str) -> bool:
        if self.network is not None:
            return _looks_like_ip(host) and ipaddress.ip_address(host) in self.network
        if self.pattern.startswith("*."):
            return host.endswith(self.pattern[1:])
        return host == self.pattern

    def matches_address(self, address: IpAddress) -> bool:
        return self.network is not None and address in self.network


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


WEB_SCHEMES = frozenset({"http", "https"})
POSTGRES_SCHEMES = frozenset({"postgresql", "postgres"})
DEFAULT_PORTS = {"http": 80, "https": 443, "postgresql": 5432, "postgres": 5432}


@dataclass
class ScopeGuard:
    rules: tuple[HostRule, ...]
    allow_private_networks: bool = False
    _verified: dict[tuple[str, int], tuple[IpAddress, ...]] = field(default_factory=dict)

    @classmethod
    def from_hosts(cls, hosts: Iterable[str], allow_private_networks: bool = False) -> ScopeGuard:
        return cls(tuple(HostRule.parse(host) for host in hosts), allow_private_networks)

    def check_url_syntax(self, url: str, schemes: frozenset[str] = WEB_SCHEMES) -> tuple[str, int]:
        parts = urlsplit(url)
        if parts.scheme not in schemes:
            raise ScopeViolationError(f"unsupported scheme in {url!r}: allowed schemes are {sorted(schemes)}")
        if parts.username or parts.password:
            raise ScopeViolationError("credentials embedded in URLs are forbidden")
        host = (parts.hostname or "").rstrip(".").lower()
        if not host:
            raise ScopeViolationError(f"missing host in {url!r}")
        try:
            port = parts.port or DEFAULT_PORTS[parts.scheme]
        except ValueError:
            raise ScopeViolationError(f"invalid port in {url!r}") from None
        if not any(rule.matches_host(host) for rule in self.rules):
            raise ScopeViolationError(f"host {host!r} is outside the authorized scope")
        return host, port

    async def check(self, url: str, schemes: frozenset[str] = WEB_SCHEMES) -> tuple[IpAddress, ...]:
        host, port = self.check_url_syntax(url, schemes)
        if (host, port) in self._verified:
            return self._verified[host, port]
        addresses = await self._resolve(host, port)
        for address in addresses:
            self._check_address(host, address)
        self._verified[host, port] = addresses
        return addresses

    def verified_addresses(self, host: str, port: int) -> tuple[IpAddress, ...]:
        addresses = self._verified.get((host.rstrip(".").lower(), port))
        if not addresses:
            raise ScopeViolationError(f"connection to unverified destination {host}:{port} refused")
        return addresses

    def _check_address(self, host: str, address: IpAddress) -> None:
        reached = destinations(address)
        if any(destination in network for destination in reached for network in ALWAYS_BLOCKED):
            raise ScopeViolationError(
                f"{host} resolves to {address}, a forbidden metadata or link-local range"
            )
        if all(destination.is_global for destination in reached):
            return
        explicitly_allowed = any(rule.matches_address(address) for rule in self.rules)
        if not (self.allow_private_networks or explicitly_allowed):
            raise ScopeViolationError(
                f"{host} resolves to non-public address {address}; set scope.allow_private_networks "
                "or list the network explicitly"
            )

    async def _resolve(self, host: str, port: int) -> tuple[IpAddress, ...]:
        if _looks_like_ip(host):
            return (ipaddress.ip_address(host),)
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise ScopeViolationError(f"cannot resolve {host}: {error.strerror}") from None
        return tuple({ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in infos})
