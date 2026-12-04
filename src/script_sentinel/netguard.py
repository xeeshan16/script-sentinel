"""Refusing outbound connections to private, loopback and other non-public addresses.

A page decides which script URLs the scanner downloads, and a webhook's URL decides where
the worker posts. Either can point at ``http://169.254.169.254/`` (a cloud metadata
service), ``http://localhost:6379/`` or a host on the internal network. With
``SENTINEL_BLOCK_PRIVATE_ADDRESSES`` on, those connections are refused.

The check sits in the connection itself, not in front of it: an :class:`AddressGuard`
transport resolves the host, refuses the connection if any address it resolves to is not
public (unless a configured network allows it), and then connects to the address it
checked. Checking a name and letting the HTTP client resolve it again would leave a gap
for DNS rebinding, where the second answer differs from the first. TLS still verifies the
certificate against the host name, because the TLS layer is given the URL's host, not the
address.

Addresses that embed an IPv4 address (IPv4-mapped, NAT64, 6to4 and Teredo) are judged by
the IPv4 address inside them, so ``::ffff:127.0.0.1`` is loopback, as it is to the kernel.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpcore
import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str, int], Awaitable[list[str]]]

_NAT64 = (
    ipaddress.IPv6Network("64:ff9b::/96"),  # RFC 6052 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # RFC 8215 local-use prefix
)


class BlockedAddressError(httpcore.ConnectError):
    """A connection was refused because the host resolves to a non-public address."""


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if any(address in prefix for prefix in _NAT64):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        return address.teredo[1]  # the client's address
    return None


def is_public_address(address: IPAddress) -> bool:
    """Whether ``address`` is globally reachable unicast (judged by any embedded IPv4)."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id:
            return False
        embedded = _embedded_ipv4(address)
        if embedded is not None:
            return is_public_address(embedded)
    return address.is_global and not address.is_multicast


def parse_networks(values: Iterable[str]) -> tuple[IPNetwork, ...]:
    """Parse CIDRs (or single addresses); raises ``ValueError`` naming the bad entry."""
    networks: list[IPNetwork] = []
    for raw in values:
        value = raw.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise ValueError(f"not an IP network: {value!r}") from exc
    return tuple(networks)


async def _system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


@dataclass(frozen=True, slots=True)
class AddressGuard:
    """Which addresses outbound connections may reach: public ones, plus ``allowed``."""

    allowed: tuple[IPNetwork, ...] = ()
    resolver: Resolver = field(default=_system_resolver, compare=False, repr=False)

    def permits(self, address: IPAddress) -> bool:
        if is_public_address(address):
            return True
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return any(address in network for network in self.allowed)

    def refused(self, addresses: Sequence[str]) -> list[str]:
        """The addresses in ``addresses`` this guard refuses (unparseable ones included)."""
        refused: list[str] = []
        for raw in addresses:
            try:
                address = ipaddress.ip_address(raw.split("%", 1)[0])
            except ValueError:
                refused.append(raw)
                continue
            if "%" in raw or not self.permits(address):
                refused.append(raw)
        return refused

    async def resolve(self, host: str, port: int, timeout: float | None = None) -> list[str]:
        """Resolve ``host`` and check every address; raises :class:`BlockedAddressError`.

        Every address must pass, not just the first: a name that resolves to a public and
        a private address could otherwise be raced into the private one.
        """
        try:
            async with asyncio.timeout(timeout):
                addresses = await self.resolver(host, port)
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"resolving {host} timed out") from exc
        except OSError as exc:
            raise httpcore.ConnectError(f"could not resolve {host}: {exc}") from exc
        if not addresses:
            raise httpcore.ConnectError(f"could not resolve {host}: no addresses")
        refused = self.refused(addresses)
        if refused:
            raise BlockedAddressError(
                f"refused to connect to {host}: it resolves to a non-public address "
                f"({', '.join(refused[:3])}); allow it with SENTINEL_PRIVATE_ADDRESS_ALLOWLIST"
            )
        return addresses

    def transport(self, **kwargs: Any) -> httpx.AsyncHTTPTransport:
        """An httpx transport whose every TCP connection goes through this guard."""
        transport = httpx.AsyncHTTPTransport(**kwargs)
        pool = transport._pool
        inner = getattr(pool, "_network_backend", None)
        if not isinstance(inner, httpcore.AsyncNetworkBackend):  # pragma: no cover
            raise RuntimeError("this httpcore version can't take a guarded network backend")
        pool._network_backend = GuardedBackend(self, inner)
        return transport


class GuardedBackend(httpcore.AsyncNetworkBackend):
    """A network backend that connects only to addresses its guard checked."""

    def __init__(self, guard: AddressGuard, inner: httpcore.AsyncNetworkBackend) -> None:
        self._guard = guard
        self._inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        addresses = await self._guard.resolve(host, port, timeout)
        last: Exception | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        assert last is not None
        raise last

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)
