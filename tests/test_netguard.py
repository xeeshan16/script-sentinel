from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import threading
from collections.abc import Iterable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpcore
import httpx
import pytest
import trustme
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel import scanner, sites, webhooks
from script_sentinel.config import Settings
from script_sentinel.db.models import ScanTrigger, ScriptFetchOutcome
from script_sentinel.fetch import PageFetcher
from script_sentinel.netguard import (
    AddressGuard,
    BlockedAddressError,
    GuardedBackend,
    is_public_address,
    parse_networks,
)
from script_sentinel.webhooks import HttpSender
from tests.conftest import FixtureSite

LOOPBACK = parse_networks(["127.0.0.0/8"])


def resolver_for(table: dict[str, list[str]]) -> Any:
    async def resolve(host: str, port: int) -> list[str]:
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return table[host]

    return resolve


# Which addresses are public


@pytest.mark.parametrize(
    "address",
    ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"],
)
def test_public_addresses(address: str) -> None:
    assert is_public_address(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",
        "127.1.2.3",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # carrier-grade NAT
        "0.0.0.0",
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "192.0.2.10",  # documentation
        "198.18.0.1",  # benchmarking
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:10.0.0.1",
        "64:ff9b::a9fe:a9fe",  # NAT64 of 169.254.169.254
        "2002:7f00:1::",  # 6to4 of 127.0.0.1
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",  # Teredo with client 10.0.0.1
    ],
)
def test_non_public_addresses(address: str) -> None:
    assert not is_public_address(ipaddress.ip_address(address))


def test_nat64_of_a_public_address_is_public() -> None:
    assert is_public_address(ipaddress.ip_address("64:ff9b::808:808"))


def test_parse_networks() -> None:
    assert parse_networks(["10.0.0.0/8", " 192.168.1.7 ", "", "fd00::/8"]) == (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("192.168.1.7/32"),
        ipaddress.ip_network("fd00::/8"),
    )
    assert parse_networks(["10.1.2.3/8"]) == (ipaddress.ip_network("10.0.0.0/8"),)
    with pytest.raises(ValueError, match="'intranet'"):
        parse_networks(["10.0.0.0/8", "intranet"])


def test_allowed_networks_open_a_hole() -> None:
    guard = AddressGuard(allowed=parse_networks(["10.0.0.0/8"]))
    assert guard.permits(ipaddress.ip_address("10.1.2.3"))
    assert guard.permits(ipaddress.ip_address("::ffff:10.1.2.3"))
    assert guard.permits(ipaddress.ip_address("8.8.8.8"))
    assert not guard.permits(ipaddress.ip_address("192.168.1.1"))
    assert not guard.permits(ipaddress.ip_address("127.0.0.1"))
    assert guard.refused(["10.0.0.1", "8.8.8.8", "fe80::1%eth0", "bogus", "::1"]) == [
        "fe80::1%eth0",
        "bogus",
        "::1",
    ]


# Resolution


async def test_resolve_checks_every_address() -> None:
    guard = AddressGuard(
        resolver=resolver_for(
            {
                "cdn.example": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
                "mixed.example": ["93.184.216.34", "10.0.0.7"],
                "rebind.example": ["169.254.169.254"],
                "empty.example": [],
            }
        )
    )
    assert await guard.resolve("cdn.example", 443) == [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ]
    with pytest.raises(BlockedAddressError, match=r"mixed\.example.*10\.0\.0\.7"):
        await guard.resolve("mixed.example", 443)
    with pytest.raises(BlockedAddressError, match=r"169\.254\.169\.254"):
        await guard.resolve("rebind.example", 80)
    with pytest.raises(httpcore.ConnectError, match="no addresses"):
        await guard.resolve("empty.example", 80)
    with pytest.raises(httpcore.ConnectError, match=r"could not resolve nowhere\.example"):
        await guard.resolve("nowhere.example", 80)


async def test_resolve_times_out() -> None:
    async def slow(host: str, port: int) -> list[str]:
        await asyncio.sleep(5)
        return ["93.184.216.34"]

    with pytest.raises(httpcore.ConnectTimeout):
        await AddressGuard(resolver=slow).resolve("slow.example", 80, timeout=0.01)


async def test_the_system_resolver_sees_through_localhost() -> None:
    with pytest.raises(BlockedAddressError, match="localhost"):
        await AddressGuard().resolve("localhost", 80)
    assert await AddressGuard(allowed=LOOPBACK).resolve("127.0.0.1", 80) == ["127.0.0.1"]


# The backend connects to the address it checked


class RecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, failing: Iterable[str] = ()) -> None:
        self.calls: list[tuple[str, int]] = []
        self.slept: list[float] = []
        self.failing = set(failing)

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.calls.append((host, port))
        if host in self.failing:
            raise httpcore.ConnectError(f"connection refused by {host}")
        return httpcore.AsyncMockStream([])

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:  # pragma: no cover - never reached
        raise AssertionError

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)


async def test_backend_connects_to_the_checked_address_not_the_name() -> None:
    inner = RecordingBackend(failing=["93.184.216.34"])
    guard = AddressGuard(
        resolver=resolver_for(
            {"cdn.example": ["93.184.216.34", "93.184.216.35"], "inside.example": ["10.0.0.1"]}
        )
    )
    backend = GuardedBackend(guard, inner)
    await backend.connect_tcp("cdn.example", 443)
    # The first address refused the connection, so the second was tried; the name itself
    # never reached the inner backend, so it can't be resolved a second time.
    assert inner.calls == [("93.184.216.34", 443), ("93.184.216.35", 443)]

    with pytest.raises(BlockedAddressError):
        await backend.connect_tcp("inside.example", 80)
    assert len(inner.calls) == 2

    inner.failing.add("93.184.216.35")
    with pytest.raises(httpcore.ConnectError, match=r"93\.184\.216\.35"):
        await backend.connect_tcp("cdn.example", 443)

    with pytest.raises(httpcore.ConnectError, match="unix sockets"):
        await backend.connect_unix_socket("/var/run/docker.sock")
    await backend.sleep(0.5)
    assert inner.slept == [0.5]


# TLS still checks the certificate against the URL's host


@pytest.fixture
def tls_server() -> Iterator[tuple[int, trustme.CA]]:
    ca = trustme.CA()
    cert = ca.issue_cert("shop.sentinel.test")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(context)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.daemon = True
    thread.start()
    try:
        yield server.server_address[1], ca
    finally:
        server.shutdown()
        server.server_close()


async def test_tls_verifies_the_host_name_while_connecting_to_the_checked_address(
    tls_server: tuple[int, trustme.CA],
) -> None:
    port, ca = tls_server
    client_context = ssl.create_default_context()
    ca.configure_trust(client_context)
    guard = AddressGuard(
        allowed=LOOPBACK,
        resolver=resolver_for(
            {"shop.sentinel.test": ["127.0.0.1"], "other.sentinel.test": ["127.0.0.1"]}
        ),
    )
    async with httpx.AsyncClient(transport=guard.transport(verify=client_context)) as client:
        response = await client.get(f"https://shop.sentinel.test:{port}/")
        assert (response.status_code, response.text) == (200, "ok")
        # Same address, but the certificate isn't for this name: the handshake fails.
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            await client.get(f"https://other.sentinel.test:{port}/")


# Script downloads


async def test_script_downloads_off_the_site_are_guarded(
    fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    fixture_site.set("/js/app.js", "app();", content_type="text/javascript")
    fixture_site.set("/js/moved.js", "", 302, location=cdn.url("/widget.js"))
    cdn.set("/widget.js", "widget();", content_type="text/javascript")
    trusted = [fixture_site.origin]

    async with PageFetcher(address_guard=AddressGuard()) as fetcher:
        blocked = await fetcher.fetch_script(cdn.url("/widget.js"), trusted_origins=trusted)
        assert blocked.outcome is ScriptFetchOutcome.FETCH_ERROR
        assert blocked.error is not None
        assert "non-public address (127.0.0.1)" in blocked.error
        assert cdn.paths() == []

        # The site's own origins are exempt, like the pages on them...
        own = await fetcher.fetch_script(fixture_site.url("/js/app.js"), trusted_origins=trusted)
        assert own.outcome is ScriptFetchOutcome.OK
        assert own.body == b"app();"

        # ...but a redirect off them goes through the guard.
        moved = await fetcher.fetch_script(
            fixture_site.url("/js/moved.js"), trusted_origins=trusted
        )
        assert moved.outcome is ScriptFetchOutcome.FETCH_ERROR
        assert moved.redirects == [cdn.url("/widget.js")]
        assert moved.error is not None
        assert "non-public address" in moved.error
        assert cdn.paths() == []

    async with PageFetcher(address_guard=AddressGuard(allowed=LOOPBACK)) as fetcher:
        allowed = await fetcher.fetch_script(cdn.url("/widget.js"))
        assert allowed.outcome is ScriptFetchOutcome.OK
        assert allowed.body == b"widget();"

    # Without a guard nothing changes.
    async with PageFetcher() as fetcher:
        assert (await fetcher.fetch_script(cdn.url("/widget.js"))).outcome is (
            ScriptFetchOutcome.OK
        )


async def test_a_scan_with_the_guard_keeps_first_party_scripts(
    session: AsyncSession, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    fixture_site.page(
        "/",
        f'<script src="/js/app.js"></script><script src="{cdn.url("/widget.js")}"></script>',
    )
    fixture_site.set("/js/app.js", "app();", content_type="text/javascript")
    cdn.set("/widget.js", "widget();", content_type="text/javascript")
    await sites.create_site(
        session,
        name="shop",
        allowed_origins=[fixture_site.origin],
        scan_interval_hours=24,
        respect_robots=False,
    )
    await sites.add_page(session, "shop", url=fixture_site.url("/"))

    async with PageFetcher(address_guard=AddressGuard()) as fetcher:
        scan = await scanner.scan_site(session, "shop", fetcher, trigger=ScanTrigger.CLI)
    assert (scan.scripts_fetched, scan.scripts_fetch_failed) == (1, 1)
    detailed, _ = await scanner.get_scan(session, scan.id)
    outcomes = {f.url: (f.outcome, f.error) for f in detailed.script_fetches}
    assert outcomes[fixture_site.url("/js/app.js")] == (ScriptFetchOutcome.OK, None)
    outcome, error = outcomes[cdn.url("/widget.js")]
    assert outcome is ScriptFetchOutcome.FETCH_ERROR
    assert error is not None
    assert "non-public address" in error
    assert cdn.paths() == []


# Webhooks


async def test_webhook_delivery_to_a_private_address_is_refused(cdn: FixtureSite) -> None:
    sender = HttpSender(timeout_seconds=5, address_guard=AddressGuard())
    try:
        result = await sender.send(cdn.url("/hook"), b"{}", {"content-type": "application/json"})
    finally:
        await sender.aclose()
    assert result.status_code is None
    assert result.error is not None
    assert "non-public address (127.0.0.1)" in result.error
    assert cdn.paths() == []


async def test_webhook_destinations_are_checked_when_registered() -> None:
    guard = AddressGuard(
        allowed=parse_networks(["10.20.0.0/16"]),
        resolver=resolver_for(
            {
                "hooks.example": ["93.184.216.34"],
                "metadata.example": ["169.254.169.254"],
                "internal.example": ["10.20.1.5"],
                "127.0.0.1": ["127.0.0.1"],
            }
        ),
    )
    await webhooks.check_destination("https://hooks.example/a", guard)
    await webhooks.check_destination("http://internal.example:8080/a", guard)  # allowlisted
    # A host that doesn't resolve yet is accepted: every delivery is checked again.
    await webhooks.check_destination("https://nowhere.example/a", guard)
    for url in ("http://metadata.example/latest", "http://127.0.0.1:9/hook"):
        with pytest.raises(sites.ValidationError, match=r"webhook URL refused: .*non-public"):
            await webhooks.check_destination(url, guard)
    await webhooks.check_destination("http://127.0.0.1:9/hook", None)  # guard off


async def test_webhook_resolution_uses_the_urls_port() -> None:
    seen: list[tuple[str, int]] = []

    async def record(host: str, port: int) -> list[str]:
        seen.append((host, port))
        return ["93.184.216.34"]

    guard = AddressGuard(resolver=record)
    for url in (
        "https://a.example/",
        "http://b.example/",
        "https://c.example:8443/",
        "http://[2001:db8::1]:81/",
    ):
        await webhooks.check_destination(url, guard)
    assert seen == [("a.example", 443), ("b.example", 80), ("c.example", 8443), ("2001:db8::1", 81)]


async def test_registering_a_webhook_on_a_private_address_is_refused(
    session: AsyncSession,
) -> None:
    guard = AddressGuard(
        resolver=resolver_for({"hooks.example": ["93.184.216.34"], "127.0.0.1": ["127.0.0.1"]})
    )
    with pytest.raises(sites.ValidationError, match=r"non-public address \(127\.0\.0\.1\)"):
        await webhooks.create_webhook(
            session, name="local", url="http://127.0.0.1:9/hook", address_guard=guard
        )
    hook = await webhooks.create_webhook(
        session, name="ops", url="https://hooks.example/a", address_guard=guard
    )
    with pytest.raises(sites.ValidationError, match="webhook URL refused"):
        await webhooks.update_webhook(
            session, "ops", url="http://127.0.0.1:9/hook", address_guard=guard
        )
    assert hook.url == "https://hooks.example/a"
    # Other changes don't resolve anything.
    updated = await webhooks.update_webhook(session, "ops", enabled=False, address_guard=guard)
    assert updated.enabled is False
    # Without a guard, nothing is resolved (the local demo registers a loopback receiver).
    await webhooks.create_webhook(session, name="demo", url="http://127.0.0.1:9/hook")


# Settings


def test_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().address_guard() is None
    monkeypatch.setenv("SENTINEL_BLOCK_PRIVATE_ADDRESSES", "true")
    assert Settings().address_guard() == AddressGuard()
    monkeypatch.setenv("SENTINEL_PRIVATE_ADDRESS_ALLOWLIST", "10.20.0.0/16, fd00::/8")
    guard = Settings().address_guard()
    assert guard is not None
    assert guard.allowed == parse_networks(["10.20.0.0/16", "fd00::/8"])
    monkeypatch.setenv("SENTINEL_PRIVATE_ADDRESS_ALLOWLIST", "10.20.0.0/16,intranet")
    with pytest.raises(ValidationError, match="intranet"):
        Settings()
