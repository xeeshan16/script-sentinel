"""Rate limits shared through the database (SENTINEL_LIMIT_STORE=database)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from typer.testing import CliRunner

from script_sentinel import limitstore
from script_sentinel.app import create_app
from script_sentinel.cli import app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.limitstore import (
    SharedBuckets,
    SharedFailureThrottle,
    SharedRateLimiter,
)
from script_sentinel.worker import build_worker


class Clock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
async def sessionmaker(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(database_url)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


class Spy(SharedBuckets):
    """Counts the round trips, and can be told to fail like an unreachable database."""

    def __init__(self, inner: SharedBuckets) -> None:
        self.inner = inner
        self.calls: dict[str, int] = {"take": 0, "charge": 0, "peek": 0}
        self.down = False

    def _call(self, name: str) -> None:
        self.calls[name] += 1
        if self.down:
            raise ConnectionRefusedError("database unreachable")

    async def take(self, *args: Any, **kwargs: Any) -> tuple[int, float]:
        self._call("take")
        return await self.inner.take(*args, **kwargs)

    async def charge(self, *args: Any, **kwargs: Any) -> float:
        self._call("charge")
        return await self.inner.charge(*args, **kwargs)

    async def peek(self, *args: Any, **kwargs: Any) -> float:
        self._call("peek")
        return await self.inner.peek(*args, **kwargs)


def _errors(limit: str) -> float:
    return REGISTRY.get_sample_value("sentinel_limit_store_errors_total", {"limit": limit}) or 0.0


# --- The bucket operations ----------------------------------------------------------------


async def test_take_grants_up_to_want_and_refuses_without_taking(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    db_clock = Clock()
    buckets = SharedBuckets(sessionmaker, clock=db_clock)
    kw: dict[str, Any] = {"rate": 2.0, "burst": 10}
    # A missing bucket starts full: the whole lease is granted.
    assert await buckets.take("csp", "shop", need=1, want=4, **kw) == (4, 0.0)
    assert await buckets.take("csp", "shop", need=1, want=4, **kw) == (4, 0.0)
    # Only two are left: a grant can be smaller than want, but never smaller than need.
    assert await buckets.take("csp", "shop", need=1, want=4, **kw) == (2, 0.0)
    granted, wait = await buckets.take("csp", "shop", need=3, want=4, **kw)
    assert granted == 0
    assert wait == pytest.approx(1.5)  # three tokens at two a second
    # The refusal took nothing: 1.5 s later there are exactly three.
    db_clock.now += 1.5
    assert await buckets.take("csp", "shop", need=3, want=3, **kw) == (3, 0.0)
    # Other keys and scopes are other buckets.
    assert await buckets.take("csp", "blog", need=10, want=10, **kw) == (10, 0.0)
    assert await buckets.take("auth", "shop", need=10, want=10, **kw) == (10, 0.0)
    # Refills stop at the burst.
    db_clock.now += 3600
    assert await buckets.take("csp", "shop", need=1, want=10, **kw) == (10, 0.0)


@pytest.mark.parametrize(("need", "want"), [(0, 1), (2, 1), (1, 11)])
async def test_take_checks_its_amounts(
    sessionmaker: async_sessionmaker[AsyncSession], need: int, want: int
) -> None:
    with pytest.raises(ValueError, match="need"):
        await SharedBuckets(sessionmaker).take("csp", "x", need=need, want=want, rate=1, burst=10)


async def test_charge_and_peek(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    db_clock = Clock()
    buckets = SharedBuckets(sessionmaker, clock=db_clock)
    kw: dict[str, Any] = {"rate": 0.5, "burst": 3}
    assert await buckets.peek("auth", "10.0.0.1", **kw) == 3.0  # missing means full
    assert [await buckets.charge("auth", "10.0.0.1", **kw) for _ in range(5)] == [2, 1, 0, 0, 0]
    assert await buckets.peek("auth", "10.0.0.1", **kw) == 0.0
    db_clock.now += 1.0
    assert await buckets.peek("auth", "10.0.0.1", **kw) == pytest.approx(0.5)
    # Peeking changed nothing.
    db_clock.now += 1.0
    assert await buckets.peek("auth", "10.0.0.1", **kw) == pytest.approx(1.0)
    # A clock that goes backwards refills nothing.
    db_clock.now -= 100
    assert await buckets.charge("auth", "10.0.0.1", **kw) == 0.0


async def test_the_database_clock_drives_refills(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Without a test clock each bucket is timed by the database (clock_timestamp() on
    PostgreSQL, julianday('now') on SQLite)."""
    buckets = SharedBuckets(sessionmaker)
    kw: dict[str, Any] = {"rate": 10.0, "burst": 5}
    assert await buckets.take("csp", "shop", need=5, want=5, **kw) == (5, 0.0)
    granted, wait = await buckets.take("csp", "shop", need=5, want=5, **kw)
    assert granted == 0
    assert 0 < wait <= 0.5  # five tokens at ten a second, minus what refilled since
    await asyncio.sleep(0.6)
    assert await buckets.take("csp", "shop", need=5, want=5, **kw) == (5, 0.0)
    async with sessionmaker() as session:
        (state,) = await limitstore.list_buckets(session)
    assert 0 < state.full_in_seconds <= 0.5


async def test_prune_list_and_clear(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    db_clock = Clock()
    buckets = SharedBuckets(sessionmaker, clock=db_clock)
    await buckets.charge("auth", "10.0.0.1", rate=1.0, burst=2)  # full in 1 s
    await buckets.charge("auth", "10.0.0.2", rate=1.0, burst=2)
    await buckets.charge("auth", "10.0.0.2", rate=1.0, burst=2)  # full in 2 s
    await buckets.take("csp", "shop", need=4, want=4, rate=1.0, burst=10)  # full in 4 s
    async with sessionmaker() as session:
        listed = await limitstore.list_buckets(session, clock=db_clock)
        assert [(b.scope, b.key, b.full_in_seconds) for b in listed] == [
            ("csp", "shop", 4.0),
            ("auth", "10.0.0.2", 2.0),
            ("auth", "10.0.0.1", 1.0),
        ]
        only = await limitstore.list_buckets(session, scope="auth", clock=db_clock)
        assert [b.key for b in only] == ["10.0.0.2", "10.0.0.1"]
    db_clock.now += 1.0
    assert await buckets.prune() == 1  # 10.0.0.1 is full again
    async with sessionmaker() as session, session.begin():
        listed = await limitstore.list_buckets(session, clock=db_clock)
        assert [b.key for b in listed] == ["shop", "10.0.0.2"]
        assert await limitstore.clear(session, "auth", "10.0.0.2")
        assert not await limitstore.clear(session, "auth", "10.0.0.2")
    assert await buckets.peek("auth", "10.0.0.2", rate=1.0, burst=2) == 2.0
    db_clock.now += 3.0
    assert await buckets.prune() == 1
    assert await buckets.prune() == 0


# --- The CSP report budget ----------------------------------------------------------------


async def test_replicas_share_one_report_budget(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    db_clock = Clock()
    spy = Spy(SharedBuckets(sessionmaker, clock=db_clock))
    replicas = [SharedRateLimiter(spy, rate=1.0, burst=20, lease=5) for _ in range(3)]
    accepted = 0
    for i in range(60):
        if await replicas[i % 3].acquire("shop") == 0.0:
            accepted += 1
    # Three in-process limiters would have let 60 through; the shared budget lets 20.
    assert accepted == 20
    # Leases of five: about one round trip per five reports, plus the refusals.
    assert spy.calls["take"] < 60
    # A refusal says how long until the shared bucket has a token again.
    assert await replicas[0].acquire("shop") == pytest.approx(1.0)
    db_clock.now += 5.0
    assert sum([await replicas[0].acquire("shop") == 0.0 for _ in range(10)]) == 5


async def test_leased_tokens_are_spent_before_asking_again(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    spy = Spy(SharedBuckets(sessionmaker, clock=Clock()))
    limiter = SharedRateLimiter(spy, rate=1.0, burst=10, lease=4)
    assert await limiter.acquire("shop") == 0.0
    assert (limiter.leased("shop"), spy.calls["take"]) == (3, 1)
    assert await limiter.acquire("shop", 3) == 0.0
    assert (limiter.leased("shop"), spy.calls["take"]) == (0, 1)
    # A request bigger than the lease takes what it needs in one trip.
    assert await limiter.acquire("shop", 5) == 0.0
    assert (limiter.leased("shop"), spy.calls["take"]) == (0, 2)
    # One token is left in the shared bucket. A request for three spends nothing it holds
    # and gives back what it had when refused.
    assert await limiter.acquire("shop") == 0.0
    assert limiter.leased("shop") == 0
    assert await limiter.acquire("shop", 3) == pytest.approx(3.0)
    # Costs are clamped like the in-process limiter's.
    assert limiter.lease <= limiter.burst


async def test_concurrent_requests_never_overspend(
    sessionmaker: async_sessionmaker[AsyncSession], database_url: str
) -> None:
    buckets = SharedBuckets(sessionmaker, clock=Clock())
    limiter = SharedRateLimiter(buckets, rate=1.0, burst=30, lease=7)
    other = SharedRateLimiter(buckets, rate=1.0, burst=30, lease=7)
    if database_url.startswith("sqlite"):
        # SQLite has one writer; concurrency there is not what this is about.
        waits = [await (limiter if i % 2 else other).acquire("shop") for i in range(80)]
    else:
        waits = await asyncio.gather(
            *((limiter if i % 2 else other).acquire("shop") for i in range(80))
        )
    assert sum(w == 0.0 for w in waits) <= 30
    assert sum(w == 0.0 for w in waits) + limiter.leased("shop") + other.leased("shop") == 30


async def test_an_unreachable_store_falls_back_to_the_process_count(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    spy = Spy(SharedBuckets(sessionmaker, clock=Clock()))
    local_clock = Clock()
    limiter = SharedRateLimiter(spy, rate=1.0, burst=5, lease=2, clock=local_clock)
    assert await limiter.acquire("shop") == 0.0  # leases two, holds one
    spy.down = True
    before = _errors("csp")
    with caplog.at_level(logging.INFO, logger="script_sentinel.limitstore"):
        # The held token is spent without a trip; then the local count takes over.
        assert await limiter.acquire("shop") == 0.0
        assert [await limiter.acquire("shop") for _ in range(6)] == [0.0] * 5 + [pytest.approx(1.0)]
        assert _errors("csp") == before + 6
        spy.down = False
        assert await limiter.acquire("blog") == 0.0
    messages = [r.getMessage() for r in caplog.records]
    assert messages == [
        "the csp limit can't reach the database (ConnectionRefusedError); using this "
        "process's own count until it can",
        "the csp limit is shared through the database again",
    ]


@pytest.mark.parametrize(("rate", "burst", "lease"), [(0, 1, 1), (1, 0, 1), (1, 5, 6), (1, 5, 0)])
async def test_invalid_shared_limiters(
    sessionmaker: async_sessionmaker[AsyncSession], rate: float, burst: int, lease: int
) -> None:
    with pytest.raises(ValueError, match="rate"):
        SharedRateLimiter(SharedBuckets(sessionmaker), rate=rate, burst=burst, lease=lease)


# --- The failed API key throttle ----------------------------------------------------------


async def test_failures_on_one_replica_block_the_address_on_another(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    db_clock, local_clock = Clock(), Clock()
    spy = Spy(SharedBuckets(sessionmaker, clock=db_clock))
    a = SharedFailureThrottle(spy, rate=0.5, burst=4, sync_seconds=0, clock=local_clock)
    b = SharedFailureThrottle(spy, rate=0.5, burst=4, sync_seconds=0, clock=local_clock)
    for throttle in (a, b, a, b):
        assert await throttle.wait("10.0.0.1") == 0.0
        await throttle.fail("10.0.0.1")
    # Two failures each: in-process throttles would both still allow two more.
    assert await a.wait("10.0.0.1") == pytest.approx(2.0)
    assert await b.wait("10.0.0.1") == pytest.approx(2.0)
    assert await b.wait("10.0.0.2") == 0.0
    db_clock.now += 2.0
    local_clock.now += 2.0
    assert await b.wait("10.0.0.1") == 0.0


async def test_checks_reuse_what_the_replica_last_read(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    db_clock, local_clock = Clock(), Clock()
    spy = Spy(SharedBuckets(sessionmaker, clock=db_clock))
    a = SharedFailureThrottle(spy, rate=1.0, burst=3, sync_seconds=1.0, clock=local_clock)
    b = SharedFailureThrottle(spy, rate=1.0, burst=3, sync_seconds=1.0, clock=local_clock)
    # A working client: one read, then nothing until the sync interval has passed.
    assert [await a.wait("10.0.0.1") for _ in range(50)] == [0.0] * 50
    assert spy.calls["peek"] == 1
    local_clock.now += 1.0
    assert await a.wait("10.0.0.1") == 0.0
    assert spy.calls["peek"] == 2
    # b uses up the address's failures. a notices once its view is a second old.
    for _ in range(3):
        await b.fail("10.0.0.1")
    assert await a.wait("10.0.0.1") == 0.0
    local_clock.now += 1.0
    db_clock.now += 1.0
    assert await a.wait("10.0.0.1") == 0.0  # one token refilled in that second
    await a.fail("10.0.0.1")
    peeks = spy.calls["peek"]
    # Blocked: checks are answered from what a wrote, refilling on its own clock, and the
    # database is read again once a sync interval has passed.
    for step in range(5):
        local_clock.now = 1002.0 + step * 0.2
        assert await a.wait("10.0.0.1") == pytest.approx(1.0 - step * 0.2)
    assert spy.calls["peek"] == peeks
    local_clock.now = 1003.0
    db_clock.now += 0.5
    assert await a.wait("10.0.0.1") == pytest.approx(0.5)  # the database's view
    assert spy.calls["peek"] == peeks + 1
    # An operator refills the bucket (sentinel limits clear): a lets the address in again
    # at its next read.
    async with spy.inner._sessionmaker() as session, session.begin():
        assert await limitstore.clear(session, "auth", "10.0.0.1")
    local_clock.now = 1003.4
    assert await a.wait("10.0.0.1") == pytest.approx(0.1)  # a hasn't read it yet
    local_clock.now = 1004.0
    assert await a.wait("10.0.0.1") == 0.0  # without the clear: 0.5 s still
    assert spy.calls["peek"] == peeks + 2


async def test_the_throttle_remembers_a_bounded_number_of_addresses(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    spy = Spy(SharedBuckets(sessionmaker, clock=Clock()))
    throttle = SharedFailureThrottle(spy, rate=1.0, burst=5, max_keys=2, clock=Clock())
    for address in ("a", "b", "c"):
        await throttle.wait(address)
    assert len(throttle) == 2
    await throttle.wait("b")  # remembered: no trip
    await throttle.wait("a")  # forgotten: read again
    assert spy.calls["peek"] == 4


async def test_an_unreachable_store_throttles_by_the_process_count(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    spy = Spy(SharedBuckets(sessionmaker, clock=Clock()))
    local_clock = Clock()
    throttle = SharedFailureThrottle(spy, rate=0.5, burst=2, sync_seconds=0, clock=local_clock)
    spy.down = True
    before = _errors("auth")
    assert await throttle.wait("10.0.0.1") == 0.0
    await throttle.fail("10.0.0.1")
    await throttle.fail("10.0.0.1")
    assert await throttle.wait("10.0.0.1") == pytest.approx(2.0)
    assert _errors("auth") == before + 4
    spy.down = False
    # Back on the shared store, which never saw those failures.
    assert await throttle.wait("10.0.0.1") == 0.0


@pytest.mark.parametrize(
    ("rate", "burst", "max_keys", "sync"),
    [(0, 1, 1, 0), (1, 0, 1, 0), (1, 1, 0, 0), (1, 1, 1, -1)],
)
async def test_invalid_shared_throttles(
    sessionmaker: async_sessionmaker[AsyncSession],
    rate: float,
    burst: int,
    max_keys: int,
    sync: float,
) -> None:
    with pytest.raises(ValueError, match="rate"):
        SharedFailureThrottle(
            SharedBuckets(sessionmaker),
            rate=rate,
            burst=burst,
            max_keys=max_keys,
            sync_seconds=sync,
        )


# --- Wiring: the API, the worker and the CLI ----------------------------------------------


def _csp_report() -> dict[str, Any]:
    return {
        "type": "csp-violation",
        "body": {
            "documentURL": "https://shop.example.com/",
            "effectiveDirective": "img-src",
            "blockedURL": "https://pixel.test/p.gif",
            "disposition": "enforce",
        },
    }


def test_api_replicas_share_the_csp_budget(database_url: str) -> None:
    settings = Settings(
        database_url=database_url,
        limit_store="database",
        csp_reports_per_minute=1,  # nothing refills during the test
        csp_burst=5,
        csp_max_reports_per_request=5,
        csp_limit_lease=50,  # capped at the burst
    )
    first, second = create_app(settings), create_app(settings)
    body = json.dumps([_csp_report()])
    headers = {"content-type": "application/reports+json"}
    with TestClient(first) as one, TestClient(second) as two:
        assert isinstance(one.app.state.csp_limiter, SharedRateLimiter)  # type: ignore[attr-defined]
        assert one.app.state.csp_limiter.lease == 5  # type: ignore[attr-defined]
        site = {"name": "shop", "allowed_origins": ["https://shop.example.com"]}
        assert one.post("/v1/sites", json=site).status_code == 201
        # The first replica leases the whole burst on its first report...
        assert one.post("/v1/reports/csp/shop", content=body, headers=headers).status_code == 202
        refused = two.post("/v1/reports/csp/shop", content=body, headers=headers)
        assert refused.status_code == 429
        assert int(refused.headers["retry-after"]) > 0
        # ...and spends it without going back to the database.
        codes = [
            one.post("/v1/reports/csp/shop", content=body, headers=headers).status_code
            for _ in range(5)
        ]
        assert codes == [202] * 4 + [429]


def test_api_replicas_share_the_failed_key_throttle(database_url: str) -> None:
    settings = Settings(
        database_url=database_url,
        auth_mode="api_key",
        auth_failure_burst=3,
        limit_store="database",
        limit_sync_seconds=0,
    )
    bad = {"Authorization": f"Bearer sst_{'0' * 12}_{'a' * 43}"}
    with TestClient(create_app(settings)) as one, TestClient(create_app(settings)) as two:
        assert isinstance(one.app.state.auth_throttle, SharedFailureThrottle)  # type: ignore[attr-defined]
        assert [one.get("/v1/sites", headers=bad).status_code for _ in range(2)] == [401, 401]
        assert two.get("/v1/sites", headers=bad).status_code == 401
        assert one.get("/v1/sites", headers=bad).status_code == 429
        assert two.get("/v1/sites", headers=bad).status_code == 429
    off = Settings(
        database_url=database_url, auth_mode="api_key", auth_failure_burst=0, limit_store="database"
    )
    with TestClient(create_app(off)) as client:
        assert client.app.state.auth_throttle is None  # type: ignore[attr-defined]


async def test_the_worker_prunes_full_buckets(database_url: str) -> None:
    engine = make_engine(database_url)
    try:
        # A bucket timed in 1970 has long been full again.
        past = SharedBuckets(make_sessionmaker(engine), clock=lambda: 0.0)
        await past.charge("auth", "10.0.0.1", rate=1.0, burst=2)
        default = build_worker(Settings(database_url=database_url), engine)
        assert default.limit_buckets is None
        assert "limits_pruned" not in (await default.tick()).to_dict()
        await default.aclose()
        worker = build_worker(Settings(database_url=database_url, limit_store="database"), engine)
        assert (await worker.tick()).to_dict()["limits_pruned"] == 1
        assert (await worker.tick()).limits_pruned == 0
        await worker.aclose()
    finally:
        await engine.dispose()


def test_the_limits_commands(sqlite_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DATABASE_URL", sqlite_url)
    runner = CliRunner()

    def invoke(*args: str) -> tuple[int, str]:
        result = runner.invoke(app, ["limits", *args])
        return result.exit_code, result.output

    assert invoke("list") == (0, "every bucket is full\n")

    async def fill() -> None:
        engine = make_engine(sqlite_url)
        try:
            buckets = SharedBuckets(make_sessionmaker(engine))
            await buckets.charge("auth", "203.0.113.7", rate=0.001, burst=2)  # ~1000 s
            await buckets.take("csp", "shop", need=1, want=1, rate=0.01, burst=5)  # ~100 s
        finally:
            await engine.dispose()

    asyncio.run(fill())
    code, out = invoke("list")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].startswith("auth  203.0.113.7  full in 1000s") or lines[0].startswith(
        "auth  203.0.113.7  full in 999s"
    )
    assert lines[1].startswith("csp   shop         full in 10")
    code, out = invoke("list", "--scope", "csp", "--json")
    assert code == 0
    (row,) = json.loads(out)
    assert (row["scope"], row["key"]) == ("csp", "shop")
    assert 99 < row["full_in_seconds"] <= 100
    assert invoke("clear", "auth", "203.0.113.7") == (
        0,
        "refilled the auth bucket for '203.0.113.7'\n",
    )
    assert invoke("clear", "auth", "203.0.113.7") == (
        0,
        "the auth bucket for '203.0.113.7' is already full\n",
    )
    assert invoke("prune") == (0, "deleted 0 full buckets\n")
    assert invoke("prune", "--json") == (0, '{"deleted": 0}\n')
    assert invoke("clear", "nope", "x")[0] == 2
