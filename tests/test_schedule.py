from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel import scanner, schedule, sites
from script_sentinel.db import make_engine
from script_sentinel.db.models import (
    EventKind,
    OutboxEvent,
    ScanSchedule,
    ScanStatus,
    ScanTrigger,
    Site,
)
from script_sentinel.fetch import PageFetcher
from tests.conftest import POSTGRES_URL, FixtureSite

T0 = datetime(2026, 11, 30, 9, 0, tzinfo=UTC)


def at(t: datetime):  # type: ignore[no-untyped-def]
    return lambda: t


def half() -> float:
    return 0.5


async def _site(
    session: AsyncSession, name: str, origin: str, *, hours: int = 24, page: bool = True
) -> Site:
    site = await sites.create_site(
        session, name=name, allowed_origins=[origin], scan_interval_hours=hours
    )
    if page:
        await sites.add_page(session, name, url=f"{origin}/")
    return site


def test_retry_policy_backs_off_exponentially_and_caps() -> None:
    policy = schedule.RetryPolicy(base_seconds=60, max_seconds=600, jitter=0)
    week = timedelta(days=7)
    delays = [policy.delay(n, week, half).total_seconds() for n in range(1, 7)]
    assert delays == [60, 120, 240, 480, 600, 600]
    # Never longer than the site's own interval.
    assert policy.delay(5, timedelta(minutes=3), half) == timedelta(minutes=3)


def test_retry_policy_jitter_stays_in_bounds() -> None:
    policy = schedule.RetryPolicy(base_seconds=100, max_seconds=1000, jitter=0.2)
    week = timedelta(days=7)
    assert policy.delay(1, week, lambda: 0.0) == timedelta(seconds=80)
    assert policy.delay(1, week, lambda: 1.0) == timedelta(seconds=120)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"base_seconds": 0},
        {"base_seconds": 10, "max_seconds": 5},
        {"alert_after": 0},
        {"jitter": 1.0},
        {"jitter": -0.1},
    ],
)
def test_retry_policy_rejects_nonsense(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError, match=r"must|need"):
        schedule.RetryPolicy(**kwargs)  # type: ignore[arg-type]


async def test_due_sites(session: AsyncSession) -> None:
    a = await _site(session, "alpha", "https://a.example")
    await _site(session, "empty", "https://e.example", page=False)
    b = await _site(session, "beta", "https://b.example")
    # Never scanned: due at once (sites without pages never are).
    due = await schedule.due_sites(session, T0)
    assert {name for _, name in due} == {"alpha", "beta"}
    assert await schedule.is_due(session, a.id, T0)

    session.add(ScanSchedule(site_id=a.id, next_run_at=T0 + timedelta(hours=1), updated_at=T0))
    session.add(ScanSchedule(site_id=b.id, next_run_at=T0 - timedelta(hours=2), updated_at=T0))
    await session.flush()
    assert await schedule.due_sites(session, T0) == [(b.id, "beta")]
    assert not await schedule.is_due(session, a.id, T0)
    # Longest overdue first.
    later = T0 + timedelta(hours=2)
    assert [name for _, name in await schedule.due_sites(session, later)] == ["beta", "alpha"]
    assert len(await schedule.due_sites(session, later, limit=1)) == 1

    await schedule.set_paused(session, "beta", True, clock=at(T0))
    assert await schedule.due_sites(session, T0) == []
    assert not await schedule.is_due(session, uuid.uuid4(), T0)


async def _scan(session: AsyncSession, name: str, when: datetime) -> scanner.Scan:  # type: ignore[name-defined]
    async with PageFetcher() as fetcher:
        return await scanner.scan_site(
            session, name, fetcher, trigger=ScanTrigger.CLI, clock=at(when)
        )


async def test_a_scan_moves_the_schedule_whatever_triggered_it(
    session: AsyncSession, fixture_site: FixtureSite
) -> None:
    fixture_site.page("/", "<html><script>1</script></html>")
    site = await _site(session, "shop", fixture_site.origin, hours=12)
    scan = await _scan(session, "shop", T0)
    assert scan.status is ScanStatus.COMPLETED
    view = await schedule.get_schedule(session, "shop", now=T0)
    assert view.next_run_at == T0 + timedelta(hours=12)
    assert view.last_success_at == T0
    assert view.last_scan_id == scan.id
    assert (view.consecutive_failures, view.overdue, view.has_pages) == (0, False, True)

    # A new interval applies from the last success.
    await sites.update_site(session, "shop", scan_interval_hours=48)
    row = await session.get(ScanSchedule, site.id)
    assert row is not None
    assert row.next_run_at == T0 + timedelta(hours=48)

    # A manual scan that fails leaves the schedule alone.
    fixture_site.routes.clear()
    failed = await _scan(session, "shop", T0 + timedelta(hours=1))
    assert failed.status is ScanStatus.FAILED
    assert (await schedule.get_schedule(session, "shop", now=T0)).last_scan_id == scan.id


async def test_failures_back_off_alert_once_and_recover(
    session: AsyncSession, fixture_site: FixtureSite
) -> None:
    site = await _site(session, "shop", fixture_site.origin, hours=24)
    policy = schedule.RetryPolicy(base_seconds=60, max_seconds=3600, alert_after=2, jitter=0)
    now = T0
    for n in (1, 2, 3):
        row = await schedule.record_failure(
            session, site, error=f"boom {n}", scan_id=None, policy=policy, rng=half, clock=at(now)
        )
        assert row.consecutive_failures == n
        assert row.next_run_at == now + timedelta(seconds=60 * 2 ** (n - 1))
        now = row.next_run_at
    assert row.last_error == "boom 3"
    events = list(await session.scalars(select(OutboxEvent)))
    assert [e.kind for e in events] == [EventKind.SCAN_FAILED]  # once per streak
    assert events[0].data["failures"] == 2
    assert events[0].data["last_success_at"] is None
    assert events[0].data["error"] == "boom 2"
    assert events[0].summary == "scheduled scans of shop failed 2 times in a row"

    # The scan that ends the streak says so.
    fixture_site.page("/", "<html></html>")
    scan = await _scan(session, "shop", now)
    events = list(await session.scalars(select(OutboxEvent).order_by(OutboxEvent.created_at)))
    assert [e.kind for e in events] == [EventKind.SCAN_FAILED, EventKind.SCAN_RECOVERED]
    assert events[1].data["failures"] == 3
    assert events[1].summary == "shop scanned again after 3 failed attempts"
    assert events[1].data["scan_id"] == str(scan.id)
    row2 = await session.get(ScanSchedule, site.id)
    assert row2 is not None
    assert (row2.consecutive_failures, row2.failure_alerted, row2.last_error) == (0, False, None)

    # A new streak alerts again.
    for _ in range(2):
        await schedule.record_failure(
            session, site, error="again", scan_id=scan.id, policy=policy, rng=half, clock=at(now)
        )
        now += timedelta(minutes=5)
    kinds = [e.kind for e in await session.scalars(select(OutboxEvent))]
    assert kinds.count(EventKind.SCAN_FAILED) == 2


async def test_list_schedules_flags_overdue_sites(session: AsyncSession) -> None:
    await _site(session, "fresh", "https://f.example")
    old = await _site(session, "stale", "https://s.example")
    await _site(session, "bare", "https://b.example", page=False)
    old.created_at = T0 - timedelta(days=30)
    session.add(
        ScanSchedule(
            site_id=old.id,
            next_run_at=T0,
            last_success_at=T0 - timedelta(days=8),
            consecutive_failures=4,
            last_error="fetch_error",
            updated_at=T0,
        )
    )
    await session.flush()
    views = {v.site: v for v in await schedule.list_schedules(session, now=T0)}
    assert views["stale"].overdue
    assert views["stale"].consecutive_failures == 4
    assert not views["fresh"].overdue  # created just now
    assert views["fresh"].next_run_at is None
    assert not views["bare"].has_pages
    # A site never scanned becomes overdue seven days after it was created.
    later = views["fresh"]
    assert later.last_success_at is None
    future = await schedule.list_schedules(session, now=datetime.now(UTC) + timedelta(days=8))
    assert {v.site for v in future if v.overdue} == {"fresh", "stale", "bare"}


async def test_pause_resume_and_run_now(session: AsyncSession) -> None:
    await _site(session, "shop", "https://s.example")
    view = await schedule.set_paused(session, "shop", True, clock=at(T0))
    assert view.paused
    assert view.next_run_at == T0
    view = await schedule.run_now(session, "shop", clock=at(T0 + timedelta(hours=1)))
    assert not view.paused
    assert view.next_run_at == T0 + timedelta(hours=1)
    view = await schedule.set_paused(session, "shop", False, clock=at(T0))
    assert not view.paused
    with pytest.raises(sites.NotFoundError):
        await schedule.run_now(session, "nope")


def test_lock_keys_are_stable_signed_64_bit() -> None:
    site_id = uuid.UUID("12345678-1234-5678-1234-567812345678")
    key = schedule.lock_key(site_id)
    assert key == schedule.lock_key(site_id)
    assert -(2**63) <= key < 2**63
    assert key != schedule.lock_key(uuid.uuid4())


async def test_local_locks() -> None:
    locks = schedule.LocalLocks()
    site_id = uuid.uuid4()
    async with locks.hold(site_id) as first:
        assert first
        async with locks.hold(site_id) as second:
            assert not second
        async with locks.hold(uuid.uuid4()) as other:
            assert other
    async with locks.hold(site_id) as again:
        assert again


async def test_locks_for_sqlite_are_local(sqlite_url: str) -> None:
    engine = make_engine(sqlite_url)
    try:
        assert isinstance(schedule.locks_for(engine), schedule.LocalLocks)
    finally:
        await engine.dispose()


@pytest.mark.postgres
async def test_advisory_locks_exclude_other_connections() -> None:
    if not POSTGRES_URL:
        pytest.skip("set SENTINEL_TEST_DATABASE_URL to run PostgreSQL integration tests")
    one, two = make_engine(POSTGRES_URL), make_engine(POSTGRES_URL)
    try:
        first, second = schedule.locks_for(one), schedule.locks_for(two)
        assert isinstance(first, schedule.AdvisoryLocks)
        site_id = uuid.uuid4()
        async with first.hold(site_id) as got:
            assert got
            # Another worker (another process, here another engine) is refused at once.
            async with second.hold(site_id) as other:
                assert not other
            async with second.hold(uuid.uuid4()) as different:
                assert different
        # Released when the scan ends.
        async with second.hold(site_id) as after:
            assert after
    finally:
        await one.dispose()
        await two.dispose()
