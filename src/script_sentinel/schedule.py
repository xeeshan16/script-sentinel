"""Per-site scan schedules: when each site is due, retries with backoff, and locks.

Every site is scanned at least once per ``scan_interval_hours`` (at most 168, the seven
days PCI DSS 11.6.1 allows). A scan that inventories at least one page, whatever started
it, moves the site's next run to one interval after it began. A scheduled scan that fails
(no page could be inventoried, or an error) is retried with exponential backoff and
jitter, never later than one interval; once ``alert_after`` attempts in a row have
failed, a ``scan.failed`` alert goes to the outbox, once per streak, and the scan that
ends the streak sends ``scan.recovered``.

Several workers may poll the same database. Each scan runs under a lock on its site: a
PostgreSQL session-level advisory lock, taken with ``pg_try_advisory_lock`` on a
connection of its own and released when the scan ends or the connection drops, so a
crashed worker never leaves a site locked. After taking the lock the worker checks that
the site is still due, because another worker may have just finished it. SQLite has no
advisory locks; there a process-local lock stands in, so run one worker per SQLite file.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from sqlalchemy import exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from script_sentinel import outbox
from script_sentinel.config import MAX_SCAN_INTERVAL_HOURS
from script_sentinel.db.models import Page, Scan, ScanSchedule, ScanStatus, Site, utcnow
from script_sentinel.sites import get_site

# PCI DSS 11.6.1: a payment page's tamper check runs at least once every seven days.
COMPLIANCE_WINDOW = timedelta(hours=MAX_SCAN_INTERVAL_HOURS)


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """How a failing site is retried: ``base * 2**(n-1)``, capped, with ±``jitter``."""

    base_seconds: float = 300.0
    max_seconds: float = 6 * 3600.0
    alert_after: int = 3
    jitter: float = 0.2

    def __post_init__(self) -> None:
        if self.base_seconds <= 0 or self.max_seconds < self.base_seconds:
            raise ValueError("need 0 < base_seconds <= max_seconds")
        if self.alert_after < 1:
            raise ValueError("alert_after must be at least 1")
        if not 0 <= self.jitter < 1:
            raise ValueError("jitter must be in [0, 1)")

    def delay(self, failures: int, interval: timedelta, rng: Callable[[], float]) -> timedelta:
        """The wait before attempt ``failures + 1``; never longer than ``interval``."""
        raw = min(self.base_seconds * 2.0 ** max(0, failures - 1), self.max_seconds)
        jittered = raw * (1 - self.jitter + 2 * self.jitter * rng())
        return min(timedelta(seconds=jittered), interval)


def interval_of(site: Site) -> timedelta:
    return timedelta(hours=site.scan_interval_hours)


async def _row(session: AsyncSession, site: Site, now: datetime) -> ScanSchedule:
    row = await session.get(ScanSchedule, site.id, with_for_update=True)
    if row is None:
        row = ScanSchedule(
            site_id=site.id,
            next_run_at=now,
            paused=False,
            consecutive_failures=0,
            failure_alerted=False,
            updated_at=now,
        )
        session.add(row)
    return row


async def note_scan(
    session: AsyncSession, site: Site, scan: Scan, *, clock: Callable[[], datetime] = utcnow
) -> ScanSchedule | None:
    """Move the schedule after a scan that inventoried a page (by any trigger).

    A failed scan changes nothing here; the worker records its own failures with
    :func:`record_failure`, and a manual scan that fails leaves the schedule alone.
    """
    if scan.status is ScanStatus.FAILED:
        return None
    row = await _row(session, site, clock())
    if row.failure_alerted:
        await outbox.scan_recovered(
            session, site, scan, failures=row.consecutive_failures, clock=clock
        )
    row.last_attempt_at = scan.started_at
    row.last_success_at = scan.started_at
    row.last_scan_id = scan.id
    row.next_run_at = scan.started_at + interval_of(site)
    row.consecutive_failures = 0
    row.last_error = None
    row.failure_alerted = False
    row.updated_at = clock()
    await session.flush()
    return row


async def record_failure(
    session: AsyncSession,
    site: Site,
    *,
    error: str,
    scan_id: uuid.UUID | None,
    policy: RetryPolicy,
    rng: Callable[[], float],
    clock: Callable[[], datetime] = utcnow,
) -> ScanSchedule:
    """Count a failed scheduled attempt, back off, and alert once the streak is long."""
    now = clock()
    row = await _row(session, site, now)
    row.consecutive_failures += 1
    row.last_attempt_at = now
    row.last_error = error[:4000]
    if scan_id is not None:
        row.last_scan_id = scan_id
    row.next_run_at = now + policy.delay(row.consecutive_failures, interval_of(site), rng)
    row.updated_at = now
    if row.consecutive_failures >= policy.alert_after and not row.failure_alerted:
        await outbox.scan_failed(
            session,
            site,
            failures=row.consecutive_failures,
            error=error,
            last_success_at=row.last_success_at,
            next_run_at=row.next_run_at,
            scan_id=scan_id,
            clock=clock,
        )
        row.failure_alerted = True
    await session.flush()
    return row


def _due_clause(now: datetime) -> ColumnElement[bool]:
    return or_(
        ScanSchedule.site_id.is_(None),
        (ScanSchedule.paused.is_(False)) & (ScanSchedule.next_run_at <= now),
    )


async def due_sites(
    session: AsyncSession, now: datetime, *, limit: int = 100
) -> list[tuple[uuid.UUID, str]]:
    """Sites with pages whose next run has come, longest overdue first.

    A site that was never scanned has no schedule yet and is due at once.
    """
    rows = await session.execute(
        select(Site.id, Site.name)
        .outerjoin(ScanSchedule, ScanSchedule.site_id == Site.id)
        .where(exists().where(Page.site_id == Site.id))
        .where(_due_clause(now))
        .order_by(func.coalesce(ScanSchedule.next_run_at, Site.created_at), Site.name)
        .limit(limit)
    )
    return [(row[0], row[1]) for row in rows]


async def is_due(session: AsyncSession, site_id: uuid.UUID, now: datetime) -> bool:
    """Whether the site still exists, has pages and is due (checked under its lock)."""
    found = await session.scalar(
        select(Site.id)
        .outerjoin(ScanSchedule, ScanSchedule.site_id == Site.id)
        .where(Site.id == site_id)
        .where(exists().where(Page.site_id == Site.id))
        .where(_due_clause(now))
    )
    return found is not None


@dataclass(frozen=True, slots=True)
class ScheduleView:
    site: str
    interval_hours: int
    next_run_at: datetime | None  # None: never scanned, due now
    paused: bool
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    last_scan_id: uuid.UUID | None
    consecutive_failures: int
    last_error: str | None
    has_pages: bool
    # No successful scan within the last seven days (counted from the site's creation
    # before its first one): PCI DSS 11.6.1 is not being met.
    overdue: bool

    @classmethod
    def of(
        cls, site: Site, row: ScanSchedule | None, has_pages: bool, now: datetime
    ) -> ScheduleView:
        since = (row.last_success_at if row else None) or site.created_at
        return cls(
            site=site.name,
            interval_hours=site.scan_interval_hours,
            next_run_at=row.next_run_at if row else None,
            paused=row.paused if row else False,
            last_attempt_at=row.last_attempt_at if row else None,
            last_success_at=row.last_success_at if row else None,
            last_scan_id=row.last_scan_id if row else None,
            consecutive_failures=row.consecutive_failures if row else 0,
            last_error=row.last_error if row else None,
            has_pages=has_pages,
            overdue=now - since > COMPLIANCE_WINDOW,
        )


async def list_schedules(
    session: AsyncSession, *, now: datetime | None = None
) -> list[ScheduleView]:
    now = now or utcnow()
    has_pages = exists().where(Page.site_id == Site.id).label("has_pages")
    rows = await session.execute(
        select(Site, ScanSchedule, has_pages)
        .outerjoin(ScanSchedule, ScanSchedule.site_id == Site.id)
        .order_by(Site.name)
    )
    return [ScheduleView.of(site, row, bool(pages), now) for site, row, pages in rows]


async def get_schedule(
    session: AsyncSession, site_name: str, *, now: datetime | None = None
) -> ScheduleView:
    now = now or utcnow()
    site = await get_site(session, site_name)
    row = await session.get(ScanSchedule, site.id)
    pages = await session.scalar(select(exists().where(Page.site_id == site.id)))
    return ScheduleView.of(site, row, bool(pages), now)


async def set_paused(
    session: AsyncSession,
    site_name: str,
    paused: bool,
    *,
    clock: Callable[[], datetime] = utcnow,
) -> ScheduleView:
    """Pause or resume scheduled scans of a site. Manual scans still run."""
    now = clock()
    site = await get_site(session, site_name)
    row = await _row(session, site, now)
    row.paused = paused
    row.updated_at = now
    await session.flush()
    return await get_schedule(session, site_name, now=now)


async def run_now(
    session: AsyncSession, site_name: str, *, clock: Callable[[], datetime] = utcnow
) -> ScheduleView:
    """Make a site due on the worker's next poll (and unpause it)."""
    now = clock()
    site = await get_site(session, site_name)
    row = await _row(session, site, now)
    row.next_run_at = now
    row.paused = False
    row.updated_at = now
    await session.flush()
    return await get_schedule(session, site_name, now=now)


# --- Locks -----------------------------------------------------------------------------------


def lock_key(site_id: uuid.UUID) -> int:
    """A stable signed 64-bit advisory-lock key for a site's scans."""
    digest = hashlib.sha256(b"script-sentinel/scan/" + site_id.bytes).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


class ScanLocks(Protocol):
    def hold(self, site_id: uuid.UUID) -> AbstractAsyncContextManager[bool]:
        """Try to take the site's lock; yields whether it was taken. Never waits."""
        ...


class LocalLocks:
    """Locks within one process (SQLite, tests)."""

    def __init__(self) -> None:
        self._held: set[uuid.UUID] = set()

    @asynccontextmanager
    async def hold(self, site_id: uuid.UUID) -> AsyncIterator[bool]:
        if site_id in self._held:
            yield False
            return
        self._held.add(site_id)
        try:
            yield True
        finally:
            self._held.discard(site_id)


class AdvisoryLocks:
    """PostgreSQL session-level advisory locks, one connection per held lock.

    The connection runs in autocommit, so holding a lock for a whole scan doesn't keep a
    transaction (and its snapshot) open.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    @asynccontextmanager
    async def hold(self, site_id: uuid.UUID) -> AsyncIterator[bool]:
        key = lock_key(site_id)
        async with self._engine.connect() as raw:
            conn = await raw.execution_options(isolation_level="AUTOCOMMIT")
            got = bool(await conn.scalar(select(func.pg_try_advisory_lock(key))))
            try:
                yield got
            finally:
                if got:
                    # Shielded, so a cancelled scan still unlocks before the connection
                    # goes back to the pool.
                    await asyncio.shield(conn.scalar(select(func.pg_advisory_unlock(key))))


def locks_for(engine: AsyncEngine) -> ScanLocks:
    if engine.dialect.name == "postgresql":
        return AdvisoryLocks(engine)
    return LocalLocks()
