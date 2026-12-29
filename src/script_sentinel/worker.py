"""The worker: scheduled scans plus webhook delivery, in one loop.

Each tick:

1. **Scans.** Reads the sites that are due (see :mod:`script_sentinel.schedule`) and scans
   up to ``scan_concurrency`` of them at once. Each scan takes its site's lock, checks the
   site is still due, then runs in one transaction with ``trigger=schedule``. The scan's
   findings go to the outbox and its schedule moves on in that same transaction. A scan
   that inventories no page is recorded (it is evidence that the check ran) and counted
   as a failure; an exception rolls the scan back and is counted as a failure in a
   transaction of its own.
2. **Deliveries.** Posts the webhook deliveries that are due (see
   :mod:`script_sentinel.webhooks`).
3. **Rate limit buckets.** With ``SENTINEL_LIMIT_STORE=database``, deletes the API's shared
   rate limit buckets that are full again (see :mod:`script_sentinel.limitstore`).

Any number of workers can share a PostgreSQL database: advisory locks keep two from
scanning one site, and ``SKIP LOCKED`` keeps two from claiming one delivery.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from types import EllipsisType
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from script_sentinel import scanner, schedule
from script_sentinel.config import Settings
from script_sentinel.db import make_sessionmaker
from script_sentinel.db.models import PageSnapshot, Scan, ScanStatus, ScanTrigger, Site, utcnow
from script_sentinel.fetch import PageFetcher
from script_sentinel.limitstore import SharedBuckets
from script_sentinel.metrics import WORKER_TICKS
from script_sentinel.render import Renderer
from script_sentinel.sealing import Keyring
from script_sentinel.sites import SiteError
from script_sentinel.webhooks import Dispatcher, DispatchStats, HttpSender, Sender

log = logging.getLogger("script_sentinel.worker")


@dataclass(frozen=True, slots=True)
class ScanRun:
    """What happened to one due site this tick."""

    site: str
    outcome: str  # scanned | failed | error | locked | skipped
    scan_id: uuid.UUID | None = None
    status: ScanStatus | None = None
    findings: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "site": self.site,
            "outcome": self.outcome,
            "scan_id": str(self.scan_id) if self.scan_id else None,
            "status": self.status.value if self.status else None,
            "findings": self.findings,
            "error": self.error,
        }


@dataclass(slots=True)
class TickStats:
    scans: list[ScanRun] = field(default_factory=list)
    deliveries: DispatchStats = field(default_factory=DispatchStats)
    # Full rate limit buckets deleted (None unless the limits are kept in the database).
    limits_pruned: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "scans": [run.to_dict() for run in self.scans],
            "deliveries": self.deliveries.to_dict(),
        }
        if self.limits_pruned is not None:
            out["limits_pruned"] = self.limits_pruned
        return out


async def _failure_reason(session: AsyncSession, scan: Scan) -> str:
    rows = await session.execute(
        select(PageSnapshot.url, PageSnapshot.outcome, PageSnapshot.http_status, PageSnapshot.error)
        .where(PageSnapshot.scan_id == scan.id)
        .order_by(PageSnapshot.url)
    )
    parts = []
    for url, outcome, http_status, error in rows:
        what = outcome.value + (f" {http_status}" if http_status else "")
        redundant = not error or (http_status is not None and error == f"HTTP {http_status}")
        parts.append(f"{url}: {what}" + ("" if redundant else f" ({error})"))
    return "no page could be inventoried: " + "; ".join(parts)


class Worker:
    """Scans due sites and posts due deliveries; see the module docs."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        *,
        locks: schedule.ScanLocks,
        fetcher_factory: Callable[[], AbstractAsyncContextManager[PageFetcher]],
        dispatcher: Dispatcher,
        retry: schedule.RetryPolicy | None = None,
        scan_concurrency: int = 2,
        page_concurrency: int = 4,
        due_batch: int = 50,
        delivery_batch: int = 100,
        clock: Callable[[], datetime] = utcnow,
        rng: Callable[[], float] | None = None,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._locks = locks
        self._fetcher_factory = fetcher_factory
        self.dispatcher = dispatcher
        self.retry = retry or schedule.RetryPolicy()
        self._scan_concurrency = max(1, scan_concurrency)
        self._page_concurrency = page_concurrency
        self._due_batch = due_batch
        self._delivery_batch = delivery_batch
        self._clock = clock
        self._rng = rng or secrets.SystemRandom().random
        self.owns_sender = False
        # Shared by the worker's scans and closed with it (see build_worker).
        self.renderer: Renderer | None = None
        # The API's shared rate limits, whose full buckets each tick deletes.
        self.limit_buckets: SharedBuckets | None = None

    async def aclose(self) -> None:
        sender = self.dispatcher.sender
        if self.owns_sender and isinstance(sender, HttpSender):
            await sender.aclose()
        if self.renderer is not None:
            await self.renderer.aclose()

    async def due(self) -> list[tuple[uuid.UUID, str]]:
        async with self._sessionmaker() as session:
            return await schedule.due_sites(session, self._clock(), limit=self._due_batch)

    async def _record_error(self, site_id: uuid.UUID, name: str, error: str) -> ScanRun:
        async with self._sessionmaker() as session, session.begin():
            site = await session.get(Site, site_id)
            if site is None:
                return ScanRun(name, "skipped", error="the site was removed")
            await schedule.record_failure(
                session,
                site,
                error=error,
                scan_id=None,
                policy=self.retry,
                rng=self._rng,
                clock=self._clock,
            )
        return ScanRun(name, "error", error=error)

    async def scan_one(self, site_id: uuid.UUID, name: str) -> ScanRun:
        """Scan one site under its lock, if it is still due."""
        async with self._locks.hold(site_id) as got:
            if not got:
                return ScanRun(name, "locked")
            try:
                async with self._sessionmaker() as session, session.begin():
                    if not await schedule.is_due(session, site_id, self._clock()):
                        return ScanRun(name, "skipped")
                    async with self._fetcher_factory() as fetcher:
                        scan = await scanner.scan_site(
                            session,
                            name,
                            fetcher,
                            trigger=ScanTrigger.SCHEDULE,
                            renderer=self.renderer,
                            concurrency=self._page_concurrency,
                            clock=self._clock,
                        )
                    if scan.status is not ScanStatus.FAILED:
                        return ScanRun(
                            name, "scanned", scan.id, scan.status, findings=scan.findings_new
                        )
                    reason = await _failure_reason(session, scan)
                    site = await session.get(Site, site_id)
                    assert site is not None  # the scan just read it in this transaction
                    await schedule.record_failure(
                        session,
                        site,
                        error=reason,
                        scan_id=scan.id,
                        policy=self.retry,
                        rng=self._rng,
                        clock=self._clock,
                    )
                    return ScanRun(
                        name, "failed", scan.id, scan.status, scan.findings_new, error=reason
                    )
            except SiteError as exc:
                # Renamed or removed, or its last page went, between listing and scanning.
                return ScanRun(name, "skipped", error=str(exc))
            except Exception as exc:
                log.exception("scheduled scan of %s failed", name)
                return await self._record_error(site_id, name, f"{type(exc).__name__}: {exc}")

    async def scan_due(self) -> list[ScanRun]:
        due = await self.due()
        semaphore = asyncio.Semaphore(self._scan_concurrency)

        async def one(site_id: uuid.UUID, name: str) -> ScanRun:
            async with semaphore:
                return await self.scan_one(site_id, name)

        return list(await asyncio.gather(*(one(site_id, name) for site_id, name in due)))

    async def tick(self) -> TickStats:
        """Run the due scans, then post the due deliveries (including ones just raised)."""
        # No span for the tick itself: an idle poll every few seconds would bury the traces
        # that matter. Each scan is a trace of its own, and so is each batch of deliveries.
        stats = TickStats()
        stats.scans = await self.scan_due()
        stats.deliveries = await self.dispatcher.drain(limit=self._delivery_batch)
        if self.limit_buckets is not None:
            stats.limits_pruned = await self.limit_buckets.prune()
        for run in stats.scans:
            if run.outcome != "skipped":
                log.info(
                    "scan %s: %s%s", run.site, run.outcome, f" ({run.error})" if run.error else ""
                )
        return stats

    async def run(
        self,
        *,
        stop: asyncio.Event,
        poll_seconds: float = 30.0,
        on_tick: Callable[[TickStats], None] | None = None,
    ) -> int:
        """Tick every ``poll_seconds`` until ``stop`` is set. Returns the number of ticks.

        A tick that raises (the database is down, say) is logged and retried on the next
        poll rather than ending the worker.
        """
        ticks = 0
        while not stop.is_set():
            try:
                stats = await self.tick()
            except Exception:
                WORKER_TICKS.labels("error").inc()
                log.exception("worker tick failed; retrying after %.0fs", poll_seconds)
            else:
                WORKER_TICKS.labels("ok").inc()
                ticks += 1
                if on_tick is not None:
                    on_tick(stats)
            with suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=poll_seconds)
        return ticks


def build_worker(
    settings: Settings,
    engine: AsyncEngine,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    sender: Sender | None = None,
    renderer: Renderer | None = None,
    clock: Callable[[], datetime] = utcnow,
    rng: Callable[[], float] | None = None,
    keyring: Keyring | EllipsisType | None = ...,
) -> Worker:
    """A worker configured from settings. ``transport`` replaces the network for page
    fetches, ``sender`` for webhooks and ``renderer`` the configured renderer (tests).
    ``keyring`` is a webhook keyring the caller already opened (by default it is opened
    here, which may mean asking Vault).
    :meth:`Worker.aclose` closes the renderer and an HttpSender the caller didn't pass in."""
    limits = settings.fetch_limits()
    guard = settings.address_guard()
    sessionmaker = make_sessionmaker(engine)
    owned = sender is None
    dispatcher = Dispatcher(
        sessionmaker,
        sender
        if sender is not None
        else HttpSender(
            timeout_seconds=settings.webhook_timeout_seconds,
            address_guard=guard,
            clock=clock,
        ),
        policy=settings.delivery_policy(),
        clock=clock,
        rng=rng,
        keyring=settings.webhook_keyring() if isinstance(keyring, EllipsisType) else keyring,
    )
    worker = Worker(
        sessionmaker,
        locks=schedule.locks_for(engine),
        fetcher_factory=lambda: PageFetcher(limits, transport=transport, address_guard=guard),
        dispatcher=dispatcher,
        retry=settings.retry_policy(),
        scan_concurrency=settings.worker_scan_concurrency,
        page_concurrency=settings.scan_concurrency,
        clock=clock,
        rng=rng,
    )
    worker.owns_sender = owned
    worker.renderer = renderer if renderer is not None else settings.make_renderer()
    if settings.limit_store == "database":
        worker.limit_buckets = SharedBuckets(sessionmaker)
    return worker
