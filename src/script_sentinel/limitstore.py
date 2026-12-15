"""Rate limits the API's replicas share, kept in the database.

By default each API process keeps its own token buckets (ratelimit.py), so with three
replicas behind a load balancer a site gets three CSP report budgets and an address
three sets of failed API key attempts. With ``SENTINEL_LIMIT_STORE=database`` the buckets
live in ``rate_limit_buckets`` instead and the replicas enforce one limit between them.

The two limits are used differently, so they talk to the database differently:

* **CSP report budget** (:class:`SharedRateLimiter`): charged on every collector request,
  the hot path. A replica *leases* tokens from the site's shared bucket ``lease`` at a
  time and spends them locally, so it goes to the database about once per ``lease``
  reports rather than once per request. Tokens are taken from the shared bucket before
  they are spent, so the replicas together never accept more than the limit; the price
  is that tokens a replica has leased and not spent are unavailable to the others (at
  most ``lease`` per site per replica).
* **Failed key throttle** (:class:`SharedFailureThrottle`): checked on every
  authenticated request, charged when a key fails. Each failure is written through (it
  already cost a key lookup). A check reuses what the replica last read or wrote for that
  address for up to ``sync_seconds`` (refilling it on the replica's clock meanwhile). So
  both a working client and an address flooding bad keys cost at most one primary-key
  read per sync interval per replica, and a throttled address is still refused before
  any key is looked up. Failures on another replica show up within the interval.

Each bucket refills on the database's clock (``clock_timestamp()`` on PostgreSQL), so
replicas whose clocks disagree still agree on a bucket. If the database can't be
reached, each replica falls back to its own in-process count until it can be again
(``sentinel_limit_store_errors_total`` counts the fallbacks), so an outage weakens the
limits to the default behaviour rather than switching them off.

A row only matters while its bucket isn't full; :func:`prune` deletes the rest, and the
worker does that on each pass.
"""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import Double, cast, delete, func, literal, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql.elements import ColumnElement

from script_sentinel.db.models import RateLimitBucket
from script_sentinel.metrics import LIMIT_STORE_ERRORS
from script_sentinel.ratelimit import FailureThrottle, RateLimiter

log = logging.getLogger(__name__)

CSP_SCOPE = "csp"
AUTH_SCOPE = "auth"
SCOPES = (CSP_SCOPE, AUTH_SCOPE)

# Seconds since the epoch, as the database tells it; a test may pass its own clock.
DbClock = Callable[[], float] | None

_UNIX_EPOCH_JULIAN_DAY = 2440587.5


def _now(session: AsyncSession, clock: DbClock) -> ColumnElement[float]:
    if clock is not None:
        return literal(clock(), Double)
    if session.get_bind().dialect.name == "postgresql":
        return cast(func.extract("epoch", func.clock_timestamp()), Double)
    # SQLite: julianday('now') has millisecond precision.
    return cast((func.julianday("now") - _UNIX_EPOCH_JULIAN_DAY) * 86400.0, Double)


def _refilled(tokens: float, updated: float, now: float, rate: float, burst: int) -> float:
    return min(float(burst), tokens + max(0.0, now - updated) * rate)


def _full_at(tokens: float, now: float, rate: float, burst: int) -> float:
    return now + max(0.0, burst - tokens) / rate


async def _lock(
    session: AsyncSession, scope: str, key: str, burst: int, clock: DbClock
) -> tuple[float, float, float]:
    """The bucket's stored tokens, its last update and the time now, with the row locked
    for the rest of the transaction (a missing bucket is created full)."""
    query = (
        select(RateLimitBucket.tokens, RateLimitBucket.updated, _now(session, clock))
        .where(RateLimitBucket.scope == scope, RateLimitBucket.key == key)
        .with_for_update()
    )
    row = (await session.execute(query)).one_or_none()
    if row is None:
        dialect = session.get_bind().dialect.name
        insert = pg_insert if dialect == "postgresql" else sqlite_insert
        now = _now(session, clock)
        await session.execute(
            insert(RateLimitBucket)
            .values(scope=scope, key=key, tokens=float(burst), updated=now, full_at=now)
            .on_conflict_do_nothing(index_elements=["scope", "key"])
        )
        row = (await session.execute(query)).one()
    tokens, updated, now_value = row
    return float(tokens), float(updated), float(now_value)


async def _store(
    session: AsyncSession, scope: str, key: str, tokens: float, now: float, rate: float, burst: int
) -> None:
    await session.execute(
        update(RateLimitBucket)
        .where(RateLimitBucket.scope == scope, RateLimitBucket.key == key)
        .values(tokens=tokens, updated=now, full_at=_full_at(tokens, now, rate, burst))
    )


async def take(
    session: AsyncSession,
    scope: str,
    key: str,
    *,
    need: int,
    want: int,
    rate: float,
    burst: int,
    clock: DbClock = None,
) -> tuple[int, float]:
    """Take between ``need`` and ``want`` whole tokens from a bucket.

    Returns ``(granted, 0.0)`` when at least ``need`` were there (``granted`` is as many as
    there were, up to ``want``), otherwise ``(0, seconds until need will be there)`` and
    takes nothing.
    """
    if not 1 <= need <= want <= burst:
        raise ValueError("need 1 <= need <= want <= burst")
    stored, updated, now = await _lock(session, scope, key, burst, clock)
    tokens = _refilled(stored, updated, now, rate, burst)
    available = math.floor(tokens + 1e-9)
    if available < need:
        return 0, (need - tokens) / rate
    granted = min(want, available)
    await _store(session, scope, key, max(0.0, tokens - granted), now, rate, burst)
    return granted, 0.0


async def charge(
    session: AsyncSession,
    scope: str,
    key: str,
    *,
    rate: float,
    burst: int,
    clock: DbClock = None,
) -> float:
    """Charge one token (never below zero) and return the tokens left."""
    stored, updated, now = await _lock(session, scope, key, burst, clock)
    tokens = max(0.0, _refilled(stored, updated, now, rate, burst) - 1)
    await _store(session, scope, key, tokens, now, rate, burst)
    return tokens


async def peek(
    session: AsyncSession,
    scope: str,
    key: str,
    *,
    rate: float,
    burst: int,
    clock: DbClock = None,
) -> float:
    """The tokens in a bucket now, without changing it (a missing bucket is full)."""
    row = (
        await session.execute(
            select(RateLimitBucket.tokens, RateLimitBucket.updated, _now(session, clock)).where(
                RateLimitBucket.scope == scope, RateLimitBucket.key == key
            )
        )
    ).one_or_none()
    if row is None:
        return float(burst)
    tokens, updated, now = row
    return _refilled(float(tokens), float(updated), float(now), rate, burst)


async def prune(session: AsyncSession, *, clock: DbClock = None) -> int:
    """Delete the buckets that are full again (they behave like missing ones)."""
    result = await session.execute(
        delete(RateLimitBucket).where(RateLimitBucket.full_at <= _now(session, clock))
    )
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


async def clear(session: AsyncSession, scope: str, key: str) -> bool:
    """Refill a bucket (delete its row). False if it was already full."""
    result = await session.execute(
        delete(RateLimitBucket).where(RateLimitBucket.scope == scope, RateLimitBucket.key == key)
    )
    return bool(result.rowcount)  # type: ignore[attr-defined]


@dataclass(frozen=True, slots=True)
class BucketState:
    scope: str
    key: str
    full_in_seconds: float


async def list_buckets(
    session: AsyncSession, *, scope: str | None = None, clock: DbClock = None
) -> list[BucketState]:
    """Buckets that aren't full yet, the ones furthest from full first."""
    remaining = RateLimitBucket.full_at - _now(session, clock)
    query = (
        select(RateLimitBucket.scope, RateLimitBucket.key, remaining)
        .where(remaining > 0)
        .order_by(remaining.desc(), RateLimitBucket.scope, RateLimitBucket.key)
    )
    if scope is not None:
        query = query.where(RateLimitBucket.scope == scope)
    return [
        BucketState(row_scope, key, float(left))
        for row_scope, key, left in (await session.execute(query)).all()
    ]


class SharedBuckets:
    """The functions above, each in its own short transaction."""

    def __init__(
        self, sessionmaker: async_sessionmaker[AsyncSession], *, clock: DbClock = None
    ) -> None:
        self._sessionmaker = sessionmaker
        self._clock = clock

    async def take(
        self, scope: str, key: str, *, need: int, want: int, rate: float, burst: int
    ) -> tuple[int, float]:
        async with self._sessionmaker() as session, session.begin():
            return await take(
                session, scope, key, need=need, want=want, rate=rate, burst=burst, clock=self._clock
            )

    async def charge(self, scope: str, key: str, *, rate: float, burst: int) -> float:
        async with self._sessionmaker() as session, session.begin():
            return await charge(session, scope, key, rate=rate, burst=burst, clock=self._clock)

    async def peek(self, scope: str, key: str, *, rate: float, burst: int) -> float:
        async with self._sessionmaker() as session, session.begin():
            return await peek(session, scope, key, rate=rate, burst=burst, clock=self._clock)

    async def prune(self) -> int:
        async with self._sessionmaker() as session, session.begin():
            return await prune(session, clock=self._clock)


class _Fallback:
    """Counts store errors and logs when a limit starts and stops using its local count."""

    def __init__(self, limit: str) -> None:
        self.limit = limit
        self.active = False

    def failed(self, exc: Exception) -> None:
        LIMIT_STORE_ERRORS.labels(self.limit).inc()
        if not self.active:
            self.active = True
            log.warning(
                "the %s limit can't reach the database (%s); using this process's own count "
                "until it can",
                self.limit,
                type(exc).__name__,
            )

    def recovered(self) -> None:
        if self.active:
            self.active = False
            log.info("the %s limit is shared through the database again", self.limit)


class SharedRateLimiter:
    """The CSP report budget, shared through the database by leasing tokens.

    Has the same :meth:`acquire` as :class:`~script_sentinel.ratelimit.RateLimiter`.
    """

    def __init__(
        self,
        buckets: SharedBuckets,
        rate: float,
        burst: int,
        *,
        lease: int = 10,
        scope: str = CSP_SCOPE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate <= 0 or burst < 1 or not 1 <= lease <= burst:
            raise ValueError("rate must be positive, burst at least 1 and lease 1 to burst")
        self.rate = rate
        self.burst = burst
        self.lease = lease
        self.scope = scope
        self._buckets = buckets
        # Tokens leased from the shared bucket and not spent yet, per key.
        self._leased: dict[str, int] = {}
        self._local = RateLimiter(rate, burst, clock=clock)
        self._fallback = _Fallback(scope)

    def leased(self, key: str) -> int:
        return self._leased.get(key, 0)

    def _hold(self, key: str, tokens: int) -> None:
        if tokens:
            self._leased[key] = tokens
        else:
            self._leased.pop(key, None)

    async def acquire(self, key: str, cost: int = 1) -> float:
        """Take ``cost`` tokens for ``key``: 0.0 when taken, otherwise the seconds until
        they will be there (and nothing is taken). A cost above ``burst`` is charged as
        ``burst``."""
        cost = max(1, min(cost, self.burst))
        # Spend leased tokens first. Every change to _leased happens between awaits, so
        # concurrent requests can't spend the same token twice.
        use = min(self.leased(key), cost)
        self._hold(key, self.leased(key) - use)
        need = cost - use
        if not need:
            return 0.0
        try:
            granted, wait = await self._buckets.take(
                self.scope,
                key,
                need=need,
                want=max(need, self.lease),
                rate=self.rate,
                burst=self.burst,
            )
        except Exception as exc:
            self._fallback.failed(exc)
            self._hold(key, self.leased(key) + use)
            return await self._local.acquire(key, cost)
        self._fallback.recovered()
        if granted:
            self._hold(key, self.leased(key) + granted - need)
            return 0.0
        self._hold(key, self.leased(key) + use)
        return wait


@dataclass(slots=True)
class _Seen:
    tokens: float
    at: float


class SharedFailureThrottle:
    """The failed API key throttle, shared through the database.

    Has the same :meth:`wait` and :meth:`fail` as
    :class:`~script_sentinel.ratelimit.FailureThrottle`.
    """

    def __init__(
        self,
        buckets: SharedBuckets,
        rate: float,
        burst: int,
        *,
        sync_seconds: float = 1.0,
        max_keys: int = 10_000,
        scope: str = AUTH_SCOPE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate <= 0 or burst < 1 or max_keys < 1 or sync_seconds < 0:
            raise ValueError(
                "rate must be positive, burst and max_keys at least 1, sync_seconds not negative"
            )
        self.rate = rate
        self.burst = burst
        self.sync_seconds = sync_seconds
        self.max_keys = max_keys
        self.scope = scope
        self._buckets = buckets
        self._clock = clock
        # What this replica last read or wrote per key, oldest first; also its own count
        # while the database can't be reached.
        self._seen: dict[str, _Seen] = {}
        self._local = FailureThrottle(rate, burst, max_keys=max_keys, clock=clock)
        self._fallback = _Fallback(scope)

    def _tokens(self, seen: _Seen, now: float) -> float:
        return _refilled(seen.tokens, seen.at, now, self.rate, self.burst)

    def _wait(self, tokens: float) -> float:
        return 0.0 if tokens >= 1 else (1 - tokens) / self.rate

    def _remember(self, key: str, tokens: float) -> None:
        self._seen.pop(key, None)
        while len(self._seen) >= self.max_keys:
            del self._seen[next(iter(self._seen))]
        self._seen[key] = _Seen(tokens, self._clock())

    async def wait(self, key: str) -> float:
        """Seconds until ``key`` has a failure left: 0.0 while it has one."""
        seen = self._seen.get(key)
        if seen is not None:
            now = self._clock()
            if now - seen.at < self.sync_seconds:
                return self._wait(self._tokens(seen, now))
        try:
            tokens = await self._buckets.peek(self.scope, key, rate=self.rate, burst=self.burst)
        except Exception as exc:
            self._fallback.failed(exc)
            return await self._local.wait(key)
        self._fallback.recovered()
        self._remember(key, tokens)
        return self._wait(tokens)

    async def fail(self, key: str) -> None:
        """Charge one failure to ``key``."""
        try:
            tokens = await self._buckets.charge(self.scope, key, rate=self.rate, burst=self.burst)
        except Exception as exc:
            self._fallback.failed(exc)
            await self._local.fail(key)
            return
        self._fallback.recovered()
        self._remember(key, tokens)

    def __len__(self) -> int:
        return len(self._seen)
