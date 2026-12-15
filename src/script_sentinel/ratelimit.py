"""Keyed token buckets: the CSP report collector's limit and the failed-key throttle.

Each key (a site) gets a bucket holding up to ``burst`` tokens that refills at ``rate``
tokens per second. A request costs one token per report it carries, so a browser's
batched Reporting API delivery is charged for what it actually sends.

The buckets live in the process: with several API replicas each one enforces the limit
on its own share of the traffic. That is the default, and enough to stop a single noisy
page from drowning one collector; ``SENTINEL_LIMIT_STORE=database`` shares the buckets
between replicas instead (limitstore.py), with these classes as each replica's fallback.

The methods are coroutines, like the shared ones', though these never wait on anything.

:class:`FailureThrottle` counts failed API key attempts per client address the same way,
but is only charged when an attempt fails, and is checked before a key is looked up.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol


class ReportLimiter(Protocol):
    """What the CSP report collector charges: :class:`RateLimiter` or a shared one."""

    async def acquire(self, key: str, cost: int = 1) -> float: ...


class AttemptThrottle(Protocol):
    """What the API key check consults: :class:`FailureThrottle` or a shared one."""

    async def wait(self, key: str) -> float: ...

    async def fail(self, key: str) -> None: ...


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    def __init__(
        self, rate: float, burst: int, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if rate <= 0 or burst < 1:
            raise ValueError("rate must be positive and burst at least 1")
        self.rate = rate
        self.burst = burst
        self._clock = clock
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    async def acquire(self, key: str, cost: int = 1) -> float:
        """Take ``cost`` tokens from ``key``'s bucket.

        Returns 0.0 when they were taken, otherwise the seconds until the bucket will hold
        enough (and takes nothing). A cost above ``burst`` is charged as ``burst``, so a
        request is never refused forever.
        """
        cost = max(1, min(cost, self.burst))
        with self._lock:
            now = self._clock()
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = self._buckets[key] = _Bucket(float(self.burst), now)
            else:
                elapsed = max(0.0, now - bucket.updated)
                bucket.tokens = min(float(self.burst), bucket.tokens + elapsed * self.rate)
                bucket.updated = now
            if bucket.tokens >= cost:
                bucket.tokens -= cost
                return 0.0
            return (cost - bucket.tokens) / self.rate


def retry_after(seconds: float) -> str:
    """A ``Retry-After`` header value: whole seconds, at least 1."""
    return str(max(1, math.ceil(seconds)))


class FailureThrottle:
    """Counts failures per key and says when a key has used up its allowance.

    Each key gets ``burst`` failures that refill at ``rate`` per second. :meth:`wait`
    tells how long until the key may try again (0.0 if it may now) without charging
    anything, and :meth:`fail` charges one failure. A success charges nothing, so a client
    whose key works is never slowed down by this until it starts failing.

    Keys are client addresses, which an attacker can pick from a large range, so at most
    ``max_keys`` are tracked. When a new key would go over that, buckets that have refilled
    (which behave like no bucket) are dropped first, then the ones idle the longest.
    """

    def __init__(
        self,
        rate: float,
        burst: int,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate <= 0 or burst < 1 or max_keys < 1:
            raise ValueError("rate must be positive, and burst and max_keys at least 1")
        self.rate = rate
        self.burst = burst
        self.max_keys = max_keys
        self._clock = clock
        # Ordered by last update, oldest first (fail() moves a key to the end).
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def _tokens(self, bucket: _Bucket, now: float) -> float:
        elapsed = max(0.0, now - bucket.updated)
        return min(float(self.burst), bucket.tokens + elapsed * self.rate)

    async def wait(self, key: str) -> float:
        """Seconds until ``key`` has a failure left: 0.0 while it has one."""
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                return 0.0
            tokens = self._tokens(bucket, self._clock())
            return 0.0 if tokens >= 1 else (1 - tokens) / self.rate

    async def fail(self, key: str) -> None:
        """Charge one failure to ``key`` (never below zero)."""
        with self._lock:
            now = self._clock()
            bucket = self._buckets.pop(key, None)
            if bucket is None:
                self._make_room(now)
                bucket = _Bucket(float(self.burst), now)
            bucket.tokens = max(0.0, self._tokens(bucket, now) - 1)
            bucket.updated = now
            self._buckets[key] = bucket

    def _make_room(self, now: float) -> None:
        if len(self._buckets) < self.max_keys:
            return
        for key in [k for k, b in self._buckets.items() if self._tokens(b, now) >= self.burst]:
            del self._buckets[key]
        while len(self._buckets) >= self.max_keys:
            del self._buckets[next(iter(self._buckets))]

    def __len__(self) -> int:
        return len(self._buckets)
