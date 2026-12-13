from __future__ import annotations

import pytest

from script_sentinel.ratelimit import FailureThrottle, RateLimiter, retry_after


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_a_bucket_starts_full_and_refills_at_the_rate() -> None:
    clock = Clock()
    limiter = RateLimiter(rate=2.0, burst=4, clock=clock)
    assert [limiter.acquire("shop") for _ in range(4)] == [0.0] * 4
    assert limiter.acquire("shop") == pytest.approx(0.5)
    clock.now += 0.5
    assert limiter.acquire("shop") == 0.0
    assert limiter.acquire("shop") == pytest.approx(0.5)


def test_refills_never_exceed_the_burst() -> None:
    clock = Clock()
    limiter = RateLimiter(rate=10.0, burst=3, clock=clock)
    limiter.acquire("shop", 3)
    clock.now += 3600
    assert limiter.acquire("shop", 3) == 0.0
    assert limiter.acquire("shop") == pytest.approx(0.1)


def test_a_refused_request_takes_nothing() -> None:
    clock = Clock()
    limiter = RateLimiter(rate=1.0, burst=5, clock=clock)
    limiter.acquire("shop", 3)
    assert limiter.acquire("shop", 3) == pytest.approx(1.0)
    assert limiter.acquire("shop", 2) == 0.0


def test_costs_are_clamped_and_keys_are_independent() -> None:
    clock = Clock()
    limiter = RateLimiter(rate=1.0, burst=5, clock=clock)
    assert limiter.acquire("shop", 50) == 0.0  # charged as the whole burst
    assert limiter.acquire("shop", 0) == pytest.approx(1.0)  # charged as one
    assert limiter.acquire("blog", 5) == 0.0


def test_a_clock_going_backwards_refills_nothing() -> None:
    clock = Clock()
    limiter = RateLimiter(rate=1.0, burst=1, clock=clock)
    limiter.acquire("shop")
    clock.now -= 100
    assert limiter.acquire("shop") == pytest.approx(1.0)


@pytest.mark.parametrize(("rate", "burst"), [(0.0, 1), (-1.0, 1), (1.0, 0)])
def test_invalid_limits(rate: float, burst: int) -> None:
    with pytest.raises(ValueError, match="rate"):
        RateLimiter(rate=rate, burst=burst)


@pytest.mark.parametrize(("seconds", "header"), [(0.01, "1"), (1.0, "1"), (1.2, "2"), (30, "30")])
def test_retry_after(seconds: float, header: str) -> None:
    assert retry_after(seconds) == header


def test_the_throttle_counts_only_failures() -> None:
    clock = Clock()
    throttle = FailureThrottle(rate=0.5, burst=3, clock=clock)
    assert throttle.wait("10.0.0.1") == 0.0
    assert len(throttle) == 0  # asking charges nothing and tracks nothing
    for _ in range(3):
        assert throttle.wait("10.0.0.1") == 0.0
        throttle.fail("10.0.0.1")
    assert throttle.wait("10.0.0.1") == pytest.approx(2.0)
    assert throttle.wait("10.0.0.2") == 0.0
    clock.now += 1.0
    assert throttle.wait("10.0.0.1") == pytest.approx(1.0)
    clock.now += 1.0
    assert throttle.wait("10.0.0.1") == 0.0
    # Failing while throttled never goes below zero, so the wait stays bounded.
    for _ in range(10):
        throttle.fail("10.0.0.1")
    assert throttle.wait("10.0.0.1") == pytest.approx(2.0)
    clock.now += 3600
    assert throttle.wait("10.0.0.1") == 0.0
    throttle.fail("10.0.0.1")
    throttle.fail("10.0.0.1")
    assert throttle.wait("10.0.0.1") == 0.0  # refilled to the burst, not beyond


def test_the_throttle_tracks_a_bounded_number_of_addresses() -> None:
    clock = Clock()
    throttle = FailureThrottle(rate=0.5, burst=2, max_keys=3, clock=clock)
    for address in ("a", "b", "c"):
        throttle.fail(address)
        throttle.fail(address)
        clock.now += 0.1
    assert len(throttle) == 3
    # Nothing has refilled, so the longest idle address makes room.
    throttle.fail("d")
    throttle.fail("d")
    assert len(throttle) == 3
    assert throttle.wait("a") == 0.0  # forgotten
    assert throttle.wait("b") > 0
    # Refilled buckets are dropped before anyone still throttled: b refills 4 s after
    # its last failure, c and d a little later.
    clock.now = 1004.15
    throttle.fail("e")
    assert len(throttle) == 3
    # c and d were kept: one more failure puts them under one attempt left, which a
    # fresh bucket wouldn't be.
    for address in ("c", "d"):
        throttle.fail(address)
        assert throttle.wait(address) > 0, address


@pytest.mark.parametrize(("rate", "burst", "max_keys"), [(0.0, 1, 1), (1.0, 0, 1), (1.0, 1, 0)])
def test_invalid_throttles(rate: float, burst: int, max_keys: int) -> None:
    with pytest.raises(ValueError, match="rate"):
        FailureThrottle(rate=rate, burst=burst, max_keys=max_keys)
