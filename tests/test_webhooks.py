from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import uuid
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from prometheus_client import REGISTRY
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from script_sentinel import outbox, sites, webhooks
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import (
    DeliveryStatus,
    EventKind,
    OutboxEvent,
    Severity,
    WebhookDelivery,
    WebhookFormat,
)
from script_sentinel.webhooks import (
    DeliveryPolicy,
    Dispatcher,
    EventView,
    HttpSender,
    SendResult,
)

T0 = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
SECRET = "whsec_" + base64.b64encode(b"k" * 32).decode()
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load_receiver() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "webhook_receiver", EXAMPLES / "webhook_receiver.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


receiver_mod = _load_receiver()


class Clock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


# --- Signatures ------------------------------------------------------------------------------


def test_secrets() -> None:
    secret = webhooks.new_secret()
    assert secret.startswith("whsec_")
    assert len(webhooks.secret_key(secret)) == 32
    assert secret != webhooks.new_secret()
    assert webhooks.secret_hint(secret) == secret[:10] + "…"
    with pytest.raises(ValueError, match="start with"):
        webhooks.secret_key("abc")
    with pytest.raises(ValueError, match="base64"):
        webhooks.secret_key("whsec_***")
    with pytest.raises(ValueError, match="16 bytes"):
        webhooks.secret_key("whsec_" + base64.b64encode(b"short").decode())


def test_signature_matches_the_standard_webhooks_scheme() -> None:
    body = b'{"type":"webhook.test"}'
    expected = base64.b64encode(
        hmac.new(b"k" * 32, b"msg_1.1700000000." + body, hashlib.sha256).digest()
    ).decode()
    assert webhooks.sign(SECRET, "msg_1", 1_700_000_000, body) == "v1," + expected
    headers = webhooks.signed_headers(SECRET, "msg_1", 1_700_000_000, body)
    assert headers["webhook-id"] == "msg_1"
    assert headers["webhook-timestamp"] == "1700000000"
    assert headers["content-type"] == "application/json"


def test_verify() -> None:
    body = b"{}"
    headers = webhooks.signed_headers(SECRET, "m", 1000, body)
    assert webhooks.verify(SECRET, headers, body, now=1000)
    upper = {k.upper(): v for k, v in headers.items()}
    assert webhooks.verify(SECRET, upper, body, now=1200)
    # Rotation: any one valid signature among several.
    rotated = {**headers, "webhook-signature": "v1,bogus " + headers["webhook-signature"]}
    assert webhooks.verify(SECRET, rotated, body, now=1000)
    assert not webhooks.verify(SECRET, headers, b"{ }", now=1000)
    assert not webhooks.verify(webhooks.new_secret(), headers, body, now=1000)
    assert not webhooks.verify(SECRET, headers, body, now=1000 + 301)
    assert not webhooks.verify(SECRET, headers, body, now=1000 - 301)
    assert webhooks.verify(SECRET, headers, body, now=1000 + 301, tolerance=400)
    for missing in ("webhook-id", "webhook-timestamp", "webhook-signature"):
        assert not webhooks.verify(
            SECRET, {k: v for k, v in headers.items() if k != missing}, body, now=1000
        )
    assert not webhooks.verify(SECRET, {**headers, "webhook-timestamp": "-5"}, body, now=1000)
    v2 = {**headers, "webhook-signature": headers["webhook-signature"].replace("v1,", "v2,")}
    assert not webhooks.verify(SECRET, v2, body, now=1000)
    # Without `now`, the wall clock is used.
    fresh = webhooks.signed_headers(SECRET, "m", int(datetime.now(UTC).timestamp()), body)
    assert webhooks.verify(SECRET, fresh, body)


# --- Rendering -------------------------------------------------------------------------------


def _event(kind: EventKind, severity: Severity = Severity.HIGH, **data: Any) -> EventView:
    return EventView(
        id=uuid.UUID(int=1),
        kind=kind,
        severity=severity,
        summary="2 new findings on shop (worst: high)",
        data={"site": "shop", **data},
        created_at=T0,
    )


FINDINGS: dict[str, Any] = {
    "total": 3,
    "findings": [
        {
            "id": "f1",
            "kind": "script.changed",
            "severity": "high",
            "title": "Script changed: https://cdn.test/a.js",
            "locator": "https://cdn.test/a.js",
        },
        {
            "id": "f2",
            "kind": "script.added",
            "severity": "medium",
            "title": "New <script> & friends",
            "locator": "https://shop.test/#inline-1",
        },
    ],
}


def test_text_lists_findings_and_escapes_mrkdwn() -> None:
    text = webhooks.text_for(_event(EventKind.FINDINGS_RAISED, **FINDINGS))
    lines = text.splitlines()
    assert lines[0] == ":rotating_light: *script-sentinel: 2 new findings on shop (worst: high)*"
    # The locator is left out when the title already names it.
    assert lines[1] == "• *high* script.changed: Script changed: https://cdn.test/a.js"
    assert lines[2] == (
        "• *medium* script.added: New &lt;script&gt; &amp; friends `https://shop.test/#inline-1`"
    )
    assert lines[3] == "…and 1 more"


@pytest.mark.parametrize(
    ("kind", "severity", "emoji"),
    [
        (EventKind.SCAN_RECOVERED, Severity.INFO, ":white_check_mark:"),
        (EventKind.WEBHOOK_TEST, Severity.INFO, ":test_tube:"),
        (EventKind.FINDINGS_RAISED, Severity.MEDIUM, ":warning:"),
        (EventKind.FINDINGS_RAISED, Severity.LOW, ":information_source:"),
        (EventKind.FINDINGS_RAISED, Severity.CRITICAL, ":rotating_light:"),
    ],
)
def test_text_emoji(kind: EventKind, severity: Severity, emoji: str) -> None:
    assert webhooks.text_for(_event(kind, severity)).startswith(emoji + " ")


def test_text_for_failures_and_truncation() -> None:
    text = webhooks.text_for(
        _event(
            EventKind.SCAN_FAILED,
            error="no page could be inventoried: <html>",
            last_success_at=None,
            next_run_at="2026-11-30T13:00:00+00:00",
        )
    )
    assert "Last error: no page could be inventoried: &lt;html&gt;" in text
    assert "Last successful scan: never. Next attempt: 2026-11-30T13:00:00+00:00" in text
    many: dict[str, Any] = {
        "total": 400,
        "findings": [
            {"kind": "script.added", "severity": "low", "title": "x" * 200, "locator": None}
        ]
        * 40,
    }
    long = webhooks.text_for(_event(EventKind.FINDINGS_RAISED, **many))
    assert len(long) == 3000
    assert long.endswith("…")


def test_render_json_and_slack() -> None:
    event = _event(EventKind.FINDINGS_RAISED, **FINDINGS)
    payload = json.loads(webhooks.render(event, WebhookFormat.JSON))
    assert payload["id"] == str(uuid.UUID(int=1))
    assert payload["type"] == "findings.raised"
    assert payload["site"] == "shop"
    assert payload["severity"] == "high"
    assert payload["created_at"] == T0.isoformat()
    assert payload["data"]["findings"][0]["id"] == "f1"
    assert payload["text"] == webhooks.text_for(event)

    slack = json.loads(webhooks.render(event, WebhookFormat.SLACK))
    assert set(slack) == {"text", "blocks"}
    assert slack["blocks"][0] == {
        "type": "section",
        "text": {"type": "mrkdwn", "text": webhooks.text_for(event)},
    }
    context = slack["blocks"][1]["elements"][0]["text"]
    assert context == f"script-sentinel · shop · findings.raised · {T0.isoformat()}"
    unscoped = EventView(
        id=uuid.uuid4(),
        kind=EventKind.WEBHOOK_TEST,
        severity=Severity.INFO,
        summary="test",
        data={"site": None},
        created_at=T0,
    )
    assert (
        "· all sites ·"
        in json.loads(webhooks.render(unscoped, WebhookFormat.SLACK))["blocks"][1]["elements"][0][
            "text"
        ]
    )


# --- Registry --------------------------------------------------------------------------------


async def test_webhook_registry(session: AsyncSession) -> None:
    await sites.create_site(
        session, name="shop", allowed_origins=["https://shop.test"], scan_interval_hours=24
    )
    hook = await webhooks.create_webhook(session, name="ops", url=" https://hooks.test/a ")
    assert hook.url == "https://hooks.test/a"
    assert hook.events == sorted(webhooks.DEFAULT_EVENTS)
    assert (hook.min_severity, hook.format, hook.enabled) == (
        Severity.MEDIUM,
        WebhookFormat.JSON,
        True,
    )
    assert webhooks.secret_key(hook.secret)
    scoped = await webhooks.create_webhook(
        session,
        name="shop-slack",
        url="http://127.0.0.1:9/x",
        site_name="shop",
        events=["scan.failed", "scan.failed"],
        min_severity=Severity.HIGH,
        fmt=WebhookFormat.SLACK,
        secret=SECRET,
    )
    assert scoped.events == ["scan.failed"]
    assert scoped.secret == SECRET
    assert [h.name for h in await webhooks.list_webhooks(session)] == ["ops", "shop-slack"]
    names = await webhooks.site_names(session, [hook, scoped])
    assert names == {scoped.site_id: "shop"}
    assert await webhooks.site_names(session, [hook]) == {}

    updated = await webhooks.update_webhook(
        session,
        "ops",
        url="https://hooks.test/b",
        events=["findings.raised"],
        min_severity=Severity.LOW,
        fmt=WebhookFormat.SLACK,
        enabled=False,
    )
    assert (updated.url, updated.events, updated.min_severity, updated.format) == (
        "https://hooks.test/b",
        ["findings.raised"],
        Severity.LOW,
        WebhookFormat.SLACK,
    )
    assert not updated.enabled
    old = updated.secret
    assert (await webhooks.rotate_secret(session, "ops")).secret != old

    await webhooks.delete_webhook(session, "ops")
    with pytest.raises(sites.NotFoundError):
        await webhooks.get_webhook(session, "ops")


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"url": "ftp://x.test/"}, "absolute http"),
        ({"url": "/relative"}, "absolute http"),
        ({"url": "https://user:pw@x.test/"}, "credentials"),
        ({"url": "https://x.test/#frag"}, "fragment"),
        ({"url": "https://x.test/" + "a" * 2048}, "2048"),
        ({"events": []}, "one or more"),
        ({"events": ["webhook.test"]}, "unknown: webhook.test"),
        ({"name": "Not Valid"}, "lowercase"),
        ({"secret": "nope"}, "start with"),
    ],
)
async def test_webhook_validation(
    session: AsyncSession, kwargs: dict[str, object], message: str
) -> None:
    args: dict[str, object] = {"name": "ops", "url": "https://hooks.test/", **kwargs}
    with pytest.raises(sites.ValidationError, match=message):
        await webhooks.create_webhook(session, **args)  # type: ignore[arg-type]


async def test_webhook_conflicts_and_missing(session: AsyncSession) -> None:
    await webhooks.create_webhook(session, name="ops", url="https://hooks.test/")
    with pytest.raises(sites.ConflictError):
        await webhooks.create_webhook(session, name="ops", url="https://hooks.test/")
    await session.rollback()
    with pytest.raises(sites.NotFoundError):
        await webhooks.create_webhook(session, name="x", url="https://h.test/", site_name="nope")
    for call in (webhooks.delete_webhook, webhooks.rotate_secret, webhooks.send_test):
        with pytest.raises(sites.NotFoundError):
            await call(session, "nope")
    with pytest.raises(sites.NotFoundError):
        await webhooks.list_deliveries(session, "nope")
    with pytest.raises(sites.NotFoundError):
        await webhooks.retry_delivery(session, uuid.uuid4())
    with pytest.raises(sites.NotFoundError):
        await webhooks.get_delivery(session, uuid.uuid4())


# --- Delivery --------------------------------------------------------------------------------


class FakeSender:
    """Answers from a script of results, recording every request."""

    def __init__(self, *results: SendResult) -> None:
        self.results = list(results)
        self.sent: list[tuple[str, bytes, dict[str, str]]] = []

    async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
        self.sent.append((url, body, dict(headers)))
        return self.results.pop(0) if self.results else SendResult(status_code=200)


@pytest.fixture
async def maker(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(database_url)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _setup(
    maker: async_sessionmaker[AsyncSession], clock: Clock, *hooks: str
) -> tuple[uuid.UUID, ...]:
    """A site, the named webhooks (all events, min info), and one findings-style event."""
    async with maker() as session, session.begin():
        site = await sites.create_site(
            session, name="shop", allowed_origins=["https://shop.test"], scan_interval_hours=24
        )
        for name in hooks:
            await webhooks.create_webhook(
                session,
                name=name,
                url=f"https://{name}.test/hook",
                min_severity=Severity.INFO,
                secret=SECRET,
                clock=clock,
            )
        event = await outbox.enqueue(
            session,
            site=site,
            kind=EventKind.FINDINGS_RAISED,
            severity=Severity.HIGH,
            dedupe_key="k1",
            summary="1 new finding on shop (worst: high)",
            data={"total": 0, "findings": []},
            clock=clock,
        )
        return tuple(
            d.id
            for d in await session.scalars(
                select(WebhookDelivery).where(WebhookDelivery.event_id == event.id)
            )
        )


async def _delivery(maker: async_sessionmaker[AsyncSession], id_: uuid.UUID) -> WebhookDelivery:
    async with maker() as session:
        delivery = await session.get(WebhookDelivery, id_)
        assert delivery is not None
        return delivery


def _dispatcher(
    maker: async_sessionmaker[AsyncSession],
    sender: FakeSender,
    clock: Clock,
    rng: Callable[[], float] = lambda: 0.5,
    **policy: float,
) -> Dispatcher:
    return Dispatcher(
        maker,
        sender,
        policy=DeliveryPolicy(jitter=0, **policy),  # type: ignore[arg-type]
        clock=clock,
        rng=rng,
        wall=lambda: T0.timestamp(),
    )


async def test_a_delivery_is_signed_and_marked_delivered(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    (delivery_id,) = await _setup(maker, clock, "ops")
    sender = FakeSender()
    stats = await _dispatcher(maker, sender, clock).dispatch()
    assert (stats.claimed, stats.delivered, stats.retrying, stats.failed) == (1, 1, 0, 0)
    ((url, body, headers),) = sender.sent
    assert url == "https://ops.test/hook"
    assert headers["webhook-id"] == str(delivery_id)
    assert headers["webhook-timestamp"] == str(int(T0.timestamp()))
    assert webhooks.verify(SECRET, headers, body, now=T0.timestamp())
    assert json.loads(body)["summary"] == "1 new finding on shop (worst: high)"
    delivery = await _delivery(maker, delivery_id)
    assert (delivery.status, delivery.attempts, delivery.last_status_code) == (
        DeliveryStatus.DELIVERED,
        1,
        200,
    )
    assert delivery.delivered_at == T0
    # Nothing left to send.
    assert (await _dispatcher(maker, sender, clock).dispatch()).claimed == 0


async def test_retries_back_off_then_fail(maker: async_sessionmaker[AsyncSession]) -> None:
    clock = Clock()
    (delivery_id,) = await _setup(maker, clock, "ops")
    sender = FakeSender(
        SendResult(error="ConnectError: refused"),
        SendResult(status_code=503, error="HTTP 503"),
        SendResult(status_code=429, error="HTTP 429", retry_after=600),
    )
    dispatcher = _dispatcher(maker, sender, clock, max_attempts=3, base_seconds=10)
    stats = await dispatcher.dispatch()
    assert (stats.retrying, stats.errors) == (1, [f"{delivery_id}: ConnectError: refused"])
    delivery = await _delivery(maker, delivery_id)
    assert delivery.next_attempt_at == T0 + timedelta(seconds=10)
    assert delivery.last_error == "ConnectError: refused"
    # Not due yet.
    assert (await dispatcher.dispatch()).claimed == 0
    clock.advance(seconds=10)
    assert (await dispatcher.dispatch()).retrying == 1
    delivery = await _delivery(maker, delivery_id)
    assert delivery.next_attempt_at == clock.now + timedelta(seconds=20)
    assert (delivery.attempts, delivery.last_status_code) == (2, 503)
    clock.advance(seconds=20)
    stats = await dispatcher.dispatch()
    assert stats.failed == 1  # the third attempt was the last, Retry-After or not
    delivery = await _delivery(maker, delivery_id)
    assert (delivery.status, delivery.attempts) == (DeliveryStatus.FAILED, 3)

    # Retried by hand: pending again, one more attempt.
    async with maker() as session, session.begin():
        await webhooks.retry_delivery(session, delivery_id, clock=clock)
    assert (await dispatcher.dispatch()).delivered == 1
    async with maker() as session, session.begin():
        with pytest.raises(sites.ConflictError, match="already delivered"):
            await webhooks.retry_delivery(session, delivery_id)


async def test_attempts_are_counted_and_traced_without_the_url(
    maker: async_sessionmaker[AsyncSession], spans: InMemorySpanExporter
) -> None:
    def count(outcome: str) -> float:
        value = REGISTRY.get_sample_value("sentinel_webhook_attempts_total", {"outcome": outcome})
        return value or 0.0

    before = {o: count(o) for o in ("delivered", "retrying", "failed")}
    clock = Clock()
    await _setup(maker, clock, "ops", "audit", "pager")
    sender = FakeSender(
        SendResult(status_code=503, error="HTTP 503"),
        SendResult(status_code=410, error="HTTP 410"),
    )
    stats = await _dispatcher(maker, sender, clock).dispatch()
    assert (stats.delivered, stats.retrying, stats.failed) == (1, 1, 1)
    assert {o: count(o) - before[o] for o in before} == {
        "delivered": 1,
        "retrying": 1,
        "failed": 1,
    }
    traced = [s for s in spans.get_finished_spans() if s.name == "webhook.deliver"]
    codes = sorted(str(dict(s.attributes or {})["http.response.status_code"]) for s in traced)
    assert codes == ["200", "410", "503"]
    assert sorted(s.status.status_code.name for s in traced) == ["ERROR", "ERROR", "UNSET"]
    (batch,) = [s for s in spans.get_finished_spans() if s.name == "webhook.dispatch"]
    assert batch.attributes == {"claimed": 3}
    for span in traced:
        assert span.parent is not None
        assert span.parent.span_id == batch.context.span_id
        assert span.attributes is not None
        assert span.attributes["attempt"] == 1
        assert not any(".test/hook" in str(v) for v in span.attributes.values())
    # An idle poll leaves no trace.
    spans.clear()
    assert (await _dispatcher(maker, sender, clock).dispatch()).claimed == 0
    assert spans.get_finished_spans() == ()


async def test_retry_after_wins_when_longer(maker: async_sessionmaker[AsyncSession]) -> None:
    clock = Clock()
    (delivery_id,) = await _setup(maker, clock, "ops")
    sender = FakeSender(SendResult(status_code=429, retry_after=900))
    await _dispatcher(maker, sender, clock, base_seconds=10, max_retry_after_seconds=600).dispatch()
    delivery = await _delivery(maker, delivery_id)
    assert delivery.next_attempt_at == T0 + timedelta(seconds=600)  # capped


@pytest.mark.parametrize("code", [301, 400, 401, 404, 410, 422])
async def test_permanent_failures_are_not_retried(
    maker: async_sessionmaker[AsyncSession], code: int
) -> None:
    clock = Clock()
    (delivery_id,) = await _setup(maker, clock, "ops")
    sender = FakeSender(SendResult(status_code=code, error=f"HTTP {code}"))
    assert (await _dispatcher(maker, sender, clock).dispatch()).failed == 1
    delivery = await _delivery(maker, delivery_id)
    assert (delivery.status, delivery.attempts) == (DeliveryStatus.FAILED, 1)


async def test_disabled_webhooks_keep_their_deliveries(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    await _setup(maker, clock, "a", "b")
    async with maker() as session, session.begin():
        await webhooks.update_webhook(session, "b", enabled=False)
    sender = FakeSender()
    dispatcher = _dispatcher(maker, sender, clock)
    assert (await dispatcher.dispatch()).delivered == 1
    assert [url for url, _, _ in sender.sent] == ["https://a.test/hook"]
    async with maker() as session:
        (pending,) = await webhooks.list_deliveries(session, "b")
        assert pending.status is DeliveryStatus.PENDING
    async with maker() as session, session.begin():
        await webhooks.update_webhook(session, "b", enabled=True)
    assert (await dispatcher.dispatch()).delivered == 1
    async with maker() as session:
        rows = await webhooks.list_deliveries(session, "b")
        assert [d.status for d in rows] == [DeliveryStatus.DELIVERED]
        assert rows[0].event.kind is EventKind.FINDINGS_RAISED
        assert rows[0].webhook.name == "b"
        assert len(await webhooks.list_deliveries(session, status=DeliveryStatus.DELIVERED)) == 2
        assert await webhooks.list_deliveries(session, status=DeliveryStatus.FAILED) == []


async def test_a_lease_keeps_a_claimed_delivery_from_being_claimed_again(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    (delivery_id,) = await _setup(maker, clock, "ops")
    release = asyncio.Event()

    class SlowSender(FakeSender):
        async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
            await release.wait()
            return await super().send(url, body, headers)

    slow = SlowSender()
    first = asyncio.create_task(_dispatcher(maker, slow, clock).dispatch())
    for _ in range(100):
        if (await _delivery(maker, delivery_id)).next_attempt_at > T0:
            break
        await asyncio.sleep(0.01)
    other = FakeSender()
    assert (await _dispatcher(maker, other, clock).dispatch()).claimed == 0
    # A crashed dispatcher's lease runs out, and the delivery is picked up again.
    clock.advance(seconds=121)
    assert (await _dispatcher(maker, other, clock).dispatch()).delivered == 1
    release.set()
    stats = await first
    # The late answer finds the delivery already done and leaves it alone.
    assert (stats.claimed, stats.delivered) == (1, 0)
    delivery = await _delivery(maker, delivery_id)
    assert (delivery.status, delivery.attempts) == (DeliveryStatus.DELIVERED, 1)


async def test_a_delivery_removed_mid_flight_is_ignored(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    await _setup(maker, clock, "ops")

    class RemovingSender(FakeSender):
        async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
            async with maker() as session, session.begin():
                await webhooks.delete_webhook(session, "ops")
            return SendResult(status_code=200)

    stats = await _dispatcher(maker, RemovingSender(), clock).dispatch()
    assert (stats.claimed, stats.delivered) == (1, 0)


async def test_drain_stops_after_its_rounds(maker: async_sessionmaker[AsyncSession]) -> None:
    clock = Clock()
    await _setup(maker, clock, "a", "b", "c")
    stats = await _dispatcher(maker, FakeSender(), clock).drain(limit=1, rounds=2)
    assert stats.delivered == 2
    async with maker() as session, session.begin():
        hook = await webhooks.update_webhook(session, "c", min_severity=Severity.HIGH)
        assert (hook.min_severity, hook.format) == (Severity.HIGH, WebhookFormat.JSON)


async def test_drain_and_concurrency(maker: async_sessionmaker[AsyncSession]) -> None:
    clock = Clock()
    await _setup(maker, clock, *[f"h{i}" for i in range(5)])
    sender = FakeSender()
    stats = await _dispatcher(maker, sender, clock, concurrency=2).drain(limit=2)
    assert (stats.claimed, stats.delivered) == (5, 5)
    assert stats.to_dict()["delivered"] == 5
    assert len({url for url, _, _ in sender.sent}) == 5


async def test_dispatchers_never_claim_the_same_delivery(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    # On PostgreSQL the claims skip each other's locked rows; on SQLite they serialize.
    clock = Clock()
    await _setup(maker, clock, *[f"h{i}" for i in range(12)])

    class SlowSender(FakeSender):
        async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
            await asyncio.sleep(0.01)
            return await super().send(url, body, headers)

    senders = [SlowSender() for _ in range(3)]
    results = await asyncio.gather(*(_dispatcher(maker, s, clock).drain(limit=4) for s in senders))
    sent = [headers["webhook-id"] for s in senders for _, _, headers in s.sent]
    assert len(sent) == len(set(sent)) == 12
    assert sum(r.delivered for r in results) == 12


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_attempts": 0},
        {"base_seconds": 0},
        {"base_seconds": 10, "max_seconds": 1},
        {"jitter": 1},
        {"lease_seconds": 0},
        {"concurrency": 0},
    ],
)
def test_delivery_policy_validation(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError, match=r"must|need"):
        DeliveryPolicy(**kwargs)  # type: ignore[arg-type]


def test_delivery_policy_delay() -> None:
    policy = DeliveryPolicy(base_seconds=30, max_seconds=100, jitter=0)
    half = lambda: 0.5  # noqa: E731
    assert [policy.delay(n, None, half).total_seconds() for n in (1, 2, 3, 4)] == [30, 60, 100, 100]
    assert policy.delay(1, float("inf"), half).total_seconds() == 30
    assert policy.delay(1, 5, half).total_seconds() == 30
    jittery = DeliveryPolicy(base_seconds=100, jitter=0.5)
    assert jittery.delay(1, None, lambda: 0).total_seconds() == 50


def test_parse_retry_after() -> None:
    assert webhooks.parse_retry_after(None, T0) is None
    assert webhooks.parse_retry_after("", T0) is None
    assert webhooks.parse_retry_after(" 120 ", T0) == 120
    assert webhooks.parse_retry_after("Mon, 30 Nov 2026 12:05:00 GMT", T0) == 300
    assert webhooks.parse_retry_after("Mon, 30 Nov 2026 11:00:00 GMT", T0) == 0
    assert webhooks.parse_retry_after("soon", T0) is None
    assert webhooks.parse_retry_after("Mon, 30 Nov 2026 12:05:00 -0000", T0) is None


# --- The HTTP sender against a real receiver ---------------------------------------------


async def test_http_sender_and_the_example_receiver() -> None:
    lines: list[str] = []
    receiver = receiver_mod.Receiver(SECRET, fail_first=1, write=lines.append)
    with receiver_mod.start(receiver) as url:
        sender = HttpSender(timeout_seconds=5)
        try:
            body = b'{"type":"webhook.test"}'
            now = int(datetime.now(UTC).timestamp())
            first = await sender.send(url, body, webhooks.signed_headers(SECRET, "m1", now, body))
            assert (first.status_code, first.error, first.ok, first.retryable) == (
                503,
                "HTTP 503",
                False,
                True,
            )
            second = await sender.send(url, body, webhooks.signed_headers(SECRET, "m1", now, body))
            assert second.ok
            assert second.error is None
            forged = webhooks.signed_headers(webhooks.new_secret(), "m2", now, body)
            third = await sender.send(url, body, forged)
            assert (third.status_code, third.retryable) == (401, False)
        finally:
            await sender.aclose()
    assert [r["verified"] for r in receiver.received] == [True, True, False]
    assert json.loads(lines[1])["payload"] == {"type": "webhook.test"}


async def test_http_sender_errors_and_retry_after() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/busy":
            return httpx.Response(429, headers={"retry-after": "42"})
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"location": "https://elsewhere.test/"})
        raise httpx.ConnectError("refused", request=request)

    sender = HttpSender(transport=httpx.MockTransport(handler), clock=lambda: T0)
    try:
        busy = await sender.send("https://h.test/busy", b"{}", {})
        assert (busy.status_code, busy.retry_after, busy.retryable) == (429, 42.0, True)
        moved = await sender.send("https://h.test/moved", b"{}", {})
        assert (moved.status_code, moved.retryable) == (302, False)
        down = await sender.send("https://h.test/down", b"{}", {})
        assert down.status_code is None
        assert down.error == "ConnectError: refused"
        assert down.retryable
    finally:
        await sender.aclose()


async def test_http_sender_times_out() -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)  # pragma: no cover - cut off first

    sender = HttpSender(timeout_seconds=0.05, transport=httpx.MockTransport(slow))
    try:
        result = await sender.send("https://h.test/", b"{}", {})
        assert result.status_code is None
        assert result.error is not None
        assert result.error.startswith("TimeoutError")
    finally:
        await sender.aclose()


async def test_send_test_targets_one_webhook(session: AsyncSession) -> None:
    site = await sites.create_site(
        session, name="shop", allowed_origins=["https://shop.test"], scan_interval_hours=24
    )
    await webhooks.create_webhook(
        session, name="scoped", url="https://h.test/", site_name="shop", events=["scan.failed"]
    )
    await webhooks.create_webhook(session, name="other", url="https://o.test/")
    event = await webhooks.send_test(session, "scoped")
    assert event.kind is EventKind.WEBHOOK_TEST
    assert event.site_id == site.id
    deliveries = list(await session.scalars(select(WebhookDelivery)))
    assert len(deliveries) == 1
    assert (await session.get(OutboxEvent, event.id)) is not None
    unscoped = await webhooks.send_test(session, "other")
    assert unscoped.site_id is None
    assert unscoped.data == {"site": None, "webhook": "other"}
