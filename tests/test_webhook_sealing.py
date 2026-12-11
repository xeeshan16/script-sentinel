"""Webhook URLs and secrets encrypted at rest: registry, delivery, reseal, API and CLI."""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import AsyncIterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from typer.testing import CliRunner

from script_sentinel import outbox, sealing, sites, webhooks
from script_sentinel.app import create_app
from script_sentinel.cli import EXIT_NOT_SEALED, app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker, migrate
from script_sentinel.db.models import (
    DeliveryStatus,
    EventKind,
    Severity,
    Webhook,
    WebhookDelivery,
)
from script_sentinel.sealing import Keyring, KeyringError, UnsealError
from script_sentinel.webhooks import Dispatcher
from tests.test_webhooks import SECRET, T0, Clock, FakeSender

K1 = base64.b64encode(b"1" * 32).decode()
K2 = base64.b64encode(b"2" * 32).decode()
RING1 = Keyring.parse(f"k1={K1}")
RING21 = Keyring.parse(f"k2={K2},k1={K1}")
RING2 = Keyring.parse(f"k2={K2}")


@pytest.fixture
async def maker(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(database_url)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _stored(maker: async_sessionmaker[AsyncSession], name: str) -> Webhook:
    async with maker() as session:
        hook = await session.scalar(select(Webhook).where(Webhook.name == name))
        assert hook is not None
        return hook


async def test_registry_writes_sealed_values(session: AsyncSession) -> None:
    hook = await webhooks.create_webhook(
        session, name="ops", url="https://hooks.test/a?token=t0p", keyring=RING1
    )
    await session.commit()
    assert hook.url.startswith("sealed:v1:k1:")
    assert hook.secret.startswith("sealed:v1:k1:")
    assert "t0p" not in hook.url
    opened = webhooks.credentials(hook, RING1)
    assert opened.url == "https://hooks.test/a?token=t0p"
    assert opened.secret.startswith("whsec_")
    webhooks.secret_key(opened.secret)  # a usable HMAC key

    stored = webhooks.StoredCredentials.of(hook, RING1)
    assert (stored.url, stored.encrypted, stored.key_ids, stored.error) == (
        "https://hooks.test/a?token=t0p",
        True,
        ["k1"],
        None,
    )
    assert stored.secret_hint == webhooks.secret_hint(opened.secret)
    assert stored.describe() == "encrypted (k1)"

    # Changing the URL and rotating the secret seal the new values with the first key.
    await webhooks.update_webhook(session, "ops", url="https://hooks.test/b", keyring=RING21)
    await webhooks.rotate_secret(session, "ops", keyring=RING21)
    assert webhooks.credentials(hook, RING21).url == "https://hooks.test/b"
    assert webhooks.credentials(hook, RING21).secret != opened.secret
    assert webhooks.StoredCredentials.of(hook, RING21).key_ids == ["k2"]

    # Without the key, the listing says why instead of failing.
    missing = webhooks.StoredCredentials.of(hook, RING1)
    assert (missing.url, missing.secret_hint, missing.encrypted) == (None, None, True)
    assert missing.error is not None
    assert "key 'k2', which is not in the keyring (k1)" in missing.error
    with pytest.raises(UnsealError):
        webhooks.credentials(hook, None)


async def test_without_a_keyring_values_are_stored_as_before(session: AsyncSession) -> None:
    hook = await webhooks.create_webhook(
        session, name="ops", url="https://hooks.test/a", secret=SECRET
    )
    assert (hook.url, hook.secret) == ("https://hooks.test/a", SECRET)
    stored = webhooks.StoredCredentials.of(hook, RING1)  # plaintext opens with any keyring
    assert (stored.encrypted, stored.key_ids, stored.describe()) == (False, [], "plaintext")
    # Half and half, e.g. a URL changed after a keyring was configured.
    await webhooks.update_webhook(session, "ops", url="https://hooks.test/b", keyring=RING1)
    stored = webhooks.StoredCredentials.of(hook, RING1)
    assert (stored.encrypted, stored.describe()) == (False, "partly encrypted (k1)")


async def test_a_sealed_value_moved_to_another_row_does_not_open(session: AsyncSession) -> None:
    """Someone who can write the database but has no key can't swap destinations."""
    a = await webhooks.create_webhook(session, name="a", url="https://a.test/", keyring=RING1)
    b = await webhooks.create_webhook(session, name="b", url="https://b.test/", keyring=RING1)
    b.url = a.url
    with pytest.raises(UnsealError, match="belongs to another row or field"):
        webhooks.credentials(b, RING1)
    a.url, a.secret = a.secret, a.url
    with pytest.raises(UnsealError, match="belongs to another row or field"):
        webhooks.credentials(a, RING1)


async def _queue(maker: async_sessionmaker[AsyncSession], clock: Clock) -> uuid.UUID:
    async with maker() as session, session.begin():
        site = await sites.create_site(
            session, name="shop", allowed_origins=["https://shop.test"], scan_interval_hours=24
        )
        await webhooks.create_webhook(
            session,
            name="ops",
            url="https://ops.test/hook",
            min_severity=Severity.INFO,
            secret=SECRET,
            keyring=RING1,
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
        delivery = await session.scalar(
            select(WebhookDelivery).where(WebhookDelivery.event_id == event.id)
        )
        assert delivery is not None
        return delivery.id


def _dispatcher(
    maker: async_sessionmaker[AsyncSession],
    sender: FakeSender,
    clock: Clock,
    keyring: Keyring | None,
) -> Dispatcher:
    return Dispatcher(
        maker,
        sender,
        policy=webhooks.DeliveryPolicy(jitter=0, base_seconds=30, max_attempts=3),
        clock=clock,
        rng=lambda: 0.5,
        wall=lambda: T0.timestamp(),
        keyring=keyring,
    )


async def test_the_dispatcher_opens_sealed_credentials(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    delivery_id = await _queue(maker, clock)
    sender = FakeSender()
    stats = await _dispatcher(maker, sender, clock, RING21).dispatch()
    assert stats.delivered == 1
    ((url, body, headers),) = sender.sent
    assert url == "https://ops.test/hook"
    assert webhooks.verify(SECRET, headers, body, now=T0.timestamp())
    async with maker() as session:
        delivery = await session.get(WebhookDelivery, delivery_id)
        assert delivery is not None
        assert delivery.status is DeliveryStatus.DELIVERED


async def test_a_delivery_that_cannot_be_opened_is_retried_never_sent(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    delivery_id = await _queue(maker, clock)
    sender = FakeSender()
    # The worker was started without the keyring the API sealed with.
    stats = await _dispatcher(maker, sender, clock, None).dispatch()
    assert (stats.claimed, stats.delivered, stats.retrying, stats.failed) == (1, 0, 1, 0)
    assert sender.sent == []
    assert "cannot open the credentials of webhook ops" in stats.errors[0]
    async with maker() as session:
        delivery = await session.get(WebhookDelivery, delivery_id)
        assert delivery is not None
        assert delivery.status is DeliveryStatus.PENDING
        assert delivery.attempts == 1
        assert delivery.last_status_code is None
        assert delivery.last_error is not None
        assert "no keyring is configured" in delivery.last_error
    # Once the keyring is there, the retry goes out.
    clock.advance(seconds=31)
    stats = await _dispatcher(maker, sender, clock, RING1).dispatch()
    assert stats.delivered == 1
    assert webhooks.verify(SECRET, sender.sent[0][2], sender.sent[0][1], now=T0.timestamp())

    # A key that is gone for good runs out of attempts like any other failure.
    async with maker() as session, session.begin():
        await session.execute(
            update(WebhookDelivery)
            .where(WebhookDelivery.id == delivery_id)
            .values(status=DeliveryStatus.PENDING, attempts=2, next_attempt_at=clock.now)
        )
    stats = await _dispatcher(maker, sender, clock, RING2).dispatch()
    assert (stats.failed, len(sender.sent)) == (1, 1)


async def test_reseal_seals_rewraps_and_decrypts(maker: async_sessionmaker[AsyncSession]) -> None:
    async with maker() as session, session.begin():
        await webhooks.create_webhook(session, name="a", url="https://a.test/", secret=SECRET)
        await webhooks.create_webhook(session, name="b", url="https://b.test/", keyring=RING1)

    async def run(keyring: Keyring, **kwargs: bool) -> list[tuple[str, str, str]]:
        async with maker() as session, session.begin():
            outcomes = await webhooks.reseal(session, keyring, **kwargs)
        return [(o.webhook, o.field, o.action) for o in outcomes]

    # A dry run reports and writes nothing.
    assert await run(RING1, dry_run=True) == [
        ("a", "url", "sealed"),
        ("a", "secret", "sealed"),
        ("b", "url", "current"),
        ("b", "secret", "current"),
    ]
    assert (await _stored(maker, "a")).secret == SECRET

    assert await run(RING1) == [
        ("a", "url", "sealed"),
        ("a", "secret", "sealed"),
        ("b", "url", "current"),
        ("b", "secret", "current"),
    ]
    a = await _stored(maker, "a")
    assert sealing.key_id(a.secret) == "k1"
    assert webhooks.credentials(a, RING1).secret == SECRET

    # Rotation: k2 goes first, everything moves over, then k1 can go.
    assert {action for _, _, action in await run(RING21)} == {"rewrapped"}
    assert {action for _, _, action in await run(RING2, dry_run=True)} == {"current"}
    assert webhooks.credentials(await _stored(maker, "a"), RING2).url == "https://a.test/"

    # Back to plaintext, e.g. before downgrading.
    assert {action for _, _, action in await run(RING2, to_plaintext=True)} == {"decrypted"}
    b = await _stored(maker, "b")
    assert b.url == "https://b.test/"
    assert b.secret.startswith("whsec_")
    assert {action for _, _, action in await run(RING2, to_plaintext=True)} == {"current"}


async def test_reseal_leaves_what_it_cannot_open(maker: async_sessionmaker[AsyncSession]) -> None:
    async with maker() as session, session.begin():
        await webhooks.create_webhook(session, name="a", url="https://a.test/", keyring=RING1)
        await webhooks.create_webhook(session, name="b", url="https://b.test/", secret=SECRET)
    async with maker() as session, session.begin():
        outcomes = await webhooks.reseal(session, RING2)
    by = {(o.webhook, o.field): o for o in outcomes}
    assert by["a", "url"].action == "unreadable"
    assert by["a", "url"].before == by["a", "url"].after == "k1"
    assert by["a", "url"].error is not None
    assert "not in the keyring (k2)" in by["a", "url"].error
    assert by["b", "secret"].action == "sealed"
    assert sealing.key_id((await _stored(maker, "a")).url) == "k1"  # untouched
    assert sealing.key_id((await _stored(maker, "b")).url) == "k2"


def test_downgrade_warns_about_sealed_values(
    sqlite_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    import asyncio

    async def add(keyring: Keyring | None) -> None:
        engine = make_engine(sqlite_url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                await webhooks.create_webhook(
                    session, name=f"h{uuid.uuid4().hex[:6]}", url="https://h.test/", keyring=keyring
                )
        finally:
            await engine.dispose()

    asyncio.run(add(None))
    asyncio.run(add(RING1))
    with caplog.at_level("WARNING", logger="alembic.runtime.migration"):
        migrate.downgrade(sqlite_url, "0011")
    assert "1 webhook(s) still have sealed credentials" in caplog.text
    assert "reseal --plaintext" in caplog.text
    caplog.clear()
    migrate.upgrade(sqlite_url)
    with caplog.at_level("WARNING", logger="alembic.runtime.migration"):
        migrate.downgrade(sqlite_url, "base")  # nothing stops a downgrade that drops the table
    migrate.upgrade(sqlite_url)


# --- API ---------------------------------------------------------------------------------------


def test_api_seals_and_reports_storage(database_url: str) -> None:
    settings = Settings(database_url=database_url, webhook_keys=SecretStr(f"k1={K1}"))
    with TestClient(create_app(settings)) as client:
        created = client.post("/v1/webhooks", json={"name": "ops", "url": "https://h.test/a"})
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["secret"].startswith("whsec_")
        assert (body["url"], body["encrypted"], body["key_ids"]) == (
            "https://h.test/a",
            True,
            ["k1"],
        )
        assert body["credentials_error"] is None
        assert body["secret_hint"] == webhooks.secret_hint(body["secret"])
        rotated = client.post("/v1/webhooks/ops/rotate-secret").json()
        assert rotated["secret"] != body["secret"]
        patched = client.patch("/v1/webhooks/ops", json={"url": "https://h.test/b"}).json()
        assert (patched["url"], patched["encrypted"]) == ("https://h.test/b", True)

    # An API started without the key still lists the webhook, and says why it can't show it.
    with TestClient(create_app(Settings(database_url=database_url))) as client:
        (listed,) = client.get("/v1/webhooks").json()["webhooks"]
        assert (listed["url"], listed["secret_hint"], listed["encrypted"]) == (None, None, True)
        assert "no keyring is configured" in listed["credentials_error"]
        assert client.get("/v1/webhooks/ops").json()["credentials_error"] is not None


def test_the_api_does_not_start_with_a_bad_keyring(sqlite_url: str) -> None:
    with pytest.raises(KeyringError, match="not valid base64"):
        create_app(Settings(database_url=sqlite_url, webhook_keys=SecretStr("k1=???")))


# --- CLI ---------------------------------------------------------------------------------------

runner = CliRunner()


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


@pytest.fixture
def url(sqlite_url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("SENTINEL_DATABASE_URL", sqlite_url)
    return sqlite_url


def test_cli_keygen() -> None:
    code, out = _invoke("webhooks", "keygen", "--key-id", "k2026")
    assert code == 0
    assert out.startswith("k2026=")
    assert Keyring.parse(out).primary == "k2026"
    code, out = _invoke("webhooks", "keygen")
    assert (code, out[0]) == (0, "k")
    Keyring.parse(out)
    code, out = _invoke("webhooks", "keygen", "--key-id", "no spaces")
    assert code == 2
    assert "a key id must be 1-32 letters" in out


def test_cli_encrypts_lists_and_reseals(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # Registered before a keyring was configured.
    code, out = _invoke("webhooks", "add", "old", "https://h.test/old", "--json")
    old_secret = json.loads(out)["secret"]
    code, out = _invoke("webhooks", "reseal")
    assert code == 2
    assert "reseal needs a keyring" in out

    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", f"k1={K1}")
    code, out = _invoke("webhooks", "add", "new", "https://h.test/new")
    assert code == 0
    assert "stored: encrypted (k1)" in out
    secret = out.rsplit(" ", 1)[1].strip()
    assert secret.startswith("whsec_")
    code, out = _invoke("webhooks", "list")
    assert "https://h.test/old" in out
    assert "stored: plaintext" in out
    code, out = _invoke("webhooks", "rotate-secret", "new")
    assert code == 0
    assert out.rsplit(" ", 1)[1].strip() != secret
    code, out = _invoke("webhooks", "update", "new", "--endpoint", "https://h.test/moved", "--json")
    assert json.loads(out)["url"] == "https://h.test/moved"

    code, out = _invoke("webhooks", "reseal", "--check")
    assert code == EXIT_NOT_SEALED
    assert "2 sealed, 0 rewrapped, 0 decrypted, 2 current, 0 unreadable (nothing written)" in out
    code, out = _invoke("webhooks", "reseal")
    assert code == 0
    assert "old                  secret plaintext -> k1  sealed" in out
    assert _invoke("webhooks", "reseal", "--check")[0] == 0

    # Rotate to k2, then retire k1.
    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", f"k2={K2},k1={K1}")
    code, out = _invoke("webhooks", "reseal", "--json")
    report = json.loads(out)
    assert (report["primary"], report["written"]) == ("k2", True)
    assert report["counts"]["rewrapped"] == 4
    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", f"k2={K2}")
    code, out = _invoke("webhooks", "list", "--json")
    listed = {h["name"]: h for h in json.loads(out)}
    assert listed["old"]["key_ids"] == ["k2"]
    assert listed["old"]["secret_hint"] == webhooks.secret_hint(old_secret)

    # Started with the wrong keyring, the CLI shows what it can't open and reseal leaves it.
    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", f"k1={K1}")
    code, out = _invoke("webhooks", "list")
    assert "(URL unreadable)" in out
    assert "cannot open: sealed with key 'k2'" in out
    code, out = _invoke("webhooks", "reseal")
    assert code == 1
    assert "unreadable" in out

    # Back to plaintext.
    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", f"k2={K2}")
    code, out = _invoke("webhooks", "reseal", "--plaintext", "--json")
    assert (code, json.loads(out)["counts"]["decrypted"]) == (0, 4)
    monkeypatch.delenv("SENTINEL_WEBHOOK_KEYS")
    code, out = _invoke("webhooks", "list", "--json")
    assert {h["encrypted"] for h in json.loads(out)} == {False}


def test_cli_refuses_a_bad_keyring(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_WEBHOOK_KEYS", "k1=???")
    for args in (("webhooks", "list"), ("webhooks", "add", "x", "https://h.test/"), ("worker",)):
        code, out = _invoke(*args)
        assert code == 2, args
        assert "key 'k1' is not valid base64" in out
        assert "???" not in out
