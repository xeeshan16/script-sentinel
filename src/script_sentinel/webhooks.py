"""Webhooks: registering endpoints, signing messages, and delivering the outbox.

**Signatures** follow the Standard Webhooks scheme, so existing verifier libraries work:
every request carries ``webhook-id`` (the delivery id, stable across retries, for the
receiver to dedupe on), ``webhook-timestamp`` (Unix seconds) and ``webhook-signature``:
``v1,`` plus the base64 HMAC-SHA256 of ``"{id}.{timestamp}.{body}"``, keyed with the
base64-decoded part of the ``whsec_…`` secret. :func:`verify` checks one, with a
timestamp tolerance against replays.

**Formats.** ``json`` posts the event (type, site, severity, summary, data) plus a
ready-made ``text`` line. ``slack`` posts only ``text`` and ``blocks``, which is what a
Slack incoming webhook (or a Mattermost or Discord ``/slack`` endpoint) accepts.

**Delivery.** :class:`Dispatcher` claims due deliveries in a short transaction
(``FOR UPDATE SKIP LOCKED`` on PostgreSQL, so dispatchers never claim the same row),
pushes their next attempt out by a lease, commits, and only then posts them, so no
transaction is held across the network. Each result is recorded in its own transaction:

* 2xx: delivered.
* A network error, timeout, 408, 425, 429 or 5xx: retried with exponential backoff and
  jitter (or the endpoint's ``Retry-After``, if longer and within a cap), until
  ``max_attempts``.
* Any other status, including a redirect (never followed): failed for good, since
  retrying won't change the answer.

A process that dies mid-send leaves the delivery pending; it is retried once the lease
expires. Delivery is therefore at least once.

**At rest.** With a keyring (``SENTINEL_WEBHOOK_KEYS``), a webhook's URL and secret are
stored sealed (see :mod:`script_sentinel.sealing`), bound to the webhook's id and the
field. :func:`credentials` opens them. :func:`reseal` seals rows written without a keyring
and moves rows to the keyring's first key after a rotation. A delivery whose webhook can't
be opened (no keyring, or its key was removed) is retried like a network error, with the
reason recorded, and is never sent unsigned.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import math
import secrets
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx
from opentelemetry.trace import Status, StatusCode
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from script_sentinel import __version__, outbox, sealing
from script_sentinel.db.models import (
    DeliveryStatus,
    EventKind,
    OutboxEvent,
    Severity,
    Site,
    Webhook,
    WebhookDelivery,
    WebhookFormat,
    utcnow,
)
from script_sentinel.metrics import WEBHOOK_ATTEMPTS
from script_sentinel.netguard import AddressGuard, BlockedAddressError
from script_sentinel.sealing import Keyring, UnsealError
from script_sentinel.sites import (
    ConflictError,
    NotFoundError,
    ValidationError,
    get_site,
    validate_site_name,
)
from script_sentinel.telemetry import tracer

SECRET_PREFIX = "whsec_"
# Event kinds a webhook can subscribe to (webhook.test goes to the webhook being tested).
SUBSCRIBABLE = (EventKind.FINDINGS_RAISED, EventKind.SCAN_FAILED, EventKind.SCAN_RECOVERED)
DEFAULT_EVENTS = tuple(kind.value for kind in SUBSCRIBABLE)
DEFAULT_TOLERANCE_SECONDS = 300
_RETRYABLE_STATUS = frozenset({408, 425, 429})
_SLACK_TEXT_LIMIT = 3000
_USER_AGENT = f"script-sentinel-webhooks/{__version__}"


# --- Secrets and signatures ------------------------------------------------------------------


def new_secret() -> str:
    """A fresh ``whsec_<base64 of 32 random bytes>`` secret."""
    return SECRET_PREFIX + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def secret_key(secret: str) -> bytes:
    """The HMAC key in a ``whsec_…`` secret."""
    if not secret.startswith(SECRET_PREFIX):
        raise ValueError(f"webhook secrets start with {SECRET_PREFIX!r}")
    try:
        key = base64.b64decode(secret[len(SECRET_PREFIX) :], validate=True)
    except binascii.Error as exc:
        raise ValueError("the webhook secret is not valid base64") from exc
    if len(key) < 16:
        raise ValueError("webhook secrets need at least 16 bytes of key")
    return key


def secret_hint(secret: str) -> str:
    """Enough of a secret to tell two apart, never enough to use it."""
    return secret[: len(SECRET_PREFIX) + 4] + "…"


def sign(secret: str, message_id: str, timestamp: int, body: bytes) -> str:
    """The ``webhook-signature`` value for one message."""
    signed = f"{message_id}.{timestamp}.".encode() + body
    mac = hmac.new(secret_key(secret), signed, hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode("ascii")


def signed_headers(secret: str, message_id: str, timestamp: int, body: bytes) -> dict[str, str]:
    return {
        "content-type": "application/json",
        "user-agent": _USER_AGENT,
        "webhook-id": message_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": sign(secret, message_id, timestamp, body),
    }


def verify(
    secret: str,
    headers: Mapping[str, str],
    body: bytes,
    *,
    now: float | None = None,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
) -> bool:
    """Whether a received request was signed with ``secret`` within ``tolerance`` seconds.

    ``headers`` is matched case-insensitively. Several space-separated signatures are
    allowed (as during a secret rotation); one valid ``v1`` signature is enough.
    """
    lowered = {key.lower(): value for key, value in headers.items()}
    message_id = lowered.get("webhook-id")
    stamp = lowered.get("webhook-timestamp")
    signatures = lowered.get("webhook-signature")
    if not message_id or not stamp or not signatures or not stamp.isdigit():
        return False
    timestamp = int(stamp)
    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance:
        return False
    expected = sign(secret, message_id, timestamp, body).encode()
    return any(
        hmac.compare_digest(candidate.encode(), expected)
        for candidate in signatures.split()
        if candidate.startswith("v1,")
    )


# --- Rendering -------------------------------------------------------------------------------

_SLACK_EMOJI = {
    Severity.CRITICAL: ":rotating_light:",
    Severity.HIGH: ":rotating_light:",
    Severity.MEDIUM: ":warning:",
    Severity.LOW: ":information_source:",
    Severity.INFO: ":information_source:",
}


def _escape(text: str) -> str:
    """Slack mrkdwn needs ``&``, ``<`` and ``>`` escaped."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass(frozen=True, slots=True)
class EventView:
    """What a message is rendered from: a detached copy of an :class:`OutboxEvent`."""

    id: uuid.UUID
    kind: EventKind
    severity: Severity
    summary: str
    data: dict[str, Any]
    created_at: datetime

    @classmethod
    def of(cls, event: OutboxEvent) -> EventView:
        return cls(
            id=event.id,
            kind=event.kind,
            severity=event.severity,
            summary=event.summary,
            data=dict(event.data),
            created_at=event.created_at,
        )


def text_for(event: EventView) -> str:
    """A short Slack-mrkdwn message: a headline, then a line per finding."""
    emoji = (
        ":white_check_mark:"
        if event.kind is EventKind.SCAN_RECOVERED
        else ":test_tube:"
        if event.kind is EventKind.WEBHOOK_TEST
        else _SLACK_EMOJI[event.severity]
    )
    lines = [f"{emoji} *script-sentinel: {_escape(event.summary)}*"]
    data = event.data
    if event.kind is EventKind.FINDINGS_RAISED:
        for item in data.get("findings", []):
            locator = item.get("locator")
            where = f" `{_escape(locator)}`" if locator and locator not in item["title"] else ""
            lines.append(
                f"• *{item['severity']}* {_escape(item['kind'])}: {_escape(item['title'])}{where}"
            )
        hidden = int(data.get("total", 0)) - len(data.get("findings", []))
        if hidden > 0:
            lines.append(f"…and {hidden} more")
    elif event.kind is EventKind.SCAN_FAILED:
        lines.append(f"Last error: {_escape(str(data.get('error', '')))}")
        last = data.get("last_success_at") or "never"
        lines.append(f"Last successful scan: {last}. Next attempt: {data.get('next_run_at')}")
    text = "\n".join(lines)
    if len(text) > _SLACK_TEXT_LIMIT:
        text = text[: _SLACK_TEXT_LIMIT - 1] + "…"
    return text


def render(event: EventView, fmt: WebhookFormat) -> bytes:
    """The request body for one event in one format."""
    text = text_for(event)
    if fmt is WebhookFormat.SLACK:
        context = (
            f"script-sentinel · {event.data.get('site') or 'all sites'} · {event.kind.value}"
            f" · {event.created_at.isoformat()}"
        )
        payload: dict[str, Any] = {
            "text": text,
            "blocks": [
                {"type": "section", "text": {"type": "mrkdwn", "text": text}},
                {"type": "context", "elements": [{"type": "mrkdwn", "text": _escape(context)}]},
            ],
        }
    else:
        payload = {
            "id": str(event.id),
            "type": event.kind.value,
            "created_at": event.created_at.isoformat(),
            "site": event.data.get("site"),
            "severity": event.severity.value,
            "summary": event.summary,
            "text": text,
            "data": event.data,
        }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --- Credentials at rest ---------------------------------------------------------------------

_SEALED_FIELDS = ("url", "secret")


def _context(hook_id: uuid.UUID, field_name: str) -> str:
    return f"webhook/{hook_id}/{field_name}"


@dataclass(frozen=True, slots=True)
class Credentials:
    """A webhook's URL and signing secret in the clear. Don't log or store these."""

    url: str
    secret: str


def credentials(hook: Webhook, keyring: Keyring | None) -> Credentials:
    """Open the webhook's stored URL and secret. Raises :class:`UnsealError`."""
    return Credentials(
        url=sealing.open_value(hook.url, _context(hook.id, "url"), keyring),
        secret=sealing.open_value(hook.secret, _context(hook.id, "secret"), keyring),
    )


@dataclass(frozen=True, slots=True)
class StoredCredentials:
    """What a listing shows about a webhook's credentials: the URL and a secret hint when
    they can be opened, and how they are stored."""

    url: str | None
    secret_hint: str | None
    encrypted: bool  # both the URL and the secret are sealed
    key_ids: list[str]  # the keys that sealed them
    error: str | None  # why they can't be opened

    @classmethod
    def of(cls, hook: Webhook, keyring: Keyring | None) -> StoredCredentials:
        kids = [sealing.key_id(value) for value in (hook.url, hook.secret)]
        url: str | None = None
        hint: str | None = None
        error: str | None = None
        try:
            opened = credentials(hook, keyring)
        except UnsealError as exc:
            error = str(exc)
        else:
            url, hint = opened.url, secret_hint(opened.secret)
        return cls(
            url=url,
            secret_hint=hint,
            encrypted=all(kid is not None for kid in kids),
            key_ids=sorted({kid for kid in kids if kid is not None}),
            error=error,
        )

    def describe(self) -> str:
        if self.encrypted:
            return f"encrypted ({', '.join(self.key_ids)})"
        return "plaintext" if not self.key_ids else f"partly encrypted ({', '.join(self.key_ids)})"


# --- Registry --------------------------------------------------------------------------------


def validate_url(url: str) -> str:
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError("webhook URLs are absolute http(s) URLs")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("webhook URLs must not carry credentials; the HMAC signs requests")
    if parts.fragment:
        raise ValidationError("webhook URLs must not have a fragment")
    if len(url) > 2048:
        raise ValidationError("webhook URLs are at most 2048 characters")
    try:
        parts.port  # noqa: B018 - raises on a port that isn't a number in range
    except ValueError as exc:
        raise ValidationError("webhook URLs need a port between 0 and 65535") from exc
    return url


# How long registering a webhook waits for its host to resolve.
REGISTRATION_RESOLVE_SECONDS = 5.0


async def check_destination(url: str, guard: AddressGuard | None) -> None:
    """Refuse a webhook URL whose host resolves to an address ``guard`` refuses.

    This gives the person registering the webhook the answer straight away instead of in
    a failed delivery later. It is not the boundary: every delivery connects through the
    guard again, so a name that resolves to a public address today and a private one
    tomorrow is still refused. A host that doesn't resolve yet is accepted for the same
    reason (its deliveries fail until it does).
    """
    if guard is None:
        return
    parts = urlsplit(url)
    assert parts.hostname is not None  # validate_url checked it
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        await guard.resolve(parts.hostname, port, REGISTRATION_RESOLVE_SECONDS)
    except BlockedAddressError as exc:
        raise ValidationError(f"webhook URL refused: {exc}") from exc
    except (httpcore.ConnectError, httpcore.ConnectTimeout):
        return


def validate_events(events: Sequence[str]) -> list[str]:
    allowed = {kind.value for kind in SUBSCRIBABLE}
    unknown = sorted(set(events) - allowed)
    if unknown or not events:
        raise ValidationError(
            "events must be one or more of "
            + ", ".join(sorted(allowed))
            + (f" (unknown: {', '.join(unknown)})" if unknown else "")
        )
    return sorted(set(events))


async def create_webhook(
    session: AsyncSession,
    *,
    name: str,
    url: str,
    site_name: str | None = None,
    events: Sequence[str] = DEFAULT_EVENTS,
    min_severity: Severity = Severity.MEDIUM,
    fmt: WebhookFormat = WebhookFormat.JSON,
    secret: str | None = None,
    address_guard: AddressGuard | None = None,
    keyring: Keyring | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> Webhook:
    """Register an endpoint. Its secret is shown once: open it with :func:`credentials`.

    With an ``address_guard``, a URL whose host resolves to an address it refuses is a
    :class:`ValidationError` (see :func:`check_destination`). With a ``keyring``, the URL
    and the secret are stored sealed.
    """
    if secret is not None:
        try:
            secret_key(secret)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
    site = await get_site(session, site_name) if site_name else None
    url = validate_url(url)
    await check_destination(url, address_guard)
    now = clock()
    hook_id = uuid.uuid4()
    hook = Webhook(
        id=hook_id,
        name=validate_site_name(name),
        site_id=site.id if site else None,
        url=sealing.seal(url, _context(hook_id, "url"), keyring),
        secret=sealing.seal(secret or new_secret(), _context(hook_id, "secret"), keyring),
        events=validate_events(events),
        min_severity=min_severity,
        format=fmt,
        enabled=True,
        created_at=now,
        updated_at=now,
    )
    session.add(hook)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise ConflictError(f"webhook {name!r} already exists") from exc
    return hook


async def get_webhook(session: AsyncSession, name: str) -> Webhook:
    hook = await session.scalar(select(Webhook).where(Webhook.name == name))
    if hook is None:
        raise NotFoundError(f"webhook {name!r} not found")
    return hook


async def list_webhooks(session: AsyncSession) -> list[Webhook]:
    return list(await session.scalars(select(Webhook).order_by(Webhook.name)))


async def site_names(session: AsyncSession, hooks: Sequence[Webhook]) -> dict[uuid.UUID, str]:
    """The names of the sites these webhooks are limited to."""
    ids = {h.site_id for h in hooks if h.site_id is not None}
    if not ids:
        return {}
    rows = await session.execute(select(Site.id, Site.name).where(Site.id.in_(ids)))
    return {row[0]: row[1] for row in rows}


async def update_webhook(
    session: AsyncSession,
    name: str,
    *,
    url: str | None = None,
    events: Sequence[str] | None = None,
    min_severity: Severity | None = None,
    fmt: WebhookFormat | None = None,
    enabled: bool | None = None,
    address_guard: AddressGuard | None = None,
    keyring: Keyring | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> Webhook:
    """Change a webhook; a new ``url`` is checked like :func:`create_webhook` checks one,
    and sealed with a ``keyring``."""
    hook = await get_webhook(session, name)
    if url is not None:
        url = validate_url(url)
        await check_destination(url, address_guard)
        hook.url = sealing.seal(url, _context(hook.id, "url"), keyring)
    if events is not None:
        hook.events = validate_events(events)
    if min_severity is not None:
        hook.min_severity = min_severity
    if fmt is not None:
        hook.format = fmt
    if enabled is not None:
        hook.enabled = enabled
    hook.updated_at = clock()
    await session.flush()
    return hook


async def rotate_secret(
    session: AsyncSession,
    name: str,
    *,
    keyring: Keyring | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> Webhook:
    """Replace a webhook's secret (sealed with a ``keyring``). Pending deliveries are signed
    with the new one; open it with :func:`credentials` to show it once."""
    hook = await get_webhook(session, name)
    hook.secret = sealing.seal(new_secret(), _context(hook.id, "secret"), keyring)
    hook.updated_at = clock()
    await session.flush()
    return hook


async def delete_webhook(session: AsyncSession, name: str) -> None:
    """Remove a webhook and its deliveries (the events stay)."""
    hook = await get_webhook(session, name)
    await session.delete(hook)
    await session.flush()


@dataclass(frozen=True, slots=True)
class ResealOutcome:
    """What :func:`reseal` did, or would do, to one field of one webhook.

    ``action`` is ``current`` (already stored as wanted), ``sealed`` (was plaintext),
    ``rewrapped`` (moved to the first key), ``decrypted`` (``to_plaintext``) or
    ``unreadable`` (left alone; ``error`` says why).
    """

    webhook: str
    field: str
    before: str | None  # the key that sealed it, None for plaintext
    after: str | None
    action: str
    error: str | None = None


async def reseal(
    session: AsyncSession,
    keyring: Keyring,
    *,
    to_plaintext: bool = False,
    dry_run: bool = False,
) -> list[ResealOutcome]:
    """Store every webhook's URL and secret sealed with the keyring's first key: seal
    plaintext rows, and move rows sealed with an older key (the step between adding a new
    key and dropping the old one). ``to_plaintext`` opens them instead, to stop encrypting
    or to downgrade. Rows that can't be opened are reported and left as they are."""
    target = None if to_plaintext else keyring.primary
    hooks = await session.scalars(select(Webhook).order_by(Webhook.name).with_for_update())
    outcomes = []
    for hook in hooks:
        for field_name in _SEALED_FIELDS:
            stored: str = getattr(hook, field_name)
            before = sealing.key_id(stored)
            if before == target:
                outcomes.append(ResealOutcome(hook.name, field_name, before, before, "current"))
                continue
            context = _context(hook.id, field_name)
            try:
                plain = keyring.open(stored, context)
            except UnsealError as exc:
                outcomes.append(
                    ResealOutcome(hook.name, field_name, before, before, "unreadable", str(exc))
                )
                continue
            if to_plaintext:
                action, value = "decrypted", plain
            else:
                action = "sealed" if before is None else "rewrapped"
                value = keyring.seal(plain, context)
            if not dry_run:
                setattr(hook, field_name, value)
            outcomes.append(ResealOutcome(hook.name, field_name, before, target, action))
    await session.flush()
    return outcomes


async def send_test(
    session: AsyncSession, name: str, *, clock: Callable[[], datetime] = utcnow
) -> OutboxEvent:
    """Queue a ``webhook.test`` event for this webhook alone, whatever its filters."""
    hook = await get_webhook(session, name)
    site = await session.get(Site, hook.site_id) if hook.site_id is not None else None
    return await outbox.enqueue(
        session,
        site=site,
        kind=EventKind.WEBHOOK_TEST,
        severity=Severity.INFO,
        dedupe_key=f"{EventKind.WEBHOOK_TEST.value}:{hook.id}:{uuid.uuid4()}",
        summary=f"test message for webhook {hook.name}",
        data={"webhook": hook.name},
        only=hook,
        clock=clock,
    )


async def list_deliveries(
    session: AsyncSession,
    name: str | None = None,
    *,
    status: DeliveryStatus | None = None,
    limit: int = 50,
) -> list[WebhookDelivery]:
    """Deliveries, newest first, with their event and webhook loaded."""
    query = (
        select(WebhookDelivery)
        .options(selectinload(WebhookDelivery.event), selectinload(WebhookDelivery.webhook))
        .order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id)
        .limit(limit)
    )
    if name is not None:
        hook = await get_webhook(session, name)
        query = query.where(WebhookDelivery.webhook_id == hook.id)
    if status is not None:
        query = query.where(WebhookDelivery.status == status)
    return list(await session.scalars(query))


async def get_delivery(session: AsyncSession, delivery_id: uuid.UUID) -> WebhookDelivery:
    """One delivery with its event and webhook loaded."""
    delivery = await session.scalar(
        select(WebhookDelivery)
        .where(WebhookDelivery.id == delivery_id)
        .options(selectinload(WebhookDelivery.event), selectinload(WebhookDelivery.webhook))
        .execution_options(populate_existing=True)
    )
    if delivery is None:
        raise NotFoundError(f"delivery {delivery_id} not found")
    return delivery


async def retry_delivery(
    session: AsyncSession, delivery_id: uuid.UUID, *, clock: Callable[[], datetime] = utcnow
) -> WebhookDelivery:
    """Send a failed (or pending) delivery again on the next dispatch."""
    delivery = await session.get(WebhookDelivery, delivery_id, with_for_update=True)
    if delivery is None:
        raise NotFoundError(f"delivery {delivery_id} not found")
    if delivery.status is DeliveryStatus.DELIVERED:
        raise ConflictError(f"delivery {delivery_id} was already delivered")
    delivery.status = DeliveryStatus.PENDING
    delivery.next_attempt_at = clock()
    await session.flush()
    return delivery


# --- Delivery --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SendResult:
    status_code: int | None = None
    error: str | None = None
    retry_after: float | None = None  # seconds, from a Retry-After header

    @property
    def ok(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code < 300

    @property
    def retryable(self) -> bool:
        if self.status_code is None:
            return True
        return self.status_code in _RETRYABLE_STATUS or self.status_code >= 500


class Sender(Protocol):
    async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult: ...


def parse_retry_after(value: str | None, now: datetime) -> float | None:
    """Seconds from a ``Retry-After`` header (delta-seconds or an HTTP date)."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        return None
    return max(0.0, (when - now).total_seconds())


class HttpSender:
    """Posts with httpx: a total timeout, no redirects, and the response body ignored.

    With an ``address_guard`` (and no ``transport``), a webhook whose host resolves to a
    private, loopback or link-local address is refused, and the delivery records why.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        address_guard: AddressGuard | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        if transport is None and address_guard is not None:
            transport = address_guard.transport()
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            transport=transport,
        )
        self._timeout = timeout_seconds
        self._clock = clock

    async def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
        try:
            async with asyncio.timeout(self._timeout):
                response = await self._client.post(url, content=body, headers=dict(headers))
        except (httpx.HTTPError, TimeoutError) as exc:
            return SendResult(error=f"{type(exc).__name__}: {exc}"[:1024] or type(exc).__name__)
        return SendResult(
            status_code=response.status_code,
            error=None if response.is_success else f"HTTP {response.status_code}",
            retry_after=parse_retry_after(response.headers.get("retry-after"), self._clock()),
        )

    async def aclose(self) -> None:
        await self._client.aclose()


@dataclass(frozen=True, slots=True)
class DeliveryPolicy:
    max_attempts: int = 8
    base_seconds: float = 30.0
    max_seconds: float = 3600.0
    jitter: float = 0.2
    lease_seconds: float = 120.0
    max_retry_after_seconds: float = 6 * 3600.0
    concurrency: int = 8

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if self.base_seconds <= 0 or self.max_seconds < self.base_seconds:
            raise ValueError("need 0 < base_seconds <= max_seconds")
        if not 0 <= self.jitter < 1:
            raise ValueError("jitter must be in [0, 1)")
        if self.lease_seconds <= 0 or self.concurrency < 1:
            raise ValueError("lease_seconds and concurrency must be positive")

    def delay(
        self, attempts: int, retry_after: float | None, rng: Callable[[], float]
    ) -> timedelta:
        """The wait after attempt number ``attempts`` failed."""
        raw = min(self.base_seconds * 2.0 ** max(0, attempts - 1), self.max_seconds)
        seconds = raw * (1 - self.jitter + 2 * self.jitter * rng())
        if retry_after is not None and math.isfinite(retry_after):
            seconds = max(seconds, min(retry_after, self.max_retry_after_seconds))
        return timedelta(seconds=seconds)


@dataclass(frozen=True, slots=True)
class _Claimed:
    delivery_id: uuid.UUID
    attempts: int
    url: str
    secret: str
    body: bytes
    lease: datetime
    error: str | None = None  # the credentials couldn't be opened; nothing is sent


@dataclass(slots=True)
class DispatchStats:
    claimed: int = 0
    delivered: int = 0
    retrying: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)

    def add(self, other: DispatchStats) -> None:
        self.claimed += other.claimed
        self.delivered += other.delivered
        self.retrying += other.retrying
        self.failed += other.failed
        self.errors.extend(other.errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claimed": self.claimed,
            "delivered": self.delivered,
            "retrying": self.retrying,
            "failed": self.failed,
            "errors": list(self.errors),
        }


class Dispatcher:
    """Posts due deliveries (see the module docs)."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        sender: Sender,
        *,
        policy: DeliveryPolicy | None = None,
        clock: Callable[[], datetime] = utcnow,
        rng: Callable[[], float] | None = None,
        wall: Callable[[], float] = time.time,
        keyring: Keyring | None = None,
    ) -> None:
        """``clock`` schedules attempts; ``wall`` stamps signatures, which receivers check
        against their own clocks, so it stays real time even when ``clock`` is not.
        ``keyring`` opens sealed webhook credentials."""
        self._sessionmaker = sessionmaker
        self.keyring = keyring
        self.sender = sender
        self._wall = wall
        self.policy = policy or DeliveryPolicy()
        self._clock = clock
        self._rng = rng or secrets.SystemRandom().random

    async def _claim(self, limit: int) -> list[_Claimed]:
        now = self._clock()
        lease = now + timedelta(seconds=self.policy.lease_seconds)
        async with self._sessionmaker() as session, session.begin():
            rows = (
                await session.execute(
                    select(WebhookDelivery.id, WebhookDelivery.attempts, Webhook, OutboxEvent)
                    .join(Webhook, Webhook.id == WebhookDelivery.webhook_id)
                    .join(OutboxEvent, OutboxEvent.id == WebhookDelivery.event_id)
                    .where(WebhookDelivery.status == DeliveryStatus.PENDING)
                    .where(WebhookDelivery.next_attempt_at <= now)
                    .where(Webhook.enabled.is_(True))
                    .order_by(WebhookDelivery.next_attempt_at, WebhookDelivery.id)
                    .limit(limit)
                    .with_for_update(of=WebhookDelivery, skip_locked=True)
                )
            ).all()
            claimed = []
            for delivery_id, attempts, hook, event in rows:
                # Compare-and-set: where reads don't lock (SQLite), another dispatcher may
                # have taken the row since; only the one whose update lands owns it.
                taken = await session.execute(
                    update(WebhookDelivery)
                    .where(WebhookDelivery.id == delivery_id)
                    .where(WebhookDelivery.status == DeliveryStatus.PENDING)
                    .where(WebhookDelivery.next_attempt_at <= now)
                    .values(next_attempt_at=lease)
                    .execution_options(synchronize_session=False)
                )
                if taken.rowcount != 1:  # type: ignore[attr-defined]
                    continue
                body = render(EventView.of(event), hook.format)
                try:
                    opened = credentials(hook, self.keyring)
                except UnsealError as exc:
                    # Recorded as a failed attempt, so it is retried once the keyring is
                    # fixed (or fails for good after max_attempts), never sent unsigned.
                    error = f"cannot open the credentials of webhook {hook.name}: {exc}"
                    claimed.append(_Claimed(delivery_id, attempts, "", "", body, lease, error))
                    continue
                claimed.append(
                    _Claimed(
                        delivery_id=delivery_id,
                        attempts=attempts,
                        url=opened.url,
                        secret=opened.secret,
                        body=body,
                        lease=lease,
                    )
                )
        return claimed

    async def _record(self, item: _Claimed, result: SendResult, stats: DispatchStats) -> None:
        now = self._clock()
        async with self._sessionmaker() as session, session.begin():
            delivery = await session.get(WebhookDelivery, item.delivery_id, with_for_update=True)
            if (
                delivery is None
                or delivery.status is not DeliveryStatus.PENDING
                or delivery.next_attempt_at != item.lease
            ):
                # Removed with its webhook, reset by hand, or our lease ran out and another
                # dispatcher owns it now: the lease is the fencing token.
                return
            delivery.attempts += 1
            delivery.last_attempt_at = now
            delivery.last_status_code = result.status_code
            delivery.last_error = result.error[:1024] if result.error else None
            if result.ok:
                delivery.status = DeliveryStatus.DELIVERED
                delivery.delivered_at = now
                stats.delivered += 1
                WEBHOOK_ATTEMPTS.labels("delivered").inc()
            elif not result.retryable or delivery.attempts >= self.policy.max_attempts:
                delivery.status = DeliveryStatus.FAILED
                stats.failed += 1
                WEBHOOK_ATTEMPTS.labels("failed").inc()
            else:
                delivery.next_attempt_at = now + self.policy.delay(
                    delivery.attempts, result.retry_after, self._rng
                )
                stats.retrying += 1
                WEBHOOK_ATTEMPTS.labels("retrying").inc()

    async def _deliver(self, item: _Claimed, stats: DispatchStats) -> None:
        if item.error is not None:
            stats.errors.append(f"{item.delivery_id}: {item.error}")
            await self._record(item, SendResult(error=item.error), stats)
            return
        timestamp = int(self._wall())
        headers = signed_headers(item.secret, str(item.delivery_id), timestamp, item.body)
        # The URL stays out of the span: for Slack and similar it is itself a credential.
        with tracer.start_as_current_span(
            "webhook.deliver",
            attributes={
                "sentinel.delivery_id": str(item.delivery_id),
                "attempt": item.attempts + 1,
            },
        ) as span:
            result = await self.sender.send(item.url, item.body, headers)
            if result.status_code is not None:
                span.set_attribute("http.response.status_code", result.status_code)
            if not result.ok:
                span.set_status(Status(StatusCode.ERROR))
        if not result.ok:
            stats.errors.append(f"{item.delivery_id}: {result.error or result.status_code}")
        await self._record(item, result, stats)

    async def dispatch(self, *, limit: int = 100) -> DispatchStats:
        """Claim and post up to ``limit`` due deliveries."""
        stats = DispatchStats()
        claimed = await self._claim(limit)
        stats.claimed = len(claimed)
        if not claimed:
            return stats
        semaphore = asyncio.Semaphore(self.policy.concurrency)

        async def one(item: _Claimed) -> None:
            async with semaphore:
                await self._deliver(item, stats)

        with tracer.start_as_current_span("webhook.dispatch", attributes={"claimed": len(claimed)}):
            await asyncio.gather(*(one(item) for item in claimed))
        return stats

    async def drain(self, *, limit: int = 100, rounds: int = 100) -> DispatchStats:
        """Dispatch until nothing is due (or ``rounds`` runs out)."""
        total = DispatchStats()
        for _ in range(rounds):
            stats = await self.dispatch(limit=limit)
            total.add(stats)
            if stats.claimed < limit:
                break
        return total
