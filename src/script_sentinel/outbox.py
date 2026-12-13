"""The alert outbox: events written in the transaction that caused them.

An alert must not be lost when the process dies right after a scan commits, and must not
be sent for a scan that rolled back. So nothing is posted from inside a scan: the scan's
transaction inserts an :class:`OutboxEvent` plus one pending :class:`WebhookDelivery` per
subscribed webhook, and the worker's dispatcher (see :mod:`script_sentinel.webhooks`)
posts them afterwards, with retries.

A webhook subscribes to an event when it is enabled, covers the event's site (or every
site), lists the event's kind, and the event is at least as severe as its
``min_severity`` (``scan.recovered`` is exempt: whoever heard that a site's scans were
failing hears that they recovered). ``webhook.test`` events go to the one webhook they
test, whatever its filters.

Events are deduplicated by key (``findings.raised:<scan id>``), so enqueueing the same
thing twice is harmless.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel.changes import severity_at_least
from script_sentinel.db.models import (
    DeliveryStatus,
    EventKind,
    Finding,
    OutboxEvent,
    Scan,
    Severity,
    Site,
    Webhook,
    WebhookDelivery,
    utcnow,
)

# A findings.raised message lists at most this many findings; the rest are counted.
MAX_LISTED_FINDINGS = 20

_ORDER = list(Severity)
# A recovery is informational, but whoever heard about the failure should hear it ended.
_ANY_SEVERITY = frozenset({EventKind.SCAN_RECOVERED})


async def subscribers(
    session: AsyncSession, site_id: uuid.UUID | None, kind: EventKind, severity: Severity
) -> list[Webhook]:
    """The enabled webhooks that want this event, by name."""
    query = select(Webhook).where(Webhook.enabled.is_(True)).order_by(Webhook.name)
    if site_id is None:
        query = query.where(Webhook.site_id.is_(None))
    else:
        query = query.where(or_(Webhook.site_id.is_(None), Webhook.site_id == site_id))
    hooks = await session.scalars(query)
    return [
        hook
        for hook in hooks
        if kind.value in hook.events
        and (kind in _ANY_SEVERITY or severity_at_least(severity, hook.min_severity))
    ]


async def enqueue(
    session: AsyncSession,
    *,
    site: Site | None,
    kind: EventKind,
    severity: Severity,
    dedupe_key: str,
    summary: str,
    data: dict[str, Any],
    only: Webhook | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> OutboxEvent:
    """Add an event and its deliveries to the caller's transaction.

    Returns the existing event when ``dedupe_key`` was enqueued before (no new deliveries).
    ``only`` sends the event to that webhook alone, ignoring its filters (tests of it).
    """
    existing = await session.scalar(select(OutboxEvent).where(OutboxEvent.dedupe_key == dedupe_key))
    if existing is not None:
        return existing
    now = clock()
    event = OutboxEvent(
        id=uuid.uuid4(),
        site_id=site.id if site is not None else None,
        kind=kind,
        severity=severity,
        dedupe_key=dedupe_key[:160],
        summary=summary[:512],
        data={"site": site.name if site is not None else None, **data},
        created_at=now,
    )
    session.add(event)
    hooks = (
        [only] if only is not None else await subscribers(session, event.site_id, kind, severity)
    )
    for hook in hooks:
        session.add(
            WebhookDelivery(
                id=uuid.uuid4(),
                event_id=event.id,
                webhook_id=hook.id,
                status=DeliveryStatus.PENDING,
                attempts=0,
                next_attempt_at=now,
                created_at=now,
            )
        )
    await session.flush()
    return event


def _finding_item(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "kind": finding.kind,
        "severity": finding.severity.value,
        "title": finding.title,
        "locator": finding.locator,
    }


async def findings_raised(
    session: AsyncSession,
    site: Site,
    scan: Scan,
    raised: Sequence[Finding],
    *,
    clock: Callable[[], datetime] = utcnow,
) -> OutboxEvent | None:
    """One event for everything a scan raised (``None`` when it raised nothing)."""
    if not raised:
        return None
    ordered = sorted(raised, key=lambda f: (-_ORDER.index(f.severity), f.locator or "", f.kind))
    worst = ordered[0].severity
    counts = {
        severity.value: n
        for severity in reversed(_ORDER)
        if (n := sum(f.severity is severity for f in ordered))
    }
    noun = "finding" if len(ordered) == 1 else "findings"
    return await enqueue(
        session,
        site=site,
        kind=EventKind.FINDINGS_RAISED,
        severity=worst,
        dedupe_key=f"{EventKind.FINDINGS_RAISED.value}:{scan.id}",
        summary=f"{len(ordered)} new {noun} on {site.name} (worst: {worst.value})",
        data={
            "scan_id": str(scan.id),
            "scan_status": scan.status.value,
            "trigger": scan.trigger.value,
            "total": len(ordered),
            "counts": counts,
            "findings": [_finding_item(f) for f in ordered[:MAX_LISTED_FINDINGS]],
        },
        clock=clock,
    )


async def scan_failed(
    session: AsyncSession,
    site: Site,
    *,
    failures: int,
    error: str,
    last_success_at: datetime | None,
    next_run_at: datetime,
    scan_id: uuid.UUID | None,
    clock: Callable[[], datetime] = utcnow,
) -> OutboxEvent:
    """Scheduled scans of ``site`` failed ``failures`` times in a row.

    The schedule raises this once per streak of failures (``failure_alerted``).
    """
    at = clock()
    return await enqueue(
        session,
        site=site,
        kind=EventKind.SCAN_FAILED,
        severity=Severity.HIGH,
        dedupe_key=f"{EventKind.SCAN_FAILED.value}:{site.id}:{at.isoformat()}",
        summary=(
            f"the scheduled scan of {site.name} failed"
            if failures == 1
            else f"scheduled scans of {site.name} failed {failures} times in a row"
        ),
        data={
            "failures": failures,
            "error": error[:1000],
            "scan_id": str(scan_id) if scan_id else None,
            "last_success_at": last_success_at.isoformat() if last_success_at else None,
            "next_run_at": next_run_at.isoformat(),
        },
        clock=lambda: at,
    )


async def scan_recovered(
    session: AsyncSession,
    site: Site,
    scan: Scan,
    *,
    failures: int,
    clock: Callable[[], datetime] = utcnow,
) -> OutboxEvent:
    """A site whose failures were alerted on scanned successfully again."""
    return await enqueue(
        session,
        site=site,
        kind=EventKind.SCAN_RECOVERED,
        severity=Severity.INFO,
        dedupe_key=f"{EventKind.SCAN_RECOVERED.value}:{scan.id}",
        summary=f"{site.name} scanned again after {failures} failed "
        + ("attempt" if failures == 1 else "attempts"),
        data={"scan_id": str(scan.id), "scan_status": scan.status.value, "failures": failures},
        clock=clock,
    )


async def list_events(
    session: AsyncSession,
    site_id: uuid.UUID | None = None,
    *,
    site_ids: Sequence[uuid.UUID] | None = None,
    kind: EventKind | None = None,
    limit: int = 50,
) -> list[OutboxEvent]:
    """Events, newest first, optionally for one site (or any of ``site_ids``) or of one
    kind."""
    query = select(OutboxEvent).order_by(OutboxEvent.created_at.desc(), OutboxEvent.id)
    if site_id is not None:
        query = query.where(OutboxEvent.site_id == site_id)
    if site_ids is not None:
        query = query.where(OutboxEvent.site_id.in_(site_ids))
    if kind is not None:
        query = query.where(OutboxEvent.kind == kind)
    return list(await session.scalars(query.limit(limit)))


async def delivery_counts(
    session: AsyncSession, event_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, int]:
    """How many webhooks each event was queued for."""
    if not event_ids:
        return {}
    rows = await session.execute(
        select(WebhookDelivery.event_id, func.count())
        .where(WebhookDelivery.event_id.in_(event_ids))
        .group_by(WebhookDelivery.event_id)
    )
    return {row[0]: row[1] for row in rows}
