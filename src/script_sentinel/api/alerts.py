"""Schedules, webhooks, deliveries and alerts.

``/v1/schedules`` and ``/v1/sites/{name}/schedule`` show when each site is scanned next
and let you pause, resume or hurry it. ``/v1/webhooks`` registers endpoints (the signing
secret is returned once, on creation or rotation), and ``/v1/alerts`` lists what the
outbox raised.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response, status

from script_sentinel import outbox, schedule, sites, webhooks
from script_sentinel.api.auth import Admin, Operator, Reader
from script_sentinel.api.schemas import (
    AlertList,
    AlertOut,
    DeliveryList,
    DeliveryOut,
    ErrorOut,
    ScheduleList,
    ScheduleOut,
    WebhookCreate,
    WebhookCreated,
    WebhookList,
    WebhookOut,
    WebhookTestOut,
    WebhookUpdate,
)
from script_sentinel.api.sites import AppSettings, Session
from script_sentinel.db.models import DeliveryStatus, EventKind, Severity, Webhook, WebhookFormat
from script_sentinel.sealing import Keyring

router = APIRouter(tags=["alerts"])

_ERRORS: dict[int | str, dict[str, object]] = {
    404: {"model": ErrorOut},
    409: {"model": ErrorOut},
    422: {"model": ErrorOut},
}


def _schedule(view: schedule.ScheduleView) -> ScheduleOut:
    return ScheduleOut.model_validate(view, from_attributes=True)


@router.get("/v1/schedules")
async def list_schedules(who: Reader, session: Session) -> ScheduleList:
    """Every site's schedule, with whether it has gone 7 days without a successful scan."""
    views = await schedule.list_schedules(session)
    return ScheduleList(schedules=[_schedule(v) for v in views if who.reaches(v.site)])


@router.get("/v1/sites/{name}/schedule", responses=_ERRORS)
async def get_schedule(who: Reader, name: str, session: Session) -> ScheduleOut:
    return _schedule(await schedule.get_schedule(session, name))


@router.post("/v1/sites/{name}/schedule/pause", responses=_ERRORS)
async def pause_schedule(who: Operator, name: str, session: Session) -> ScheduleOut:
    """Stop scheduled scans of a site (manual scans still run)."""
    return _schedule(await schedule.set_paused(session, name, True))


@router.post("/v1/sites/{name}/schedule/resume", responses=_ERRORS)
async def resume_schedule(who: Operator, name: str, session: Session) -> ScheduleOut:
    return _schedule(await schedule.set_paused(session, name, False))


@router.post("/v1/sites/{name}/schedule/run-now", responses=_ERRORS)
async def run_schedule_now(who: Operator, name: str, session: Session) -> ScheduleOut:
    """Make the site due on the worker's next poll (and resume it if paused)."""
    return _schedule(await schedule.run_now(session, name))


def _keyring(request: Request) -> Keyring | None:
    keyring: Keyring | None = request.app.state.webhook_keyring
    return keyring


def _webhook(hook: Webhook, names: dict[uuid.UUID, str], keyring: Keyring | None) -> WebhookOut:
    stored = webhooks.StoredCredentials.of(hook, keyring)
    return WebhookOut(
        id=hook.id,
        name=hook.name,
        site=names.get(hook.site_id) if hook.site_id else None,
        url=stored.url,
        events=hook.events,
        min_severity=hook.min_severity,
        format=hook.format,
        enabled=hook.enabled,
        secret_hint=stored.secret_hint,
        encrypted=stored.encrypted,
        key_ids=stored.key_ids,
        credentials_error=stored.error,
        created_at=hook.created_at,
        updated_at=hook.updated_at,
    )


def _created(hook: Webhook, names: dict[uuid.UUID, str], keyring: Keyring | None) -> WebhookCreated:
    # Just written with this keyring, so it opens.
    secret = webhooks.credentials(hook, keyring).secret
    return WebhookCreated(**_webhook(hook, names, keyring).model_dump(), secret=secret)


@router.post("/v1/webhooks", status_code=status.HTTP_201_CREATED, responses=_ERRORS)
async def create_webhook(
    who: Admin, body: WebhookCreate, session: Session, settings: AppSettings, request: Request
) -> WebhookCreated:
    """Register a webhook. The response carries its secret; it is not shown again.

    With ``SENTINEL_BLOCK_PRIVATE_ADDRESSES`` on, a URL whose host resolves to a private,
    loopback or link-local address is refused with 422.
    """
    hook = await webhooks.create_webhook(
        session,
        name=body.name,
        url=body.url,
        site_name=body.site,
        events=body.events or webhooks.DEFAULT_EVENTS,
        min_severity=body.min_severity or Severity.MEDIUM,
        fmt=body.format or WebhookFormat.JSON,
        address_guard=settings.address_guard(),
        keyring=_keyring(request),
    )
    return _created(hook, await webhooks.site_names(session, [hook]), _keyring(request))


@router.get("/v1/webhooks")
async def list_webhooks(who: Admin, session: Session, request: Request) -> WebhookList:
    """Every webhook. A URL or secret that can't be opened (a key missing from
    SENTINEL_WEBHOOK_KEYS) shows as null, with the reason in ``credentials_error``."""
    hooks = await webhooks.list_webhooks(session)
    names = await webhooks.site_names(session, hooks)
    return WebhookList(webhooks=[_webhook(h, names, _keyring(request)) for h in hooks])


@router.get("/v1/webhooks/{name}", responses=_ERRORS)
async def get_webhook(who: Admin, name: str, session: Session, request: Request) -> WebhookOut:
    hook = await webhooks.get_webhook(session, name)
    return _webhook(hook, await webhooks.site_names(session, [hook]), _keyring(request))


@router.patch("/v1/webhooks/{name}", responses=_ERRORS)
async def update_webhook(
    who: Admin,
    name: str,
    body: WebhookUpdate,
    session: Session,
    settings: AppSettings,
    request: Request,
) -> WebhookOut:
    """Change a webhook. A disabled webhook keeps its pending deliveries for later. A new
    URL is checked like one being registered."""
    hook = await webhooks.update_webhook(
        session,
        name,
        url=body.url,
        events=body.events,
        min_severity=body.min_severity,
        fmt=body.format,
        enabled=body.enabled,
        address_guard=settings.address_guard(),
        keyring=_keyring(request),
    )
    return _webhook(hook, await webhooks.site_names(session, [hook]), _keyring(request))


@router.post("/v1/webhooks/{name}/rotate-secret", responses=_ERRORS)
async def rotate_secret(
    who: Admin, name: str, session: Session, request: Request
) -> WebhookCreated:
    """Replace the secret; the response carries the new one, which is not shown again."""
    hook = await webhooks.rotate_secret(session, name, keyring=_keyring(request))
    return _created(hook, await webhooks.site_names(session, [hook]), _keyring(request))


@router.delete("/v1/webhooks/{name}", status_code=status.HTTP_204_NO_CONTENT, responses=_ERRORS)
async def delete_webhook(who: Admin, name: str, session: Session) -> Response:
    """Remove a webhook and its deliveries (the alerts stay)."""
    await webhooks.delete_webhook(session, name)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/v1/webhooks/{name}/test", status_code=status.HTTP_202_ACCEPTED, responses=_ERRORS)
async def test_webhook(who: Operator, name: str, session: Session) -> WebhookTestOut:
    """Queue a test message for this webhook; the worker sends it on its next poll."""
    event = await webhooks.send_test(session, name)
    return WebhookTestOut(event_id=event.id, webhook=name)


@router.get("/v1/webhooks/{name}/deliveries", responses=_ERRORS)
async def list_deliveries(
    who: Reader,
    name: str,
    session: Session,
    status: DeliveryStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> DeliveryList:
    rows = await webhooks.list_deliveries(session, name, status=status, limit=limit)
    return DeliveryList(deliveries=[DeliveryOut.of(d) for d in rows])


@router.post("/v1/deliveries/{delivery_id}/retry", responses=_ERRORS)
async def retry_delivery(who: Operator, delivery_id: uuid.UUID, session: Session) -> DeliveryOut:
    """Send a failed delivery again on the worker's next poll."""
    await webhooks.retry_delivery(session, delivery_id)
    return DeliveryOut.of(await webhooks.get_delivery(session, delivery_id))


@router.get("/v1/alerts", responses=_ERRORS)
async def list_alerts(
    who: Reader,
    session: Session,
    site: str | None = None,
    kind: EventKind | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> AlertList:
    """Alerts the outbox raised, newest first, with how many webhooks each went to.

    A site-scoped key sees its sites' alerts only (not the ones about no site)."""
    if site:
        who.check(site, f"site {site!r} not found")
        site_ids = [(await sites.get_site(session, site)).id]
    elif who.sites is not None:
        site_ids = [s.site.id for s in await sites.list_sites(session) if who.reaches(s.site.name)]
    else:
        site_ids = None
    events = await outbox.list_events(session, site_ids=site_ids, kind=kind, limit=limit)
    counts = await outbox.delivery_counts(session, [e.id for e in events])
    return AlertList(alerts=[AlertOut.of(e, counts.get(e.id, 0)) for e in events])
