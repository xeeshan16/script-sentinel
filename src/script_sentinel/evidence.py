"""Evidence exports for PCI DSS 6.4.3 and 11.6.1-style assessments.

An assessor asks two things about a payment page's scripts. Requirement 6.4.3: is there an
inventory of every script the page runs, is each one authorized, with a written
justification, and is its integrity assured? Requirement 11.6.1: is there a mechanism that
detects unauthorized changes to those scripts and to the page's security-impacting HTTP
headers, run at least once every seven days, that alerts people, and did they respond?

:func:`build` gathers the answers for one site over a period (90 days by default) from what
the service already records, as one JSON document:

* ``pages``: every page with how often it was inventoried, the longest gap between
  successful inventories (starting from the last one before the period, or from when the
  page was added), the security headers it served last, and when they changed;
* ``inventory``: the scripts of each page's last successful inventory in the period, with
  the authorization status they had then, who decided and why (the decision's or the
  policy's justification), the body they served (SHA-384 and SRI value), and whether the
  page checks it with an ``integrity`` attribute;
* ``scans``, ``findings`` (with how each was handled and any stored explanation),
  ``alerts`` (with their delivery outcomes and the webhooks that would receive them, never
  their URLs or secrets) and ``audit`` (the hash chain's verification and its head as of
  the end of the period);
* ``checks``: what the data says, as pass, warn or fail lines tied to a requirement. They
  point an assessor at gaps; they are not a compliance verdict.

The document carries a SHA-256 ``digest`` of everything else in it, and the audit trail's
head hash. :func:`verify_document` rechecks the digest; :func:`verify_against` checks a
database still holds the exported head at the same position. Keeping exports somewhere the
database's administrators can't write is what turns the tamper-evident trail into one that
can't be quietly rebuilt (see audit.py). With a signing key, :func:`build` also adds an
Ed25519 ``signature`` over the document and its digest (see signing.py), so someone who can
rewrite both the database and the stored exports still can't produce an export that
verifies against the public key an assessor holds.

:func:`render_markdown` turns the JSON into a report, so the two always say the same.
"""

from __future__ import annotations

import enum
import hashlib
import itertools
import json
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import load_only, selectinload

from script_sentinel import __version__, audit, explain, signing
from script_sentinel.authorization import describe_policy
from script_sentinel.db.models import (
    AuthorizationEvent,
    AuthorizationStatus,
    DeliveryStatus,
    EventKind,
    Finding,
    FindingStatus,
    OutboxEvent,
    Page,
    PageSnapshot,
    Policy,
    Scan,
    ScriptKind,
    ScriptObservation,
    ScriptVersion,
    Severity,
    Site,
    SnapshotOutcome,
    SriStatus,
    Webhook,
    WebhookDelivery,
    utcnow,
)
from script_sentinel.headers import describe as describe_headers
from script_sentinel.sites import ValidationError, get_site

SCHEMA = "script-sentinel/evidence/1"
DEFAULT_DAYS = 90
MAX_DAYS = 400
# PCI DSS 11.6.1: the change-detection mechanism runs at least once every seven days.
WEEK = timedelta(days=7)

# Long periods with frequent scans are summarized past these; counts are always complete.
MAX_LISTED_SCANS = 500
MAX_LISTED_FINDINGS = 1_000
MAX_LISTED_ALERTS = 500
MAX_LISTED_EVENTS = 2_000
MAX_HEADER_CHANGES = 50

_HIGH = (Severity.HIGH, Severity.CRITICAL)
_RANK = {
    AuthorizationStatus.APPROVED: 0,
    AuthorizationStatus.PENDING: 1,
    AuthorizationStatus.REJECTED: 2,
}


class Format(enum.StrEnum):
    JSON = "json"  # the document itself, with its digest: verifiable
    MARKDOWN = "markdown"  # a report rendered from it


class CheckStatus(enum.StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"


@dataclass(slots=True)
class Check:
    id: str
    requirement: str  # "6.4.3", "11.6.1" or "general"
    status: CheckStatus
    title: str
    detail: str
    items: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "requirement": self.requirement,
            "status": self.status.value,
            "title": self.title,
            "detail": self.detail,
            "items": self.items,
        }


def _ts(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _hours(delta: timedelta) -> float:
    return round(delta.total_seconds() / 3600, 1)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def period(
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    days: int = DEFAULT_DAYS,
    now: datetime,
) -> tuple[datetime, datetime]:
    """The period to export: ``until`` (default now) back to ``since`` (default ``days``).

    Times without a timezone are taken as UTC.
    """
    since, until = as_utc(since), as_utc(until)
    end = until or now
    if not 1 <= days <= MAX_DAYS:
        raise ValidationError(f"the period is 1 to {MAX_DAYS} days")
    start = since or end - timedelta(days=days)
    if start >= end:
        raise ValidationError("the period's start must be before its end")
    if end - start > timedelta(days=MAX_DAYS):
        raise ValidationError(f"the period can be at most {MAX_DAYS} days")
    return start, end


# --- Pages: coverage and headers ----------------------------------------------------------


@dataclass(slots=True)
class _PageState:
    url: str
    payment_page: bool
    monitored: bool
    added_at: datetime | None
    prior_ok_at: datetime | None = None
    ok: list[PageSnapshot] = field(default_factory=list)
    failed: Counter[str] = field(default_factory=Counter)
    skipped: int = 0


def _intervals(
    state: _PageState, since: datetime, until: datetime
) -> list[tuple[datetime, datetime]]:
    """The stretches between successful inventories of a page, up to the period's end.

    The first starts at the last inventory before the period or, for a page added during
    it, when it was added.
    """
    if state.prior_ok_at is not None:
        start = state.prior_ok_at
    else:
        start = max(since, state.added_at) if state.added_at else since
    if state.ok:  # a page's row can be younger than its snapshots (it was re-added)
        start = min(start, state.ok[0].fetched_at)
    points = [start, *(s.fetched_at for s in state.ok), until]
    return list(itertools.pairwise(points))


def _gaps(intervals: Sequence[tuple[datetime, datetime]], until: datetime) -> list[dict[str, Any]]:
    """The stretches longer than a week with no successful inventory."""
    return [
        {
            "from": _ts(before),
            "to": _ts(after),
            "hours": _hours(after - before),
            "open_at_end": after == until,
        }
        for before, after in intervals
        if after - before > WEEK
    ]


def _parts(*parts: str) -> str:
    return "; ".join(p for p in parts if p)


def _header_changes(ok: Sequence[PageSnapshot]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for before, after in itertools.pairwise(ok):
        names = sorted(
            name
            for name in set(before.security_headers) | set(after.security_headers)
            if before.security_headers.get(name) != after.security_headers.get(name)
        )
        if before.meta_csp != after.meta_csp:
            names.append("<meta> content-security-policy")
        if names:
            changes.append(
                {"at": _ts(after.fetched_at), "scan_id": str(after.scan_id), "changed": names}
            )
    return changes


def _page_dict(state: _PageState, since: datetime, until: datetime) -> dict[str, Any]:
    last = state.ok[-1] if state.ok else None
    intervals = _intervals(state, since, until)
    gaps = _gaps(intervals, until)
    changes = _header_changes(state.ok)
    out: dict[str, Any] = {
        "url": state.url,
        "payment_page": state.payment_page,
        "monitored": state.monitored,
        "added_at": _ts(state.added_at),
        "inventories": len(state.ok),
        "failures": dict(sorted(state.failed.items())),
        "skipped_by_robots": state.skipped,
        "last_inventory_at": _ts(last.fetched_at) if last else None,
        "longest_gap_hours": max(_hours(b - a) for a, b in intervals),
        "gaps_over_7_days": gaps,
        "headers": None,
        "header_changes": changes[-MAX_HEADER_CHANGES:],
        "header_changes_total": len(changes),
    }
    if last is not None:
        out["headers"] = {
            "summary": describe_headers(last.security_headers, last.meta_csp),
            "captured_at": _ts(last.fetched_at),
            "values": last.security_headers,
            "meta_csp": last.meta_csp,
        }
    return out


async def _pages(
    session: AsyncSession, site: Site, since: datetime, until: datetime
) -> dict[str, _PageState]:
    registered = list(await session.scalars(select(Page).where(Page.site_id == site.id)))
    states = {
        p.url: _PageState(p.url, p.payment_page, monitored=True, added_at=p.created_at)
        for p in registered
    }
    snapshots = await session.scalars(
        select(PageSnapshot)
        .join(Scan, Scan.id == PageSnapshot.scan_id)
        .where(
            Scan.site_id == site.id,
            PageSnapshot.fetched_at >= since,
            PageSnapshot.fetched_at <= until,
        )
        .options(
            load_only(
                PageSnapshot.id,
                PageSnapshot.scan_id,
                PageSnapshot.url,
                PageSnapshot.payment_page,
                PageSnapshot.outcome,
                PageSnapshot.fetched_at,
                PageSnapshot.security_headers,
                PageSnapshot.meta_csp,
            )
        )
        .order_by(PageSnapshot.fetched_at, PageSnapshot.id)
    )
    for snap in snapshots:
        state = states.get(snap.url)
        if state is None:  # a page removed since; its snapshots are still evidence
            state = states[snap.url] = _PageState(
                snap.url, snap.payment_page, monitored=False, added_at=None
            )
        if snap.outcome is SnapshotOutcome.OK:
            state.ok.append(snap)
        elif snap.outcome is SnapshotOutcome.ROBOTS_DISALLOWED:
            state.skipped += 1
        else:
            state.failed[snap.outcome.value] += 1
        if not state.monitored:
            state.payment_page = snap.payment_page
    prior = await session.execute(
        select(PageSnapshot.url, func.max(PageSnapshot.fetched_at))
        .join(Scan, Scan.id == PageSnapshot.scan_id)
        .where(
            Scan.site_id == site.id,
            PageSnapshot.outcome == SnapshotOutcome.OK,
            PageSnapshot.fetched_at < since,
            PageSnapshot.url.in_(list(states)),
        )
        .group_by(PageSnapshot.url)
    )
    for url, at in prior:
        states[url].prior_ok_at = at
    return dict(sorted(states.items()))


# --- Inventory ----------------------------------------------------------------------------


async def _inventory(
    session: AsyncSession, site: Site, states: Mapping[str, _PageState]
) -> list[dict[str, Any]]:
    """The scripts of every page's last successful inventory in the period."""
    latest = {s.ok[-1].id: url for url, s in states.items() if s.ok}
    if not latest:
        return []
    observations = list(
        await session.scalars(
            select(ScriptObservation)
            .where(ScriptObservation.snapshot_id.in_(list(latest)))
            .options(
                selectinload(ScriptObservation.script),
                selectinload(ScriptObservation.version).load_only(
                    ScriptVersion.sha384,
                    ScriptVersion.size_bytes,
                    ScriptVersion.first_seen_at,
                    ScriptVersion.approved_at,
                    ScriptVersion.approved_by,
                ),
            )
            .order_by(ScriptObservation.snapshot_id, ScriptObservation.position)
        )
    )
    policies = {
        p.id: p for p in await session.scalars(select(Policy).where(Policy.site_id == site.id))
    }
    scripts: dict[uuid.UUID, dict[str, Any]] = {}
    for obs in observations:
        url = latest[obs.snapshot_id]
        state = states[url]
        script = obs.script
        entry = scripts.get(script.id)
        if entry is None:
            policy = policies.get(script.policy_id) if script.policy_id else None
            if script.decision is not None and script.justification:
                justification, source = script.justification, "decision"
            elif policy is not None:
                justification, source = policy.justification, "policy"
            else:
                justification, source = None, None
            entry = scripts[script.id] = {
                "script_id": str(script.id),
                "locator": script.locator,
                "kind": script.kind.value,
                "pages": [],
                "payment_page": False,
                "status_at_inventory": None,
                "status_now": script.status.value,
                "status_reason": script.status_reason,
                "decision": script.decision.value if script.decision else None,
                "approval_scope": script.approval_scope.value if script.approval_scope else None,
                "decided_by": script.decided_by,
                "decided_at": _ts(script.decided_at),
                "policy": describe_policy(policy) if policy else None,
                "justification": justification,
                "justification_source": source,
                "first_seen_at": _ts(script.first_seen_at),
                "last_seen_at": _ts(script.last_seen_at),
                "discovery": [],
                "loaded_by": [],
                "body": None,
                "integrity_attribute": False,
                "sri_status": None,
            }
        entry["pages"].append(url)
        entry["payment_page"] = entry["payment_page"] or state.payment_page
        # The least authorized status any of its pages had it in is the one that counts.
        status = obs.authorization_status or script.status
        current = entry["status_at_inventory"]
        if current is None or _RANK[status] > _RANK[AuthorizationStatus(current)]:
            entry["status_at_inventory"] = status.value
        if obs.discovery.value not in entry["discovery"]:
            entry["discovery"].append(obs.discovery.value)
        if obs.initiator and obs.initiator not in entry["loaded_by"]:
            entry["loaded_by"].append(obs.initiator)
        if obs.version is not None and entry["body"] is None:
            entry["body"] = {
                "sha384": obs.version.sha384,
                "sri": obs.version.sri,
                "size_bytes": obs.version.size_bytes,
                "first_seen_at": _ts(obs.version.first_seen_at),
                "approved_at": _ts(obs.version.approved_at),
                "approved_by": obs.version.approved_by,
            }
        if obs.integrity:
            entry["integrity_attribute"] = True
            entry["sri_status"] = (obs.sri_status or SriStatus.UNVERIFIED).value
    for entry in scripts.values():
        entry["pages"].sort()
        entry["discovery"].sort()
        entry["loaded_by"].sort()
    return sorted(scripts.values(), key=lambda e: (not e["payment_page"], e["locator"]))


# --- Scans, findings, alerts, audit -------------------------------------------------------


def _scan_dict(scan: Scan) -> dict[str, Any]:
    return {
        "id": str(scan.id),
        "trigger": scan.trigger.value,
        "status": scan.status.value,
        "started_at": _ts(scan.started_at),
        "finished_at": _ts(scan.finished_at),
        "pages_ok": scan.pages_ok,
        "pages_failed": scan.pages_failed,
        "pages_skipped": scan.pages_skipped,
        "scripts_seen": scan.scripts_seen,
        "scripts_new": scan.scripts_new,
        "versions_new": scan.versions_new,
        "scripts_changed": scan.scripts_changed,
        "findings_new": scan.findings_new,
    }


async def _scans(
    session: AsyncSession, site: Site, since: datetime, until: datetime
) -> dict[str, Any]:
    rows = list(
        await session.scalars(
            select(Scan)
            .where(Scan.site_id == site.id, Scan.started_at >= since, Scan.started_at <= until)
            .order_by(Scan.started_at, Scan.id)
        )
    )
    listed = rows[-MAX_LISTED_SCANS:]
    return {
        "total": len(rows),
        "by_status": dict(sorted(Counter(s.status.value for s in rows).items())),
        "by_trigger": dict(sorted(Counter(s.trigger.value for s in rows).items())),
        "first_at": _ts(rows[0].started_at) if rows else None,
        "last_at": _ts(rows[-1].started_at) if rows else None,
        "listed": len(listed),
        "scans": [_scan_dict(s) for s in listed],
    }


async def _findings(
    session: AsyncSession, site: Site, since: datetime, until: datetime
) -> dict[str, Any]:
    """Findings raised in the period, and older ones that were still open when it began."""
    rows = list(
        await session.scalars(
            select(Finding)
            .where(
                Finding.site_id == site.id,
                Finding.created_at <= until,
                or_(
                    Finding.created_at >= since,
                    Finding.status != FindingStatus.RESOLVED,
                    Finding.resolved_at >= since,
                ),
            )
            .order_by(Finding.created_at, Finding.id)
        )
    )
    explanations = await explain.stored_explanations(session, (f.id for f in rows))
    listed = rows[-MAX_LISTED_FINDINGS:]
    items = []
    for f in listed:
        resolved_in = (
            _hours(f.resolved_at - f.created_at)
            if f.status is FindingStatus.RESOLVED and f.resolved_at
            else None
        )
        items.append(
            {
                "id": str(f.id),
                "kind": f.kind,
                "severity": f.severity.value,
                "status": f.status.value,
                "title": f.title,
                "locator": f.locator,
                "scan_id": str(f.scan_id) if f.scan_id else None,
                "created_at": _ts(f.created_at),
                "raised_before_period": f.created_at < since,
                "payment_page": bool(f.detail.get("payment_page")),
                "reasons": f.detail.get("reasons", []),
                "status_changed_at": _ts(f.status_changed_at),
                "status_changed_by": f.status_changed_by,
                "status_note": f.status_note,
                "resolved_at": _ts(f.resolved_at),
                "hours_to_resolve": resolved_in,
                "explanations": [e.to_dict() for e in explanations.get(f.id, [])],
            }
        )
    return {
        "total": len(rows),
        "by_severity": {
            s.value: n for s in Severity if (n := sum(1 for f in rows if f.severity is s))
        },
        "by_status": dict(sorted(Counter(f.status.value for f in rows).items())),
        "listed": len(listed),
        "findings": items,
    }


async def _alerts(
    session: AsyncSession, site: Site, since: datetime, until: datetime
) -> dict[str, Any]:
    hooks = list(
        await session.scalars(
            select(Webhook)
            .where(or_(Webhook.site_id == site.id, Webhook.site_id.is_(None)))
            .order_by(Webhook.name)
        )
    )
    events = list(
        await session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.site_id == site.id,
                OutboxEvent.created_at >= since,
                OutboxEvent.created_at <= until,
            )
            .order_by(OutboxEvent.created_at, OutboxEvent.id)
        )
    )
    counts: dict[uuid.UUID, dict[str, int]] = {}
    ids = [e.id for e in events]
    for start in range(0, len(ids), 500):
        rows = await session.execute(
            select(WebhookDelivery.event_id, WebhookDelivery.status, func.count())
            .where(WebhookDelivery.event_id.in_(ids[start : start + 500]))
            .group_by(WebhookDelivery.event_id, WebhookDelivery.status)
        )
        for event_id, status, n in rows:
            counts.setdefault(event_id, {})[status.value] = n
    listed = events[-MAX_LISTED_ALERTS:]
    totals: Counter[str] = Counter()
    for per_event in counts.values():
        totals.update(per_event)
    return {
        "webhooks": [
            {
                # Never the URL or the secret: a Slack webhook URL is itself a credential.
                "name": h.name,
                "scope": "site" if h.site_id else "all sites",
                "events": list(h.events),
                "min_severity": h.min_severity.value,
                "format": h.format.value,
                "enabled": h.enabled,
            }
            for h in hooks
        ],
        "total": len(events),
        "by_kind": dict(sorted(Counter(e.kind.value for e in events).items())),
        "deliveries": {s.value: totals.get(s.value, 0) for s in DeliveryStatus},
        "listed": len(listed),
        "events": [
            {
                "id": str(e.id),
                "kind": e.kind.value,
                "severity": e.severity.value,
                "summary": e.summary,
                "created_at": _ts(e.created_at),
                "deliveries": counts.get(e.id, {}),
            }
            for e in listed
        ],
    }


def _event_dict(event: AuthorizationEvent) -> dict[str, Any]:
    return {
        "seq": event.seq,
        "action": event.action,
        "actor": event.actor,
        "locator": event.locator,
        "from_status": event.from_status,
        "to_status": event.to_status,
        "reason": event.reason,
        "created_at": _ts(event.created_at),
        "hash": event.hash,
    }


async def _audit(
    session: AsyncSession, site: Site, since: datetime, until: datetime
) -> dict[str, Any]:
    report = await audit.verify_chain(session, site.id)
    head = (
        await session.execute(
            select(AuthorizationEvent.seq, AuthorizationEvent.hash, AuthorizationEvent.created_at)
            .where(AuthorizationEvent.site_id == site.id, AuthorizationEvent.created_at <= until)
            .order_by(AuthorizationEvent.seq.desc())
            .limit(1)
        )
    ).one_or_none()
    in_period = and_(
        AuthorizationEvent.site_id == site.id,
        AuthorizationEvent.created_at >= since,
        AuthorizationEvent.created_at <= until,
    )
    total = await session.scalar(select(func.count()).where(in_period)) or 0
    events = list(
        await session.scalars(
            select(AuthorizationEvent)
            .where(in_period)
            .order_by(AuthorizationEvent.seq.desc())
            .limit(MAX_LISTED_EVENTS)
        )
    )
    return {
        "chain": {
            "ok": report.ok,
            "events": report.events,
            "head_hash": report.head_hash,
            "first_bad_seq": report.first_bad_seq,
            "problem": report.problem,
        },
        "head_at_end": (
            {"seq": head[0], "hash": head[1], "created_at": _ts(head[2])} if head else None
        ),
        "events_in_period": total,
        "listed": len(events),
        "events": [_event_dict(e) for e in reversed(events)],
    }


# --- Checks -------------------------------------------------------------------------------


def _checks(doc: Mapping[str, Any]) -> list[Check]:
    pages = [p for p in doc["pages"] if p["payment_page"] and p["monitored"]]
    payment_urls = {p["url"] for p in pages}
    scripts = [s for s in doc["inventory"] if set(s["pages"]) & payment_urls]
    checks: list[Check] = []

    if pages:
        checks.append(
            Check(
                "payment_pages.registered",
                "6.4.3",
                CheckStatus.PASS,
                "Payment pages are registered for monitoring",
                f"{len(pages)} payment page(s) monitored",
                sorted(payment_urls),
            )
        )
    else:
        checks.append(
            Check(
                "payment_pages.registered",
                "6.4.3",
                CheckStatus.FAIL,
                "Payment pages are registered for monitoring",
                "no page of the site is marked as a payment page, so nothing below covers one",
            )
        )

    gaps = [
        f"{p['url']}: no successful inventory from {g['from']} to {g['to']} ({g['hours']}h)"
        + (", still open at the end of the period" if g["open_at_end"] else "")
        for p in pages
        for g in p["gaps_over_7_days"]
    ]
    checks.append(
        Check(
            "payment_pages.weekly",
            "11.6.1",
            CheckStatus.FAIL if gaps else CheckStatus.PASS,
            "Each payment page was checked at least once every 7 days",
            f"{len(gaps)} gap(s) longer than 7 days"
            if gaps
            else "no gap longer than 7 days between successful inventories",
            gaps,
        )
    )

    failing = [
        f"{p['url']}: " + ", ".join(f"{n} {reason}" for reason, n in p["failures"].items())
        for p in pages
        if p["failures"]
    ]
    checks.append(
        Check(
            "payment_pages.failures",
            "11.6.1",
            CheckStatus.WARN if failing else CheckStatus.PASS,
            "Payment page checks succeeded",
            f"{len(failing)} payment page(s) had failed checks in the period"
            if failing
            else "no failed check of a payment page in the period",
            failing,
        )
    )

    never = sorted(p["url"] for p in pages if p["inventories"] == 0)
    unauthorized = [
        f"{s['locator']}: {s['status_at_inventory']} on " + ", ".join(sorted(s["pages"]))
        for s in scripts
        if s["status_at_inventory"] != AuthorizationStatus.APPROVED.value
    ]
    items = unauthorized + [f"{url}: no inventory in the period" for url in never]
    checks.append(
        Check(
            "inventory.authorized",
            "6.4.3",
            CheckStatus.FAIL if items else CheckStatus.PASS,
            "Every payment page script was authorized",
            _parts(
                f"{len(unauthorized)} script(s) not approved" if unauthorized else "",
                f"{len(never)} page(s) without an inventory" if never else "",
            )
            if items
            else f"all {len(scripts)} script(s) on payment pages were approved at their last "
            "inventory",
            items,
        )
    )

    unjustified = [
        s["locator"]
        for s in scripts
        if s["status_at_inventory"] == AuthorizationStatus.APPROVED.value and not s["justification"]
    ]
    checks.append(
        Check(
            "inventory.justified",
            "6.4.3",
            CheckStatus.FAIL if unjustified else CheckStatus.PASS,
            "Every approved payment page script has a written justification",
            f"{len(unjustified)} approved script(s) without one"
            if unjustified
            else "each approved script has a justification (its own, or its policy's)",
            unjustified,
        )
    )

    mismatched = [
        f"{s['locator']}: its integrity attribute doesn't match the body served"
        for s in scripts
        if s["sri_status"] == SriStatus.MISMATCH.value
    ]
    unhashed = [
        f"{s['locator']}: the body couldn't be fetched and hashed at the last inventory"
        for s in scripts
        if s["kind"] == ScriptKind.EXTERNAL.value and s["body"] is None
    ]
    checks.append(
        Check(
            "inventory.integrity",
            "6.4.3",
            CheckStatus.FAIL if mismatched else CheckStatus.WARN if unhashed else CheckStatus.PASS,
            "The integrity of each payment page script is checked",
            _parts(
                f"{len(mismatched)} integrity mismatch(es)" if mismatched else "",
                f"{len(unhashed)} script(s) not hashed" if unhashed else "",
            )
            if mismatched or unhashed
            else "every script's body was hashed (SHA-384) at its last inventory",
            mismatched + unhashed,
        )
    )

    no_csp = [
        p["url"]
        for p in pages
        if p["headers"] is not None
        and not (
            {"content-security-policy", "content-security-policy-report-only"}
            & set(p["headers"]["values"])
            or p["headers"]["meta_csp"]
        )
    ]
    changes = sum(p["header_changes_total"] for p in pages)
    checks.append(
        Check(
            "headers.monitored",
            "11.6.1",
            CheckStatus.WARN if no_csp else CheckStatus.PASS,
            "Security-impacting headers of payment pages are captured and compared",
            f"{len(no_csp)} payment page(s) serve no Content-Security-Policy at all"
            if no_csp
            else f"headers captured on every inventory; {changes} change(s) recorded",
            no_csp,
        )
    )

    findings = doc["findings"]["findings"]
    unresolved = [f for f in findings if f["status"] != FindingStatus.RESOLVED.value]
    open_high = [
        f"{f['severity']}: {f['title']} ({f['status']}, {f['id']})"
        for f in unresolved
        if Severity(f["severity"]) in _HIGH
    ]
    open_other = len(unresolved) - len(open_high)
    if open_high:
        status, detail = (
            CheckStatus.FAIL,
            f"{len(open_high)} high or critical finding(s) unresolved",
        )
    elif open_other:
        status, detail = CheckStatus.WARN, f"{open_other} lower-severity finding(s) unresolved"
    elif findings:
        status, detail = CheckStatus.PASS, f"all {len(findings)} finding(s) resolved"
    else:
        status, detail = CheckStatus.PASS, "no findings in the period"
    checks.append(
        Check(
            "findings.handled",
            "11.6.1",
            status,
            "Detected changes were responded to",
            detail,
            open_high,
        )
    )

    alerts = doc["alerts"]
    subscribed = [
        h["name"]
        for h in alerts["webhooks"]
        if h["enabled"] and EventKind.FINDINGS_RAISED.value in h["events"]
    ]
    failed = alerts["deliveries"].get(DeliveryStatus.FAILED.value, 0)
    checks.append(
        Check(
            "alerts.configured",
            "11.6.1",
            CheckStatus.WARN if not subscribed or failed else CheckStatus.PASS,
            "Changes raise alerts to people",
            "no enabled webhook receives findings.raised for this site"
            if not subscribed
            else f"{failed} alert delivery(ies) failed for good in the period"
            if failed
            else f"findings are sent to {', '.join(subscribed)}; "
            f"{alerts['deliveries'].get(DeliveryStatus.DELIVERED.value, 0)} delivered",
            subscribed,
        )
    )

    chain = doc["audit"]["chain"]
    checks.append(
        Check(
            "audit.intact",
            "general",
            CheckStatus.PASS if chain["ok"] else CheckStatus.FAIL,
            "The authorization audit trail is intact",
            f"{chain['events']} event(s) verified; head {chain['head_hash']}"
            if chain["ok"]
            else f"the hash chain breaks at event {chain['first_bad_seq']}: {chain['problem']}",
        )
    )
    return checks


# --- The document -------------------------------------------------------------------------


def canonical_json(doc: Mapping[str, Any], *, without: Iterable[str]) -> bytes:
    """The canonical UTF-8 JSON of ``doc`` without the ``without`` members."""
    skip = set(without)
    body = {k: v for k, v in doc.items() if k not in skip}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def canonical_digest(doc: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of everything in ``doc`` but its digest and
    signature."""
    return hashlib.sha256(canonical_json(doc, without=("digest", "signature"))).hexdigest()


def signed_message(doc: Mapping[str, Any]) -> bytes:
    """What a signature covers: everything but the signature, so the digest too."""
    return canonical_json(doc, without=("signature",))


def sign(doc: dict[str, Any], signer: signing.Signer) -> dict[str, Any]:
    """Add (or replace) ``doc``'s signature. The digest must already be in place."""
    doc.pop("signature", None)
    doc["signature"] = signer.sign(signed_message(doc))
    return doc


NOTES = (
    "The checks point at gaps in what script-sentinel recorded for PCI DSS 6.4.3 and 11.6.1; "
    "they are not a compliance determination.",
    "Authorization statuses in the inventory are those each script had at its page's last "
    "inventory in the period. Justifications, finding statuses and webhooks are as of "
    "generated_at.",
    "Keep this export where the database's administrators can't change it: its audit head "
    "is what `sentinel evidence verify --against-db` checks the database still holds.",
)


async def build(
    session: AsyncSession,
    site_name: str,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    days: int = DEFAULT_DAYS,
    clock: Callable[[], datetime] = utcnow,
    signer: signing.Signer | None = None,
) -> dict[str, Any]:
    """The evidence document for one site over a period, as JSON-ready data, signed when
    a ``signer`` is given."""
    now = clock()
    start, end = period(since=since, until=until, days=days, now=now)
    site = await get_site(session, site_name)
    states = await _pages(session, site, start, end)
    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": _ts(now),
        "generator": {"name": "script-sentinel", "version": __version__},
        "site": {
            "id": str(site.id),
            "name": site.name,
            "allowed_origins": list(site.allowed_origins),
            "scan_interval_hours": site.scan_interval_hours,
            "render_pages": site.render_pages,
        },
        "period": {
            "since": _ts(start),
            "until": _ts(end),
            "days": round((end - start).total_seconds() / 86400, 2),
        },
        "notes": list(NOTES),
        "pages": [_page_dict(s, start, end) for s in states.values()],
        "inventory": await _inventory(session, site, states),
        "scans": await _scans(session, site, start, end),
        "findings": await _findings(session, site, start, end),
        "alerts": await _alerts(session, site, start, end),
        "audit": await _audit(session, site, start, end),
    }
    checks = _checks(doc)
    doc["checks"] = [c.to_dict() for c in checks]
    doc["result"] = {s.value: sum(1 for c in checks if c.status is s) for s in CheckStatus}
    doc["digest"] = {"algorithm": "sha256", "value": canonical_digest(doc)}
    if signer is not None:
        sign(doc, signer)
    return doc


def has_failures(doc: Mapping[str, Any]) -> bool:
    return any(c["status"] == CheckStatus.FAIL.value for c in doc.get("checks", []))


def verify_document(doc: Any, trusted_keys: Sequence[Ed25519PublicKey] = ()) -> list[str]:
    """Problems with an exported document on its own: its schema, digest and signature.

    A signature, when there is one, must be intact. With ``trusted_keys`` the document
    must be signed, by one of them: anyone can strip a signature and recompute the digest,
    or sign an edited copy with a key of their own.
    """
    if not isinstance(doc, dict):
        return ["not an evidence document (expected a JSON object)"]
    if doc.get("schema") != SCHEMA:
        return [f"unknown schema {doc.get('schema')!r} (expected {SCHEMA})"]
    stated = doc.get("digest")
    if not isinstance(stated, dict) or stated.get("algorithm") != "sha256":
        return ["the document has no sha256 digest"]
    if stated.get("value") != canonical_digest(doc):
        return ["the digest doesn't match the contents: the document was changed after export"]
    if "signature" not in doc:
        if trusted_keys:
            return ["the document is not signed, and a trusted public key was given"]
        return []
    return list(signature_check(doc, trusted_keys).problems)


def signature_check(
    doc: Mapping[str, Any], trusted_keys: Sequence[Ed25519PublicKey] = ()
) -> signing.SignatureCheck:
    """Check the signature of a document that has one."""
    return signing.check(doc.get("signature"), signed_message(doc), trusted_keys)


async def verify_against(session: AsyncSession, doc: Mapping[str, Any]) -> list[str]:
    """Problems found comparing an exported document with the database.

    The audit trail must still hold the exported head event, with the same hash, at the
    same position, and still verify from its start: a trail rebuilt after the export fails.
    """
    problems: list[str] = []
    name = doc["site"]["name"]
    site = await session.scalar(select(Site).where(Site.name == name))
    if site is None:
        return [f"site {name!r} is not in this database"]
    if str(site.id) != doc["site"]["id"]:
        problems.append(f"site {name!r} has a different id here: it was recreated")
        return problems
    head = doc["audit"]["head_at_end"]
    if head is not None:
        stored = await session.scalar(
            select(AuthorizationEvent.hash).where(
                AuthorizationEvent.site_id == site.id, AuthorizationEvent.seq == head["seq"]
            )
        )
        if stored is None:
            problems.append(f"audit event #{head['seq']} is gone")
        elif stored != head["hash"]:
            problems.append(
                f"audit event #{head['seq']} has a different hash now: the trail was rewritten"
            )
    report = await audit.verify_chain(session, site.id)
    if not report.ok:
        problems.append(f"the audit trail breaks at event {report.first_bad_seq}: {report.problem}")
    return problems


# --- Markdown -----------------------------------------------------------------------------


def _cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    text = " ".join(str(value).split())
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out.extend("| " + " | ".join(_cell(v) for v in row) + " |" for row in rows)
    return out


def _day(value: str | None) -> str | None:
    return value[:16].replace("T", " ") if value else None


_MARK = {"pass": "PASS", "warn": "WARN", "fail": "**FAIL**"}


def render_markdown(doc: Mapping[str, Any]) -> str:
    """A readable report of an evidence document (built from the JSON, so they agree)."""
    site, period_, result = doc["site"], doc["period"], doc["result"]
    head = doc["audit"]["head_at_end"]
    lines = [
        f"# Script integrity evidence: {site['name']}",
        "",
        f"- **Period:** {_day(period_['since'])} to {_day(period_['until'])} UTC "
        f"({period_['days']:g} days)",
        f"- **Generated:** {_day(doc['generated_at'])} UTC by script-sentinel "
        f"{doc['generator']['version']}",
        f"- **Origins:** {', '.join(site['allowed_origins'])}; scanned every "
        f"{site['scan_interval_hours']}h" + ("; pages rendered" if site["render_pages"] else ""),
        f"- **Checks:** {result['pass']} pass, {result['warn']} warn, {result['fail']} fail",
        "- **Audit trail head at the end of the period:** "
        + (f"#{head['seq']} `{head['hash']}`" if head else "no events yet"),
        f"- **Document digest (SHA-256):** `{doc['digest']['value']}`",
        "- **Signature:** "
        + (
            f"Ed25519, key `{doc['signature'].get('key_id')}`"
            if isinstance(doc.get("signature"), Mapping)
            else "not signed"
        ),
        "",
    ]
    lines += [f"> {note}" for note in doc["notes"][:1]]
    lines += ["", "## Checks", ""]
    lines += _table(
        ["Result", "Req.", "Check", "Detail"],
        ((_MARK[c["status"]], c["requirement"], c["title"], c["detail"]) for c in doc["checks"]),
    )
    flagged = [c for c in doc["checks"] if c["status"] != "pass" and c["items"]]
    for check in flagged:
        lines += ["", f"**{check['title']}** ({check['status']}):", ""]
        lines += [f"- {_cell(item)}" for item in check["items"][:50]]
        if len(check["items"]) > 50:
            lines.append(f"- … and {len(check['items']) - 50} more")

    lines += ["", "## Pages", ""]
    lines += _table(
        ["Page", "Payment", "Inventories", "Failed", "Last inventory", "Longest gap", "Headers"],
        (
            (
                p["url"] + ("" if p["monitored"] else " (no longer monitored)"),
                "yes" if p["payment_page"] else "no",
                p["inventories"],
                sum(p["failures"].values()),
                _day(p["last_inventory_at"]),
                f"{p['longest_gap_hours']}h",
                p["headers"]["summary"] if p["headers"] else None,
            )
            for p in doc["pages"]
        ),
    )
    header_changes = [(p["url"], c) for p in doc["pages"] for c in p["header_changes"]]
    if header_changes:
        lines += ["", "Security header changes:", ""]
        lines += [
            f"- {_day(c['at'])}: {url}: {', '.join(c['changed'])}" for url, c in header_changes
        ]

    lines += ["", "## Script inventory", ""]
    if doc["inventory"]:
        lines += _table(
            ["Script", "Payment", "Status", "Justification", "Decided by", "Body (SRI)", "SRI"],
            (
                (
                    s["locator"],
                    "yes" if s["payment_page"] else "no",
                    s["status_at_inventory"]
                    + (
                        f" (now {s['status_now']})"
                        if s["status_now"] != s["status_at_inventory"]
                        else ""
                    ),
                    (s["justification"] or "")
                    + (f" [{s['policy']}]" if s["justification_source"] == "policy" else ""),
                    s["decided_by"],
                    s["body"]["sri"][:30] + "…" if s["body"] else None,
                    s["sri_status"] or ("none" if s["kind"] == "external" else "n/a"),
                )
                for s in doc["inventory"]
            ),
        )
    else:
        lines.append("No page was inventoried in the period.")

    scans = doc["scans"]
    lines += ["", "## Scans", ""]
    lines.append(
        f"{scans['total']} scan(s) between {_day(scans['first_at'])} and "
        f"{_day(scans['last_at'])}: "
        + (", ".join(f"{n} {s}" for s, n in scans["by_status"].items()) or "none")
        + "."
        if scans["total"]
        else "No scans in the period."
    )
    if scans["scans"]:
        lines.append("")
        lines += _table(
            [
                "Started",
                "Trigger",
                "Status",
                "Pages ok/failed",
                "Scripts",
                "New bodies",
                "Findings",
            ],
            (
                (
                    _day(s["started_at"]),
                    s["trigger"],
                    s["status"],
                    f"{s['pages_ok']}/{s['pages_failed']}",
                    s["scripts_seen"],
                    s["versions_new"],
                    s["findings_new"],
                )
                for s in scans["scans"][-25:]
            ),
        )
        if len(scans["scans"]) > 25:
            lines.append(f"\nThe last 25 of {scans['total']} are shown; the JSON lists more.")

    found = doc["findings"]
    lines += ["", "## Findings", ""]
    if found["findings"]:
        lines += _table(
            ["Raised", "Severity", "Kind", "Script", "Status", "Handled by", "Note"],
            (
                (
                    _day(f["created_at"]),
                    f["severity"],
                    f["kind"],
                    f["locator"],
                    f["status"],
                    f["status_changed_by"],
                    f["status_note"],
                )
                for f in found["findings"]
            ),
        )
        explained = [f for f in found["findings"] if f["explanations"]]
        if explained:
            lines += ["", "Explanations (advisory; severities come from the rules):", ""]
            for f in explained:
                e = f["explanations"][0]
                lines.append(f"- **{_cell(f['title'])}** ({e['explainer']}): {_cell(e['summary'])}")
    else:
        lines.append("No findings in the period.")

    alerts = doc["alerts"]
    lines += ["", "## Alerts", ""]
    if alerts["webhooks"]:
        lines += _table(
            ["Webhook", "Scope", "Events", "From severity", "Enabled"],
            (
                (h["name"], h["scope"], ", ".join(h["events"]), h["min_severity"], h["enabled"])
                for h in alerts["webhooks"]
            ),
        )
    else:
        lines.append("No webhooks are configured.")
    deliveries = alerts["deliveries"]
    lines += [
        "",
        f"{alerts['total']} alert(s) in the period; deliveries: "
        + ", ".join(f"{n} {s}" for s, n in deliveries.items())
        + ".",
    ]

    trail = doc["audit"]
    chain = trail["chain"]
    lines += ["", "## Audit trail", ""]
    lines.append(
        f"The hash chain verifies: {chain['events']} event(s), head `{chain['head_hash']}`."
        if chain["ok"]
        else f"**The hash chain is broken** at event {chain['first_bad_seq']}: {chain['problem']}."
    )
    lines.append(f"{trail['events_in_period']} event(s) in the period.")
    if trail["events"]:
        lines.append("")
        lines += _table(
            ["#", "When", "Action", "Actor", "Change", "Subject", "Reason"],
            (
                (
                    e["seq"],
                    _day(e["created_at"]),
                    e["action"],
                    e["actor"],
                    f"{e['from_status'] or 'new'} -> {e['to_status']}" if e["to_status"] else None,
                    e["locator"],
                    e["reason"],
                )
                for e in trail["events"][-50:]
            ),
        )
    lines += ["", "---", ""]
    lines += [f"- {note}" for note in doc["notes"][1:]]
    lines.append("")
    return "\n".join(lines)
